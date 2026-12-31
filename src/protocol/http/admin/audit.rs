use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::audit::AuditAction;
use crate::core::UserId;
use crate::identity::IdentityError;

use super::super::{
    identity_error_to_response, rbac_error_to_response, require_user_admin_ceiling, AppState,
};
use super::common::{check_and_write, require_user_in_realm};
use super::gate::{Admin, RealmAdmin, UsersAdmin};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuditQueryParams {
    actor: Option<String>,
    action: Option<String>,
    start_time: Option<i64>,
    end_time: Option<i64>,
    limit: Option<usize>,
    start_date: Option<String>,
    end_date: Option<String>,
    agent_id: Option<String>,
    tool: Option<String>,
}

pub(super) async fn admin_list_audit(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<AuditQueryParams>,
) -> impl IntoResponse {
    if let (Some(start), Some(end)) = (params.start_time, params.end_time) {
        if start > end {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "start_time must not be greater than end_time"
                })),
            )
                .into_response();
        }
    }

    let refused = |reason: &str| {
        let body = serde_json::json!({ "error": "invalid_request", "error_description": reason });
        (StatusCode::BAD_REQUEST, Json(body)).into_response()
    };
    if params.start_date.is_some() || params.end_date.is_some() {
        return refused("use start_time and end_time, in microseconds since the Unix epoch");
    }
    let action = params.action.as_deref().filter(|s| !s.is_empty());
    let action = match action.map(str::parse::<AuditAction>).transpose() {
        Ok(action) => action,
        Err(reason) => return refused(&reason),
    };
    let agent_id = match crate::protocol::audit_log::agent_filter(params.agent_id.as_deref()) {
        Ok(agent_id) => agent_id,
        Err(reason) => return refused(&reason),
    };

    let actor = params.actor.map(|actor| {
        crate::protocol::audit_log::actor_named(&state.identity, &[&auth.realm_id], &actor)
    });
    let actor = match actor.transpose() {
        Ok(actor) => actor,
        Err(reason) => return refused(&reason),
    };

    let query = crate::audit::AuditQuery {
        realm_id: auth.realm_id.clone(),
        start_time: params.start_time.map(crate::core::Timestamp::from_micros),
        end_time: params.end_time.map(crate::core::Timestamp::from_micros),
        actor,
        action,
        limit: Some(params.limit.unwrap_or(50).min(200)),
        agent_id,
        tool: crate::protocol::audit_log::tool_filter(params.tool.as_deref()),
    };

    let result = if query.start_time.is_none() {
        crate::audit::recent(&state.audit, query).await
    } else {
        crate::audit::off_thread::query(&state.audit, query).await
    };
    match result {
        Ok(events) => (
            StatusCode::OK,
            Json(serde_json::json!({ "events": events })),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "audit query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "audit query failed"})),
            )
                .into_response()
        }
    }
}

pub(super) async fn admin_list_user_consents(
    Admin { auth, .. }: Admin<UsersAdmin>,
    State(state): State<Arc<AppState>>,
    axum::extract::Path(user_id_str): axum::extract::Path<String>,
) -> impl IntoResponse {
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let user_id = UserId::new(uuid);
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    let listed = state
        .identity
        .list_consents_by_user(&auth.realm_id, &user_id)
        .await;
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &user_id).await {
        return e.into_response();
    }
    match listed {
        Ok(entries) => {
            let body = serde_json::json!({
                "items": entries.iter().map(|e| serde_json::json!({
                    "client_id": e.record.client_id.as_uuid().to_string(),
                    "client_name": e.client_name,
                    "client_logo_url": e.client_logo_url,
                    "scopes": e.record.granted_scopes,
                    "granted_at": e.record.granted_at.as_micros(),
                    "updated_at": e.record.updated_at.as_micros(),
                })).collect::<Vec<_>>(),
            });
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_revoke_user_consent(
    Admin { auth, .. }: Admin<UsersAdmin>,
    State(state): State<Arc<AppState>>,
    axum::extract::Path((user_id_str, client_id_str)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let Ok(uuid_u) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let Ok(uuid_c) = client_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid client_id"})),
        )
            .into_response();
    };
    let user_id = UserId::new(uuid_u);
    let client_id = crate::core::ClientId::new(uuid_c);
    check_and_write(|| async {
        if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &user_id).await {
            return e.into_response();
        }
        match state
            .identity
            .revoke_consent(
                &auth.realm_id,
                &user_id,
                &client_id,
                &crate::audit::Actor::User(auth.user_id.clone()),
            )
            .await
        {
            Ok(_) => (StatusCode::NO_CONTENT, ()).into_response(),
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    })
    .await
}
#[derive(Debug, serde::Serialize)]
struct MePermissionsResponse {
    roles: Vec<String>,
    groups: Vec<String>,
    permissions: Vec<String>,
    scope: Option<String>,
}

pub(super) async fn admin_get_user_effective_permissions(
    Admin { auth, .. }: Admin<UsersAdmin>,
    State(state): State<Arc<AppState>>,
    axum::extract::Path(user_id_str): axum::extract::Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let user_id = UserId::new(uuid);

    match state.identity.get_user(&auth.realm_id, &user_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not found"})),
            )
                .into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    }

    let org_id = match params.get("org_id") {
        Some(s) => {
            let stripped = s.strip_prefix("org_").unwrap_or(s);
            match uuid::Uuid::parse_str(stripped) {
                Ok(u) => Some(crate::core::OrganizationId::new(u)),
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid org_id"})),
                    )
                        .into_response();
                }
            }
        }
        None => None,
    };
    let org_id = match state
        .identity
        .active_org_context(&auth.realm_id, &user_id, org_id)
        .await
    {
        Ok(org_id) => org_id,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let scope = params.get("scope").cloned();

    let realm = match state.identity.get_realm(&auth.realm_id).await {
        Ok(Some(realm)) => realm,
        Ok(None) => {
            return identity_error_to_response(&IdentityError::RealmNotFound).into_response()
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let resolved = match crate::protocol::permission_preview::permissions_of_a_first_party_token(
        state.rbac.as_ref(),
        &realm,
        &user_id,
        org_id.as_ref(),
        scope.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => return rbac_error_to_response(&e).into_response(),
    };

    (
        StatusCode::OK,
        Json(MePermissionsResponse {
            roles: resolved.roles,
            groups: resolved.groups,
            permissions: resolved
                .permissions
                .into_iter()
                .map(crate::rbac::Permission::into_string)
                .collect(),
            scope,
        }),
    )
        .into_response()
}
