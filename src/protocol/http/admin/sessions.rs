use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::RealmId;

use super::super::{
    extract_admin_auth, identity_error_to_response, require_admin_permission,
    require_user_admin_ceiling, AdminAuth, AppState,
};
use super::common::{require_user_in_realm, scoped_realm, PaginationParams};

async fn require_session_owner_ceiling(
    state: &AppState,
    auth: &AdminAuth,
    session_id: &crate::core::SessionId,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    match state.identity.get_session(&auth.realm_id, session_id) {
        Ok(Some(session)) => {
            require_user_admin_ceiling(state, auth, &auth.realm_id, session.user_id()).await
        }
        Ok(None) => Ok(()),
        Err(e) => Err(identity_error_to_response(&e)),
    }
}

pub(super) async fn admin_sv_bump_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(session_id_str): Path<String>,
) -> Response {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let uuid = match uuid::Uuid::parse_str(&session_id_str) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid session_id"})),
            )
                .into_response()
        }
    };
    let session_id = crate::core::SessionId::new(uuid);
    if let Err(e) = require_session_owner_ceiling(&state, &auth, &session_id).await {
        return e.into_response();
    }

    let result = {
        let identity = state.identity.clone();
        let realm_id = auth.realm_id.clone();
        identity.sv_bump_session(&realm_id, &session_id).await
    };

    match result {
        Ok(new_min_sv) => Json(serde_json::json!({"new_min_sv": new_min_sv})).into_response(),
        Err(crate::identity::IdentityError::SessionVersionDisabled) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session versioning disabled for realm"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub(super) async fn admin_sv_bump_all(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
) -> Response {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.admin") {
        return e.into_response();
    }

    let uuid = match uuid::Uuid::parse_str(&realm_id_str) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm_id"})),
            )
                .into_response()
        }
    };
    let realm_id = match scoped_realm(&state, &auth, RealmId::new(uuid)).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    let result = {
        let identity = state.identity.clone();
        identity.sv_bump_all(&realm_id).await
    };

    match result {
        Ok(bumped) => Json(serde_json::json!({"bumped": bumped})).into_response(),
        Err(crate::identity::IdentityError::SessionVersionDisabled) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session versioning disabled for realm"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

pub(super) async fn admin_list_user_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id_str): Path<String>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let user_id = crate::core::UserId::new(uuid);
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    match state
        .identity
        .list_sessions_by_user(&auth.realm_id, &user_id, &params.as_page_request())
        .await
    {
        Ok(page) => {
            let items: Vec<serde_json::Value> = page
                .items
                .iter()
                .filter(|s| !s.is_revoked())
                .map(|s| {
                    serde_json::json!({
                        "id": s.id().as_uuid().to_string(),
                        "user_id": s.user_id().as_uuid().to_string(),
                        "created_at": s.created_at().as_micros(),
                        "expires_at": s.expires_at().as_micros(),
                        "last_refreshed_at": s.last_refreshed_at().as_micros(),
                        "ip_address": s.ip_address(),
                        "device_label": s.device_label(),
                    })
                })
                .collect();
            let next = page.offset + page.items.len() as u64;
            let next_cursor: Option<String> = if next < page.total {
                Some(next.to_string())
            } else {
                None
            };
            let body = serde_json::json!({
                "items": items,
                "next_cursor": next_cursor,
                "total": page.total,
            });
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_revoke_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(session_id_str): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid) = session_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid session_id"})),
        )
            .into_response();
    };
    let session_id = crate::core::SessionId::new(uuid);
    if let Err(e) = require_session_owner_ceiling(&state, &auth, &session_id).await {
        return e.into_response();
    }
    match state
        .identity
        .revoke_session(&auth.realm_id, &session_id)
        .await
    {
        Ok(()) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &crate::audit::CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::SessionRevoked,
                    resource_type: "session".to_string(),
                    resource_id: session_id.as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api"}),
                    )),
                },
            );
            (StatusCode::NO_CONTENT, ()).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

fn scoped_realm_for_recovery(
    auth: &AdminAuth,
    path_realm_id: RealmId,
) -> Result<RealmId, Response> {
    if auth.realm_id == path_realm_id || auth.realm_id.as_uuid().is_nil() {
        return Ok(path_realm_id);
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": "forbidden"})),
    )
        .into_response())
}

pub(super) fn recovery_target_realm(
    auth: &AdminAuth,
    realm_id_str: &str,
) -> Result<RealmId, Response> {
    let realm_uuid: uuid::Uuid = realm_id_str.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid realm ID"})),
        )
            .into_response()
    })?;
    scoped_realm_for_recovery(auth, RealmId::new(realm_uuid))
}
