use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sha2::{Digest, Sha256};

use crate::audit::{Actor, AuditAction, AuditContext, CreateAuditEvent};
use crate::core::RealmId;
use crate::identity::SamlKeyStep;
use crate::protocol::convert::identity::realm_page_to_proto;
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_admin_auth, identity_error_to_response, proto_to_rest_json, require_admin_permission,
    AppState,
};
use super::common::{parse_realm_id, require_realm, scoped_realm, PaginationParams};
use super::gate::{Admin, OperatorPathRealm, PathRealm, RealmAdmin};

pub(super) async fn admin_list_realms(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    if crate::identity::keys::is_system_realm(&auth.realm_id) {
        match state.identity.list_realms(&params.as_page_request()).await {
            Ok(page) => (
                StatusCode::OK,
                Json(proto_to_rest_json(&realm_page_to_proto(&page))),
            )
                .into_response(),
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    } else {
        match state.identity.get_realm(&auth.realm_id).await {
            Ok(realm) => {
                let items = realm.as_ref().map(pb::Realm::from).into_iter().collect();
                (
                    StatusCode::OK,
                    Json(proto_to_rest_json(&pb::RealmPage {
                        items,
                        next_cursor: None,
                    })),
                )
                    .into_response()
            }
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    }
}

async fn realm_route_disabled(state: &AppState, headers: &HeaderMap) -> Response {
    let auth = match extract_admin_auth(headers, state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    crate::protocol::admin_auth::realms_are_yaml_managed()
}

pub(super) async fn admin_refuse_realm_setting(_admin: Admin<RealmAdmin, PathRealm>) -> Response {
    crate::protocol::admin_auth::realms_are_yaml_managed()
}

pub(super) async fn admin_create_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    realm_route_disabled(&state, &headers).await
}

pub(super) async fn admin_get_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm ID"})),
            )
                .into_response()
        }
    };

    let realm_id = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    match state.identity.get_realm(&realm_id).await {
        Ok(Some(realm)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::Realm::from(&realm))),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_update_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(_id): Path<String>,
) -> impl IntoResponse {
    realm_route_disabled(&state, &headers).await
}

pub(super) async fn admin_delete_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm ID"})),
            )
                .into_response()
        }
    };

    let tid = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    match state.identity.get_realm(&tid).await {
        Ok(Some(_)) => match state.identity.delete_realm(&tid).await {
            Ok(()) => {
                crate::protocol::audit_log::record(
                    state.audit.as_ref(),
                    &CreateAuditEvent {
                        realm_id: crate::identity::keys::system_realm_id(),
                        actor: auth.user_id.as_uuid().to_string(),
                        action: crate::audit::AuditAction::RealmDeleted,
                        resource_type: "realm".to_string(),
                        resource_id: realm_uuid.to_string(),
                        metadata: Some(crate::audit::AuditMetadata::of(
                            &serde_json::json!({"via": "admin_api"}),
                        )),
                    },
                );
                StatusCode::NO_CONTENT.into_response()
            }
            Err(e) => identity_error_to_response(&e).into_response(),
        },
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_suspend_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    admin_set_realm_suspended(&state, &headers, &id, true).await
}

pub(super) async fn admin_unsuspend_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    admin_set_realm_suspended(&state, &headers, &id, false).await
}

async fn admin_set_realm_suspended(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    suspended: bool,
) -> Response {
    let auth = match extract_admin_auth(headers, state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if !crate::identity::keys::is_system_realm(&auth.realm_id) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "only a system-realm admin may suspend or unsuspend a realm"
            })),
        )
            .into_response();
    }
    let target = match parse_realm_id(id) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let target = match scoped_realm(state, &auth, target).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "via": "admin_api",
            "operation": if suspended { "suspend" } else { "unsuspend" },
        }))),
    };
    match state
        .identity
        .set_realm_suspended(&target, suspended, &audit_ctx)
        .await
    {
        Ok((_, realm)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::Realm::from(&realm))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

fn parse_grace_period_secs(query: Option<&str>) -> Result<u64, Response> {
    let Some(query) = query else {
        return Ok(0);
    };
    let Some(raw) = query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "grace_period_secs").then_some(value)
    }) else {
        return Ok(0);
    };
    raw.parse::<u64>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "grace_period_secs must be a non-negative integer number of seconds"
            })),
        )
            .into_response()
    })
}

pub(super) async fn admin_rotate_realm_signing_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };

    let realm_id = match scoped_realm(&state, &auth, realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    let _ = match require_realm(&state, &realm_id).await {
        Ok(r) => r,
        Err(e) => return e,
    };

    let grace_period_secs = match parse_grace_period_secs(query.as_deref()) {
        Ok(secs) => secs,
        Err(response) => return response,
    };

    match state
        .identity
        .rotate_realm_signing_key(&realm_id, grace_period_secs)
        .await
    {
        Ok(()) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &crate::audit::CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"action": "rotate_signing_key", "grace_period_secs": grace_period_secs}),
                    )),
                },
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "message": "signing key rotated",
                    "grace_period_secs": grace_period_secs
                })),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(serde::Deserialize)]
pub(super) struct ReplaceSamlKeyQuery {
    step: SamlKeyStep,
}

#[derive(serde::Serialize)]
struct SamlKeyReplaced {
    action: &'static str,
    step: SamlKeyStep,
    new_certificate_sha256: String,
}

pub(super) async fn admin_replace_saml_key(
    Admin { auth, realm_id, .. }: Admin<RealmAdmin, OperatorPathRealm>,
    State(state): State<Arc<AppState>>,
    query: Result<Query<ReplaceSamlKeyQuery>, QueryRejection>,
) -> Response {
    if let Err(e) = require_realm(&state, &realm_id).await {
        return e;
    }
    let Ok(Query(ReplaceSamlKeyQuery { step })) = query else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "step must be one of publish, switch or now"})),
        )
            .into_response();
    };
    let replaced = state
        .identity
        .replace_saml_signing_key(&realm_id, step)
        .await;
    let certificate = match replaced {
        Ok(certificate) => certificate,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let done = SamlKeyReplaced {
        action: "replace_saml_key",
        step,
        new_certificate_sha256: hex::encode(Sha256::digest(&certificate)),
    };
    crate::protocol::audit_log::record_change(
        state.audit.as_ref(),
        auth.as_admin(),
        &realm_id,
        AuditAction::RealmUpdated,
        ("realm", realm_id.as_uuid()),
        &done,
    );
    Json(done).into_response()
}
