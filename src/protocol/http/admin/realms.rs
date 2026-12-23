use std::sync::Arc;

use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{Actor, AuditContext, CreateAuditEvent};
use crate::core::RealmId;
use crate::protocol::convert::identity::realm_page_to_proto;
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_admin_auth, identity_error_to_response, proto_to_rest_json, require_admin_permission,
    AppState,
};
use super::common::{parse_realm_id, require_realm, scoped_realm, PaginationParams};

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
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(serde_json::json!({
            "error": "method_not_allowed",
            "message": crate::protocol::admin_auth::REALMS_ARE_YAML_MANAGED
        })),
    )
        .into_response()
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

pub(super) async fn admin_patch_realm_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    use crate::identity::UpdateRealmRequest;

    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match realm_id_str.parse() {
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
        Err(resp) => return resp,
    };

    if let Err(resp) = reject_unknown_realm_config_keys(&body) {
        return resp;
    }
    let actions = match parse_default_required_actions(&body) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let realm = match state.identity.get_realm(&realm_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm not found"})),
            )
                .into_response()
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let mut config = realm.config().clone();
    if let Some(actions) = actions {
        config.default_required_actions = actions;
    }

    if let Err(resp) = apply_mfa_methods(&body, &mut config) {
        return resp;
    }
    if let Some(v) = body["email_otp_expiry_seconds"].as_u64() {
        config.email_otp_expiry_seconds = Some(v);
    }
    if let Some(v) = body["email_otp_max_attempts"].as_u64() {
        config.email_otp_max_attempts = Some(u32::try_from(v).unwrap_or(u32::MAX));
    }
    match body.get("client_id_metadata_documents") {
        None => {}
        Some(serde_json::Value::Bool(enabled)) => config.client_id_metadata_documents = *enabled,
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "client_id_metadata_documents must be a boolean"
                })),
            )
                .into_response();
        }
    }
    if let Err(resp) = apply_dcr_policy(&body, &mut config) {
        return resp;
    }

    match state
        .identity
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(config),
                ..Default::default()
            },
        )
        .await
    {
        Ok(updated) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::Realm::from(&updated))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

fn reject_unknown_realm_config_keys(body: &serde_json::Value) -> Result<(), Response> {
    const KNOWN_KEYS: &[&str] = &[
        "default_required_actions",
        "mfa_methods",
        "email_otp_expiry_seconds",
        "email_otp_max_attempts",
        "dcr_policy",
        "client_id_metadata_documents",
    ];
    if let Some(obj) = body.as_object() {
        if let Some(unknown) = obj.keys().find(|k| !KNOWN_KEYS.contains(&k.as_str())) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!(
                        "unknown field `{unknown}`; expected one of: {}",
                        KNOWN_KEYS.join(", ")
                    )
                })),
            )
                .into_response());
        }
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "body must be a JSON object"})),
        )
            .into_response());
    }
    Ok(())
}

fn parse_default_required_actions(
    body: &serde_json::Value,
) -> Result<Option<Vec<crate::identity::RequiredAction>>, Response> {
    use crate::identity::RequiredAction;

    let action_strs: Option<Vec<serde_json::Value>> = match body.get("default_required_actions") {
        None => None,
        Some(serde_json::Value::Array(a)) => Some(a.clone()),
        Some(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "default_required_actions must be an array of action-type strings"
                })),
            )
                .into_response());
        }
    };

    let mut actions: Option<Vec<RequiredAction>> = None;
    if let Some(strs) = action_strs {
        let mut parsed = Vec::with_capacity(strs.len());
        for v in strs {
            if let Ok(a) = serde_json::from_value::<RequiredAction>(v.clone()) {
                parsed.push(a);
            } else {
                let s = v.as_str().unwrap_or("(non-string)");
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": format!("unknown action type: {s}")})),
                )
                    .into_response());
            }
        }
        actions = Some(parsed);
    }
    Ok(actions)
}

fn apply_mfa_methods(
    body: &serde_json::Value,
    config: &mut crate::identity::RealmConfig,
) -> Result<(), Response> {
    match body.get("mfa_methods") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(methods)) => {
            let mut strs: Vec<String> = Vec::with_capacity(methods.len());
            for v in methods {
                let Some(s) = v.as_str() else {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "mfa_methods must be an array of strings"
                        })),
                    )
                        .into_response());
                };
                strs.push(s.to_string());
            }
            if let Err(reason) = crate::config::check_mfa_methods(&strs) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": reason })),
                )
                    .into_response());
            }
            config.mfa_methods = if strs.is_empty() { None } else { Some(strs) };
        }
        Some(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "mfa_methods must be an array of strings"})),
            )
                .into_response());
        }
    }
    Ok(())
}

fn apply_dcr_policy(
    body: &serde_json::Value,
    config: &mut crate::identity::RealmConfig,
) -> Result<(), Response> {
    if let Some(v) = body.get("dcr_policy") {
        use crate::identity::DcrPolicy;
        if v.is_null() {
            config.dcr_policy = None;
        } else if let Some(s) = v.as_str() {
            match s {
                "disabled" => config.dcr_policy = Some(DcrPolicy::Disabled),
                "open" => config.dcr_policy = Some(DcrPolicy::Open),
                "authenticated" => config.dcr_policy = Some(DcrPolicy::Authenticated),
                other => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": format!("unknown dcr_policy value {other:?}; expected \"disabled\", \"open\", \"authenticated\", or null")
                        })),
                    )
                        .into_response());
                }
            }
        } else {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "dcr_policy must be a string or null"
                })),
            )
                .into_response());
        }
    }
    Ok(())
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
