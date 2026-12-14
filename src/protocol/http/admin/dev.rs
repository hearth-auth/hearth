use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::core::{FormSecret, UserId};

#[cfg(feature = "dev-endpoints")]
use super::super::extract_realm_id;
use super::super::{identity_error_to_response, AppState};

#[cfg(feature = "dev-endpoints")]
pub(in crate::protocol::http) async fn dev_probe_user(
    State(state): State<Arc<AppState>>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let realm_str = match params.get("realm_id") {
        Some(s) => s,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing realm_id"})),
            )
                .into_response()
        }
    };
    let email = match params.get("email") {
        Some(s) => s,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing email"})),
            )
                .into_response()
        }
    };
    let realm_uuid = match realm_str.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm_id"})),
            )
                .into_response()
        }
    };
    let realm_id = crate::core::RealmId::new(realm_uuid);
    let result = state.identity.get_user_by_email(&realm_id, email);
    let user_id = result.ok().flatten().map(|u| u.id().as_uuid().to_string());
    (
        StatusCode::OK,
        Json(serde_json::json!({"ok": true, "user_id": user_id})),
    )
        .into_response()
}

#[cfg(feature = "dev-endpoints")]
pub(in crate::protocol::http) async fn dev_seed_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DevSeedSessionRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let user_uuid = match body.user_id.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
    };
    let user_id = UserId::new(user_uuid);
    match state
        .identity
        .create_session(
            &realm_id,
            &user_id,
            &dev_session_context(crate::identity::MfaProof::Proved),
        )
        .await
    {
        Ok(session) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"session_id": session.id().as_uuid().to_string()})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "dev-endpoints")]
#[serde(deny_unknown_fields)]
pub(in crate::protocol::http) struct DevSeedSessionRequest {
    user_id: String,
}

#[cfg(feature = "dev-endpoints")]
pub(in crate::protocol::http) async fn dev_seed_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DevSeedTokenRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let user_uuid = match body.user_id.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
    };
    let user_id = UserId::new(user_uuid);
    let session = match state
        .identity
        .create_session(
            &realm_id,
            &user_id,
            &dev_session_context(crate::identity::MfaProof::Proved),
        )
        .await
    {
        Ok(s) => s,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    match state
        .identity
        .issue_tokens(&realm_id, &user_id, session.id())
        .await
    {
        Ok(tokens) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"access_token": tokens.access_token()})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "dev-endpoints")]
#[serde(deny_unknown_fields)]
pub(in crate::protocol::http) struct DevSeedTokenRequest {
    user_id: String,
}

#[cfg(feature = "dev-endpoints")]
pub(in crate::protocol::http) async fn dev_seed_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DevSeedPasswordRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let user_uuid = match body.user_id.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
    };
    let user_id = UserId::new(user_uuid);
    let password = crate::identity::CleartextPassword::new(body.password.as_bytes().to_vec());
    match state
        .identity
        .set_password(&realm_id, &user_id, password)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "dev-endpoints")]
#[serde(deny_unknown_fields)]
pub(in crate::protocol::http) struct DevSeedPasswordRequest {
    user_id: String,
    password: FormSecret,
}

#[cfg(feature = "dev-endpoints")]
pub(super) async fn dev_seed_system_admin(state: &AppState) -> Option<(String, String)> {
    crate::protocol::dev_accounts::seed_system_admin(
        &state.identity,
        state.rbac.as_ref(),
        state.clock.now(),
    )
    .await
}

#[cfg(feature = "dev-endpoints")]
pub(super) fn dev_session_context(
    proof: crate::identity::MfaProof,
) -> crate::identity::SessionContext {
    crate::identity::SessionContext {
        mfa_proof: proof,
        ..Default::default()
    }
}

#[cfg(feature = "dev-endpoints")]
pub(super) async fn dev_system_admin_token(
    state: &AppState,
    proof: crate::identity::MfaProof,
) -> Option<String> {
    let sys = crate::identity::keys::system_realm_id();
    let admin = match state.identity.get_user_by_email(&sys, "admin@hearth.test") {
        Ok(Some(u)) => u,
        Ok(None) => {
            tracing::warn!("dev bootstrap: system admin missing; cannot mint system token");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "dev bootstrap: system admin lookup failed");
            return None;
        }
    };
    let session = match state
        .identity
        .create_session(&sys, admin.id(), &dev_session_context(proof))
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "dev bootstrap: system admin session creation failed");
            return None;
        }
    };
    match state
        .identity
        .issue_tokens(&sys, admin.id(), session.id())
        .await
    {
        Ok(tokens) => Some(tokens.access_token().to_string()),
        Err(e) => {
            tracing::warn!(error = %e, "dev bootstrap: system admin token issuance failed");
            None
        }
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    #[cfg(feature = "dev-endpoints")]
    #[test]
    fn dev_seed_password_is_zeroized() {
        let body: DevSeedPasswordRequest =
            serde_json::from_str(r#"{"user_id":"u","password":"CANARY-pw"}"#).expect("json parses");
        assert_zeroize_on_drop(&body.password);
        assert_eq!(body.password.expose(), "CANARY-pw");
    }
}
