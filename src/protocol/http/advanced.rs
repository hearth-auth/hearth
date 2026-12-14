use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{AgentId, RealmId};
use crate::identity::{
    CreateCrossRealmPolicyRequest, CreateTransactionTokenRequest, DeriveAatRequest, IdentityError,
    IssueAatRequest, RegisterSpiffeIdRequest,
};

use super::{
    auth::{extract_admin_auth, require_admin_permission},
    identity_error_to_response, AppState,
};

const PERM: &str = "hearth.agents.admin";

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, post};
    axum::Router::new()
        .route("/v1/aats", post(issue_aat))
        .route("/v1/aats/derive", post(derive_aat))
        .route("/v1/aats/validate", post(validate_aat))
        .route("/v1/aats/{jti}", delete(revoke_aat))
        .route("/v1/transaction-tokens", post(issue_transaction_token))
        .route(
            "/v1/transaction-tokens/consume",
            post(consume_transaction_token),
        )
        .route("/v1/spiffe-mappings", post(register_spiffe_mapping))
        .route(
            "/v1/spiffe-mappings/{agent_id}",
            get(get_spiffe_mapping).delete(delete_spiffe_mapping),
        )
        .route(
            "/v1/cross-realm-policies",
            get(list_cross_realm_policies).post(create_cross_realm_policy),
        )
        .route(
            "/v1/cross-realm-policies/{id}",
            get(get_cross_realm_policy).delete(delete_cross_realm_policy),
        )
}

async fn issue_aat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IssueAatRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let identity = state.identity.clone();
    match identity.issue_aat(&realm_id, &body).await {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn derive_aat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DeriveAatRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let identity = state.identity.clone();
    match identity.derive_aat(&realm_id, &body).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn validate_aat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let realm_id = auth.realm_id.clone();
    let aat = match body.get("aat").and_then(|v| v.as_str()).map(str::to_string) {
        Some(s) => s,
        None => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": "missing 'aat' field"})),
            )
                .into_response()
        }
    };
    let expected_aud = body
        .get("expected_aud")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let identity = state.identity.clone();
    match identity
        .validate_aat(&realm_id, &aat, expected_aud.as_deref())
        .await
    {
        Ok(claims) => Json(claims).into_response(),
        Err(IdentityError::AatChainBroken { .. } | IdentityError::AatExpired) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "aat_invalid"})),
        )
            .into_response(),
        Err(IdentityError::AatRevoked) => (
            StatusCode::GONE,
            Json(serde_json::json!({"error": "aat_revoked"})),
        )
            .into_response(),
        Err(IdentityError::AatAudienceMismatch) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "aat_audience_mismatch"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn revoke_aat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let identity = state.identity.clone();
    match identity.revoke_aat(&realm_id, &jti).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn issue_transaction_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateTransactionTokenRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let identity = state.identity.clone();
    match identity.issue_transaction_token(&realm_id, &body).await {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(IdentityError::TransactionTokenReplayed) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "transaction_token_replayed"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn consume_transaction_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let realm_id = auth.realm_id.clone();
    let token = match body
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    {
        Some(s) => s,
        None => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": "missing 'token' field"})),
            )
                .into_response()
        }
    };
    let identity = state.identity.clone();
    match identity.consume_transaction_token(&realm_id, &token).await {
        Ok(claims) => Json(claims).into_response(),
        Err(IdentityError::TransactionTokenReplayed) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "transaction_token_replayed"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn register_spiffe_mapping(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<RegisterSpiffeIdRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let identity = state.identity.clone();
    match identity.register_spiffe_mapping(&realm_id, &body).await {
        Ok(mapping) => (StatusCode::CREATED, Json(mapping)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn get_spiffe_mapping(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(agent_id_str): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let realm_id = auth.realm_id.clone();
    let agent_id = match agent_id_str.parse::<AgentId>() {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": "invalid agent_id"})),
            )
                .into_response()
        }
    };
    let identity = state.identity.clone();
    match identity
        .lookup_agent_by_spiffe_id(&realm_id, &agent_id.to_string())
        .await
    {
        Ok(Some(found)) => Json(serde_json::json!({"agent_id": found.to_string()})).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn delete_spiffe_mapping(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(agent_id_str): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let agent_id = match agent_id_str.parse::<AgentId>() {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": "invalid agent_id"})),
            )
                .into_response()
        }
    };
    let identity = state.identity.clone();
    match identity.delete_spiffe_mapping(&realm_id, &agent_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) fn reject_tenant_authored_system_source(
    actor_realm: &RealmId,
    source_realm: &RealmId,
) -> Result<(), Response> {
    use crate::identity::keys::is_system_realm;

    if is_system_realm(source_realm) && !is_system_realm(actor_realm) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "system_realm_source_forbidden",
                "message": "only a system-realm actor may author a cross-realm trust \
                            policy that names the reserved system realm as its source"
            })),
        )
            .into_response());
    }
    Ok(())
}

async fn create_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateCrossRealmPolicyRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    if let Err(e) = reject_tenant_authored_system_source(&realm_id, &body.source_realm_id) {
        return e;
    }
    let identity = state.identity.clone();
    match identity.create_cross_realm_policy(&realm_id, &body).await {
        Ok(policy) => (StatusCode::CREATED, Json(policy)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn list_cross_realm_policies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let realm_id = auth.realm_id.clone();
    let identity = state.identity.clone();
    match identity.list_cross_realm_policies(&realm_id).await {
        Ok(policies) => Json(serde_json::json!({"items": policies})).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn get_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let realm_id = auth.realm_id.clone();
    let identity = state.identity.clone();
    match identity.get_cross_realm_policy(&realm_id, &id).await {
        Ok(Some(policy)) => Json(policy).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn delete_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let realm_id = auth.realm_id.clone();
    if let Err(e) = require_admin_permission(&auth, PERM) {
        return e.into_response();
    }
    let identity = state.identity.clone();
    match identity.delete_cross_realm_policy(&realm_id, &id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
