use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;

use crate::protocol::client_info::PeerAddr;

use super::super::{
    extract_realm_id, identity_error_to_response, resolve_realm_by_name,
    validate_resource_token_with_dpop, AppState,
};

use super::client_auth::{
    check_claimed_client_rate_limit, verify_introspection_client, verify_revocation_client,
    ClientBudget,
};
use super::cors::apply_cors_to_response;
use super::{HttpIntrospectionBody, HttpRevocationBody, JsonOrForm};

pub(super) async fn token_revocation(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpRevocationBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_revocation_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenRevocationRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        revoking_client_id: Some(client_id.clone()),
    };

    let mut resp = match state.identity.revoke_token(&realm_id, &request).await {
        Ok(()) => {
            crate::metrics::metrics().active_sessions.dec();
            StatusCode::OK.into_response()
        }
        Err(crate::identity::IdentityError::InvalidToken) => StatusCode::OK.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

pub(super) async fn token_introspection(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpIntrospectionBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_introspection_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenIntrospectionRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        introspecting_client_id: Some(client_id.clone()),
    };

    let mut resp = match state.identity.introspect_token(&realm_id, &request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

pub(super) async fn oauth_decide_permission(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let token = match headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        Some(t) => t.to_string(),
        None => {
            return (StatusCode::OK, Json(serde_json::json!({"allowed": false}))).into_response()
        }
    };

    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    match validate_resource_token_with_dpop(
        &headers,
        &state,
        &realm_id,
        &token,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(_) => {}
        Err(unavailable) if unavailable.0 == StatusCode::SERVICE_UNAVAILABLE => {
            return unavailable.into_response();
        }
        Err(_) => {
            return (StatusCode::OK, Json(serde_json::json!({"allowed": false}))).into_response();
        }
    }

    let permission = match body.get("permission").and_then(|v| v.as_str()) {
        Some(p) => p.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "permission field required"})),
            )
                .into_response()
        }
    };

    let organization_id = body
        .get("organization_id")
        .and_then(|v| v.as_str())
        .map(String::from);
    let resource = body
        .get("resource")
        .and_then(|v| v.as_str())
        .map(String::from);

    let request = crate::identity::oidc::DecidePermissionRequest {
        token,
        permission,
        organization_id,
        resource,
    };

    match state
        .identity
        .decide_token_permission(&realm_id, &request)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn realm_token_revocation(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpRevocationBody>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_revocation_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenRevocationRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        revoking_client_id: Some(client_id.clone()),
    };
    let mut resp = match state.identity.revoke_token(&realm_id, &request).await {
        Ok(()) => {
            crate::metrics::metrics().active_sessions.dec();
            StatusCode::OK.into_response()
        }
        Err(crate::identity::IdentityError::InvalidToken) => StatusCode::OK.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}

pub(super) async fn realm_token_introspection(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<HttpIntrospectionBody>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    if let Err(resp) = check_claimed_client_rate_limit(
        &state,
        &realm_id,
        &headers,
        body.client_id.as_deref(),
        peer_addr,
        ClientBudget::Token,
    ) {
        return resp;
    }
    let client_id = match verify_introspection_client(&state, &realm_id, &headers, &body).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let request = crate::identity::TokenIntrospectionRequest {
        token: body.token.expose().to_string(),
        token_type_hint: body.token_type_hint,
        introspecting_client_id: Some(client_id.clone()),
    };
    let mut resp = match state.identity.introspect_token(&realm_id, &request).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    resp
}
