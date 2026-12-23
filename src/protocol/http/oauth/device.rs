use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;

use crate::core::ClientId;
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    check_token_rate_limit, extract_realm_id, identity_error_to_response, proto_to_rest_json,
    resolve_realm_by_name, AppState,
};

use super::client_auth::enforce_confidential_client_auth;
use super::client_auth::{backfill_client_id, invalid_client_response};
use super::{AssertionCheck, ClientAssertion, HttpDeviceAuthorizationBody, JsonOrForm};

pub(super) async fn device_authorization(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonOrForm(mut body): JsonOrForm<HttpDeviceAuthorizationBody>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    backfill_client_id(
        &headers,
        &mut body.client_id,
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    );
    let client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return invalid_client_response(),
    };
    if let Err(resp) = check_token_rate_limit(&state, &realm_id, &client_id) {
        return resp;
    }

    if let Err(resp) = enforce_confidential_client_auth(
        &state,
        &realm_id,
        &headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::Here,
        },
    )
    .await
    {
        return resp;
    }

    let request = crate::identity::DeviceAuthorizationRequest {
        client_id,
        scope: body.scope,
        resource: body.resource,
    };

    match state.identity.device_authorize(&realm_id, &request).await {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::DeviceAuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn realm_device_authorization(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    headers: HeaderMap,
    JsonOrForm(body): JsonOrForm<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut client_id_str = body
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    backfill_client_id(
        &headers,
        &mut client_id_str,
        body.get("client_assertion_type").and_then(|v| v.as_str()),
        body.get("client_assertion").and_then(|v| v.as_str()),
    );
    let client_id = match client_id_str.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return invalid_client_response(),
    };
    if let Err(resp) = check_token_rate_limit(&state, &realm_id, &client_id) {
        return resp;
    }
    if let Err(resp) = enforce_confidential_client_auth(
        &state,
        &realm_id,
        &headers,
        &client_id_str,
        body.get("client_secret").and_then(|v| v.as_str()),
        ClientAssertion {
            assertion_type: body.get("client_assertion_type").and_then(|v| v.as_str()),
            assertion: body.get("client_assertion").and_then(|v| v.as_str()),
            check: AssertionCheck::Here,
        },
    )
    .await
    {
        return resp;
    }
    let request = crate::identity::DeviceAuthorizationRequest {
        client_id,
        scope: body
            .get("scope")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        resource: body
            .get("resource")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    };
    match state.identity.device_authorize(&realm_id, &request).await {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::DeviceAuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
