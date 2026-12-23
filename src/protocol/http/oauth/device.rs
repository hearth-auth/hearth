use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{ClientId, RealmId};
use crate::protocol::client_info::{extract_client_ip, PeerAddr};
use crate::protocol::proto::identity::v1 as pb;

use super::super::{extract_realm_id, identity_error_to_response, proto_to_rest_json, AppState};

use super::client_auth::enforce_confidential_client_auth;
use super::client_auth::{backfill_client_id, invalid_client_response, RequestBudget};
use super::cors::apply_cors_to_response;
use super::{AssertionCheck, ClientAssertion, HttpDeviceAuthorizationBody, JsonOrForm};

pub(super) async fn device_authorization(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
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
    let source = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let limiter = &state.token_rate_limiter;
    let claimed = Some(client_id.clone());
    let budget = match RequestBudget::open(&state, limiter, &realm_id, claimed, &source).await {
        Ok(budget) => budget,
        Err(resp) => return resp,
    };
    let resp = start(&state, &realm_id, &headers, client_id, body).await;
    budget.settle(resp.status());
    resp
}

async fn start(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    client_id: ClientId,
    body: HttpDeviceAuthorizationBody,
) -> Response {
    if let Err(resp) = enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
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
        client_id: client_id.clone(),
        scope: body.scope,
        resource: body.resource,
    };

    let mut resp = match state.identity.device_authorize(realm_id, &request).await {
        Ok(response) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::DeviceAuthorizationResponse::from(
                &response,
            ))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    };
    apply_cors_to_response(&mut resp, state, realm_id, &client_id, headers).await;
    resp
}
