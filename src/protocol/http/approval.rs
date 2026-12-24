use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::core::{AgentId, RealmId, TokenSubject};
use crate::identity::{
    ApprovalDecider, ApprovalRequest, ApprovalRequestStatus, CallParameters, CapabilityTokenInfo,
    CreateApprovalRequestInput, IdentityError, TokenClaims, ToolCall,
};
use crate::protocol::admin_auth::{
    grants_admin_permission, realm_wide_permissions, token_client_may_administer,
};

use super::{
    auth::{
        check_admin_rate_limit, credential_unavailable_response, extract_access_token,
        extract_realm_id, rbac_error_to_response, refuse_delegated_token,
        third_party_token_forbidden,
    },
    identity_error_to_response, AppState,
};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route(
            "/v1/approval-requests",
            get(list_approval_requests).post(create_approval_request),
        )
        .route("/v1/approval-requests/{id}", get(get_approval_request))
        .route(
            "/v1/approval-requests/{id}/approve",
            post(approve_approval_request),
        )
        .route(
            "/v1/approval-requests/{id}/deny",
            post(deny_approval_request),
        )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApprovalRequestBody {
    tool: String,
    #[serde(default = "default_action")]
    action: String,
    #[serde(default)]
    parameters: CallParameters,
    context: Option<String>,
    expires_in_secs: Option<i64>,
}

fn default_action() -> String {
    "invoke".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyBody {
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveBody {
    capability_ttl_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    status: Option<String>,
    cursor: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    25
}

#[derive(Debug, Serialize)]
struct ApprovalRequestJson {
    request_id: String,
    agent_id: String,
    user_id: Option<String>,
    tool: String,
    action: String,
    parameters: CallParameters,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<String>,
    delegation_chain: Vec<String>,
    status: &'static str,
    requested_at_secs: i64,
    expires_at_secs: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_at_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    denial_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capability_token: Option<CapabilityTokenJson>,
}

#[derive(Debug, Serialize)]
struct CapabilityTokenJson {
    token: String,
    expires_in_secs: i64,
}

fn status_str(s: ApprovalRequestStatus) -> &'static str {
    match s {
        ApprovalRequestStatus::Pending => "pending",
        ApprovalRequestStatus::Approved => "approved",
        ApprovalRequestStatus::Denied => "denied",
        ApprovalRequestStatus::Expired => "expired",
    }
}

fn parse_status(s: &str) -> Option<ApprovalRequestStatus> {
    match s {
        "pending" => Some(ApprovalRequestStatus::Pending),
        "approved" => Some(ApprovalRequestStatus::Approved),
        "denied" => Some(ApprovalRequestStatus::Denied),
        "expired" => Some(ApprovalRequestStatus::Expired),
        _ => None,
    }
}

enum Caller {
    Person(ApprovalDecider),
    Agent(AgentId),
}

type Refusal = axum::response::Response;

fn token_claims(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(RealmId, Arc<TokenClaims>), Refusal> {
    let realm_id = extract_realm_id(headers).map_err(IntoResponse::into_response)?;
    let token = extract_access_token(headers).map_err(IntoResponse::into_response)?;
    let claims = state
        .identity
        .validate_token(&realm_id, &token)
        .map_err(|e| match credential_unavailable_response(&e) {
            Some(unavailable) => unavailable.into_response(),
            None => identity_error_to_response(&IdentityError::InvalidToken).into_response(),
        })?;
    if claims.token_type != "access" {
        return Err(identity_error_to_response(&IdentityError::InvalidToken).into_response());
    }
    Ok((realm_id, claims))
}

async fn caller(headers: &HeaderMap, state: &AppState) -> Result<(RealmId, Caller), Refusal> {
    let (realm_id, claims) = token_claims(headers, state)?;
    refuse_delegated_token(&claims).map_err(IntoResponse::into_response)?;
    let user_id = match TokenSubject::parse(&claims.sub) {
        Some(TokenSubject::User(id)) => id,
        Some(TokenSubject::Client(id)) => {
            state
                .identity
                .serve_token_agent(&realm_id, &claims)
                .await
                .map_err(|e| identity_error_to_response(&e).into_response())?;
            return Ok((realm_id, Caller::Agent(AgentId::new(*id.as_uuid()))));
        }
        _ => return Err(identity_error_to_response(&IdentityError::InvalidToken).into_response()),
    };
    let trusted_client = token_client_may_administer(&state.identity, &realm_id, &claims)
        .await
        .map_err(|e| identity_error_to_response(&e).into_response())?;
    if !trusted_client {
        return Err(third_party_token_forbidden().into_response());
    }
    let held = realm_wide_permissions(state.rbac.as_ref(), &realm_id, &claims)
        .map_err(|e| rbac_error_to_response(&e).into_response())?;
    let decider = if grants_admin_permission(&held, "hearth.agents.admin") {
        check_admin_rate_limit(state, &user_id).map_err(IntoResponse::into_response)?;
        ApprovalDecider::AgentAdmin(user_id)
    } else {
        ApprovalDecider::User(user_id)
    };
    Ok((realm_id, Caller::Person(decider)))
}

struct AgentCall(RealmId, Arc<TokenClaims>);

impl FromRequestParts<Arc<AppState>> for AgentCall {
    type Rejection = Refusal;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Refusal> {
        token_claims(&parts.headers, state).map(|(realm_id, claims)| Self(realm_id, claims))
    }
}

struct Person(RealmId, ApprovalDecider);

impl FromRequestParts<Arc<AppState>> for Person {
    type Rejection = Refusal;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Refusal> {
        match caller(&parts.headers, state).await? {
            (realm_id, Caller::Person(decider)) => Ok(Self(realm_id, decider)),
            (_, Caller::Agent(_)) => Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "forbidden",
                    "error_description": "only a user can use this endpoint"
                })),
            )
                .into_response()),
        }
    }
}

fn answer(result: Result<ApprovalRequest, IdentityError>) -> axum::response::Response {
    match result {
        Ok(request) => Json(to_json(&request, None)).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn create_approval_request(
    AgentCall(realm_id, claims): AgentCall,
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateApprovalRequestBody>,
) -> axum::response::Response {
    if claims.act.is_none() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "an agent asks with a token that a user delegated to it"
            })),
        )
            .into_response();
    }
    let input = CreateApprovalRequestInput {
        call: ToolCall {
            tool: body.tool,
            action: body.action,
            parameters: body.parameters,
        },
        context: body.context,
        expires_in_secs: body.expires_in_secs,
    };
    match state
        .identity
        .create_approval_request(&realm_id, &claims, &input)
        .await
    {
        Ok(request) => (StatusCode::CREATED, Json(to_json(&request, None))).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn list_approval_requests(
    Person(realm_id, decider): Person,
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListQuery>,
) -> axum::response::Response {
    let user_id = match &decider {
        ApprovalDecider::User(id) => Some(id),
        ApprovalDecider::AgentAdmin(_) => None,
    };
    let status = params.status.as_deref().and_then(parse_status);
    let limit = params.limit.clamp(1, 100);
    match state
        .identity
        .list_approval_requests(&realm_id, user_id, status, params.cursor.as_deref(), limit)
        .await
    {
        Ok(page) => {
            let items: Vec<_> = page.items.iter().map(|r| to_json(r, None)).collect();
            Json(serde_json::json!({
                "items": items,
                "next_cursor": page.next_cursor,
            }))
            .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn get_approval_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let (realm_id, caller) = match caller(&headers, &state).await {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let decider = match caller {
        Caller::Person(decider) => decider,
        Caller::Agent(agent_id) => {
            return match state
                .identity
                .get_approval_request_of_agent(&realm_id, &agent_id, &id)
                .await
            {
                Ok((request, token)) => Json(to_json(&request, token)).into_response(),
                Err(e) => identity_error_to_response(&e).into_response(),
            }
        }
    };
    let found = state.identity.get_approval_request(&realm_id, &id).await;
    answer(found.and_then(|request| match &decider {
        ApprovalDecider::User(user_id) if request.user_id.as_ref() != Some(user_id) => {
            Err(IdentityError::ApprovalRequestNotFound)
        }
        _ => Ok(request),
    }))
}

async fn approve_approval_request(
    Person(realm_id, decider): Person,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<ApproveBody>>,
) -> axum::response::Response {
    let ttl = body.and_then(|b| b.capability_ttl_secs);
    answer(
        state
            .identity
            .approve_approval_request(&realm_id, &id, &decider, ttl)
            .await,
    )
}

async fn deny_approval_request(
    Person(realm_id, decider): Person,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<DenyBody>>,
) -> axum::response::Response {
    let reason = body.and_then(|b| b.0.reason);
    answer(
        state
            .identity
            .deny_approval_request(&realm_id, &id, &decider, reason)
            .await,
    )
}

fn to_json(
    request: &ApprovalRequest,
    capability_token: Option<CapabilityTokenInfo>,
) -> ApprovalRequestJson {
    let secs = |at: crate::core::Timestamp| at.as_micros() / 1_000_000;
    ApprovalRequestJson {
        request_id: request.request_id.clone(),
        agent_id: request.agent_id.to_string(),
        user_id: request.user_id.as_ref().map(ToString::to_string),
        tool: request.tool.clone(),
        action: request.action.clone(),
        parameters: request.parameters.clone(),
        context: request.context.clone(),
        delegation_chain: request.delegation_chain.clone(),
        status: status_str(request.status),
        requested_at_secs: secs(request.requested_at),
        expires_at_secs: secs(request.expires_at),
        resolved_at_secs: request.resolved_at.map(secs),
        decided_by: request.decided_by.as_ref().map(ToString::to_string),
        denial_reason: request.denial_reason.clone(),
        capability_token: capability_token.map(|t| CapabilityTokenJson {
            token: t.token,
            expires_in_secs: t.expires_in_secs,
        }),
    }
}
