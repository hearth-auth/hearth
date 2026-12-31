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
    CreateApprovalRequestInput, IdentityError, TokenClaims, ToolCall, ToolCaller,
};
use crate::protocol::admin_auth::{
    grants_admin_permission, realm_wide_permissions, token_client_may_administer,
};

use super::{
    approval_mail,
    auth::{
        check_admin_rate_limit, credential_unavailable_response, extract_access_token,
        extract_realm_id, refusal_with_reason, refuse_delegated_token, third_party_token_forbidden,
        unread_rights_response,
    },
    AppState,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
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
    App(Arc<TokenClaims>),
}

type Refusal = axum::response::Response;

fn refused_token(e: &IdentityError) -> Refusal {
    match credential_unavailable_response(e) {
        Some(unavailable) => unavailable.into_response(),
        None => refusal_with_reason(&IdentityError::InvalidToken).into_response(),
    }
}

fn access_claims(
    validated: Result<Arc<TokenClaims>, IdentityError>,
) -> Result<Arc<TokenClaims>, Refusal> {
    let claims = validated.map_err(|e| refused_token(&e))?;
    if claims.token_type != "access" {
        return Err(refused_token(&IdentityError::InvalidToken));
    }
    Ok(claims)
}

async fn caller(headers: &HeaderMap, state: &AppState) -> Result<(RealmId, Caller), Refusal> {
    let AgentCall(realm_id, claims) = AgentCall::read(headers, state).await?;
    refuse_delegated_token(&claims).map_err(IntoResponse::into_response)?;
    let trusted_client = token_client_may_administer(&state.identity, &realm_id, &claims)
        .await
        .map_err(|e| refusal_with_reason(&e).into_response())?;
    let subject = TokenSubject::parse(&claims.sub);
    if !trusted_client && matches!(subject, Some(TokenSubject::User(_))) {
        return Ok((realm_id, Caller::App(claims)));
    }
    let token = extract_access_token(headers).map_err(IntoResponse::into_response)?;
    let claims = access_claims(state.identity.validate_token(&realm_id, &token))?;
    let user_id = match subject {
        Some(TokenSubject::User(id)) => id,
        Some(TokenSubject::Client(id)) => {
            state
                .identity
                .serve_token_agent(&realm_id, &claims)
                .await
                .map_err(|e| refusal_with_reason(&e).into_response())?;
            return Ok((realm_id, Caller::Agent(AgentId::new(*id.as_uuid()))));
        }
        _ => return Err(refused_token(&IdentityError::InvalidToken)),
    };
    let held = realm_wide_permissions(state.rbac.as_ref(), &realm_id, &claims)
        .map_err(|e| unread_rights_response(&e).into_response())?;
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
        Self::read(&parts.headers, state).await
    }
}

impl AgentCall {
    async fn read(headers: &HeaderMap, state: &AppState) -> Result<Self, Refusal> {
        let realm_id = extract_realm_id(headers).map_err(IntoResponse::into_response)?;
        let token = extract_access_token(headers).map_err(IntoResponse::into_response)?;
        let validated = state
            .identity
            .validate_resource_token(&realm_id, &token)
            .await;
        Ok(Self(realm_id, access_claims(validated)?))
    }
}

struct Person(RealmId, ApprovalDecider);

impl FromRequestParts<Arc<AppState>> for Person {
    type Rejection = Refusal;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Refusal> {
        match caller(&parts.headers, state).await? {
            (realm_id, Caller::Person(decider)) => Ok(Self(realm_id, decider)),
            (_, Caller::App(_)) => Err(third_party_token_forbidden().into_response()),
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
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

fn answer_to_asker(
    result: Result<(ApprovalRequest, Option<CapabilityTokenInfo>), IdentityError>,
) -> axum::response::Response {
    match result {
        Ok((request, token)) => Json(to_json(&request, token)).into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

async fn create_approval_request(
    AgentCall(realm_id, claims): AgentCall,
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateApprovalRequestBody>,
) -> axum::response::Response {
    let of_an_own_app = match token_client_may_administer(&state.identity, &realm_id, &claims).await
    {
        Ok(own) => own,
        Err(e) => return refusal_with_reason(&e).into_response(),
    };
    let of_a_user = matches!(
        TokenSubject::parse(&claims.sub),
        Some(TokenSubject::User(_))
    );
    if claims.act.is_none() && (of_an_own_app || !of_a_user) {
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
        Ok(request) => {
            approval_mail::tell_the_user(&state, &realm_id, &request).await;
            (StatusCode::CREATED, Json(to_json(&request, None))).into_response()
        }
        Err(e) => refusal_with_reason(&e).into_response(),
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
    let status = match params.status.as_deref().map(parse_status) {
        None => None,
        Some(Some(status)) => Some(status),
        Some(None) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "status must be 'pending', 'approved', 'denied', or 'expired'"
                })),
            )
                .into_response()
        }
    };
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
        Err(e) => refusal_with_reason(&e).into_response(),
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
            let found = state
                .identity
                .get_approval_request_of_agent(&realm_id, &agent_id, &id)
                .await;
            return answer_to_asker(found);
        }
        Caller::App(claims) => {
            let found = state
                .identity
                .get_approval_request_of_app(&realm_id, &claims, &id)
                .await;
            return answer_to_asker(found);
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

pub(super) fn shown_caller(caller: Option<ToolCaller>) -> (Option<String>, Option<String>) {
    match caller {
        Some(ToolCaller::Agent(id)) => (Some(id.to_string()), None),
        Some(ToolCaller::App(id)) => (None, Some(id.as_uuid().to_string())),
        None => (None, None),
    }
}

fn to_json(
    request: &ApprovalRequest,
    capability_token: Option<CapabilityTokenInfo>,
) -> ApprovalRequestJson {
    let secs = |at: crate::core::Timestamp| at.as_micros() / 1_000_000;
    let (agent_id, client_id) = shown_caller(Some(request.asked_by()));
    ApprovalRequestJson {
        request_id: request.request_id.clone(),
        agent_id,
        client_id,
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
