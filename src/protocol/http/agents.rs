use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::core::{AgentId, ClientId, RealmId};
use crate::identity::{
    Agent, AgentLoginRequest, AgentNotServed, AgentOwner, AgentStatus, CreateAgentRequest,
    GeneratedClientSecret, IdentityError, ListAgentsQuery, OAuthClient, UpdateAgentLoginRequest,
    UpdateAgentRequest,
};

use super::admin::deserialize_nullable_jwks;
use super::admin::gate::{Admin, AgentsAdmin};
use super::{auth::refusal_with_reason, AppState};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/.well-known/agent.json", get(agent_card))
        .route("/v1/agents", get(list_agents).post(create_agent))
        .route(
            "/v1/agents/{id}",
            get(get_agent).patch(update_agent).delete(delete_agent),
        )
        .route("/v1/agents/{id}/suspend", post(suspend_agent))
        .route("/v1/agents/{id}/reactivate", post(reactivate_agent))
        .route("/v1/agents/{id}/revoke", post(revoke_agent))
        .route("/v1/agents/{id}/login", get(get_login).patch(update_login))
        .route("/v1/agents/{id}/login/secret", post(issue_secret))
}

#[derive(Serialize)]
struct AgentResponse {
    id: String,
    realm_id: String,
    owner: AgentOwnerWire,
    display_name: String,
    description: String,
    capabilities: Vec<String>,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_served_reason: Option<AgentNotServed>,
    max_delegation_depth: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint_url: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Serialize)]
struct AgentOwnerWire {
    r#type: &'static str,
    id: String,
}

#[derive(Serialize)]
struct AgentCard {
    name: String,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    capabilities: Vec<String>,
    authentication: Vec<&'static str>,
    version: u32,
}

async fn agents_to_wire(
    state: &AppState,
    realm_id: &RealmId,
    agents: &[Agent],
) -> Result<Vec<AgentResponse>, IdentityError> {
    let reasons = state.identity.agents_not_served(realm_id, agents).await?;
    Ok(agents
        .iter()
        .zip(reasons)
        .map(|(agent, reason)| agent_to_wire(agent, reason))
        .collect())
}

async fn agent_answer(
    state: &AppState,
    realm_id: &RealmId,
    agent: Agent,
) -> axum::response::Response {
    let reason = state
        .identity
        .agents_not_served(realm_id, std::slice::from_ref(&agent))
        .await;
    match reason {
        Ok(reasons) => {
            let reason = reasons.into_iter().next().flatten();
            Json(agent_to_wire(&agent, reason)).into_response()
        }
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

fn agent_to_wire(a: &Agent, not_served_reason: Option<AgentNotServed>) -> AgentResponse {
    let (owner_type, owner_id) = match a.owner() {
        AgentOwner::User(uid) => ("user", uid.as_uuid().to_string()),
        AgentOwner::Organization(oid) => ("organization", oid.as_uuid().to_string()),
    };
    AgentResponse {
        id: a.id().to_string(),
        realm_id: a.realm_id().as_uuid().to_string(),
        owner: AgentOwnerWire {
            r#type: owner_type,
            id: owner_id,
        },
        display_name: a.display_name().to_string(),
        description: a.description().to_string(),
        capabilities: a.capabilities().to_vec(),
        status: match a.status() {
            AgentStatus::Active => "active",
            AgentStatus::Suspended => "suspended",
            AgentStatus::Revoked => "revoked",
        },
        not_served_reason,
        max_delegation_depth: a.max_delegation_depth(),
        endpoint_url: a.endpoint_url().map(str::to_string),
        created_at: a.created_at().as_micros(),
        updated_at: a.updated_at().as_micros(),
    }
}

#[derive(Deserialize)]
struct AgentCardQuery {
    agent_id: Option<String>,
}

async fn agent_card(
    Admin { realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Query(query): Query<AgentCardQuery>,
) -> impl IntoResponse {
    let Some(agent_id_str) = query.agent_id else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "agent_id query parameter required"})),
        )
            .into_response();
    };

    let Ok(agent_id) = agent_id_str.parse::<AgentId>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid agent_id format"})),
        )
            .into_response();
    };

    let identity = state.identity.clone();
    let result = identity.get_agent(&realm_id, &agent_id).await;

    match result {
        Ok(Some(agent)) => {
            let card = AgentCard {
                name: agent.display_name().to_string(),
                description: agent.description().to_string(),
                url: agent.endpoint_url().map(str::to_string),
                capabilities: agent.capabilities().to_vec(),
                authentication: vec!["oauth2"],
                version: 1,
            };
            (
                StatusCode::OK,
                Json(serde_json::to_value(card).unwrap_or_default()),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "agent not found"})),
        )
            .into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAgentBody {
    display_name: String,
    #[serde(default)]
    description: Option<String>,
    owner_type: String,
    owner_id: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default = "default_delegation_depth")]
    max_delegation_depth: u8,
    #[serde(default)]
    endpoint_url: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_jwks")]
    jwks: Option<Option<String>>,
    #[serde(default)]
    dpop_bound_access_tokens: bool,
}

#[derive(Serialize)]
struct CreatedAgentResponse {
    #[serde(flatten)]
    agent: AgentResponse,
    login: LoginResponse,
}

fn default_delegation_depth() -> u8 {
    1
}

async fn create_agent(
    Admin { auth, realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateAgentBody>,
) -> impl IntoResponse {
    let owner = match parse_owner(&body.owner_type, &body.owner_id) {
        Ok(o) => o,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": msg})),
            )
                .into_response()
        }
    };

    let request = CreateAgentRequest {
        display_name: body.display_name,
        description: body.description,
        owner,
        capabilities: body.capabilities,
        max_delegation_depth: body.max_delegation_depth,
        endpoint_url: body.endpoint_url,
    };
    let login = AgentLoginRequest {
        scopes: body.scopes,
        jwks: body.jwks.flatten(),
        dpop_bound_access_tokens: body.dpop_bound_access_tokens,
    };

    let caller = Some(auth.user_id.clone());
    let identity = state.identity.clone();
    let result = identity
        .create_agent_with_login(&realm_id, &request, &login, caller.as_ref())
        .await;

    match result {
        Ok(created) => (
            StatusCode::CREATED,
            Json(CreatedAgentResponse {
                agent: agent_to_wire(&created.agent, None),
                login: login_to_wire(&created.login, created.client_secret.as_ref()),
            }),
        )
            .into_response(),
        Err(e) => login_refusal(&e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ListAgentsParams {
    owner_type: Option<String>,
    owner_id: Option<String>,
    status: Option<String>,
    capability: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

fn parse_agent_status(s: &str) -> Option<AgentStatus> {
    match s {
        "active" => Some(AgentStatus::Active),
        "suspended" => Some(AgentStatus::Suspended),
        "revoked" => Some(AgentStatus::Revoked),
        _ => None,
    }
}

async fn list_agents(
    Admin { realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListAgentsParams>,
) -> impl IntoResponse {
    let owner = match &params.owner_id {
        Some(oid) => {
            let kind = params.owner_type.as_deref().unwrap_or("user");
            match parse_owner(kind, oid) {
                Ok(o) => Some(o),
                Err(msg) => {
                    return (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        Json(serde_json::json!({"error": msg})),
                    )
                        .into_response()
                }
            }
        }
        None => None,
    };
    let status = match &params.status {
        Some(s) => match parse_agent_status(s) {
            Some(st) => Some(st),
            None => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({
                        "error": "status must be 'active', 'suspended', or 'revoked'"
                    })),
                )
                    .into_response()
            }
        },
        None => None,
    };

    let query = ListAgentsQuery {
        owner_id: owner,
        status,
        capability: params.capability.clone(),
    };
    let cursor = params.cursor.clone();
    let limit = params.limit.unwrap_or(100);

    let identity = state.identity.clone();
    let result = identity
        .list_agents(&realm_id, &query, cursor.as_deref(), limit)
        .await;

    match result {
        Ok(page) => {
            let items = match agents_to_wire(&state, &realm_id, &page.items).await {
                Ok(items) => items,
                Err(e) => return refusal_with_reason(&e).into_response(),
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({"items": items, "next_cursor": page.next_cursor})),
            )
                .into_response()
        }
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

async fn get_agent(
    Admin { realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid agent id"})),
        )
            .into_response();
    };

    let identity = state.identity.clone();
    let result = identity.get_agent(&realm_id, &agent_id).await;

    match result {
        Ok(Some(agent)) => agent_answer(&state, &realm_id, agent).await,
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "agent not found"})),
        )
            .into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateAgentBody {
    display_name: Option<String>,
    description: Option<String>,
    capabilities: Option<Vec<String>>,
    max_delegation_depth: Option<u8>,
    endpoint_url: Option<String>,
    owner_type: Option<String>,
    owner_id: Option<String>,
}

async fn update_agent(
    Admin { auth, realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<UpdateAgentBody>,
) -> impl IntoResponse {
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid agent id"})),
        )
            .into_response();
    };

    let owner = match (&body.owner_type, &body.owner_id) {
        (None, None) => Ok(None),
        (Some(kind), Some(id)) => parse_owner(kind, id).map(Some),
        _ => Err("owner_type and owner_id go together"),
    };
    let owner = match owner {
        Ok(owner) => owner,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": msg})),
            )
                .into_response()
        }
    };

    let request = UpdateAgentRequest {
        owner,
        display_name: body.display_name,
        description: body.description,
        capabilities: body.capabilities,
        max_delegation_depth: body.max_delegation_depth,
        endpoint_url: body.endpoint_url,
    };

    let caller = Some(auth.user_id.clone());
    let identity = state.identity.clone();
    let result = identity
        .update_agent(&realm_id, &agent_id, &request, caller.as_ref())
        .await;

    match result {
        Ok(agent) => agent_answer(&state, &realm_id, agent).await,
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

async fn delete_agent(
    Admin { auth, realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid agent id"})),
        )
            .into_response();
    };

    let caller = Some(auth.user_id.clone());
    let identity = state.identity.clone();
    let result = identity
        .delete_agent(&realm_id, &agent_id, caller.as_ref())
        .await;

    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

#[derive(Clone, Copy)]
enum LifecycleTransition {
    Suspend,
    Reactivate,
    Revoke,
}

async fn agent_lifecycle_transition(
    state: &Arc<AppState>,
    admin: &Admin<AgentsAdmin>,
    id: &str,
    transition: LifecycleTransition,
) -> axum::response::Response {
    let Admin { auth, realm_id, .. } = admin;
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid agent id"})),
        )
            .into_response();
    };

    let caller = Some(auth.user_id.clone());
    let identity = &state.identity;
    let result = match transition {
        LifecycleTransition::Suspend => {
            identity
                .suspend_agent(realm_id, &agent_id, caller.as_ref())
                .await
        }
        LifecycleTransition::Reactivate => {
            identity
                .reactivate_agent(realm_id, &agent_id, caller.as_ref())
                .await
        }
        LifecycleTransition::Revoke => {
            identity
                .revoke_agent(realm_id, &agent_id, caller.as_ref())
                .await
        }
    };

    match result {
        Ok(agent) => agent_answer(state, realm_id, agent).await,
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

async fn suspend_agent(
    admin: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    agent_lifecycle_transition(&state, &admin, &id, LifecycleTransition::Suspend).await
}

async fn reactivate_agent(
    admin: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    agent_lifecycle_transition(&state, &admin, &id, LifecycleTransition::Reactivate).await
}

async fn revoke_agent(
    admin: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    agent_lifecycle_transition(&state, &admin, &id, LifecycleTransition::Revoke).await
}

#[derive(Serialize)]
struct LoginResponse {
    client_id: String,
    authentication: &'static str,
    scopes: Vec<String>,
    token_exchange_clients: Vec<ClientId>,
    dpop_bound_access_tokens: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

fn login_refusal(e: &IdentityError) -> axum::response::Response {
    let IdentityError::InvalidScope { reason } = e else {
        return refusal_with_reason(e).into_response();
    };
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"error": "invalid_scope", "error_description": reason})),
    )
        .into_response()
}

fn login_to_wire(
    login: &OAuthClient,
    client_secret: Option<&GeneratedClientSecret>,
) -> LoginResponse {
    LoginResponse {
        client_id: crate::identity::tokens::issued_client_id(login.client_id()),
        authentication: if login.is_confidential() {
            "client_secret"
        } else {
            "private_key_jwt"
        },
        scopes: login.declared_scopes().to_vec(),
        token_exchange_clients: login.token_exchange_clients().to_vec(),
        dpop_bound_access_tokens: login.dpop_bound_access_tokens(),
        client_secret: client_secret.map(|s| s.expose().to_string()),
    }
}

fn invalid_agent_id() -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"error": "invalid agent id"})),
    )
        .into_response()
}

async fn get_login(
    Admin { realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return invalid_agent_id();
    };
    let client_id = ClientId::new(*agent_id.as_uuid());
    match state.identity.get_client(&realm_id, &client_id).await {
        Ok(Some(login)) if login.is_agent() => Json(login_to_wire(&login, None)).into_response(),
        Ok(_) => refusal_with_reason(&IdentityError::ClientNotFound).into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateLoginBody {
    scopes: Option<Vec<String>>,
    token_exchange_clients: Option<Vec<ClientId>>,
    #[serde(default, deserialize_with = "deserialize_nullable_jwks")]
    jwks: Option<Option<String>>,
    dpop_bound_access_tokens: Option<bool>,
}

async fn update_login(
    Admin { auth, realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<UpdateLoginBody>,
) -> axum::response::Response {
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return invalid_agent_id();
    };
    if matches!(body.jwks, Some(None)) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "jwks cannot be null; issue a client secret to end the keys"
            })),
        )
            .into_response();
    }
    let request = UpdateAgentLoginRequest {
        scopes: body.scopes,
        token_exchange_clients: body.token_exchange_clients,
        jwks: body.jwks.flatten(),
        dpop_bound_access_tokens: body.dpop_bound_access_tokens,
    };
    match state
        .identity
        .update_agent_login(&realm_id, &agent_id, &request, Some(&auth.user_id))
        .await
    {
        Ok(login) => Json(login_to_wire(&login, None)).into_response(),
        Err(e) => login_refusal(&e),
    }
}

async fn issue_secret(
    Admin { auth, realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let Ok(agent_id) = id.parse::<AgentId>() else {
        return invalid_agent_id();
    };
    match state
        .identity
        .issue_agent_secret(&realm_id, &agent_id, Some(&auth.user_id))
        .await
    {
        Ok((login, secret)) => (
            StatusCode::CREATED,
            Json(login_to_wire(&login, Some(&secret))),
        )
            .into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

fn parse_owner(owner_type: &str, owner_id: &str) -> Result<AgentOwner, &'static str> {
    let uuid = uuid::Uuid::parse_str(owner_id).map_err(|_| "invalid owner_id: must be a UUID")?;
    match owner_type {
        "user" => Ok(AgentOwner::User(crate::core::UserId::new(uuid))),
        "organization" => Ok(AgentOwner::Organization(crate::core::OrganizationId::new(
            uuid,
        ))),
        _ => Err("owner_type must be 'user' or 'organization'"),
    }
}
