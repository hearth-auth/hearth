use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::core::{AgentCredentialId, AgentId};
use crate::identity::{
    AgentCredentialKind, AgentOwner, AgentStatus, CreateAgentApiKeyRequest, CreateAgentRequest,
    ListAgentsQuery, UpdateAgentRequest,
};

use super::{
    auth::{extract_admin_auth, require_admin_permission},
    identity_error_to_response, AppState,
};

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, post};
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
        .route("/v1/agents/{id}/credentials/keys", post(create_api_key))
        .route("/v1/agents/{id}/credentials", get(list_credentials))
        .route(
            "/v1/agents/{id}/credentials/{cred_id}",
            delete(revoke_credential),
        )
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
struct CredentialResponse {
    id: String,
    agent_id: String,
    kind: &'static str,
    label: String,
    created_at: i64,
    revoked_at: Option<i64>,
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

fn agent_to_wire(a: &crate::identity::Agent) -> AgentResponse {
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
        max_delegation_depth: a.max_delegation_depth(),
        endpoint_url: a.endpoint_url().map(str::to_string),
        created_at: a.created_at().as_micros(),
        updated_at: a.updated_at().as_micros(),
    }
}

fn cred_to_wire(c: &crate::identity::AgentCredential) -> CredentialResponse {
    CredentialResponse {
        id: c.id().to_string(),
        agent_id: c.agent_id().to_string(),
        kind: match c.kind() {
            AgentCredentialKind::ApiKey => "api_key",
            AgentCredentialKind::Ed25519PublicKey => "ed25519_public_key",
            AgentCredentialKind::MtlsCert => "mtls_cert",
        },
        label: c.label().to_string(),
        created_at: c.created_at().as_micros(),
        revoked_at: c.revoked_at().map(|t| t.as_micros()),
    }
}

#[derive(Deserialize)]
struct AgentCardQuery {
    agent_id: Option<String>,
}

async fn agent_card(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AgentCardQuery>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;

    let agent_id_str = match query.agent_id {
        Some(s) => s,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "agent_id query parameter required"})),
            )
                .into_response()
        }
    };

    let agent_id = match agent_id_str.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent_id format"})),
            )
                .into_response()
        }
    };

    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || identity.get_agent(&realm_id, &agent_id))
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "agent_card spawn_blocking panicked");
            Err(crate::identity::IdentityError::Storage(Box::new(e)))
        });

    match result {
        Ok(Some(agent)) => {
            let card = AgentCard {
                name: agent.display_name().to_string(),
                description: agent.description().to_string(),
                url: agent.endpoint_url().map(str::to_string),
                capabilities: agent.capabilities().to_vec(),
                authentication: vec!["api_key"],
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
        Err(e) => identity_error_to_response(&e).into_response(),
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
}

fn default_delegation_depth() -> u8 {
    1
}

async fn create_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateAgentBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;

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

    let caller = Some(auth.user_id.clone());
    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || {
        identity.create_agent(&realm_id, &request, caller.as_ref())
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "create_agent spawn_blocking panicked");
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(agent) => (
            StatusCode::CREATED,
            Json(serde_json::to_value(agent_to_wire(&agent)).unwrap_or_default()),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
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
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<ListAgentsParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;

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

    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || {
        identity.list_agents(&realm_id, &query, cursor.as_deref(), limit)
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "list_agents spawn_blocking panicked");
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(page) => {
            let items: Vec<_> = page.items.iter().map(agent_to_wire).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({"items": items, "next_cursor": page.next_cursor})),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn get_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };

    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || identity.get_agent(&realm_id, &agent_id))
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "get_agent spawn_blocking panicked");
            Err(crate::identity::IdentityError::Storage(Box::new(e)))
        });

    match result {
        Ok(Some(agent)) => (
            StatusCode::OK,
            Json(serde_json::to_value(agent_to_wire(&agent)).unwrap_or_default()),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "agent not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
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
}

async fn update_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateAgentBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };

    let request = UpdateAgentRequest {
        display_name: body.display_name,
        description: body.description,
        capabilities: body.capabilities,
        max_delegation_depth: body.max_delegation_depth,
        endpoint_url: body.endpoint_url,
    };

    let caller = Some(auth.user_id.clone());
    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || {
        identity.update_agent(&realm_id, &agent_id, &request, caller.as_ref())
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "update_agent spawn_blocking panicked");
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(agent) => (
            StatusCode::OK,
            Json(serde_json::to_value(agent_to_wire(&agent)).unwrap_or_default()),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn delete_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };

    let caller = Some(auth.user_id.clone());
    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || {
        identity.delete_agent(&realm_id, &agent_id, caller.as_ref())
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "delete_agent spawn_blocking panicked");
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Clone, Copy)]
enum LifecycleTransition {
    Suspend,
    Reactivate,
    Revoke,
}

impl LifecycleTransition {
    fn name(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Reactivate => "reactivate",
            Self::Revoke => "revoke",
        }
    }
}

async fn agent_lifecycle_transition(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    id: &str,
    transition: LifecycleTransition,
) -> axum::response::Response {
    let auth = match extract_admin_auth(headers, state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id.clone();
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };

    let caller = Some(auth.user_id.clone());
    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || match transition {
        LifecycleTransition::Suspend => {
            identity.suspend_agent(&realm_id, &agent_id, caller.as_ref())
        }
        LifecycleTransition::Reactivate => {
            identity.reactivate_agent(&realm_id, &agent_id, caller.as_ref())
        }
        LifecycleTransition::Revoke => identity.revoke_agent(&realm_id, &agent_id, caller.as_ref()),
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(
            error = %e,
            transition = transition.name(),
            "agent lifecycle transition spawn_blocking panicked"
        );
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(agent) => (
            StatusCode::OK,
            Json(serde_json::to_value(agent_to_wire(&agent)).unwrap_or_default()),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn suspend_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    agent_lifecycle_transition(&state, &headers, &id, LifecycleTransition::Suspend).await
}

async fn reactivate_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    agent_lifecycle_transition(&state, &headers, &id, LifecycleTransition::Reactivate).await
}

async fn revoke_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    agent_lifecycle_transition(&state, &headers, &id, LifecycleTransition::Revoke).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApiKeyBody {
    label: String,
}

async fn create_api_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<CreateApiKeyBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };

    let request = CreateAgentApiKeyRequest { label: body.label };

    let caller = Some(auth.user_id.clone());
    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || {
        identity.create_agent_api_key(&realm_id, &agent_id, &request, caller.as_ref())
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "create_api_key spawn_blocking panicked");
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(resp) => {
            let body = serde_json::json!({
                "credential": cred_to_wire(&resp.credential),
                "key": resp.plaintext_key.expose_once(),
            });
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn list_credentials(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };

    let identity = Arc::clone(&state.identity);
    let result =
        tokio::task::spawn_blocking(move || identity.list_agent_credentials(&realm_id, &agent_id))
            .await
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "list_credentials spawn_blocking panicked");
                Err(crate::identity::IdentityError::Storage(Box::new(e)))
            });

    match result {
        Ok(creds) => {
            let items: Vec<_> = creds.iter().map(cred_to_wire).collect();
            (StatusCode::OK, Json(serde_json::json!({"items": items}))).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn revoke_credential(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, cred_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.agents.admin") {
        return e.into_response();
    }
    let realm_id = auth.realm_id;
    let agent_id = match id.parse::<AgentId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid agent id"})),
            )
                .into_response()
        }
    };
    let cred_id = match cred_id.parse::<AgentCredentialId>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid credential id"})),
            )
                .into_response()
        }
    };

    let caller = Some(auth.user_id.clone());
    let identity = Arc::clone(&state.identity);
    let result = tokio::task::spawn_blocking(move || {
        identity.revoke_agent_credential(&realm_id, &agent_id, &cred_id, caller.as_ref())
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "revoke_credential spawn_blocking panicked");
        Err(crate::identity::IdentityError::Storage(Box::new(e)))
    });

    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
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
