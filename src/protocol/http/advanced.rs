use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::audit::{Actor, AuditContext};
use crate::core::{ClientId, RealmId, TokenSubject};
use crate::identity::{
    AgentAatRequest, AgentTransactionRequest, CreateCrossRealmPolicyRequest, DeriveAatRequest,
    IdentityError, IdentityFacade, TokenClaims,
};

use super::admin::gate::{Admin, AgentsAdmin, RealmAdmin};
use super::auth::{extract_access_token, extract_realm_id, refusal_with_reason, AdminAuth};
use super::{identity_error_response, identity_error_to_response, AppState};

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
        .route(
            "/v1/cross-realm-policies",
            get(list_cross_realm_policies).post(create_cross_realm_policy),
        )
        .route(
            "/v1/cross-realm-policies/{id}",
            get(get_cross_realm_policy).delete(delete_cross_realm_policy),
        )
}

enum Requester {
    Administrator(AdminAuth),
    Machine {
        token: Arc<TokenClaims>,
        for_hearth: bool,
    },
}

struct Caller {
    realm_id: RealmId,
    requester: Requester,
}

impl FromRequestParts<Arc<AppState>> for Caller {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        let realm_id = extract_realm_id(&parts.headers).map_err(IntoResponse::into_response)?;
        let raw = extract_access_token(&parts.headers).map_err(IntoResponse::into_response)?;
        let validated = state
            .identity
            .validate_resource_token(&realm_id, &raw)
            .await
            .ok()
            .filter(|token| token.token_type == "access" && is_of_a_machine(token));
        let requester = if let Some(token) = validated {
            let for_hearth = state.identity.validate_token(&realm_id, &raw).is_ok();
            Requester::Machine { token, for_hearth }
        } else {
            let admin = Admin::<AgentsAdmin>::from_request_parts(parts, state).await?;
            Requester::Administrator(admin.auth)
        };
        Ok(Self {
            realm_id,
            requester,
        })
    }
}

fn is_of_a_machine(token: &TokenClaims) -> bool {
    token.act.is_some()
        || matches!(
            TokenSubject::parse(&token.sub),
            Some(TokenSubject::Client(_))
        )
}

impl Requester {
    fn identity(&self, state: &AppState) -> IdentityFacade {
        let token = match self {
            Self::Administrator(auth) => return auth.identity(state),
            Self::Machine { token, .. } => token,
        };
        let acting = token.act.as_ref().map_or(&token.sub, |act| &act.sub);
        let actor = match TokenSubject::parse(acting) {
            Some(TokenSubject::Client(id)) => Actor::Client(id),
            Some(TokenSubject::Agent(id)) => Actor::Client(ClientId::new(*id.as_uuid())),
            Some(TokenSubject::User(id)) => Actor::Client(ClientId::new(*id.as_uuid())),
            None => Actor::Anonymous,
        };
        state.identity.acting_as(AuditContext {
            actor,
            metadata: None,
        })
    }

    fn own_token(&self) -> Result<Option<&Arc<TokenClaims>>, Response> {
        let Self::Machine { token, for_hearth } = self else {
            return Ok(None);
        };
        if token.act.is_some() || !for_hearth {
            return Err(forbidden(
                "use the agent's or the service's own token, issued for Hearth",
            ));
        }
        Ok(Some(token))
    }

    async fn with_own_token(
        &self,
        state: &AppState,
        realm_id: &RealmId,
    ) -> Result<Option<Arc<TokenClaims>>, Response> {
        let Some(token) = self.own_token()? else {
            return Ok(None);
        };
        state
            .identity
            .serve_token_agent(realm_id, token)
            .await
            .map_err(|e| refused(&e))?;
        Ok(Some(Arc::clone(token)))
    }
}

fn refused(e: &IdentityError) -> Response {
    match e {
        IdentityError::InvalidInput { .. } => refusal_with_reason(e).into_response(),
        _ => identity_error_response(e),
    }
}

fn forbidden(description: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": "forbidden", "error_description": description})),
    )
        .into_response()
}

fn missing_field(name: &str) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(serde_json::json!({"error": format!("missing '{name}' field")})),
    )
        .into_response()
}

async fn issue_aat(
    Caller {
        realm_id,
        requester,
    }: Caller,
    State(state): State<Arc<AppState>>,
    Json(body): Json<AgentAatRequest>,
) -> Response {
    let identity = requester.identity(&state);
    let issued = match &requester {
        Requester::Machine { token, .. } => identity.issue_agent_aat(&realm_id, token, &body).await,
        Requester::Administrator(_) => {
            let Some(agent_id) = body.agent_id.clone() else {
                return missing_field("agent_id");
            };
            let request = body.for_agent(agent_id);
            identity.issue_aat(&realm_id, &request).await
        }
    };
    match issued {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(e) => refused(&e),
    }
}

async fn derive_aat(
    Caller {
        realm_id,
        requester,
    }: Caller,
    State(state): State<Arc<AppState>>,
    Json(body): Json<DeriveAatRequest>,
) -> Response {
    let identity = requester.identity(&state);
    let derived = match requester.with_own_token(&state, &realm_id).await {
        Err(refusal) => return refusal,
        Ok(Some(token)) => {
            identity
                .derive_aat_for_agent(&realm_id, &token, &body)
                .await
        }
        Ok(None) => identity.derive_aat(&realm_id, &body).await,
    };
    match derived {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => refused(&e),
    }
}

async fn validate_aat(
    Caller {
        realm_id,
        requester,
    }: Caller,
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let own = match requester.own_token() {
        Ok(own) => own,
        Err(refusal) => return refusal,
    };
    let Some(aat) = body.get("aat").and_then(|v| v.as_str()).map(str::to_string) else {
        return missing_field("aat");
    };
    let expected_aud = body
        .get("expected_aud")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let (identity, aud) = (state.identity.clone(), expected_aud.as_deref());
    let checked = match own {
        Some(token) => {
            identity
                .validate_aat_with_token(&realm_id, token, &aat, aud)
                .await
        }
        None => identity.validate_aat(&realm_id, &aat, aud).await,
    };
    match checked {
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
        Err(e) => refused(&e),
    }
}

async fn revoke_aat(
    Caller {
        realm_id,
        requester,
    }: Caller,
    State(state): State<Arc<AppState>>,
    Path(jti): Path<String>,
) -> Response {
    let identity = requester.identity(&state);
    let revoked = match requester.with_own_token(&state, &realm_id).await {
        Err(refusal) => return refusal,
        Ok(Some(token)) => identity.revoke_own_aat(&realm_id, &token, &jti).await,
        Ok(None) => identity.revoke_aat(&realm_id, &jti).await.map(|()| true),
    };
    match revoked {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => refused(&e),
    }
}

async fn issue_transaction_token(
    Caller {
        realm_id,
        requester,
    }: Caller,
    State(state): State<Arc<AppState>>,
    Json(body): Json<AgentTransactionRequest>,
) -> Response {
    let identity = requester.identity(&state);
    let issued = match &requester {
        Requester::Machine {
            for_hearth: false, ..
        } => return forbidden("a transaction token needs a token issued for Hearth"),
        Requester::Machine { token, .. } => {
            identity
                .issue_agent_transaction_token(&realm_id, token, &body)
                .await
        }
        Requester::Administrator(_) => {
            let Some(agent_id) = body.requesting_agent_id.clone() else {
                return missing_field("requesting_agent_id");
            };
            let request = body.from_agent(agent_id);
            identity.issue_transaction_token(&realm_id, &request).await
        }
    };
    match issued {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(IdentityError::TransactionTokenReplayed) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "transaction_token_replayed"})),
        )
            .into_response(),
        Err(e) => refused(&e),
    }
}

async fn consume_transaction_token(
    Caller {
        realm_id,
        requester,
    }: Caller,
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let Some(transaction) = body
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return missing_field("token");
    };
    let identity = requester.identity(&state);
    let consumed = match &requester {
        Requester::Machine {
            token,
            for_hearth: true,
        } if token.act.is_none() => {
            identity
                .consume_own_transaction_token(&realm_id, token, &transaction)
                .await
        }
        Requester::Machine { .. } => {
            return forbidden("the target agent consumes a transaction token with its own token")
        }
        Requester::Administrator(_) => {
            identity
                .consume_transaction_token(&realm_id, &transaction)
                .await
        }
    };
    match consumed {
        Ok(claims) => Json(claims).into_response(),
        Err(IdentityError::TransactionTokenReplayed) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "transaction_token_replayed"})),
        )
            .into_response(),
        Err(IdentityError::AatAudienceMismatch) => {
            forbidden("this transaction token is for another agent")
        }
        Err(e) => refused(&e),
    }
}

async fn create_cross_realm_policy(
    Admin { auth, realm_id, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateCrossRealmPolicyRequest>,
) -> impl IntoResponse {
    let identity = auth.identity(&state);
    match identity.create_cross_realm_policy(&realm_id, &body).await {
        Ok(policy) => (StatusCode::CREATED, Json(policy)).into_response(),
        Err(e) => refusal_with_reason(&e).into_response(),
    }
}

async fn list_cross_realm_policies(
    Admin { realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let identity = state.identity.clone();
    match identity.list_cross_realm_policies(&realm_id).await {
        Ok(policies) => Json(serde_json::json!({"items": policies})).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn get_cross_realm_policy(
    Admin { realm_id, .. }: Admin<AgentsAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let identity = state.identity.clone();
    match identity.get_cross_realm_policy(&realm_id, &id).await {
        Ok(Some(policy)) => Json(policy).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn delete_cross_realm_policy(
    Admin { auth, realm_id, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let identity = auth.identity(&state);
    match identity.delete_cross_realm_policy(&realm_id, &id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
