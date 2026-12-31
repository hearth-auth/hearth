use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::audit::{Actor, AuditContext, AuditMetadata};
use crate::core::{RealmId, UserId};
use crate::identity::{Realm, RealmStatus};
use crate::protocol::admin_auth::{grants_admin_permission, RateLimitOutcome};
use crate::protocol::http::{check_admin_dpop, extract_admin_auth, token_refusal, AppState};
use crate::protocol::scim::error::ScimError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimResource {
    Users,
    Groups,
}

impl ScimResource {
    #[must_use]
    pub const fn required_admin_permission(self) -> &'static str {
        match self {
            Self::Users => "hearth.users.admin",
            Self::Groups => "hearth.realm.admin",
        }
    }
}

#[derive(serde::Serialize)]
struct Via {
    via: &'static str,
}

#[derive(Debug, Clone)]
pub struct ScimAuth {
    pub realm_id: RealmId,
    pub actor: Actor,
    pub actor_permissions: Vec<String>,
    pub provisioning_token: bool,
}

impl ScimAuth {
    pub(super) fn user(&self) -> Option<UserId> {
        match &self.actor {
            Actor::User(user) => Some(user.clone()),
            _ => None,
        }
    }

    pub(super) fn audit_context(&self) -> AuditContext {
        AuditContext {
            actor: self.actor.clone(),
            metadata: Some(AuditMetadata::of(&Via { via: "scim" })),
        }
    }
}

pub(crate) async fn enforce_dpop(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let (parts, body) = req.into_parts();
    let Err((status, answer)) = check_admin_dpop(&state, &parts).await else {
        return next.run(Request::from_parts(parts, body)).await;
    };
    let detail = ["error_description", "error"]
        .iter()
        .find_map(|key| answer.0.get(key).and_then(serde_json::Value::as_str))
        .unwrap_or("authentication failed");
    let mut refusal = ScimError::new(status, detail).into_response();
    let challenge = token_refusal(&parts.headers, (status, answer))
        .headers_mut()
        .remove(header::WWW_AUTHENTICATE);
    if let Some(challenge) = challenge {
        refusal
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    refusal
}

pub async fn authenticate(
    headers: &HeaderMap,
    state: &AppState,
    resource: ScimResource,
) -> Result<ScimAuth, ScimError> {
    let realm_id = extract_realm_id(headers)?;
    let realm = active_realm(state, &realm_id).await?;

    if let Some(expected_hash) = realm.config().scim_bearer_token_hash.as_deref() {
        let token = extract_bearer_token(headers)?;
        if !scim_token_matches(expected_hash, &token) {
            return Err(ScimError::unauthorized("invalid bearer token"));
        }
        check_scim_rate_limit(state, &realm_id)?;
        Ok(ScimAuth {
            actor: Actor::ProvisioningToken(realm_id.clone()),
            realm_id,
            actor_permissions: Vec::new(),
            provisioning_token: true,
        })
    } else {
        let admin = admin_jwt(headers, state).await?;
        check_scim_rate_limit(state, &realm_id)?;
        let required = resource.required_admin_permission();
        if !grants_admin_permission(&admin.permissions, required) {
            return Err(ScimError::forbidden(format!(
                "{required} or hearth.admin permission required"
            )));
        }
        Ok(ScimAuth {
            actor: Actor::User(admin.user_id.clone()),
            realm_id,
            actor_permissions: admin.permissions,
            provisioning_token: false,
        })
    }
}

#[derive(Debug)]
pub struct UsersCaller(pub ScimAuth);

#[derive(Debug)]
pub struct GroupsCaller(pub ScimAuth);

impl FromRequestParts<Arc<AppState>> for UsersCaller {
    type Rejection = ScimError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ScimError> {
        authenticate(&parts.headers, state, ScimResource::Users)
            .await
            .map(Self)
    }
}

impl FromRequestParts<Arc<AppState>> for GroupsCaller {
    type Rejection = ScimError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ScimError> {
        authenticate(&parts.headers, state, ScimResource::Groups)
            .await
            .map(Self)
    }
}

pub async fn authenticate_discovery(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(), ScimError> {
    let realm_id = extract_realm_id(headers)?;
    let realm = active_realm(state, &realm_id).await?;

    if let Some(expected_hash) = realm.config().scim_bearer_token_hash.as_deref() {
        let token = extract_bearer_token(headers)?;
        if scim_token_matches(expected_hash, &token) {
            return check_scim_rate_limit(state, &realm_id);
        }
    }
    admin_jwt(headers, state).await.map(|_| ())
}

async fn active_realm(state: &AppState, realm_id: &RealmId) -> Result<Realm, ScimError> {
    let realm = state
        .identity
        .get_realm(realm_id)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "SCIM auth realm lookup failed");
            ScimError::internal()
        })?
        .ok_or_else(|| ScimError::forbidden("realm unavailable"))?;

    if realm.status() != RealmStatus::Active {
        return Err(ScimError::forbidden("realm unavailable"));
    }
    Ok(realm)
}

fn scim_token_matches(expected_hash: &str, token: &str) -> bool {
    let incoming_hash = sha256_hex(token);
    expected_hash
        .as_bytes()
        .ct_eq(incoming_hash.as_bytes())
        .into()
}

async fn admin_jwt(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<crate::protocol::http::AdminAuth, ScimError> {
    extract_admin_auth(headers, state)
        .await
        .map_err(|(status, body)| {
            let detail = body
                .0
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("authentication failed")
                .to_string();
            ScimError::new(status, detail)
        })
}

fn extract_realm_id(headers: &HeaderMap) -> Result<RealmId, ScimError> {
    let header_value = headers
        .get("x-realm-id")
        .ok_or_else(|| ScimError::bad_request("invalidValue", "missing X-Realm-ID header"))?
        .to_str()
        .map_err(|_| ScimError::bad_request("invalidValue", "invalid X-Realm-ID header"))?;

    let uuid: uuid::Uuid = header_value
        .parse()
        .map_err(|_| ScimError::bad_request("invalidValue", "X-Realm-ID must be a valid UUID"))?;

    Ok(RealmId::new(uuid))
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<String, ScimError> {
    let auth_header = headers
        .get("authorization")
        .ok_or_else(|| ScimError::unauthorized("missing authorization header"))?
        .to_str()
        .map_err(|_| ScimError::unauthorized("invalid authorization header"))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| ScimError::unauthorized("invalid authorization scheme"))?;

    Ok(token.to_string())
}

fn check_scim_rate_limit(state: &AppState, realm_id: &RealmId) -> Result<(), ScimError> {
    let now = state.clock.now().as_micros();

    let synthetic_actor = UserId::new(*realm_id.as_uuid());
    match state.admin_rate_limiter.check(&synthetic_actor, now) {
        RateLimitOutcome::Allowed => Ok(()),
        RateLimitOutcome::Exceeded => Err(ScimError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        )),
    }
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    hex::encode(digest)
}
