use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{AgentId, ClientId, RealmId, Timestamp, TokenSubject, UserId};
use crate::identity::credentials;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{ApplicationStatus, GeneratedClientSecret, OAuthClient};
use crate::identity::prelude::*;
use crate::identity::tokens::TokenClaims;
use crate::identity::types::{Agent, AgentLoginRequest, AgentStatus, UpdateAgentLoginRequest};
use crate::identity::{validation, ClientTrustLevel};

use super::{audit_metadata, EmbeddedIdentityEngine};

const LOGIN_GRANTS: [&str; 2] = [
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

const MAX_LOGIN_SCOPES: usize = 100;

type Row = (Vec<u8>, Vec<u8>);

fn encode_row<T: serde::Serialize>(key: Vec<u8>, value: &T) -> Result<Row, IdentityError> {
    let bytes = serde_json::to_vec(value).map_err(|e| IdentityError::Serialization {
        reason: e.to_string(),
    })?;
    Ok((key, bytes))
}

pub(super) fn encode_agent_row(agent: &Agent) -> Result<Row, IdentityError> {
    encode_row(keys::encode_agent_id(agent.id()), agent)
}

pub(super) fn encode_login_row(login: &OAuthClient) -> Result<Row, IdentityError> {
    encode_row(keys::encode_oauth_client(login.client_id()), login)
}

pub(super) fn login_id(agent_id: &AgentId) -> ClientId {
    ClientId::new(*agent_id.as_uuid())
}

pub(super) fn login_status(status: AgentStatus) -> ApplicationStatus {
    match status {
        AgentStatus::Active => ApplicationStatus::Active,
        AgentStatus::Suspended | AgentStatus::Revoked => ApplicationStatus::Archived,
    }
}

fn checked_scopes(scopes: &[String]) -> Result<Vec<String>, IdentityError> {
    if scopes.len() > MAX_LOGIN_SCOPES {
        return Err(IdentityError::InvalidInput {
            reason: format!("an agent may have at most {MAX_LOGIN_SCOPES} scopes"),
        });
    }
    for scope in scopes {
        if scope.is_empty() || scope.contains(char::is_whitespace) {
            return Err(IdentityError::InvalidInput {
                reason: "each scope must be one word".to_string(),
            });
        }
        validation::validate_scope_tokens(scope)?;
    }
    Ok(scopes.to_vec())
}

fn set_new_secret(login: &mut OAuthClient) -> GeneratedClientSecret {
    let secret = GeneratedClientSecret::generate();
    login.set_client_secret_hash(credentials::hash_generated_client_secret(&secret));
    login.set_jwks(None);
    secret
}

fn set_login_keys(login: &mut OAuthClient, jwks: &str) -> Result<(), IdentityError> {
    EmbeddedIdentityEngine::check_client_jwks(jwks)?;
    login.clear_client_secret();
    login.set_jwks(Some(jwks.to_string()));
    Ok(())
}

pub(super) fn new_agent_login(
    agent: &Agent,
    request: &AgentLoginRequest,
    now: Timestamp,
) -> Result<(OAuthClient, Option<GeneratedClientSecret>), IdentityError> {
    let mut login = OAuthClient::new(
        login_id(agent.id()),
        agent.display_name().to_string(),
        Vec::new(),
        now,
    );
    login.set_slug(agent.display_name().to_lowercase().replace(' ', "-"));
    login.set_agent(true);
    login.set_grant_types(LOGIN_GRANTS.map(str::to_string).to_vec());
    login.set_trust_level(ClientTrustLevel::ThirdParty);
    login.set_declared_scopes(checked_scopes(&request.scopes)?);
    login.set_status(login_status(agent.status()));
    let secret = if let Some(jwks) = request.jwks.as_deref() {
        set_login_keys(&mut login, jwks)?;
        None
    } else {
        Some(set_new_secret(&mut login))
    };
    Ok((login, secret))
}

impl EmbeddedIdentityEngine {
    pub(super) fn agent_login(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        self.get_client(realm_id, &login_id(agent_id))
    }

    pub(super) fn refuse_agent_login(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
    ) -> Result<(), IdentityError> {
        if self
            .get_client(realm_id, client_id)?
            .is_some_and(|client| client.is_agent())
        {
            return Err(IdentityError::InvalidInput {
                reason: "this client is the login of an agent; change it through the agent"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn change_agent_login(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &UpdateAgentLoginRequest,
        caller: Option<&UserId>,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        let lock = self.agent_lock(realm_id, agent_id);
        // INVARIANT: guard held only across sync storage calls; no .await in scope.
        let _guard = lock.lock().expect("agent lock poisoned");
        self.usable_agent(realm_id, agent_id)?;
        let mut login = self
            .agent_login(realm_id, agent_id)?
            .ok_or(IdentityError::ClientNotFound)?;
        if let Some(scopes) = &request.scopes {
            login.set_declared_scopes(checked_scopes(scopes)?);
        }
        if let Some(jwks) = request.jwks.as_deref() {
            set_login_keys(&mut login, jwks)?;
        }
        self.store_agent_login(realm_id, agent_id, &login, caller)?;
        Ok(login)
    }

    pub(super) fn replace_agent_secret(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&UserId>,
    ) -> Result<(OAuthClient, GeneratedClientSecret), IdentityError> {
        self.require_active_realm(realm_id)?;
        let lock = self.agent_lock(realm_id, agent_id);
        // INVARIANT: guard held only across sync storage calls; no .await in scope.
        let _guard = lock.lock().expect("agent lock poisoned");
        let agent = self.usable_agent(realm_id, agent_id)?;
        let mut login = if let Some(login) = self.agent_login(realm_id, agent_id)? {
            login
        } else {
            self.check_client_registration_allowed(realm_id)?;
            new_agent_login(&agent, &AgentLoginRequest::default(), self.clock.now())?.0
        };
        let secret = set_new_secret(&mut login);
        self.store_agent_login(realm_id, agent_id, &login, caller)?;
        Ok((login, secret))
    }

    fn usable_agent(&self, realm_id: &RealmId, agent_id: &AgentId) -> Result<Agent, IdentityError> {
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }
        Ok(agent)
    }

    fn store_agent_login(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        login: &OAuthClient,
        caller: Option<&UserId>,
    ) -> Result<(), IdentityError> {
        self.storage
            .put_batch(realm_id, &[encode_login_row(login)?])
            .map_err(Self::storage_err)?;
        let ctx = caller.map(|uid| AuditContext {
            actor: Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            ctx.as_ref(),
            AuditAction::AgentUpdated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn admit_agent_login(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
    ) -> Result<(), IdentityError> {
        self.refuse_switched_off_agent(realm_id, client)?;
        if client.is_agent() {
            self.count_agent_request(realm_id, &AgentId::new(*client.client_id().as_uuid()))?;
        }
        Ok(())
    }

    pub(super) fn refuse_switched_off_agent(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
    ) -> Result<(), IdentityError> {
        if self.config.agents_enabled || !client.is_agent() {
            return Ok(());
        }
        let agent_id = client.client_id().as_uuid().to_string();
        tracing::warn!(
            agent_id = %agent_id,
            "refused the login of an agent: agent_auth.capabilities.identity is off"
        );
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::AbuseSignal {
                signal: "agent_identity_off",
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::LoginFailed,
            "agent",
            &agent_id,
        )?;
        Err(IdentityError::InvalidClient)
    }

    pub(super) fn serve_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        self.require_active_agent(realm_id, agent_id)?;
        self.count_agent_request(realm_id, agent_id)
    }

    pub(super) fn require_active_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() == AgentStatus::Active {
            Ok(())
        } else {
            Err(IdentityError::AgentRevoked)
        }
    }

    pub(super) fn serve_agent_of_token(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<(), IdentityError> {
        let actor = claims.act.as_ref().map_or(&claims.sub, |act| &act.sub);
        let id = match TokenSubject::parse(actor) {
            Some(TokenSubject::Agent(id)) => *id.as_uuid(),
            Some(TokenSubject::Client(id)) => *id.as_uuid(),
            Some(TokenSubject::User(id)) if claims.act.is_some() => *id.as_uuid(),
            _ => return Ok(()),
        };
        let agent_id = AgentId::new(id);
        if self.get_agent(realm_id, &agent_id)?.is_none() {
            return Ok(());
        }
        self.serve_agent(realm_id, &agent_id)
    }

    fn count_agent_request(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        use crate::abuse::agent_monitor::RateDecision;

        let RateDecision::Deny {
            triggered_suspension,
        } = self
            .agent_rate_monitor
            .check_and_record(realm_id, agent_id, std::time::Instant::now())
        else {
            return Ok(());
        };
        if triggered_suspension {
            let ctx = AuditContext {
                actor: Actor::System,
                metadata: Some(AuditMetadata::of(&audit_metadata::AbuseSignal {
                    signal: "agent_rate_limit",
                })),
            };
            if let Err(e) = self.suspend_agent_audited(realm_id, agent_id, Some(&ctx)) {
                tracing::error!(
                    error = %e,
                    agent_id = %agent_id.as_uuid(),
                    "rate-triggered agent suspension failed"
                );
            }
        }
        Err(IdentityError::AgentRateLimitExceeded)
    }
}
