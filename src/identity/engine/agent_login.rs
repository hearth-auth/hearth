use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{AgentId, ClientId, RealmId, Timestamp, TokenSubject, UserId};
use crate::identity::credentials;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{ApplicationStatus, GeneratedClientSecret, OAuthClient};
use crate::identity::prelude::*;
use crate::identity::tokens::TokenClaims;
use crate::identity::types::{
    Agent, AgentLoginRequest, AgentNotServed, AgentStatus, UpdateAgentLoginRequest,
};
use crate::identity::{validation, ClientTrustLevel};
use crate::rbac::tool_permissions::ToolGroupMap;
use crate::rbac::{RbacError, ScopeMode, ScopeRequest};
use crate::storage::takes_away;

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

fn refuse_revoked(agent: &Agent) -> Result<(), IdentityError> {
    if agent.status() == AgentStatus::Revoked {
        return Err(IdentityError::AgentRevoked);
    }
    Ok(())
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
    login.set_dpop_bound_access_tokens(request.dpop_bound_access_tokens);
    let secret = if let Some(jwks) = request.jwks.as_deref() {
        set_login_keys(&mut login, jwks)?;
        None
    } else {
        Some(set_new_secret(&mut login))
    };
    Ok((login, secret))
}

impl EmbeddedIdentityEngine {
    pub(super) fn refuse_agent_login(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
    ) -> Result<(), IdentityError> {
        let is_agent = self
            .get_client(realm_id, client_id)?
            .is_some_and(|client| client.is_agent());
        let agent_id = AgentId::new(*client_id.as_uuid());
        if is_agent && self.get_agent(realm_id, &agent_id)?.is_some() {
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
        if let Some(scopes) = &request.scopes {
            self.refuse_unknown_scopes(realm_id, scopes)?;
        }
        let ends_access = self
            .get_client(realm_id, &login_id(agent_id))?
            .is_some_and(|held| {
                takes_away(request.scopes.as_ref(), held.declared_scopes())
                    || takes_away(
                        request.token_exchange_clients.as_ref(),
                        held.token_exchange_clients(),
                    )
            });
        let _ending = ends_access.then(crate::storage::ending_access);
        let (_, login) = self.modify_agent(realm_id, agent_id, |rows| {
            refuse_revoked(&rows.agent)?;
            let login = rows.login.as_mut().ok_or(IdentityError::ClientNotFound)?;
            if let Some(scopes) = &request.scopes {
                login.set_declared_scopes(checked_scopes(scopes)?);
            }
            if let Some(exchangers) = &request.token_exchange_clients {
                login.set_token_exchange_clients(exchangers.clone());
            }
            if let Some(jwks) = request.jwks.as_deref() {
                set_login_keys(login, jwks)?;
            }
            if let Some(required) = request.dpop_bound_access_tokens {
                login.set_dpop_bound_access_tokens(required);
            }
            Ok(login.clone())
        })?;
        let changed: Vec<_> = [
            request.scopes.as_ref().map(|_| "scopes"),
            request
                .token_exchange_clients
                .as_ref()
                .map(|_| "token_exchange_clients"),
            request.jwks.as_ref().map(|_| "keys"),
            request
                .dpop_bound_access_tokens
                .map(|_| "dpop_bound_access_tokens"),
        ]
        .into_iter()
        .flatten()
        .collect();
        self.audit_agent_change(
            realm_id,
            agent_id,
            caller,
            AuditAction::AgentUpdated,
            &changed,
        )?;
        Ok(login)
    }

    pub(super) fn replace_agent_secret(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&UserId>,
    ) -> Result<(OAuthClient, GeneratedClientSecret), IdentityError> {
        let (_, (login, secret)) = self.modify_agent(realm_id, agent_id, |rows| {
            refuse_revoked(&rows.agent)?;
            self.require_active_owner(realm_id, rows.agent.owner())?;
            if rows.login.is_none() {
                self.check_client_registration_allowed(realm_id)?;
                let none = AgentLoginRequest::default();
                rows.login = Some(new_agent_login(&rows.agent, &none, self.clock.now())?.0);
            }
            let login = rows.login.as_mut().ok_or(IdentityError::ClientNotFound)?;
            let secret = set_new_secret(login);
            Ok((login.clone(), secret))
        })?;
        self.audit_agent_change(
            realm_id,
            agent_id,
            caller,
            AuditAction::AgentUpdated,
            &["secret"],
        )?;
        Ok((login, secret))
    }

    pub(super) fn refuse_unknown_scopes(
        &self,
        realm_id: &RealmId,
        scopes: &[String],
    ) -> Result<(), IdentityError> {
        for scope in checked_scopes(scopes)? {
            let known = self.rbac.resolve_with_scopes(
                realm_id,
                &ScopeRequest {
                    user_id: None,
                    org_id: None,
                    requested: std::slice::from_ref(&scope),
                    trust_level: ClientTrustLevel::ThirdParty,
                    declared: std::slice::from_ref(&scope),
                    resource: None,
                    mode: ScopeMode::Request,
                    narrowed: false,
                    user_follows: false,
                    tool_groups: &ToolGroupMap::default(),
                },
            );
            match known {
                Ok(_) => {}
                Err(RbacError::InvalidScope { reason }) => {
                    let of_a_resource = self
                        .load_protected_resources(realm_id)?
                        .iter()
                        .any(|resource| resource.scopes.contains(&scope));
                    if !of_a_resource {
                        return Err(IdentityError::InvalidScope { reason });
                    }
                }
                Err(e) => {
                    return Err(IdentityError::Internal {
                        reason: format!("rbac resolve failed: {e}"),
                    })
                }
            }
        }
        Ok(())
    }

    pub(super) fn admit_agent_login(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
    ) -> Result<(), IdentityError> {
        self.refuse_unserved_agent_login(realm_id, client)?;
        if client.is_agent() {
            let agent_id = AgentId::new(*client.client_id().as_uuid());
            self.refuse_agent_not_ready(realm_id, &agent_id)?;
            self.count_agent_request(realm_id, &agent_id)?;
        }
        Ok(())
    }

    pub(super) fn refuse_unserved_agent_login(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
    ) -> Result<(), IdentityError> {
        if !client.is_agent() {
            return Ok(());
        }
        let agent_id = AgentId::new(*client.client_id().as_uuid());
        let signal = if self.config.agents_enabled {
            let agent = self
                .get_agent(realm_id, &agent_id)?
                .filter(|agent| agent.status() == AgentStatus::Active)
                .ok_or(IdentityError::InvalidClient)?;
            match self.owner_problem(realm_id, agent.owner())? {
                None => return Ok(()),
                Some(AgentNotServed::OwnerDisabled) => "agent_owner_disabled",
                Some(AgentNotServed::OwnerDeleted) => "agent_owner_deleted",
            }
        } else {
            "agent_identity_off"
        };
        let agent_id = agent_id.as_uuid().to_string();
        tracing::warn!(agent_id = %agent_id, signal, "refused the login of an agent");
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::AbuseSignal { signal })),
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
        if agent.status() != AgentStatus::Active {
            return Err(IdentityError::AgentRevoked);
        }
        match self.owner_problem(realm_id, agent.owner())? {
            None => Ok(()),
            Some(_) => Err(IdentityError::AgentOwnerInactive),
        }
    }

    pub(super) fn serve_agent_of_token(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<(), IdentityError> {
        match self.active_agent_of_token(realm_id, claims)? {
            Some(agent_id) => self.count_agent_request(realm_id, &agent_id),
            None => Ok(()),
        }
    }

    pub(super) fn active_agent_of_token(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<Option<AgentId>, IdentityError> {
        let Some(actor) = &claims.act else {
            return match TokenSubject::parse(&claims.sub) {
                Some(TokenSubject::Client(id)) => self.active_actor(realm_id, *id.as_uuid()),
                Some(TokenSubject::Agent(id)) => self.active_actor(realm_id, *id.as_uuid()),
                Some(TokenSubject::User(_)) | None => Ok(None),
            };
        };
        if !matches!(
            TokenSubject::parse(&claims.sub),
            Some(TokenSubject::User(_))
        ) {
            self.active_link(realm_id, &claims.sub)?;
        }
        let current = self.active_link(realm_id, &actor.sub)?;
        let mut link = actor.act.as_deref();
        while let Some(act) = link {
            self.active_link(realm_id, &act.sub)?;
            link = act.act.as_deref();
        }
        Ok(current)
    }

    pub(super) fn refuse_unserved_agents(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<(), IdentityError> {
        match self.active_agent_of_token(realm_id, claims) {
            Ok(_) => Ok(()),
            Err(
                IdentityError::AgentRevoked
                | IdentityError::AgentNotFound
                | IdentityError::AgentOwnerInactive,
            ) => Err(IdentityError::InvalidToken),
            Err(e) => Err(e),
        }
    }

    fn active_link(&self, realm_id: &RealmId, sub: &str) -> Result<Option<AgentId>, IdentityError> {
        match TokenSubject::parse(sub) {
            Some(TokenSubject::Agent(id)) => self.active_actor(realm_id, *id.as_uuid()),
            Some(TokenSubject::Client(id)) => self.active_actor(realm_id, *id.as_uuid()),
            Some(TokenSubject::User(id)) => self.active_actor(realm_id, *id.as_uuid()),
            None => Err(IdentityError::AgentNotFound),
        }
    }

    fn active_actor(
        &self,
        realm_id: &RealmId,
        id: uuid::Uuid,
    ) -> Result<Option<AgentId>, IdentityError> {
        let app = self.get_client(realm_id, &ClientId::new(id))?;
        if app.is_some_and(|client| !client.is_agent()) {
            return Ok(None);
        }
        let agent_id = AgentId::new(id);
        self.require_active_agent(realm_id, &agent_id)?;
        Ok(Some(agent_id))
    }

    pub(super) fn count_agent_request(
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
