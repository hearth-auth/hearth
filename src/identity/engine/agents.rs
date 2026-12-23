use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::audit::AuditAction;
use crate::core::{AgentId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{GeneratedClientSecret, OAuthClient};
use crate::identity::prelude::*;
use crate::identity::types::{
    Agent, AgentLoginRequest, AgentOwner, AgentStatus, CreateAgentRequest, CreatedAgent,
    ListAgentsQuery, Page, UpdateAgentLoginRequest, UpdateAgentRequest,
};

use super::agent_login::{
    encode_agent_row, encode_login_row, login_id, login_status, new_agent_login,
};
use super::EmbeddedIdentityEngine;

pub(super) fn validate_agent_capabilities(
    caps: &[String],
) -> Result<(), crate::identity::IdentityError> {
    if caps.len() > 50 {
        return Err(crate::identity::IdentityError::InvalidInput {
            reason: format!("too many capabilities: max 50 allowed, got {}", caps.len()),
        });
    }
    for cap in caps {
        if cap.len() > 256 {
            return Err(crate::identity::IdentityError::InvalidInput {
                reason: "each capability string must not exceed 256 characters".to_string(),
            });
        }
    }
    Ok(())
}

impl EmbeddedIdentityEngine {
    pub(super) fn suspend_agent_audited(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        audit_ctx: Option<&crate::audit::AuditContext>,
    ) -> Result<Agent, IdentityError> {
        self.set_agent_status(
            realm_id,
            agent_id,
            AgentStatus::Suspended,
            AuditAction::AgentSuspended,
            audit_ctx,
        )
    }

    fn set_agent_status(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        status: AgentStatus,
        action: AuditAction,
        audit_ctx: Option<&crate::audit::AuditContext>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let lock = self.agent_lock(realm_id, agent_id);
        // INVARIANT: guard held only across sync storage calls; no .await in scope.
        let _guard = lock.lock().expect("agent lock poisoned");
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        let already_revoked = agent.status() == AgentStatus::Revoked;
        if already_revoked && status != AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        agent.set_status(status);
        if !already_revoked {
            agent.set_updated_at(self.clock.now());
        }

        let mut rows = vec![encode_agent_row(&agent)?];
        let login = self.agent_login(realm_id, agent_id)?;
        if let Some(mut login) = login.clone() {
            login.set_status(login_status(status));
            rows.push(encode_login_row(&login)?);
        }
        self.storage
            .put_batch(realm_id, &rows)
            .map_err(Self::storage_err)?;
        if login.is_some() && status != AgentStatus::Active {
            self.revoke_client_grants(realm_id, &login_id(agent_id))?;
        }
        if status == AgentStatus::Active {
            self.agent_rate_monitor.forget(realm_id, agent_id);
        }

        if !already_revoked {
            self.record_audit(
                realm_id,
                audit_ctx,
                action,
                "agent",
                &agent_id.as_uuid().to_string(),
            )?;
        }

        Ok(agent)
    }

    pub(super) fn resolve_agent_max_depth(
        &self,
        realm_id: &RealmId,
        actor_sub: &str,
    ) -> Result<Option<u8>, IdentityError> {
        let raw = actor_sub
            .strip_prefix("agent:agt_")
            .or_else(|| actor_sub.strip_prefix("agt_"))
            .unwrap_or(actor_sub);
        let Ok(uuid) = uuid::Uuid::parse_str(raw) else {
            return Ok(None);
        };
        let agent_id = crate::core::AgentId::new(uuid);
        let Some(agent) = self.get_agent(realm_id, &agent_id)? else {
            return Ok(None);
        };
        if !matches!(agent.status(), AgentStatus::Active) {
            return Ok(None);
        }
        Ok(Some(agent.max_delegation_depth()))
    }

    pub(super) fn agent_sub_is_not_active(
        &self,
        realm_id: &RealmId,
        sub: &str,
    ) -> Result<bool, IdentityError> {
        let explicit_agent = sub.starts_with("agent:agt_") || sub.starts_with("agt_");
        let raw = sub
            .strip_prefix("agent:agt_")
            .or_else(|| sub.strip_prefix("agt_"))
            .unwrap_or(sub);
        let Ok(uuid) = uuid::Uuid::parse_str(raw) else {
            return Ok(false);
        };
        let agent_id = crate::core::AgentId::new(uuid);
        match self.get_agent(realm_id, &agent_id)? {
            Some(agent) => Ok(!matches!(agent.status(), AgentStatus::Active)),
            None => Ok(explicit_agent),
        }
    }

    pub(super) fn actor_depth_ceiling(
        &self,
        realm_id: &RealmId,
        actor_sub: &str,
    ) -> Result<u8, IdentityError> {
        let ceiling = self.config.max_act_chain_depth;
        Ok(self
            .resolve_agent_max_depth(realm_id, actor_sub)?
            .map_or(ceiling, |depth| depth.min(ceiling)))
    }

    pub(super) fn check_delegation_depth(&self, depth: u8) -> Result<(), IdentityError> {
        let ceiling = self.config.max_act_chain_depth;
        if depth == 0 || depth > ceiling {
            return Err(IdentityError::InvalidInput {
                reason: format!(
                    "max_delegation_depth must be 1–{ceiling} \
                     (security.max_act_chain_depth), got {depth}"
                ),
            });
        }
        Ok(())
    }

    pub(super) fn chain_depth_ceiling(
        &self,
        realm_id: &RealmId,
        existing_act: Option<&crate::identity::tokens::ActClaim>,
        actor_ceiling: u8,
    ) -> Result<u8, IdentityError> {
        let mut ceiling = actor_ceiling;
        let mut cur = existing_act;
        while let Some(act) = cur {
            if let Some(depth) = self.resolve_agent_max_depth(realm_id, &act.sub)? {
                ceiling = ceiling.min(depth);
            }
            cur = act.act.as_deref();
        }
        Ok(ceiling)
    }
}

impl AgentEngine for EmbeddedIdentityEngine {
    fn create_agent_with_login(
        &self,
        realm_id: &RealmId,
        request: &CreateAgentRequest,
        login: &AgentLoginRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<CreatedAgent, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_agent",
            });
        }
        self.require_active_realm(realm_id)?;

        let name = request.display_name.trim();
        if name.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "display_name must not be empty".to_string(),
            });
        }
        if name.len() > 256 {
            return Err(IdentityError::InvalidInput {
                reason: "display_name must not exceed 256 characters".to_string(),
            });
        }

        self.check_delegation_depth(request.max_delegation_depth)?;

        if let Some(desc) = &request.description {
            if desc.len() > 2048 {
                return Err(IdentityError::InvalidInput {
                    reason: "description must not exceed 2048 characters".to_string(),
                });
            }
        }

        validate_agent_capabilities(&request.capabilities)?;
        let endpoint_url = super::validation::agent_endpoint_url(request.endpoint_url.as_deref())?;

        match &request.owner {
            AgentOwner::User(uid) => {
                if self.get_user(realm_id, uid)?.is_none() {
                    return Err(IdentityError::UserNotFound);
                }
            }
            AgentOwner::Organization(oid) => {
                if self.get_organization(realm_id, oid)?.is_none() {
                    return Err(IdentityError::OrganizationNotFound);
                }
            }
        }

        self.check_client_registration_allowed(realm_id)?;
        if let Some(realm) = self.get_realm(realm_id)? {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_agents {
                    let prefix = keys::agent_id_scan_prefix();
                    self.check_resource_quota(realm_id, "agents", &prefix, max)?;
                }
            }
        }

        let now = self.clock.now();
        let agent_id = AgentId::generate();
        let description = request.description.clone().unwrap_or_default();

        let agent = Agent::new(
            agent_id.clone(),
            realm_id.clone(),
            request.owner.clone(),
            name.to_string(),
            description,
            request.capabilities.clone(),
            AgentStatus::Active,
            request.max_delegation_depth,
            endpoint_url,
            now,
            now,
        );

        let (login, client_secret) = new_agent_login(&agent, login, now)?;
        let owner_index_key = keys::encode_agent_owner_index(
            request.owner.storage_tag(),
            &request.owner.uuid_str(),
            &agent_id,
        );

        self.storage
            .put_batch(
                realm_id,
                &[
                    encode_agent_row(&agent)?,
                    (owner_index_key, vec![]),
                    encode_login_row(&login)?,
                ],
            )
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCreated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(CreatedAgent {
            agent,
            login,
            client_secret,
        })
    }

    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<Agent>, IdentityError> {
        let key = keys::encode_agent_id(agent_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let agent: Agent =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(agent))
            }
            None => Ok(None),
        }
    }

    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let lock = self.agent_lock(realm_id, agent_id);
        // INVARIANT: guard held only across sync storage calls; no .await in scope.
        let _guard = lock.lock().expect("agent lock poisoned");
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if let Some(name) = &request.display_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "display_name must not be empty".to_string(),
                });
            }
            if trimmed.len() > 256 {
                return Err(IdentityError::InvalidInput {
                    reason: "display_name must not exceed 256 characters".to_string(),
                });
            }
            agent.set_display_name(trimmed.to_string());
        }

        if let Some(desc) = &request.description {
            if desc.len() > 2048 {
                return Err(IdentityError::InvalidInput {
                    reason: "description must not exceed 2048 characters".to_string(),
                });
            }
            agent.set_description(desc.clone());
        }

        if let Some(caps) = &request.capabilities {
            validate_agent_capabilities(caps)?;
            agent.set_capabilities(caps.clone());
        }

        if let Some(depth) = request.max_delegation_depth {
            self.check_delegation_depth(depth)?;
            agent.set_max_delegation_depth(depth);
        }

        if let Some(url) = request.endpoint_url.as_deref() {
            agent.set_endpoint_url(super::validation::agent_endpoint_url(Some(url))?);
        }

        agent.set_updated_at(self.clock.now());

        let mut rows = vec![encode_agent_row(&agent)?];
        if let Some(mut login) = self.agent_login(realm_id, agent_id)? {
            login.set_client_name(agent.display_name().to_string());
            rows.push(encode_login_row(&login)?);
        }
        self.storage
            .put_batch(realm_id, &rows)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentUpdated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let lock = self.agent_lock(realm_id, agent_id);
        // INVARIANT: guard held only across sync storage calls; no .await in scope.
        let _guard = lock.lock().expect("agent lock poisoned");
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if self.agent_login(realm_id, agent_id)?.is_some() {
            self.remove_client(realm_id, &login_id(agent_id))?;
        }

        let cred_prefix = keys::agent_credential_scan_prefix(agent_id);
        let cred_end = keys::prefix_end(&cred_prefix);
        let cred_entries = self
            .storage
            .scan(realm_id, &cred_prefix, &cred_end)
            .map_err(Self::storage_err)?;
        for entry in &cred_entries {
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let agent_subject_id = UserId::new(*agent_id.as_uuid());
        self.rbac
            .purge_user_from_realm(realm_id, &agent_subject_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_agent: {e}"),
            })?;

        let id_key = keys::encode_agent_id(agent_id);
        let owner_index_key = keys::encode_agent_owner_index(
            agent.owner().storage_tag(),
            &agent.owner().uuid_str(),
            agent_id,
        );
        self.storage
            .delete(realm_id, &owner_index_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &id_key)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentDeleted,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Agent>, IdentityError> {
        let limit = crate::identity::cap_page_size(limit)?;
        let scan_by_owner = query.owner_id.is_some();

        let prefix = if let Some(owner) = &query.owner_id {
            keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str())
        } else {
            keys::agent_id_scan_prefix()
        };

        let start = if let Some(cursor_str) = cursor {
            let uuid_str = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = prefix.clone();
            cursor_key.extend_from_slice(uuid_str.as_bytes());
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items: Vec<Agent> = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let agent: Agent = if scan_by_owner {
                let key_str = String::from_utf8_lossy(&entry.key);
                let agent_uuid_str = key_str.rsplit(':').next().unwrap_or("");
                let uuid = uuid::Uuid::parse_str(agent_uuid_str).map_err(|_| {
                    IdentityError::Serialization {
                        reason: format!("invalid agent UUID in owner index: {key_str}"),
                    }
                })?;
                match self.get_agent(realm_id, &AgentId::new(uuid))? {
                    Some(a) => a,
                    None => continue,
                }
            } else {
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?
            };

            if let Some(status_filter) = query.status {
                if agent.status() != status_filter {
                    continue;
                }
            }
            if let Some(cap_filter) = &query.capability {
                if !agent.capabilities().contains(cap_filter) {
                    continue;
                }
            }

            items.push(agent);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn suspend_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.suspend_agent_audited(realm_id, agent_id, audit_ctx.as_ref())
    }

    fn reactivate_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.set_agent_status(
            realm_id,
            agent_id,
            AgentStatus::Active,
            AuditAction::AgentReactivated,
            audit_ctx.as_ref(),
        )
    }

    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.set_agent_status(
            realm_id,
            agent_id,
            AgentStatus::Revoked,
            AuditAction::AgentRevoked,
            audit_ctx.as_ref(),
        )
    }

    fn serve_token_agent(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::tokens::TokenClaims,
    ) -> Result<(), IdentityError> {
        self.serve_agent_of_token(realm_id, claims)
    }

    fn update_agent_login(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &UpdateAgentLoginRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<OAuthClient, IdentityError> {
        self.change_agent_login(realm_id, agent_id, request, caller)
    }

    fn issue_agent_secret(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(OAuthClient, GeneratedClientSecret), IdentityError> {
        self.replace_agent_secret(realm_id, agent_id, caller)
    }
}
