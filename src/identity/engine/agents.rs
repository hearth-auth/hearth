use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::audit::AuditAction;
use crate::core::{AgentId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{GeneratedClientSecret, OAuthClient};
use crate::identity::prelude::*;
use crate::identity::types::{
    Agent, AgentLoginRequest, AgentNotServed, AgentStatus, CreateAgentRequest, CreatedAgent,
    ListAgentsQuery, Page, UpdateAgentLoginRequest, UpdateAgentRequest,
};

use super::access_cut::Made;
use super::agent_login::{encode_agent_row, encode_login_row, login_id, new_agent_login};
use super::agent_owner::owner_index_key;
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
        let _ending = (status != AgentStatus::Active).then(crate::storage::ending_access);
        let (rows, changed) = self.modify_agent(realm_id, agent_id, |rows| {
            let already_revoked = rows.agent.status() == AgentStatus::Revoked;
            if already_revoked && status != AgentStatus::Revoked {
                return Err(IdentityError::AgentRevoked);
            }
            rows.agent.set_status(status);
            if !already_revoked {
                rows.agent.set_updated_at(self.clock.now());
            }
            Ok(!already_revoked)
        })?;
        let mut made = Made::new(());
        if rows.login.is_some() && status != AgentStatus::Active {
            made = made.and(self.revoke_client_grants(realm_id, &login_id(agent_id)));
        }
        if status == AgentStatus::Active {
            self.agent_rate_monitor.forget(realm_id, agent_id);
        }

        if changed {
            made = made.and(self.record_audit(
                realm_id,
                audit_ctx,
                action,
                "agent",
                &agent_id.as_uuid().to_string(),
            ));
        }

        made.finish().map(|()| rows.agent)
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
            .or_else(|| sub.strip_prefix("client_"))
            .unwrap_or(sub);
        let Ok(uuid) = uuid::Uuid::parse_str(raw) else {
            return Ok(false);
        };
        let agent_id = crate::core::AgentId::new(uuid);
        match self.get_agent(realm_id, &agent_id)? {
            Some(agent) => Ok(agent.status() != AgentStatus::Active
                || self.owner_problem(realm_id, agent.owner())?.is_some()),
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

    fn apply_agent_update(
        &self,
        agent: &mut Agent,
        request: &UpdateAgentRequest,
    ) -> Result<(), IdentityError> {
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

        self.require_active_owner(realm_id, &request.owner)?;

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

        self.refuse_unknown_scopes(realm_id, &login.scopes)?;
        let (login, client_secret) = new_agent_login(&agent, login, now)?;

        self.storage
            .put_batch(
                realm_id,
                &[
                    encode_agent_row(&agent)?,
                    (owner_index_key(&request.owner, &agent_id), vec![]),
                    encode_login_row(&login)?,
                ],
            )
            .map_err(Self::storage_err)?;

        self.audit_agent_change(realm_id, &agent_id, caller, AuditAction::AgentCreated, &[])?;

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

    fn agents_not_served(
        &self,
        realm_id: &RealmId,
        agents: &[Agent],
    ) -> Result<Vec<Option<AgentNotServed>>, IdentityError> {
        agents
            .iter()
            .map(|agent| self.owner_problem(realm_id, agent.owner()))
            .collect()
    }

    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        let endpoint_url = request
            .endpoint_url
            .as_deref()
            .map(|url| super::validation::agent_endpoint_url(Some(url)))
            .transpose()?;
        let (rows, old_owner) = self.modify_agent(realm_id, agent_id, |rows| {
            let old_owner = rows.agent.owner().clone();
            if let Some(owner) = &request.owner {
                if rows.agent.status() == AgentStatus::Revoked {
                    return Err(IdentityError::AgentRevoked);
                }
                self.require_active_owner(realm_id, owner)?;
                rows.agent.set_owner(owner.clone());
            }
            self.apply_agent_update(&mut rows.agent, request)?;
            if let Some(url) = &endpoint_url {
                rows.agent.set_endpoint_url(url.clone());
            }
            rows.agent.set_updated_at(self.clock.now());
            if let Some(login) = &mut rows.login {
                login.set_client_name(rows.agent.display_name().to_string());
            }
            Ok(old_owner)
        })?;
        let mut updated = Made::new(());
        if *rows.agent.owner() != old_owner {
            updated = updated.and(self.cut_off_agent_of_stopped_owner(realm_id, &rows.agent));
        }
        updated
            .and(self.audit_agent_update(realm_id, &rows.agent, &old_owner, caller))
            .finish()?;
        Ok(rows.agent)
    }

    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        self.remove_agent_rows(realm_id, agent_id, None)?
            .and(self.audit_agent_change(
                realm_id,
                agent_id,
                caller,
                AuditAction::AgentDeleted,
                &[],
            ))
            .finish()
    }

    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Agent>, IdentityError> {
        let limit = crate::identity::cap_page_size(limit)?;
        if limit == 0 {
            return Err(IdentityError::InvalidInput {
                reason: "page size must be at least 1".to_string(),
            });
        }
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
        for entry in &entries {
            if items.len() > limit {
                break;
            }
            let agent: Agent = if scan_by_owner {
                let key_str = String::from_utf8_lossy(&entry.key);
                let agent_uuid_str = key_str.rsplit(':').next().unwrap_or("");
                let uuid = uuid::Uuid::parse_str(agent_uuid_str).map_err(|_| {
                    IdentityError::Serialization {
                        reason: format!("invalid agent UUID in owner index: {key_str}"),
                    }
                })?;
                match self.get_agent(realm_id, &AgentId::new(uuid))? {
                    Some(a) if Some(a.owner()) == query.owner_id.as_ref() => a,
                    _ => continue,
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
