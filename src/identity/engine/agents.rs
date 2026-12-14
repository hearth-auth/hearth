use crate::audit::AuditAction;
use crate::core::{AgentId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::types::{Agent, AgentStatus};
use crate::identity::{keys, IdentityEngine};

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
        self.require_active_realm(realm_id)?;
        let mut agent = IdentityEngine::get_agent(self, realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        agent.set_status(AgentStatus::Suspended);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::AgentSuspended,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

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
