use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;
use zeroize::Zeroize;

use crate::audit::{AuditAction, AuditMetadata};
use crate::core::{AgentCredentialId, AgentId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{
    Agent, AgentCredential, AgentCredentialKind, AgentOwner, AgentStatus, CreateAgentApiKeyRequest,
    CreateAgentApiKeyResponse, CreateAgentRequest, ListAgentsQuery, Page, PlaintextApiKey,
    UpdateAgentRequest,
};

use super::{audit_metadata, EmbeddedIdentityEngine};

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
        let mut agent = self
            .get_agent(realm_id, agent_id)?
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

impl AgentEngine for EmbeddedIdentityEngine {
    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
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

        let id_key = keys::encode_agent_id(&agent_id);
        let agent_bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let owner_index_key = keys::encode_agent_owner_index(
            request.owner.storage_tag(),
            &request.owner.uuid_str(),
            &agent_id,
        );

        self.storage
            .put_batch(
                realm_id,
                &[(id_key, agent_bytes), (owner_index_key, vec![])],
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

        Ok(agent)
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
        let key = keys::encode_agent_id(agent_id);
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

        let agent_bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &agent_bytes)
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
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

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

        let spiffe_index_key = keys::encode_spiffe_agent_index(agent_id);
        if let Some(spiffe_id_bytes) = self
            .storage
            .get(realm_id, &spiffe_index_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(spiffe_id) = std::str::from_utf8(&spiffe_id_bytes) {
                self.storage
                    .delete(realm_id, &keys::encode_spiffe_mapping(spiffe_id))
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &spiffe_index_key)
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
        self.require_active_realm(realm_id)?;
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        agent.set_status(AgentStatus::Active);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentReactivated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Ok(agent);
        }

        agent.set_status(AgentStatus::Revoked);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentRevoked,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn create_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &CreateAgentApiKeyRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<CreateAgentApiKeyResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        let label = request.label.trim();
        if label.is_empty() || label.len() > 256 {
            return Err(IdentityError::InvalidInput {
                reason: "credential label must be 1–256 characters".to_string(),
            });
        }

        const MAX_CREDENTIALS_PER_AGENT: usize = 25;
        let cred_prefix = keys::agent_credential_scan_prefix(agent_id);
        let cred_end = keys::prefix_end(&cred_prefix);
        let existing = self
            .storage
            .scan(realm_id, &cred_prefix, &cred_end)
            .map_err(Self::storage_err)?;
        let active_count = existing
            .iter()
            .filter(|e| {
                serde_json::from_slice::<AgentCredential>(&e.value).is_ok_and(|c| !c.is_revoked())
            })
            .count();
        if active_count >= MAX_CREDENTIALS_PER_AGENT {
            return Err(IdentityError::QuotaExceeded {
                resource: "agent_credentials",
                limit: MAX_CREDENTIALS_PER_AGENT as u64,
                current: active_count as u64,
            });
        }

        let mut raw = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| IdentityError::SigningError {
                reason: "RNG failure generating agent API key".to_string(),
            })?;
        let plaintext_hex = hex::encode(raw);

        use sha2::{Digest, Sha256};
        let hash_bytes = Sha256::digest(raw);
        let hash_hex = hex::encode(hash_bytes);
        raw.zeroize();

        let cred_id = AgentCredentialId::generate();
        let cred = AgentCredential::new(
            cred_id,
            agent_id.clone(),
            AgentCredentialKind::ApiKey,
            label.to_string(),
            hash_hex,
            self.clock.now(),
        );

        let cred_bytes = serde_json::to_vec(&cred).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let cred_key = keys::encode_agent_credential(agent_id, cred.id());
        self.storage
            .put(realm_id, &cred_key, &cred_bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCredentialCreated,
            "agent_credential",
            &cred.id().as_uuid().to_string(),
        )?;

        Ok(CreateAgentApiKeyResponse {
            credential: cred,
            plaintext_key: PlaintextApiKey::new(plaintext_hex),
        })
    }

    fn list_agent_credentials(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Vec<AgentCredential>, IdentityError> {
        let prefix = keys::agent_credential_scan_prefix(agent_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut creds = Vec::with_capacity(entries.len());
        for entry in &entries {
            let cred: AgentCredential =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            creds.push(cred);
        }
        Ok(creds)
    }

    fn revoke_agent_credential(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        cred_id: &AgentCredentialId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_key = keys::encode_agent_credential(agent_id, cred_id);
        let bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::AgentCredentialNotFound)?;

        let mut cred: AgentCredential =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if cred.agent_id() != agent_id {
            return Err(IdentityError::AgentCredentialNotFound);
        }

        if !cred.is_revoked() {
            cred.revoke(self.clock.now());
            let updated = serde_json::to_vec(&cred).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            self.storage
                .put(realm_id, &cred_key, &updated)
                .map_err(Self::storage_err)?;
        }

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCredentialRevoked,
            "agent_credential",
            &cred_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn verify_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        plaintext_key_hex: &str,
    ) -> Result<bool, IdentityError> {
        use crate::abuse::agent_monitor::RateDecision;
        match self.agent_rate_monitor.check_and_record(
            realm_id,
            agent_id,
            std::time::Instant::now(),
        ) {
            RateDecision::Deny {
                triggered_suspension,
            } => {
                if triggered_suspension {
                    let ctx = crate::audit::AuditContext {
                        actor: crate::audit::Actor::System,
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
                return Err(IdentityError::AgentRateLimitExceeded);
            }
            RateDecision::Allow => {}
        }

        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() != AgentStatus::Active {
            return Err(IdentityError::AgentRevoked);
        }

        use sha2::{Digest, Sha256};
        use subtle::ConstantTimeEq;

        let Ok(raw) = hex::decode(plaintext_key_hex) else {
            return Ok(false);
        };
        let candidate_hash = hex::encode(Sha256::digest(&raw));

        let creds = self.list_agent_credentials(realm_id, agent_id)?;
        for cred in &creds {
            if cred.is_revoked() {
                continue;
            }
            if cred.kind() != AgentCredentialKind::ApiKey {
                continue;
            }
            let stored = cred.credential_hash().as_bytes();
            let candidate = candidate_hash.as_bytes();
            if stored.len() == candidate.len() && stored.ct_eq(candidate).unwrap_u8() == 1 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn register_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::RegisterSpiffeIdRequest,
    ) -> Result<crate::identity::types::SpiffeIdentityMapping, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.store_spiffe_mapping(realm_id, request)
    }

    fn lookup_agent_by_spiffe_id(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError> {
        self.load_spiffe_agent(realm_id, spiffe_id)
    }

    fn delete_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.remove_spiffe_mapping(realm_id, agent_id)
    }

    fn validate_spiffe_svid(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError> {
        self.verify_spiffe_svid(realm_id, der_cert)
    }
}
