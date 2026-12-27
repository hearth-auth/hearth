use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{AgentId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{Agent, AgentNotServed, AgentOwner, OrganizationStatus, UserStatus};

use super::{access_cut::Made, audit_metadata, EmbeddedIdentityEngine};

pub(super) fn owner_index_key(owner: &AgentOwner, agent_id: &AgentId) -> Vec<u8> {
    keys::encode_agent_owner_index(owner.storage_tag(), &owner.uuid_str(), agent_id)
}

fn owner_label(owner: &AgentOwner) -> String {
    format!("{}:{}", owner.storage_tag(), owner.uuid_str())
}

impl EmbeddedIdentityEngine {
    pub(super) fn audit_agent_update(
        &self,
        realm_id: &RealmId,
        agent: &Agent,
        old_owner: &AgentOwner,
        caller: Option<&UserId>,
    ) -> Result<(), IdentityError> {
        let ctx = AuditContext {
            actor: caller.map_or(Actor::System, |uid| Actor::User(uid.clone())),
            metadata: (agent.owner() != old_owner).then(|| {
                AuditMetadata::of(&audit_metadata::AgentOwnerChange {
                    old_owner: owner_label(old_owner),
                    new_owner: owner_label(agent.owner()),
                })
            }),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::AgentUpdated,
            "agent",
            &agent.id().as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn owner_problem(
        &self,
        realm_id: &RealmId,
        owner: &AgentOwner,
    ) -> Result<Option<AgentNotServed>, IdentityError> {
        let active = match owner {
            AgentOwner::User(id) => self
                .get_user(realm_id, id)?
                .map(|user| user.status() != UserStatus::Disabled),
            AgentOwner::Organization(id) => self
                .get_organization(realm_id, id)?
                .map(|org| org.status() == OrganizationStatus::Active),
        };
        Ok(match active {
            Some(true) => None,
            Some(false) => Some(AgentNotServed::OwnerDisabled),
            None => Some(AgentNotServed::OwnerDeleted),
        })
    }

    pub(super) fn require_active_owner(
        &self,
        realm_id: &RealmId,
        owner: &AgentOwner,
    ) -> Result<(), IdentityError> {
        match (self.owner_problem(realm_id, owner)?, owner) {
            (None, _) => Ok(()),
            (Some(AgentNotServed::OwnerDisabled), _) => Err(IdentityError::AgentOwnerInactive),
            (Some(AgentNotServed::OwnerDeleted), AgentOwner::User(_)) => {
                Err(IdentityError::UserNotFound)
            }
            (Some(AgentNotServed::OwnerDeleted), AgentOwner::Organization(_)) => {
                Err(IdentityError::OrganizationNotFound)
            }
        }
    }

    pub(super) fn delete_owned_agents(
        &self,
        realm_id: &RealmId,
        owner: &AgentOwner,
    ) -> Result<Made<bool>, IdentityError> {
        let mut deleted = Made::new(());
        let found = self.for_each_owned_agent(realm_id, owner, |agent_id| {
            let action = AuditAction::AgentDeleted;
            let one = self
                .remove_agent_rows(realm_id, agent_id, Some(owner))?
                .and(self.audit_agent_change(realm_id, agent_id, None, action, &[]))
                .finish();
            deleted = std::mem::replace(&mut deleted, Made::new(())).and(one);
            Ok(())
        })?;
        Ok(deleted.map(|()| found))
    }

    pub(super) fn cut_off_agent_of_stopped_owner(
        &self,
        realm_id: &RealmId,
        agent: &Agent,
    ) -> Result<(), IdentityError> {
        if self.owner_problem(realm_id, agent.owner())?.is_none() {
            return Ok(());
        }
        match self.cut_off_active_agent(realm_id, agent.id()) {
            Err(IdentityError::AgentNotFound) => Ok(()),
            done => done,
        }
    }

    pub(super) fn cut_off_owned_agents(
        &self,
        realm_id: &RealmId,
        owner: &AgentOwner,
    ) -> Result<(), IdentityError> {
        self.for_each_owned_agent(realm_id, owner, |agent_id| {
            self.cut_off_active_agent(realm_id, agent_id)
        })
        .map(drop)
    }

    fn for_each_owned_agent(
        &self,
        realm_id: &RealmId,
        owner: &AgentOwner,
        mut act: impl FnMut(&AgentId) -> Result<(), IdentityError>,
    ) -> Result<bool, IdentityError> {
        let prefix = keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str());
        let entries = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        for entry in &entries {
            let agent_id = entry
                .key
                .get(prefix.len()..)
                .and_then(|id| uuid::Uuid::try_parse_ascii(id).ok())
                .map(AgentId::new);
            if let Some(id) = agent_id {
                let is_current = self
                    .get_agent(realm_id, &id)?
                    .is_some_and(|agent| agent.owner() == owner);
                if is_current {
                    match act(&id) {
                        Ok(()) | Err(IdentityError::AgentNotFound) => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        Ok(!entries.is_empty())
    }
}
