use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{AgentId, RealmId, TokenSubject, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::OAuthClient;
use crate::identity::tokens::TokenClaims;
use crate::identity::types::{Agent, AgentOwner, AgentStatus};
use crate::storage::Precondition;

use super::access_cut::Made;
use super::agent_login::{encode_agent_row, encode_login_row, login_id, login_status};
use super::agent_owner::owner_index_key;
use super::control::decode_revoked_jti_expiry;
use super::token_validation::{agent_cut_off_at, agent_cut_off_value, AGENT_CUT_OFF_PREFIX};
use super::{audit_metadata, EmbeddedIdentityEngine};

pub(super) struct AgentRows {
    pub(super) agent: Agent,
    pub(super) login: Option<OAuthClient>,
}

impl EmbeddedIdentityEngine {
    fn agent_row(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(Agent, Precondition), IdentityError> {
        let key = keys::encode_agent_id(agent_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::AgentNotFound)?;
        let agent = serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok((agent, Precondition::unchanged(key, bytes)))
    }

    fn login_row(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(Option<OAuthClient>, Precondition), IdentityError> {
        let key = keys::encode_oauth_client(&login_id(agent_id));
        let expected = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        let login = expected
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok((login, Precondition { key, expected }))
    }

    pub(super) fn modify_agent<T>(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        change: impl Fn(&mut AgentRows) -> Result<T, IdentityError>,
    ) -> Result<(AgentRows, T), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.write_agent(realm_id, agent_id, change)
    }

    fn write_agent<T>(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        change: impl Fn(&mut AgentRows) -> Result<T, IdentityError>,
    ) -> Result<(AgentRows, T), IdentityError> {
        loop {
            let (agent, agent_unchanged) = self.agent_row(realm_id, agent_id)?;
            let (login, login_unchanged) = self.login_row(realm_id, agent_id)?;
            let old_owner = agent.owner().clone();
            let old_status = agent.status();
            let mut rows = AgentRows { agent, login };
            let done = change(&mut rows)?;

            let status = rows.agent.status();
            let mut puts = vec![encode_agent_row(&rows.agent)?];
            let mut deletes = Vec::new();
            if *rows.agent.owner() != old_owner {
                puts.push((owner_index_key(rows.agent.owner(), agent_id), Vec::new()));
                deletes.push(owner_index_key(&old_owner, agent_id));
            }
            if let Some(login) = &mut rows.login {
                login.set_status(login_status(status));
                puts.push(encode_login_row(login)?);
            }
            let cut_off = if status == old_status {
                None
            } else if status == AgentStatus::Active {
                Some(self.cut_off_of_reactivated_agent(realm_id, agent_id)?)
            } else {
                Some(self.cut_off_of_stopped_agent(agent_id))
            };
            if let Some((id, value)) = &cut_off {
                puts.push((keys::encode_revoked_jti(id), value.to_le_bytes().to_vec()));
            }
            if self
                .storage
                .write_batch_if(
                    realm_id,
                    &[agent_unchanged, login_unchanged],
                    &puts,
                    &deletes,
                )
                .map_err(Self::storage_err)?
            {
                if let Some((id, value)) = &cut_off {
                    self.insert_revoked_jti_cache(realm_id, id, *value);
                }
                return Ok((rows, done));
            }
        }
    }

    pub(super) fn remove_agent_rows(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        only_of: Option<&AgentOwner>,
    ) -> Result<Made<()>, IdentityError> {
        self.write_agent(realm_id, agent_id, |rows| {
            if only_of.is_some_and(|owner| owner != rows.agent.owner()) {
                return Err(IdentityError::AgentNotFound);
            }
            rows.agent.set_status(AgentStatus::Revoked);
            Ok(())
        })?;
        let mut removed = Made::new(());
        loop {
            let (agent, agent_unchanged) = self.agent_row(realm_id, agent_id)?;
            let (login, login_unchanged) = self.login_row(realm_id, agent_id)?;
            if login.is_some() {
                removed = removed.and(self.remove_client(realm_id, &login_id(agent_id))?.finish());
                continue;
            }
            self.purge_agent_leftovers(realm_id, agent_id)?;
            let deletes = [
                owner_index_key(agent.owner(), agent_id),
                keys::encode_agent_id(agent_id),
            ];
            let (id, value) = self.cut_off_of_stopped_agent(agent_id);
            let puts = [(keys::encode_revoked_jti(&id), value.to_le_bytes().to_vec())];
            if self
                .storage
                .write_batch_if(
                    realm_id,
                    &[agent_unchanged, login_unchanged],
                    &puts,
                    &deletes,
                )
                .map_err(Self::storage_err)?
            {
                self.insert_revoked_jti_cache(realm_id, &id, value);
                return Ok(removed);
            }
        }
    }

    fn purge_agent_leftovers(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        let prefix = keys::agent_credential_scan_prefix(agent_id);
        let old_keys = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        for entry in &old_keys {
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        self.rbac
            .purge_user_from_realm(realm_id, &UserId::new(*agent_id.as_uuid()))
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_agent: {e}"),
            })
    }

    pub(super) fn cut_off_active_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        loop {
            let (agent, agent_unchanged) = self.agent_row(realm_id, agent_id)?;
            if agent.status() != AgentStatus::Active {
                return Ok(());
            }
            let id = agent_cut_off_id(agent_id);
            let value = agent_cut_off_value(self.clock.now().as_micros() / 1_000_000);
            let puts = [(keys::encode_revoked_jti(&id), value.to_le_bytes().to_vec())];
            if self
                .storage
                .write_batch_if(realm_id, &[agent_unchanged], &puts, &[])
                .map_err(Self::storage_err)?
            {
                self.insert_revoked_jti_cache(realm_id, &id, value);
                return Ok(());
            }
        }
    }

    fn cut_off_of_stopped_agent(&self, agent_id: &AgentId) -> (String, i64) {
        let never_issued_so_late = agent_cut_off_value(self.clock.now().as_micros() / 1_000_000);
        (
            agent_cut_off_id(agent_id),
            agent_cut_off_value(never_issued_so_late),
        )
    }

    fn cut_off_of_reactivated_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(String, i64), IdentityError> {
        let id = agent_cut_off_id(agent_id);
        let stopped = self
            .storage
            .get(realm_id, &keys::encode_revoked_jti(&id))
            .map_err(Self::storage_err)?;
        let value = match stopped {
            Some(value) => agent_cut_off_at(decode_revoked_jti_expiry(&value)),
            None => agent_cut_off_value(self.clock.now().as_micros() / 1_000_000),
        };
        Ok((id, value))
    }

    pub(super) fn audit_agent_change(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&UserId>,
        action: AuditAction,
        changed: &[&'static str],
    ) -> Result<(), IdentityError> {
        let ctx = AuditContext {
            actor: caller.map_or(Actor::System, |uid| Actor::User(uid.clone())),
            metadata: (!changed.is_empty())
                .then(|| AuditMetadata::of(&audit_metadata::AgentChange { changed })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            action,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn acting_agent_is_cut_off(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        let own = claims
            .sub
            .strip_prefix("client_")
            .and_then(|id| uuid::Uuid::parse_str(id).ok());
        if own
            .is_some_and(|id| self.agent_token_is_cut_off(realm_id, &AgentId::new(id), claims.iat))
        {
            return true;
        }
        let mut link = claims.act.as_ref();
        while let Some(act) = link {
            let id = match TokenSubject::parse(&act.sub) {
                Some(TokenSubject::Agent(id)) => Some(*id.as_uuid()),
                Some(TokenSubject::Client(id)) => Some(*id.as_uuid()),
                Some(TokenSubject::User(id)) => Some(*id.as_uuid()),
                None => None,
            };
            if id.is_some_and(|id| {
                self.agent_token_is_cut_off(realm_id, &AgentId::new(id), claims.iat)
            }) {
                return true;
            }
            link = act.act.as_deref();
        }
        false
    }
}

pub(super) fn agent_cut_off_id(agent_id: &AgentId) -> String {
    format!("{AGENT_CUT_OFF_PREFIX}{}", agent_id.as_uuid())
}
