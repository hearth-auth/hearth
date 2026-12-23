use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{AgentId, RealmId, TokenSubject, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::OAuthClient;
use crate::identity::tokens::TokenClaims;
use crate::identity::types::{Agent, AgentStatus};
use crate::storage::Precondition;

use super::agent_login::{encode_agent_row, encode_login_row, login_id, login_status};
use super::token_validation::{AGENT_CUT_OFF_KEEP_SECS, AGENT_CUT_OFF_PREFIX};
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
        loop {
            let (agent, agent_unchanged) = self.agent_row(realm_id, agent_id)?;
            let (login, login_unchanged) = self.login_row(realm_id, agent_id)?;
            let mut rows = AgentRows { agent, login };
            let done = change(&mut rows)?;

            let status = rows.agent.status();
            let mut puts = vec![encode_agent_row(&rows.agent)?];
            if let Some(login) = &mut rows.login {
                login.set_status(login_status(status));
                puts.push(encode_login_row(login)?);
            }
            let cut_off = (status != AgentStatus::Active).then(|| self.agent_cut_off(agent_id));
            if let Some((id, value)) = &cut_off {
                puts.push((keys::encode_revoked_jti(id), value.to_le_bytes().to_vec()));
            }
            if self
                .storage
                .write_batch_if(realm_id, &[agent_unchanged, login_unchanged], &puts, &[])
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
    ) -> Result<(), IdentityError> {
        loop {
            let (agent, agent_unchanged) = self.agent_row(realm_id, agent_id)?;
            let (login, login_unchanged) = self.login_row(realm_id, agent_id)?;
            if login.is_some() {
                self.remove_client(realm_id, &login_id(agent_id))?;
                continue;
            }
            self.purge_agent_leftovers(realm_id, agent_id)?;
            let deletes = [
                keys::encode_agent_owner_index(
                    agent.owner().storage_tag(),
                    &agent.owner().uuid_str(),
                    agent_id,
                ),
                keys::encode_agent_id(agent_id),
            ];
            let (id, value) = self.agent_cut_off(agent_id);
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
                return Ok(());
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

    fn agent_cut_off(&self, agent_id: &AgentId) -> (String, i64) {
        (
            format!("{AGENT_CUT_OFF_PREFIX}{}", agent_id.as_uuid()),
            (self.clock.now().as_micros() / 1_000_000).saturating_add(AGENT_CUT_OFF_KEEP_SECS),
        )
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
