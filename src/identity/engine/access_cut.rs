use uuid::Uuid;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::Session;
use crate::storage::Precondition;

use super::{audit_metadata, EmbeddedIdentityEngine};

const SESSIONS_PER_WRITE: usize = 500;

#[derive(Default)]
pub(super) struct RowChange {
    pub(super) conditions: Vec<Precondition>,
    pub(super) puts: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) deletes: Vec<Vec<u8>>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn access_generation_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(Uuid, [Precondition; 2]), IdentityError> {
        let rows = [
            self.row_as_read(realm_id, keys::encode_realm_access_generation())?,
            self.row_as_read(realm_id, keys::encode_access_generation(user_id))?,
        ];
        let [of_realm, of_user] = rows.each_ref().map(|row| {
            row.expected
                .as_deref()
                .and_then(|bytes| Uuid::from_slice(bytes).ok())
                .unwrap_or_default()
        });
        Ok((
            Uuid::from_u128(of_realm.as_u128() ^ of_user.as_u128()),
            rows,
        ))
    }

    pub(super) fn row_as_read(
        &self,
        realm_id: &RealmId,
        key: Vec<u8>,
    ) -> Result<Precondition, IdentityError> {
        let expected = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        Ok(Precondition { key, expected })
    }

    pub(super) fn end_access_with(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
        change: impl Fn() -> Result<RowChange, IdentityError>,
    ) -> Result<u32, IdentityError> {
        loop {
            if let Some(ended) = self.write_and_end_access(realm_id, user_id, keep, change()?)? {
                return Ok(ended);
            }
        }
    }

    pub(super) fn write_and_end_access(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
        mut change: RowChange,
    ) -> Result<Option<u32>, IdentityError> {
        let latest = self.row_as_read(realm_id, keys::encode_latest_session(user_id))?;
        let mut sessions = self.live_sessions_of(realm_id, user_id, keep)?;
        let count = u32::try_from(sessions.len()).unwrap_or(u32::MAX);
        while sessions.len() > SESSIONS_PER_WRITE {
            let surplus = sessions.split_off(sessions.len() - SESSIONS_PER_WRITE);
            let mut rows = RowChange::default();
            Self::stage_ended_sessions(&surplus, &mut rows)?;
            let written = self
                .storage
                .write_batch(realm_id, &rows.puts, &rows.deletes)
                .map_err(Self::storage_err);
            self.forget_cached_sessions(realm_id, &surplus);
            written?;
            self.after_sessions_ended(realm_id, &surplus)?;
        }
        Self::stage_ended_sessions(&sessions, &mut change)?;
        change.conditions.push(latest);

        let user = self.row_as_read(realm_id, keys::encode_user_id(user_id))?;
        if user.expected.is_some() {
            change.conditions.push(user);
            let ra_generation = self.ra_generation(realm_id, user_id)?.wrapping_add(1);
            change.puts.extend([
                (
                    keys::encode_access_generation(user_id),
                    Uuid::new_v4().as_bytes().to_vec(),
                ),
                (
                    keys::encode_ra_generation(user_id),
                    ra_generation.to_le_bytes().to_vec(),
                ),
            ]);
        }

        let written = self
            .storage
            .write_batch_if(realm_id, &change.conditions, &change.puts, &change.deletes)
            .map_err(Self::storage_err);
        if !matches!(written, Ok(false)) {
            self.forget_cached_sessions(realm_id, &sessions);
        }
        if !written? {
            return Ok(None);
        }
        self.after_sessions_ended(realm_id, &sessions)?;
        if count > 0 {
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: Some(AuditMetadata::of(&audit_metadata::SessionsRevoked {
                        user_id: user_id.as_uuid().to_string(),
                        count,
                    })),
                }),
                AuditAction::SessionsRevoked,
                "user",
                &user_id.as_uuid().to_string(),
            )?;
        }
        Ok(Some(count))
    }

    fn live_sessions_of(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<Vec<Session>, IdentityError> {
        let now = self.clock.now();
        let mut sessions = self.sessions_of_user(realm_id, user_id)?;
        sessions.retain(|s| s.is_valid(now) && Some(s.id()) != keep);
        Ok(sessions)
    }

    fn stage_ended_sessions(
        sessions: &[Session],
        change: &mut RowChange,
    ) -> Result<(), IdentityError> {
        for session in sessions {
            let mut ended = session.clone();
            ended.revoke();
            change.puts.push((
                keys::encode_session_id(ended.id()),
                Self::serialize_session(&ended)?,
            ));
            change.deletes.extend(Self::live_only_session_keys(&ended));
        }
        Ok(())
    }

    fn forget_cached_sessions(&self, realm_id: &RealmId, sessions: &[Session]) {
        for session in sessions {
            self.session_cache_invalidate(realm_id, session.id());
        }
        if !sessions.is_empty() {
            self.bump_control_epoch();
        }
    }

    fn after_sessions_ended(
        &self,
        realm_id: &RealmId,
        sessions: &[Session],
    ) -> Result<(), IdentityError> {
        sessions
            .iter()
            .try_for_each(|session| self.after_session_revoked(realm_id, session))
    }
}
