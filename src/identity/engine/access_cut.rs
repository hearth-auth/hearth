use uuid::Uuid;

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{IdpId, RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::LogoutTargets;
use crate::identity::types::{Session, SignInMethod};
use crate::storage::Precondition;

use super::{audit_metadata, EmbeddedIdentityEngine};

const SESSIONS_PER_WRITE: usize = 500;
pub(super) const ROUNDS_AGAINST_NEW_SESSIONS: usize = 3;

pub(super) struct AccessEnded {
    pub(super) sessions: u32,
    pub(super) access_generation: Uuid,
}

#[must_use]
pub(super) struct Made<T> {
    pub(super) change: T,
    after: Result<(), IdentityError>,
}

impl<T> Made<T> {
    pub(super) fn new(change: T) -> Self {
        Self {
            change,
            after: Ok(()),
        }
    }

    pub(super) fn and<E: Into<IdentityError>>(mut self, next: Result<(), E>) -> Self {
        self.after = worse_of(self.after, next.map_err(Into::into));
        self
    }

    pub(super) fn map<U>(self, to: impl FnOnce(T) -> U) -> Made<U> {
        Made {
            change: to(self.change),
            after: self.after,
        }
    }

    pub(super) fn finish(self) -> Result<T, IdentityError> {
        self.after.map(|()| self.change)
    }

    pub(super) fn answer(self) -> Result<T, IdentityError> {
        self.finish().map_err(IdentityError::after_change)
    }
}

fn worse_of(
    first: Result<(), IdentityError>,
    next: Result<(), IdentityError>,
) -> Result<(), IdentityError> {
    let (told, dropped) = match (first, next) {
        (Err(first), Err(next)) if first.change_is_done() && !next.change_is_done() => {
            (next, first)
        }
        (Err(first), Err(next)) => (first, next),
        (first, next) => return first.and(next),
    };
    if dropped.change_is_done() {
        tracing::debug!(error = %dropped, "another audit event of the same change failed");
    } else {
        tracing::warn!(error = %dropped, "another step of the same change failed");
    }
    Err(told)
}

impl Made<LogoutTargets> {
    fn add(&mut self, other: Self) {
        self.change.add(other.change);
        self.after = worse_of(std::mem::replace(&mut self.after, Ok(())), other.after);
    }
}

#[derive(Clone, Copy)]
pub(super) enum Ending<'a> {
    All,
    AllBut(&'a SessionId),
    Through(&'a IdpId),
}

impl Ending<'_> {
    fn covers(self, session: &Session) -> bool {
        match (self, session.sign_in()) {
            (Self::AllBut(kept), _) => session.id() != kept,
            (Self::Through(connector), SignInMethod::FederatedBy(provider)) => {
                provider.connector() == *connector
            }
            (Self::All, _) | (Self::Through(_), SignInMethod::Federated) => true,
            (Self::Through(_), _) => false,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct RowChange {
    pub(super) conditions: Vec<Precondition>,
    pub(super) puts: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) deletes: Vec<Vec<u8>>,
    pub(super) ends_access: bool,
}

impl RowChange {
    pub(super) fn changes_nothing(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }
}

impl RowChange {
    pub(super) fn add(&mut self, other: Self) {
        self.conditions.extend(other.conditions);
        self.puts.extend(other.puts);
        self.deletes.extend(other.deletes);
    }
}

fn generation_in(row: &Precondition) -> Uuid {
    row.expected
        .as_deref()
        .and_then(|bytes| Uuid::from_slice(bytes).ok())
        .unwrap_or_default()
}

fn combined(of_realm: Uuid, of_user: Uuid) -> Uuid {
    Uuid::from_u128(of_realm.as_u128() ^ of_user.as_u128())
}

fn count_of(sessions: &[Session]) -> u32 {
    u32::try_from(sessions.len()).unwrap_or(u32::MAX)
}

impl EmbeddedIdentityEngine {
    pub(super) fn access_generation_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(Uuid, [Precondition; 2]), IdentityError> {
        let rows = [
            self.row_as_seen(realm_id, keys::encode_realm_access_generation())?,
            self.row_as_seen(realm_id, keys::encode_access_generation(user_id))?,
        ];
        let [of_realm, of_user] = rows.each_ref().map(generation_in);
        Ok((combined(of_realm, of_user), rows))
    }

    pub(super) fn access_unchanged_since(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        started_under: Uuid,
    ) -> Result<Option<[Precondition; 2]>, IdentityError> {
        let (now, rows) = self.access_generation_rows(realm_id, user_id)?;
        Ok((now == started_under).then_some(rows))
    }

    pub(super) fn user_access_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Uuid, IdentityError> {
        self.row_as_seen(realm_id, keys::encode_access_generation(user_id))
            .map(|row| generation_in(&row))
    }

    pub(super) fn end_access_with(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ending: Ending<'_>,
        change: impl Fn() -> Result<RowChange, IdentityError>,
    ) -> Result<Made<u32>, IdentityError> {
        loop {
            if let Some(ended) = self.write_and_end_access(realm_id, user_id, ending, &change()?)? {
                return Ok(ended.map(|ended| ended.sessions));
            }
        }
    }

    pub(super) fn write_and_end_access(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ending: Ending<'_>,
        change: &RowChange,
    ) -> Result<Option<Made<AccessEnded>>, IdentityError> {
        for round in 0..=ROUNDS_AGAINST_NEW_SESSIONS {
            let last = round == ROUNDS_AGAINST_NEW_SESSIONS;
            let latest = if last {
                None
            } else {
                Some(self.row_as_seen(realm_id, keys::encode_latest_session(user_id))?)
            };
            if let Some(mut ended) = self.cut_access(realm_id, user_id, ending, change, latest)? {
                if last {
                    let late = self
                        .live_sessions_of(realm_id, user_id, ending)
                        .and_then(|late| {
                            let told = self.end_sessions(realm_id, &late)?;
                            ended.change.sessions =
                                ended.change.sessions.saturating_add(count_of(&late));
                            told.finish().map(drop)
                        });
                    ended = ended.and(late);
                }
                let audited = self.audit_ended_sessions(realm_id, user_id, ended.change.sessions);
                return Ok(Some(ended.and(audited)));
            }
            if !self.still_hold(realm_id, &change.conditions)? {
                break;
            }
        }
        Ok(None)
    }

    fn cut_access(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ending: Ending<'_>,
        change: &RowChange,
        latest: Option<Precondition>,
    ) -> Result<Option<Made<AccessEnded>>, IdentityError> {
        let mut change = change.clone();
        change.conditions.extend(latest);
        let (_, [realm_row, _]) = self.access_generation_rows(realm_id, user_id)?;
        let sessions = self.live_sessions_of(realm_id, user_id, ending)?;
        let count = count_of(&sessions);

        let of_user = Uuid::new_v4();
        let user = self.row_as_seen(realm_id, keys::encode_user_id(user_id))?;
        if user.expected.is_some() {
            change.conditions.push(user);
            let ra_generation = self.ra_generation(realm_id, user_id)?.wrapping_add(1);
            change.puts.extend([
                (
                    keys::encode_access_generation(user_id),
                    of_user.as_bytes().to_vec(),
                ),
                (
                    keys::encode_ra_generation(user_id),
                    ra_generation.to_le_bytes().to_vec(),
                ),
            ]);
        }

        let ended = self.write_and_end_sessions(realm_id, sessions, change)?;
        Ok(ended.map(|ended| {
            ended.map(|_| AccessEnded {
                sessions: count,
                access_generation: combined(generation_in(&realm_row), of_user),
            })
        }))
    }

    pub(super) fn write_and_end_sessions(
        &self,
        realm_id: &RealmId,
        mut sessions: Vec<Session>,
        mut change: RowChange,
    ) -> Result<Option<Made<LogoutTargets>>, IdentityError> {
        let surplus = sessions.split_off(sessions.len().min(SESSIONS_PER_WRITE));
        let mut told = self.end_sessions(realm_id, &surplus)?;
        Self::stage_ended_sessions(&sessions, &mut change)?;
        let written = self.write_if(realm_id, &change.conditions, &change.puts, &change.deletes);
        if !matches!(written, Ok(false)) {
            self.forget_cached_sessions(realm_id, &sessions);
        }
        if !written? {
            return match told.finish() {
                Err(e) if !e.change_is_done() => Err(e),
                _ => Ok(None),
            };
        }
        told.add(self.after_sessions_ended(realm_id, &sessions));
        Ok(Some(told))
    }

    pub(super) fn end_sessions(
        &self,
        realm_id: &RealmId,
        sessions: &[Session],
    ) -> Result<Made<LogoutTargets>, IdentityError> {
        let mut told = Made::new(LogoutTargets::default());
        for some in sessions.chunks(SESSIONS_PER_WRITE) {
            let mut rows = RowChange::default();
            Self::stage_ended_sessions(some, &mut rows)?;
            let written = self
                .storage
                .write_batch(realm_id, &rows.puts, &rows.deletes)
                .map_err(Self::storage_err);
            self.forget_cached_sessions(realm_id, some);
            written?;
            told.add(self.after_sessions_ended(realm_id, some));
        }
        Ok(told)
    }

    fn audit_ended_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        count: u32,
    ) -> Result<(), IdentityError> {
        if count == 0 {
            return Ok(());
        }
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
        Ok(())
    }

    pub(super) fn live_sessions_of(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ending: Ending<'_>,
    ) -> Result<Vec<Session>, IdentityError> {
        let now = self.clock.now();
        let mut sessions = self.sessions_of_user(realm_id, user_id)?;
        let ended_sign_ins: Vec<SessionId> = sessions
            .iter()
            .filter(|s| !s.is_app() && ending.covers(s))
            .map(|s| s.browser().clone())
            .collect();
        sessions.retain(|s| {
            let with_its_sign_in = matches!(ending, Ending::Through(_))
                && s.is_app()
                && ended_sign_ins.contains(s.browser());
            s.is_valid(now) && (ending.covers(s) || with_its_sign_in)
        });
        Ok(sessions)
    }

    pub(super) fn stage_ended_sessions(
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

    pub(super) fn forget_cached_sessions(&self, realm_id: &RealmId, sessions: &[Session]) {
        for session in sessions {
            self.session_cache_invalidate(realm_id, session.id());
        }
        if !sessions.is_empty() {
            self.bump_control_epoch();
        }
    }

    pub(super) fn after_sessions_ended(
        &self,
        realm_id: &RealmId,
        sessions: &[Session],
    ) -> Made<LogoutTargets> {
        let mut told = Made::new(LogoutTargets::default());
        for session in sessions {
            told = told.and(self.after_session_revoked(realm_id, session));
            if !session.is_revoked() {
                let targets =
                    self.tell_clients_of_logout(realm_id, session.id(), session.user_id());
                told.change.add(targets);
            }
        }
        told
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::StorageError;

    #[test]
    fn a_step_that_failed_is_told_before_an_event_that_is_late() {
        let late = || Err(IdentityError::from(StorageError::DiskFull).after_change());
        let undone = || Err(IdentityError::from(StorageError::InvalidRange));
        let told = |made: Made<LogoutTargets>| match made.finish() {
            Err(IdentityError::Storage(e)) => e.to_string(),
            other => panic!("{other:?}"),
        };
        let new = || Made::new(LogoutTargets::default());
        let added = |mut first: Made<LogoutTargets>, next| {
            first.add(next);
            first
        };
        let expected = StorageError::InvalidRange.to_string();
        for made in [
            new().and::<IdentityError>(late()).and(undone()),
            new().and::<IdentityError>(undone()).and(late()),
            added(new().and(late()), new().and(undone())),
            added(new().and(undone()), new().and(late())),
        ] {
            assert_eq!(told(made), expected);
        }
    }

    #[test]
    fn of_two_failures_of_the_same_kind_the_first_is_told() {
        for late in [false, true] {
            let failed = |e: StorageError| {
                let e = IdentityError::from(e);
                Err(if late { e.after_change() } else { e })
            };
            let Err(told) = worse_of(
                failed(StorageError::DiskFull),
                failed(StorageError::InvalidRange),
            ) else {
                panic!("both failed");
            };
            assert_eq!(told.change_is_done(), late);
            let told = told.to_string();
            assert!(
                told.contains(&StorageError::DiskFull.to_string()),
                "late={late}: {told}"
            );
        }
    }

    #[test]
    fn a_change_with_conditions_only_changes_nothing() {
        let row = || b"row".to_vec();
        let mut change = RowChange {
            conditions: vec![Precondition::absent(row())],
            ..RowChange::default()
        };
        assert!(change.changes_nothing());
        change.puts.push((row(), row()));
        assert!(!change.changes_nothing());
        change.puts.clear();
        change.deletes.push(row());
        assert!(!change.changes_nothing());
    }

    #[test]
    fn each_new_generation_of_the_user_or_the_realm_gives_a_new_combination() {
        let (realm, user) = (Uuid::from_u128(u128::MAX), Uuid::from_u128(1));
        let before = combined(realm, user);
        assert_ne!(before, combined(realm, Uuid::from_u128(2)));
        assert_ne!(before, combined(Uuid::from_u128(u128::MAX - 1), user));
        assert_ne!(before, combined(Uuid::nil(), user));
    }
}
