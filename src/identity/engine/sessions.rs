use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::audit::{Actor, AuditAction, AuditContext, AuditError, AuditMetadata, CreateAuditEvent};
use crate::core::{ClientId, RealmId, SessionId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::StoredGrantFamily;
use crate::identity::prelude::*;
use crate::identity::types::{
    AuthTime, MfaProof, Session, SessionContext, SessionLimitPolicy, SessionLimits, SessionOrigin,
    SignInMethod, UserStatus,
};
use crate::storage::{Precondition, RowWrite};

use super::access_cut::{Ending, Made, RowChange};
use super::failed_sign_ins::{Account, Step};
use super::write_if::ATTEMPTS_ON_UNCHANGED_ROWS;
use super::{advisory_lock, audit_metadata, EmbeddedIdentityEngine};

pub(super) type SessionRows = Vec<(Vec<u8>, Vec<u8>)>;

pub(super) const SESSION_PAGE_WALK_MAX: usize = 2_000;

#[derive(Default)]
pub(super) struct CreatedIndexWalk {
    pub(super) sessions: Vec<Session>,
    pub(super) first_walked: Option<SessionId>,
    pub(super) last_walked: Option<SessionId>,
    pub(super) more: bool,
}

pub(super) const SESSION_CACHE_MAX: usize = 4096;

pub(super) type SignInTime = (Option<Timestamp>, AuthTime);

pub(super) enum Admission<'a> {
    SignIn,
    App {
        signed_in: SignInTime,
        approved_in: Option<&'a SessionId>,
    },
}

impl EmbeddedIdentityEngine {
    pub(super) fn serialize_session(session: &Session) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(&session.to_storage_record())
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn deserialize_session(bytes: &[u8]) -> Result<Session, IdentityError> {
        crate::identity::types::session::decode_session_record(bytes)
            .map(Session::from_storage_record)
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn load_session_raw(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        Ok(self
            .load_session_row(realm_id, session_id)?
            .map(|(session, _)| session))
    }

    pub(super) fn session_or_agreed_absence(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        self.row_or_agreed_absence(realm_id, keys::encode_session_id(session_id))?;
        self.load_session_raw(realm_id, session_id)
    }

    pub(super) fn load_session_row(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<(Session, Precondition)>, IdentityError> {
        let key = keys::encode_session_id(session_id);
        let Some(data) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let session = Self::deserialize_session(&data)?;
        Ok(Some((session, Precondition::unchanged(key, data))))
    }

    pub(super) fn slid_session_rows(session: &Session) -> Result<SessionRows, IdentityError> {
        Ok(vec![
            (
                keys::encode_session_id(session.id()),
                Self::serialize_session(session)?,
            ),
            (keys::encode_live_session(session.id()), Vec::new()),
        ])
    }

    pub(super) fn recache_session(&self, realm_id: &RealmId, session: &Session) {
        if session.is_valid(self.clock.now()) {
            self.session_cache_insert(realm_id, session);
        } else {
            self.session_cache_invalidate(realm_id, session.id());
        }
    }

    pub(super) fn persist_session(
        &self,
        realm_id: &RealmId,
        session: &Session,
    ) -> Result<(), IdentityError> {
        self.persist_session_with(realm_id, session, Vec::new())
    }

    pub(super) fn session_created_index_puts(session: &Session) -> [(Vec<u8>, Vec<u8>); 2] {
        keys::session_created_keys(session.id(), session.created_at()).map(|key| (key, Vec::new()))
    }

    pub(super) fn live_only_session_keys(session: &Session) -> [Vec<u8>; 3] {
        let [ascending, descending] =
            keys::session_created_keys(session.id(), session.created_at());
        [
            keys::encode_live_session(session.id()),
            ascending,
            descending,
        ]
    }

    pub(super) fn persist_session_with(
        &self,
        realm_id: &RealmId,
        session: &Session,
        extra: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), IdentityError> {
        let session_bytes = Self::serialize_session(session)?;
        let id_key = keys::encode_session_id(session.id());
        let mut batch = Vec::with_capacity(2 + extra.len());
        batch.push((id_key, session_bytes));
        if session.is_revoked() {
            batch.extend(extra);
            self.storage
                .write_batch(realm_id, &batch, &Self::live_only_session_keys(session))
                .map_err(Self::storage_err)?;
        } else {
            batch.push((keys::encode_live_session(session.id()), Vec::new()));
            batch.extend(extra);
            self.storage
                .put_batch(realm_id, &batch)
                .map_err(Self::storage_err)?;
        }
        self.recache_session(realm_id, session);
        Ok(())
    }

    pub(super) fn session_cache_insert(&self, realm_id: &RealmId, session: &Session) {
        let gen_before_read = self.session_cache_gen.load(Ordering::SeqCst);
        let now = self.clock.now();
        match self.load_session_raw(realm_id, session.id()) {
            Ok(Some(stored)) if stored.is_live(now, self.session_limits(realm_id)) => {
                self.session_cache_fill(realm_id, &Arc::new(stored), gen_before_read);
            }
            _ => self.session_cache_invalidate(realm_id, session.id()),
        }
    }

    pub(super) fn session_cache_fill(
        &self,
        realm_id: &RealmId,
        session: &Arc<Session>,
        gen_before_read: u64,
    ) {
        if self.session_cache.load().len() >= SESSION_CACHE_MAX {
            return;
        }
        let key = (realm_id.clone(), session.id().clone());
        self.session_cache.rcu(|map| {
            let mut m = HashMap::clone(map);
            if self.session_cache_gen.load(Ordering::SeqCst) == gen_before_read {
                m.insert(key.clone(), Arc::clone(session));
            }
            m
        });
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.session_cache_gen.load(Ordering::SeqCst) != gen_before_read {
            self.session_cache_evict(realm_id, session.id());
        }
    }

    pub(super) fn session_cache_invalidate(&self, realm_id: &RealmId, session_id: &SessionId) {
        self.session_cache_gen.fetch_add(1, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.session_cache_evict(realm_id, session_id);
    }

    pub(super) fn get_session_arc(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Arc<Session>>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.session_lookup",
                "hearth.session_id" = %session_id,
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        self.require_serving_reads()?;

        let now = self.clock.now();
        let limits = self.session_limits(realm_id);

        let cache_key = (realm_id.clone(), session_id.clone());
        {
            let cache = self.session_cache.load();
            if let Some(s) = cache.get(&cache_key) {
                let arc = Arc::clone(s);
                drop(cache);
                if arc.is_live(now, limits) {
                    return Ok(Some(arc));
                }
                self.session_cache_evict(realm_id, session_id);
            }
        }

        let gen_before_read = self.session_cache_gen.load(Ordering::SeqCst);
        let session = self.load_session_raw(realm_id, session_id)?;
        match session {
            Some(s) if s.is_live(now, limits) => {
                let arc = Arc::new(s);
                self.session_cache_fill(realm_id, &arc, gen_before_read);
                Ok(Some(arc))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn session_cache_evict(&self, realm_id: &RealmId, session_id: &SessionId) {
        let key = (realm_id.clone(), session_id.clone());
        if !self.session_cache.load().contains_key(&key) {
            return;
        }
        self.session_cache.rcu(|map| {
            let mut m = HashMap::clone(map);
            m.remove(&key);
            m
        });
    }

    pub(super) fn evict_session_by_policy(
        &self,
        realm_id: &RealmId,
        session: &Session,
        unchanged: Precondition,
        reason: &'static str,
    ) -> Result<bool, IdentityError> {
        let _ending = crate::storage::ending_access();
        let mut evicted = session.clone();
        evicted.revoke();
        let row = (unchanged.key.clone(), Self::serialize_session(&evicted)?);
        let [ascending, descending] =
            keys::session_created_keys(evicted.id(), evicted.created_at());
        let live_key = keys::encode_live_session(evicted.id());
        if !self.write_if(
            realm_id,
            &[unchanged],
            &[row],
            &[live_key, ascending, descending],
        )? {
            return Ok(false);
        }
        self.session_cache_invalidate(realm_id, evicted.id());
        let ctx = crate::audit::context::AuditContext {
            actor: crate::audit::context::Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::SessionPolicyEviction {
                user_id: evicted.user_id().as_uuid().to_string(),
                session_id: evicted.id().as_uuid().to_string(),
                reason,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            crate::audit::AuditAction::SessionEvicted,
            "session",
            &evicted.id().as_uuid().to_string(),
        )?;
        Ok(true)
    }

    pub fn sweep_expired_sessions(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        let (has_idle, has_abs) = if let Ok(Some(realm)) = self.get_realm(realm_id) {
            (
                realm.config().idle_timeout_secs.is_some(),
                realm.config().absolute_timeout_secs.is_some(),
            )
        } else {
            return Ok(0);
        };
        if !has_idle && !has_abs {
            return Ok(0);
        }
        let now = self.clock.now();
        let limits = self.session_limits(realm_id);
        let mut evicted: u64 = 0;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let live_keys = self.live_session_keys_after(
                realm_id,
                after.as_deref(),
                crate::core::MAX_PAGE_LIMIT as usize,
            )?;
            let Some(last) = live_keys.last() else {
                break;
            };
            after = Some(last.clone());
            for live_key in &live_keys {
                let Some((session, unchanged)) = self.live_session_row(realm_id, live_key)? else {
                    continue;
                };
                let Some(reason) = session.limit_reached(now, limits) else {
                    continue;
                };
                if session.is_valid(now)
                    && matches!(
                        self.evict_session_by_policy(realm_id, &session, unchanged, reason),
                        Ok(true)
                    )
                {
                    evicted += 1;
                }
            }
        }
        Ok(evicted)
    }

    pub(super) fn bulk_revoke_sessions(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.storage
            .put(
                realm_id,
                &keys::encode_realm_access_generation(),
                uuid::Uuid::new_v4().as_bytes(),
            )
            .map_err(Self::storage_err)?;
        let mut failed = None;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let live_keys = self.live_session_keys_after(
                realm_id,
                after.as_deref(),
                crate::core::MAX_PAGE_LIMIT as usize,
            )?;
            let Some(last) = live_keys.last() else {
                break;
            };
            after = Some(last.clone());
            for live_key in &live_keys {
                let ended = self
                    .live_session_record(realm_id, live_key)
                    .and_then(|session| {
                        let Some(mut session) = session else {
                            return Ok(());
                        };
                        session.revoke();
                        let written = self.persist_session(realm_id, &session);
                        self.session_cache_invalidate(realm_id, session.id());
                        written
                    });
                if let Err(e) = ended {
                    failed.get_or_insert(e);
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    pub(super) fn live_session_keys_after(
        &self,
        realm_id: &RealmId,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        self.prefix_keys_after(realm_id, &keys::live_session_scan_prefix(), after, limit)
    }

    pub(crate) fn session_page_walk(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
        walk_max: usize,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError> {
        use crate::identity::search::{SessionPageCursor, SortDir};

        let limit = limit.clamp(1, crate::core::MAX_PAGE_LIMIT) as usize;
        let total = self
            .storage
            .count_prefix(realm_id, &keys::live_session_scan_prefix(), 0)
            .map_err(Self::storage_err)?;
        let other = match dir {
            SortDir::Asc => SortDir::Desc,
            SortDir::Desc => SortDir::Asc,
        };
        let (cursor_id, backward) = match cursor {
            SessionPageCursor::First => (None, false),
            SessionPageCursor::After(id) => (Some(id), false),
            SessionPageCursor::Before(id) => (Some(id), true),
        };
        let cursor_session = match cursor_id {
            Some(id) => self.load_session_raw(realm_id, id)?,
            None => None,
        };
        let (walk_dir, backward) = if backward && cursor_session.is_some() {
            (other, true)
        } else {
            (dir, false)
        };
        let start_after = cursor_session
            .as_ref()
            .map(|s| keys::encode_session_created(s.id(), s.created_at(), walk_dir));

        let mut walk = self.walk_created_index(
            realm_id,
            walk_dir,
            start_after.as_deref(),
            status,
            limit,
            walk_max,
        )?;
        let cursor_id = cursor_session.map(|s| s.id().clone());
        let (prev, next) = if backward {
            walk.sessions.reverse();
            let prev = if walk.more { walk.last_walked } else { None };
            (prev, walk.first_walked.or(cursor_id))
        } else {
            let prev = cursor_id.map(|c| walk.first_walked.unwrap_or(c));
            let next = if walk.more { walk.last_walked } else { None };
            (prev, next)
        };
        Ok(crate::identity::search::SessionCursorPage {
            sessions: walk.sessions,
            prev,
            next,
            total,
        })
    }

    pub(super) fn walk_created_index(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        after: Option<&[u8]>,
        status: crate::identity::search::SessionStatusFilter,
        limit: usize,
        walk_max: usize,
    ) -> Result<CreatedIndexWalk, IdentityError> {
        use crate::identity::search::SessionStatusFilter;

        let now = self.clock.now().as_micros();
        let prefix = keys::session_created_scan_prefix(dir);
        let walk_max = walk_max.max(1);
        let mut walk = CreatedIndexWalk::default();
        let mut walked = 0usize;
        let mut after = after.map(<[u8]>::to_vec);
        'walk: loop {
            let want = (walk_max - walked).min(crate::core::MAX_PAGE_LIMIT as usize) + 1;
            let batch = self.prefix_keys_after(realm_id, &prefix, after.as_deref(), want)?;
            let short = batch.len() < want;
            for key in batch {
                if walked >= walk_max || walk.sessions.len() >= limit {
                    walk.more = true;
                    break 'walk;
                }
                walked += 1;
                if let Some(id) = keys::session_id_of_created_key(&key, dir) {
                    if walk.first_walked.is_none() {
                        walk.first_walked = Some(id.clone());
                    }
                    if let Some(session) = self.load_session_raw(realm_id, &id)? {
                        let active = session.expires_at().as_micros() > now;
                        let keep = !session.is_revoked()
                            && match status {
                                SessionStatusFilter::Active => active,
                                SessionStatusFilter::Expired => !active,
                                SessionStatusFilter::All => true,
                            };
                        if keep {
                            walk.sessions.push(session);
                        }
                    }
                    walk.last_walked = Some(id);
                }
                after = Some(key);
            }
            if short {
                break;
            }
        }
        Ok(walk)
    }

    pub(super) fn prefix_keys_after(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        let end = keys::prefix_end(prefix);
        let start = after.map_or_else(
            || prefix.to_vec(),
            |key| {
                let mut next = key.to_vec();
                next.push(0);
                next
            },
        );
        let mut found = Vec::with_capacity(limit.min(crate::core::MAX_PAGE_LIMIT as usize + 1));
        self.storage
            .visit_keys(realm_id, &start, &end, &mut |key| {
                found.push(key.to_vec());
                if found.len() >= limit {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .map_err(Self::storage_err)?;
        Ok(found)
    }

    fn live_session_row(
        &self,
        realm_id: &RealmId,
        live_key: &[u8],
    ) -> Result<Option<(Session, Precondition)>, IdentityError> {
        let Some(record_key) = keys::session_record_key_of_live(live_key) else {
            return Ok(None);
        };
        let Some(bytes) = self
            .storage
            .get(realm_id, &record_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let session = Self::deserialize_session(&bytes)?;
        let unchanged = Precondition::unchanged(record_key, bytes);
        Ok((!session.is_revoked()).then_some((session, unchanged)))
    }

    pub(super) fn live_session_record(
        &self,
        realm_id: &RealmId,
        live_key: &[u8],
    ) -> Result<Option<Session>, IdentityError> {
        let row = self.live_session_row(realm_id, live_key)?;
        Ok(row.map(|(session, _)| session))
    }

    pub(crate) fn create_derived_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        mfa_proof: MfaProof,
        signed_in: SignInTime,
        access_generation: uuid::Uuid,
        approved_in: Option<&SessionId>,
        ip_address: Option<String>,
    ) -> Result<Session, IdentityError> {
        let refused = |reason: &str| IdentityError::InvalidGrant {
            reason: reason.to_string(),
        };
        if self
            .get_user(realm_id, user_id)?
            .is_some_and(|user| !user.required_actions().is_empty())
        {
            return Err(refused("the user has to finish a required action first"));
        }
        self.create_session_gated(
            realm_id,
            user_id,
            access_generation,
            &SessionContext {
                ip_address,
                mfa_proof,
                ..SessionContext::default()
            },
            &Admission::App {
                signed_in,
                approved_in,
            },
        )
        .map_err(|e| match e {
            IdentityError::SessionNotFound => {
                refused("the session that approved this grant has ended")
            }
            IdentityError::Unauthorized | IdentityError::UserNotVerified => {
                refused("the user's access ended after this grant was approved")
            }
            other => other,
        })
    }

    fn check_session_quota(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        let max = self
            .get_realm(realm_id)?
            .and_then(|realm| realm.config().quotas.as_ref()?.max_sessions);
        match max {
            Some(max) => {
                let prefix = keys::session_id_scan_prefix();
                self.check_resource_quota(realm_id, "sessions", &prefix, max)
            }
            None => Ok(()),
        }
    }

    pub(super) fn create_session_gated(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        proved_under: uuid::Uuid,
        context: &SessionContext,
        admission: &Admission<'_>,
    ) -> Result<Session, IdentityError> {
        let mut attempts = 0;
        loop {
            let (generation, [realm_row, generation_row]) =
                self.access_generation_rows(realm_id, user_id)?;
            self.require_active_realm(realm_id)?;

            self.check_session_quota(realm_id)?;
            self.check_provider_sign_in(realm_id, user_id, context)?;

            if matches!(admission, Admission::SignIn) {
                if self.network_list_refuses(realm_id, context.ip_address.as_deref())? {
                    let method = context.sign_in.label().unwrap_or("session");
                    self.audit_network_refusal(
                        realm_id,
                        Account::Known(user_id),
                        Step::First(method),
                        None,
                        context.ip_address.as_deref(),
                    );
                    return Err(IdentityError::Unauthorized);
                }
                self.check_mfa_policy(realm_id, user_id, None, context.mfa_proof)?;
            }

            if proved_under != generation {
                self.audit_refused_session(realm_id, user_id, context, admission, "access_ended");
                return Err(IdentityError::Unauthorized);
            }
            let (user, user_row) = self
                .load_user_row(realm_id, user_id)?
                .ok_or(IdentityError::UserNotFound)?;
            let refusal = match user.status() {
                UserStatus::Active => None,
                UserStatus::PendingVerification => {
                    Some(("account_unverified", IdentityError::UserNotVerified))
                }
                UserStatus::Disabled => Some(("account_disabled", IdentityError::Unauthorized)),
            };
            if let Some((reason, error)) = refusal {
                self.audit_refused_session(realm_id, user_id, context, admission, reason);
                return Err(error);
            }

            let mut change = RowChange {
                conditions: vec![realm_row, generation_row, user_row],
                ..RowChange::default()
            };
            let mut old_sign_in = None;
            let session = match admission {
                Admission::SignIn => {
                    self.check_held_second_factors(realm_id, user_id, context)?;
                    let named = context.replaces.as_ref();
                    change
                        .conditions
                        .extend(self.replaced_and_unseen(realm_id, named)?);
                    let renewal = self.renewal_of(realm_id, user_id, named)?;
                    let replaces = renewal.as_ref().map(|renewal| renewal.old.id());
                    change
                        .conditions
                        .extend(self.enforce_session_limit(realm_id, user_id, replaces)?);
                    let origin = if let Some(renewal) = renewal {
                        change.add(renewal.change);
                        let browser = renewal.old.browser().clone();
                        old_sign_in = Some(renewal.old);
                        SessionOrigin::SignInAgain { browser }
                    } else {
                        SessionOrigin::SignIn
                    };
                    self.new_session(realm_id, user_id, context, origin)?
                }
                Admission::App {
                    signed_in: (signed_in_at, auth_time),
                    approved_in,
                } => {
                    let (origin, browser_row) = self.app_session_origin(realm_id, *approved_in)?;
                    change.conditions.extend(browser_row);
                    self.new_session(realm_id, user_id, context, origin)?
                        .with_sign_in_time(*signed_in_at)
                        .with_auth_time(*auth_time)
                }
            };
            if self.persist_new_session(realm_id, user_id, context, &session, &change)? {
                if context.sign_in.label().is_some() {
                    crate::metrics::metrics().count_sign_in(realm_id, "success");
                }
                if let Some(old_sign_in) = old_sign_in {
                    let old_sign_in = [old_sign_in];
                    self.forget_cached_sessions(realm_id, &old_sign_in);
                    self.after_sessions_ended(realm_id, &old_sign_in).finish()?;
                } else {
                    self.end_sign_in_of_another_user(realm_id, user_id, context.replaces.as_ref())?;
                }
                return Ok(session);
            }
            if self.still_hold(realm_id, &change.conditions)? {
                attempts += 1;
                if attempts == ATTEMPTS_ON_UNCHANGED_ROWS {
                    return Err(Self::rows_differ_from_leader());
                }
            }
        }
    }

    fn audit_refused_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
        admission: &Admission<'_>,
        reason: &str,
    ) {
        let told_by_the_callback = context.mfa_proof == crate::identity::MfaProof::None
            && matches!(
                context.sign_in,
                SignInMethod::Federated | SignInMethod::FederatedBy(_)
            );
        if told_by_the_callback || !matches!(admission, Admission::SignIn) {
            return;
        }
        if let Some(method) = context.sign_in.label() {
            let account = Account::Known(user_id);
            let address = context.ip_address.as_deref();
            self.audit_failed_sign_in(realm_id, account, Step::First(method), reason, address);
        }
    }

    fn check_provider_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<(), IdentityError> {
        let SignInMethod::FederatedBy(provider) = context.sign_in else {
            return Ok(());
        };
        self.check_allowed_auth_method(realm_id, "federation")?;
        let now = self.clock.now();
        if provider.until().is_some_and(|until| until <= now) {
            return Err(IdentityError::FederationInvalidState);
        }
        let connector = provider.connector();
        let row = keys::encode_federation_ext_fwd_key(user_id, &connector);
        if self.get_idp(realm_id, &connector)?.is_none()
            || self.row_as_seen(realm_id, row)?.expected.is_none()
        {
            return Err(IdentityError::FederationNotLinked);
        }
        Ok(())
    }

    fn app_session_origin(
        &self,
        realm_id: &RealmId,
        approved_in: Option<&SessionId>,
    ) -> Result<(SessionOrigin, Option<Precondition>), IdentityError> {
        let now = self.clock.now();
        let Some(approved_in) = approved_in else {
            return Ok((SessionOrigin::App { browser: None }, None));
        };
        let (approver, unchanged) = self
            .load_session_row(realm_id, approved_in)?
            .filter(|(approver, _)| approver.is_live(now, self.session_limits(realm_id)))
            .ok_or(IdentityError::SessionNotFound)?;
        let browser = Some(self.browser_of(realm_id, &approver)?);
        Ok((SessionOrigin::App { browser }, Some(unchanged)))
    }

    pub(super) fn session_limits(&self, realm_id: &RealmId) -> SessionLimits {
        self.session_limits_cache
            .load()
            .get(realm_id)
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn after_session_revoked(
        &self,
        realm_id: &RealmId,
        session: &Session,
    ) -> Result<(), IdentityError> {
        let session_id = session.id();
        let mut revoked = Made::new(());
        match self.families_of_session(realm_id, session_id) {
            Ok(families) => {
                for family_id in &families {
                    revoked = revoked.and(self.revoke_family(realm_id, family_id).map(drop));
                }
            }
            Err(e) => revoked = revoked.and(Err(e)),
        }

        let audit_ctx = AuditContext {
            actor: Actor::User(session.user_id().clone()),
            metadata: None,
        };
        let audited = self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::SessionRevoked,
            "session",
            &session_id.as_uuid().to_string(),
        );
        revoked.and(audited).finish()
    }

    fn name_of_opened_app(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<String>, IdentityError> {
        let prefix = keys::encode_session_grant_family_prefix(session_id);
        let families = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        for entry in &families {
            let Ok(family_id) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                continue;
            };
            let family = self
                .storage
                .get(realm_id, &keys::encode_grant_family(family_id))
                .map_err(Self::storage_err)?
                .and_then(|row| serde_json::from_slice::<StoredGrantFamily>(&row).ok());
            let Some(client_id) = family.and_then(|family| family.client_id) else {
                continue;
            };
            if let Some(client) = self.get_client(realm_id, &client_id)? {
                return Ok(Some(client.client_name().to_string()));
            }
        }
        Ok(None)
    }

    pub(super) fn sessions_of_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<Session>, IdentityError> {
        let prefix = keys::encode_user_sessions_prefix(user_id);
        let end = keys::prefix_end(&prefix);

        let index_entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Session> = Vec::new();
        for entry in &index_entries {
            let key_str = String::from_utf8_lossy(&entry.key);
            let Some(session_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(session_uuid) = session_uuid_str.parse::<uuid::Uuid>() else {
                continue;
            };
            let session_id = SessionId::new(session_uuid);
            let session_key = keys::encode_session_id(&session_id);
            if let Some(data) = self
                .storage
                .get(realm_id, &session_key)
                .map_err(Self::storage_err)?
            {
                let session: Session = Self::deserialize_session(&data)?;
                all.push(session);
            }
        }

        Ok(all)
    }

    pub(super) fn check_grant_mfa_policy(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
        proof: MfaProof,
    ) -> Result<(), IdentityError> {
        self.check_mfa_policy(realm_id, user_id, client_id, proof)
            .map_err(|e| match e {
                IdentityError::MfaRequired => IdentityError::InvalidGrant {
                    reason: "a second factor is now required; the user has to sign in again"
                        .to_string(),
                },
                other => other,
            })
    }

    pub(super) fn check_mfa_policy(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
        proof: MfaProof,
    ) -> Result<(), IdentityError> {
        if !proof.satisfies_mfa_required()
            && self.effective_mfa_requirement(realm_id, user_id, client_id)?
        {
            return Err(IdentityError::MfaRequired);
        }

        if !proof.satisfies_webauthn_required() {
            if let Some(realm) = self.get_realm(realm_id)? {
                if realm.config().webauthn_required.unwrap_or(false) {
                    return Err(IdentityError::MfaRequired);
                }
            }
        }
        Ok(())
    }

    fn check_held_second_factors(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<(), IdentityError> {
        let owed =
            self.second_factors(realm_id, user_id)?
                .owed(context.sign_in, context.mfa_proof, false);
        if owed.is_some() {
            return Err(IdentityError::MfaRequired);
        }
        Ok(())
    }

    fn enforce_session_limit(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_sign_in: Option<&SessionId>,
    ) -> Result<Option<Precondition>, IdentityError> {
        if let Some(realm) = self.get_realm(realm_id)? {
            if let Some(limit) = realm.config().max_concurrent_sessions {
                let policy = realm.config().session_over_limit_policy.clone();
                let lock_key = format!("{}:{}", realm_id.as_uuid(), user_id.as_uuid());

                let user_lock =
                    advisory_lock::AdvisoryLock::acquire(&self.session_limit_locks, &lock_key);
                let _guard = user_lock.hold();

                let latest_key = keys::encode_latest_session(user_id);
                let latest = self
                    .storage
                    .get(realm_id, &latest_key)
                    .map_err(Self::storage_err)?;
                let now = self.clock.now();
                let limits = self.session_limits(realm_id);
                let mut live = self.sessions_of_user(realm_id, user_id)?;
                live.retain(|s| {
                    s.is_sign_in() && s.is_live(now, limits) && Some(s.id()) != old_sign_in
                });
                let active = u32::try_from(live.len()).unwrap_or(u32::MAX);

                if active >= limit {
                    let (evicted, required) = match &policy {
                        SessionLimitPolicy::RejectNew => {
                            let ctx = AuditContext {
                                actor: Actor::User(user_id.clone()),
                                metadata: Some(AuditMetadata::of(
                                    &audit_metadata::SessionLimitReached {
                                        user_id: user_id.as_uuid().to_string(),
                                        evicted: 0,
                                        policy: "reject_new",
                                        limit,
                                    },
                                )),
                            };
                            self.record_audit(
                                realm_id,
                                Some(&ctx),
                                AuditAction::SessionLimitEnforced,
                                "session",
                                &user_id.as_uuid().to_string(),
                            )?;
                            return Err(IdentityError::SessionLimitExceeded { limit, active });
                        }
                        SessionLimitPolicy::EvictOldest => {
                            let to_evict = (active + 1 - limit) as usize;
                            live.sort_by_key(Session::created_at);
                            let mut evicted = 0u32;
                            for s in live.iter().take(to_evict) {
                                match self.revoke_session(realm_id, s.id()) {
                                    Ok(()) => evicted += 1,
                                    Err(e) => tracing::error!(
                                        error = %e,
                                        session_id = %s.id().as_uuid(),
                                        user_id = %user_id.as_uuid(),
                                        "session-limit eviction failed; the new \
                                         session will be refused rather than \
                                         admitted over the limit"
                                    ),
                                }
                            }
                            (evicted, u32::try_from(to_evict).unwrap_or(u32::MAX))
                        }
                    };

                    let ctx = AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: Some(AuditMetadata::of(&audit_metadata::SessionLimitReached {
                            user_id: user_id.as_uuid().to_string(),
                            evicted,
                            policy: "evict_oldest",
                            limit,
                        })),
                    };
                    self.record_audit(
                        realm_id,
                        Some(&ctx),
                        AuditAction::SessionLimitEnforced,
                        "session",
                        &user_id.as_uuid().to_string(),
                    )?;

                    if evicted < required {
                        return Err(IdentityError::SessionLimitExceeded { limit, active });
                    }
                }
                return Ok(Some(Precondition {
                    key: latest_key,
                    expected: latest,
                }));
            }
        }
        Ok(None)
    }

    fn new_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
        origin: SessionOrigin,
    ) -> Result<Session, IdentityError> {
        let limits = self
            .get_realm(realm_id)?
            .map(|realm| SessionLimits::of(realm.config()))
            .unwrap_or_default();
        let now = self.clock.now();
        Ok(Session::new(
            SessionId::new(crate::core::random_secret_uuid()),
            user_id.clone(),
            now,
            now.add_micros(limits.ttl_or(self.config.session.ttl_micros)),
            context,
            limits,
            origin,
        ))
    }

    fn persist_new_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
        session: &Session,
        change: &RowChange,
    ) -> Result<bool, IdentityError> {
        let session_id = session.id();
        let session_bytes = Self::serialize_session(session)?;
        let mut session_kvs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (keys::encode_session_id(session_id), session_bytes),
            (keys::encode_live_session(session_id), Vec::new()),
            (keys::encode_user_session(user_id, session_id), Vec::new()),
            (
                keys::encode_session_child(session.browser(), session_id),
                Vec::new(),
            ),
        ];
        session_kvs.extend(change.puts.iter().cloned());
        session_kvs.extend(Self::session_created_index_puts(session));
        session_kvs.push((
            keys::encode_latest_session(user_id),
            session_id.as_uuid().as_bytes().to_vec(),
        ));

        let session_audit_ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::NewSession {
                ip: context.ip_address.as_deref(),
                ua: context.user_agent_raw.as_deref(),
                method: context.sign_in.label(),
                second_factor: context.second_factor_label(),
            })),
        };
        let audit_request = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: Actor::User(user_id.clone()).label(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: session_id.as_uuid().to_string(),
            metadata: session_audit_ctx.metadata.clone(),
        };

        let mut conditions = change.conditions.clone();
        conditions.push(Precondition::absent(keys::encode_session_id(session_id)));
        let rows = RowWrite {
            conditions: &conditions,
            puts: &session_kvs,
            deletes: &change.deletes,
        };
        let merged = self.audit.with_pending_append(&audit_request, rows);

        match merged {
            Ok(pending) => {
                let durable = self.storage.await_batch_durable(pending.handle);
                if durable.is_err() {
                    (pending.on_failure)();
                } else {
                    (pending.on_success)();
                }
                durable.map_err(Self::storage_err)?;
            }
            Err(AuditError::WriteRefused) => return Ok(false),
            Err(e) => {
                let supported = !matches!(e, AuditError::MergedAppendNotSupported);
                if supported {
                    tracing::warn!(
                        error = %e,
                        "audit pre-enqueue failed for SessionCreated (LogOnly); \
                         falling back to session-only write"
                    );
                }
                let Some(handle) = self
                    .storage
                    .enqueue_write_batch_if(realm_id, rows.conditions, rows.puts, rows.deletes)
                    .map_err(Self::storage_err)?
                else {
                    let stored = self.row_as_seen(realm_id, keys::encode_session_id(session_id))?;
                    return Ok(stored.expected.is_some());
                };
                self.storage
                    .await_batch_durable(handle)
                    .map_err(Self::storage_err)?;
                if supported {
                    crate::audit::record::record(self.audit.as_ref(), &audit_request);
                } else {
                    self.record_audit(
                        realm_id,
                        Some(&session_audit_ctx),
                        AuditAction::SessionCreated,
                        "session",
                        &session_id.as_uuid().to_string(),
                    )?;
                }
            }
        }
        if session.is_valid(self.clock.now()) {
            self.session_cache_insert(realm_id, session);
        } else {
            self.session_cache_invalidate(realm_id, session.id());
        }
        Ok(true)
    }
}

impl SessionEngine for EmbeddedIdentityEngine {
    fn create_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<Session, IdentityError> {
        let access_generation = self.access_generation(realm_id, user_id)?;
        self.start_session(realm_id, user_id, access_generation, context)
    }

    fn start_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        access_generation: uuid::Uuid,
        context: &SessionContext,
    ) -> Result<Session, IdentityError> {
        self.create_session_gated(
            realm_id,
            user_id,
            access_generation,
            context,
            &Admission::SignIn,
        )
    }

    fn access_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<uuid::Uuid, IdentityError> {
        self.access_generation_rows(realm_id, user_id)
            .map(|(generation, _)| generation)
    }

    fn get_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        Ok(self
            .get_session_arc(realm_id, session_id)?
            .map(|arc| (*arc).clone()))
    }

    fn session_to_end(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        self.session_or_agreed_absence(realm_id, session_id)
    }

    fn require_new_sign_in(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        self.end_sign_in_and_keep_its_apps(realm_id, session_id)
    }

    fn revoke_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        self.end_session(realm_id, session_id).map(|_| ())
    }

    fn sign_out(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Vec<crate::identity::oidc::FrontchannelTarget>, IdentityError> {
        match self.end_session(realm_id, session_id) {
            Err(IdentityError::SessionNotFound) => Ok(Vec::new()),
            ended => Ok(ended?.frontchannel),
        }
    }

    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + check + persist; no .await in scope.
        let _row = row_lock.hold();
        loop {
            let (mut session, unchanged) = self.refreshable_session_locked(realm_id, session_id)?;
            session.refresh(
                self.clock.now(),
                self.session_limits(realm_id),
                self.config.session.ttl_micros,
            );
            let rows = Self::slid_session_rows(&session)?;
            if self.write_if(realm_id, std::slice::from_ref(&unchanged), &rows, &[])? {
                self.recache_session(realm_id, &session);
                return Ok(session);
            }
        }
    }

    fn record_session_use(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + check + persist; no .await in scope.
        let _row = row_lock.hold();
        let (mut session, unchanged) = self.refreshable_session_locked(realm_id, session_id)?;
        let now = self.clock.now();
        if !session.use_is_worth_recording(now) {
            return Ok(());
        }
        session.record_use(now, self.session_limits(realm_id));
        let rows = Self::slid_session_rows(&session)?;
        if self.write_if(realm_id, &[unchanged], &rows, &[])? {
            self.recache_session(realm_id, &session);
        }
        Ok(())
    }

    fn sign_in_behind(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        match self.get_session(realm_id, session_id)? {
            Some(app) if app.is_app() => Ok(self
                .current_sign_in(realm_id, app.browser())?
                .map(|(sign_in, _)| sign_in)),
            other => Ok(other),
        }
    }

    fn record_mailed_code(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + check + persist; no .await in scope.
        let _row = row_lock.hold();
        loop {
            let (mut session, unchanged) = self.refreshable_session_locked(realm_id, session_id)?;
            session.record_mailed_code();
            let rows = Self::slid_session_rows(&session)?;
            if self.write_if(realm_id, &[unchanged], &rows, &[])? {
                self.recache_session(realm_id, &session);
                return Ok(());
            }
        }
    }

    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        let all = self.sessions_of_user(realm_id, user_id)?;
        let total = all.len() as u64;
        let start = usize::try_from(page.offset)
            .unwrap_or(usize::MAX)
            .min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn names_of_opened_apps(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<HashMap<SessionId, String>, IdentityError> {
        let mut names = HashMap::new();
        for session in self.sessions_of_user(realm_id, user_id)? {
            if session.is_app() {
                if let Some(name) = self.name_of_opened_app(realm_id, session.id())? {
                    names.insert(session.id().clone(), name);
                }
            }
        }
        Ok(names)
    }

    fn count_live_sessions(&self) -> Result<u64, IdentityError> {
        let mut realms: std::collections::BTreeSet<RealmId> =
            super::control::ControlPlane::scan_realms(&*self.storage)?
                .iter()
                .map(|realm| realm.id().clone())
                .collect();
        realms.insert(keys::system_realm_id());
        let mut total = 0;
        for realm_id in realms {
            total += self
                .storage
                .count_prefix(&realm_id, &keys::live_session_scan_prefix(), 0)
                .map_err(Self::storage_err)?;
        }
        Ok(total)
    }

    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        let prefix = keys::live_session_scan_prefix();
        let walk_cap = page.offset.saturating_add(u64::from(page.limit)).max(1);
        let (entries, _) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, walk_cap)
            .map_err(Self::storage_err)?;
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            if let Some(session) = self.live_session_record(realm_id, &entry.key)? {
                items.push(session);
            }
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn session_page_by_cursor(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError> {
        self.session_page_walk(realm_id, dir, status, cursor, limit, SESSION_PAGE_WALK_MAX)
    }

    fn revoke_all_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<u32, IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        self.end_access_with(
            realm_id,
            user_id,
            keep.map_or(Ending::All, Ending::AllBut),
            || Ok(RowChange::default()),
        )?
        .finish()
    }
}
