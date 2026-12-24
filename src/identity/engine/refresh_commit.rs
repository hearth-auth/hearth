use std::cell::{Cell, RefCell};

use crate::audit::{AuditAction, AuditError, CreateAuditEvent};
use crate::core::{RealmId, SessionId, Timestamp};
use crate::identity::error::IdentityError;
use crate::identity::types::Session;
use crate::storage::{Precondition, StorageError};

use super::single_use::single_use_marker;
use super::EmbeddedIdentityEngine;

pub(super) enum RotationCommit {
    Committed,
    AlreadyClaimed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionLife {
    Slides,
    Stays,
}

impl EmbeddedIdentityEngine {
    pub(super) fn refreshable_session_locked(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(Session, Precondition), IdentityError> {
        let limits = self.session_limits(realm_id);
        while let Some((session, unchanged)) = self.load_session_row(realm_id, session_id)? {
            let now = self.clock.now();
            if session.is_live(now, limits) {
                return Ok((session, unchanged));
            }
            let Some(reason) = session
                .limit_reached(now, limits)
                .filter(|_| session.is_valid(now))
            else {
                break;
            };
            if !matches!(
                self.evict_session_by_policy(realm_id, &session, unchanged, reason),
                Ok(false)
            ) {
                break;
            }
        }
        self.session_cache_invalidate(realm_id, session_id);
        Err(IdentityError::SessionNotFound)
    }

    pub(super) fn commit_refresh_rotation(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        claim_key: &[u8],
        claim_expires_at: Timestamp,
        family_row: &(Vec<u8>, Vec<u8>),
    ) -> Result<RotationCommit, IdentityError> {
        let marker = (
            claim_key.to_vec(),
            single_use_marker(claim_expires_at).to_vec(),
        );
        let unspent = Precondition::absent(claim_key.to_vec());
        let rows = [marker, family_row.clone()];
        self.commit_refresh(realm_id, session_id, &unspent, &rows, SessionLife::Slides)
    }

    pub(super) fn commit_repeated_refresh(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        family: &Precondition,
    ) -> Result<RotationCommit, IdentityError> {
        let row = family.expected.clone().ok_or(IdentityError::TokenRevoked)?;
        let rows = [(family.key.clone(), row)];
        self.commit_refresh(realm_id, session_id, family, &rows, SessionLife::Stays)
    }

    fn commit_refresh(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        condition: &Precondition,
        rows: &[(Vec<u8>, Vec<u8>)],
        life: SessionLife,
    ) -> Result<RotationCommit, IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + write + durability wait; no .await in scope.
        let row = row_lock.hold();
        let mut refused: Option<Precondition> = None;
        let session = loop {
            let (mut session, unchanged) = self.refreshable_session_locked(realm_id, session_id)?;
            if refused.as_ref() == Some(&unchanged) {
                return Ok(RotationCommit::AlreadyClaimed);
            }
            let mut rows = rows.to_vec();
            if life == SessionLife::Slides {
                session.refresh(
                    self.clock.now(),
                    self.session_limits(realm_id),
                    self.config.session.ttl_micros,
                );
                rows.extend(Self::slid_session_rows(&session)?);
            }
            let conditions = [condition.clone(), unchanged];
            if self.write_rotation(realm_id, session_id, &conditions, &rows)? {
                break session;
            }
            let [_, unchanged] = conditions;
            refused = Some(unchanged);
        };
        drop(row);

        self.recache_session(realm_id, &session);
        Ok(RotationCommit::Committed)
    }

    fn write_rotation(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        conditions: &[Precondition],
        rows: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<bool, IdentityError> {
        let event = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "system".to_string(),
            action: AuditAction::TokenRefreshed,
            resource_type: "token".to_string(),
            resource_id: session_id.as_uuid().to_string(),
            metadata: None,
        };

        let conflict = Cell::new(false);
        let refused: RefCell<Option<StorageError>> = RefCell::new(None);
        let merged = self.audit.with_pending_append(
            &event,
            Box::new(|audit_rows| {
                let mut batch = rows.to_vec();
                batch.extend_from_slice(audit_rows);
                match self
                    .storage
                    .enqueue_write_batch_if(realm_id, conditions, &batch, &[])
                {
                    Ok(Some(handle)) => Ok(handle),
                    Ok(None) => {
                        conflict.set(true);
                        Err(StorageError::Io(std::io::Error::other(
                            "the refresh token was spent or its session changed",
                        )))
                    }
                    Err(e) => {
                        let message = e.to_string();
                        *refused.borrow_mut() = Some(e);
                        Err(StorageError::Io(std::io::Error::other(message)))
                    }
                }
            }),
        );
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
            Err(_) if conflict.get() => return Ok(false),
            Err(e) => {
                if let Some(refusal) = refused.take() {
                    return Err(Self::storage_err(refusal));
                }
                if !matches!(e, AuditError::MergedAppendNotSupported) {
                    tracing::warn!(
                        error = %e,
                        "audit pre-enqueue failed for TokenRefreshed (LogOnly); \
                         writing the rotation without it"
                    );
                }
                if !self
                    .storage
                    .write_batch_if(realm_id, conditions, rows, &[])
                    .map_err(Self::storage_err)?
                {
                    return Ok(false);
                }
                self.record_audit(
                    realm_id,
                    None,
                    AuditAction::TokenRefreshed,
                    "token",
                    &session_id.as_uuid().to_string(),
                )?;
            }
        }
        Ok(true)
    }
}
