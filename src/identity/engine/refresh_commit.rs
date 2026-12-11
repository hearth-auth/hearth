use std::cell::{Cell, RefCell};

use crate::audit::{AuditAction, AuditError, CreateAuditEvent};
use crate::core::{RealmId, SessionId, Timestamp};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::Session;
use crate::storage::StorageError;

use super::single_use::single_use_marker;
use super::EmbeddedIdentityEngine;

pub(super) enum RotationCommit {
    Committed,
    AlreadyClaimed,
}

impl EmbeddedIdentityEngine {
    pub(super) fn refreshable_session_locked(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError> {
        let session = self
            .load_session_raw(realm_id, session_id)?
            .ok_or(IdentityError::SessionNotFound)?;
        let now = self.clock.now();
        if !session.is_valid(now) || session.is_policy_expired(now) {
            if session.is_valid(now) && session.is_policy_expired(now) {
                let _ = self.evict_session_by_policy(realm_id, &session, now);
            }
            return Err(IdentityError::SessionNotFound);
        }
        Ok(session)
    }

    pub(super) fn commit_refresh_rotation(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        claim_key: &[u8],
        claim_expires_at: Timestamp,
        family_row: (Vec<u8>, Vec<u8>),
    ) -> Result<RotationCommit, IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + write + durability wait; no .await in scope.
        let row = row_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut session = self.refreshable_session_locked(realm_id, session_id)?;
        session.refresh(self.clock.now(), self.config.session.ttl_micros);
        let rows = [
            family_row,
            (
                keys::encode_session_id(session.id()),
                Self::serialize_session(&session)?,
            ),
            (keys::encode_live_session(session.id()), Vec::new()),
        ];
        let marker = single_use_marker(claim_expires_at);
        let event = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "system".to_string(),
            action: AuditAction::TokenRefreshed,
            resource_type: "token".to_string(),
            resource_id: session_id.as_uuid().to_string(),
            metadata: None,
        };

        let claimed = Cell::new(false);
        let refused: RefCell<Option<StorageError>> = RefCell::new(None);
        let merged = self.audit.with_pending_append(
            &event,
            Box::new(|audit_rows| {
                let mut batch = rows.to_vec();
                batch.extend_from_slice(audit_rows);
                match self
                    .storage
                    .enqueue_batch_if_absent(realm_id, claim_key, &marker, &batch)
                {
                    Ok(Some(handle)) => Ok(handle),
                    Ok(None) => {
                        claimed.set(true);
                        Err(StorageError::Io(std::io::Error::other(
                            "the refresh token was already claimed",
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
            Err(_) if claimed.get() => return Ok(RotationCommit::AlreadyClaimed),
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
                let Some(handle) = self
                    .storage
                    .enqueue_batch_if_absent(realm_id, claim_key, &marker, &rows)
                    .map_err(Self::storage_err)?
                else {
                    return Ok(RotationCommit::AlreadyClaimed);
                };
                self.storage
                    .await_batch_durable(handle)
                    .map_err(Self::storage_err)?;
                self.record_audit(
                    realm_id,
                    None,
                    AuditAction::TokenRefreshed,
                    "token",
                    &session_id.as_uuid().to_string(),
                )?;
            }
        }
        drop(row);

        if session.is_valid(self.clock.now()) {
            self.session_cache_insert(realm_id, &session);
        } else {
            self.session_cache_invalidate(realm_id, session.id());
        }
        Ok(RotationCommit::Committed)
    }
}
