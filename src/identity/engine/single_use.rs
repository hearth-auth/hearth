use crate::core::{RealmId, Timestamp};
use crate::identity::error::IdentityError;

use super::EmbeddedIdentityEngine;
use super::CLOCK_SKEW_SECS;

pub(super) const CONSUMED_MARKER_GRACE_SECS: i64 = CLOCK_SKEW_SECS;

pub(super) fn single_use_marker(artifact_expires_at: Timestamp) -> [u8; 8] {
    (artifact_expires_at.as_micros() / 1_000_000 + CONSUMED_MARKER_GRACE_SECS).to_le_bytes()
}

impl EmbeddedIdentityEngine {
    pub(super) fn claim_single_use(
        &self,
        realm_id: &RealmId,
        marker_key: &[u8],
        artifact_expires_at: Timestamp,
    ) -> Result<bool, IdentityError> {
        self.storage
            .put_if_absent(
                realm_id,
                marker_key,
                &single_use_marker(artifact_expires_at),
            )
            .map_err(Self::storage_err)
    }

    pub(super) fn claim_guess_slot(
        &self,
        realm_id: &RealmId,
        slot_prefix: &[u8],
        max: u32,
        expires_at: Timestamp,
    ) -> Result<Option<u32>, IdentityError> {
        for slot in 1..=max {
            let mut key = slot_prefix.to_vec();
            key.extend_from_slice(slot.to_string().as_bytes());
            if self
                .storage
                .get(realm_id, &key)
                .map_err(Self::storage_err)?
                .is_some()
            {
                continue;
            }
            if self.claim_single_use(realm_id, &key, expires_at)? {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    pub(super) fn release_guess_slots(&self, realm_id: &RealmId, slot_prefix: &[u8]) {
        let end = crate::identity::keys::prefix_end(slot_prefix);
        let released = self
            .storage
            .scan(realm_id, slot_prefix, &end)
            .and_then(|slots| {
                slots
                    .iter()
                    .try_for_each(|slot| self.storage.delete(realm_id, &slot.key))
            });
        if let Err(e) = released {
            tracing::warn!(error = %e, "guess slots not released after a correct guess");
        }
    }

    pub(super) fn otp_expiry(stored: &crate::identity::otp::StoredOtp) -> Timestamp {
        let secs = i64::try_from(stored.expiry_unix_ts).unwrap_or(i64::MAX / 1_000_000);
        Timestamp::from_micros(secs.saturating_mul(1_000_000))
    }

    pub(super) fn take_single_use_row<T: serde::de::DeserializeOwned>(
        &self,
        realm_id: &RealmId,
        row_key: &[u8],
        marker_key: &[u8],
        missing: fn() -> IdentityError,
        expires_at: impl FnOnce(&T) -> Timestamp,
    ) -> Result<T, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, row_key)
            .map_err(Self::storage_err)?
            .ok_or_else(missing)?;
        let row: T = serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        if !self.claim_single_use(realm_id, marker_key, expires_at(&row))? {
            return Err(missing());
        }
        self.storage
            .delete(realm_id, row_key)
            .map_err(Self::storage_err)?;
        Ok(row)
    }
}
