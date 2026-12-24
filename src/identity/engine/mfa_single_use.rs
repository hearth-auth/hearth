use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::cleanup::CleanupStats;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::storage::Precondition;

use super::rate_limit::{
    failure_count_is_forgotten, parse_blob, remaining_lockout, AttemptTracker, RateTrackerBlob,
};
use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn mfa_guesses(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(Precondition, AttemptTracker), IdentityError> {
        let row = self.row_as_seen(realm_id, keys::encode_mfa_guesses(user_id))?;
        let guesses = match &row.expected {
            None => AttemptTracker::default(),
            Some(bytes) => {
                let (failed_count, last_failure_micros) =
                    parse_blob(bytes).ok_or_else(|| IdentityError::Serialization {
                        reason: "unreadable count of second-factor guesses".to_string(),
                    })?;
                AttemptTracker {
                    failed_count,
                    last_failure_micros,
                }
            }
        };
        Ok((row, guesses))
    }

    pub(super) fn mfa_lockout(&self, guesses: &AttemptTracker) -> Option<std::time::Duration> {
        remaining_lockout(
            guesses,
            Self::MFA_MAX_ATTEMPTS,
            Self::MFA_LOCKOUT_MICROS,
            self.clock.now().as_micros(),
        )
    }

    pub(super) fn require_mfa_guess_left(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let (_, guesses) = self.mfa_guesses(realm_id, user_id)?;
        self.mfa_lockout(&guesses)
            .map_or(Ok(()), |_| Err(IdentityError::RateLimited))
    }

    pub(super) fn claim_mfa_guess(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        loop {
            let (seen, guesses) = self.mfa_guesses(realm_id, user_id)?;
            if self.mfa_lockout(&guesses).is_some() {
                return Err(IdentityError::RateLimited);
            }
            let counted = RateTrackerBlob {
                failed_count: u64::from(guesses.failed_count.saturating_add(1)),
                last_failure_micros: self.clock.now().as_micros(),
                recent_micros: Vec::new(),
            };
            let bytes = serde_json::to_vec(&counted).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            let put = (seen.key.clone(), bytes);
            if self.write_if(realm_id, &[seen], &[put], &[])? {
                return Ok(());
            }
        }
    }

    pub(super) fn forget_mfa_guesses(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = keys::encode_mfa_guesses(user_id);
        if let Err(e) = self.storage.delete(realm_id, &key) {
            tracing::warn!(error = %e, "second-factor guesses not forgotten");
        }
    }

    pub(super) fn forget_old_mfa_guesses(
        &self,
        realm_id: &RealmId,
        now: i64,
        stats: &mut CleanupStats,
    ) {
        let prefix = keys::mfa_guesses_scan_prefix();
        let Ok(rows) = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
        else {
            stats.errors += 1;
            return;
        };
        for row in rows {
            let old = parse_blob(&row.value).is_none_or(|(failed_count, last_failure_micros)| {
                let guesses = AttemptTracker {
                    failed_count,
                    last_failure_micros,
                };
                failure_count_is_forgotten(&guesses, Self::MFA_MAX_ATTEMPTS, now)
            });
            if !old {
                continue;
            }
            let seen = Precondition::unchanged(row.key.clone(), row.value);
            match self.write_if(realm_id, &[seen], &[], &[row.key]) {
                Ok(true) => stats.rate_trackers_pruned += 1,
                Ok(false) => {}
                Err(_) => stats.errors += 1,
            }
        }
    }

    pub(super) fn claim_totp_step(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        step: u64,
    ) -> Result<bool, IdentityError> {
        let ends_at = i64::try_from(crate::identity::totp::step_acceptance_ends_at(step))
            .unwrap_or(i64::MAX / 1_000_000);
        self.claim_single_use(
            realm_id,
            &keys::encode_consumed_totp_step(user_id, step),
            Timestamp::from_micros(ends_at.saturating_mul(1_000_000)),
        )
    }

    pub(super) fn recovery_code_is_claimed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        stored_hash: &str,
    ) -> Result<bool, IdentityError> {
        let digest = Self::sha256_hex(stored_hash.as_bytes());
        let claim = keys::encode_consumed_recovery_code(user_id, &digest);
        let claimed = self.storage.get(realm_id, &claim);
        Ok(claimed.map_err(Self::storage_err)?.is_some())
    }

    pub(super) fn claim_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        stored_hash: &str,
    ) -> Result<bool, IdentityError> {
        let digest = Self::sha256_hex(stored_hash.as_bytes());
        self.claim_single_use(
            realm_id,
            &keys::encode_consumed_recovery_code(user_id, &digest),
            Timestamp::from_micros(i64::MAX),
        )
    }
}
