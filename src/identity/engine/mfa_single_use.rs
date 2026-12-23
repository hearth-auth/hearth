use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    const MFA_GUESS_WINDOW_SECS: i64 = Self::MFA_LOCKOUT_MICROS / 1_000_000;

    pub(super) fn mfa_guess_window(&self, user_id: &UserId) -> (Vec<u8>, Timestamp) {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let window = now_secs.div_euclid(Self::MFA_GUESS_WINDOW_SECS);
        let prefix =
            keys::encode_guess_slot_prefix("mfa", &format!("{}:{window}", user_id.as_uuid()));
        let ends_at = (window + 1).saturating_mul(Self::MFA_GUESS_WINDOW_SECS);
        (
            prefix,
            Timestamp::from_micros(ends_at.saturating_mul(1_000_000)),
        )
    }

    pub(super) fn claim_mfa_guess(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let (prefix, ends_at) = self.mfa_guess_window(user_id);
        match self.claim_guess_slot(realm_id, &prefix, Self::MFA_MAX_ATTEMPTS, ends_at)? {
            Some(_) => Ok(()),
            None => Err(IdentityError::RateLimited),
        }
    }

    pub(super) fn release_mfa_guesses(&self, realm_id: &RealmId, user_id: &UserId) {
        let (prefix, _) = self.mfa_guess_window(user_id);
        self.release_guess_slots(realm_id, &prefix);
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
