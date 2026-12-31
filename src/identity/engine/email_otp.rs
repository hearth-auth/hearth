use crate::core::{LockUnpoisoned, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::otp::MailedCodeUse;
use crate::identity::prelude::*;
use crate::storage::Precondition;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn count_otp_resend(
        &self,
        realm_id: &RealmId,
        resend_key: &[u8],
        now_unix_ts: u64,
        limit_err: IdentityError,
    ) -> Result<(), IdentityError> {
        use crate::identity::otp::StoredResendCount;

        loop {
            let seen = self
                .storage
                .get(realm_id, resend_key)
                .map_err(Self::storage_err)?;
            let current = seen
                .as_deref()
                .map(serde_json::from_slice::<StoredResendCount>)
                .transpose()
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let next = match current {
                Some(resend) if !resend.is_window_expired(now_unix_ts) => {
                    if resend.is_limit_reached() {
                        return Err(limit_err);
                    }
                    let mut updated = resend;
                    updated.count = updated.count.saturating_add(1);
                    updated
                }
                _ => StoredResendCount::new(now_unix_ts),
            };
            let bytes = serde_json::to_vec(&next).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            let condition = Precondition {
                key: resend_key.to_vec(),
                expected: seen,
            };
            if self.write_if(realm_id, &[condition], &[(resend_key.to_vec(), bytes)], &[])? {
                return Ok(());
            }
        }
    }
}

impl EmbeddedIdentityEngine {
    fn require_mailed_code_use(
        &self,
        realm_id: &RealmId,
        purpose: MailedCodeUse,
    ) -> Result<(), IdentityError> {
        match purpose {
            MailedCodeUse::SecondFactor => self.require_mfa_method(realm_id, "email_otp"),
            MailedCodeUse::Address => Ok(()),
        }
    }

    pub(super) fn send_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &crate::identity::email::EmailService,
        purpose: MailedCodeUse,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError> {
        use crate::identity::otp::{self as otp_mod, StoredOtp, OTP_EXPIRY_SECS, OTP_MAX_ATTEMPTS};

        self.require_mailed_code_use(realm_id, purpose)?;

        let resend_suffix = otp_mod::recipient_resend_key_suffix(&email.to_ascii_lowercase());
        self.count_otp_resend(
            realm_id,
            &keys::encode_email_resend_count(&resend_suffix),
            now_unix_ts,
            IdentityError::RateLimited,
        )?;

        let (expiry_secs, max_attempts) = match self.get_realm(realm_id)? {
            Some(realm) => {
                let cfg = realm.config();
                (
                    cfg.email_code_ttl_secs(),
                    cfg.email_otp_max_attempts.unwrap_or(OTP_MAX_ATTEMPTS),
                )
            }
            None => (OTP_EXPIRY_SECS, OTP_MAX_ATTEMPTS),
        };

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let nonce = otp_mod::generate_otp_nonce(&rng)?;
        let expiry_unix_ts = now_unix_ts.saturating_add(expiry_secs);
        let (digits, stored) = StoredOtp::create(
            &rng,
            otp_hmac_key_bytes,
            email,
            expiry_unix_ts,
            max_attempts,
        )?;
        let stored = StoredOtp { purpose, ..stored };

        let otp_key = keys::encode_email_pending_otp(&nonce);
        let otp_bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &otp_key, &otp_bytes)
            .map_err(Self::storage_err)?;

        email_service
            .send_otp_email(email, digits.as_str(), expiry_secs, None)
            .map_err(|e| IdentityError::Internal {
                reason: format!(
                    "email OTP delivery failed: {}",
                    e.to_string()
                        .replace(email, &crate::identity::email::mask_email_address(email))
                ),
            })?;

        Ok(nonce)
    }

    pub(super) fn redeem_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        purpose: MailedCodeUse,
        now_unix_ts: u64,
    ) -> Result<(), IdentityError> {
        use crate::identity::otp::StoredOtp;

        let otp_key = keys::encode_email_pending_otp(nonce);

        let redemption_lock =
            self.otp_redemption_lock(&Self::pending_otp_lock_key(realm_id, "email", nonce));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock.lock_unpoisoned();

        let bytes = self
            .storage
            .get(realm_id, &otp_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::EmailOtpSpent)?;

        let stored: StoredOtp =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if stored.purpose != purpose {
            return Err(IdentityError::InvalidEmailOtp);
        }
        self.require_mailed_code_use(realm_id, purpose)?;

        if stored.is_expired(now_unix_ts) {
            let _ = self.storage.delete(realm_id, &otp_key);
            return Err(IdentityError::EmailOtpSpent);
        }

        let Some(slot) = self.claim_guess_slot(
            realm_id,
            &keys::encode_guess_slot_prefix("email-otp", nonce),
            stored.max_attempts,
            Self::otp_expiry(&stored),
        )?
        else {
            let _ = self.storage.delete(realm_id, &otp_key);
            return Err(IdentityError::EmailOtpSpent);
        };

        let result = stored.verify(candidate_code, email, otp_hmac_key_bytes);

        if let Ok(()) = result {
            if !self.claim_single_use(
                realm_id,
                &keys::encode_consumed_otp("email", nonce),
                Self::otp_expiry(&stored),
            )? {
                return Err(IdentityError::EmailOtpSpent);
            }
            self.storage
                .delete(realm_id, &otp_key)
                .map_err(Self::storage_err)?;
            Ok(())
        } else {
            if slot >= stored.max_attempts {
                let _ = self.storage.delete(realm_id, &otp_key);
                return Err(IdentityError::EmailOtpSpent);
            }
            Err(IdentityError::InvalidEmailOtp)
        }
    }
}
