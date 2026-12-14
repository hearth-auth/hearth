use ring::rand::SecureRandom;
use zeroize::Zeroizing;

use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::totp::{self, StoredMfaState};
use crate::identity::{keys, IdentityEngine};

use super::{AttemptTracker, EmbeddedIdentityEngine, RateTrackerBlob};

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct HeldSecondFactors {
    pub(super) totp: bool,
    pub(super) email_otp: bool,
    pub(super) webauthn: bool,
}

impl HeldSecondFactors {
    pub(super) fn any(self) -> bool {
        self.totp || self.email_otp || self.webauthn
    }

    pub(super) fn any_besides_webauthn(self) -> bool {
        self.totp || self.email_otp
    }

    pub(super) fn any_besides_email_otp(self) -> bool {
        self.totp || self.webauthn
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn held_second_factors(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<HeldSecondFactors, IdentityError> {
        let totp = self.mfa_enabled(realm_id, user_id)?;
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(HeldSecondFactors {
                totp,
                ..HeldSecondFactors::default()
            });
        };
        let methods = realm.config().mfa_methods.clone();
        let offers = |name: &str| methods.as_ref().is_none_or(|m| m.iter().any(|x| x == name));
        let Some(user) = self.get_user(realm_id, user_id)? else {
            return Ok(HeldSecondFactors {
                totp,
                ..HeldSecondFactors::default()
            });
        };
        let webauthn = offers("webauthn") && {
            let prefix = keys::encode_webauthn_credentials_prefix(user_id);
            let end = keys::prefix_end(&prefix);
            !self
                .storage
                .scan(realm_id, &prefix, &end)
                .map_err(Self::storage_err)?
                .is_empty()
        };
        Ok(HeldSecondFactors {
            totp,
            email_otp: offers("email_otp") && user.email_otp_enabled(),
            webauthn,
        })
    }

    pub(super) fn mfa_tracker_key(realm_id: &RealmId, user_id: &UserId) -> String {
        format!("mfa:{}:{}", realm_id.as_uuid(), user_id.as_uuid())
    }

    pub(super) fn require_mfa_method(
        &self,
        realm_id: &RealmId,
        method: &'static str,
    ) -> Result<(), IdentityError> {
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        let config = realm.config();
        let Some(methods) = config.mfa_methods.as_ref() else {
            return Ok(());
        };
        if methods.iter().any(|m| m == method) {
            Ok(())
        } else {
            Err(IdentityError::MfaMethodNotAllowed { method })
        }
    }

    pub(super) fn check_mfa_rate_limit(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= Self::MFA_MAX_ATTEMPTS {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < Self::MFA_LOCKOUT_MICROS {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    pub(super) fn record_mfa_failed_attempt(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_mfa_tracker(user_id);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    pub(super) fn clear_mfa_attempts(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let mut trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
        trackers.remove(&key);
        drop(trackers);
        let wal_key = keys::encode_mfa_tracker(user_id);
        if let Err(e) = self.storage.delete_node_local(realm_id, &wal_key) {
            tracing::warn!(error = %e, "failed to clear persisted rate-limit tracker");
        }
    }

    pub(super) fn get_or_create_realm_mfa_dek(
        &self,
        realm_id: &RealmId,
    ) -> Result<[u8; 32], IdentityError> {
        {
            let cache = self.mfa_dek_cache.lock().expect("mfa_dek_cache poisoned");
            if let Some(k) = cache.get(realm_id) {
                return Ok(*k);
            }
        }

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let storage_key = keys::mfa_dek_key();

        let key_bytes: [u8; 32] = match self
            .storage
            .get(realm_id, &storage_key)
            .map_err(Self::storage_err)?
        {
            Some(raw) => {
                let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)
                    .map_err(|e| IdentityError::SigningError {
                        reason: format!("MFA DEK unwrap failed: {e}"),
                    })?;
                if plaintext.len() != 32 {
                    return Err(IdentityError::SigningError {
                        reason: format!(
                            "MFA DEK has wrong length: {} bytes (expected 32)",
                            plaintext.len()
                        ),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&plaintext);
                arr
            }
            None => {
                let rng = ring::rand::SystemRandom::new();
                let mut key = [0u8; 32];
                rng.fill(&mut key)
                    .map_err(|_| IdentityError::SigningError {
                        reason: "MFA DEK generation failed".into(),
                    })?;
                let wrapped =
                    crate::identity::key_encryption::wrap_key(&key, kek).map_err(|e| {
                        IdentityError::SigningError {
                            reason: format!("MFA DEK wrap failed: {e}"),
                        }
                    })?;
                self.storage
                    .put(realm_id, &storage_key, &wrapped)
                    .map_err(Self::storage_err)?;
                key
            }
        };

        let mut cache = self.mfa_dek_cache.lock().expect("mfa_dek_cache poisoned");
        cache.insert(realm_id.clone(), key_bytes);
        Ok(key_bytes)
    }

    pub(super) fn load_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<StoredMfaState>, IdentityError> {
        let key = keys::encode_mfa_totp_key(user_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        match bytes {
            Some(b) => {
                let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
                match totp::deserialize_mfa_state(&b, &dek) {
                    Ok(state) => Ok(Some(state)),
                    Err(_) => {
                        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
                        let legacy_dek =
                            Zeroizing::new(totp::derive_totp_dek(signing_key.pkcs8_bytes())?);
                        let state = totp::deserialize_mfa_state(&b, &legacy_dek)?;
                        drop(legacy_dek);
                        self.save_mfa_state(realm_id, user_id, &state)?;
                        Ok(Some(state))
                    }
                }
            }
            None => Ok(None),
        }
    }

    pub(super) fn save_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        state: &StoredMfaState,
    ) -> Result<(), IdentityError> {
        let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
        let key = keys::encode_mfa_totp_key(user_id);
        let bytes = totp::serialize_mfa_state(state, &dek)?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }
}
