use ring::rand::SecureRandom;
use zeroize::Zeroizing;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{LockUnpoisoned, RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::second_factors::{OfferedMethods, SecondFactors};
use crate::identity::totp::{
    self, RecoveryCodes, StoredMfaState, TotpEnrollment, TotpReplacement, TotpSecret,
};
use crate::identity::webauthn::{
    self, AuthenticationOptions, CompleteAuthenticationParams, RegistrationOptions,
    WebAuthnAuthResult, WebAuthnCredentialInfo,
};
use crate::storage::Precondition;

use super::access_cut::{Ending, RowChange};
use super::failed_sign_ins::{Account, Step};
use super::{remaining_lockout, AttemptTracker, EmbeddedIdentityEngine, RateTrackerBlob};

impl EmbeddedIdentityEngine {
    fn holds_a_passkey(&self, realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError> {
        let prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let end = keys::prefix_end(&prefix);
        Ok(!self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?
            .is_empty())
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
        let trackers = self.mfa_attempt_trackers.lock_unpoisoned();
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
            let mut trackers = self.mfa_attempt_trackers.lock_unpoisoned();
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count = tracker.failed_count.saturating_add(1);
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_mfa_tracker(user_id);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
            recent_micros: Vec::new(),
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    pub(super) fn clear_mfa_attempts(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let mut trackers = self.mfa_attempt_trackers.lock_unpoisoned();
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
            let cache = self.mfa_dek_cache.lock_unpoisoned();
            if let Some(k) = cache.get(realm_id) {
                return Ok(*k);
            }
        }

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let storage_key = keys::mfa_dek_key();

        let key_bytes: [u8; 32] = if let Some(raw) = self
            .storage
            .get(realm_id, &storage_key)
            .map_err(Self::storage_err)?
        {
            let plaintext =
                crate::identity::key_encryption::unwrap_key_strict(&raw, kek).map_err(|e| {
                    IdentityError::SigningError {
                        reason: format!("MFA DEK unwrap failed: {e}"),
                    }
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
        } else {
            let rng = ring::rand::SystemRandom::new();
            let mut key = [0u8; 32];
            rng.fill(&mut key)
                .map_err(|_| IdentityError::SigningError {
                    reason: "MFA DEK generation failed".into(),
                })?;
            let wrapped = crate::identity::key_encryption::wrap_key(&key, kek).map_err(|e| {
                IdentityError::SigningError {
                    reason: format!("MFA DEK wrap failed: {e}"),
                }
            })?;
            self.storage
                .put(realm_id, &storage_key, &wrapped)
                .map_err(Self::storage_err)?;
            key
        };

        let mut cache = self.mfa_dek_cache.lock_unpoisoned();
        cache.insert(realm_id.clone(), key_bytes);
        Ok(key_bytes)
    }

    pub(super) fn load_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<StoredMfaState>, IdentityError> {
        Ok(self
            .load_mfa_row(realm_id, user_id)?
            .map(|(_, state)| state))
    }

    fn load_mfa_row(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<(Vec<u8>, StoredMfaState)>, IdentityError> {
        let key = keys::encode_mfa_totp_key(user_id);
        loop {
            let Some(bytes) = self
                .storage
                .get(realm_id, &key)
                .map_err(Self::storage_err)?
            else {
                return Ok(None);
            };
            let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
            if let Ok(state) = totp::deserialize_mfa_state(&bytes, &dek) {
                return Ok(Some((bytes, state)));
            }
            let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
            let legacy_dek = Zeroizing::new(totp::derive_totp_dek(signing_key.pkcs8_bytes())?);
            let state = totp::deserialize_mfa_state(&bytes, &legacy_dek)?;
            drop(legacy_dek);
            self.replace_mfa_state(realm_id, user_id, Some(bytes), &state)?;
        }
    }

    fn mfa_state_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        seen: Option<Vec<u8>>,
        state: &StoredMfaState,
    ) -> Result<RowChange, IdentityError> {
        let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
        let key = keys::encode_mfa_totp_key(user_id);
        let bytes = totp::serialize_mfa_state(state, &dek)?;
        Ok(RowChange {
            conditions: vec![
                self.user_still_exists(realm_id, user_id)?,
                Precondition {
                    key: key.clone(),
                    expected: seen,
                },
            ],
            puts: vec![(key, bytes)],
            ..RowChange::default()
        })
    }

    fn replace_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        seen: Option<Vec<u8>>,
        state: &StoredMfaState,
    ) -> Result<bool, IdentityError> {
        let rows = self.mfa_state_rows(realm_id, user_id, seen, state)?;
        self.write_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)
    }

    fn end_access_proved_under(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        proved: uuid::Uuid,
        mut rows: RowChange,
    ) -> Result<Option<uuid::Uuid>, IdentityError> {
        let (generation, access) = self.access_generation_rows(realm_id, user_id)?;
        if generation != proved {
            return Err(IdentityError::InvalidToken);
        }
        rows.conditions.extend(access);
        let ended = self.write_and_end_access(realm_id, user_id, Ending::All, &rows)?;
        Ok(ended.map(|ended| ended.access_generation))
    }

    fn modify_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        current: (Vec<u8>, StoredMfaState),
        change: impl Fn(&mut StoredMfaState) -> Result<(), IdentityError>,
    ) -> Result<(), IdentityError> {
        self.modify_mfa_state_with(realm_id, user_id, current, change, |rows| {
            self.write_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)
                .map(|written| written.then_some(()))
        })
    }

    fn modify_mfa_state_with<T>(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        (mut seen, mut state): (Vec<u8>, StoredMfaState),
        change: impl Fn(&mut StoredMfaState) -> Result<(), IdentityError>,
        write: impl Fn(RowChange) -> Result<Option<T>, IdentityError>,
    ) -> Result<T, IdentityError> {
        let secret = Zeroizing::new(state.secret_base32.clone());
        loop {
            change(&mut state)?;
            let rows = self.mfa_state_rows(realm_id, user_id, Some(seen), &state)?;
            if let Some(written) = write(rows)? {
                return Ok(written);
            }
            (seen, state) = self
                .load_mfa_row(realm_id, user_id)?
                .filter(|(_, current)| current.secret_base32 == *secret)
                .ok_or(IdentityError::MfaNotEnabled)?;
        }
    }

    pub(super) fn check_totp_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock.lock_unpoisoned();

        let (seen, state) = self
            .load_mfa_row(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let secret = TotpSecret::from_base32(&state.secret_base32)?;
        let now_secs = self.clock.now().as_unix_secs();
        let matched_step =
            totp::validate_totp(secret.as_bytes(), code, now_secs, state.last_used_step)
                .map(|step| {
                    self.claim_totp_step(realm_id, user_id, step)
                        .map(|won| won.then_some(step))
                })
                .transpose()?
                .flatten();

        if let Some(step) = matched_step {
            self.modify_mfa_state(realm_id, user_id, (seen, state), |state| {
                state.last_used_step = state.last_used_step.max(Some(step));
                Ok(())
            })?;
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::CredentialVerified,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(())
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "totp");
            Err(IdentityError::InvalidMfaCode)
        }
    }

    pub(super) fn check_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock.lock_unpoisoned();

        let (seen, state) = self
            .load_mfa_row(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let matched_hash = totp::verify_recovery_code(code, &state.recovery_code_hashes)?
            .and_then(|i| state.recovery_code_hashes[i].clone());
        let used_hash = match matched_hash {
            Some(hash) if self.claim_recovery_code(realm_id, user_id, &hash)? => Some(hash),
            _ => None,
        };
        if let Some(used) = used_hash {
            self.modify_mfa_state(realm_id, user_id, (seen, state), |state| {
                let slot = state
                    .recovery_code_hashes
                    .iter_mut()
                    .find(|hash| hash.as_ref() == Some(&used))
                    .ok_or(IdentityError::InvalidMfaCode)?;
                *slot = None;
                Ok(())
            })?;
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::CredentialVerified,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(())
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "recovery_code");
            Err(IdentityError::InvalidMfaCode)
        }
    }

    fn confirm_totp_set_up(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
        replacing: Option<uuid::Uuid>,
    ) -> Result<uuid::Uuid, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock.lock_unpoisoned();

        let (seen, state) = self
            .load_mfa_row(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        let (secret_base32, codes) = match (&state.replacement, replacing.is_some()) {
            (Some(new), true) if state.enabled => {
                (new.secret_base32.clone(), Some(new.recovery_codes.clone()))
            }
            (_, true) => return Err(IdentityError::MfaNotEnabled),
            (_, false) if state.enabled => return Err(IdentityError::MfaAlreadyEnabled),
            (_, false) => (
                state.secret_base32.clone(),
                state.pending_recovery_codes.clone(),
            ),
        };

        self.claim_mfa_guess(realm_id, user_id)?;

        let secret = TotpSecret::from_base32(&secret_base32)?;
        let now_secs = self.clock.now().as_unix_secs();
        let matched_step = totp::validate_totp(secret.as_bytes(), code, now_secs, None)
            .map(|step| {
                self.claim_totp_step(realm_id, user_id, step)
                    .map(|won| won.then_some(step))
            })
            .transpose()?
            .flatten();

        if let Some(step) = matched_step {
            let recovery_hashes = if let Some(ref codes) = codes {
                totp::hash_recovery_codes(codes, &self.config.credential)?
            } else {
                state.recovery_code_hashes.clone()
            };

            let enabled_at = self.clock.now().as_micros();
            let change = |state: &mut StoredMfaState| {
                if replacing.is_some() {
                    let ours = state.replacement.as_ref();
                    if ours.is_none_or(|new| new.secret_base32 != secret_base32) {
                        return Err(IdentityError::MfaNotEnabled);
                    }
                } else if state.enabled {
                    return Err(IdentityError::MfaAlreadyEnabled);
                }
                state.secret_base32.clone_from(&secret_base32);
                state.replacement = None;
                state.enabled = true;
                state.last_used_step = Some(step);
                state.enabled_at = Some(enabled_at);
                state.recovery_code_hashes.clone_from(&recovery_hashes);
                state.pending_recovery_codes = None;
                state.pending_session = None;
                Ok(())
            };
            let current = (seen, state);
            let access_generation = if let Some(proved) = replacing {
                self.modify_mfa_state_with(realm_id, user_id, current, change, |rows| {
                    self.end_access_proved_under(realm_id, user_id, proved, rows)
                })?
            } else {
                self.modify_mfa_state(realm_id, user_id, current, change)?;
                self.access_generation(realm_id, user_id)?
            };
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::MfaEnabled,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(access_generation)
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "totp_enrollment");
            Err(IdentityError::InvalidMfaCode)
        }
    }
}

impl MfaEngine for EmbeddedIdentityEngine {
    #[cfg(feature = "dev-endpoints")]
    fn dev_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        Ok(self
            .load_mfa_state(realm_id, user_id)?
            .filter(|state| state.enabled)
            .map(|state| state.secret_base32.clone()))
    }

    fn enroll_totp_in_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session: Option<&SessionId>,
    ) -> Result<TotpEnrollment, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let secret = TotpSecret::generate()?;
        let secret_base32 = secret.to_base32();
        let provisioning_uri =
            totp::generate_provisioning_uri(&secret_base32, user.email(), "Hearth");
        let recovery_codes = totp::generate_recovery_codes()?;

        let state = StoredMfaState {
            secret_base32: secret_base32.clone(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: Some(recovery_codes.clone()),
            pending_session: session.map(|id| id.as_uuid().to_string()),
            replacement: None,
        };
        loop {
            let seen = match self.load_mfa_row(realm_id, user_id)? {
                Some((_, existing)) if existing.enabled => {
                    return Err(IdentityError::MfaAlreadyEnabled);
                }
                other => other.map(|(bytes, _)| bytes),
            };
            if self.replace_mfa_state(realm_id, user_id, seen, &state)? {
                break;
            }
        }

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialSet,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(TotpEnrollment {
            secret_base32,
            provisioning_uri,
            recovery_codes: RecoveryCodes::new(recovery_codes),
        })
    }

    fn verify_totp_enrollment(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.confirm_totp_set_up(realm_id, user_id, code, None)
            .map(|_| ())
    }

    fn start_totp_replacement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;
        let current = self
            .load_mfa_row(realm_id, user_id)?
            .filter(|(_, state)| state.enabled)
            .ok_or(IdentityError::MfaNotEnabled)?;
        let new = TotpReplacement {
            secret_base32: TotpSecret::generate()?.to_base32(),
            recovery_codes: totp::generate_recovery_codes()?,
        };
        self.modify_mfa_state(realm_id, user_id, current, |state| {
            state.replacement = Some(new.clone());
            Ok(())
        })
    }

    fn pending_totp_replacement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<TotpEnrollment>, IdentityError> {
        match self.require_mfa_method(realm_id, "totp") {
            Err(IdentityError::MfaMethodNotAllowed { .. }) => return Ok(None),
            other => other?,
        }
        let Some(new) = self
            .load_mfa_state(realm_id, user_id)?
            .filter(|state| state.enabled)
            .and_then(|state| state.replacement)
        else {
            return Ok(None);
        };
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        Ok(Some(TotpEnrollment {
            provisioning_uri: totp::generate_provisioning_uri(
                &new.secret_base32,
                user.email(),
                "Hearth",
            ),
            secret_base32: new.secret_base32,
            recovery_codes: RecoveryCodes::new(new.recovery_codes),
        }))
    }

    fn confirm_totp_replacement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        access_generation: uuid::Uuid,
        code: &str,
    ) -> Result<uuid::Uuid, IdentityError> {
        self.confirm_totp_set_up(realm_id, user_id, code, Some(access_generation))
    }

    fn verify_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_mfa_method(realm_id, "totp")?;
        self.check_totp_code(realm_id, user_id, code)
    }

    fn verify_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_mfa_method(realm_id, "totp")?;
        self.check_recovery_code(realm_id, user_id, code)
    }

    fn verify_withdrawn_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if !self.second_factors(realm_id, user_id)?.withdrawn_totp() {
            return Err(IdentityError::MfaNotEnabled);
        }
        if totp::is_totp_code(code) {
            self.check_totp_code(realm_id, user_id, code)
        } else {
            self.check_recovery_code(realm_id, user_id, code)
        }
    }

    fn disable_mfa(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        let state = self.load_mfa_state(realm_id, user_id)?;
        match state {
            Some(s) if s.enabled => {
                let key = keys::encode_mfa_totp_key(user_id);
                self.end_access_with(realm_id, user_id, Ending::All, || {
                    let state = self.row_as_seen(realm_id, key.clone())?;
                    if state.expected.is_none() {
                        return Err(IdentityError::MfaNotEnabled);
                    }
                    Ok(RowChange {
                        conditions: vec![state],
                        deletes: vec![key.clone()],
                        ..RowChange::default()
                    })
                })?;
                self.clear_mfa_attempts(realm_id, user_id);
                self.record_audit(
                    realm_id,
                    Some(&AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: None,
                    }),
                    AuditAction::MfaDisabled,
                    "credential",
                    &user_id.as_uuid().to_string(),
                )?;
                Ok(())
            }
            _ => Err(IdentityError::MfaNotEnabled),
        }
    }

    fn mfa_enabled(&self, realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) => Ok(state.enabled),
            None => Ok(false),
        }
    }

    fn burn_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_mfa_nonce_key(nonce);
        self.storage
            .put(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)
    }

    fn is_mfa_nonce_burned(&self, realm_id: &RealmId, nonce: &str) -> Result<bool, IdentityError> {
        let key = keys::encode_mfa_nonce_key(nonce);
        let result = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        Ok(result.is_some())
    }

    fn redeem_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<bool, IdentityError> {
        let lock = self.token_redemption_lock(nonce);
        let _guard = lock.hold();
        let key = keys::encode_mfa_nonce_key(nonce);
        self.storage
            .put_if_absent(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)
    }

    fn load_pending_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session: Option<&SessionId>,
    ) -> Result<Option<Vec<String>>, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) if state.set_up_started_by(session) => Ok(state.pending_recovery_codes),
            _ => Ok(None),
        }
    }

    fn load_pending_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session: Option<&SessionId>,
    ) -> Result<Option<String>, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) if state.set_up_started_by(session) => Ok(Some(state.secret_base32)),
            _ => Ok(None),
        }
    }

    fn regenerate_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<String>, IdentityError> {
        let (seen, state) = self
            .load_mfa_row(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        let codes = totp::generate_recovery_codes()?;
        let hashes = totp::hash_recovery_codes(&codes, &self.config.credential)?;
        self.modify_mfa_state(realm_id, user_id, (seen, state), |state| {
            state.recovery_code_hashes.clone_from(&hashes);
            state.pending_recovery_codes = None;
            Ok(())
        })?;

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(codes)
    }

    fn mfa_lockout_remaining(&self, realm_id: &RealmId, user_id: &UserId) -> std::time::Duration {
        let now = self.clock.now().as_micros();
        let tracker = {
            let trackers = self.mfa_attempt_trackers.lock_unpoisoned();
            trackers
                .get(&Self::mfa_tracker_key(realm_id, user_id))
                .and_then(|t| {
                    remaining_lockout(t, Self::MFA_MAX_ATTEMPTS, Self::MFA_LOCKOUT_MICROS, now)
                })
        };
        let (_, window_ends) = self.mfa_guess_window(user_id);
        let window = std::time::Duration::from_micros(
            u64::try_from(window_ends.as_micros().saturating_sub(now)).unwrap_or(0),
        );
        tracker.map_or(window, |t| t.max(window))
    }

    fn second_factors(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<SecondFactors, IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let config = realm.config();
        Ok(SecondFactors {
            totp_enrolled: self.mfa_enabled(realm_id, user_id)?,
            passkey_enrolled: self.holds_a_passkey(realm_id, user_id)?,
            email_otp_enrolled: self
                .get_user(realm_id, user_id)?
                .is_some_and(|user| user.email_otp_enabled()),
            offered: OfferedMethods::from_list(config.mfa_methods.as_deref()),
            passkey_required: config.webauthn_required.unwrap_or(false),
        })
    }

    fn claim_second_factor_guess(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.check_mfa_rate_limit(realm_id, user_id)?;
        self.claim_mfa_guess(realm_id, user_id)
    }

    fn record_second_factor_failure(&self, realm_id: &RealmId, user_id: &UserId) {
        self.record_mfa_failed_attempt(realm_id, user_id);
        self.emit_mfa_failed_audit(realm_id, user_id, "email_code");
    }

    fn clear_second_factor_failures(&self, realm_id: &RealmId, user_id: &UserId) {
        self.clear_mfa_attempts(realm_id, user_id);
        self.release_mfa_guesses(realm_id, user_id);
    }

    fn start_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        self.webauthn_registration_options(realm_id, user_id, options)
    }

    fn complete_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        let require_uv = self.realm_requires_user_verification(realm_id);
        self.register_webauthn_credential(
            realm_id,
            user_id,
            client_data_json,
            attestation_object,
            origin,
            discoverable,
            client_extensions,
            require_uv,
        )
    }

    fn complete_webauthn_registration_user_verified(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        self.register_webauthn_credential(
            realm_id,
            user_id,
            client_data_json,
            attestation_object,
            origin,
            discoverable,
            client_extensions,
            true,
        )
    }

    fn start_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        options: &AuthenticationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        self.webauthn_authentication_options(realm_id, user_id, options)
    }

    fn complete_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        self.verify_webauthn_assertion(realm_id, &params)
            .inspect_err(|e| {
                let claimed = params
                    .user_handle
                    .and_then(webauthn::user_of_handle)
                    .filter(|user| matches!(self.get_user(realm_id, user), Ok(Some(_))));
                let account = claimed.as_ref().map_or(Account::Unknown, Account::Claimed);
                self.audit_if_refused(realm_id, account, Step::First("passkey"), e);
            })
    }

    fn complete_webauthn_second_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        self.verify_webauthn_assertion(realm_id, &params)
            .and_then(|result| {
                if result.user_id() == user_id {
                    Ok(result)
                } else {
                    Err(IdentityError::WebAuthnAuthenticationFailed {
                        reason: "the passkey belongs to another account".to_string(),
                    })
                }
            })
            .inspect_err(|e| {
                let account = Account::Known(user_id);
                self.audit_if_refused(realm_id, account, Step::Second("passkey"), e);
            })
    }

    fn sign_in_with_passkey(
        &self,
        realm_id: &RealmId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        self.verify_passkey_sign_in(realm_id, params)
    }

    fn list_webauthn_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError> {
        self.load_webauthn_credentials(realm_id, user_id)
    }

    fn revoke_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError> {
        self.remove_webauthn_credential(realm_id, user_id, credential_id)
    }

    fn remove_own_passkey(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError> {
        self.remove_passkey_but_not_the_last_way_in(realm_id, user_id, credential_id)
    }

    fn rename_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError> {
        self.store_webauthn_credential_name(realm_id, user_id, credential_id, name)
    }

    fn issue_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &crate::identity::email::EmailService,
        realm_branding: Option<&crate::identity::email::EmailBranding>,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError> {
        self.send_email_otp(
            realm_id,
            email,
            otp_hmac_key_bytes,
            email_service,
            realm_branding,
            now_unix_ts,
        )
    }

    fn verify_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        now_unix_ts: u64,
    ) -> Result<(), IdentityError> {
        self.redeem_email_otp(
            realm_id,
            nonce,
            email,
            candidate_code,
            otp_hmac_key_bytes,
            now_unix_ts,
        )
    }
}
