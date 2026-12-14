use secrecy::ExposeSecret;

use crate::audit::AuditAction;
use crate::core::{RealmId, UserId};
use crate::identity::credentials::{self, CleartextPassword, CredentialConfig, StoredCredential};
use crate::identity::error::IdentityError;
use crate::identity::{keys, validation, IdentityEngine};

use super::{AuditGap, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn refuse_breached_password(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        subject: &str,
    ) -> Result<(), IdentityError> {
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        let bc = &realm.config().breach_check;
        if !bc.enabled {
            return Ok(());
        }
        let api_key = if bc.hibp_api_key.expose_secret().is_empty() {
            None
        } else {
            Some(bc.hibp_api_key.expose_secret().as_str())
        };
        match self.hibp.is_pwned(password.as_bytes(), api_key) {
            Ok(true) => {
                self.record_audit(
                    realm_id,
                    None,
                    crate::audit::AuditAction::PasswordCompromisedRejected,
                    "credential",
                    subject,
                )
                .unwrap_or_else(AuditGap::already_failing);
                Err(IdentityError::PasswordCompromised)
            }
            Ok(false) => Ok(()),
            Err(e) => {
                tracing::warn!(
                    subject = %subject,
                    reason = %e,
                    "HIBP breach-check unavailable; accepting password (fail-open)"
                );
                self.record_audit(
                    realm_id,
                    None,
                    crate::audit::AuditAction::BreachCheckUnavailable,
                    "credential",
                    subject,
                )?;
                Ok(())
            }
        }
    }

    pub(super) fn serialize_credential(cred: &StoredCredential) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(cred).map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn deserialize_credential(bytes: &[u8]) -> Result<StoredCredential, IdentityError> {
        crate::codec::decode(bytes).map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn serialize_credential_history(
        history: &[StoredCredential],
    ) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(history).map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn deserialize_credential_history(
        bytes: &[u8],
    ) -> Result<Vec<StoredCredential>, IdentityError> {
        crate::codec::decode(bytes).map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn password_policy_for_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<crate::identity::PasswordPolicy>, IdentityError> {
        Ok(self
            .get_realm(realm_id)?
            .and_then(|r| r.config().password_policy.clone()))
    }

    pub(super) fn check_realm_argon2_floor(
        &self,
        config: &crate::identity::RealmConfig,
    ) -> Result<(), IdentityError> {
        if config.password_memory_cost.is_none() && config.password_time_cost.is_none() {
            return Ok(());
        }
        if !self.config.credential.meets_owasp_floor() {
            return Ok(());
        }
        let memory = config
            .password_memory_cost
            .unwrap_or(self.config.credential.memory_cost_kib);
        let time = config
            .password_time_cost
            .unwrap_or(self.config.credential.time_cost);
        credentials::validate_argon2_cost(memory, time)
            .map_err(|reason| IdentityError::InvalidInput { reason })
    }

    pub(super) fn credential_config_for_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<CredentialConfig, IdentityError> {
        let mut cfg = self.config.credential.clone();
        if let Some(realm) = self.get_realm(realm_id)? {
            if let Some(memory_cost) = realm.config().password_memory_cost {
                cfg.memory_cost_kib = memory_cost;
            }
            if let Some(time_cost) = realm.config().password_time_cost {
                cfg.time_cost = time_cost;
            }
        }
        Ok(cfg)
    }

    pub(crate) fn dummy_hash_for_realm(&self, realm_id: &RealmId) -> String {
        #[allow(clippy::expect_used)]
        // INVARIANT: the cache mutex guards a HashMap only; nothing it calls
        // can panic while the lock is held, so it cannot be poisoned.
        let mut cache = self
            .dummy_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hash) = cache.get(realm_id) {
            return hash.clone();
        }
        let hash = match self.credential_config_for_realm(realm_id) {
            Ok(cfg) => credentials::compute_dummy_hash(&cfg),
            Err(_) => self.dummy_hash.clone(),
        };
        cache.insert(realm_id.clone(), hash.clone());
        hash
    }

    pub(super) fn dummy_verify_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword) {
        let dummy = self.dummy_hash_for_realm(realm_id);
        let _ = credentials::verify_hash(password, &dummy);
    }

    pub(super) fn vet_new_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<usize, IdentityError> {
        self.require_active_realm(realm_id)?;
        validation::validate_password_length(password.as_bytes())?;
        validation::validate_password_floor(password.as_bytes())?;

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let policy = self.password_policy_for_realm(realm_id)?;
        if let Some(policy) = policy.as_ref() {
            validation::validate_password_against_policy(
                password.as_bytes(),
                policy,
                Some(user.display_name()),
                Some(user.email()),
            )?;
        }

        self.refuse_breached_password(realm_id, password, &user_id.as_uuid().to_string())?;

        let history_depth = policy.as_ref().and_then(|p| p.history_depth).unwrap_or(0);

        if history_depth > 0 {
            let current_key = keys::encode_credential_key(user_id);
            if let Some(bytes) = self
                .storage
                .get(realm_id, &current_key)
                .map_err(Self::storage_err)?
            {
                let current_cred = Self::deserialize_credential(&bytes)?;
                if credentials::verify_hash(password, &current_cred.hash)? {
                    return Err(IdentityError::PasswordReused);
                }
            }

            let hist_key = keys::encode_credential_history_key(user_id);
            let hist_bytes = self
                .storage
                .get(realm_id, &hist_key)
                .map_err(Self::storage_err)?;
            if let Some(bytes) = hist_bytes {
                let history = Self::deserialize_credential_history(&bytes)?;
                for old_cred in &history {
                    if credentials::verify_hash(password, &old_cred.hash)? {
                        return Err(IdentityError::PasswordReused);
                    }
                }
            }
        }

        Ok(history_depth)
    }

    pub(super) fn store_vetted_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
        history_depth: usize,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();
        let credential_cfg = self.credential_config_for_realm(realm_id)?;
        let cred = credentials::hash_password(password, &credential_cfg, now)?;
        let cred_bytes = Self::serialize_credential(&cred)?;
        let cred_key = keys::encode_credential_key(user_id);

        if history_depth > 0 {
            let old_bytes = self
                .storage
                .get(realm_id, &cred_key)
                .map_err(Self::storage_err)?;
            if let Some(bytes) = old_bytes {
                let old_cred = Self::deserialize_credential(&bytes)?;
                let hist_key = keys::encode_credential_history_key(user_id);
                let hist_bytes = self
                    .storage
                    .get(realm_id, &hist_key)
                    .map_err(Self::storage_err)?;
                let mut history = if let Some(b) = hist_bytes {
                    Self::deserialize_credential_history(&b)?
                } else {
                    Vec::new()
                };
                history.insert(0, old_cred);
                history.truncate(history_depth);
                let new_hist_bytes = Self::serialize_credential_history(&history)?;
                self.storage
                    .put(realm_id, &hist_key, &new_hist_bytes)
                    .map_err(Self::storage_err)?;
            }
        }

        self.storage
            .put(realm_id, &cred_key, &cred_bytes)
            .map_err(Self::storage_err)?;

        self.set_password_reset_watermark(realm_id, user_id, now)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialSet,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        if let Err(e) = self.revoke_all_user_sessions(realm_id, user_id, None) {
            tracing::warn!(
                user_id = %user_id.as_uuid(),
                error = %e,
                "revoke_all_user_sessions failed on set_password"
            );
        }

        Ok(())
    }
}

pub(super) fn classify_phc_algorithm(
    phc: &str,
) -> Option<crate::identity::credentials::PasswordAlgorithm> {
    use crate::identity::credentials::PasswordAlgorithm;
    if phc.starts_with("$argon2id$") {
        Some(PasswordAlgorithm::Argon2id)
    } else if phc.starts_with("$2a$") || phc.starts_with("$2b$") || phc.starts_with("$2y$") {
        Some(PasswordAlgorithm::Bcrypt)
    } else if phc.starts_with("$scrypt$") {
        Some(PasswordAlgorithm::Scrypt)
    } else if phc.starts_with("$pbkdf2-sha256$") {
        Some(PasswordAlgorithm::Pbkdf2Sha256)
    } else {
        None
    }
}
