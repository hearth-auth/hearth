use secrecy::ExposeSecret;

use crate::audit::{Actor, AuditAction, AuditContext, CreateAuditEvent};
use crate::core::{LockUnpoisoned, RealmId, Timestamp, UserId};
use crate::identity::credentials::{self, CleartextPassword, CredentialConfig, StoredCredential};
use crate::identity::error::IdentityError;
use crate::identity::kdf_gate::{compute, under_one_permit, without_permit};
use crate::identity::prelude::*;
use crate::identity::{keys, validation};
use crate::storage::Precondition;

use super::access_cut::{Ending, Made, RowChange};
use super::failed_sign_ins::{Account, Step};
use super::{remaining_lockout, AuditGap, EmbeddedIdentityEngine};

pub(super) struct PasswordRows {
    access: [Precondition; 2],
    user: Precondition,
    credential: Precondition,
    history: Precondition,
    watermark: Precondition,
}

fn is_older_than_days(created_at: i64, now: i64, days: u32) -> bool {
    now.saturating_sub(created_at) > i64::from(days).saturating_mul(86_400_000_000)
}

impl EmbeddedIdentityEngine {
    pub(super) fn refuse_breached_password(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        subject: &str,
        account: &str,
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
        let timeout = std::time::Duration::from_millis(bc.timeout_ms);
        let lookup = without_permit(realm_id, account, || {
            self.hibp.is_pwned(password.as_bytes(), api_key, timeout)
        })?;
        match lookup {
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
        Ok(self.get_realm(realm_id)?.map_or_else(
            || self.config.credential.clone(),
            |realm| self.credential_config_with(realm.config()),
        ))
    }

    pub(super) fn credential_config_with(
        &self,
        realm: &crate::identity::RealmConfig,
    ) -> CredentialConfig {
        let mut cfg = self.config.credential.clone();
        if let Some(memory_cost) = realm.password_memory_cost {
            cfg.memory_cost_kib = memory_cost;
        }
        if let Some(time_cost) = realm.password_time_cost {
            cfg.time_cost = time_cost;
        }
        cfg
    }

    pub(crate) fn dummy_hash_for_realm(&self, realm_id: &RealmId) -> String {
        let Ok(cfg) = self.credential_config_for_realm(realm_id) else {
            return self.dummy_hash.clone();
        };
        // INVARIANT: no thread hashes while it holds this lock: a hash can wait for
        // a permit whose holder waits for the lock.
        let known = self.dummy_hashes.lock_unpoisoned().get(realm_id).cloned();
        if let Some(hash) = known.filter(|hash| !credentials::argon2_params_need_rehash(hash, &cfg))
        {
            return hash;
        }
        let Ok(hash) = compute(move || credentials::compute_dummy_hash(&cfg)) else {
            return self.dummy_hash.clone();
        };
        self.dummy_hashes
            .lock_unpoisoned()
            .insert(realm_id.clone(), hash.clone());
        hash
    }

    pub(super) fn dummy_verify_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword) {
        under_one_permit(|| {
            let dummy = self.dummy_hash_for_realm(realm_id);
            let _ = credentials::verify_hash(password, &dummy);
        });
    }

    pub(super) fn check_password_policy(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        (display_name, email): (&str, &str),
    ) -> Result<Option<crate::identity::PasswordPolicy>, IdentityError> {
        validation::validate_password_length(password.as_bytes())?;
        validation::validate_password_floor(password.as_bytes())?;
        let policy = self.password_policy_for_realm(realm_id)?;
        if let Some(policy) = policy.as_ref() {
            validation::validate_password_against_policy(
                password.as_bytes(),
                policy,
                Some(display_name),
                Some(email),
            )?;
        }
        Ok(policy)
    }

    pub(super) fn check_password_rules(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<usize, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let account = user_id.as_uuid().to_string();
        self.check_password_text(
            realm_id,
            password,
            user.display_name(),
            user.email(),
            &account,
            &account,
        )
    }

    fn check_password_text(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        display_name: &str,
        email: &str,
        subject: &str,
        account: &str,
    ) -> Result<usize, IdentityError> {
        self.require_active_realm(realm_id)?;
        let policy = self.check_password_policy(realm_id, password, (display_name, email))?;
        self.refuse_breached_password(realm_id, password, subject, account)?;
        Ok(policy.as_ref().and_then(|p| p.history_depth).unwrap_or(0))
    }

    pub(super) fn vet_new_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<usize, IdentityError> {
        let history_depth = self.check_password_rules(realm_id, user_id, password)?;
        self.refuse_reused_password(realm_id, user_id, password, history_depth)?;
        Ok(history_depth)
    }

    fn refuse_reused_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
        history_depth: usize,
    ) -> Result<(), IdentityError> {
        if history_depth == 0 {
            return Ok(());
        }
        under_one_permit(|| {
            self.refuse_current_password(realm_id, user_id, password)?;

            let cfg = self.credential_config_for_realm(realm_id)?;
            let hist_key = keys::encode_credential_history_key(user_id);
            let hist_bytes = self
                .storage
                .get(realm_id, &hist_key)
                .map_err(Self::storage_err)?;
            if let Some(bytes) = hist_bytes {
                let history = Self::deserialize_credential_history(&bytes)?;
                for old_cred in &history {
                    if credentials::verify_password_with_pepper(password, old_cred, &cfg)?.0 {
                        return Err(IdentityError::PasswordReused);
                    }
                }
            }
            Ok(())
        })
    }

    pub(super) fn refuse_current_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        let current = self
            .storage
            .get(realm_id, &keys::encode_credential_key(user_id))
            .map_err(Self::storage_err)?;
        if let Some(bytes) = current {
            let cfg = self.credential_config_for_realm(realm_id)?;
            let credential = Self::deserialize_credential(&bytes)?;
            if credentials::verify_password_with_pepper(password, &credential, &cfg)?.0 {
                return Err(IdentityError::PasswordReused);
            }
        }
        Ok(())
    }

    pub(super) fn password_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        proved_under: Option<uuid::Uuid>,
    ) -> Result<PasswordRows, IdentityError> {
        let (generation, access) = self.access_generation_rows(realm_id, user_id)?;
        if proved_under.is_some_and(|proved| proved != generation) {
            return Err(IdentityError::InvalidToken);
        }
        Ok(PasswordRows {
            access,
            user: self.row_as_seen(realm_id, keys::encode_user_id(user_id))?,
            credential: self.row_as_seen(realm_id, keys::encode_credential_key(user_id))?,
            history: self.row_as_seen(realm_id, keys::encode_credential_history_key(user_id))?,
            watermark: self
                .row_as_seen(realm_id, keys::encode_password_reset_watermark(user_id))?,
        })
    }

    pub(super) fn store_vetted_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        (password, history_depth): (&CleartextPassword, usize),
        seen: PasswordRows,
        mut change: RowChange,
        action: AuditAction,
    ) -> Result<Option<Made<uuid::Uuid>>, IdentityError> {
        let now = self.clock.now().as_micros();
        let credential_cfg = self.credential_config_for_realm(realm_id)?;
        let cred = credentials::hash_password(password, &credential_cfg, now)?;
        change.deletes.retain(|key| *key != seen.credential.key);
        let keeps_history = history_depth > 0 && !change.deletes.contains(&seen.history.key);
        change.puts.push((
            seen.credential.key.clone(),
            Self::serialize_credential(&cred)?,
        ));
        if let Some(old) = seen
            .credential
            .expected
            .as_deref()
            .filter(|_| keeps_history)
        {
            let mut history = match &seen.history.expected {
                Some(bytes) => Self::deserialize_credential_history(bytes)?,
                None => Vec::new(),
            };
            history.insert(0, Self::deserialize_credential(old)?);
            history.truncate(history_depth);
            change.puts.push((
                seen.history.key.clone(),
                Self::serialize_credential_history(&history)?,
            ));
        }
        if let Some(watermark) =
            Self::later_reset_watermark(seen.watermark.expected.as_deref(), now)?
        {
            change.puts.push((seen.watermark.key.clone(), watermark));
        }
        change
            .conditions
            .extend([seen.user, seen.credential, seen.history, seen.watermark]);
        change.conditions.extend(seen.access);
        let Some(ended) = self.write_and_end_access(realm_id, user_id, Ending::All, &change)?
        else {
            return Ok(None);
        };
        self.clear_attempts(realm_id, user_id);

        let by_the_user = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: None,
        };
        let audited = self.record_audit(
            realm_id,
            (action == AuditAction::CredentialChanged).then_some(&by_the_user),
            action,
            "credential",
            &user_id.as_uuid().to_string(),
        );
        Ok(Some(
            ended.and(audited).map(|ended| ended.access_generation),
        ))
    }

    fn replace_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
        proved_under: Option<uuid::Uuid>,
    ) -> Result<uuid::Uuid, IdentityError> {
        loop {
            let seen = self.password_rows(realm_id, user_id, proved_under)?;
            if !self.verify_password(realm_id, user_id, old_password)? {
                return Err(IdentityError::InvalidCredential {
                    reason: "old password does not match".to_string(),
                });
            }
            if new_password.as_bytes() == old_password.as_bytes() {
                return Err(IdentityError::PasswordReused);
            }
            let history_depth = self.vet_new_password(realm_id, user_id, new_password)?;
            if let Some(changed) = self.store_vetted_password(
                realm_id,
                user_id,
                (new_password, history_depth),
                seen,
                RowChange::default(),
                AuditAction::CredentialChanged,
            )? {
                return changed.finish();
            }
        }
    }

    fn write_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
        proved_under: Option<uuid::Uuid>,
    ) -> Result<uuid::Uuid, IdentityError> {
        loop {
            let seen = self.password_rows(realm_id, user_id, proved_under)?;
            let history_depth = self.vet_new_password(realm_id, user_id, password)?;
            if let Some(stored) = self.store_vetted_password(
                realm_id,
                user_id,
                (password, history_depth),
                seen,
                RowChange::default(),
                AuditAction::CredentialSet,
            )? {
                return stored.finish();
            }
        }
    }

    fn password_set_at(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<i64>, IdentityError> {
        let credential = self
            .storage
            .get(realm_id, &keys::encode_credential_key(user_id))
            .map_err(Self::storage_err)?;
        credential
            .map(|bytes| Ok(Self::deserialize_credential(&bytes)?.created_at))
            .transpose()
    }

    fn compare_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError> {
        let user = self.get_user(realm_id, user_id)?;
        if user.is_none() {
            self.dummy_verify_for_realm(realm_id, password);
            return Err(IdentityError::InvalidCredential {
                reason: "verification failed".to_string(),
            });
        }

        let cred_key = keys::encode_credential_key(user_id);
        loop {
            let cred_bytes = self
                .storage
                .get(realm_id, &cred_key)
                .map_err(Self::storage_err)?;

            let Some(cred_bytes) = cred_bytes else {
                self.dummy_verify_for_realm(realm_id, password);
                return Err(IdentityError::InvalidCredential {
                    reason: "verification failed".to_string(),
                });
            };

            let cred = Self::deserialize_credential(&cred_bytes)?;
            let credential_cfg = self.credential_config_for_realm(realm_id)?;
            let (matches, upgraded) =
                under_one_permit(|| self.verify_and_upgrade(password, &cred, &credential_cfg))?;
            if let Some(upgraded) = upgraded {
                if !self.write_if(
                    realm_id,
                    &[Precondition::unchanged(cred_key.clone(), cred_bytes)],
                    &[(cred_key.clone(), Self::serialize_credential(&upgraded)?)],
                    &[],
                )? {
                    continue;
                }
            }

            return Ok(matches);
        }
    }

    fn verify_and_upgrade(
        &self,
        password: &CleartextPassword,
        cred: &StoredCredential,
        credential_cfg: &CredentialConfig,
    ) -> Result<(bool, Option<StoredCredential>), IdentityError> {
        let (matches, needs_pepper_rehash) =
            credentials::verify_password_with_pepper(password, cred, credential_cfg)?;
        if !matches {
            return Ok((false, None));
        }
        let needs_algo_upgrade = cred.algorithm != credentials::PasswordAlgorithm::Argon2id;
        let needs_param_rehash = !needs_algo_upgrade
            && credentials::argon2_params_need_rehash(&cred.hash, credential_cfg);
        let verified_whole = cred.algorithm != credentials::PasswordAlgorithm::Bcrypt
            || password.as_bytes().len() < credentials::BCRYPT_MAX_BYTES;
        if !verified_whole || !(needs_algo_upgrade || needs_param_rehash || needs_pepper_rehash) {
            return Ok((true, None));
        }
        let now = self.clock.now().as_micros();
        let mut upgraded = credentials::hash_password(password, credential_cfg, now)?;
        upgraded.created_at = cred.created_at;
        Ok((true, Some(upgraded)))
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

impl CredentialEngine for EmbeddedIdentityEngine {
    fn login_lockout_remaining(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Option<std::time::Duration> {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id).ok()?;
        let trackers = self.attempt_trackers.lock_unpoisoned();
        let tracker = trackers.get(&Self::tracker_key(realm_id, user_id))?;
        remaining_lockout(
            tracker,
            max_attempts,
            lockout_micros,
            self.clock.now().as_micros(),
        )
    }

    fn verify_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError> {
        self.check_allowed_auth_method(realm_id, "password")?;

        let guess = match self.claim_password_guess(realm_id, user_id) {
            Ok(guess) => guess,
            Err(refused) => {
                self.dummy_verify_for_realm(realm_id, password);
                return Err(refused);
            }
        };
        let answer = self.compare_password(realm_id, user_id, password);
        match &answer {
            Ok(true) => self.clear_attempts(realm_id, user_id),
            Ok(false) | Err(IdentityError::InvalidCredential { .. }) => {
                self.store_password_guesses(realm_id, user_id);
                self.emit_login_failed_audit(realm_id, user_id, &guess);
            }
            Err(_) => self.give_back_password_guess(realm_id, user_id),
        }
        answer
    }

    fn verify_password_from_known_device(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
        known_since: Timestamp,
    ) -> Result<bool, IdentityError> {
        self.check_allowed_auth_method(realm_id, "password")?;
        let set_at = self.password_set_at(realm_id, user_id)?;
        if set_at.is_none_or(|set_at| set_at > known_since.as_micros()) {
            return self.verify_password(realm_id, user_id, password);
        }
        let answer = self.compare_password(realm_id, user_id, password);
        if matches!(
            answer,
            Ok(false) | Err(IdentityError::InvalidCredential { .. })
        ) {
            self.audit_failed_sign_in(
                realm_id,
                Account::Known(user_id),
                Step::First("password"),
                "wrong_password_known_device",
                None,
            );
        }
        answer
    }

    fn has_password_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        if self
            .check_allowed_auth_method(realm_id, "password")
            .is_err()
        {
            return Ok(false);
        }
        let cred_key = keys::encode_credential_key(user_id);
        Ok(self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .is_some())
    }

    fn password_has_expired(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let max_age_days = self
            .password_policy_for_realm(realm_id)?
            .and_then(|policy| policy.max_age_days);
        let Some(days) = max_age_days else {
            return Ok(false);
        };
        let now = self.clock.now().as_micros();
        Ok(self
            .password_set_at(realm_id, user_id)?
            .is_some_and(|set_at| is_older_than_days(set_at, now, days)))
    }

    fn change_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        self.replace_password(realm_id, user_id, old_password, new_password, None)
            .map(|_| ())
    }

    fn complete_required_password_update(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ra_session_token: &str,
        ra_expires_at: Timestamp,
        access_generation: uuid::Uuid,
        current_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<uuid::Uuid, IdentityError> {
        use sha2::Digest as _;
        let token_hash = hex::encode(sha2::Sha256::digest(ra_session_token.as_bytes()));
        let marker = keys::encode_consumed_ra_password(&token_hash);
        let lock = self.token_redemption_lock(&format!("ra-password:{token_hash}"));
        let _guard = Self::redeem_alone(&lock)?;
        if !self.claim_single_use(realm_id, &marker, ra_expires_at)? {
            return Err(IdentityError::InvalidToken);
        }
        let proved_under = Some(access_generation);
        let rows = self.password_rows(realm_id, user_id, proved_under);
        let result = rows.and_then(|rows| {
            if rows.credential.expected.is_some() {
                self.replace_password(
                    realm_id,
                    user_id,
                    current_password,
                    new_password,
                    proved_under,
                )
            } else {
                self.write_password(realm_id, user_id, new_password, proved_under)
            }
        });
        if result.is_err() {
            self.release_single_use(realm_id, &marker);
        }
        result
    }

    fn check_new_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        self.vet_new_password(realm_id, user_id, password).map(drop)
    }

    fn set_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        self.write_password(realm_id, user_id, password, None)
            .map(|_| ())
    }

    fn dummy_verify_password(&self, password: &CleartextPassword) {
        let _ = credentials::verify_hash(password, &self.dummy_hash);
    }

    fn dummy_verify_password_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword) {
        self.dummy_verify_for_realm(realm_id, password);
    }

    fn check_ip_login_rate_limit(&self, realm_id: &RealmId, ip: &str) -> Result<(), IdentityError> {
        self.enforce_ip_login_limit(realm_id, ip)
    }

    fn record_failed_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        method: &str,
        reason: &str,
    ) {
        self.audit_failed_sign_in(
            realm_id,
            user_id.map_or(Account::Unknown, Account::Known),
            Step::First(method),
            reason,
            None,
        );
    }

    fn record_provider_sign_in(&self, event: &CreateAuditEvent) {
        self.audit_provider_sign_in(event);
    }

    fn record_ip_login_attempt(&self, realm_id: &RealmId, ip: &str) {
        self.track_ip_login_failure(realm_id, ip);
    }

    fn ip_login_retry_after_secs(&self, realm_id: &RealmId, ip: &str) -> u64 {
        let micros = self.ip_login_retry_after_micros(realm_id, ip);
        u64::try_from(micros).unwrap_or(0).div_ceil(1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::is_older_than_days;

    #[test]
    fn a_stored_password_age_of_any_size_does_not_overflow() {
        let day = 86_400_000_000;
        assert!(!is_older_than_days(0, 30 * day, 30));
        assert!(is_older_than_days(0, 30 * day + 1, 30));
        assert!(!is_older_than_days(i64::MIN, i64::MAX, u32::MAX));
    }
}
