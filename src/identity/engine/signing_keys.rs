use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::{ImportOutcome, LockUnpoisoned, RealmId, SessionId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::tokens::{self, JwksDocument, SigningKey};
use crate::storage::{Precondition, ScanEntry, StorageEngine};

use super::{EmbeddedIdentityEngine, KeyFamily, ShardedEpochMap};

#[derive(Clone)]
pub(super) struct RetiringSigningKey {
    pub(super) deadline_secs: u64,
    pub(super) key: Arc<SigningKey>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn get_or_load_realm_signing_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Arc<SigningKey>, IdentityError> {
        if let Some(key) = self.realm_signing_keys.get(realm_id) {
            return Ok(key);
        }

        let epoch_before = self.realm_key_epoch.get(realm_id).unwrap_or(0);

        let sys_realm = keys::system_realm_id();
        let key_storage_key = keys::encode_realm_signing_key(realm_id);
        let raw = self
            .storage
            .get(&sys_realm, &key_storage_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::RealmNotFound)?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let key_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;

        let signing_key = Arc::new(SigningKey::from_pkcs8(&key_bytes)?);

        self.realm_signing_keys
            .insert(realm_id, Arc::clone(&signing_key));
        if self.realm_key_epoch.get(realm_id).unwrap_or(0) != epoch_before {
            self.realm_signing_keys.remove(realm_id);
        }

        Ok(signing_key)
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn enroll_store_in_key_encryption(
        storage: &Arc<dyn StorageEngine>,
        kek: Option<&[u8; 32]>,
    ) -> Result<(), IdentityError> {
        let Some(kek) = kek else { return Ok(()) };
        let sys_realm = keys::system_realm_id();
        let marker = keys::encode_kek_enrollment_marker();
        let already = storage
            .get(&sys_realm, &marker)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        if already.is_some() {
            return Ok(());
        }

        let mut rewrapped = 0_usize;
        let stored = crate::identity::kek_rotation::stored_keys(storage.as_ref())
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        for entry in stored {
            if crate::identity::key_encryption::is_enveloped(&entry.value) {
                continue;
            }
            let wrapped = entry.wrapped(&entry.value, kek)?;
            crate::identity::kek_rotation::replace_as_read(storage.as_ref(), entry, wrapped)?;
            rewrapped += 1;
        }

        storage
            .put(&sys_realm, &marker, &[1_u8])
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        tracing::info!(
            rewrapped,
            "key_encryption_key enrolled: every stored signing key is now HKEY-enveloped"
        );
        Ok(())
    }

    pub(super) fn load_or_persist_global_signing_key(
        storage: &Arc<dyn StorageEngine>,
        kek: Option<&[u8; 32]>,
    ) -> Result<SigningKey, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_global_signing_key();

        crate::storage::existing_or_created(
            || {
                let Some(raw) = storage.get(&sys_realm, &storage_key)? else {
                    return Ok(None);
                };
                let key_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
                SigningKey::from_pkcs8(&key_bytes).map(Some)
            },
            || {
                let signing_key = SigningKey::generate()?;
                let stored =
                    crate::identity::key_encryption::wrap_key(signing_key.pkcs8_bytes(), kek)?;
                if storage.put_if_absent(&sys_realm, &storage_key, &stored)? {
                    Ok(signing_key)
                } else {
                    Err(IdentityError::Internal {
                        reason: "the global signing key is missing right after it was stored"
                            .to_string(),
                    })
                }
            },
        )
        .map(|(signing_key, _)| signing_key)
    }

    fn stored_active_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<(Precondition, SigningKey), IdentityError> {
        let row_key = keys::encode_realm_signing_key(realm_id);
        let row = self
            .storage
            .get(&keys::system_realm_id(), &row_key)?
            .ok_or(IdentityError::RealmNotFound)?;
        self.sync_realm_key_epoch(realm_id);
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let pkcs8 = crate::identity::key_encryption::unwrap_key_strict(&row, kek)?;
        let key = SigningKey::from_pkcs8(&pkcs8)?;
        Ok((Precondition::unchanged(row_key, row), key))
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub(super) fn issuing_key(&self, realm_id: &RealmId) -> Result<Arc<SigningKey>, IdentityError> {
        match self.get_or_load_realm_signing_key(realm_id) {
            Err(IdentityError::RealmNotFound) if *realm_id == keys::system_realm_id() => {
                Ok(Arc::clone(&self.signing_key))
            }
            loaded => loaded,
        }
    }

    pub(super) fn realm_key_epoch_bump_locked(
        &self,
        realm_id: &RealmId,
    ) -> (u64, (Vec<u8>, Vec<u8>)) {
        let next_epoch = self
            .read_persisted_key_epoch(realm_id)
            .max(self.realm_key_epoch.get(realm_id).unwrap_or(0))
            .wrapping_add(1);
        (
            next_epoch,
            (
                keys::encode_realm_key_epoch(realm_id),
                next_epoch.to_le_bytes().to_vec(),
            ),
        )
    }

    pub(super) fn evict_realm_key_caches_locked(&self, realm_id: &RealmId, epoch: u64) {
        self.realm_key_epoch.insert(realm_id, epoch);

        self.realm_signing_keys.remove(realm_id);
        self.realm_retiring_keys.remove(realm_id);
        self.realm_id_token_rsa_keys.remove(realm_id);
        self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        self.flush_token_claims_cache();
    }

    pub(super) fn get_or_load_realm_retiring_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Arc<Vec<RetiringSigningKey>>, IdentityError> {
        self.cached_key_rows(
            &self.realm_retiring_keys,
            realm_id,
            &keys::realm_retiring_key_scan_prefix(realm_id),
            |rows| self.read_realm_retiring_keys(realm_id, rows),
        )
    }

    pub(super) fn cached_key_rows<T>(
        &self,
        cache: &ShardedEpochMap<RealmId, Arc<Vec<T>>>,
        realm_id: &RealmId,
        prefix: &[u8],
        read: impl FnOnce(&[ScanEntry]) -> Vec<T>,
    ) -> Result<Arc<Vec<T>>, IdentityError> {
        if let Some(kept) = cache.get(realm_id) {
            return Ok(kept);
        }
        let sys_realm = keys::system_realm_id();
        let end = keys::prefix_end(prefix);
        let rows = self.storage.scan(&sys_realm, prefix, &end)?;
        let loaded = Arc::new(read(&rows));
        cache.insert(realm_id, Arc::clone(&loaded));
        let stored = self.storage.scan_keys(&sys_realm, prefix, &end);
        let unchanged = stored.is_ok_and(|now| now.iter().eq(rows.iter().map(|row| &row.key)));
        if !unchanged {
            cache.remove(realm_id);
        }
        Ok(loaded)
    }

    fn read_realm_retiring_keys(
        &self,
        realm_id: &RealmId,
        rows: &[ScanEntry],
    ) -> Vec<RetiringSigningKey> {
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let mut out = Vec::new();
        for entry in rows {
            let Some(deadline_secs) = keys::parse_retiring_key_deadline(&entry.key) else {
                continue;
            };
            match crate::identity::key_encryption::unwrap_key_strict(&entry.value, kek)
                .map_err(IdentityError::from)
                .and_then(|plaintext| SigningKey::from_pkcs8(&plaintext))
            {
                Ok(retiring_key) => out.push(RetiringSigningKey {
                    deadline_secs,
                    key: Arc::new(retiring_key),
                }),
                Err(e) => tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "a retiring signing key could not be read; its tokens are refused"
                ),
            }
        }
        out
    }

    fn try_rotate_realm_signing_key(
        &self,
        realm_id: &RealmId,
        grace_period_secs: u64,
    ) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let (unchanged, old_key) = self.stored_active_key(realm_id)?;
        let old_key_id = old_key.key_id().to_string();
        let old_pkcs8 = Zeroizing::new(old_key.pkcs8_bytes().to_vec());

        let (old_rsa, rsa_present) = match self.load_realm_id_token_rsa_key(realm_id) {
            Ok(Some(key)) => (Some(key), true),
            Ok(None) => (None, false),
            Err(e) => {
                tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "RS256 ID-token key could not be loaded; rotation replaces it with no \
                     grace window"
                );
                (None, true)
            }
        };
        let new_rsa = if rsa_present {
            Some(tokens::RsaIdTokenSigningKey::generate()?)
        } else {
            None
        };

        let new_key = SigningKey::generate()?;
        let new_pkcs8 = Zeroizing::new(new_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let new_stored = crate::identity::key_encryption::wrap_key(&new_pkcs8, kek)?;

        let mut puts: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(keys::encode_realm_signing_key(realm_id), new_stored)];
        let mut deletes: Vec<Vec<u8>> = Vec::new();

        let now_secs = self.clock.now().as_unix_secs();
        let revoking = grace_period_secs == 0;
        let cutoff = if revoking { None } else { Some(now_secs) };
        let purge = self.retiring_rows_to_purge(realm_id, KeyFamily::Ed25519, cutoff)?;
        let purged = purge.rows.len();
        deletes.extend(purge.rows);
        let mut retired = purge.kids;
        retired.push(old_key_id.clone());
        puts.extend(Self::retired_record_puts(
            realm_id,
            KeyFamily::Ed25519,
            &retired,
            now_secs,
        ));

        let deadline_secs = now_secs.saturating_add(grace_period_secs);
        if !revoking {
            let old_stored = crate::identity::key_encryption::wrap_key(&old_pkcs8, kek)?;
            puts.push((
                keys::encode_realm_retiring_key(realm_id, deadline_secs, &old_key_id),
                old_stored,
            ));
        }

        let rsa_rotation = self.plan_realm_id_token_rsa_rotation(
            realm_id,
            old_rsa.as_deref(),
            new_rsa.as_ref(),
            now_secs,
            deadline_secs,
            revoking,
            &mut puts,
            &mut deletes,
        )?;

        let (epoch, epoch_entry) = self.realm_key_epoch_bump_locked(realm_id);
        puts.push(epoch_entry);
        if !self.write_if(&sys_realm, &[unchanged], &puts, &deletes)? {
            return Ok(false);
        }
        self.evict_realm_key_caches_locked(realm_id, epoch);

        let (rsa_old_kid, rsa_new_kid) = match &rsa_rotation {
            Some((old, new)) => (old.clone().unwrap_or_default(), new.clone()),
            None => (String::new(), String::new()),
        };
        tracing::info!(
            realm = %realm_id.as_uuid(),
            old_kid = %old_key_id,
            new_kid = %new_key.key_id(),
            rs256_old_kid = %rsa_old_kid,
            rs256_new_kid = %rsa_new_kid,
            grace_period_secs,
            deadline_secs,
            purged_retiring_keys = purged,
            outcome = if revoking {
                "every retired key for this realm is revoked"
            } else {
                "old key enters its grace period"
            },
            "signing key rotated"
        );

        Ok(true)
    }

    fn try_import_system_realm_key(
        &self,
        archived: &SigningKey,
        overwrite: bool,
    ) -> Result<Option<ImportOutcome>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let (unchanged, current) = self.stored_active_key(&sys_realm)?;
        let outcome = self.plan_system_key_import(&current, archived, overwrite)?;
        if outcome == ImportOutcome::Skipped {
            return Ok(Some(outcome));
        }
        let pristine = outcome == ImportOutcome::Created;

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let plaintext = Zeroizing::new(archived.pkcs8_bytes().to_vec());
        let stored = crate::identity::key_encryption::wrap_key(&plaintext, kek)?;
        let now_secs = self.clock.now().as_unix_secs();
        let mut puts = vec![(keys::encode_realm_signing_key(&sys_realm), stored)];
        puts.extend(Self::retired_record_puts(
            &sys_realm,
            KeyFamily::Ed25519,
            &[current.key_id().to_string()],
            now_secs,
        ));
        let (epoch, epoch_entry) = self.realm_key_epoch_bump_locked(&sys_realm);
        puts.push(epoch_entry);
        if !self.write_if(&sys_realm, &[unchanged], &puts, &[])? {
            return Ok(None);
        }
        self.evict_realm_key_caches_locked(&sys_realm, epoch);
        tracing::warn!(
            new_kid = %archived.key_id(),
            replaced_kid = %current.key_id(),
            pristine,
            "system realm signing key restored from a backup archive"
        );
        Ok(Some(outcome))
    }

    pub(super) fn plan_system_key_import(
        &self,
        current: &SigningKey,
        archived: &SigningKey,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        if current.key_id() == archived.key_id() {
            return Ok(ImportOutcome::Skipped);
        }
        let pristine = !self.system_realm_has_users()?;
        if !pristine && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        self.refuse_rotated_away_active_key(
            &keys::system_realm_id(),
            KeyFamily::Ed25519,
            archived.key_id(),
        )?;
        Ok(if pristine {
            ImportOutcome::Created
        } else {
            ImportOutcome::Overwritten
        })
    }

    pub(super) fn purge_realm_retiring_keys(
        storage: &Arc<dyn StorageEngine>,
        realm_id: &RealmId,
        cutoff_secs: Option<u64>,
    ) -> usize {
        let sys_realm = keys::system_realm_id();
        let scan_prefix = keys::realm_retiring_key_scan_prefix(realm_id);
        let scan_end = keys::prefix_end(&scan_prefix);
        let entries = match storage.scan(&sys_realm, &scan_prefix, &scan_end) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::info!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "retiring-key purge: scan failed"
                );
                return 0;
            }
        };
        let mut purged = 0usize;
        for entry in entries {
            if let Some(now_secs) = cutoff_secs {
                let live = keys::parse_retiring_key_deadline(&entry.key)
                    .is_some_and(|deadline| deadline > now_secs);
                if live {
                    continue;
                }
            }
            if let Err(e) = storage.delete(&sys_realm, &entry.key) {
                tracing::warn!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "retiring-key purge: delete failed"
                );
            } else {
                purged += 1;
            }
        }
        purged
    }
}

impl KeyEngine for EmbeddedIdentityEngine {
    fn realm_jwks(&self, realm_id: &RealmId) -> Result<JwksDocument, IdentityError> {
        self.sync_realm_key_epoch(realm_id);
        let active_key = self.get_or_load_realm_signing_key(realm_id)?;
        let mut jwks = active_key.to_jwks();

        let now_secs = self.clock.now().as_unix_secs();
        for entry in self.get_or_load_realm_retiring_keys(realm_id)?.iter() {
            if entry.deadline_secs <= now_secs {
                continue;
            }
            jwks.keys.extend(entry.key.to_jwks().keys);
        }

        jwks.keys.extend(self.realm_id_token_rsa_jwks(realm_id));

        Ok(jwks)
    }

    fn rotate_realm_signing_key(
        &self,
        realm_id: &RealmId,
        grace_period_secs: u64,
    ) -> Result<(), IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock_unpoisoned();
        while !self.try_rotate_realm_signing_key(realm_id, grace_period_secs)? {}
        Ok(())
    }

    fn jwks(&self) -> JwksDocument {
        let mut keys = vec![self.signing_key.to_jwk()];
        let sys_realm = keys::system_realm_id();
        match self.realm_jwks(&sys_realm) {
            Ok(realm_doc) => {
                let seen: std::collections::HashSet<String> =
                    keys.iter().map(|k| k.kid.clone()).collect();
                for k in realm_doc.keys {
                    if !seen.contains(&k.kid) {
                        keys.push(k);
                    }
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to include system-realm key in global JWKS");
            }
        }
        JwksDocument { keys }
    }

    fn import_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let archived = SigningKey::from_pkcs8(pkcs8)?;
        let _ops_guard = self.realm_ops_lock.lock_unpoisoned();
        loop {
            if let Some(outcome) = self.try_import_system_realm_key(&archived, overwrite)? {
                return Ok(outcome);
            }
        }
    }

    fn generate_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<crate::identity::types::RequiredAction>,
        oidc_params: crate::identity::ra_token::OidcParams,
        access_generation: uuid::Uuid,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        let generation = self.ra_generation(realm_id, user_id)?;
        crate::identity::ra_token::generate(
            &user_id.as_uuid().to_string(),
            &realm_id.as_uuid().to_string(),
            pending_actions,
            oidc_params,
            flow.map_or_else(crate::identity::ra_token::new_flow_id, str::to_string),
            generation,
            access_generation,
            &key,
            now,
        )
    }

    fn generate_browser_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<crate::identity::types::RequiredAction>,
        return_to: Option<String>,
        mfa_proof: crate::identity::MfaProof,
        inbox_first_factor: bool,
        sign_in: crate::identity::SignInMethod,
        access_generation: uuid::Uuid,
        old_factor_proved: bool,
        replaces: Option<(SessionId, RealmId)>,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        let generation = self.ra_generation(realm_id, user_id)?;
        crate::identity::ra_token::generate_browser(
            &user_id.as_uuid().to_string(),
            &realm_id.as_uuid().to_string(),
            pending_actions,
            return_to,
            mfa_proof,
            inbox_first_factor,
            sign_in,
            old_factor_proved,
            replaces,
            flow.map_or_else(crate::identity::ra_token::new_flow_id, str::to_string),
            generation,
            access_generation,
            &key,
            now,
        )
    }

    fn validate_ra_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        now: Timestamp,
    ) -> Result<crate::identity::ra_token::RaClaims, crate::identity::ra_token::RaTokenError> {
        use crate::identity::ra_token::RaTokenError;
        let key = self
            .get_or_load_realm_signing_key(realm_id)
            .map_err(|_| RaTokenError::InvalidSignature)?;
        let claims = crate::identity::ra_token::validate(token, key.public_key_bytes(), now)?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map(UserId::new)
            .map_err(|_| RaTokenError::MalformedClaims)?;
        match self.ra_generation(realm_id, &user_id) {
            Ok(current) if current == claims.generation => Ok(claims),
            _ => Err(RaTokenError::Revoked),
        }
    }

    fn consume_required_action_flow(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::ra_token::RaClaims,
    ) -> Result<(), IdentityError> {
        if claims.flow.is_empty() {
            return Err(IdentityError::InvalidToken);
        }
        let marker = keys::encode_consumed_ra_flow(&Self::sha256_hex(claims.flow.as_bytes()));
        let expires_at = Timestamp::from_micros(claims.exp.saturating_mul(1_000_000));
        if self.claim_single_use(realm_id, &marker, expires_at)? {
            Ok(())
        } else {
            Err(IdentityError::InvalidToken)
        }
    }

    fn preview_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let archived = SigningKey::from_pkcs8(pkcs8)?;
        let current = self.get_or_load_realm_signing_key(&keys::system_realm_id())?;
        self.plan_system_key_import(&current, &archived, overwrite)
    }

    fn check_archived_realm_keys(
        &self,
        realm_id: &RealmId,
        signing_key_pkcs8: Option<&[u8]>,
        id_token_rsa_pkcs8: Option<&[u8]>,
    ) -> Result<(), IdentityError> {
        if let Some(pkcs8) = signing_key_pkcs8 {
            let key = SigningKey::from_pkcs8(pkcs8)?;
            self.refuse_rotated_away_active_key(realm_id, KeyFamily::Ed25519, key.key_id())?;
        }
        if let Some(pkcs8) = id_token_rsa_pkcs8 {
            let key = tokens::RsaIdTokenSigningKey::from_pkcs8(pkcs8)?;
            self.refuse_rotated_away_active_key(realm_id, KeyFamily::IdTokenRs256, key.key_id())?;
        }
        Ok(())
    }

    fn restorable_realm_settings(
        &self,
        config: &crate::identity::RealmConfig,
    ) -> Result<crate::identity::RealmConfig, IdentityError> {
        crate::identity::credentials::refuse_argon2_cost_above_limit(
            config.password_memory_cost,
            config.password_time_cost,
        )
        .map_err(|reason| IdentityError::InvalidInput { reason })?;
        let mut config = config.clone();
        if self.check_realm_argon2_floor(&config).is_err() {
            let own = &self.config.credential;
            let memory = config.password_memory_cost.unwrap_or(own.memory_cost_kib);
            let time = config.password_time_cost.unwrap_or(own.time_cost);
            config.password_memory_cost =
                Some(memory.max(crate::identity::credentials::OWASP_ARGON2_MIN_MEMORY_KIB_T2));
            config.password_time_cost = Some(time.max(2));
        }
        Ok(config)
    }
}
