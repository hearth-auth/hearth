use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::{ImportOutcome, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::tokens::SigningKey;
use crate::storage::StorageEngine;

use super::{EmbeddedIdentityEngine, KeyFamily};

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
            .map(|k| k.as_bytes());
        let key_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;

        let signing_key = Arc::new(SigningKey::from_pkcs8(&key_bytes)?);

        self.realm_signing_keys
            .insert(realm_id.clone(), Arc::clone(&signing_key));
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
            let wrapped = crate::identity::key_encryption::wrap_key(&entry.value, Some(kek))?;
            storage
                .put(&entry.realm, &entry.key, &wrapped)
                .map_err(|e| IdentityError::Storage(Box::new(e)))?;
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

        if let Some(raw) = storage
            .get(&sys_realm, &storage_key)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
        {
            let key_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
            return SigningKey::from_pkcs8(&key_bytes);
        }

        let signing_key = SigningKey::generate()?;
        let plaintext = Zeroizing::new(signing_key.pkcs8_bytes().to_vec());
        let stored = crate::identity::key_encryption::wrap_key(&plaintext, kek)?;
        storage
            .put(&sys_realm, &storage_key, &stored)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;

        Ok(signing_key)
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub(super) fn get_signing_key_or_default(&self, realm_id: &RealmId) -> Arc<SigningKey> {
        self.get_or_load_realm_signing_key(realm_id)
            .unwrap_or_else(|_| Arc::clone(&self.signing_key))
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
        self.realm_key_epoch.insert(realm_id.clone(), epoch);

        self.realm_signing_keys.remove(realm_id);
        self.realm_retiring_keys.remove(realm_id);
        self.realm_id_token_rsa_keys.remove(realm_id);
        self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        self.flush_token_claims_cache();
    }

    pub(super) fn get_or_load_realm_retiring_keys(
        &self,
        realm_id: &RealmId,
    ) -> Arc<Vec<RetiringSigningKey>> {
        if let Some(keys) = self.realm_retiring_keys.get(realm_id) {
            return keys;
        }
        let loaded = Arc::new(self.load_realm_retiring_keys(realm_id));
        self.realm_retiring_keys
            .insert(realm_id.clone(), Arc::clone(&loaded));
        loaded
    }

    pub(super) fn load_realm_retiring_keys(&self, realm_id: &RealmId) -> Vec<RetiringSigningKey> {
        let sys_realm = keys::system_realm_id();
        let scan_prefix = keys::realm_retiring_key_scan_prefix(realm_id);
        let scan_end = keys::prefix_end(&scan_prefix);
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let mut out = Vec::new();
        if let Ok(entries) = self.storage.scan(&sys_realm, &scan_prefix, &scan_end) {
            for entry in entries {
                let Some(deadline_secs) = keys::parse_retiring_key_deadline(&entry.key) else {
                    continue;
                };
                let Ok(plaintext) =
                    crate::identity::key_encryption::unwrap_key_strict(&entry.value, kek)
                else {
                    continue;
                };
                if let Ok(retiring_key) = SigningKey::from_pkcs8(&plaintext) {
                    out.push(RetiringSigningKey {
                        deadline_secs,
                        key: Arc::new(retiring_key),
                    });
                }
            }
        }
        out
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
