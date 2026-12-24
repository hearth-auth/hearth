use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::RealmId;
use crate::identity::key_encryption::{is_enveloped, unwrap, wrap, RowName, StorageKek};
use crate::identity::{keys, IdentityError};
use crate::storage::kek::KeyEnvelopeError;
use crate::storage::{ClusterUnavailableCause, Precondition, StorageEngine, StorageError};

pub const PREVIOUS_KEK_ENV: &str = "HEARTH_PREVIOUS_KEK";

pub(crate) struct StoredKey {
    pub(crate) realm: RealmId,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Vec<u8>,
    pub(crate) bound: bool,
}

impl StoredKey {
    fn bound_to(&self) -> Option<RowName<'_>> {
        self.bound.then_some(RowName {
            realm: &self.realm,
            key: &self.key,
        })
    }

    fn opened(&self, kek: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, KeyEnvelopeError> {
        unwrap(&self.value, Some(kek), self.bound_to())
    }

    pub(crate) fn wrapped(
        &self,
        plaintext: &[u8],
        kek: &[u8; 32],
    ) -> Result<Vec<u8>, KeyEnvelopeError> {
        wrap(plaintext, Some(kek), self.bound_to())
    }
}

pub(crate) fn stored_keys(storage: &dyn StorageEngine) -> Result<Vec<StoredKey>, StorageError> {
    let sys_realm = keys::system_realm_id();
    let mut found = Vec::new();

    for (key, bound) in [
        (keys::encode_global_signing_key(), false),
        (keys::web_cookie_secret_key(), true),
    ] {
        if let Some(value) = storage.get(&sys_realm, &key)? {
            found.push(StoredKey {
                realm: sys_realm.clone(),
                key,
                value,
                bound,
            });
        }
    }
    for prefix in [
        keys::realm_signing_key_scan_prefix(),
        keys::realm_retiring_key_all_scan_prefix(),
        keys::realm_saml_key_scan_prefix(),
        keys::realm_id_token_rsa_key_scan_prefix(),
        keys::realm_id_token_rsa_retiring_all_scan_prefix(),
    ] {
        let end = keys::prefix_end(&prefix);
        for entry in storage.scan(&sys_realm, &prefix, &end)? {
            found.push(StoredKey {
                realm: sys_realm.clone(),
                key: entry.key,
                value: entry.value,
                bound: false,
            });
        }
    }

    let per_realm_keys = [
        keys::dpop_nonce_secret_key(),
        keys::mfa_dek_key(),
        crate::audit::keys::audit_hmac_key(),
    ];
    for realm in storage.list_realms()? {
        for key in &per_realm_keys {
            if let Some(value) = storage.get(&realm, key)? {
                found.push(StoredKey {
                    realm: realm.clone(),
                    key: key.clone(),
                    value,
                    bound: false,
                });
            }
        }
    }
    Ok(found)
}

fn stored_records(storage: &dyn StorageEngine) -> Result<Vec<StoredKey>, StorageError> {
    let mut found = Vec::new();
    for realm in storage.list_realms()? {
        for prefix in [
            keys::fed_idp_scan_prefix(),
            crate::webhook::keys::sub_scan_prefix(),
        ] {
            for entry in storage.scan(&realm, &prefix, &keys::prefix_end(&prefix))? {
                found.push(StoredKey {
                    realm: realm.clone(),
                    key: entry.key,
                    value: entry.value,
                    bound: true,
                });
            }
        }
    }
    Ok(found)
}

fn storage_err(e: StorageError) -> IdentityError {
    IdentityError::Storage(Box::new(e))
}

pub(crate) fn replace_as_read(
    storage: &dyn StorageEngine,
    read: StoredKey,
    wrapped: Vec<u8>,
) -> Result<(), IdentityError> {
    let row = (read.key.clone(), wrapped);
    let as_read = Precondition::unchanged(read.key, read.value);
    let replaced = storage
        .write_batch_if(&read.realm, &[as_read], &[row], &[])
        .map_err(storage_err)?;
    if replaced {
        return Ok(());
    }
    Err(storage_err(StorageError::ClusterUnavailable {
        reason: "a stored secret changed on another node while this node wrapped it".to_string(),
        cause: ClusterUnavailableCause::ReplicationLag,
    }))
}

pub(crate) fn wrap_clear_records(
    storage: &dyn StorageEngine,
    kek: &[u8; 32],
) -> Result<(), IdentityError> {
    let mut wrapped = 0_usize;
    for record in stored_records(storage).map_err(storage_err)? {
        if is_enveloped(&record.value) {
            continue;
        }
        let row = record.wrapped(&record.value, kek)?;
        replace_as_read(storage, record, row)?;
        wrapped += 1;
    }
    if wrapped > 0 {
        tracing::info!(
            wrapped,
            "stored identity providers and webhooks are now wrapped under HEARTH_KEK"
        );
    }
    Ok(())
}

pub fn holds_wrapped_key(storage: &dyn StorageEngine) -> Result<bool, StorageError> {
    let keys = stored_keys(storage)?;
    Ok(keys.iter().any(|key| is_enveloped(&key.value)))
}

pub fn rotate_key_encryption_key(
    storage: &Arc<dyn StorageEngine>,
    kek: &StorageKek,
    previous: Option<&StorageKek>,
) -> Result<usize, IdentityError> {
    let mut writes: Vec<(StoredKey, Vec<u8>)> = Vec::new();
    let mut all = stored_keys(storage.as_ref()).map_err(storage_err)?;
    all.extend(stored_records(storage.as_ref()).map_err(storage_err)?);
    for stored in all {
        if !is_enveloped(&stored.value) || stored.opened(kek.as_bytes()).is_ok() {
            continue;
        }
        let Some(previous) = previous else {
            return Err(IdentityError::Internal {
                reason: format!(
                    "a stored key does not open under HEARTH_KEK. If you changed HEARTH_KEK, \
                     start once with the old value in {PREVIOUS_KEK_ENV} to rotate the store \
                     (docs/guides/config-migration.md)"
                ),
            });
        };
        let plaintext =
            stored
                .opened(previous.as_bytes())
                .map_err(|_| IdentityError::Internal {
                    reason: format!(
                        "a stored key opens under neither HEARTH_KEK nor {PREVIOUS_KEK_ENV}; \
                         nothing was rotated. Check that {PREVIOUS_KEK_ENV} holds the value \
                         that HEARTH_KEK had before"
                    ),
                })?;
        let wrapped = stored.wrapped(&plaintext, kek.as_bytes())?;
        writes.push((stored, wrapped));
    }

    let rewrapped = writes.len();
    for (stored, wrapped) in writes {
        replace_as_read(storage.as_ref(), stored, wrapped)?;
    }
    if rewrapped == 0 {
        if previous.is_some() {
            tracing::warn!(
                "{PREVIOUS_KEK_ENV} is set, but every stored key opens under HEARTH_KEK; \
                 remove {PREVIOUS_KEK_ENV}"
            );
        }
    } else {
        tracing::info!(
            rewrapped,
            "key_encryption_key rotated: every stored key is wrapped under HEARTH_KEK; remove \
             {PREVIOUS_KEK_ENV}"
        );
    }
    Ok(rewrapped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    #[test]
    fn a_row_that_changed_after_the_read_is_kept_and_the_step_is_repeated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = EmbeddedStorageEngine::open(config).expect("storage");
        let realm = RealmId::generate();
        storage.put(&realm, b"row", b"newer").expect("put");
        let read = |value: &[u8]| StoredKey {
            realm: realm.clone(),
            key: b"row".to_vec(),
            value: value.to_vec(),
            bound: false,
        };

        let refused = replace_as_read(&storage, read(b"older"), b"wrapped".to_vec());

        let refused = refused.expect_err("the row is not the one that was read");
        assert!(refused.to_string().contains("changed"), "{refused}");
        let kept = storage.get(&realm, b"row").expect("get");
        assert_eq!(kept, Some(b"newer".to_vec()));
        replace_as_read(&storage, read(b"newer"), b"wrapped".to_vec()).expect("the current row");
        let replaced = storage.get(&realm, b"row").expect("get");
        assert_eq!(replaced, Some(b"wrapped".to_vec()));
    }
}
