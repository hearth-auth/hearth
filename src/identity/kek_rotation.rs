use std::sync::Arc;

use crate::core::RealmId;
use crate::identity::key_encryption::{is_enveloped, unwrap_key, wrap_key, StorageKek};
use crate::identity::{keys, IdentityError};
use crate::storage::{Precondition, StorageEngine, StorageError};

pub const PREVIOUS_KEK_ENV: &str = "HEARTH_PREVIOUS_KEK";

pub(crate) struct StoredKey {
    pub(crate) realm: RealmId,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

pub(crate) fn stored_keys(storage: &dyn StorageEngine) -> Result<Vec<StoredKey>, StorageError> {
    let sys_realm = keys::system_realm_id();
    let mut found = Vec::new();

    for key in [
        keys::encode_global_signing_key(),
        keys::web_cookie_secret_key(),
    ] {
        if let Some(value) = storage.get(&sys_realm, &key)? {
            found.push(StoredKey {
                realm: sys_realm.clone(),
                key,
                value,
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
                });
            }
        }
    }
    Ok(found)
}

pub(crate) fn wrap_clear_records(
    storage: &dyn StorageEngine,
    kek: &[u8; 32],
) -> Result<(), IdentityError> {
    let storage_err = |e: StorageError| IdentityError::Storage(Box::new(e));
    let mut wrapped = 0_usize;
    for record in stored_records(storage).map_err(storage_err)? {
        if is_enveloped(&record.value) {
            continue;
        }
        let row = (record.key.clone(), wrap_key(&record.value, Some(kek))?);
        let as_read = Precondition::unchanged(record.key, record.value);
        if storage
            .write_batch_if(&record.realm, &[as_read], &[row], &[])
            .map_err(storage_err)?
        {
            wrapped += 1;
        }
    }
    if wrapped > 0 {
        tracing::info!(
            wrapped,
            "stored identity providers and webhooks are now wrapped under HEARTH_KEK"
        );
    }
    Ok(())
}

pub fn rotate_key_encryption_key(
    storage: &Arc<dyn StorageEngine>,
    kek: &StorageKek,
    previous: Option<&StorageKek>,
) -> Result<usize, IdentityError> {
    let storage_err = |e: StorageError| IdentityError::Storage(Box::new(e));
    let mut writes: Vec<(RealmId, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut all = stored_keys(storage.as_ref()).map_err(storage_err)?;
    all.extend(stored_records(storage.as_ref()).map_err(storage_err)?);
    for stored in all {
        if !is_enveloped(&stored.value) || unwrap_key(&stored.value, Some(kek.as_bytes())).is_ok() {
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
        let plaintext = unwrap_key(&stored.value, Some(previous.as_bytes())).map_err(|_| {
            IdentityError::Internal {
                reason: format!(
                    "a stored key opens under neither HEARTH_KEK nor {PREVIOUS_KEK_ENV}; \
                         nothing was rotated. Check that {PREVIOUS_KEK_ENV} holds the value \
                         that HEARTH_KEK had before"
                ),
            }
        })?;
        let wrapped = wrap_key(&plaintext, Some(kek.as_bytes()))?;
        writes.push((stored.realm, stored.key, wrapped));
    }

    for (realm, key, value) in &writes {
        storage.put(realm, key, value).map_err(storage_err)?;
    }
    if writes.is_empty() {
        if previous.is_some() {
            tracing::warn!(
                "{PREVIOUS_KEK_ENV} is set, but every stored key opens under HEARTH_KEK; \
                 remove {PREVIOUS_KEK_ENV}"
            );
        }
    } else {
        tracing::info!(
            rewrapped = writes.len(),
            "key_encryption_key rotated: every stored key is wrapped under HEARTH_KEK; remove \
             {PREVIOUS_KEK_ENV}"
        );
    }
    Ok(writes.len())
}
