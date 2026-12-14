use std::sync::Arc;

use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::tokens::SigningKey;

use super::EmbeddedIdentityEngine;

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
