use std::sync::Arc;

use super::{SecretsBackend, SecretsError};
use crate::core::RealmId;
use crate::storage::StorageEngine;

const STORAGE_SIGNING_KEY_PREFIX: &str = "realm:key:";
pub(super) const STORAGE_EAR_KEY_PREFIX: &str = "realm:ear:";
pub(super) const STORAGE_PEPPER_KEY: &[u8] = b"sys:secrets:pepper";

pub struct StorageSecretsBackend {
    storage: Arc<dyn StorageEngine>,
    system_realm: RealmId,
}

impl std::fmt::Debug for StorageSecretsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageSecretsBackend")
            .field("system_realm", &self.system_realm)
            .finish_non_exhaustive()
    }
}

impl StorageSecretsBackend {
    pub fn new(storage: Arc<dyn StorageEngine>, system_realm: RealmId) -> Self {
        Self {
            storage,
            system_realm,
        }
    }
}

impl SecretsBackend for StorageSecretsBackend {
    fn signing_key_der(&self, realm_id: &RealmId) -> Result<Vec<u8>, SecretsError> {
        let key = format!("{STORAGE_SIGNING_KEY_PREFIX}{}", realm_id.as_uuid()).into_bytes();
        self.storage
            .get(&self.system_realm, &key)
            .map_err(SecretsError::from)?
            .ok_or_else(|| SecretsError::NotFound {
                key: format!("signing key for realm {}", realm_id.as_uuid()),
            })
    }

    fn store_signing_key_der(&self, realm_id: &RealmId, der: &[u8]) -> Result<(), SecretsError> {
        let key = format!("{STORAGE_SIGNING_KEY_PREFIX}{}", realm_id.as_uuid()).into_bytes();
        self.storage
            .put(&self.system_realm, &key, der)
            .map_err(SecretsError::from)
    }

    fn encryption_key(&self, realm_id: &RealmId) -> Result<[u8; 32], SecretsError> {
        let key = format!("{STORAGE_EAR_KEY_PREFIX}{}", realm_id.as_uuid()).into_bytes();
        let bytes = self
            .storage
            .get(&self.system_realm, &key)
            .map_err(SecretsError::from)?
            .ok_or_else(|| SecretsError::NotFound {
                key: format!("encryption key for realm {}", realm_id.as_uuid()),
            })?;
        let len = bytes.len();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Backend {
                reason: format!(
                    "encryption key for realm {} is {len} bytes, expected 32",
                    realm_id.as_uuid(),
                ),
            })
    }

    fn pepper(&self) -> Result<[u8; 32], SecretsError> {
        let bytes = self
            .storage
            .get(&self.system_realm, STORAGE_PEPPER_KEY)
            .map_err(SecretsError::from)?
            .ok_or(SecretsError::NotConfigured)?;
        let len = bytes.len();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Backend {
                reason: format!("pepper is {len} bytes, expected 32"),
            })
    }
}
