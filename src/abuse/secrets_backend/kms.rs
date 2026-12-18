use super::{SecretsBackend, SecretsError};
use crate::core::RealmId;

#[derive(Debug, Default)]
pub struct KmsSecretsBackend;

impl SecretsBackend for KmsSecretsBackend {
    fn signing_key_der(&self, _realm_id: &RealmId) -> Result<Vec<u8>, SecretsError> {
        Err(SecretsError::NotConfigured)
    }

    fn store_signing_key_der(&self, _realm_id: &RealmId, _der: &[u8]) -> Result<(), SecretsError> {
        Err(SecretsError::NotConfigured)
    }

    fn encryption_key(&self, _realm_id: &RealmId) -> Result<[u8; 32], SecretsError> {
        Err(SecretsError::NotConfigured)
    }

    fn pepper(&self) -> Result<[u8; 32], SecretsError> {
        Err(SecretsError::NotConfigured)
    }
}
