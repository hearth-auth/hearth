mod error;
mod file;
mod hsm;
mod kms;
mod storage;
#[cfg(test)]
mod tests;

pub use error::SecretsError;
pub use file::FileSecretsBackend;
pub use hsm::HsmSecretsBackend;
pub use kms::KmsSecretsBackend;
pub use storage::StorageSecretsBackend;

use crate::core::RealmId;

pub trait SecretsBackend: Send + Sync {
    fn signing_key_der(&self, realm_id: &RealmId) -> Result<Vec<u8>, SecretsError>;

    fn store_signing_key_der(&self, realm_id: &RealmId, der: &[u8]) -> Result<(), SecretsError>;

    fn encryption_key(&self, realm_id: &RealmId) -> Result<[u8; 32], SecretsError>;

    fn pepper(&self) -> Result<[u8; 32], SecretsError>;
}
