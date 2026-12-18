use std::path::PathBuf;

use super::{SecretsBackend, SecretsError};
use crate::core::RealmId;

pub struct FileSecretsBackend {
    root: PathBuf,
}

impl std::fmt::Debug for FileSecretsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSecretsBackend")
            .field("root", &self.root)
            .finish()
    }
}

impl FileSecretsBackend {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(self.root.join("signing"))?;
        std::fs::create_dir_all(self.root.join("ear"))?;
        Ok(())
    }

    fn signing_key_path(&self, realm_id: &RealmId) -> PathBuf {
        self.root
            .join("signing")
            .join(format!("{}.der", realm_id.as_uuid()))
    }

    fn ear_key_path(&self, realm_id: &RealmId) -> PathBuf {
        self.root
            .join("ear")
            .join(format!("{}.bin", realm_id.as_uuid()))
    }

    fn pepper_path(&self) -> PathBuf {
        self.root.join("pepper.bin")
    }
}

impl SecretsBackend for FileSecretsBackend {
    fn signing_key_der(&self, realm_id: &RealmId) -> Result<Vec<u8>, SecretsError> {
        let path = self.signing_key_path(realm_id);
        std::fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretsError::NotFound {
                    key: format!("signing key for realm {}", realm_id.as_uuid()),
                }
            } else {
                SecretsError::Io {
                    reason: e.to_string(),
                }
            }
        })
    }

    fn store_signing_key_der(&self, realm_id: &RealmId, der: &[u8]) -> Result<(), SecretsError> {
        let path = self.signing_key_path(realm_id);
        let tmp = path.with_extension("der.tmp");
        std::fs::write(&tmp, der).map_err(|e| SecretsError::Io {
            reason: e.to_string(),
        })?;
        std::fs::rename(&tmp, &path).map_err(|e| SecretsError::Io {
            reason: e.to_string(),
        })
    }

    fn encryption_key(&self, realm_id: &RealmId) -> Result<[u8; 32], SecretsError> {
        let path = self.ear_key_path(realm_id);
        let bytes = std::fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretsError::NotFound {
                    key: format!("encryption key for realm {}", realm_id.as_uuid()),
                }
            } else {
                SecretsError::Io {
                    reason: e.to_string(),
                }
            }
        })?;
        let len = bytes.len();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Backend {
                reason: format!("ear key at {} is {len} bytes, expected 32", path.display()),
            })
    }

    fn pepper(&self) -> Result<[u8; 32], SecretsError> {
        let path = self.pepper_path();
        let bytes = std::fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretsError::NotConfigured
            } else {
                SecretsError::Io {
                    reason: e.to_string(),
                }
            }
        })?;
        let len = bytes.len();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Backend {
                reason: format!("pepper at {} is {len} bytes, expected 32", path.display()),
            })
    }
}
