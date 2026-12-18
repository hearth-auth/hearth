use crate::storage::StorageError;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretsError {
    #[error("secret not found: {key}")]
    NotFound { key: String },
    #[error("secrets backend not configured for this operation")]
    NotConfigured,
    #[error("secrets backend I/O error: {reason}")]
    Io { reason: String },
    #[error("secrets backend error: {reason}")]
    Backend { reason: String },
}

impl From<StorageError> for SecretsError {
    fn from(e: StorageError) -> Self {
        Self::Backend {
            reason: e.to_string(),
        }
    }
}
