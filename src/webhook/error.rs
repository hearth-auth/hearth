use crate::core::WebhookId;
use crate::storage::RetryClass;

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("storage error: {reason}")]
    Storage { reason: String },

    #[error("storage error: {reason}")]
    Unavailable { class: RetryClass, reason: String },

    #[error("serialization error: {reason}")]
    Serialization { reason: String },

    #[error("webhook not found: {id}")]
    NotFound { id: WebhookId },

    #[error("invalid URL: {reason}")]
    InvalidUrl { reason: String },

    #[error("secret too short: minimum 16 bytes")]
    SecretTooShort,

    #[error("blocked destination: {reason}")]
    BlockedDestination { reason: String },
}

impl From<crate::storage::kek::KeyEnvelopeError> for WebhookError {
    fn from(e: crate::storage::kek::KeyEnvelopeError) -> Self {
        Self::Storage {
            reason: e.to_string(),
        }
    }
}

impl From<crate::storage::StorageError> for WebhookError {
    fn from(e: crate::storage::StorageError) -> Self {
        let reason = e.to_string();
        match e.retry_class() {
            Some(class) => Self::Unavailable { class, reason },
            None => Self::Storage { reason },
        }
    }
}
