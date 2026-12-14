use super::IdentityError;
use crate::storage::kek::KeyEnvelopeError;

impl From<KeyEnvelopeError> for IdentityError {
    fn from(e: KeyEnvelopeError) -> Self {
        Self::SigningError { reason: e.reason() }
    }
}
