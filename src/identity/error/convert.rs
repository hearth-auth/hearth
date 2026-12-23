use super::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::storage::kek::KeyEnvelopeError;
use crate::storage::StorageError;

impl From<StorageError> for IdentityError {
    fn from(e: StorageError) -> Self {
        Self::Storage(Box::new(e))
    }
}

impl From<KeyEnvelopeError> for IdentityError {
    fn from(e: KeyEnvelopeError) -> Self {
        Self::SigningError { reason: e.reason() }
    }
}

impl From<SamlError> for IdentityError {
    fn from(e: SamlError) -> Self {
        Self::Saml(e)
    }
}
