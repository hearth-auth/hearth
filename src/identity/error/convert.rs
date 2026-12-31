use super::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::storage::kek::KeyEnvelopeError;
use crate::storage::StorageError;

impl IdentityError {
    pub(crate) fn after_change(self) -> Self {
        match self {
            Self::Storage(e) => Self::Storage(match e.downcast::<StorageError>() {
                Ok(e) if matches!(*e, StorageError::AfterChange(_)) => e,
                Ok(e) => Box::new(StorageError::AfterChange(e)),
                Err(e) => e,
            }),
            Self::AuditFailure { action, reason, .. } => Self::AuditFailure {
                action,
                reason,
                change_is_done: true,
            },
            other => other,
        }
    }

    pub(crate) fn unless_done(result: Result<(), Self>) -> Result<(), Self> {
        match result {
            Err(e) if e.change_is_done() => Ok(()),
            other => other,
        }
    }

    pub(crate) fn refuse_repeat(&self) -> Result<(), Self> {
        match self {
            Self::Storage(e) if matches!(e.downcast_ref(), Some(StorageError::RequestRepeated)) => {
                Err(StorageError::RequestRepeated.into())
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn change_is_done(&self) -> bool {
        match self {
            Self::Storage(e) => matches!(e.downcast_ref(), Some(StorageError::AfterChange(_))),
            Self::AuditFailure { change_is_done, .. } => *change_is_done,
            _ => false,
        }
    }
}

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
