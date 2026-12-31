use std::fmt;

#[derive(Debug)]
#[non_exhaustive]
pub enum AuditError {
    IntegrityViolation { reason: String },
    Storage(Box<dyn std::error::Error + Send + Sync>),
    Serialization { reason: String },
    MergedAppendNotSupported,
    WriteRefused,
    TooLate,
    UnknownRealm,
    InvalidQuery { reason: String },
}

impl AuditError {
    pub(super) fn chain_busy() -> Self {
        Self::from(crate::storage::WriteTrace::unavailable(
            crate::storage::ClusterUnavailableCause::LeaderBusy,
            "other nodes kept changing the audit chain".to_string(),
        ))
    }

    pub(crate) fn into_storage(self) -> crate::storage::StorageError {
        use crate::storage::StorageError;
        let other = |message| StorageError::Io(std::io::Error::other(message));
        match self {
            Self::Storage(e) => match e.downcast::<StorageError>() {
                Ok(e) => *e,
                Err(e) => other(e.to_string()),
            },
            e => other(e.to_string()),
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IntegrityViolation { reason } => {
                write!(f, "audit integrity violation: {reason}")
            }
            Self::Storage(err) => write!(f, "storage error: {err}"),
            Self::Serialization { reason } => write!(f, "serialization error: {reason}"),
            Self::InvalidQuery { reason } => write!(f, "invalid audit query: {reason}"),
            Self::MergedAppendNotSupported => {
                write!(f, "merged append not supported by this audit engine")
            }
            Self::WriteRefused => write!(f, "a condition of the audited write does not hold"),
            Self::TooLate => write!(f, "the audited write came after its sender gave up"),
            Self::UnknownRealm => write!(f, "audit event names a realm that does not exist"),
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(err) => Some(&**err),
            Self::IntegrityViolation { .. }
            | Self::Serialization { .. }
            | Self::InvalidQuery { .. }
            | Self::MergedAppendNotSupported
            | Self::WriteRefused
            | Self::TooLate
            | Self::UnknownRealm => None,
        }
    }
}

impl From<crate::storage::StorageError> for AuditError {
    fn from(err: crate::storage::StorageError) -> Self {
        Self::Storage(Box::new(err))
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    #[test]
    fn display_integrity_violation() {
        let err = AuditError::IntegrityViolation {
            reason: "hash mismatch at event 5".to_string(),
        };
        let display = format!("{err}");
        assert!(display.contains("integrity violation"), "got: {display}");
        assert!(display.contains("hash mismatch"), "got: {display}");
    }

    #[test]
    fn display_storage() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file missing");
        let err = AuditError::Storage(Box::new(io_err));
        let display = format!("{err}");
        assert!(display.contains("storage error"), "got: {display}");
    }

    #[test]
    fn display_serialization() {
        let err = AuditError::Serialization {
            reason: "invalid JSON".to_string(),
        };
        let display = format!("{err}");
        assert!(display.contains("serialization error"), "got: {display}");
    }

    #[test]
    fn implements_error_trait() {
        let err = AuditError::IntegrityViolation {
            reason: "test".to_string(),
        };
        let _: &dyn std::error::Error = &err;
    }

    #[test]
    fn a_busy_chain_says_that_the_request_already_wrote() {
        use crate::storage::{RetryClass, WriteTrace};
        let class = || AuditError::chain_busy().into_storage().retry_class();
        WriteTrace::default().during(|| {
            assert_eq!(class(), Some(RetryClass::Unavailable));
            WriteTrace::note_write();
            assert_eq!(class(), Some(RetryClass::OutcomeUnknown));
        });
    }

    #[test]
    fn source_storage_has_inner() {
        let io_err = std::io::Error::other("disk full");
        let err = AuditError::Storage(Box::new(io_err));
        assert!(err.source().is_some());
    }

    #[test]
    fn source_others_none() {
        assert!((AuditError::IntegrityViolation {
            reason: "x".to_string()
        })
        .source()
        .is_none());
        assert!((AuditError::Serialization {
            reason: "x".to_string()
        })
        .source()
        .is_none());
        assert!(AuditError::MergedAppendNotSupported.source().is_none());
    }
}
