use std::fmt;

use crate::identity::error::IdentityError;
use crate::rbac::RbacError;

#[derive(Debug)]
#[non_exhaustive]
pub enum MigrationError {
    ParseError { reason: String },
    UnsupportedAlgorithm { algorithm: String },
    Identity(IdentityError),
    Rbac(RbacError),
    Io(std::io::Error),
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError { reason } => write!(f, "failed to parse export: {reason}"),
            Self::UnsupportedAlgorithm { algorithm } => write!(
                f,
                "unsupported password hashing algorithm: {algorithm} \
                 (use `--reset-credentials` to import without credentials)"
            ),
            Self::Identity(e) => write!(f, "identity engine error: {e}"),
            Self::Rbac(e) => write!(f, "RBAC engine error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for MigrationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Identity(e) => Some(e),
            Self::Rbac(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::ParseError { .. } | Self::UnsupportedAlgorithm { .. } => None,
        }
    }
}

impl From<IdentityError> for MigrationError {
    fn from(e: IdentityError) -> Self {
        Self::Identity(e)
    }
}

impl From<RbacError> for MigrationError {
    fn from(e: RbacError) -> Self {
        Self::Rbac(e)
    }
}

impl From<std::io::Error> for MigrationError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for MigrationError {
    fn from(e: serde_json::Error) -> Self {
        Self::ParseError {
            reason: e.to_string(),
        }
    }
}
