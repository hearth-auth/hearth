use std::fmt;

use crate::identity::error::IdentityError;
use crate::rbac::RbacError;

#[derive(Debug)]
#[non_exhaustive]
pub enum MigrationError {
    ParseError { reason: String },
    UnsupportedAlgorithm { algorithm: String },
    Roles { problems: Vec<String> },
    RealmExists { name: String },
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
                 (the user is imported without a password and sets a new one)"
            ),
            Self::Roles { problems } => write!(
                f,
                "these roles cannot be imported, and nothing was written: {}. Rename them in the \
                 export and start again",
                problems.join("; ")
            ),
            Self::RealmExists { name } => write!(
                f,
                "the realm '{name}' already exists and is not an import that stopped half way; \
                 nothing was written"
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
            Self::ParseError { .. }
            | Self::UnsupportedAlgorithm { .. }
            | Self::Roles { .. }
            | Self::RealmExists { .. } => None,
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
