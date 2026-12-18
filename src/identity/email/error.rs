use std::fmt;

#[derive(Debug)]
#[non_exhaustive]
pub enum EmailError {
    Transport { reason: String },
    InvalidInput { reason: String },
    Template { reason: String },
}

impl fmt::Display for EmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport { reason } => write!(f, "email transport error: {reason}"),
            Self::InvalidInput { reason } => write!(f, "invalid email input: {reason}"),
            Self::Template { reason } => write!(f, "email template error: {reason}"),
        }
    }
}

impl std::error::Error for EmailError {}
