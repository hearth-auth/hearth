use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::core::{SessionId, Timestamp, UserId};

pub const OPERATOR_TOKEN_MIN_TTL: Duration = Duration::from_secs(60);

pub const OPERATOR_TOKEN_MAX_TTL: Duration = Duration::from_secs(60 * 60);

pub const OPERATOR_TOKEN_DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OperatorTokenIssuer {
    HostCli,
    Console { console_session_id: SessionId },
}

impl OperatorTokenIssuer {
    #[must_use]
    pub fn issued_via(&self) -> &'static str {
        match self {
            Self::HostCli => "hearth admin token",
            Self::Console { .. } => "admin console",
        }
    }
}

pub struct OperatorToken {
    access_token: Zeroizing<String>,
    jti: Option<String>,
    user_id: UserId,
    session_id: SessionId,
    expires_at: Timestamp,
}

impl OperatorToken {
    pub(crate) fn new(
        access_token: Zeroizing<String>,
        jti: Option<String>,
        user_id: UserId,
        session_id: SessionId,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            access_token,
            jti,
            user_id,
            session_id,
            expires_at,
        }
    }

    #[must_use]
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    #[must_use]
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    #[must_use]
    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

impl fmt::Debug for OperatorToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorToken")
            .field("access_token", &"<redacted>")
            .field("jti", &self.jti)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}
