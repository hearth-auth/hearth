use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use aws_lc_rs::rand::SecureRandom;
use base64::Engine as _;

use crate::identity::error::IdentityError;

pub(crate) const MAGIC_LINK_EXPIRY_MICROS: i64 = 15 * 60 * 1_000_000;

pub(crate) const UNDATED_LINK_KEPT_MICROS: i64 = 7 * 24 * 60 * 60 * 1_000_000;

pub(crate) const PASSWORD_RESET_EXPIRY_MICROS: i64 = 30 * 60 * 1_000_000;

pub(crate) const SET_PASSWORD_EXPIRY_MICROS: i64 = 72 * 3_600 * 1_000_000;

pub(crate) const MAGIC_LINK_TOKEN_BYTES: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredMagicLink {
    pub email: String,
    pub user_id: Option<String>,
    pub created_at_micros: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_micros: Option<i64>,
    pub used: bool,
    #[serde(default)]
    pub access_generation: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_mark: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_to: Option<String>,
    #[serde(default)]
    pub purpose: MagicLinkPurpose,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MagicLinkPurpose {
    #[default]
    SignIn,
    FirstSignIn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct NewestMagicLink {
    pub token_hash: String,
    pub expires_at_micros: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagicLinkSignIn {
    pub user_id: crate::core::UserId,
    pub access_generation: uuid::Uuid,
    pub return_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredPasswordReset {
    pub email: String,
    pub user_id: String,
    pub created_at_micros: i64,
    pub used: bool,
    #[serde(default)]
    pub purpose: PasswordLinkPurpose,
    #[serde(default)]
    pub access_generation: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_mark: Option<uuid::Uuid>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PasswordLinkPurpose {
    #[default]
    Reset,
    Setup,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct MagicLinkToken {
    value: String,
}

impl MagicLinkToken {
    pub(crate) fn new(value: String) -> Self {
        Self { value }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for MagicLinkToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MagicLinkToken(***)")
    }
}

#[derive(Debug)]
pub struct MagicLinkResponse {
    token: String,
}

impl MagicLinkResponse {
    pub(crate) fn new(token: String) -> Self {
        Self { token }
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

pub(crate) fn generate_magic_link_token() -> Result<MagicLinkToken, IdentityError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let mut bytes = [0u8; MAGIC_LINK_TOKEN_BYTES];
    rng.fill(&mut bytes)
        .map_err(|_| IdentityError::SigningError {
            reason: "failed to generate magic link token".to_string(),
        })?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(MagicLinkToken::new(encoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_link_token_debug_redacted() {
        let token = MagicLinkToken::new("secret-value".to_string());
        let debug = format!("{token:?}");
        assert!(
            !debug.contains("secret-value"),
            "Debug should not reveal token: {debug}"
        );
        assert!(debug.contains("***"), "Debug should show redacted: {debug}");
    }

    #[test]
    fn generate_token_produces_nonempty_value() {
        let token = generate_magic_link_token().expect("generate");
        assert!(!token.as_str().is_empty(), "token should not be empty");
    }

    #[test]
    fn generate_token_produces_unique_values() {
        let t1 = generate_magic_link_token().expect("generate");
        let t2 = generate_magic_link_token().expect("generate");
        assert_ne!(t1.as_str(), t2.as_str(), "tokens should be unique");
    }

    #[test]
    fn stored_magic_link_roundtrip() {
        let stored = StoredMagicLink {
            email: "alice@example.com".to_string(),
            user_id: Some("user-123".to_string()),
            created_at_micros: 1_000_000,
            expires_at_micros: Some(2_000_000),
            used: false,
            access_generation: uuid::Uuid::nil(),
            link_mark: None,
            return_to: None,
            purpose: MagicLinkPurpose::SignIn,
        };
        let bytes = serde_json::to_vec(&stored).expect("serialize");
        let deserialized: StoredMagicLink = serde_json::from_slice(&bytes).expect("deserialize");
        assert_eq!(deserialized.email, "alice@example.com");
        assert_eq!(deserialized.user_id, Some("user-123".to_string()));
        assert!(!deserialized.used);
    }

    #[test]
    fn magic_link_response_exposes_token() {
        let resp = MagicLinkResponse::new("my-token".to_string());
        assert_eq!(resp.token(), "my-token");
    }
}
