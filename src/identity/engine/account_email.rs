use super::EmbeddedIdentityEngine;
use crate::identity::prelude::*;

pub(super) const EMAIL_VERIFY_EXPIRY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

pub(super) const EMAIL_RESERVED_MICROS: i64 = 90 * 24 * 60 * 60 * 1_000_000;

pub(super) const EMAIL_CHANGE_TOKEN_EXPIRY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredEmailVerification {
    pub(super) user_id: String,
    pub(super) created_at_micros: i64,
    pub(super) used: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredEmailReservation {
    pub(super) reserved_at_micros: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredEmailChangeToken {
    pub(super) user_id: String,
    pub(super) new_email: String,
    pub(super) old_email: String,
    pub(super) created_at_micros: i64,
}

impl AccountFlowEngine for EmbeddedIdentityEngine {}
