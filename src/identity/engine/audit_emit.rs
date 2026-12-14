use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{RealmId, UserId};

use super::{audit_metadata, AuditGap, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn emit_login_failed_audit(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        attempt_count: u32,
    ) {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let user_id_str = user_id.as_uuid().to_string();

        let failed_ctx = AuditContext {
            actor: Actor::Anonymous,
            metadata: Some(AuditMetadata::of(&audit_metadata::LoginAttempts {
                attempt_count,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&failed_ctx),
            AuditAction::LoginFailed,
            "credential",
            &user_id_str,
        )
        .unwrap_or_else(AuditGap::already_failing);

        if attempt_count >= max_attempts {
            let locked_ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(AuditMetadata::of(&audit_metadata::LoginLockout {
                    attempt_count,
                    lockout_duration_micros: lockout_micros,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&locked_ctx),
                AuditAction::LoginLocked,
                "credential",
                &user_id_str,
            )
            .unwrap_or_else(AuditGap::already_failing);
        }
    }

    pub(super) fn emit_mfa_failed_audit(&self, realm_id: &RealmId, user_id: &UserId, factor: &str) {
        let ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::MfaFailure {
                stage: "mfa",
                factor,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::LoginFailed,
            "credential",
            &user_id.as_uuid().to_string(),
        )
        .unwrap_or_else(AuditGap::already_failing);
    }
}
