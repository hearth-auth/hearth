use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::types::Realm;

use super::rate_limit::PasswordGuess;
use super::{audit_metadata, AuditGap, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn emit_login_failed_audit(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        guess: &PasswordGuess,
    ) {
        let attempt_count = guess.attempt_count;
        let user_id_str = user_id.as_uuid().to_string();

        if let Some(not_recorded) = self.admit_failed_sign_in(realm_id) {
            let failed_ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(AuditMetadata::of(&audit_metadata::LoginAttempts {
                    method: "password",
                    attempt_count,
                    not_recorded,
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
        }

        if attempt_count >= guess.max_attempts {
            let locked_ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(AuditMetadata::of(&audit_metadata::LoginLockout {
                    attempt_count,
                    lockout_duration_micros: guess.lockout_micros,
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
        crate::metrics::metrics().count_sign_in(realm_id, "failure");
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

impl EmbeddedIdentityEngine {
    pub(super) fn audit_realm_mfa_change(
        &self,
        realm_id: &RealmId,
        audit_ctx: Option<&AuditContext>,
        previous: bool,
        realm: &Realm,
    ) -> Result<(), IdentityError> {
        let now = crate::identity::realm_requires_mfa(realm.config());
        if now == previous {
            return Ok(());
        }
        self.record_mfa_requirement_changed(realm_id, audit_ctx.map(|c| &c.actor), previous, now)
    }

    pub(super) fn record_mfa_requirement_changed(
        &self,
        realm_id: &RealmId,
        actor: Option<&crate::audit::Actor>,
        old: bool,
        new: bool,
    ) -> Result<(), IdentityError> {
        let ctx = AuditContext {
            actor: actor.cloned().unwrap_or(crate::audit::Actor::System),
            metadata: Some(AuditMetadata::of(&audit_metadata::Change { old, new })),
        };
        Ok(self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::MfaRequirementChanged,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?)
    }
}
