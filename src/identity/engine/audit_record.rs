use crate::audit::{AuditAction, AuditContext, AuditFailurePolicy, CreateAuditEvent};
use crate::core::RealmId;
use crate::identity::error::IdentityError;

use super::EmbeddedIdentityEngine;

#[must_use]
pub(super) struct AuditGap {
    action: AuditAction,
    reason: String,
}

impl AuditGap {
    pub(super) fn already_failing(_gap: Self) {}

    pub(super) fn revocation_must_complete(_gap: Self) {}
}

impl From<AuditGap> for IdentityError {
    fn from(gap: AuditGap) -> Self {
        Self::AuditFailure {
            action: gap.action.as_str().to_string(),
            reason: gap.reason,
        }
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn record_audit(
        &self,
        realm_id: &RealmId,
        ctx: Option<&AuditContext>,
        action: AuditAction,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<(), AuditGap> {
        let policy = action.failure_policy();
        let actor = ctx.map_or_else(|| "system".to_string(), |c| c.actor.label());
        let event = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor,
            action,
            resource_type: resource_type.to_string(),
            resource_id: resource_id.to_string(),
            metadata: ctx.and_then(|c| c.metadata.clone()),
        };
        match self.audit.append(&event) {
            Ok(_) => Ok(()),
            Err(e) => {
                if policy == AuditFailurePolicy::FailOperation {
                    tracing::error!(
                        error = %e,
                        action = %event.action.as_str(),
                        resource_id = %resource_id,
                        "Audit append failed for destructive operation"
                    );
                    Err(AuditGap {
                        action: event.action,
                        reason: e.to_string(),
                    })
                } else {
                    tracing::error!(
                        error = %e,
                        action = %event.action.as_str(),
                        resource_id = %resource_id,
                        "The change was made, but its audit event could not be written"
                    );
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use uuid::Uuid;

    use super::AuditGap;
    use crate::audit::{AuditAction, AuditEngine, EmbeddedAuditEngine};
    use crate::core::{Clock, FakeClock, RealmId, Timestamp};
    use crate::identity::credentials::CredentialConfig;
    use crate::identity::engine::{EmbeddedIdentityEngine, IdentityConfig};
    use crate::identity::error::IdentityError;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    #[test]
    fn the_action_policy_alone_decides_whether_a_failed_write_is_a_gap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
        let audit = Arc::new(
            EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock))
                .with_known_realms_only(),
        ) as Arc<dyn AuditEngine>;
        let engine = EmbeddedIdentityEngine::new(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit,
        )
        .expect("engine");
        let unknown_realm = RealmId::new(Uuid::new_v4());

        let gap: AuditGap = engine
            .record_audit(
                &unknown_realm,
                None,
                AuditAction::LoginLocked,
                "credential",
                "u",
            )
            .expect_err("a FailOperation write the audit store refuses is a gap");
        assert!(
            matches!(
                IdentityError::from(gap),
                IdentityError::AuditFailure { ref action, .. } if action == "login_locked"
            ),
            "a propagated gap is the AuditFailure the operation returns"
        );

        assert!(
            matches!(
                engine.record_audit(
                    &unknown_realm,
                    None,
                    AuditAction::LoginFailed,
                    "credential",
                    "u"
                ),
                Ok(())
            ),
            "the same refused write under a LogOnly action is no gap"
        );
    }
}
