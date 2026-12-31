use crate::audit::record::note_owed;
use crate::audit::{
    AuditAction, AuditContext, AuditError, AuditFailurePolicy, CreateAuditEvent, Recorded,
};
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::storage::StorageError;

use super::EmbeddedIdentityEngine;

#[must_use]
pub(super) struct AuditGap {
    pub(super) action: AuditAction,
    pub(super) error: AuditError,
}

impl AuditGap {
    pub(super) fn before_change(self) -> IdentityError {
        match self.error {
            AuditError::Storage(e) if StorageError::retry_class_of(&*e).is_some() => {
                IdentityError::Storage(e)
            }
            error => IdentityError::AuditFailure {
                action: self.action.as_str().to_string(),
                reason: error.to_string(),
                change_is_done: false,
            },
        }
    }

    pub(super) fn already_failing(_gap: Self) {}

    pub(super) fn revocation_must_complete(_gap: Self) {}
}

impl From<AuditGap> for IdentityError {
    fn from(gap: AuditGap) -> Self {
        gap.before_change().after_change()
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
        let event = event_of(realm_id, ctx, action, (resource_type, resource_id));
        match self.audit.append_after_change(&event) {
            Ok(Recorded::Written(_)) => Ok(()),
            Ok(Recorded::Owed(error)) => {
                note_owed(&event, &error);
                match event.action.failure_policy() {
                    AuditFailurePolicy::FailOperation => Err(AuditGap {
                        action: event.action,
                        error,
                    }),
                    AuditFailurePolicy::LogOnly => Ok(()),
                }
            }
            Err(e) => not_recorded(event, e),
        }
    }

    pub(super) fn record_audit_before_change(
        &self,
        realm_id: &RealmId,
        ctx: Option<&AuditContext>,
        action: AuditAction,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<(), AuditGap> {
        let event = event_of(realm_id, ctx, action, (resource_type, resource_id));
        match self.audit.append(&event) {
            Ok(_) => Ok(()),
            Err(e) => not_recorded(event, e),
        }
    }
}

fn event_of(
    realm_id: &RealmId,
    ctx: Option<&AuditContext>,
    action: AuditAction,
    (resource_type, resource_id): (&str, &str),
) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: ctx.map_or_else(|| "system".to_string(), |c| c.actor.label()),
        action,
        resource_type: resource_type.to_string(),
        resource_id: resource_id.to_string(),
        metadata: ctx.and_then(|c| c.metadata.clone()),
    }
}

fn not_recorded(event: CreateAuditEvent, error: AuditError) -> Result<(), AuditGap> {
    if event.action.failure_policy() == AuditFailurePolicy::FailOperation {
        tracing::error!(
            error = %error,
            action = %event.action.as_str(),
            resource_id = %event.resource_id,
            "Audit append failed for destructive operation"
        );
        return Err(AuditGap {
            action: event.action,
            error,
        });
    }
    tracing::error!(
        error = %error,
        action = %event.action.as_str(),
        resource_id = %event.resource_id,
        "An audit event could not be written; it is missing from the audit log"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::audit::AuditError;
    use crate::storage::{ClusterUnavailableCause, RetryClass, StorageError};

    use uuid::Uuid;

    use super::AuditGap;
    use crate::audit::{AuditAction, AuditEngine, EmbeddedAuditEngine};
    use crate::core::{Clock, FakeClock, RealmId, Timestamp};
    use crate::identity::credentials::CredentialConfig;
    use crate::identity::engine::{EmbeddedIdentityEngine, IdentityConfig};
    use crate::identity::error::IdentityError;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    #[test]
    fn a_gap_after_a_change_never_says_that_nothing_was_written() {
        let of = |error: StorageError| {
            IdentityError::from(AuditGap {
                action: AuditAction::SessionRevoked,
                error: AuditError::from(error),
            })
        };
        let unknown = StorageError::ClusterWriteOutcomeUnknown {
            reason: "test".to_string(),
        };
        let unavailable = StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NoLeader,
            reason: "test".to_string(),
        };
        for (error, class) in [
            (unknown, RetryClass::OutcomeUnknown),
            (unavailable, RetryClass::OutcomeUnknown),
            (StorageError::DiskFull, RetryClass::OutcomeUnknown),
        ] {
            let error = of(error);
            assert!(
                matches!(&error, IdentityError::Storage(e)
                    if StorageError::retry_class_of(&**e) == Some(class)),
                "{error:?}"
            );
        }
        let disk = of(StorageError::Io(std::io::Error::other("disk")));
        assert!(
            matches!(&disk, IdentityError::AuditFailure { action, .. }
                if action == "session_revoked"),
            "{disk:?}"
        );
    }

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
