use super::{AuditAction, AuditEngine, AuditError, AuditFailurePolicy, CreateAuditEvent, Recorded};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LossSeverity {
    Error,
    Warn,
}

pub(crate) fn loss_severity(action: &AuditAction) -> LossSeverity {
    match action.failure_policy() {
        AuditFailurePolicy::FailOperation => LossSeverity::Error,
        AuditFailurePolicy::LogOnly => LossSeverity::Warn,
    }
}

pub(crate) fn note_owed(event: &CreateAuditEvent, e: &AuditError) {
    tracing::warn!(
        realm_id = %event.realm_id,
        action = %event.action,
        resource_type = %event.resource_type,
        resource_id = %event.resource_id,
        error = %e,
        "the cluster could not take an audit event; this node keeps it and writes it later"
    );
}

pub(crate) fn record(audit: &dyn AuditEngine, event: &CreateAuditEvent) {
    let e = match audit.append_after_change(event) {
        Ok(Recorded::Written(_)) => return,
        Ok(Recorded::Owed(e)) => {
            note_owed(event, &e);
            return;
        }
        Err(e) => e,
    };
    if matches!(e, AuditError::UnknownRealm) {
        tracing::debug!(
            realm_id = %event.realm_id,
            action = %event.action,
            "audit event for an unknown realm not recorded"
        );
        return;
    }
    match loss_severity(&event.action) {
        LossSeverity::Error => tracing::error!(
            realm_id = %event.realm_id,
            action = %event.action,
            resource_type = %event.resource_type,
            resource_id = %event.resource_id,
            error = %e,
            "audit append failed for a security-sensitive action; the operation \
             completed but no audit record exists for it"
        ),
        LossSeverity::Warn => tracing::warn!(
            realm_id = %event.realm_id,
            action = %event.action,
            resource_type = %event.resource_type,
            resource_id = %event.resource_id,
            error = %e,
            "audit append failed; the operation completed but no audit record \
             exists for it"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_severity_follows_the_actions_own_failure_policy() {
        assert_eq!(
            loss_severity(&AuditAction::UserDeleted),
            LossSeverity::Error,
            "a destructive action's lost trail must log at error"
        );
        assert_eq!(loss_severity(&AuditAction::UserUpdated), LossSeverity::Warn);
    }
}
