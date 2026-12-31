use super::{AuditEngine, AuditError, CreateAuditEvent, Recorded};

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
    tracing::error!(
        realm_id = %event.realm_id,
        action = %event.action,
        resource_type = %event.resource_type,
        resource_id = %event.resource_id,
        error = %e,
        "audit append failed; the operation completed but no audit record exists for it"
    );
}
