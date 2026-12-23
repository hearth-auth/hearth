use super::WebState;
use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::RealmId;
use crate::rbac::{RbacError, Scope, Subject};

pub(super) fn record_change(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    action: AuditAction,
    (resource_type, resource_id): (&str, &uuid::Uuid),
    fields: &impl serde::Serialize,
) {
    let who = session.as_admin();
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: who.actor.label(),
            action,
            resource_type: resource_type.to_string(),
            resource_id: resource_id.to_string(),
            metadata: who.metadata.map(|m| m.with(fields)),
        },
    );
}

pub(super) fn audit_role_event(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    target_user_id: &crate::core::UserId,
    assigned: bool,
    object_type: &str,
    object_id: &str,
    role: &str,
) {
    let action = if assigned {
        AuditAction::RoleAssigned
    } else {
        AuditAction::RoleRevoked
    };
    record_change(
        state,
        session,
        realm_id,
        action,
        ("user", target_user_id.as_uuid()),
        &serde_json::json!({
            "object_type": object_type,
            "object_id": object_id,
            "role": role,
        }),
    );
}

pub(super) enum RoleNotRemoved {
    NotHeld,
    Failed(RbacError),
}

pub(super) fn remove_held_role(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    holder: &Subject,
    assignment: &str,
) -> Result<(), RoleNotRemoved> {
    let id =
        crate::rbac::AssignmentId::new(assignment.parse().map_err(|_| RoleNotRemoved::NotHeld)?);
    let held = state
        .rbac
        .get_assignment(realm_id, &id)
        .map_err(RoleNotRemoved::Failed)?
        .filter(|a| a.subject == *holder)
        .ok_or(RoleNotRemoved::NotHeld)?;
    match state.rbac.unassign_role(realm_id, &id) {
        Ok(()) => {}
        Err(RbacError::AssignmentNotFound) => return Err(RoleNotRemoved::NotHeld),
        Err(e) => return Err(RoleNotRemoved::Failed(e)),
    }
    let (subject_type, subject_id) = match &held.subject {
        Subject::User(id) => ("user", id.as_uuid()),
        Subject::Group(id) => ("group", id.as_uuid()),
    };
    let (object_type, object_id) = match &held.scope {
        Scope::Realm => (subject_type, subject_id),
        Scope::Org { org_id } => ("organization", org_id.as_uuid()),
    };
    record_change(
        state,
        session,
        realm_id,
        AuditAction::RoleRevoked,
        (subject_type, subject_id),
        &serde_json::json!({
            "subject_type": subject_type,
            "object_type": object_type,
            "object_id": object_id,
            "role": held.role_id.as_uuid(),
            "assignment_id": assignment,
        }),
    );
    Ok(())
}
