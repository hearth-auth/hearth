use super::WebState;
use crate::audit::AuditAction;
use crate::core::RealmId;
use crate::protocol::operator_turn::NotRemoved;
use crate::rbac::{AccessRemoval, RbacError, Scope, Subject};

pub(super) fn record_change(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    action: AuditAction,
    resource: (&str, &uuid::Uuid),
    fields: &impl serde::Serialize,
) {
    crate::protocol::audit_log::record_change(
        state.audit.as_ref(),
        session.as_admin(),
        realm_id,
        action,
        resource,
        fields,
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
    OwnRights,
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
    let removal = AccessRemoval::Assignment(id.clone());
    match state
        .operators(&state.identity, realm_id, session)
        .remove(&removal)
    {
        Ok(()) => {}
        Err(NotRemoved::OwnRights) => return Err(RoleNotRemoved::OwnRights),
        Err(NotRemoved::Failed(RbacError::AssignmentNotFound)) => {
            return Err(RoleNotRemoved::NotHeld)
        }
        Err(NotRemoved::Failed(e)) => return Err(RoleNotRemoved::Failed(e)),
    }
    let (subject_type, subject_id) = match &held.subject {
        Subject::User(id) => ("user", id.as_uuid()),
        Subject::Group(id) => ("group", id.as_uuid()),
    };
    let (object_type, object_id) = match &held.scope {
        Scope::Realm => (subject_type, subject_id),
        Scope::Org { org_id } => ("org", org_id.as_uuid()),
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
