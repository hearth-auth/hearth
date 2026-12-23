use super::WebState;
use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::RealmId;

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
