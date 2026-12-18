use std::sync::Arc;

use super::WebState;
use crate::core::RealmId;
use crate::identity::Realm;

pub(super) fn audit_user_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target_realm: &Realm,
    target_user_id: &crate::core::UserId,
    op: &'static str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "create" => AuditAction::UserCreated,
        "update" => AuditAction::UserUpdated,
        "delete" => AuditAction::UserDeleted,
        _ => return,
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: target_realm.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "user".to_string(),
        resource_id: target_user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "via": "ui" }),
        )),
    }) {
        tracing::warn!(error = %e, "user admin audit append failed");
    }
}

pub(super) fn audit_role_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    target_user_id: &crate::core::UserId,
    assigned: bool,
    object_type: &str,
    object_id: &str,
    role: &str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = if assigned {
        AuditAction::RoleAssigned
    } else {
        AuditAction::RoleRevoked
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "user".to_string(),
        resource_id: target_user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "via": "ui",
            "object_type": object_type,
            "object_id": object_id,
            "role": role,
        }))),
    }) {
        tracing::warn!(error = %e, "role audit append failed");
    }
}
