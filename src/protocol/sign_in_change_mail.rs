use std::sync::Arc;

use crate::audit::{AuditAction, AuditEngine, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::email::{EmailService, SignInChange};
use crate::identity::IdentityFacade;

pub(crate) async fn notify_sign_in_change(
    identity: &IdentityFacade,
    email: Option<&Arc<EmailService>>,
    audit: &Arc<dyn AuditEngine>,
    realm_id: &RealmId,
    user_id: &UserId,
    change: SignInChange,
) {
    let Some(email) = email else {
        return;
    };
    let failed = {
        let (audit, realm_id, user_id) = (Arc::clone(audit), realm_id.clone(), user_id.clone());
        move || record_failure(audit.as_ref(), realm_id, &user_id)
    };
    let (Ok(Some(user)), Ok(Some(realm))) = (
        identity.get_user(realm_id, user_id),
        identity.get_realm(realm_id).await,
    ) else {
        tracing::warn!("sign-in method notice: user or realm lookup failed; nothing sent");
        failed();
        return;
    };
    email.send_sign_in_changed_off_request_path(
        user.email().to_string(),
        change,
        realm.config().email_branding.clone(),
        failed,
    );
}

fn record_failure(audit: &dyn AuditEngine, realm_id: RealmId, user_id: &UserId) {
    let user = user_id.as_uuid().to_string();
    let event = CreateAuditEvent {
        realm_id,
        actor: user.clone(),
        action: AuditAction::SignInNoticeFailed,
        resource_type: "user".to_string(),
        resource_id: user,
        metadata: None,
    };
    if let Err(e) = audit.append(&event) {
        tracing::warn!(error = %e, "sign-in method notice: audit append failed");
    }
}
