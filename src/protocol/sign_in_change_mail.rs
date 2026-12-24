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
    if email.is_none() {
        return;
    }
    let Ok(Some(user)) = identity.get_user(realm_id, user_id) else {
        tracing::warn!("sign-in method notice: user lookup failed; nothing sent");
        record_failure(audit.as_ref(), realm_id.clone(), user_id);
        return;
    };
    let to = user.email().to_string();
    notify_address(identity, email, audit, realm_id, user_id, to, change).await;
}

pub(crate) async fn notify_address(
    identity: &IdentityFacade,
    email: Option<&Arc<EmailService>>,
    audit: &Arc<dyn AuditEngine>,
    realm_id: &RealmId,
    user_id: &UserId,
    to: String,
    change: SignInChange,
) {
    let Some(email) = email else {
        return;
    };
    let failed = {
        let (audit, realm_id, user_id) = (Arc::clone(audit), realm_id.clone(), user_id.clone());
        move || record_failure(audit.as_ref(), realm_id, &user_id)
    };
    let Ok(Some(realm)) = identity.get_realm(realm_id).await else {
        tracing::warn!("sign-in method notice: realm lookup failed; nothing sent");
        failed();
        return;
    };
    email.send_sign_in_changed_off_request_path(
        to,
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
