use std::sync::Arc;

use crate::core::{RealmId, UserId};
use crate::identity::email::{AddedMethod, EmailService};
use crate::identity::IdentityFacade;

pub(crate) async fn notify_method_added(
    identity: &IdentityFacade,
    email: Option<&Arc<EmailService>>,
    realm_id: &RealmId,
    user_id: &UserId,
    method: AddedMethod,
) {
    let Some(email) = email else {
        return;
    };
    let (Ok(Some(user)), Ok(Some(realm))) = (
        identity.get_user(realm_id, user_id),
        identity.get_realm(realm_id).await,
    ) else {
        tracing::warn!("sign-in method notice: user or realm lookup failed; nothing sent");
        return;
    };
    email.send_method_added_off_request_path(
        user.email().to_string(),
        method,
        realm.config().email_branding.clone(),
    );
}
