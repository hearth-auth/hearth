use crate::core::RealmId;
use crate::identity::ApprovalRequest;

use super::AppState;

pub(super) async fn tell_the_user(state: &AppState, realm_id: &RealmId, request: &ApprovalRequest) {
    let (Some(email), Some(user_id)) = (&state.email, &request.user_id) else {
        return;
    };
    let identity = &state.identity;
    match identity.claim_approval_notice(realm_id, user_id).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(error = %e, "approval notice: not sent");
            return;
        }
    }
    let realm = identity.get_realm(realm_id).await;
    let (Ok(Some(user)), Ok(Some(realm))) = (identity.get_user(realm_id, user_id), realm) else {
        tracing::warn!("approval notice: user or realm lookup failed; nothing sent");
        return;
    };
    email.send_approval_waiting_off_request_path(
        user.email().to_string(),
        format!(
            "{}/ui/realms/{}/login?return_to=/ui/account/approvals",
            state.public_base_url,
            realm.name()
        ),
        realm.config().email_branding.clone(),
    );
}
