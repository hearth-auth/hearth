use super::*;

pub(super) async fn send_resent_invitation_email(
    state: &Arc<WebState>,
    session: &auth::UiSession,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    email: &str,
    token: &str,
) -> InviteDelivery {
    let mut delivery = InviteDelivery::NoTransport;
    if let Some(ref email_service) = state.email {
        let org_name = state
            .identity
            .get_organization(realm_id, org_id)
            .await
            .ok()
            .flatten()
            .map_or_else(|| "your organization".to_string(), |o| o.name().to_string());
        let base_url = state
            .config
            .as_ref()
            .and_then(|c| c.onboarding.base_url.clone())
            .unwrap_or_else(|| "https://hearth.local".to_string());
        let accept_url = format!("{base_url}/ui/accept-invitation?token={token}");
        let realm_branding = state
            .identity
            .get_realm(realm_id)
            .await
            .ok()
            .flatten()
            .and_then(|t| t.config().email_branding.clone());
        let stored_invitation = state
            .identity
            .get_realm(realm_id)
            .await
            .ok()
            .flatten()
            .and_then(|t| t.config().email_templates.get("invitation").cloned());
        if let Err(e) = email_service.send_invitation_email(
            email,
            &accept_url,
            &org_name,
            &session.user_email,
            realm_branding.as_ref(),
            stored_invitation.as_ref(),
            None,
        ) {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "failed to send resend invitation email"
            );
            delivery = InviteDelivery::TransportFailed;
        } else {
            delivery = InviteDelivery::Delivered;
        }
    }
    delivery
}
