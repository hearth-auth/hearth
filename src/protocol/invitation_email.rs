use crate::abuse::runtime::AbuseGuards;
use crate::audit::AuditEngine;
use crate::core::{OrganizationId, RealmId};
use crate::identity::email::outbound::{admit, EmailFlow};
use crate::identity::email::EmailService;
use crate::identity::{IdentityFacade, Realm};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InviteDelivery {
    Delivered,
    TransportFailed,
    NoTransport,
}

pub(crate) struct Invitation<'a> {
    pub(crate) org_id: &'a OrganizationId,
    pub(crate) email: &'a str,
    pub(crate) token: &'a str,
    pub(crate) invited_by: &'a str,
}

pub(crate) fn may_invite(
    email: Option<&EmailService>,
    guards: &AbuseGuards,
    audit: &dyn AuditEngine,
    realm_id: &RealmId,
    address: &str,
) -> bool {
    email.is_none() || admit(guards, audit, realm_id, address, EmailFlow::Invitation)
}

pub(crate) async fn send_invitation(
    identity: &IdentityFacade,
    email: Option<&EmailService>,
    base_url: &str,
    realm: &Realm,
    invitation: &Invitation<'_>,
) -> InviteDelivery {
    let Some(email) = email else {
        return InviteDelivery::NoTransport;
    };
    let org_name = identity
        .get_organization(realm.id(), invitation.org_id)
        .await
        .ok()
        .flatten()
        .map_or_else(|| "your organization".to_string(), |o| o.name().to_string());
    let accept_url = format!(
        "{}/ui/realms/{}/accept-invitation?token={}",
        base_url.trim_end_matches('/'),
        realm.name(),
        invitation.token
    );
    let config = realm.config();
    match email.send_invitation_email(
        invitation.email,
        &accept_url,
        &org_name,
        invitation.invited_by,
        config.email_branding.as_ref(),
        config.email_templates.get("invitation"),
    ) {
        Ok(()) => InviteDelivery::Delivered,
        Err(e) => {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "failed to send invitation email"
            );
            InviteDelivery::TransportFailed
        }
    }
}
