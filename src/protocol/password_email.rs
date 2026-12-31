use std::fmt;

use crate::abuse::runtime::AbuseGuards;
use crate::audit::AuditEngine;
use crate::core::{RealmId, UserId};
use crate::identity::email::outbound::{admit, EmailFlow};
use crate::identity::email::{EmailError, EmailService};
use crate::identity::{IdentityError, IdentityFacade, PasswordEmailKind};

#[derive(Debug)]
#[non_exhaustive]
pub enum PasswordEmailError {
    NoTransport,
    OutboundCap,
    Identity(IdentityError),
    Delivery(EmailError),
}

impl fmt::Display for PasswordEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTransport => f.write_str("no email transport is configured"),
            Self::OutboundCap => f.write_str("an outbound email cap refused the send"),
            Self::Identity(e) => write!(f, "{e}"),
            Self::Delivery(e) => write!(f, "the email could not be delivered: {e}"),
        }
    }
}

impl std::error::Error for PasswordEmailError {}

pub async fn send_password_email(
    identity: &IdentityFacade,
    email: Option<&EmailService>,
    guards: &AbuseGuards,
    audit: &dyn AuditEngine,
    base_url: &str,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<PasswordEmailKind, PasswordEmailError> {
    let email = email.ok_or(PasswordEmailError::NoTransport)?;
    let realm = identity
        .get_realm(realm_id)
        .await
        .map_err(PasswordEmailError::Identity)?
        .ok_or(PasswordEmailError::Identity(IdentityError::RealmNotFound))?;
    let user = identity
        .get_user(realm_id, user_id)
        .map_err(PasswordEmailError::Identity)?
        .ok_or(PasswordEmailError::Identity(IdentityError::UserNotFound))?;

    if !admit(
        guards,
        audit,
        realm_id,
        user.email(),
        EmailFlow::PasswordEmail,
    ) {
        return Err(PasswordEmailError::OutboundCap);
    }

    let mail = identity
        .request_password_email(realm_id, user_id)
        .await
        .map_err(PasswordEmailError::Identity)?;
    let pages = if *realm_id == RealmId::system() {
        "admin".to_string()
    } else {
        let name = form_urlencoded::byte_serialize(realm.name().as_bytes()).collect::<String>();
        format!("realms/{name}")
    };
    let url = format!(
        "{}/ui/{pages}/{}?token={}",
        base_url.trim_end_matches('/'),
        if mail.signs_in {
            "magic-link"
        } else {
            "reset-password"
        },
        mail.token
    );
    let branding = realm.config().email_branding.as_ref();
    let templates = &realm.config().email_templates;
    let sent = match mail.kind {
        PasswordEmailKind::Setup => email.send_welcome_email(
            &mail.email,
            &url,
            mail.signs_in,
            branding,
            templates.get("welcome"),
        ),
        PasswordEmailKind::Reset => email.send_password_reset_email(
            &mail.email,
            &url,
            realm.config().password_reset_lifetime(),
            branding,
            templates.get("password_reset"),
        ),
    };
    sent.map_err(PasswordEmailError::Delivery)?;
    Ok(mail.kind)
}
