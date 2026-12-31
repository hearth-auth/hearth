use std::path::Path;
use std::time::Duration;

use crate::abuse::sanitize::sanitize_svg;

use super::branding::{EmailBranding, ResolvedBranding};
use super::outbound::EmailFlow;
use super::placeholder;
use super::stored_templates::{EmailTemplateBody, LocalizedEmailTemplate};
use super::templates;
use super::{EmailError, EmailMessage, LinkEmail, OutboundCheck, SharedEmailSender};

pub struct EmailService {
    sender: SharedEmailSender,
    product_name: String,
    logo_url: Option<String>,
    default_branding: EmailBranding,
    custom_templates: Option<tera::Tera>,
    default_logo_svg: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInChange {
    Totp,
    TotpRemoved,
    TotpRemovedWithRecoveryCode,
    TotpReplacementWithRecoveryCode,
    TotpReplaced,
    CodesReplacedWithRecoveryCode,
    Passkey,
    PasskeyRemoved,
    EmailOtp,
    EmailOtpRemoved,
    Password,
    Linked,
    Unlinked,
    EmailAsked,
    Email,
}

impl SignInChange {
    fn sentence(self) -> &'static str {
        match self {
            Self::Totp => "An authenticator app was added to",
            Self::Passkey => "A passkey was added to",
            Self::TotpRemoved => "An authenticator app was removed from",
            Self::TotpRemovedWithRecoveryCode => {
                "A recovery code was used to remove an authenticator app from"
            }
            Self::TotpReplacementWithRecoveryCode => {
                "A recovery code was used to start replacing the authenticator app of"
            }
            Self::TotpReplaced => "The authenticator app was replaced for",
            Self::CodesReplacedWithRecoveryCode => {
                "A recovery code was used to make new recovery codes for"
            }
            Self::PasskeyRemoved => "A passkey was removed from",
            Self::EmailOtp => "E-mail codes were turned on for",
            Self::EmailOtpRemoved => "E-mail codes were turned off for",
            Self::Password => "The password was changed for",
            Self::Linked => "An outside sign-in was added to",
            Self::Unlinked => "An outside sign-in was removed from",
            Self::EmailAsked => "Somebody asked to change the email address of",
            Self::Email => "The email address was changed for",
        }
    }
}

#[derive(Clone, Copy)]
enum LinkKind {
    MagicLink(Duration),
    PasswordReset(Duration),
    Verification,
    ProviderLink,
    AddressNotAccepted,
    AccountExists,
    EmailChange,
}

impl LinkKind {
    fn flow(self) -> EmailFlow {
        match self {
            Self::MagicLink(_) => EmailFlow::MagicLink,
            Self::PasswordReset(_) => EmailFlow::PasswordReset,
            Self::Verification | Self::AddressNotAccepted => EmailFlow::Verification,
            Self::ProviderLink => EmailFlow::ProviderLink,
            Self::AccountExists => EmailFlow::AccountExists,
            Self::EmailChange => EmailFlow::EmailChange,
        }
    }
}

impl EmailService {
    pub fn new(
        sender: SharedEmailSender,
        product_name: String,
        logo_url: Option<String>,
        default_branding: EmailBranding,
        default_logo_svg: String,
        templates_dir: Option<&Path>,
    ) -> Result<Self, EmailError> {
        let custom_templates = templates_dir
            .map(templates::load_custom_templates)
            .transpose()?;

        Ok(Self {
            sender,
            product_name,
            logo_url,
            default_branding,
            custom_templates,
            default_logo_svg,
        })
    }

    pub fn send_verification_email(
        &self,
        to: &str,
        url: &str,
        realm_branding: Option<&EmailBranding>,
        stored: Option<&LocalizedEmailTemplate>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let vars = [
            ("verification_url", url),
            ("product_name", branding.product_name.as_str()),
            (
                "support_email",
                branding.support_email.as_deref().unwrap_or(""),
            ),
            (
                "custom_footer_text",
                branding.custom_footer_text.as_deref().unwrap_or(""),
            ),
        ];
        let mut msg = if let Some(tmpl) = stored {
            let body = &tmpl.default;
            render_stored_or_fallback(
                body,
                &vars,
                "verification",
                || templates::render_verification(url, &branding, self.custom_templates.as_ref()),
                || templates::render_verification(url, &branding, None),
            )?
        } else {
            templates::render_verification(url, &branding, self.custom_templates.as_ref())
                .or_else(|_| templates::render_verification(url, &branding, None))?
        };
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub async fn send_test_email_off_thread(
        self: &std::sync::Arc<Self>,
        to: String,
        realm_branding: Option<EmailBranding>,
    ) -> Result<(), EmailError> {
        let service = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || service.send_test_email(&to, realm_branding.as_ref()))
            .await
            .unwrap_or_else(|e| {
                Err(EmailError::Transport {
                    reason: format!("the email task did not finish: {e}"),
                })
            })
    }

    pub fn send_magic_link_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        make_link: impl FnOnce() -> Option<LinkEmail> + Send + 'static,
        valid_for: Duration,
    ) {
        self.off_request_path(move |service| {
            if let Some(email) = make_link() {
                service.deliver_link(LinkKind::MagicLink(valid_for), &check, &email);
            }
        });
    }

    pub fn send_password_reset_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        make_link: impl FnOnce() -> Option<LinkEmail> + Send + 'static,
        valid_for: Duration,
    ) {
        self.off_request_path(move |service| {
            if let Some(email) = make_link() {
                service.deliver_link(LinkKind::PasswordReset(valid_for), &check, &email);
            }
        });
    }

    pub fn send_verification_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        email: LinkEmail,
        on_failure: impl FnOnce() + Send + 'static,
    ) {
        self.deliver_off_request_path(LinkKind::Verification, check, email, on_failure);
    }

    pub fn send_provider_link_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        email: LinkEmail,
    ) {
        self.deliver_off_request_path(LinkKind::ProviderLink, check, email, || {});
    }

    pub fn send_email_change_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        email: LinkEmail,
    ) {
        self.deliver_off_request_path(LinkKind::EmailChange, check, email, || {});
    }

    fn send_email_change_email(
        &self,
        to: &str,
        url: &str,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let mut msg = templates::render_email_change(url, &branding)?;
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_address_not_accepted_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        email: LinkEmail,
    ) {
        self.deliver_off_request_path(LinkKind::AddressNotAccepted, check, email, || {});
    }

    fn send_address_not_accepted_email(
        &self,
        to: &str,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let mut msg = templates::render_address_not_accepted(&branding)?;
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_account_exists_off_request_path(
        self: &std::sync::Arc<Self>,
        check: OutboundCheck,
        email: LinkEmail,
    ) {
        self.deliver_off_request_path(LinkKind::AccountExists, check, email, || {});
    }

    fn send_account_exists_email(
        &self,
        to: &str,
        url: &str,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let mut msg = templates::render_account_exists(url, &branding)?;
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    fn send_provider_link_email(
        &self,
        to: &str,
        url: &str,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let mut msg = templates::render_provider_link(url, &branding)?;
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    fn deliver_off_request_path(
        self: &std::sync::Arc<Self>,
        kind: LinkKind,
        check: OutboundCheck,
        email: LinkEmail,
        on_failure: impl FnOnce() + Send + 'static,
    ) {
        self.off_request_path(move |service| {
            if !service.deliver_link(kind, &check, &email) {
                on_failure();
            }
        });
    }

    fn off_request_path(self: &std::sync::Arc<Self>, work: impl FnOnce(&Self) + Send + 'static) {
        let service = std::sync::Arc::clone(self);
        let job = move || work(&service);
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(job);
            }
            Err(_) => job(),
        }
    }

    fn deliver_link(&self, kind: LinkKind, check: &OutboundCheck, email: &LinkEmail) -> bool {
        if !super::outbound::admit(
            &check.guards,
            check.audit.as_ref(),
            &check.realm_id,
            &email.recipient,
            kind.flow(),
        ) {
            return false;
        }
        let (to, url) = (email.recipient.as_str(), email.url.as_str());
        let (branding, stored) = (email.branding.as_ref(), email.stored.as_ref());
        let (sent, failed) = match kind {
            LinkKind::MagicLink(valid_for) => (
                self.send_magic_link_email(to, url, valid_for, branding, stored),
                "magic_link: delivery failed",
            ),
            LinkKind::PasswordReset(valid_for) => (
                self.send_password_reset_email(to, url, valid_for, branding, stored),
                "forgot_password: failed to send email",
            ),
            LinkKind::Verification => (
                self.send_verification_email(to, url, branding, stored),
                "verification email: send failed",
            ),
            LinkKind::AddressNotAccepted => (
                self.send_address_not_accepted_email(to, branding),
                "verification email: send failed",
            ),
            LinkKind::ProviderLink => (
                self.send_provider_link_email(to, url, branding),
                "provider link email: send failed",
            ),
            LinkKind::AccountExists => (
                self.send_account_exists_email(to, url, branding),
                "account exists email: send failed",
            ),
            LinkKind::EmailChange => (
                self.send_email_change_email(to, url, branding),
                "email change link: send failed",
            ),
        };
        if let Err(e) = &sent {
            let error = crate::telemetry::log_text::sanitize_log_text(&e.to_string());
            tracing::warn!(error = %error, "{failed}");
        }
        sent.is_ok()
    }

    pub fn send_setup_notification(&self, to: &str, url: &str) -> Result<(), EmailError> {
        let branding = self.resolve_branding(None);
        let mut msg = templates::render_setup(url, &branding, self.custom_templates.as_ref())
            .or_else(|_| templates::render_setup(url, &branding, None))?;
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_otp_email(
        &self,
        to: &str,
        code: &str,
        expiry_secs: u64,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), super::EmailError> {
        use super::reject_crlf;
        reject_crlf("recipient", to)?;
        reject_crlf("code", code)?;
        let branding = self.resolve_branding(realm_branding);
        let product = branding.product_name.as_str();
        let expires_in = duration_in_words(Duration::from_secs(expiry_secs));
        let subject = format!("Your {product} verification code");
        let text_body = format!(
            "Your {product} verification code is: {code}\n\nThis code expires in {expires_in}. Do not share it with anyone.\n"
        );
        let html_body = format!(
            "<!DOCTYPE html><html><body style=\"font-family:sans-serif;max-width:600px;margin:auto;padding:32px\">\
            <h2 style=\"margin-bottom:8px\">{product}</h2>\
            <p style=\"color:#555\">Your verification code is:</p>\
            <p style=\"font-size:36px;font-weight:bold;letter-spacing:6px;text-align:center;\
            background:#f5f5f5;padding:16px;border-radius:8px\">{code}</p>\
            <p style=\"color:#888;font-size:13px\">This code expires in {expires_in}. Do not share it with anyone.</p>\
            </body></html>"
        );
        self.sender.send(&super::EmailMessage {
            to: to.to_string(),
            subject,
            text_body,
            html_body,
        })
    }

    pub fn send_sign_in_changed_off_request_path(
        self: &std::sync::Arc<Self>,
        to: String,
        method: SignInChange,
        realm_branding: Option<EmailBranding>,
        on_failure: impl FnOnce() + Send + 'static,
    ) {
        let service = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            if let Err(e) = service.send_sign_in_changed(&to, method, realm_branding.as_ref()) {
                let error = crate::telemetry::log_text::sanitize_log_text(&e.to_string());
                tracing::warn!(error = %error, "sign-in method notice: delivery failed");
                on_failure();
            }
        });
    }

    pub fn send_approval_waiting_off_request_path(
        self: &std::sync::Arc<Self>,
        to: String,
        approvals_url: String,
        realm_branding: Option<EmailBranding>,
    ) {
        let service = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let branding = service.resolve_branding(realm_branding.as_ref());
            let sent = templates::render_approval_waiting(&approvals_url, &branding)
                .and_then(|msg| service.sender.send(&EmailMessage { to, ..msg }));
            if let Err(e) = sent {
                let error = crate::telemetry::log_text::sanitize_log_text(&e.to_string());
                tracing::warn!(error = %error, "approval notice: delivery failed");
            }
        });
    }

    fn send_sign_in_changed(
        &self,
        to: &str,
        method: SignInChange,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let mut msg = templates::render_sign_in_changed(method.sentence(), &branding)?;
        if method == SignInChange::EmailAsked {
            msg.subject = format!(
                "A new email address for your {} account",
                branding.product_name
            );
        }
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_magic_link_email(
        &self,
        to: &str,
        url: &str,
        valid_for: Duration,
        realm_branding: Option<&EmailBranding>,
        stored: Option<&LocalizedEmailTemplate>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let expires_in = duration_in_words(valid_for);
        let vars = [
            ("magic_link_url", url),
            ("expires_in", expires_in.as_str()),
            ("product_name", branding.product_name.as_str()),
            (
                "support_email",
                branding.support_email.as_deref().unwrap_or(""),
            ),
            (
                "custom_footer_text",
                branding.custom_footer_text.as_deref().unwrap_or(""),
            ),
        ];
        let mut msg = if let Some(tmpl) = stored {
            let body = &tmpl.default;
            render_stored_or_fallback(
                body,
                &vars,
                "magic_link",
                || {
                    templates::render_magic_link(
                        url,
                        &expires_in,
                        &branding,
                        self.custom_templates.as_ref(),
                    )
                },
                || templates::render_magic_link(url, &expires_in, &branding, None),
            )?
        } else {
            templates::render_magic_link(
                url,
                &expires_in,
                &branding,
                self.custom_templates.as_ref(),
            )
            .or_else(|_| templates::render_magic_link(url, &expires_in, &branding, None))?
        };
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_password_reset_email(
        &self,
        to: &str,
        url: &str,
        valid_for: Duration,
        realm_branding: Option<&EmailBranding>,
        stored: Option<&LocalizedEmailTemplate>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let expires_in = duration_in_words(valid_for);
        let vars = [
            ("reset_url", url),
            ("expires_in", expires_in.as_str()),
            ("product_name", branding.product_name.as_str()),
            (
                "support_email",
                branding.support_email.as_deref().unwrap_or(""),
            ),
            (
                "custom_footer_text",
                branding.custom_footer_text.as_deref().unwrap_or(""),
            ),
        ];
        let mut msg = if let Some(tmpl) = stored {
            let body = &tmpl.default;
            render_stored_or_fallback(
                body,
                &vars,
                "password_reset",
                || {
                    templates::render_password_reset(
                        url,
                        &expires_in,
                        &branding,
                        self.custom_templates.as_ref(),
                    )
                },
                || templates::render_password_reset(url, &expires_in, &branding, None),
            )?
        } else {
            templates::render_password_reset(
                url,
                &expires_in,
                &branding,
                self.custom_templates.as_ref(),
            )
            .or_else(|_| templates::render_password_reset(url, &expires_in, &branding, None))?
        };
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_welcome_email(
        &self,
        to: &str,
        url: &str,
        signs_in: bool,
        realm_branding: Option<&EmailBranding>,
        stored: Option<&LocalizedEmailTemplate>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let vars = [
            ("set_password_url", url),
            ("user_email", to),
            ("product_name", branding.product_name.as_str()),
            (
                "support_email",
                branding.support_email.as_deref().unwrap_or(""),
            ),
            (
                "custom_footer_text",
                branding.custom_footer_text.as_deref().unwrap_or(""),
            ),
        ];
        let mut msg = if let Some(tmpl) = stored {
            let body = &tmpl.default;
            render_stored_or_fallback(
                body,
                &vars,
                "welcome",
                || {
                    templates::render_welcome(
                        url,
                        to,
                        signs_in,
                        &branding,
                        self.custom_templates.as_ref(),
                    )
                },
                || templates::render_welcome(url, to, signs_in, &branding, None),
            )?
        } else {
            templates::render_welcome(url, to, signs_in, &branding, self.custom_templates.as_ref())
                .or_else(|_| templates::render_welcome(url, to, signs_in, &branding, None))?
        };
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_invitation_email(
        &self,
        to: &str,
        accept_url: &str,
        org_name: &str,
        inviter_email: &str,
        realm_branding: Option<&EmailBranding>,
        stored: Option<&LocalizedEmailTemplate>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let vars = [
            ("accept_url", accept_url),
            ("org_name", org_name),
            ("inviter_email", inviter_email),
            ("product_name", branding.product_name.as_str()),
            (
                "support_email",
                branding.support_email.as_deref().unwrap_or(""),
            ),
            (
                "custom_footer_text",
                branding.custom_footer_text.as_deref().unwrap_or(""),
            ),
        ];
        let mut msg = if let Some(tmpl) = stored {
            let body = &tmpl.default;
            render_stored_or_fallback(
                body,
                &vars,
                "invitation",
                || {
                    templates::render_invitation(
                        accept_url,
                        org_name,
                        inviter_email,
                        &branding,
                        self.custom_templates.as_ref(),
                    )
                },
                || {
                    templates::render_invitation(
                        accept_url,
                        org_name,
                        inviter_email,
                        &branding,
                        None,
                    )
                },
            )?
        } else {
            templates::render_invitation(
                accept_url,
                org_name,
                inviter_email,
                &branding,
                self.custom_templates.as_ref(),
            )
            .or_else(|_| {
                templates::render_invitation(accept_url, org_name, inviter_email, &branding, None)
            })?
        };
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    pub fn send_test_email(
        &self,
        to: &str,
        realm_branding: Option<&EmailBranding>,
    ) -> Result<(), EmailError> {
        let branding = self.resolve_branding(realm_branding);
        let mut msg = templates::render_test(&branding, self.custom_templates.as_ref())
            .or_else(|_| templates::render_test(&branding, None))?;
        msg.to = to.to_string();
        self.sender.send(&msg)
    }

    fn resolve_branding(&self, realm: Option<&EmailBranding>) -> ResolvedBranding {
        let merged = match realm {
            Some(t) => EmailBranding::merge(&self.default_branding, t),
            None => self.default_branding.clone(),
        };
        let mut resolved =
            ResolvedBranding::from_branding(&merged, &self.product_name, self.logo_url.as_deref());

        let is_local_path = resolved
            .logo_url
            .as_ref()
            .is_some_and(|url| !url.starts_with("http://") && !url.starts_with("https://"));

        let logo_svg_inline = match &resolved.logo_url {
            None => Some(self.default_logo_svg.clone()),
            Some(url) if url.starts_with("http://") || url.starts_with("https://") => None,
            Some(path)
                if std::path::Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("svg")) =>
            {
                std::fs::read_to_string(path).ok()
            }
            _ => None,
        };

        if is_local_path {
            resolved.logo_url = None;
            resolved.logo_svg_inline = logo_svg_inline
                .map(|svg| prepare_svg_for_email(&sanitize_svg(&svg)))
                .or_else(|| Some(prepare_svg_for_email(&sanitize_svg(&self.default_logo_svg))));
        } else if let Some(svg) = logo_svg_inline {
            resolved.logo_url = None;
            resolved.logo_svg_inline = Some(prepare_svg_for_email(&sanitize_svg(&svg)));
        }

        resolved
    }

    pub fn sender(&self) -> &SharedEmailSender {
        &self.sender
    }

    #[must_use]
    pub fn delivers(&self) -> bool {
        self.sender.delivers()
    }
}

pub fn duration_in_words(duration: Duration) -> String {
    let secs = duration.as_secs();
    let (amount, unit) = match secs {
        s if s >= 2 * 86_400 && s.is_multiple_of(86_400) => (s / 86_400, "day"),
        s if s > 0 && s.is_multiple_of(3_600) => (s / 3_600, "hour"),
        s if s > 0 && s.is_multiple_of(60) => (s / 60, "minute"),
        s => (s, "second"),
    };
    let plural = if amount == 1 { "" } else { "s" };
    format!("{amount} {unit}{plural}")
}

fn render_stored_or_fallback<F1, F2>(
    body: &EmailTemplateBody,
    vars: &[(&str, &str)],
    _kind: &str,
    try_custom: F1,
    compiled: F2,
) -> Result<EmailMessage, EmailError>
where
    F1: FnOnce() -> Result<EmailMessage, EmailError>,
    F2: FnOnce() -> Result<EmailMessage, EmailError>,
{
    let fallback = try_custom().or_else(|_| compiled())?;

    if body.is_empty() {
        return Ok(fallback);
    }

    let subject = body
        .subject
        .as_deref()
        .map(|s| placeholder::render(s, vars))
        .unwrap_or(fallback.subject);
    let html_body = body
        .html_body
        .as_deref()
        .map(|s| placeholder::render(s, vars))
        .unwrap_or(fallback.html_body);
    let text_body = body
        .text_body
        .as_deref()
        .map(|s| placeholder::render(s, vars))
        .unwrap_or(fallback.text_body);

    Ok(EmailMessage {
        to: String::new(),
        subject,
        html_body,
        text_body,
    })
}

fn prepare_svg_for_email(svg: &str) -> String {
    let mut s = svg.to_string();

    if let Some(pi_end) = s.find("?>") {
        s = s[pi_end + 2..].trim_start().to_string();
    }

    while let Some(start) = s.find("<!--") {
        if let Some(end) = s[start..].find("-->") {
            let before = &s[..start];
            let after = s[start + end + 3..].trim_start();
            s = format!("{before}{after}");
        } else {
            break;
        }
    }

    let Some(svg_tag_end) = s.find('>') else {
        return s;
    };
    let tag = s[..svg_tag_end].to_string();
    let rest = &s[svg_tag_end..];

    let cleaned = remove_svg_attr(&remove_svg_attr(&tag, "width"), "height");

    let new_tag = cleaned.replacen(
        "<svg",
        r#"<svg height="48" style="display:block;margin:0 auto""#,
        1,
    );

    format!("{new_tag}{rest}")
}

fn remove_svg_attr(tag: &str, attr_name: &str) -> String {
    let needle = format!("{attr_name}=\"");
    let Some(needle_pos) = tag.find(&needle) else {
        return tag.to_string();
    };

    let value_start = needle_pos + needle.len();
    let Some(close_offset) = tag[value_start..].find('"') else {
        return tag.to_string();
    };
    let attr_end = value_start + close_offset + 1;

    let mut attr_start = needle_pos;
    while attr_start > 0 && tag.as_bytes()[attr_start - 1].is_ascii_whitespace() {
        attr_start -= 1;
    }

    let mut result = tag[..attr_start].to_string();
    result.push_str(&tag[attr_end..]);
    result
}

impl std::fmt::Debug for EmailService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailService")
            .field("default_branding", &self.default_branding)
            .field(
                "custom_templates",
                &self.custom_templates.as_ref().map(|_| "<loaded>"),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::identity::email::LoggingEmailSender;

    const TEST_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"><text>Hearth</text></svg>"#;

    fn log_service() -> EmailService {
        let sender: SharedEmailSender = Arc::new(LoggingEmailSender::new());
        EmailService::new(
            sender,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            TEST_SVG.to_string(),
            None,
        )
        .expect("service")
    }

    fn branded_service() -> EmailService {
        let sender: SharedEmailSender = Arc::new(LoggingEmailSender::new());
        let branding = EmailBranding {
            accent_color: Some("#123456".to_string()),
            ..Default::default()
        };
        EmailService::new(
            sender,
            "Global Corp".to_string(),
            None,
            branding,
            TEST_SVG.to_string(),
            None,
        )
        .expect("service")
    }

    #[test]
    fn send_verification_with_default_branding() {
        let service = log_service();
        let result = service.send_verification_email(
            "alice@example.com",
            "https://auth.example.com/verify?t=abc",
            None,
            None,
        );
        assert!(result.is_ok(), "send should succeed: {result:?}");
    }

    #[test]
    fn send_verification_with_realm_branding() {
        let service = branded_service();
        let realm = EmailBranding {
            accent_color: Some("#ABCDEF".to_string()),
            ..Default::default()
        };
        let result = service.send_verification_email(
            "alice@example.com",
            "https://auth.example.com/verify?t=abc",
            Some(&realm),
            None,
        );
        assert!(result.is_ok(), "send should succeed: {result:?}");
    }

    #[test]
    fn send_setup_notification() {
        let service = log_service();
        let result = service.send_setup_notification(
            "ops@example.com",
            "https://auth.example.com/ui/setup?token=xyz",
        );
        assert!(result.is_ok(), "send should succeed: {result:?}");
    }

    #[test]
    fn branding_resolution_uses_global_defaults() {
        let service = branded_service();
        let resolved = service.resolve_branding(None);
        assert_eq!(resolved.product_name, "Global Corp");
        assert_eq!(resolved.accent_color, "#123456");
    }

    #[test]
    fn branding_resolution_realm_overrides() {
        let service = branded_service();
        let realm = EmailBranding {
            accent_color: Some("#AABBCC".to_string()),
            ..Default::default()
        };
        let resolved = service.resolve_branding(Some(&realm));
        assert_eq!(resolved.product_name, "Global Corp");
        assert_eq!(resolved.accent_color, "#AABBCC");
    }

    #[test]
    fn send_password_reset_with_default_branding() {
        let service = log_service();
        let result = service.send_password_reset_email(
            "alice@example.com",
            "https://auth.example.com/reset?t=abc",
            Duration::from_secs(1_800),
            None,
            None,
        );
        assert!(result.is_ok(), "send should succeed: {result:?}");
    }

    #[test]
    fn send_password_reset_with_realm_branding() {
        let service = branded_service();
        let realm = EmailBranding {
            accent_color: Some("#ABCDEF".to_string()),
            ..Default::default()
        };
        let result = service.send_password_reset_email(
            "alice@example.com",
            "https://auth.example.com/reset?t=abc",
            Duration::from_secs(1_800),
            Some(&realm),
            None,
        );
        assert!(result.is_ok(), "send should succeed: {result:?}");
    }

    #[test]
    fn send_test_email_with_default_branding() {
        let service = log_service();
        let result = service.send_test_email("admin@example.com", None);
        assert!(result.is_ok(), "send should succeed: {result:?}");
    }

    #[test]
    fn debug_output() {
        let service = log_service();
        let debug = format!("{service:?}");
        assert!(debug.contains("EmailService"), "debug: {debug}");
    }

    #[test]
    fn prepare_svg_strips_xml_pi_and_comments() {
        let svg = r#"<?xml version="1.0"?>
<!-- Created with Inkscape -->
<svg viewBox="0 0 100 100"><rect/></svg>"#;
        let result = prepare_svg_for_email(svg);
        assert!(!result.contains("<?xml"), "XML PI should be stripped");
        assert!(!result.contains("<!--"), "comments should be stripped");
        assert!(result.contains("<rect/>"), "body should be preserved");
    }

    #[test]
    fn prepare_svg_removes_mm_dimensions_and_injects_height() {
        let svg = r#"<svg
   width="500mm"
   height="200mm"
   viewBox="0 0 500 200"
   xmlns="http://www.w3.org/2000/svg">
  <rect/>
</svg>"#;
        let result = prepare_svg_for_email(svg);
        assert!(
            !result.contains("500mm"),
            "width in mm should be removed: {result}"
        );
        assert!(
            !result.contains("200mm"),
            "height in mm should be removed: {result}"
        );
        assert!(
            result.contains(r#"height="48""#),
            "should have height=48: {result}"
        );
        assert!(
            result.contains("viewBox"),
            "viewBox should be preserved: {result}"
        );
    }

    #[test]
    fn prepare_svg_simple_tag_gets_height() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><text>Hi</text></svg>"#;
        let result = prepare_svg_for_email(svg);
        assert!(
            result.contains(r#"height="48""#),
            "height injected: {result}"
        );
        assert!(result.contains("<text>Hi</text>"), "body preserved");
    }
}
