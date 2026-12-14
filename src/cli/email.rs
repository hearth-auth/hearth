use std::sync::Arc;

use hearth::config::{Config, EmailTransport};
use hearth::core::Clock;
use hearth::identity::email::mailcatcher::{MailcatcherSender, MailcatcherState};
use hearth::identity::email::mailgun::MailgunRegion;
use hearth::identity::email::{
    smtp_sender_from_config, ApiKey, EmailService, LoggingEmailSender, MailgunEmailSender,
    MailtrapEmailSender, PostmarkEmailSender, SendgridEmailSender, SharedEmailSender,
};
use hearth::protocol::web;

pub(crate) fn email_transport_label(t: EmailTransport) -> &'static str {
    match t {
        EmailTransport::Log => "log",
        EmailTransport::Smtp => "smtp",
        EmailTransport::Sendgrid => "sendgrid",
        EmailTransport::Postmark => "postmark",
        EmailTransport::Mailgun => "mailgun",
        EmailTransport::Mailtrap => "mailtrap",
        EmailTransport::Mailcatcher => "mailcatcher",
    }
}

pub(crate) fn build_email_sender(
    config: &Config,
    mailcatcher: Option<&Arc<MailcatcherState>>,
    clock: Arc<dyn Clock>,
) -> Result<SharedEmailSender, Box<dyn std::error::Error>> {
    use hearth::identity::email::http::UreqTransport;

    Ok(match config.email.transport {
        EmailTransport::Mailcatcher => {
            let state = mailcatcher
                .cloned()
                .ok_or("MailcatcherState must be pre-built before build_email_sender")?;
            Arc::new(MailcatcherSender::new(state, clock))
        }
        EmailTransport::Log if config.dev_mode => Arc::new(LoggingEmailSender::new_dev()),
        EmailTransport::Log => Arc::new(LoggingEmailSender::new()),
        EmailTransport::Smtp => Arc::new(smtp_sender_from_config(&config.email)?),
        EmailTransport::Sendgrid => {
            let sg = config
                .email
                .sendgrid
                .as_ref()
                .ok_or("email.sendgrid block is required for sendgrid transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for sendgrid transport")?;
            Arc::new(SendgridEmailSender::new(
                UreqTransport,
                ApiKey::new(sg.api_key.clone()),
                from.clone(),
            ))
        }
        EmailTransport::Postmark => {
            let pm = config
                .email
                .postmark
                .as_ref()
                .ok_or("email.postmark block is required for postmark transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for postmark transport")?;
            Arc::new(PostmarkEmailSender::new(
                UreqTransport,
                ApiKey::new(pm.server_token.clone()),
                from.clone(),
            ))
        }
        EmailTransport::Mailgun => {
            let mg = config
                .email
                .mailgun
                .as_ref()
                .ok_or("email.mailgun block is required for mailgun transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for mailgun transport")?;
            let region = match mg.region {
                hearth::config::MailgunRegion::Us => MailgunRegion::Us,
                hearth::config::MailgunRegion::Eu => MailgunRegion::Eu,
            };
            Arc::new(MailgunEmailSender::new(
                UreqTransport,
                ApiKey::new(mg.api_key.clone()),
                mg.domain.clone(),
                from.clone(),
                region,
            ))
        }
        EmailTransport::Mailtrap => {
            let mt = config
                .email
                .mailtrap
                .as_ref()
                .ok_or("email.mailtrap block is required for mailtrap transport")?;
            let from = config
                .email
                .from
                .as_ref()
                .ok_or("email.from is required for mailtrap transport")?;
            Arc::new(MailtrapEmailSender::new(
                UreqTransport,
                ApiKey::new(mt.api_key.clone()),
                from.clone(),
                mt.inbox_id,
            ))
        }
    })
}

pub(crate) fn build_email_service(
    sender: SharedEmailSender,
    config: &Config,
) -> Result<EmailService, Box<dyn std::error::Error>> {
    let product_name = config.branding.product_name_or_default().to_string();
    let logo_url = config.branding.logo_url.clone();
    let branding = config.email.branding.clone().unwrap_or_default();
    let default_logo_svg = String::from_utf8_lossy(web::HEARTH_WIDE_SVG).into_owned();
    let templates_dir = config
        .email
        .templates_dir
        .as_ref()
        .map(std::path::Path::new);
    Ok(EmailService::new(
        sender,
        product_name,
        logo_url,
        branding,
        default_logo_svg,
        templates_dir,
    )?)
}

pub(crate) fn maybe_upgrade_email_transport(config: &mut Config) -> bool {
    if !config.dev_mode {
        return false;
    }
    match config.email.transport {
        EmailTransport::Log => {
            config.email.transport = EmailTransport::Mailcatcher;
            false
        }
        EmailTransport::Smtp => {
            config.email.transport = EmailTransport::Mailcatcher;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_mode_log_transport_upgraded_to_mailcatcher() {
        let mut cfg = Config::dev();
        cfg.email.transport = EmailTransport::Log;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(cfg.email.transport, EmailTransport::Mailcatcher);
        assert!(!warned, "Log→Mailcatcher should not produce a warning");
    }

    #[test]
    fn dev_mode_smtp_transport_upgraded_to_mailcatcher_with_warning() {
        let mut cfg = Config::dev();
        cfg.email.transport = EmailTransport::Smtp;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(cfg.email.transport, EmailTransport::Mailcatcher);
        assert!(
            warned,
            "Smtp→Mailcatcher should return true so caller can warn"
        );
    }

    #[test]
    fn dev_mode_mailcatcher_unchanged() {
        let mut cfg = Config::dev();
        cfg.email.transport = EmailTransport::Mailcatcher;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(cfg.email.transport, EmailTransport::Mailcatcher);
        assert!(!warned);
    }

    #[test]
    fn dev_mode_production_transports_unchanged() {
        for transport in [
            EmailTransport::Sendgrid,
            EmailTransport::Postmark,
            EmailTransport::Mailgun,
            EmailTransport::Mailtrap,
        ] {
            let mut cfg = Config::dev();
            cfg.email.transport = transport;
            let warned = maybe_upgrade_email_transport(&mut cfg);
            assert_eq!(
                cfg.email.transport, transport,
                "production transport {transport:?} must not be overridden in dev mode"
            );
            assert!(!warned);
        }
    }

    #[test]
    fn non_dev_mode_does_not_upgrade_smtp() {
        let mut cfg = Config::default();
        cfg.email.transport = EmailTransport::Smtp;
        let warned = maybe_upgrade_email_transport(&mut cfg);
        assert_eq!(
            cfg.email.transport,
            EmailTransport::Smtp,
            "non-dev mode must not override smtp"
        );
        assert!(!warned);
    }
}
