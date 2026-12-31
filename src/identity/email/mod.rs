mod api_key;
mod branding;
mod error;
pub mod http;
mod log;
pub mod mailcatcher;
pub mod mailgun;
mod mailtrap;
mod mask;
mod message;
pub(crate) mod outbound;
pub(crate) mod placeholder;
mod postmark;
mod sender;
mod sendgrid;
pub(crate) mod service;
mod smtp;
pub(crate) mod stored_templates;
pub(crate) mod templates;
#[cfg(test)]
mod tests;
pub mod transport;

pub use self::http::StubHttpTransport;
pub use self::log::LoggingEmailSender;
pub use self::mailcatcher::{MailcatcherSender, MailcatcherState};
pub use self::mailgun::MailgunEmailSender;
pub use self::mailtrap::MailtrapEmailSender;
pub use self::outbound::{LinkEmail, OutboundCheck};
pub use self::postmark::PostmarkEmailSender;
pub use self::sendgrid::SendgridEmailSender;
pub use self::smtp::{smtp_sender_from_config, SmtpEmailSender};
pub use api_key::ApiKey;
pub(crate) use branding::branding_from_yaml;
pub use branding::EmailBranding;
pub use error::EmailError;
pub(crate) use mask::mask_email_address;
pub(crate) use message::reject_crlf;
pub use message::EmailMessage;
pub use placeholder::{
    allowed_placeholders, render as render_email_template, validate as validate_email_template,
};
pub use sender::SharedEmailSender;
pub use service::{duration_in_words, EmailService, SignInChange};
pub use stored_templates::{EmailTemplateBody, LocalizedEmailTemplate};
pub use templates::load_custom_templates;

pub trait EmailSender: Send + Sync {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError>;

    fn delivers(&self) -> bool {
        true
    }
}
