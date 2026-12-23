use serde::Deserialize;

use super::EmailBranding;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailTransport {
    #[default]
    Log,
    Smtp,
    Sendgrid,
    Postmark,
    Mailgun,
    Mailtrap,
    Mailcatcher,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SmtpEncryption {
    None,
    #[default]
    Starttls,
    Tls,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub encryption: SmtpEncryption,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendgridConfig {
    pub api_key: String,
}

impl std::fmt::Debug for SendgridConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendgridConfig")
            .field("api_key", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostmarkConfig {
    pub server_token: String,
}

impl std::fmt::Debug for PostmarkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostmarkConfig")
            .field("server_token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailgunRegion {
    #[default]
    Us,
    Eu,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailgunConfig {
    pub api_key: String,
    pub domain: String,
    #[serde(default)]
    pub region: MailgunRegion,
}

impl std::fmt::Debug for MailgunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailgunConfig")
            .field("api_key", &"<redacted>")
            .field("domain", &self.domain)
            .field("region", &self.region)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailtrapConfig {
    pub api_key: String,
    pub inbox_id: Option<u64>,
}

impl std::fmt::Debug for MailtrapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailtrapConfig")
            .field("api_key", &"<redacted>")
            .field("inbox_id", &self.inbox_id)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    #[serde(default)]
    pub transport: EmailTransport,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
    #[serde(default)]
    pub sendgrid: Option<SendgridConfig>,
    #[serde(default)]
    pub postmark: Option<PostmarkConfig>,
    #[serde(default)]
    pub mailgun: Option<MailgunConfig>,
    #[serde(default)]
    pub mailtrap: Option<MailtrapConfig>,
    #[serde(default, deserialize_with = "super::branding_from_yaml")]
    pub branding: Option<EmailBranding>,
    #[serde(default)]
    pub templates_dir: Option<String>,
    #[serde(default)]
    pub allow_log_transport_in_production: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn email(yaml: &str) -> EmailConfig {
        serde_norway::from_str(yaml).expect("email block must parse")
    }

    #[test]
    fn the_default_email_config_logs_and_names_no_sender() {
        let cfg = EmailConfig::default();
        assert_eq!(cfg.transport, EmailTransport::Log);
        assert!(cfg.from.is_none());
        assert!(!cfg.allow_log_transport_in_production);
    }

    #[test]
    fn an_empty_email_block_logs_and_names_no_provider() {
        let cfg = email("{}");
        assert_eq!(cfg.transport, EmailTransport::Log);
        assert!(cfg.from.is_none());
        assert!(cfg.smtp.is_none());
        assert!(cfg.sendgrid.is_none());
        assert!(cfg.postmark.is_none());
        assert!(cfg.mailgun.is_none());
        assert!(cfg.mailtrap.is_none());
        assert!(cfg.branding.is_none());
        assert!(cfg.templates_dir.is_none());
        assert!(!cfg.allow_log_transport_in_production);
    }

    #[test]
    fn transport_names_are_lowercase() {
        for (name, transport) in [
            ("log", EmailTransport::Log),
            ("smtp", EmailTransport::Smtp),
            ("sendgrid", EmailTransport::Sendgrid),
            ("postmark", EmailTransport::Postmark),
            ("mailgun", EmailTransport::Mailgun),
            ("mailtrap", EmailTransport::Mailtrap),
            ("mailcatcher", EmailTransport::Mailcatcher),
        ] {
            assert_eq!(email(&format!("transport: {name}")).transport, transport);
        }
        assert!(serde_norway::from_str::<EmailConfig>("transport: Smtp").is_err());
    }

    #[test]
    fn every_provider_block_parses_with_its_keys() {
        let cfg = email(
            "transport: smtp\nfrom: auth@example.com\ntemplates_dir: /etc/hearth/mail\n\
             allow_log_transport_in_production: true\n\
             smtp:\n  host: mail.example.com\n  port: 587\n  encryption: tls\n  \
             username: u\n  password: p\n\
             sendgrid:\n  api_key: sg\n\
             postmark:\n  server_token: pm\n\
             mailgun:\n  api_key: mg\n  domain: mg.example.com\n  region: eu\n\
             mailtrap:\n  api_key: mt\n  inbox_id: 7\n",
        );
        let smtp = cfg.smtp.expect("smtp");
        assert_eq!(smtp.host, "mail.example.com");
        assert_eq!(smtp.port, 587);
        assert_eq!(smtp.encryption, SmtpEncryption::Tls);
        assert_eq!(smtp.username.as_deref(), Some("u"));
        assert_eq!(smtp.password.as_deref(), Some("p"));
        assert_eq!(cfg.sendgrid.expect("sendgrid").api_key, "sg");
        assert_eq!(cfg.postmark.expect("postmark").server_token, "pm");
        let mailgun = cfg.mailgun.expect("mailgun");
        assert_eq!(mailgun.api_key, "mg");
        assert_eq!(mailgun.domain, "mg.example.com");
        assert_eq!(mailgun.region, MailgunRegion::Eu);
        let mailtrap = cfg.mailtrap.expect("mailtrap");
        assert_eq!(mailtrap.api_key, "mt");
        assert_eq!(mailtrap.inbox_id, Some(7));
        assert_eq!(cfg.from.as_deref(), Some("auth@example.com"));
        assert_eq!(cfg.templates_dir.as_deref(), Some("/etc/hearth/mail"));
        assert!(cfg.allow_log_transport_in_production);
    }

    #[test]
    fn optional_provider_keys_take_their_defaults() {
        let cfg = email(
            "smtp:\n  host: h\n  port: 25\nmailgun:\n  api_key: k\n  domain: d\n\
             mailtrap:\n  api_key: k\n",
        );
        let smtp = cfg.smtp.expect("smtp");
        assert_eq!(smtp.encryption, SmtpEncryption::Starttls);
        assert!(smtp.username.is_none() && smtp.password.is_none());
        assert_eq!(cfg.mailgun.expect("mailgun").region, MailgunRegion::Us);
        assert!(cfg.mailtrap.expect("mailtrap").inbox_id.is_none());
        for (name, encryption) in [
            ("none", SmtpEncryption::None),
            ("starttls", SmtpEncryption::Starttls),
            ("tls", SmtpEncryption::Tls),
        ] {
            let cfg = email(&format!(
                "smtp:\n  host: h\n  port: 25\n  encryption: {name}\n"
            ));
            assert_eq!(cfg.smtp.expect("smtp").encryption, encryption);
        }
    }

    #[test]
    fn unknown_keys_are_refused() {
        for yaml in [
            "transport: log\nbogus: 1\n",
            "smtp:\n  host: h\n  port: 25\n  bogus: 1\n",
            "sendgrid:\n  api_key: k\n  bogus: 1\n",
            "postmark:\n  server_token: t\n  bogus: 1\n",
            "mailgun:\n  api_key: k\n  domain: d\n  bogus: 1\n",
            "mailtrap:\n  api_key: k\n  bogus: 1\n",
        ] {
            assert!(
                serde_norway::from_str::<EmailConfig>(yaml).is_err(),
                "must refuse: {yaml}"
            );
        }
    }
}
