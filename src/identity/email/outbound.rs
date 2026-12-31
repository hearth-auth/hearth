use crate::abuse::runtime::{AbuseGuards, OutboundVerdict};
use crate::audit::{AuditAction, AuditEngine, AuditMetadata, CreateAuditEvent};
use crate::core::RealmId;

pub struct OutboundCheck {
    pub guards: std::sync::Arc<AbuseGuards>,
    pub audit: std::sync::Arc<dyn AuditEngine>,
    pub realm_id: RealmId,
}

pub struct LinkEmail {
    pub recipient: String,
    pub url: String,
    pub branding: Option<super::EmailBranding>,
    pub stored: Option<super::LocalizedEmailTemplate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EmailFlow {
    PasswordReset,
    Verification,
    MagicLink,
    PasswordEmail,
    ProviderLink,
    AccountExists,
    EmailChange,
    Invitation,
}

impl EmailFlow {
    fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password_reset",
            Self::Verification => "verification",
            Self::MagicLink => "magic_link",
            Self::PasswordEmail => "password_email",
            Self::ProviderLink => "provider_link",
            Self::AccountExists => "account_exists",
            Self::EmailChange => "email_change",
            Self::Invitation => "invitation",
        }
    }
}

#[derive(serde::Serialize)]
struct OutboundGuardHit {
    guard: &'static str,
    flow: &'static str,
    sent: bool,
}

pub(crate) fn admit(
    guards: &AbuseGuards,
    audit: &dyn AuditEngine,
    realm_id: &RealmId,
    recipient: &str,
    flow: EmailFlow,
) -> bool {
    let realm_key = realm_id.as_uuid().to_string();
    let (guard, sent) = match guards.check_outbound_email(&realm_key, recipient) {
        OutboundVerdict::Allow => return true,
        OutboundVerdict::Warn { reason } => (reason, true),
        OutboundVerdict::Deny { reason } => (reason, false),
    };
    if sent {
        tracing::warn!(
            guard,
            flow = flow.as_str(),
            "outbound email cap flagged a send"
        );
    } else {
        tracing::warn!(
            guard,
            flow = flow.as_str(),
            "outbound email cap reached; email not sent"
        );
    }
    if guards.should_audit_outbound(&realm_key, guard) {
        crate::audit::record::record(
            audit,
            &CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "system".to_string(),
                action: AuditAction::AbuseDetected,
                resource_type: "email".to_string(),
                resource_id: flow.as_str().to_string(),
                metadata: Some(AuditMetadata::of(&OutboundGuardHit {
                    guard,
                    flow: flow.as_str(),
                    sent,
                })),
            },
        );
    }
    sent
}

#[cfg(test)]
mod tests {

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{LinkEmail, OutboundCheck};
    use crate::abuse::detector::VolumeShieldConfig;
    use crate::abuse::runtime::{AbuseGuards, AbuseGuardsConfig};
    use crate::audit::{AuditEngine, EmbeddedAuditEngine};
    use crate::core::{Clock, FakeClock, RealmId, Timestamp};
    use crate::identity::email::{
        EmailBranding, EmailError, EmailMessage, EmailSender, EmailService, SharedEmailSender,
    };
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    #[derive(Default)]
    struct Recorded(Mutex<Vec<EmailMessage>>);

    impl EmailSender for Recorded {
        fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
            self.0.lock().unwrap().push(message.clone());
            Ok(())
        }
    }

    struct Rig {
        _dir: tempfile::TempDir,
        sent: Arc<Recorded>,
        service: Arc<EmailService>,
        audit: Arc<dyn AuditEngine>,
    }

    fn rig() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(storage, clock)) as Arc<dyn AuditEngine>;
        let sent = Arc::new(Recorded::default());
        let sender: SharedEmailSender = Arc::clone(&sent) as SharedEmailSender;
        let service = Arc::new(
            EmailService::new(
                sender,
                "Hearth".to_string(),
                None,
                EmailBranding::default(),
                String::new(),
                None,
            )
            .unwrap(),
        );
        Rig {
            _dir: dir,
            sent,
            service,
            audit,
        }
    }

    fn check(rig: &Rig, guards: AbuseGuards) -> OutboundCheck {
        OutboundCheck {
            guards: Arc::new(guards),
            audit: Arc::clone(&rig.audit),
            realm_id: RealmId::new(uuid::Uuid::new_v4()),
        }
    }

    fn link(recipient: &str, url: &str) -> LinkEmail {
        LinkEmail {
            recipient: recipient.to_string(),
            url: url.to_string(),
            branding: None,
            stored: None,
        }
    }

    fn capped_at_one() -> AbuseGuards {
        AbuseGuards::new(AbuseGuardsConfig {
            volume_shield: Some(VolumeShieldConfig {
                window: Duration::from_secs(3_600),
                email_soft_cap: 1,
                email_hard_cap: 1,
            }),
            ..AbuseGuardsConfig::default()
        })
    }

    #[test]
    fn each_link_email_reaches_its_recipient_with_its_link() {
        let rig = rig();
        rig.service.send_magic_link_off_request_path(
            check(&rig, AbuseGuards::disabled()),
            || Some(link("magic@example.com", "https://h.test/magic")),
            Duration::from_secs(900),
        );
        rig.service.send_password_reset_off_request_path(
            check(&rig, AbuseGuards::disabled()),
            || Some(link("reset@example.com", "https://h.test/reset")),
            Duration::from_secs(1_800),
        );
        rig.service.send_verification_off_request_path(
            check(&rig, AbuseGuards::disabled()),
            link("verify@example.com", "https://h.test/verify"),
            || panic!("the mail was sent"),
        );

        let sent = rig.sent.0.lock().unwrap();
        let to: Vec<&str> = sent.iter().map(|m| m.to.as_str()).collect();
        assert_eq!(
            to,
            [
                "magic@example.com",
                "reset@example.com",
                "verify@example.com"
            ]
        );
        for (message, url) in sent.iter().zip(["magic", "reset", "verify"]) {
            assert!(
                message.text_body.contains(&format!("https://h.test/{url}")),
                "{url}: {}",
                message.text_body
            );
        }
        assert_ne!(sent[0].subject, sent[1].subject);
        assert_ne!(sent[1].subject, sent[2].subject);
    }

    #[test]
    fn an_email_past_the_outbound_cap_is_not_sent() {
        let rig = rig();
        let guarded = check(&rig, capped_at_one());
        let again = OutboundCheck {
            guards: Arc::clone(&guarded.guards),
            audit: Arc::clone(&guarded.audit),
            realm_id: guarded.realm_id.clone(),
        };
        rig.service.send_magic_link_off_request_path(
            guarded,
            || Some(link("a@example.com", "https://h.test/1")),
            Duration::from_secs(900),
        );
        rig.service.send_magic_link_off_request_path(
            again,
            || Some(link("b@example.com", "https://h.test/2")),
            Duration::from_secs(900),
        );

        let sent = rig.sent.0.lock().unwrap();
        assert_eq!(sent.len(), 1, "the second send is past the hard cap");
        assert_eq!(sent[0].to, "a@example.com");
    }

    #[tokio::test]
    async fn the_link_of_a_requested_mail_is_made_off_the_request_path() {
        let rig = rig();
        let (made_on, on) = std::sync::mpsc::channel();
        let make_link = || {
            let made_on = made_on.clone();
            move || {
                made_on.send(std::thread::current().id()).unwrap();
                None
            }
        };
        let valid_for = Duration::from_secs(900);
        let unchecked = || check(&rig, AbuseGuards::disabled());
        rig.service
            .send_magic_link_off_request_path(unchecked(), make_link(), valid_for);
        rig.service
            .send_password_reset_off_request_path(unchecked(), make_link(), valid_for);
        for _ in 0..2 {
            let made_on = on.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_ne!(made_on, std::thread::current().id());
        }
        assert!(rig.sent.0.lock().unwrap().is_empty());
    }
}
