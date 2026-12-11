use crate::abuse::runtime::{AbuseGuards, OutboundVerdict};
use crate::audit::{AuditAction, AuditEngine, CreateAuditEvent};
use crate::core::RealmId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EmailFlow {
    PasswordReset,
    Verification,
    MagicLink,
    PasswordEmail,
}

impl EmailFlow {
    fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password_reset",
            Self::Verification => "verification",
            Self::MagicLink => "magic_link",
            Self::PasswordEmail => "password_email",
        }
    }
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
        crate::protocol::audit_log::record(
            audit,
            &CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "system".to_string(),
                action: AuditAction::AbuseDetected,
                resource_type: "email".to_string(),
                resource_id: flow.as_str().to_string(),
                metadata: Some(serde_json::json!({
                    "guard": guard,
                    "flow": flow.as_str(),
                    "sent": sent,
                })),
            },
        );
    }
    sent
}
