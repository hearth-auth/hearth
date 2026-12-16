use super::action_label;
use crate::audit::AuditAction;

#[test]
fn action_label_renders_title_case_phrases() {
    assert_eq!(action_label(&AuditAction::UserCreated), "User Created");
    assert_eq!(
        action_label(&AuditAction::ClientConsentRevoked),
        "Client Consent Revoked",
    );
    assert_eq!(
        action_label(&AuditAction::OrgDeleted),
        "Organization Deleted",
    );
    assert_eq!(
        action_label(&AuditAction::IpLoginLimitExceeded),
        "IP Login Limit Exceeded",
    );
}

#[test]
fn action_label_covers_every_variant_with_nonempty_label() {
    for action in AuditAction::all() {
        let label = action_label(&action);
        assert!(!label.is_empty(), "action {action:?} mapped to empty label");
        assert_ne!(
            label,
            action.as_str(),
            "action {action:?} fell through to raw snake_case",
        );
    }
}
