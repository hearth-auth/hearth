use super::action_category;
use crate::audit::{AuditAction, AuditFailurePolicy};

const CATEGORIES: &[&str] = &[
    "Identity",
    "Session",
    "OAuth",
    "Security",
    "Organization",
    "System",
];

#[test]
fn category_returns_one_of_six_known_strings() {
    for action in AuditAction::all() {
        let cat = action_category(&action);
        assert!(
            CATEGORIES.contains(&cat),
            "action {action:?} mapped to unknown category {cat:?}",
        );
    }
}

#[test]
fn identity_actions_map_to_identity() {
    use AuditAction as A;
    for a in [
        A::UserCreated,
        A::UserUpdated,
        A::UserDeleted,
        A::CredentialSet,
        A::CredentialChanged,
        A::CredentialVerified,
        A::BulkUsersCreated,
        A::BulkUsersDisabled,
    ] {
        assert_eq!(action_category(&a), "Identity", "{a:?}");
    }
}

#[test]
fn session_actions_map_to_session() {
    use AuditAction as A;
    for a in [
        A::SessionCreated,
        A::SessionRevoked,
        A::SessionsRevoked,
        A::TokenIssued,
        A::TokenRefreshed,
        A::LoginFailed,
        A::LoginLocked,
        A::IpLoginLimitExceeded,
    ] {
        assert_eq!(action_category(&a), "Session", "{a:?}");
    }
}

#[test]
fn oauth_actions_map_to_oauth() {
    use AuditAction as A;
    for a in [
        A::ClientRegistered,
        A::ClientUpdated,
        A::ClientDeleted,
        A::AuthorizationCodeIssued,
        A::AuthorizationCodeExchanged,
        A::ConsentGranted,
        A::ConsentDenied,
        A::ConsentRevoked,
        A::ClientConsentGranted,
        A::ClientConsentRevoked,
        A::ConsentRequiredOnRefresh,
    ] {
        assert_eq!(action_category(&a), "OAuth", "{a:?}");
    }
}

#[test]
fn organization_actions_map_to_organization() {
    use AuditAction as A;
    for a in [
        A::OrgCreated,
        A::OrgUpdated,
        A::OrgDeleted,
        A::GroupCreated,
        A::GroupUpdated,
        A::GroupDeleted,
        A::GroupMemberAdded,
        A::GroupMemberRemoved,
        A::GroupMemberRoleChanged,
    ] {
        assert_eq!(action_category(&a), "Organization", "{a:?}");
    }
}

#[test]
fn security_actions_map_to_security() {
    use AuditAction as A;
    for a in [
        A::RoleAssigned,
        A::RoleRevoked,
        A::UserPermissionGranted,
        A::UserPermissionRevoked,
        A::TupleWritten,
        A::TupleDeleted,
        A::OrphanedReferenceSkipped,
        A::PasswordCompromisedRejected,
        A::BreachCheckUnavailable,
    ] {
        assert_eq!(action_category(&a), "Security", "{a:?}");
    }
}

#[test]
fn system_actions_map_to_system() {
    use AuditAction as A;
    for a in [
        A::RealmCreated,
        A::RealmUpdated,
        A::RealmDeleted,
        A::FederationLoginStarted,
        A::SamlLoginInitiated,
        A::ScimUserCreated,
        A::BackupCreated,
        A::BackupRestored,
        A::Cleanup,
    ] {
        assert_eq!(action_category(&a), "System", "{a:?}");
    }
}

#[test]
fn high_severity_mirrors_failure_policy_fail_operation() {
    use AuditAction as A;
    assert_eq!(
        A::UserDeleted.failure_policy(),
        AuditFailurePolicy::FailOperation,
    );
    assert_eq!(
        A::CredentialChanged.failure_policy(),
        AuditFailurePolicy::FailOperation,
    );
    assert_eq!(A::UserUpdated.failure_policy(), AuditFailurePolicy::LogOnly,);
    assert_eq!(
        A::SessionCreated.failure_policy(),
        AuditFailurePolicy::LogOnly,
    );
}

#[test]
fn escape_json_for_script_closes_script_tag_pattern() {
    let input = r#"{"key":"</script><script>alert(1)</script>"}"#;
    let output = super::escape_json_for_script(input);
    assert!(
        !output.contains("</script>"),
        "escaped output must not contain raw </script>"
    );
    assert!(
        output.contains(r"<\/script>"),
        "escaped output must contain <\\/script>"
    );
}

#[test]
fn escape_json_for_script_passthrough_for_safe_json() {
    let input = r#"{"realm":"test","enabled":true}"#;
    assert_eq!(super::escape_json_for_script(input), input);
}
