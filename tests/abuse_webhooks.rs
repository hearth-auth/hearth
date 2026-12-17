use hearth::audit::{AuditAction, AuditFailurePolicy};

#[test]
fn a7_abuse_detected_as_str() {
    assert_eq!(AuditAction::AbuseDetected.as_str(), "abuse_detected");
}

#[test]
fn a7_abuse_detected_from_str() {
    let action: AuditAction = "abuse_detected".parse().expect("parse");
    assert_eq!(action, AuditAction::AbuseDetected);
}

#[test]
fn a7_abuse_detected_display_round_trip() {
    let original = AuditAction::AbuseDetected;
    let displayed = format!("{original}");
    let parsed: AuditAction = displayed.parse().expect("round-trip parse");
    assert_eq!(original, parsed);
}

#[test]
fn a7_abuse_detected_serde_round_trip() {
    let action = AuditAction::AbuseDetected;
    let json = serde_json::to_string(&action).expect("serialize");
    let deserialized: AuditAction = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(action, deserialized);
}

#[test]
fn a7_abuse_detected_failure_policy_log_only() {
    assert_eq!(
        AuditAction::AbuseDetected.failure_policy(),
        AuditFailurePolicy::LogOnly,
        "AbuseDetected must be LogOnly so an audit outage never blocks the request path"
    );
}

#[test]
fn a7_abuse_detected_in_all() {
    let all = AuditAction::all();
    assert!(
        all.contains(&AuditAction::AbuseDetected),
        "AuditAction::all() must include AbuseDetected for the audit-log filter UI"
    );
}

#[test]
fn a7_all_security_family_in_all() {
    let all = AuditAction::all();
    let security_actions = [
        AuditAction::LoginFailed,
        AuditAction::LoginLocked,
        AuditAction::IpLoginLimitExceeded,
        AuditAction::PasswordCompromisedRejected,
        AuditAction::AbuseDetected,
    ];
    for action in &security_actions {
        assert!(
            all.contains(action),
            "AuditAction::all() must include {action:?} (security family)"
        );
    }
}

#[test]
fn a7_unknown_wire_str_is_err() {
    let result: Result<AuditAction, _> = "security.abuse_detected".parse();
    assert!(
        result.is_err(),
        "dot-notation 'security.abuse_detected' must not parse — only 'abuse_detected' is valid"
    );
}

#[test]
fn all_actions_alphabetically_sorted() {
    let all = AuditAction::all();
    let keys: Vec<&str> = all.iter().map(hearth::audit::AuditAction::as_str).collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(
        keys, sorted,
        "AuditAction::all() must be sorted alphabetically by wire key"
    );
}

#[test]
fn a8_security_action_wire_keys() {
    let expected = [
        (AuditAction::LoginFailed, "login_failed"),
        (AuditAction::LoginLocked, "login_locked"),
        (AuditAction::IpLoginLimitExceeded, "ip_login_limit_exceeded"),
        (
            AuditAction::PasswordCompromisedRejected,
            "password_compromised_rejected",
        ),
        (AuditAction::AbuseDetected, "abuse_detected"),
    ];
    for (action, expected_str) in expected {
        assert_eq!(
            action.as_str(),
            expected_str,
            "Wire key mismatch — abuse dashboard queries would miss this action"
        );
    }
}
