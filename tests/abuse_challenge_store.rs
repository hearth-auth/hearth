use std::net::{IpAddr, Ipv4Addr};

use hearth::abuse::challenge::{
    CaptchaProvider, ChallengeConfig, ChallengeOutcome, IpChallengeStore, NoopCaptchaProvider,
};

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

fn store(threshold: u32) -> IpChallengeStore {
    IpChallengeStore::with_config(ChallengeConfig {
        threshold: Some(threshold),
        ..ChallengeConfig::default()
    })
}

#[test]
fn a16_disabled_store_always_allows() {
    let s = IpChallengeStore::disabled();
    for i in 0u8..=255 {
        assert_eq!(
            s.record_failure(ip(i)),
            ChallengeOutcome::Allow,
            "disabled store must allow failure from ip({})",
            i
        );
        assert_eq!(s.check(ip(i)), ChallengeOutcome::Allow);
    }
}

#[test]
fn a16_under_threshold_allows() {
    let s = store(5);
    for i in 0..4 {
        assert_eq!(
            s.record_failure(ip(1)),
            ChallengeOutcome::Allow,
            "failure {} of 4 must allow",
            i
        );
    }
    assert_eq!(
        s.check(ip(1)),
        ChallengeOutcome::Allow,
        "before threshold must still allow"
    );
}

#[test]
fn a16_threshold_triggers_challenge_on_crossing() {
    let s = store(3);
    s.record_failure(ip(2));
    s.record_failure(ip(2));
    let outcome = s.record_failure(ip(2));
    assert_eq!(
        outcome,
        ChallengeOutcome::ChallengeRequired,
        "3rd failure must return ChallengeRequired"
    );
}

#[test]
fn a16_check_reflects_challenge_state() {
    let s = store(2);
    s.record_failure(ip(3));
    s.record_failure(ip(3));
    assert_eq!(
        s.check(ip(3)),
        ChallengeOutcome::ChallengeRequired,
        "check() must reflect challenge state"
    );
}

#[test]
fn a16_clear_resets_challenge_state() {
    let s = store(2);
    s.record_failure(ip(4));
    s.record_failure(ip(4));
    assert_eq!(s.check(ip(4)), ChallengeOutcome::ChallengeRequired);
    s.clear(ip(4));
    assert_eq!(
        s.check(ip(4)),
        ChallengeOutcome::Allow,
        "after clear() IP must allow again"
    );
}

#[test]
fn a16_clear_unknown_ip_is_noop() {
    let s = store(5);
    s.clear(ip(200));
    assert_eq!(s.check(ip(200)), ChallengeOutcome::Allow);
}

#[test]
fn a16_ip_isolation() {
    let s = store(1);
    s.record_failure(ip(10));
    assert_eq!(s.check(ip(10)), ChallengeOutcome::ChallengeRequired);
    assert_eq!(
        s.check(ip(11)),
        ChallengeOutcome::Allow,
        "ip(11) must not be affected by ip(10) failures"
    );
}

#[test]
fn a16_noop_provider_empty_widget() {
    assert_eq!(NoopCaptchaProvider.widget_html(), "");
}

#[test]
fn a16_noop_provider_always_verifies() {
    let p = NoopCaptchaProvider;
    assert!(p.verify("", ip(1)));
    assert!(p.verify("any-token", ip(1)));
    assert!(p.verify("garbage-xyz-123", ip(2)));
}

#[test]
fn a16_adversarial_threshold_one_immediate_challenge() {
    let s = store(1);
    assert_eq!(
        s.record_failure(ip(20)),
        ChallengeOutcome::ChallengeRequired,
        "threshold=1: first failure must immediately challenge"
    );
    assert_eq!(s.check(ip(20)), ChallengeOutcome::ChallengeRequired);
}

#[test]
fn a16_adversarial_additional_failures_keep_challenge() {
    let s = store(2);
    s.record_failure(ip(30));
    s.record_failure(ip(30));
    s.record_failure(ip(30));
    assert_eq!(
        s.check(ip(30)),
        ChallengeOutcome::ChallengeRequired,
        "additional failures must keep IP in challenge state"
    );
}

#[test]
fn a16_adversarial_reenter_challenge_after_clear() {
    let s = store(2);
    s.record_failure(ip(40));
    s.record_failure(ip(40));
    s.clear(ip(40));
    s.record_failure(ip(40));
    assert_eq!(
        s.check(ip(40)),
        ChallengeOutcome::Allow,
        "one failure after clear must allow"
    );
    s.record_failure(ip(40));
    assert_eq!(
        s.check(ip(40)),
        ChallengeOutcome::ChallengeRequired,
        "threshold crossed again must re-enter challenge"
    );
}

#[test]
fn a16_adversarial_many_ips_independent() {
    let s = store(3);
    for i in (0u8..20).step_by(2) {
        s.record_failure(ip(i));
        s.record_failure(ip(i));
        s.record_failure(ip(i));
        assert_eq!(s.check(ip(i)), ChallengeOutcome::ChallengeRequired);
    }
    for i in (1u8..20).step_by(2) {
        assert_eq!(
            s.check(ip(i)),
            ChallengeOutcome::Allow,
            "ip({}) must not be in challenge",
            i
        );
    }
}

#[test]
fn a48_federation_state_mac_is_deterministic() {
    use hearth::identity::federation::compute_federation_state_mac;
    let secret = [42u8; 32];
    let token = "test-state-token";
    let mac1 = compute_federation_state_mac(&secret, token);
    let mac2 = compute_federation_state_mac(&secret, token);
    assert_eq!(mac1, mac2, "MAC must be deterministic");
    assert!(!mac1.is_empty(), "MAC must be non-empty");
}

#[test]
fn a48_federation_state_mac_roundtrip() {
    use hearth::identity::federation::{compute_federation_state_mac, verify_federation_state_mac};
    let secret = [7u8; 32];
    let token = "abc-state-123";
    let mac = compute_federation_state_mac(&secret, token);
    assert!(
        verify_federation_state_mac(&secret, token, &mac),
        "correct MAC must verify"
    );
}

#[test]
fn a48_federation_state_mac_rejects_wrong_mac() {
    use hearth::identity::federation::{compute_federation_state_mac, verify_federation_state_mac};
    let secret = [7u8; 32];
    let mac = compute_federation_state_mac(&secret, "token-a");
    assert!(
        !verify_federation_state_mac(&secret, "token-b", &mac),
        "wrong state token must fail"
    );
}

#[test]
fn a48_federation_state_mac_rejects_wrong_secret() {
    use hearth::identity::federation::{compute_federation_state_mac, verify_federation_state_mac};
    let token = "abc";
    let mac = compute_federation_state_mac(&[1u8; 32], token);
    assert!(
        !verify_federation_state_mac(&[2u8; 32], token, &mac),
        "wrong secret must fail"
    );
}

#[test]
fn a48_federation_state_mac_domain_separated() {
    use hearth::core::UserId;
    use hearth::identity::federation::{compute_confirm_ticket_mac, compute_federation_state_mac};
    let secret = [9u8; 32];
    let token = "shared-value";
    let user = UserId::generate();
    let state_mac = compute_federation_state_mac(&secret, token);
    let ticket_mac = compute_confirm_ticket_mac(&secret, &user, token);
    assert_ne!(
        state_mac, ticket_mac,
        "state MAC and ticket MAC must differ (domain separation)"
    );
}
