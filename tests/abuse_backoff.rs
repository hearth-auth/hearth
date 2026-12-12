use std::time::Duration;

use hearth::abuse::backoff::{AdaptiveBackoffStore, BackoffConfig, BackoffOutcome};

fn store_4level() -> AdaptiveBackoffStore {
    AdaptiveBackoffStore::with_config(BackoffConfig {
        durations: vec![
            Duration::from_secs(60),
            Duration::from_secs(300),
            Duration::from_secs(1_800),
            Duration::from_secs(86_400),
        ],
        offense_cooldown: Duration::from_secs(7 * 24 * 3600),
    })
}

#[test]
fn a12_disabled_store_always_allows() {
    let s = AdaptiveBackoffStore::disabled();
    for _ in 0..100 {
        assert_eq!(s.record_lockout("ip:1.2.3.4"), BackoffOutcome::Allow);
        assert_eq!(s.check("ip:1.2.3.4"), BackoffOutcome::Allow);
    }
}

#[test]
fn a12_first_lockout_is_level_one() {
    let s = store_4level();
    let outcome = s.record_lockout("ip:1.1.1.1");
    assert!(
        matches!(
            outcome,
            BackoffOutcome::Locked {
                offense_level: 1,
                ..
            }
        ),
        "first lockout must be offense level 1, got {outcome:?}"
    );
}

#[test]
fn a12_first_lockout_duration_is_one_minute() {
    use std::time::Instant;
    let s = store_4level();
    if let BackoffOutcome::Locked { until, .. } = s.record_lockout("ip:1.1.1.2") {
        let remaining = until.duration_since(Instant::now());
        assert!(
            remaining > Duration::from_secs(58) && remaining <= Duration::from_secs(60),
            "first lockout duration must be ~60 s, got {remaining:?}"
        );
    } else {
        panic!("expected Locked outcome");
    }
}

#[test]
fn a12_successive_lockouts_escalate_offense_level() {
    let s = store_4level();
    for expected_level in 1u32..=4 {
        match s.record_lockout("ip:escalate") {
            BackoffOutcome::Locked { offense_level, .. } => {
                assert_eq!(
                    offense_level, expected_level,
                    "lockout #{expected_level} must be at offense level {expected_level}"
                );
            }
            BackoffOutcome::Allow => panic!("expected Locked at level {expected_level}"),
        }
    }
}

#[test]
fn a12_beyond_max_level_saturates_at_last_duration() {
    use std::time::Instant;
    let s = store_4level();
    for _ in 0..6 {
        s.record_lockout("ip:sat");
    }
    if let BackoffOutcome::Locked { until, .. } = s.record_lockout("ip:sat") {
        let remaining = until.duration_since(Instant::now());
        assert!(
            remaining > Duration::from_secs(86_390),
            "saturated lockout must be ~24 h, got {remaining:?}"
        );
    } else {
        panic!("expected Locked");
    }
}

#[test]
fn a12_check_before_lockout_allows() {
    let s = store_4level();
    assert_eq!(s.check("ip:fresh"), BackoffOutcome::Allow);
}

#[test]
fn a12_check_after_lockout_returns_locked() {
    let s = store_4level();
    s.record_lockout("ip:locked");
    assert!(
        matches!(s.check("ip:locked"), BackoffOutcome::Locked { .. }),
        "check must reflect active lockout state"
    );
}

#[test]
fn a12_clear_removes_lockout() {
    let s = store_4level();
    s.record_lockout("u:alice");
    assert!(matches!(s.check("u:alice"), BackoffOutcome::Locked { .. }));
    s.clear("u:alice");
    assert_eq!(
        s.check("u:alice"),
        BackoffOutcome::Allow,
        "clear must remove lockout"
    );
}

#[test]
fn a12_clear_unknown_key_noop() {
    let s = store_4level();
    s.clear("does:not:exist");
    assert_eq!(s.check("does:not:exist"), BackoffOutcome::Allow);
}

#[test]
fn a12_peek_next_duration_fresh_key() {
    let s = store_4level();
    assert_eq!(s.peek_next_duration("new"), Duration::from_secs(60));
}

#[test]
fn a12_peek_next_duration_after_one_lockout() {
    let s = store_4level();
    s.record_lockout("k");
    assert_eq!(s.peek_next_duration("k"), Duration::from_secs(300));
}

#[test]
fn a12_key_isolation() {
    let s = store_4level();
    s.record_lockout("ip:a");
    assert!(matches!(s.check("ip:a"), BackoffOutcome::Locked { .. }));
    assert_eq!(
        s.check("ip:b"),
        BackoffOutcome::Allow,
        "lockout on ip:a must not affect ip:b"
    );
}

#[test]
fn a12_single_duration_always_same_lockout() {
    let s = AdaptiveBackoffStore::with_config(BackoffConfig {
        durations: vec![Duration::from_secs(3600)],
        offense_cooldown: Duration::from_secs(86_400),
    });
    use std::time::Instant;
    for _ in 0..5 {
        if let BackoffOutcome::Locked { until, .. } = s.record_lockout("ip:single") {
            let remaining = until.duration_since(Instant::now());
            assert!(
                remaining > Duration::from_secs(3590),
                "single-duration config must always produce ~1 h lockout, got {remaining:?}"
            );
        } else {
            panic!("expected Locked");
        }
    }
}

fn device_guard_from_yaml(yaml: &str) -> hearth::abuse::device_approval::DeviceApprovalGuard {
    let config = hearth::config::Config::from_yaml_str_unchecked(yaml).expect("config parses");
    hearth::abuse::runtime::build_device_approval_guard(&config.security)
}

fn device_lockout_length(
    guard: &hearth::abuse::device_approval::DeviceApprovalGuard,
    key: &str,
) -> Duration {
    use hearth::abuse::device_approval::DeviceApprovalDecision;
    for _ in 0..4 {
        assert_eq!(guard.record_failure(key), DeviceApprovalDecision::Allow);
    }
    let before = std::time::Instant::now();
    match guard.record_failure(key) {
        DeviceApprovalDecision::LockedOut { until, .. } => until.duration_since(before),
        other => panic!("the fifth wrong code must lock the key, got {other:?}"),
    }
}

#[test]
fn a12_configured_schedule_reaches_device_approval_guard() {
    let guard = device_guard_from_yaml("security:\n  adaptive_backoff:\n    durations: [\"2m\"]\n");
    let lockout = device_lockout_length(&guard, "realm:user");
    assert!(
        lockout >= Duration::from_secs(120) && lockout < Duration::from_secs(121),
        "the configured 2m step must govern the device lockout, got {lockout:?}"
    );
}

#[test]
fn a12_empty_schedule_keeps_flat_device_lockout() {
    let guard = device_guard_from_yaml("security:\n  adaptive_backoff:\n    durations: []\n");
    for offence in 1..=3 {
        let lockout = device_lockout_length(&guard, "realm:user");
        assert!(
            lockout >= Duration::from_secs(60) && lockout < Duration::from_secs(61),
            "offence {offence}: an empty schedule must keep a flat 1m lockout, got {lockout:?}"
        );
    }
}
