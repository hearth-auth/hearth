use hearth::abuse::detector::{
    CrossRealmAggCapConfig, CrossRealmAggregationCap, CrossRealmOutcome,
};
use std::time::{Duration, Instant};

fn realm(n: u32) -> String {
    format!("realm-{n:04}")
}

#[test]
fn a50_integration_under_thresholds_sends_allowed() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 5,
        email_realm_soft_cap: 10,
        email_realm_hard_cap: 20,
        ..CrossRealmAggCapConfig::default()
    });
    let now = Instant::now();
    for i in 0..4u32 {
        assert_eq!(
            cap.check_email_with_time(&realm(i), "user@example.com", now),
            CrossRealmOutcome::Allow,
            "realm {i} must be below alert threshold"
        );
    }
}

#[test]
fn a50_integration_alert_then_soft_then_hard_cap_escalation() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 2,
        email_realm_soft_cap: 4,
        email_realm_hard_cap: 6,
        ..CrossRealmAggCapConfig::default()
    });
    let now = Instant::now();
    let target = "victim@example.com";

    assert_eq!(
        cap.check_email_with_time(&realm(0), target, now),
        CrossRealmOutcome::Allow
    );
    assert_eq!(
        cap.check_email_with_time(&realm(1), target, now),
        CrossRealmOutcome::Allow
    );

    let out = cap.check_email_with_time(&realm(2), target, now);
    assert!(
        matches!(out, CrossRealmOutcome::MultiRealmAlert { .. }),
        "expected MultiRealmAlert at realm 3, got {out:?}"
    );

    let _ = cap.check_email_with_time(&realm(3), target, now);
    let out = cap.check_email_with_time(&realm(4), target, now);
    assert!(
        matches!(out, CrossRealmOutcome::SoftCap { .. }),
        "expected SoftCap at realm 5, got {out:?}"
    );

    let _ = cap.check_email_with_time(&realm(5), target, now);
    let out = cap.check_email_with_time(&realm(6), target, now);
    assert!(
        matches!(out, CrossRealmOutcome::HardCap { .. }),
        "expected HardCap at realm 7, got {out:?}"
    );
}

#[test]
fn a50_integration_distinct_targets_counted_independently() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 2,
        email_realm_soft_cap: 3,
        email_realm_hard_cap: 5,
        ..CrossRealmAggCapConfig::default()
    });
    let now = Instant::now();
    for i in 0..6u32 {
        let _ = cap.check_email_with_time(&realm(i), "user@example.com", now);
    }
    assert!(
        matches!(
            cap.check_email_with_time(&realm(6), "user@example.com", now),
            CrossRealmOutcome::HardCap { .. }
        ),
        "the exhausted target must be hard-capped"
    );
    let out = cap.check_email_with_time(&realm(0), "other@example.com", now);
    assert_eq!(
        out,
        CrossRealmOutcome::Allow,
        "one target's cap exhaustion must not bleed into another target's counter"
    );
}

#[test]
fn a50_integration_window_rotation_resets_cap() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 2,
        email_realm_soft_cap: 3,
        email_realm_hard_cap: 4,
        window: Duration::from_millis(200),
    });
    let t0 = Instant::now();
    let target = "user@example.com";

    for i in 0..4u32 {
        let _ = cap.check_email_with_time(&realm(i), target, t0);
    }
    assert!(matches!(
        cap.check_email_with_time(&realm(4), target, t0),
        CrossRealmOutcome::HardCap { .. }
    ));

    let t1 = t0 + Duration::from_millis(350);
    let _ = cap.check_email_with_time("probe", target, t1);
    let t2 = t1 + Duration::from_millis(120);
    let out = cap.check_email_with_time("fresh-realm", target, t2);
    assert!(
        !matches!(out, CrossRealmOutcome::HardCap { .. }),
        "hard cap must clear after window rotation, got {out:?}"
    );
}

#[test]
fn a50_adversarial_fifty_realm_bypass_blocked() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 3,
        email_realm_soft_cap: 5,
        email_realm_hard_cap: 10,
        ..CrossRealmAggCapConfig::default()
    });
    let now = Instant::now();
    let target = "victim@example.com";

    let mut last = CrossRealmOutcome::Allow;
    for i in 0..50u32 {
        last = cap.check_email_with_time(&realm(i), target, now);
    }
    assert!(
        matches!(last, CrossRealmOutcome::HardCap { .. }),
        "50-realm bypass must trigger HardCap, got {last:?}"
    );
}

#[test]
fn a50_adversarial_single_realm_high_volume_not_penalised() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 3,
        email_realm_soft_cap: 5,
        email_realm_hard_cap: 10,
        ..CrossRealmAggCapConfig::default()
    });
    let now = Instant::now();
    for _ in 0..50_000 {
        let out = cap.check_email_with_time("single-realm", "user@example.com", now);
        assert_eq!(
            out,
            CrossRealmOutcome::Allow,
            "single-realm high-volume must not trigger cross-realm cap"
        );
    }
}

#[test]
fn a50_adversarial_realm_count_in_hard_cap_is_plausible() {
    let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
        alert_threshold: 2,
        email_realm_soft_cap: 3,
        email_realm_hard_cap: 5,
        ..CrossRealmAggCapConfig::default()
    });
    let now = Instant::now();
    let target = "x@example.com";
    for i in 0..5u32 {
        let _ = cap.check_email_with_time(&realm(i), target, now);
    }
    let out = cap.check_email_with_time(&realm(5), target, now);
    if let CrossRealmOutcome::HardCap { realm_count } = out {
        assert!(
            realm_count >= 5,
            "realm_count in HardCap must be >= hard_cap (5), got {realm_count}"
        );
    } else {
        panic!("expected HardCap, got {out:?}");
    }
}
