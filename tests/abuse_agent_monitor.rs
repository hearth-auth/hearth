#[tokio::test]
async fn agent_rate_limit_triggers_auto_suspend() {
    use hearth::abuse::agent_monitor::{AgentRateConfig, AgentRateMonitor, RateDecision};
    use std::time::{Duration, Instant};

    let monitor = AgentRateMonitor::new(AgentRateConfig {
        threshold: 3,
        window: Duration::from_secs(60),
    });

    let realm_id = hearth::core::RealmId::new(uuid::Uuid::new_v4());
    let agent_id = hearth::core::AgentId::new(uuid::Uuid::new_v4());
    let now = Instant::now();

    for _ in 0..3 {
        assert_eq!(
            monitor.check_and_record(&realm_id, &agent_id, now),
            RateDecision::Allow
        );
    }

    let first_deny = monitor.check_and_record(&realm_id, &agent_id, now);
    assert_eq!(
        first_deny,
        RateDecision::Deny {
            triggered_suspension: true
        },
        "first crossing must set triggered_suspension=true"
    );

    for _ in 0..5 {
        let d = monitor.check_and_record(&realm_id, &agent_id, now);
        assert_eq!(
            d,
            RateDecision::Deny {
                triggered_suspension: false
            },
            "subsequent denies must have triggered_suspension=false"
        );
    }
}

#[tokio::test]
async fn agent_rate_isolation_between_agents() {
    use hearth::abuse::agent_monitor::{AgentRateConfig, AgentRateMonitor, RateDecision};
    use std::time::{Duration, Instant};

    let monitor = AgentRateMonitor::new(AgentRateConfig {
        threshold: 2,
        window: Duration::from_secs(60),
    });

    let realm_id = hearth::core::RealmId::new(uuid::Uuid::new_v4());
    let agent_a = hearth::core::AgentId::new(uuid::Uuid::new_v4());
    let agent_b = hearth::core::AgentId::new(uuid::Uuid::new_v4());
    let now = Instant::now();

    for _ in 0..2 {
        let _ = monitor.check_and_record(&realm_id, &agent_a, now);
    }
    assert!(matches!(
        monitor.check_and_record(&realm_id, &agent_a, now),
        RateDecision::Deny { .. }
    ));

    assert_eq!(
        monitor.check_and_record(&realm_id, &agent_b, now),
        RateDecision::Allow,
        "agent_b must not be affected by agent_a's rate limit"
    );
}

#[tokio::test]
async fn agent_rate_window_resets_after_full_window() {
    use hearth::abuse::agent_monitor::{AgentRateConfig, AgentRateMonitor, RateDecision};
    use std::time::{Duration, Instant};

    let window = Duration::from_millis(50);
    let monitor = AgentRateMonitor::new(AgentRateConfig {
        threshold: 2,
        window,
    });

    let realm_id = hearth::core::RealmId::new(uuid::Uuid::new_v4());
    let agent_id = hearth::core::AgentId::new(uuid::Uuid::new_v4());
    let t0 = Instant::now();

    for _ in 0..3 {
        let _ = monitor.check_and_record(&realm_id, &agent_id, t0);
    }
    assert!(matches!(
        monitor.check_and_record(&realm_id, &agent_id, t0),
        RateDecision::Deny {
            triggered_suspension: false
        }
    ));

    let t1 = t0 + window + Duration::from_millis(10);
    assert_eq!(
        monitor.check_and_record(&realm_id, &agent_id, t1),
        RateDecision::Allow,
        "first request in new window should be allowed"
    );
}
