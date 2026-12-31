use crate::core::LockUnpoisoned;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::core::{AgentId, RealmId};

struct RateWindow {
    current: u64,
    prev: u64,
    bucket_start: Option<Instant>,
    full_window: Duration,
    half_window: Duration,
    suspension_fired: bool,
}

impl RateWindow {
    fn new(window: Duration) -> Self {
        Self {
            current: 0,
            prev: 0,
            bucket_start: None,
            full_window: window,
            half_window: window / 2,
            suspension_fired: false,
        }
    }

    fn record(&mut self, now: Instant) {
        self.maybe_rotate(now);
        self.current = self.current.saturating_add(1);
    }

    fn count(&self) -> u64 {
        self.current.saturating_add(self.prev)
    }

    fn maybe_rotate(&mut self, now: Instant) {
        let Some(start) = self.bucket_start else {
            self.bucket_start = Some(now);
            return;
        };
        let elapsed = now.duration_since(start);
        if elapsed >= self.full_window {
            self.prev = 0;
            self.current = 0;
            self.suspension_fired = false;
            self.bucket_start = Some(now);
        } else if elapsed >= self.half_window {
            self.prev = self.current;
            self.current = 0;
            self.bucket_start = Some(now);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allow,
    Deny { triggered_suspension: bool },
}

#[derive(Debug, Clone)]
pub struct AgentRateConfig {
    pub window: Duration,
    pub threshold: u64,
}

impl Default for AgentRateConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(60),
            threshold: 1_000,
        }
    }
}

impl AgentRateConfig {
    #[must_use]
    pub fn per_minute(threshold: u64) -> Self {
        Self {
            threshold,
            ..Self::default()
        }
    }
}

pub struct AgentRateMonitor {
    config: AgentRateConfig,
    // INVARIANT: guard released before method returns; no .await in scope.
    windows: Mutex<HashMap<String, RateWindow>>,
}

fn window_key(realm_id: &RealmId, agent_id: &AgentId) -> String {
    format!("{}:{}", realm_id.as_uuid(), agent_id.as_uuid())
}

impl AgentRateMonitor {
    pub fn new(config: AgentRateConfig) -> Self {
        Self {
            config,
            windows: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub fn disabled() -> Self {
        Self::new(AgentRateConfig {
            window: Duration::from_secs(60),
            threshold: u64::MAX,
        })
    }

    pub fn check_and_record(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        now: Instant,
    ) -> RateDecision {
        let key = window_key(realm_id, agent_id);

        let mut windows = self.windows.lock_unpoisoned();

        let window = windows
            .entry(key)
            .or_insert_with(|| RateWindow::new(self.config.window));

        window.record(now);

        if window.count() > self.config.threshold {
            let first_trip = !window.suspension_fired;
            window.suspension_fired = true;
            return RateDecision::Deny {
                triggered_suspension: first_trip,
            };
        }

        RateDecision::Allow
    }

    pub fn forget(&self, realm_id: &RealmId, agent_id: &AgentId) {
        let mut windows = self.windows.lock_unpoisoned();
        windows.remove(&window_key(realm_id, agent_id));
    }

    pub fn prune_idle(&self, now: Instant) {
        let cutoff_age = self.config.window.saturating_mul(2);
        let mut windows = self.windows.lock_unpoisoned();
        windows.retain(|_, w| {
            if let Some(start) = w.bucket_start {
                now.duration_since(start) < cutoff_age
            } else {
                false
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn realm() -> RealmId {
        RealmId::new(uuid::Uuid::new_v4())
    }

    fn agent() -> AgentId {
        AgentId::new(uuid::Uuid::new_v4())
    }

    #[test]
    fn rate_window_counts_requests() {
        let mut w = RateWindow::new(Duration::from_secs(60));
        let now = Instant::now();
        w.record(now);
        w.record(now);
        w.record(now);
        assert_eq!(w.count(), 3);
    }

    #[test]
    fn rate_window_rotates_on_half_period() {
        let window = Duration::from_millis(200);
        let mut w = RateWindow::new(window);
        let t0 = Instant::now();

        for _ in 0..5 {
            w.record(t0);
        }
        assert_eq!(w.count(), 5);

        let t1 = t0 + window / 2 + Duration::from_millis(5);
        w.record(t1);
        assert_eq!(w.count(), 6, "prev=5 + current=1");
    }

    #[test]
    fn rate_window_full_rotation_resets_count() {
        let window = Duration::from_millis(200);
        let mut w = RateWindow::new(window);
        let t0 = Instant::now();

        for _ in 0..100 {
            w.record(t0);
        }
        assert_eq!(w.count(), 100);

        let t1 = t0 + window + Duration::from_millis(10);
        w.record(t1);
        assert_eq!(w.count(), 1, "only the single new request should count");
    }

    #[test]
    fn rate_window_full_rotation_resets_suspension_flag() {
        let window = Duration::from_millis(200);
        let mut w = RateWindow::new(window);
        let t0 = Instant::now();

        for _ in 0..10 {
            w.record(t0);
        }
        w.suspension_fired = true;

        let t1 = t0 + window + Duration::from_millis(10);
        w.record(t1);
        assert!(!w.suspension_fired);
    }

    #[test]
    fn monitor_allows_within_threshold() {
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 10,
            window: Duration::from_secs(60),
        });
        let (rid, aid) = (realm(), agent());
        let now = Instant::now();
        for _ in 0..10 {
            assert_eq!(
                monitor.check_and_record(&rid, &aid, now),
                RateDecision::Allow
            );
        }
    }

    #[test]
    fn monitor_denies_after_threshold_exceeded() {
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 5,
            window: Duration::from_secs(60),
        });
        let (rid, aid) = (realm(), agent());
        let now = Instant::now();

        for _ in 0..5 {
            assert_eq!(
                monitor.check_and_record(&rid, &aid, now),
                RateDecision::Allow
            );
        }
        let decision = monitor.check_and_record(&rid, &aid, now);
        assert_eq!(
            decision,
            RateDecision::Deny {
                triggered_suspension: true
            }
        );
    }

    #[test]
    fn monitor_triggered_suspension_fires_exactly_once_per_window() {
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 3,
            window: Duration::from_secs(60),
        });
        let (rid, aid) = (realm(), agent());
        let now = Instant::now();

        for _ in 0..3 {
            let _ = monitor.check_and_record(&rid, &aid, now);
        }

        let first = monitor.check_and_record(&rid, &aid, now);
        assert_eq!(
            first,
            RateDecision::Deny {
                triggered_suspension: true
            }
        );

        let second = monitor.check_and_record(&rid, &aid, now);
        assert_eq!(
            second,
            RateDecision::Deny {
                triggered_suspension: false
            }
        );

        let third = monitor.check_and_record(&rid, &aid, now);
        assert_eq!(
            third,
            RateDecision::Deny {
                triggered_suspension: false
            }
        );
    }

    #[test]
    fn monitor_resets_after_full_window_elapses() {
        let window = Duration::from_millis(100);
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 3,
            window,
        });
        let (rid, aid) = (realm(), agent());
        let t0 = Instant::now();

        for _ in 0..4 {
            let _ = monitor.check_and_record(&rid, &aid, t0);
        }
        assert_eq!(
            monitor.check_and_record(&rid, &aid, t0),
            RateDecision::Deny {
                triggered_suspension: false
            }
        );

        let t1 = t0 + window + Duration::from_millis(10);
        assert_eq!(
            monitor.check_and_record(&rid, &aid, t1),
            RateDecision::Allow
        );
    }

    #[test]
    fn monitor_isolates_agents_per_realm_and_id() {
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 1,
            window: Duration::from_secs(60),
        });
        let r1 = realm();
        let r2 = realm();
        let a1 = agent();
        let a2 = agent();
        let now = Instant::now();

        assert_eq!(monitor.check_and_record(&r1, &a1, now), RateDecision::Allow);
        assert_eq!(monitor.check_and_record(&r1, &a2, now), RateDecision::Allow);
        assert_eq!(monitor.check_and_record(&r2, &a1, now), RateDecision::Allow);
        assert_eq!(monitor.check_and_record(&r2, &a2, now), RateDecision::Allow);

        let d = monitor.check_and_record(&r1, &a1, now);
        assert_eq!(
            d,
            RateDecision::Deny {
                triggered_suspension: true
            }
        );

        assert_eq!(
            monitor.check_and_record(&r2, &a2, now),
            RateDecision::Deny {
                triggered_suspension: true
            }
        );
    }

    #[test]
    fn monitor_disabled_always_allows() {
        let monitor = AgentRateMonitor::disabled();
        let (rid, aid) = (realm(), agent());
        let now = Instant::now();
        for _ in 0..10_000 {
            assert_eq!(
                monitor.check_and_record(&rid, &aid, now),
                RateDecision::Allow
            );
        }
    }

    #[test]
    fn monitor_saturation_does_not_overflow() {
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: u64::MAX - 1,
            window: Duration::from_secs(60),
        });
        let (rid, aid) = (realm(), agent());
        let now = Instant::now();

        {
            let mut windows = monitor
                .windows
                .lock()
                .expect("INVARIANT: Mutex not poisoned");
            let w = windows
                .entry(format!("{}:{}", rid.as_uuid(), aid.as_uuid()))
                .or_insert_with(|| RateWindow::new(Duration::from_secs(60)));
            w.current = u64::MAX / 2;
            w.prev = u64::MAX / 2 + 1;
        }

        let decision = monitor.check_and_record(&rid, &aid, now);
        assert!(matches!(decision, RateDecision::Deny { .. }));
    }

    #[test]
    fn monitor_different_agents_same_realm_do_not_cross_contaminate() {
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 5,
            window: Duration::from_secs(60),
        });
        let rid = realm();
        let agents: Vec<AgentId> = (0..10).map(|_| agent()).collect();
        let now = Instant::now();

        for a in &agents {
            for _ in 0..5 {
                assert_eq!(monitor.check_and_record(&rid, a, now), RateDecision::Allow);
            }
        }

        for a in &agents {
            let d = monitor.check_and_record(&rid, a, now);
            assert_eq!(
                d,
                RateDecision::Deny {
                    triggered_suspension: true
                }
            );
        }
    }

    #[test]
    fn prune_idle_removes_old_windows() {
        let window = Duration::from_millis(100);
        let monitor = AgentRateMonitor::new(AgentRateConfig {
            threshold: 1000,
            window,
        });
        let (rid, aid) = (realm(), agent());
        let t0 = Instant::now();

        let _ = monitor.check_and_record(&rid, &aid, t0);
        assert_eq!(
            monitor
                .windows
                .lock()
                .expect("INVARIANT: Mutex not poisoned")
                .len(),
            1
        );

        let t_prune = t0 + window.saturating_mul(2) + Duration::from_millis(10);
        monitor.prune_idle(t_prune);
        assert_eq!(
            monitor
                .windows
                .lock()
                .expect("INVARIANT: Mutex not poisoned")
                .len(),
            0,
            "idle window should be evicted"
        );
    }
}
