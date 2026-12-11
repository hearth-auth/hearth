use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::abuse::backoff::{AdaptiveBackoffStore, BackoffConfig, BackoffOutcome};
use crate::abuse::shaper::{RealmKey, RequestShaper, ShaperConfig, ShaperOutcome};
use crate::core::RealmId;

#[derive(Debug, Clone)]
pub struct DeviceApprovalConfig {
    pub max_attempts: Option<u32>,
    pub shaper: ShaperConfig,
    pub backoff: BackoffConfig,
}

impl Default for DeviceApprovalConfig {
    fn default() -> Self {
        Self {
            max_attempts: Some(5),
            shaper: ShaperConfig {
                ip_rps: Some(5),
                realm_rps: Some(50),
            },
            backoff: BackoffConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceApprovalDecision {
    Allow,
    RateLimited,
    LockedOut { until: Instant, offense_level: u32 },
}

const FAILURE_MEMORY: Duration = Duration::from_secs(24 * 60 * 60);

const PRUNE_FLOOR: usize = 1024;

#[derive(Debug, Clone, Copy)]
struct FailureCount {
    count: u32,
    last: Instant,
}

#[derive(Debug)]
struct FailureCounts {
    map: HashMap<String, FailureCount>,
    prune_at: usize,
}

#[derive(Debug)]
pub struct DeviceApprovalGuard {
    config: DeviceApprovalConfig,
    shaper: RequestShaper,
    backoff: AdaptiveBackoffStore,
    failures: Mutex<FailureCounts>,
}

impl DeviceApprovalGuard {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(DeviceApprovalConfig::default())
    }

    #[must_use]
    pub fn with_config(config: DeviceApprovalConfig) -> Self {
        Self {
            shaper: RequestShaper::with_config(config.shaper.clone()),
            backoff: AdaptiveBackoffStore::with_config(config.backoff.clone()),
            config,
            failures: Mutex::new(FailureCounts {
                map: HashMap::new(),
                prune_at: PRUNE_FLOOR,
            }),
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self::with_config(DeviceApprovalConfig {
            max_attempts: None,
            shaper: ShaperConfig {
                ip_rps: None,
                realm_rps: None,
            },
            backoff: BackoffConfig {
                durations: Vec::new(),
                ..BackoffConfig::default()
            },
        })
    }

    pub fn check(&self, key: &str, peer_ip: IpAddr, realm_id: &RealmId) -> DeviceApprovalDecision {
        if let BackoffOutcome::Locked {
            until,
            offense_level,
        } = self.backoff.check(key)
        {
            return DeviceApprovalDecision::LockedOut {
                until,
                offense_level,
            };
        }
        match self
            .shaper
            .check(peer_ip, Some(RealmKey::Id(realm_id.clone())))
        {
            ShaperOutcome::Allow => DeviceApprovalDecision::Allow,
            ShaperOutcome::IpLimited | ShaperOutcome::RealmLimited => {
                DeviceApprovalDecision::RateLimited
            }
        }
    }

    pub fn record_failure(&self, key: &str) -> DeviceApprovalDecision {
        self.record_failure_at(key, Instant::now())
    }

    fn record_failure_at(&self, key: &str, now: Instant) -> DeviceApprovalDecision {
        let Some(max) = self.config.max_attempts else {
            return DeviceApprovalDecision::Allow;
        };

        let tripped = {
            let mut guard = self
                .failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let counts = &mut *guard;
            if counts.map.len() >= counts.prune_at {
                counts
                    .map
                    .retain(|_, f| now.saturating_duration_since(f.last) < FAILURE_MEMORY);
                counts.prune_at = PRUNE_FLOOR.max(counts.map.len().saturating_mul(2));
            }
            let entry = counts.map.entry(key.to_owned()).or_insert(FailureCount {
                count: 0,
                last: now,
            });
            if now.saturating_duration_since(entry.last) >= FAILURE_MEMORY {
                entry.count = 0;
            }
            entry.count = entry.count.saturating_add(1);
            entry.last = now;
            let tripped = entry.count >= max;
            if tripped {
                counts.map.remove(key);
            }
            tripped
        };

        if tripped {
            if let BackoffOutcome::Locked {
                until,
                offense_level,
            } = self.backoff.record_lockout(key)
            {
                return DeviceApprovalDecision::LockedOut {
                    until,
                    offense_level,
                };
            }
        }
        DeviceApprovalDecision::Allow
    }

    pub fn record_success(&self, key: &str) {
        self.failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .remove(key);
    }

    #[must_use]
    pub fn retry_after_secs(until: Instant) -> u64 {
        until
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1))
            .as_secs()
    }
}

impl Default for DeviceApprovalGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn realm() -> RealmId {
        RealmId::new(uuid::Uuid::from_u128(0x5eed))
    }

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    #[test]
    fn a_wrong_code_count_is_forgotten_after_a_day() {
        let guard = attempt_only_guard(3);
        let t0 = Instant::now();
        guard.record_failure_at("realm:user", t0);
        guard.record_failure_at("realm:user", t0);

        assert_eq!(
            guard.record_failure_at("realm:user", t0 + FAILURE_MEMORY),
            DeviceApprovalDecision::Allow,
            "a day-old count must not count toward the ceiling"
        );
        assert_eq!(
            guard.record_failure_at("realm:user", t0 + FAILURE_MEMORY),
            DeviceApprovalDecision::Allow,
            "the count restarted from zero, so the ceiling is not reached yet"
        );
        assert!(matches!(
            guard.record_failure_at("realm:user", t0 + FAILURE_MEMORY),
            DeviceApprovalDecision::LockedOut { .. }
        ));
    }

    #[test]
    fn forgotten_counts_leave_the_map_once_it_is_large() {
        let guard = attempt_only_guard(5);
        let t0 = Instant::now();
        for i in 0..PRUNE_FLOOR {
            guard.record_failure_at(&format!("realm:user-{i}"), t0);
        }

        guard.record_failure_at("realm:latest", t0 + FAILURE_MEMORY);

        let counts = guard
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            counts.map.len(),
            1,
            "only the new count may stay: the {PRUNE_FLOOR} day-old counts are forgotten"
        );
    }

    fn attempt_only_guard(max_attempts: u32) -> DeviceApprovalGuard {
        DeviceApprovalGuard::with_config(DeviceApprovalConfig {
            max_attempts: Some(max_attempts),
            shaper: ShaperConfig {
                ip_rps: None,
                realm_rps: None,
            },
            backoff: BackoffConfig::default(),
        })
    }

    #[test]
    fn nth_wrong_code_locks_the_key() {
        let guard = attempt_only_guard(5);
        for i in 1..5 {
            assert_eq!(
                guard.check("realm:user", ip(), &realm()),
                DeviceApprovalDecision::Allow,
                "attempt {i} must still be allowed"
            );
            assert_eq!(
                guard.record_failure("realm:user"),
                DeviceApprovalDecision::Allow,
                "attempt {i} must not trip the ceiling"
            );
        }
        assert!(matches!(
            guard.record_failure("realm:user"),
            DeviceApprovalDecision::LockedOut { .. }
        ));
        assert!(matches!(
            guard.check("realm:user", ip(), &realm()),
            DeviceApprovalDecision::LockedOut { .. }
        ));
    }

    #[test]
    fn lockout_is_scoped_to_the_key() {
        let guard = attempt_only_guard(2);
        guard.record_failure("realm:alice");
        guard.record_failure("realm:alice");
        assert!(matches!(
            guard.check("realm:alice", ip(), &realm()),
            DeviceApprovalDecision::LockedOut { .. }
        ));
        assert_eq!(
            guard.check("realm:bob", ip(), &realm()),
            DeviceApprovalDecision::Allow,
            "one user's lockout must not lock everyone else out"
        );
    }

    #[test]
    fn success_resets_the_consecutive_counter() {
        let guard = attempt_only_guard(3);
        guard.record_failure("k");
        guard.record_failure("k");
        guard.record_success("k");
        assert_eq!(guard.record_failure("k"), DeviceApprovalDecision::Allow);
        assert_eq!(guard.record_failure("k"), DeviceApprovalDecision::Allow);
        assert_eq!(
            guard.check("k", ip(), &realm()),
            DeviceApprovalDecision::Allow
        );
    }

    #[test]
    fn repeat_offenders_escalate() {
        let guard = attempt_only_guard(1);
        let first = guard.record_failure("k");
        let DeviceApprovalDecision::LockedOut { offense_level, .. } = first else {
            panic!("expected lockout, got {first:?}");
        };
        assert_eq!(offense_level, 1);
        let second = guard.record_failure("k");
        let DeviceApprovalDecision::LockedOut { offense_level, .. } = second else {
            panic!("expected lockout, got {second:?}");
        };
        assert_eq!(offense_level, 2, "a second burst must escalate the lockout");
    }

    #[test]
    fn request_rate_is_shaped() {
        let guard = DeviceApprovalGuard::with_config(DeviceApprovalConfig {
            max_attempts: Some(1_000),
            shaper: ShaperConfig {
                ip_rps: Some(3),
                realm_rps: Some(1_000),
            },
            backoff: BackoffConfig::default(),
        });
        for _ in 0..3 {
            assert_eq!(
                guard.check("k", ip(), &realm()),
                DeviceApprovalDecision::Allow
            );
        }
        assert_eq!(
            guard.check("k", ip(), &realm()),
            DeviceApprovalDecision::RateLimited,
            "the 4th request in the same second must be shaped"
        );
    }

    #[test]
    fn disabled_guard_never_refuses() {
        let guard = DeviceApprovalGuard::disabled();
        for _ in 0..100 {
            assert_eq!(
                guard.check("k", ip(), &realm()),
                DeviceApprovalDecision::Allow
            );
            assert_eq!(guard.record_failure("k"), DeviceApprovalDecision::Allow);
        }
    }
}
