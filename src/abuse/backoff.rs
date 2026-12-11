use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct BackoffConfig {
    pub durations: Vec<Duration>,

    pub offense_cooldown: Duration,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            durations: vec![
                Duration::from_secs(60),
                Duration::from_secs(5 * 60),
                Duration::from_secs(30 * 60),
                Duration::from_secs(24 * 60 * 60),
            ],
            offense_cooldown: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackoffOutcome {
    Allow,
    Locked { until: Instant, offense_level: u32 },
}

#[derive(Debug)]
struct Entry {
    offense_count: u32,
    locked_until: Option<Instant>,
    last_lockout_end: Option<Instant>,
}

impl Entry {
    fn new() -> Self {
        Self {
            offense_count: 0,
            locked_until: None,
            last_lockout_end: None,
        }
    }

    fn should_reset_offenses(&self, now: Instant, cooldown: Duration) -> bool {
        match self.last_lockout_end {
            None => false,
            Some(end) => now >= end + cooldown,
        }
    }
}

const PRUNE_FLOOR: usize = 1024;

#[derive(Debug)]
struct Entries {
    map: HashMap<String, Entry>,
    prune_at: usize,
}

#[derive(Debug)]
pub struct AdaptiveBackoffStore {
    config: BackoffConfig,
    entries: Mutex<Entries>,
}

impl AdaptiveBackoffStore {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(BackoffConfig::default())
    }

    #[must_use]
    pub fn with_config(config: BackoffConfig) -> Self {
        Self {
            config,
            entries: Mutex::new(Entries {
                map: HashMap::new(),
                prune_at: PRUNE_FLOOR,
            }),
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self::with_config(BackoffConfig {
            durations: Vec::new(),
            offense_cooldown: Duration::from_secs(0),
        })
    }

    pub fn check(&self, key: &str) -> BackoffOutcome {
        if self.config.durations.is_empty() {
            return BackoffOutcome::Allow;
        }

        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(entry) = entries.map.get_mut(key) else {
            return BackoffOutcome::Allow;
        };

        if entry.should_reset_offenses(now, self.config.offense_cooldown) {
            entry.offense_count = 0;
            entry.locked_until = None;
            entry.last_lockout_end = None;
            return BackoffOutcome::Allow;
        }

        if let Some(until) = entry.locked_until {
            if now < until {
                return BackoffOutcome::Locked {
                    until,
                    offense_level: entry.offense_count,
                };
            }
            entry.locked_until = None;
        }

        BackoffOutcome::Allow
    }

    pub fn record_lockout(&self, key: &str) -> BackoffOutcome {
        self.record_lockout_at(key, Instant::now())
    }

    fn record_lockout_at(&self, key: &str, now: Instant) -> BackoffOutcome {
        if self.config.durations.is_empty() {
            return BackoffOutcome::Allow;
        }

        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entries = &mut *guard;
        if entries.map.len() >= entries.prune_at {
            let cooldown = self.config.offense_cooldown;
            entries.map.retain(|_, e| {
                e.last_lockout_end.is_some() && !e.should_reset_offenses(now, cooldown)
            });
            entries.prune_at = PRUNE_FLOOR.max(entries.map.len().saturating_mul(2));
        }

        let entry = entries.map.entry(key.to_owned()).or_insert_with(Entry::new);

        if entry.should_reset_offenses(now, self.config.offense_cooldown) {
            entry.offense_count = 0;
            entry.locked_until = None;
            entry.last_lockout_end = None;
        }

        entry.offense_count = entry.offense_count.saturating_add(1);

        let idx = (entry.offense_count as usize).saturating_sub(1);
        let idx = idx.min(self.config.durations.len() - 1);
        let duration = self.config.durations[idx];

        let until = now + duration;
        entry.locked_until = Some(until);
        entry.last_lockout_end = Some(until);

        BackoffOutcome::Locked {
            until,
            offense_level: entry.offense_count,
        }
    }

    pub fn peek_next_duration(&self, key: &str) -> Duration {
        if self.config.durations.is_empty() {
            return Duration::ZERO;
        }

        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let next_offense = entries
            .map
            .get(key)
            .map(|e| e.offense_count.saturating_add(1))
            .unwrap_or(1);

        let idx = (next_offense as usize).saturating_sub(1);
        let idx = idx.min(self.config.durations.len() - 1);
        self.config.durations[idx]
    }

    pub fn clear(&self, key: &str) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .remove(key);
    }
}

impl Default for AdaptiveBackoffStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> AdaptiveBackoffStore {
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
    fn disabled_store_check_always_allows() {
        let s = AdaptiveBackoffStore::disabled();
        assert_eq!(s.check("user:1"), BackoffOutcome::Allow);
    }

    #[test]
    fn disabled_store_record_lockout_is_noop() {
        let s = AdaptiveBackoffStore::disabled();
        assert_eq!(s.record_lockout("user:1"), BackoffOutcome::Allow);
        assert_eq!(s.check("user:1"), BackoffOutcome::Allow);
    }

    #[test]
    fn first_lockout_uses_first_duration() {
        let s = store();
        let outcome = s.record_lockout("ip:1.2.3.4");
        assert!(
            matches!(
                outcome,
                BackoffOutcome::Locked {
                    offense_level: 1,
                    ..
                }
            ),
            "first lockout should be offense level 1, got {outcome:?}"
        );
        if let BackoffOutcome::Locked { until, .. } = outcome {
            let remaining = until.duration_since(Instant::now());
            assert!(
                remaining <= Duration::from_secs(60) && remaining > Duration::from_secs(58),
                "first lockout duration should be ~60 s, got {remaining:?}"
            );
        }
    }

    #[test]
    fn second_lockout_escalates() {
        let s = store();
        s.record_lockout("ip:1.2.3.4");
        s.clear("ip:1.2.3.4");
        s.record_lockout("ip:1.2.3.4");
        let outcome = s.record_lockout("ip:1.2.3.4");
        if let BackoffOutcome::Locked { offense_level, .. } = outcome {
            assert!(
                offense_level >= 2,
                "offense level must escalate beyond 1, got {offense_level}"
            );
        } else {
            panic!("expected Locked, got Allow");
        }
    }

    #[test]
    fn fourth_lockout_saturates_at_last_duration() {
        let s = store();
        s.record_lockout("ip:x");
        s.record_lockout("ip:x");
        s.record_lockout("ip:x");
        let outcome = s.record_lockout("ip:x");
        if let BackoffOutcome::Locked {
            offense_level,
            until,
        } = outcome
        {
            assert_eq!(offense_level, 4);
            let remaining = until.duration_since(Instant::now());
            assert!(
                remaining > Duration::from_secs(86_390),
                "4th lockout must saturate at 24 h, got {remaining:?}"
            );
        } else {
            panic!("expected Locked");
        }
    }

    #[test]
    fn fifth_and_beyond_lockout_stays_at_last_duration() {
        let s = store();
        for _ in 0..6 {
            s.record_lockout("ip:y");
        }
        let outcome = s.record_lockout("ip:y");
        if let BackoffOutcome::Locked { until, .. } = outcome {
            let remaining = until.duration_since(Instant::now());
            assert!(
                remaining > Duration::from_secs(86_390),
                "beyond-max offense must stay at 24 h, got {remaining:?}"
            );
        }
    }

    #[test]
    fn check_after_lockout_returns_locked() {
        let s = store();
        s.record_lockout("u:alice");
        assert!(
            matches!(s.check("u:alice"), BackoffOutcome::Locked { .. }),
            "check must reflect active lockout"
        );
    }

    #[test]
    fn check_before_lockout_returns_allow() {
        let s = store();
        assert_eq!(s.check("u:unknown"), BackoffOutcome::Allow);
    }

    #[test]
    fn clear_removes_lockout() {
        let s = store();
        s.record_lockout("u:bob");
        s.clear("u:bob");
        assert_eq!(
            s.check("u:bob"),
            BackoffOutcome::Allow,
            "clear must remove lockout"
        );
    }

    #[test]
    fn clear_on_unknown_key_is_noop() {
        let s = store();
        s.clear("u:nonexistent");
        assert_eq!(s.check("u:nonexistent"), BackoffOutcome::Allow);
    }

    #[test]
    fn different_keys_are_independent() {
        let s = store();
        s.record_lockout("ip:a");
        assert!(matches!(s.check("ip:a"), BackoffOutcome::Locked { .. }));
        assert_eq!(
            s.check("ip:b"),
            BackoffOutcome::Allow,
            "lockout on ip:a must not affect ip:b"
        );
    }

    #[test]
    fn peek_next_duration_for_new_key_is_first_level() {
        let s = store();
        assert_eq!(s.peek_next_duration("new"), Duration::from_secs(60));
    }

    #[test]
    fn peek_next_duration_after_one_lockout_is_second_level() {
        let s = store();
        s.record_lockout("k");
        assert_eq!(s.peek_next_duration("k"), Duration::from_secs(300));
    }

    fn tracked_keys(s: &AdaptiveBackoffStore) -> usize {
        s.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .len()
    }

    #[test]
    fn reset_entries_leave_the_map_once_it_is_large() {
        let s = store();
        let t0 = Instant::now();
        for i in 0..PRUNE_FLOOR {
            s.record_lockout_at(&format!("ip:{i}"), t0);
        }
        let reset = t0 + Duration::from_secs(60) + s.config.offense_cooldown;

        s.record_lockout_at("ip:latest", reset);

        assert_eq!(
            tracked_keys(&s),
            1,
            "only the new lockout may stay: the {PRUNE_FLOOR} reset entries must leave the map"
        );
    }
}
