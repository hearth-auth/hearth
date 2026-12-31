use crate::core::LockUnpoisoned;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::core::{rate_limit_key, ExpiringMap, LimiterClock};

pub const CHALLENGE_CAPACITY: usize = 100_000;

const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeOutcome {
    Allow,
    ChallengeRequired,
}

#[derive(Debug, Clone)]
pub struct ChallengeConfig {
    pub threshold: Option<u32>,

    pub window_secs: u64,

    pub challenge_ttl_secs: u64,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            threshold: None,
            window_secs: 60,
            challenge_ttl_secs: 1_800,
        }
    }
}

#[derive(Debug)]
struct IpEntry {
    count: u32,
    window_start: Instant,
    challenge_until: Option<Instant>,
}

impl IpEntry {
    fn new(now: Instant) -> Self {
        Self {
            count: 0,
            window_start: now,
            challenge_until: None,
        }
    }

    fn expires_at(&self, window: Duration) -> Instant {
        let window_end = self.window_start.plus(window);
        self.challenge_until
            .map_or(window_end, |until| until.max(window_end))
    }
}

#[derive(Debug)]
pub struct IpChallengeStore {
    config: ChallengeConfig,
    entries: Mutex<ExpiringMap<IpAddr, IpEntry>>,
}

impl IpChallengeStore {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            config: ChallengeConfig::default(),
            entries: Mutex::new(ExpiringMap::new(CHALLENGE_CAPACITY, SWEEP_INTERVAL)),
        }
    }

    #[must_use]
    pub fn with_config(config: ChallengeConfig) -> Self {
        Self {
            config,
            entries: Mutex::new(ExpiringMap::new(CHALLENGE_CAPACITY, SWEEP_INTERVAL)),
        }
    }

    pub fn check(&self, ip: IpAddr) -> ChallengeOutcome {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> ChallengeOutcome {
        if self.remaining_at(ip, now).is_some() {
            ChallengeOutcome::ChallengeRequired
        } else {
            ChallengeOutcome::Allow
        }
    }

    pub fn challenge_remaining(&self, ip: IpAddr) -> Option<Duration> {
        self.remaining_at(ip, Instant::now())
    }

    fn remaining_at(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        self.config.threshold?;

        let map = self.entries.lock_unpoisoned();

        let until = map.get(&rate_limit_key(ip))?.challenge_until?;
        (now < until).then(|| until.duration_since(now))
    }

    #[must_use]
    pub fn window(&self) -> Duration {
        Duration::from_secs(self.config.window_secs)
    }

    pub fn record_failure(&self, ip: IpAddr) -> ChallengeOutcome {
        self.record_failure_at(ip, Instant::now())
    }

    fn record_failure_at(&self, ip: IpAddr, now: Instant) -> ChallengeOutcome {
        let Some(threshold) = self.config.threshold else {
            return ChallengeOutcome::Allow;
        };

        let window = Duration::from_secs(self.config.window_secs);
        let ttl = Duration::from_secs(self.config.challenge_ttl_secs);

        let mut map = self.entries.lock_unpoisoned();

        map.upsert(
            rate_limit_key(ip),
            now,
            || IpEntry::new(now),
            |entry| {
                if now.duration_since(entry.window_start) >= window {
                    entry.count = 0;
                    entry.window_start = now;
                }

                entry.count = entry.count.saturating_add(1);

                let outcome = if entry.count >= threshold {
                    entry.challenge_until = Some(now.plus(ttl));
                    ChallengeOutcome::ChallengeRequired
                } else {
                    ChallengeOutcome::Allow
                };
                (outcome, entry.expires_at(window))
            },
        )
    }

    pub fn clear(&self, ip: IpAddr) {
        let mut map = self.entries.lock_unpoisoned();

        map.remove(&rate_limit_key(ip));
    }
}

pub trait CaptchaProvider: Send + Sync {
    fn widget_html(&self) -> &str;

    fn verify(&self, token: &str, ip: IpAddr) -> bool;

    fn csp_origins(&self) -> &[&'static str] {
        &[]
    }
}

pub async fn verify_off_thread(
    provider: &std::sync::Arc<dyn CaptchaProvider>,
    token: String,
    ip: IpAddr,
) -> Option<bool> {
    let provider = std::sync::Arc::clone(provider);
    tokio::task::spawn_blocking(move || provider.verify(&token, ip))
        .await
        .ok()
}

pub struct NoopCaptchaProvider;

impl CaptchaProvider for NoopCaptchaProvider {
    fn widget_html(&self) -> &'static str {
        ""
    }

    fn verify(&self, _token: &str, _ip: IpAddr) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn ip(b: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, b))
    }

    fn store_with_threshold(n: u32) -> IpChallengeStore {
        IpChallengeStore::with_config(ChallengeConfig {
            threshold: Some(n),
            ..ChallengeConfig::default()
        })
    }

    #[test]
    fn disabled_store_check_always_allows() {
        let store = IpChallengeStore::disabled();
        assert_eq!(store.check(ip(1)), ChallengeOutcome::Allow);
    }

    #[test]
    fn disabled_store_record_failure_always_allows() {
        let store = IpChallengeStore::disabled();
        for _ in 0..1_000 {
            assert_eq!(
                store.record_failure(ip(1)),
                ChallengeOutcome::Allow,
                "disabled store must never return ChallengeRequired"
            );
        }
    }

    #[test]
    fn threshold_not_reached_allows() {
        let store = store_with_threshold(5);
        for i in 0..4 {
            assert_eq!(
                store.record_failure(ip(1)),
                ChallengeOutcome::Allow,
                "failure {i} of 4 must still allow"
            );
        }
    }

    #[test]
    fn threshold_reached_triggers_challenge() {
        let store = store_with_threshold(3);
        store.record_failure(ip(1));
        store.record_failure(ip(1));
        assert_eq!(
            store.record_failure(ip(1)),
            ChallengeOutcome::ChallengeRequired,
            "3rd failure must cross threshold"
        );
    }

    #[test]
    fn check_reflects_challenge_state() {
        let store = store_with_threshold(2);
        store.record_failure(ip(2));
        store.record_failure(ip(2));
        assert_eq!(
            store.check(ip(2)),
            ChallengeOutcome::ChallengeRequired,
            "check must reflect challenge state after threshold crossed"
        );
    }

    #[test]
    fn check_before_threshold_allows() {
        let store = store_with_threshold(5);
        store.record_failure(ip(3));
        assert_eq!(
            store.check(ip(3)),
            ChallengeOutcome::Allow,
            "check before threshold must allow"
        );
    }

    #[test]
    fn clear_resets_challenge_state() {
        let store = store_with_threshold(2);
        store.record_failure(ip(4));
        store.record_failure(ip(4));
        assert_eq!(store.check(ip(4)), ChallengeOutcome::ChallengeRequired);

        store.clear(ip(4));
        assert_eq!(
            store.check(ip(4)),
            ChallengeOutcome::Allow,
            "clear() must reset challenge state"
        );
    }

    #[test]
    fn clear_on_unknown_ip_is_noop() {
        let store = store_with_threshold(2);
        store.clear(ip(99));
        assert_eq!(store.check(ip(99)), ChallengeOutcome::Allow);
    }

    #[test]
    fn different_ips_are_independent() {
        let store = store_with_threshold(1);
        store.record_failure(ip(10));
        assert_eq!(
            store.check(ip(10)),
            ChallengeOutcome::ChallengeRequired,
            "ip(10) must be in challenge"
        );
        assert_eq!(
            store.check(ip(11)),
            ChallengeOutcome::Allow,
            "ip(11) must not be affected by ip(10) failures"
        );
    }

    #[test]
    fn noop_provider_widget_is_empty() {
        assert_eq!(NoopCaptchaProvider.widget_html(), "");
    }

    #[test]
    fn noop_provider_always_passes_verification() {
        let provider = NoopCaptchaProvider;
        assert!(provider.verify("any-token", ip(1)));
        assert!(provider.verify("", ip(1)));
        assert!(provider.verify("garbage-token-xyz", ip(1)));
    }

    #[test]
    fn threshold_one_triggers_on_first_failure() {
        let store = store_with_threshold(1);
        assert_eq!(
            store.record_failure(ip(20)),
            ChallengeOutcome::ChallengeRequired,
            "threshold=1: first failure must immediately trigger challenge"
        );
    }

    #[test]
    fn subsequent_failures_keep_ip_in_challenge() {
        let store = store_with_threshold(2);
        store.record_failure(ip(30));
        store.record_failure(ip(30));
        assert_eq!(
            store.record_failure(ip(30)),
            ChallengeOutcome::ChallengeRequired,
            "additional failures must keep IP in challenge state"
        );
        assert_eq!(store.check(ip(30)), ChallengeOutcome::ChallengeRequired);
    }

    #[test]
    fn a_failure_after_the_window_does_not_end_a_running_challenge() {
        let store = store_with_threshold(2);
        let t0 = Instant::now();
        store.record_failure_at(ip(31), t0);
        store.record_failure_at(ip(31), t0);

        let later = t0 + Duration::from_secs(61);
        store.record_failure_at(ip(31), later);
        assert_eq!(
            store.check_at(ip(31), later),
            ChallengeOutcome::ChallengeRequired,
            "only a solved CAPTCHA or challenge_ttl_secs ends the challenge"
        );
        assert_eq!(
            store.check_at(ip(31), t0 + Duration::from_secs(1_800)),
            ChallengeOutcome::Allow
        );
    }

    #[test]
    fn idle_entries_are_swept_but_challenge_state_is_kept() {
        let store = IpChallengeStore::with_config(ChallengeConfig {
            threshold: Some(3),
            window_secs: 60,
            challenge_ttl_secs: 1_800,
        });
        let t0 = Instant::now();
        for _ in 0..3 {
            store.record_failure_at(ip(1), t0);
        }
        for i in 0..3_000u32 {
            store.record_failure_at(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i)), t0);
        }
        let held = || store.entries.lock().expect("challenge lock").len();
        assert_eq!(held(), 3_001);

        let later = t0 + Duration::from_secs(120);
        store.record_failure_at(ip(2), later);
        assert_eq!(
            held(),
            2,
            "closed windows are dropped; the challenge is not"
        );
        assert_eq!(
            store.check_at(ip(1), later),
            ChallengeOutcome::ChallengeRequired
        );
    }

    #[test]
    fn entries_are_hard_capped() {
        let store = store_with_threshold(5);
        let t0 = Instant::now();
        for i in 0..u32::try_from(CHALLENGE_CAPACITY + 2_000).expect("fits") {
            store.record_failure_at(IpAddr::V4(Ipv4Addr::from(i)), t0);
        }
        assert!(store.entries.lock().expect("challenge lock").len() <= CHALLENGE_CAPACITY);
    }

    #[test]
    fn two_addresses_in_one_slash64_share_challenge_state() {
        let store = store_with_threshold(2);
        store.record_failure("2001:db8:9:9::1".parse().expect("ip"));
        assert_eq!(
            store.record_failure("2001:db8:9:9::2".parse().expect("ip")),
            ChallengeOutcome::ChallengeRequired,
            "the second failure from the same /64 crosses the threshold"
        );
        assert_eq!(
            store.check("2001:db8:9:9:ffff::".parse().expect("ip")),
            ChallengeOutcome::ChallengeRequired
        );
        assert_eq!(
            store.check("2001:db8:9:a::1".parse().expect("ip")),
            ChallengeOutcome::Allow,
            "another /64 is another client"
        );
    }
}
