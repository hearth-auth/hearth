use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::core::{rate_limit_key, ExpiringMap, LimiterClock};

pub const DETECTOR_CAPACITY: usize = 65_536;

type WindowMap<K> = Mutex<ExpiringMap<K, DistinctWindow>>;

fn window_map<K: Eq + Hash>(window: Duration) -> WindowMap<K> {
    Mutex::new(ExpiringMap::new(
        DETECTOR_CAPACITY,
        window.max(Duration::from_secs(1)),
    ))
}

fn record_in<K: Eq + Hash, R>(
    map: &WindowMap<K>,
    key: K,
    item: u64,
    now: Instant,
    (window, threshold): (Duration, usize),
    judge: impl FnOnce(&DistinctWindow) -> R,
) -> R {
    map.lock().unwrap_or_else(PoisonError::into_inner).upsert(
        key,
        now,
        || DistinctWindow::new(window, threshold),
        |w| {
            w.record(item, now);
            (judge(w), w.expires_at(now))
        },
    )
}

struct DistinctWindow {
    current: HashSet<u64>,
    prev: HashSet<u64>,
    bucket_start: Option<Instant>,
    full_window: Duration,
    half_window: Duration,
    max_per_bucket: usize,
}

impl DistinctWindow {
    fn new(window: Duration, threshold: usize) -> Self {
        Self {
            current: HashSet::new(),
            prev: HashSet::new(),
            bucket_start: None,
            full_window: window,
            half_window: window / 2,
            max_per_bucket: threshold.saturating_mul(2).max(4),
        }
    }

    fn expires_at(&self, now: Instant) -> Instant {
        self.bucket_start.unwrap_or(now).plus(self.full_window)
    }

    fn record(&mut self, item_hash: u64, now: Instant) {
        self.maybe_rotate(now);
        if self.current.len() < self.max_per_bucket {
            self.current.insert(item_hash);
        }
    }

    fn count(&self) -> usize {
        self.current.len()
            + self
                .prev
                .iter()
                .filter(|h| !self.current.contains(h))
                .count()
    }

    fn exceeds_threshold(&self, threshold: usize) -> bool {
        let mut count = self.current.len();
        if count > threshold {
            return true;
        }
        for item in &self.prev {
            if !self.current.contains(item) {
                count += 1;
                if count > threshold {
                    return true;
                }
            }
        }
        false
    }

    fn maybe_rotate(&mut self, now: Instant) {
        let Some(start) = self.bucket_start else {
            self.bucket_start = Some(now);
            return;
        };
        let elapsed = now.duration_since(start);
        if elapsed >= self.full_window {
            self.prev.clear();
            self.current.clear();
            self.bucket_start = Some(now);
        } else if elapsed >= self.half_window {
            self.prev = std::mem::take(&mut self.current);
            self.bucket_start = Some(now);
        }
    }
}

fn hash_one<T: Hash>(item: &T) -> u64 {
    let mut h = DefaultHasher::new();
    item.hash(&mut h);
    h.finish()
}

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub window: Duration,

    pub username_per_ip_threshold: usize,

    pub ip_per_username_threshold: usize,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(300),
            username_per_ip_threshold: 20,
            ip_per_username_threshold: 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectorOutcome {
    Allow,

    Challenge {
        reason: &'static str,
        retry_after: Duration,
    },
}

pub struct DistributedAttackDetector {
    config: DetectorConfig,
    enabled: bool,
    username_per_ip: WindowMap<u64>,
    ip_per_username: WindowMap<u64>,
}

impl DistributedAttackDetector {
    #[must_use]
    pub fn new(config: DetectorConfig) -> Self {
        Self {
            username_per_ip: window_map(config.window),
            ip_per_username: window_map(config.window),
            enabled: true,
            config,
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::new(DetectorConfig {
                username_per_ip_threshold: usize::MAX,
                ip_per_username_threshold: usize::MAX,
                ..DetectorConfig::default()
            })
        }
    }

    #[must_use]
    pub fn window(&self) -> Duration {
        self.config.window
    }

    pub fn check(&self, peer_ip: IpAddr, username: &str) -> DetectorOutcome {
        self.check_with_time(peer_ip, username, Instant::now())
    }

    pub fn check_with_time(
        &self,
        peer_ip: IpAddr,
        username: &str,
        now: Instant,
    ) -> DetectorOutcome {
        if !self.enabled {
            return DetectorOutcome::Allow;
        }
        let ip_hash = hash_one(&rate_limit_key(peer_ip));
        let username_hash = hash_one(&username);
        let username_threshold = self.config.username_per_ip_threshold;
        let ip_threshold = self.config.ip_per_username_threshold;

        let judge = |w: &DistinctWindow, threshold: usize| {
            w.exceeds_threshold(threshold)
                .then(|| w.expires_at(now).saturating_duration_since(now))
        };
        let username_over = record_in(
            &self.username_per_ip,
            ip_hash,
            username_hash,
            now,
            (self.config.window, username_threshold),
            |w| judge(w, username_threshold),
        );

        if let Some(retry_after) = username_over {
            return DetectorOutcome::Challenge {
                reason: "distinct usernames per IP exceeded threshold",
                retry_after,
            };
        }

        let ip_over = record_in(
            &self.ip_per_username,
            username_hash,
            ip_hash,
            now,
            (self.config.window, ip_threshold),
            |w| judge(w, ip_threshold),
        );

        if let Some(retry_after) = ip_over {
            return DetectorOutcome::Challenge {
                reason: "distinct IPs per username exceeded threshold",
                retry_after,
            };
        }

        DetectorOutcome::Allow
    }
}

#[derive(Debug, Clone)]
pub struct VolumeShieldConfig {
    pub window: Duration,

    pub email_soft_cap: usize,

    pub email_hard_cap: usize,
}

impl Default for VolumeShieldConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(3_600),
            email_soft_cap: 1_000,
            email_hard_cap: 5_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeShieldOutcome {
    Allow,

    SoftCap,

    HardCap,
}

pub struct OutboundVolumeShield {
    config: VolumeShieldConfig,
    enabled: bool,
    email_per_realm: WindowMap<String>,
}

impl OutboundVolumeShield {
    #[must_use]
    pub fn new(config: VolumeShieldConfig) -> Self {
        Self {
            email_per_realm: window_map(config.window),
            enabled: true,
            config,
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::new(VolumeShieldConfig {
                email_soft_cap: usize::MAX,
                email_hard_cap: usize::MAX,
                ..VolumeShieldConfig::default()
            })
        }
    }

    #[must_use]
    pub fn window(&self) -> Duration {
        self.config.window
    }

    pub fn check_email(&self, realm_id: &str, recipient: &str) -> VolumeShieldOutcome {
        self.check_email_with_time(realm_id, recipient, Instant::now())
    }

    pub fn check_email_with_time(
        &self,
        realm_id: &str,
        recipient: &str,
        now: Instant,
    ) -> VolumeShieldOutcome {
        if !self.enabled {
            return VolumeShieldOutcome::Allow;
        }
        let recipient_hash = hash_one(&recipient);
        let soft = self.config.email_soft_cap;
        let hard = self.config.email_hard_cap;

        record_in(
            &self.email_per_realm,
            realm_id.to_owned(),
            recipient_hash,
            now,
            (self.config.window, hard),
            |window| {
                if window.exceeds_threshold(hard) {
                    VolumeShieldOutcome::HardCap
                } else if window.exceeds_threshold(soft) {
                    VolumeShieldOutcome::SoftCap
                } else {
                    VolumeShieldOutcome::Allow
                }
            },
        )
    }
}

#[derive(Debug, Clone)]
pub struct CrossRealmAggCapConfig {
    pub window: Duration,

    pub alert_threshold: usize,

    pub email_realm_soft_cap: usize,

    pub email_realm_hard_cap: usize,
}

impl Default for CrossRealmAggCapConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(3_600),
            alert_threshold: 3,
            email_realm_soft_cap: 5,
            email_realm_hard_cap: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossRealmOutcome {
    Allow,

    MultiRealmAlert { realm_count: usize },

    SoftCap { realm_count: usize },

    HardCap { realm_count: usize },
}

pub struct CrossRealmAggregationCap {
    config: CrossRealmAggCapConfig,
    enabled: bool,
    email_realm_windows: WindowMap<u64>,
}

impl CrossRealmAggregationCap {
    #[must_use]
    pub fn new(config: CrossRealmAggCapConfig) -> Self {
        Self {
            email_realm_windows: window_map(config.window),
            enabled: true,
            config,
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::new(CrossRealmAggCapConfig {
                alert_threshold: usize::MAX,
                email_realm_soft_cap: usize::MAX,
                email_realm_hard_cap: usize::MAX,
                ..CrossRealmAggCapConfig::default()
            })
        }
    }

    #[must_use]
    pub fn window(&self) -> Duration {
        self.config.window
    }

    pub fn check_email(&self, realm_id: &str, recipient: &str) -> CrossRealmOutcome {
        self.check_email_with_time(realm_id, recipient, Instant::now())
    }

    pub fn check_email_with_time(
        &self,
        realm_id: &str,
        recipient: &str,
        now: Instant,
    ) -> CrossRealmOutcome {
        if !self.enabled {
            return CrossRealmOutcome::Allow;
        }
        let recipient_hash = hash_one(&recipient);
        let realm_hash = hash_one(&realm_id);
        let soft = self.config.email_realm_soft_cap;
        let hard = self.config.email_realm_hard_cap;
        let alert = self.config.alert_threshold;

        record_in(
            &self.email_realm_windows,
            recipient_hash,
            realm_hash,
            now,
            (self.config.window, hard),
            |window| {
                let realm_count = window.count();
                if window.exceeds_threshold(hard) {
                    CrossRealmOutcome::HardCap { realm_count }
                } else if window.exceeds_threshold(soft) {
                    CrossRealmOutcome::SoftCap { realm_count }
                } else if window.exceeds_threshold(alert) {
                    CrossRealmOutcome::MultiRealmAlert { realm_count }
                } else {
                    CrossRealmOutcome::Allow
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
    }

    fn uname(n: u32) -> String {
        format!("u{n}@test.example")
    }

    #[test]
    fn distinct_window_counts_unique() {
        let w = Duration::from_secs(60);
        let mut win = DistinctWindow::new(w, 10);
        let now = Instant::now();
        win.record(1, now);
        win.record(2, now);
        win.record(2, now);
        win.record(3, now);
        assert!(!win.exceeds_threshold(3));
        win.record(4, now);
        assert!(win.exceeds_threshold(3));
    }

    #[test]
    fn distinct_window_rotates_on_half_period() {
        let w = Duration::from_millis(200);
        let mut win = DistinctWindow::new(w, 5);
        let t0 = Instant::now();

        for i in 0..6u64 {
            win.record(i, t0);
        }
        assert!(win.exceeds_threshold(5));

        let t_after = t0 + w + Duration::from_millis(10);
        win.record(100, t_after);
        let t_after2 = t_after + w / 2 + Duration::from_millis(10);
        win.record(200, t_after2);
        assert!(!win.exceeds_threshold(5));
    }

    #[test]
    fn detector_under_both_thresholds_allows() {
        let det = DistributedAttackDetector::new(DetectorConfig {
            username_per_ip_threshold: 10,
            ip_per_username_threshold: 10,
            ..DetectorConfig::default()
        });
        let now = Instant::now();
        for i in 0..10 {
            let out = det.check_with_time(ip(1), &uname(i), now);
            assert_eq!(out, DetectorOutcome::Allow);
        }
    }

    #[test]
    fn detector_over_username_threshold_challenges() {
        let det = DistributedAttackDetector::new(DetectorConfig {
            username_per_ip_threshold: 5,
            ip_per_username_threshold: 100,
            ..DetectorConfig::default()
        });
        let now = Instant::now();
        for i in 0..5 {
            let _ = det.check_with_time(ip(1), &uname(i), now);
        }
        let out = det.check_with_time(ip(1), &uname(5), now);
        assert!(matches!(out, DetectorOutcome::Challenge { .. }));
    }

    #[test]
    fn detector_over_ip_threshold_challenges() {
        let det = DistributedAttackDetector::new(DetectorConfig {
            username_per_ip_threshold: 100,
            ip_per_username_threshold: 3,
            ..DetectorConfig::default()
        });
        let now = Instant::now();
        for i in 0..3 {
            let _ = det.check_with_time(ip(i), "alice@example.com", now);
        }
        let out = det.check_with_time(ip(3), "alice@example.com", now);
        assert!(matches!(out, DetectorOutcome::Challenge { .. }));
    }

    #[test]
    fn detector_disabled_always_allows() {
        let det = DistributedAttackDetector::disabled();
        let now = Instant::now();
        for i in 0..1000 {
            let out = det.check_with_time(ip(1), &uname(i), now);
            assert_eq!(out, DetectorOutcome::Allow);
        }
    }

    #[test]
    fn shield_under_soft_cap_allows() {
        let shield = OutboundVolumeShield::new(VolumeShieldConfig {
            email_soft_cap: 10,
            email_hard_cap: 20,
            ..VolumeShieldConfig::default()
        });
        let now = Instant::now();
        for i in 0..10u32 {
            let out = shield.check_email_with_time("r", &format!("{i}@x.com"), now);
            assert_eq!(out, VolumeShieldOutcome::Allow);
        }
    }

    #[test]
    fn shield_soft_cap_triggers() {
        let shield = OutboundVolumeShield::new(VolumeShieldConfig {
            email_soft_cap: 3,
            email_hard_cap: 20,
            ..VolumeShieldConfig::default()
        });
        let now = Instant::now();
        for i in 0..3u32 {
            let _ = shield.check_email_with_time("r", &format!("{i}@x.com"), now);
        }
        let out = shield.check_email_with_time("r", "extra@x.com", now);
        assert_eq!(out, VolumeShieldOutcome::SoftCap);
    }

    #[test]
    fn shield_hard_cap_triggers() {
        let shield = OutboundVolumeShield::new(VolumeShieldConfig {
            email_soft_cap: 2,
            email_hard_cap: 4,
            ..VolumeShieldConfig::default()
        });
        let now = Instant::now();
        for i in 0..4u32 {
            let _ = shield.check_email_with_time("r", &format!("{i}@x.com"), now);
        }
        let out = shield.check_email_with_time("r", "extra@x.com", now);
        assert_eq!(out, VolumeShieldOutcome::HardCap);
    }

    #[test]
    fn shield_realm_isolation() {
        let shield = OutboundVolumeShield::new(VolumeShieldConfig {
            email_soft_cap: 2,
            email_hard_cap: 4,
            ..VolumeShieldConfig::default()
        });
        let now = Instant::now();
        for i in 0..4u32 {
            let _ = shield.check_email_with_time("realm_a", &format!("{i}@x.com"), now);
        }
        let out = shield.check_email_with_time("realm_b", "x@x.com", now);
        assert_eq!(
            out,
            VolumeShieldOutcome::Allow,
            "realm_b must be unaffected"
        );
    }

    #[test]
    fn shield_disabled_always_allows() {
        let shield = OutboundVolumeShield::disabled();
        let now = Instant::now();
        for i in 0..100_000u32 {
            let out = shield.check_email_with_time("r", &format!("{i}@x.com"), now);
            assert_eq!(out, VolumeShieldOutcome::Allow);
        }
    }

    fn realm(n: u32) -> String {
        format!("realm-{n}")
    }

    #[test]
    fn cross_realm_under_all_thresholds_allows() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 3,
            email_realm_soft_cap: 5,
            email_realm_hard_cap: 10,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for i in 0..3u32 {
            let out = cap.check_email_with_time(&realm(i), "x@example.com", now);
            assert_eq!(out, CrossRealmOutcome::Allow);
        }
    }

    #[test]
    fn cross_realm_alert_threshold_fires() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 3,
            email_realm_soft_cap: 10,
            email_realm_hard_cap: 20,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for i in 0..3u32 {
            let _ = cap.check_email_with_time(&realm(i), "x@example.com", now);
        }
        let out = cap.check_email_with_time(&realm(3), "x@example.com", now);
        assert!(
            matches!(out, CrossRealmOutcome::MultiRealmAlert { .. }),
            "expected MultiRealmAlert, got {out:?}"
        );
    }

    #[test]
    fn cross_realm_soft_cap_fires() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 2,
            email_realm_soft_cap: 4,
            email_realm_hard_cap: 10,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for i in 0..4u32 {
            let _ = cap.check_email_with_time(&realm(i), "x@example.com", now);
        }
        let out = cap.check_email_with_time(&realm(4), "x@example.com", now);
        assert!(
            matches!(out, CrossRealmOutcome::SoftCap { .. }),
            "expected SoftCap, got {out:?}"
        );
    }

    #[test]
    fn cross_realm_hard_cap_fires() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 2,
            email_realm_soft_cap: 3,
            email_realm_hard_cap: 5,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for i in 0..5u32 {
            let _ = cap.check_email_with_time(&realm(i), "x@example.com", now);
        }
        let out = cap.check_email_with_time(&realm(5), "x@example.com", now);
        assert!(
            matches!(out, CrossRealmOutcome::HardCap { .. }),
            "expected HardCap, got {out:?}"
        );
    }

    #[test]
    fn cross_realm_recipient_isolation() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 2,
            email_realm_soft_cap: 3,
            email_realm_hard_cap: 5,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for i in 0..5u32 {
            let _ = cap.check_email_with_time(&realm(i), "target@example.com", now);
        }
        let out = cap.check_email_with_time("realm-99", "innocent@example.com", now);
        assert_eq!(
            out,
            CrossRealmOutcome::Allow,
            "different recipient must be isolated"
        );
    }

    #[test]
    fn cross_realm_same_realm_not_double_counted() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 3,
            email_realm_soft_cap: 5,
            email_realm_hard_cap: 10,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for _ in 0..1_000 {
            let out = cap.check_email_with_time("single-realm", "x@example.com", now);
            assert_eq!(
                out,
                CrossRealmOutcome::Allow,
                "single realm high-volume must not trigger cross-realm cap"
            );
        }
    }

    #[test]
    fn cross_realm_disabled_always_allows() {
        let cap = CrossRealmAggregationCap::disabled();
        let now = Instant::now();
        for i in 0..1_000u32 {
            let out = cap.check_email_with_time(&realm(i), "x@example.com", now);
            assert_eq!(out, CrossRealmOutcome::Allow);
        }
    }

    #[test]
    fn cross_realm_realm_count_reported() {
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            alert_threshold: 2,
            email_realm_soft_cap: 10,
            email_realm_hard_cap: 20,
            ..CrossRealmAggCapConfig::default()
        });
        let now = Instant::now();
        for i in 0..2u32 {
            let _ = cap.check_email_with_time(&realm(i), "x@example.com", now);
        }
        let out = cap.check_email_with_time(&realm(2), "x@example.com", now);
        if let CrossRealmOutcome::MultiRealmAlert { realm_count } = out {
            assert!(
                realm_count >= 3,
                "realm_count must be >= 3, got {realm_count}"
            );
        } else {
            panic!("expected MultiRealmAlert, got {out:?}");
        }
    }

    #[test]
    fn disabled_detector_records_nothing() {
        let det = DistributedAttackDetector::disabled();
        let now = Instant::now();
        for i in 0..1_000u32 {
            let peer = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            assert_eq!(
                det.check_with_time(peer, &uname(i), now),
                DetectorOutcome::Allow
            );
        }
        assert_eq!(det.username_per_ip.lock().expect("lock").len(), 0);
        assert_eq!(det.ip_per_username.lock().expect("lock").len(), 0);
    }

    #[test]
    fn detector_windows_are_swept_after_they_close() {
        let window = Duration::from_secs(60);
        let det = DistributedAttackDetector::new(DetectorConfig {
            window,
            ..DetectorConfig::default()
        });
        let t0 = Instant::now();
        for i in 0..3_000u32 {
            let peer = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            let _ = det.check_with_time(peer, &uname(i), t0);
        }
        assert_eq!(det.username_per_ip.lock().expect("lock").len(), 3_000);
        let _ = det.check_with_time(ip(1), &uname(1), t0 + 3 * window);
        assert_eq!(det.username_per_ip.lock().expect("lock").len(), 1);
        assert_eq!(det.ip_per_username.lock().expect("lock").len(), 1);
    }

    #[test]
    fn detector_counts_an_ipv6_slash64_as_one_source() {
        let det = DistributedAttackDetector::new(DetectorConfig {
            username_per_ip_threshold: 3,
            ip_per_username_threshold: 100,
            ..DetectorConfig::default()
        });
        let now = Instant::now();
        for i in 1..=3u16 {
            let peer = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 5, 0, 0, 0, i));
            assert_eq!(
                det.check_with_time(peer, &uname(u32::from(i)), now),
                DetectorOutcome::Allow
            );
        }
        let peer = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 5, 0, 0, 0, 99));
        assert!(
            matches!(
                det.check_with_time(peer, &uname(4), now),
                DetectorOutcome::Challenge { .. }
            ),
            "a fourth username from the same /64 crosses the threshold"
        );
    }

    #[test]
    fn disabled_shield_and_cross_realm_cap_record_nothing() {
        let shield = OutboundVolumeShield::disabled();
        let cap = CrossRealmAggregationCap::disabled();
        let now = Instant::now();
        for i in 0..500u32 {
            let to = format!("r{i}@example.test");
            let _ = shield.check_email_with_time("realm", &to, now);
            let _ = cap.check_email_with_time("realm", &to, now);
        }
        assert_eq!(shield.email_per_realm.lock().expect("lock").len(), 0);
        assert_eq!(cap.email_realm_windows.lock().expect("lock").len(), 0);
    }

    #[test]
    fn cross_realm_windows_are_swept_after_they_close() {
        let window = Duration::from_secs(60);
        let cap = CrossRealmAggregationCap::new(CrossRealmAggCapConfig {
            window,
            ..CrossRealmAggCapConfig::default()
        });
        let t0 = Instant::now();
        for i in 0..3_000u32 {
            let _ = cap.check_email_with_time("realm", &format!("r{i}@example.test"), t0);
        }
        assert_eq!(cap.email_realm_windows.lock().expect("lock").len(), 3_000);
        let _ = cap.check_email_with_time("realm", "late@example.test", t0 + 3 * window);
        assert_eq!(cap.email_realm_windows.lock().expect("lock").len(), 1);
    }
}
