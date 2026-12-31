use crate::core::LockUnpoisoned;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::core::{rate_limit_key, ExpiringMap, LimiterClock, RealmId};

pub const SHAPER_IP_CAPACITY: usize = 100_000;

pub const SHAPER_REALM_CAPACITY: usize = 16_384;

const MAX_REALM_NAME_LEN: usize = 63;

const WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub struct RequestShaper {
    config: ShaperConfig,
    ip_windows: Mutex<ExpiringMap<IpAddr, SlidingWindow>>,
    realm_windows: Mutex<ExpiringMap<RealmKey, SlidingWindow>>,
}

#[derive(Debug, Clone)]
pub struct ShaperConfig {
    pub ip_rps: Option<u32>,
    pub realm_rps: Option<u32>,
}

impl ShaperConfig {
    #[must_use]
    pub fn from_operator(ip_rps: u32, realm_rps: u32) -> Self {
        Self {
            ip_rps: (ip_rps > 0).then_some(ip_rps),
            realm_rps: (realm_rps > 0).then_some(realm_rps),
        }
    }
}

impl Default for ShaperConfig {
    fn default() -> Self {
        Self {
            ip_rps: Some(100),
            realm_rps: Some(1_000),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RealmKey {
    Id(RealmId),
    Name(String),
}

impl RealmKey {
    #[must_use]
    pub fn from_id_header(value: &str) -> Option<Self> {
        value
            .trim()
            .parse::<uuid::Uuid>()
            .ok()
            .map(|id| Self::Id(RealmId::new(id)))
    }

    #[must_use]
    pub fn from_path_name(name: &str) -> Option<Self> {
        let well_formed = !name.is_empty()
            && name.len() <= MAX_REALM_NAME_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        well_formed.then(|| Self::Name(name.to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaperOutcome {
    Allow,
    IpLimited,
    RealmLimited,
}

#[derive(Debug, Default)]
struct SlidingWindow {
    admitted: VecDeque<Instant>,
}

impl SlidingWindow {
    fn admits(&mut self, limit: u32, now: Instant) -> (bool, Instant) {
        while self
            .admitted
            .front()
            .is_some_and(|first| now.duration_since(*first) >= WINDOW)
        {
            self.admitted.pop_front();
        }
        let admits = self.admitted.len() < usize::try_from(limit).unwrap_or(usize::MAX);
        if admits {
            self.admitted.push_back(now);
        }
        let last = self.admitted.back().copied().unwrap_or(now);
        (admits, last.plus(WINDOW))
    }
}

impl RequestShaper {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(ShaperConfig::default())
    }

    #[must_use]
    pub fn with_config(config: ShaperConfig) -> Self {
        Self {
            config,
            ip_windows: Mutex::new(ExpiringMap::new(SHAPER_IP_CAPACITY, WINDOW)),
            realm_windows: Mutex::new(ExpiringMap::new(SHAPER_REALM_CAPACITY, WINDOW)),
        }
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self::with_config(ShaperConfig {
            ip_rps: None,
            realm_rps: None,
        })
    }

    pub fn check(&self, peer_ip: IpAddr, realm: Option<RealmKey>) -> ShaperOutcome {
        self.check_at(peer_ip, realm, Instant::now())
    }

    fn check_at(&self, peer_ip: IpAddr, realm: Option<RealmKey>, now: Instant) -> ShaperOutcome {
        if let Some(ip_limit) = self.config.ip_rps {
            let admits = self.ip_windows.lock_unpoisoned().upsert(
                rate_limit_key(peer_ip),
                now,
                SlidingWindow::default,
                |w| w.admits(ip_limit, now),
            );
            if !admits {
                return ShaperOutcome::IpLimited;
            }
        }

        if let (Some(realm_limit), Some(realm)) = (self.config.realm_rps, realm) {
            let admits = self.realm_windows.lock_unpoisoned().upsert(
                realm,
                now,
                SlidingWindow::default,
                |w| w.admits(realm_limit, now),
            );
            if !admits {
                return ShaperOutcome::RealmLimited;
            }
        }

        ShaperOutcome::Allow
    }

    #[must_use]
    pub fn realm_bucket_count(&self) -> usize {
        self.realm_windows.lock_unpoisoned().len()
    }

    #[must_use]
    pub fn ip_bucket_count(&self) -> usize {
        self.ip_windows.lock_unpoisoned().len()
    }
}

impl Default for RequestShaper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn name(n: &str) -> RealmKey {
        RealmKey::from_path_name(n).expect("well-formed realm name")
    }

    #[test]
    fn allows_under_limit() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: Some(10),
            realm_rps: Some(100),
        });
        for _ in 0..10 {
            assert_eq!(
                shaper.check(loopback(), Some(name("realm1"))),
                ShaperOutcome::Allow
            );
        }
    }

    #[test]
    fn ip_rate_limit_triggers() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: Some(3),
            realm_rps: None,
        });
        for _ in 0..3 {
            assert_eq!(shaper.check(loopback(), None), ShaperOutcome::Allow);
        }
        assert_eq!(shaper.check(loopback(), None), ShaperOutcome::IpLimited);
    }

    #[test]
    fn realm_rate_limit_triggers() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: None,
            realm_rps: Some(2),
        });
        assert_eq!(
            shaper.check(loopback(), Some(name("r1"))),
            ShaperOutcome::Allow
        );
        assert_eq!(
            shaper.check(loopback(), Some(name("r1"))),
            ShaperOutcome::Allow
        );
        assert_eq!(
            shaper.check(loopback(), Some(name("r1"))),
            ShaperOutcome::RealmLimited
        );
        assert_eq!(
            shaper.check(loopback(), Some(name("r2"))),
            ShaperOutcome::Allow
        );
    }

    #[test]
    fn disabled_always_allows() {
        let shaper = RequestShaper::disabled();
        for _ in 0..10_000 {
            assert_eq!(
                shaper.check(loopback(), Some(name("any"))),
                ShaperOutcome::Allow
            );
        }
    }

    #[test]
    fn requests_naming_no_realm_share_no_realm_bucket() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: None,
            realm_rps: Some(1),
        });
        for octet in 1..=50u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, octet));
            assert_eq!(shaper.check(ip, None), ShaperOutcome::Allow);
        }
        assert_eq!(shaper.realm_bucket_count(), 0);
    }

    #[test]
    fn realm_keys_accept_only_what_can_name_a_realm() {
        assert!(RealmKey::from_id_header("11111111-1111-1111-1111-111111111111").is_some());
        assert!(RealmKey::from_id_header("not-a-uuid").is_none());
        assert!(RealmKey::from_id_header("").is_none());
        assert!(RealmKey::from_path_name("acme_prod-1").is_some());
        assert!(RealmKey::from_path_name("").is_none());
        assert!(RealmKey::from_path_name(&"a".repeat(64)).is_none());
        assert!(RealmKey::from_path_name("a%2Fb").is_none());
        assert!(RealmKey::from_path_name("caf\u{e9}").is_none());
    }

    #[test]
    fn operator_zero_disables_a_dimension_instead_of_shedding_everything() {
        let shaper = RequestShaper::with_config(ShaperConfig::from_operator(0, 0));
        for _ in 0..1_000 {
            assert_eq!(
                shaper.check(loopback(), Some(name("r"))),
                ShaperOutcome::Allow
            );
        }
        let cfg = ShaperConfig::from_operator(7, 9);
        assert_eq!((cfg.ip_rps, cfg.realm_rps), (Some(7), Some(9)));
    }

    #[test]
    fn a_burst_on_each_side_of_a_second_shares_one_limit() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: Some(10),
            realm_rps: None,
        });
        let start = Instant::now();
        let allowed_at = |millis| {
            let now = start + Duration::from_millis(millis);
            (0..20)
                .filter(|_| shaper.check_at(loopback(), None, now) == ShaperOutcome::Allow)
                .count()
        };
        assert_eq!(
            shaper.check_at(loopback(), None, start),
            ShaperOutcome::Allow
        );
        assert_eq!(allowed_at(900), 9);
        assert_eq!(allowed_at(1_100), 1);
        assert_eq!(allowed_at(1_899), 0);
        assert_eq!(allowed_at(1_900), 9);
    }

    #[test]
    fn idle_windows_are_swept_after_expiry() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: Some(1_000),
            realm_rps: Some(1_000),
        });
        let t0 = Instant::now();
        for i in 0..5_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            let realm = Some(name(&format!("realm-{i}")));
            assert_eq!(shaper.check_at(ip, realm, t0), ShaperOutcome::Allow);
        }
        assert_eq!(shaper.ip_bucket_count(), 5_000);
        assert_eq!(shaper.realm_bucket_count(), 5_000);

        let later = t0 + Duration::from_secs(3);
        assert_eq!(
            shaper.check_at(loopback(), Some(name("live")), later),
            ShaperOutcome::Allow
        );
        assert_eq!(
            shaper.ip_bucket_count(),
            1,
            "expired per-IP windows are swept"
        );
        assert_eq!(
            shaper.realm_bucket_count(),
            1,
            "expired realm windows are swept"
        );
    }

    #[test]
    fn realm_map_is_hard_capped_under_a_flood_of_distinct_realms() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: None,
            realm_rps: Some(1_000),
        });
        let t0 = Instant::now();
        for i in 0..(SHAPER_REALM_CAPACITY + 5_000) {
            let _ = shaper.check_at(loopback(), Some(name(&format!("r{i}"))), t0);
        }
        assert!(
            shaper.realm_bucket_count() <= SHAPER_REALM_CAPACITY,
            "{} realm buckets exceed the cap",
            shaper.realm_bucket_count()
        );
    }

    #[test]
    fn ipv6_addresses_in_one_slash64_share_the_per_ip_budget() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: Some(2),
            realm_rps: None,
        });
        let host = |last: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 0, 0, 0, last));
        assert_eq!(shaper.check(host(1), None), ShaperOutcome::Allow);
        assert_eq!(shaper.check(host(2), None), ShaperOutcome::Allow);
        assert_eq!(
            shaper.check(host(3), None),
            ShaperOutcome::IpLimited,
            "a third address in the same /64 is the same client"
        );
        let elsewhere = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 8, 0, 0, 0, 1));
        assert_eq!(shaper.check(elsewhere, None), ShaperOutcome::Allow);
    }

    #[test]
    fn a_v4_mapped_peer_shares_its_ipv4_budget() {
        let shaper = RequestShaper::with_config(ShaperConfig {
            ip_rps: Some(1),
            realm_rps: None,
        });
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 4).to_ipv6_mapped());
        assert_eq!(shaper.check(v4, None), ShaperOutcome::Allow);
        assert_eq!(shaper.check(mapped, None), ShaperOutcome::IpLimited);
    }
}
