use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

#[must_use]
pub fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        v4 @ IpAddr::V4(_) => v4,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

#[must_use]
pub fn rate_limit_key_str(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(addr) => rate_limit_key(addr).to_string(),
        Err(_) => ip.to_owned(),
    }
}

pub trait LimiterClock: Copy + Ord {
    #[must_use]
    fn plus(self, by: Duration) -> Self;
}

impl LimiterClock for Instant {
    fn plus(self, by: Duration) -> Self {
        self.checked_add(by).unwrap_or(self)
    }
}

impl LimiterClock for i64 {
    fn plus(self, by: Duration) -> Self {
        self.saturating_add(i64::try_from(by.as_micros()).unwrap_or(i64::MAX))
    }
}

pub const SWEEP_FLOOR: usize = 1_024;

struct Slot<V, T> {
    value: V,
    expires_at: T,
}

pub struct ExpiringMap<K, V, T = Instant> {
    entries: HashMap<K, Slot<V, T>>,
    capacity: usize,
    sweep_interval: Duration,
    next_sweep: Option<T>,
    sweep_at_len: usize,
}

impl<K, V, T> fmt::Debug for ExpiringMap<K, V, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpiringMap")
            .field("len", &self.entries.len())
            .field("capacity", &self.capacity)
            .field("sweep_interval", &self.sweep_interval)
            .finish_non_exhaustive()
    }
}

impl<K: Eq + Hash, V, T: LimiterClock> ExpiringMap<K, V, T> {
    #[must_use]
    pub fn new(capacity: usize, sweep_interval: Duration) -> Self {
        let capacity = capacity.max(1);
        Self {
            entries: HashMap::new(),
            capacity,
            sweep_interval,
            next_sweep: None,
            sweep_at_len: SWEEP_FLOOR.min(capacity),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.get(key).map(|slot| &slot.value)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.get_mut(key).map(|slot| &mut slot.value)
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.remove(key).map(|slot| slot.value)
    }

    pub fn upsert<R>(
        &mut self,
        key: K,
        now: T,
        init: impl FnOnce() -> V,
        update: impl FnOnce(&mut V) -> (R, T),
    ) -> R {
        match self.next_sweep {
            Some(due) if now < due => {}
            _ => {
                self.sweep(now);
            }
        }
        if !self.entries.contains_key(&key) {
            self.make_room(now);
        }
        let slot = self.entries.entry(key).or_insert_with(|| Slot {
            value: init(),
            expires_at: now,
        });
        let (result, expires_at) = update(&mut slot.value);
        slot.expires_at = expires_at;
        result
    }

    pub fn sweep(&mut self, now: T) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, slot| slot.expires_at >= now);
        let after = self.entries.len();
        self.next_sweep = Some(now.plus(self.sweep_interval));
        self.sweep_at_len = after.saturating_mul(2).max(SWEEP_FLOOR).min(self.capacity);
        before - after
    }

    fn make_room(&mut self, now: T) {
        if self.entries.len() < self.sweep_at_len {
            return;
        }
        self.sweep(now);
        if self.entries.len() >= self.capacity {
            self.evict_soonest((self.capacity / 8).max(1));
        }
    }

    fn evict_soonest(&mut self, count: usize) {
        let len = self.entries.len();
        if count >= len {
            self.entries.clear();
            return;
        }
        let mut expiries: Vec<T> = self.entries.values().map(|slot| slot.expires_at).collect();
        let (_, &mut cutoff, _) = expiries.select_nth_unstable(count - 1);
        let strictly_before = expiries[..count].iter().filter(|&&e| e < cutoff).count();
        let mut ties_to_evict = count - strictly_before;
        self.entries.retain(|_, slot| {
            if slot.expires_at < cutoff {
                false
            } else if slot.expires_at == cutoff && ties_to_evict > 0 {
                ties_to_evict -= 1;
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: i64 = 1_000_000;

    fn map(capacity: usize, sweep_secs: u64) -> ExpiringMap<u32, u32, i64> {
        ExpiringMap::new(capacity, Duration::from_secs(sweep_secs))
    }

    fn put(m: &mut ExpiringMap<u32, u32, i64>, key: u32, now: i64, expires_at: i64) {
        m.upsert(
            key,
            now,
            || 0,
            |v| {
                *v += 1;
                ((), expires_at)
            },
        );
    }

    #[test]
    fn ipv4_is_its_own_rate_limit_key() {
        let ip: IpAddr = "203.0.113.9".parse().expect("ip literal");
        assert_eq!(rate_limit_key(ip), ip);
    }

    #[test]
    fn two_ipv6_addresses_in_one_slash64_share_a_key() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("ip literal");
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff"
            .parse()
            .expect("ip literal");
        let expected: IpAddr = "2001:db8:1:2::".parse().expect("ip literal");
        assert_eq!(rate_limit_key(a), expected);
        assert_eq!(rate_limit_key(b), expected);
    }

    #[test]
    fn ipv6_addresses_in_different_slash64s_do_not_share_a_key() {
        let a: IpAddr = "2001:db8:1:2::1".parse().expect("ip literal");
        let b: IpAddr = "2001:db8:1:3::1".parse().expect("ip literal");
        assert_ne!(rate_limit_key(a), rate_limit_key(b));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_keyed_as_its_ipv4_address() {
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().expect("ip literal");
        let v4: IpAddr = "203.0.113.9".parse().expect("ip literal");
        assert_eq!(rate_limit_key(mapped), v4);
    }

    #[test]
    fn string_keys_map_addresses_and_keep_everything_else() {
        assert_eq!(rate_limit_key_str("2001:db8::1"), "2001:db8::");
        assert_eq!(rate_limit_key_str("2001:db8::2"), "2001:db8::");
        assert_eq!(rate_limit_key_str("203.0.113.9"), "203.0.113.9");
        assert_eq!(rate_limit_key_str("not-an-ip"), "not-an-ip");
    }

    #[test]
    fn debug_output_shows_the_size_but_never_a_key() {
        let mut m = map(10, 10);
        put(&mut m, 4_242_424, 0, SEC);
        let shown = format!("{m:?}");
        assert!(shown.contains("len: 1"), "got: {shown}");
        assert!(!shown.contains("4242424"), "a key leaked: {shown}");
    }

    #[test]
    fn periodic_sweep_drops_expired_entries() {
        let mut m = map(10_000, 10);
        for k in 0..500 {
            put(&mut m, k, 0, SEC);
        }
        assert_eq!(m.len(), 500);
        put(&mut m, 9_999, 11 * SEC, 12 * SEC);
        assert_eq!(m.len(), 1, "only the entry written after expiry is live");
    }

    #[test]
    fn crossing_the_sweep_threshold_drops_expired_entries_early() {
        let mut m = map(1_000_000, 3_600);
        let floor = u32::try_from(SWEEP_FLOOR).expect("floor fits u32");
        for k in 0..floor {
            put(&mut m, k, 0, SEC);
        }
        for k in floor..2 * floor {
            put(&mut m, k, 2 * SEC, 3 * SEC);
        }
        assert_eq!(
            m.len(),
            SWEEP_FLOOR,
            "the first batch expired at 1 s and must be gone by the second"
        );
    }

    #[test]
    fn hard_cap_holds_when_every_entry_is_live() {
        let mut m = map(100, 3_600);
        for k in 0..10_000 {
            put(&mut m, k, 0, 1_000 * SEC);
            assert!(m.len() <= 100, "len {} exceeds the cap at key {k}", m.len());
        }
    }

    #[test]
    fn cap_eviction_takes_the_soonest_expiring_entries() {
        let mut m = map(8, 3_600);
        for k in 0..8 {
            let expiry = if k == 3 {
                1_000 * SEC
            } else {
                100 * SEC + i64::from(k)
            };
            put(&mut m, k, 0, expiry);
        }
        put(&mut m, 8, 0, 200 * SEC);
        assert_eq!(m.len(), 8);
        assert!(m.get(&0).is_none(), "key 0 expires soonest and is evicted");
        assert!(m.get(&3).is_some(), "the long-lived entry survives");
        for k in 9..20 {
            put(&mut m, k, 0, 200 * SEC);
        }
        assert!(
            m.get(&3).is_some(),
            "the long-lived entry outlives the churn"
        );
    }

    #[test]
    fn sweep_keeps_entries_that_have_not_expired() {
        let mut m = map(100, 3_600);
        put(&mut m, 1, 0, SEC);
        put(&mut m, 2, 0, 5 * SEC);
        assert_eq!(m.sweep(SEC), 0, "an entry expiring at `now` is kept");
        assert_eq!(m.sweep(SEC + 1), 1);
        assert!(m.get(&1).is_none());
        assert_eq!(m.get(&2), Some(&1));
    }

    #[test]
    fn an_update_extends_the_expiry() {
        let mut m = map(100, 3_600);
        put(&mut m, 1, 0, SEC);
        put(&mut m, 1, SEC / 2, 10 * SEC);
        assert_eq!(m.sweep(5 * SEC), 0, "the refreshed entry is still live");
        assert_eq!(m.get(&1), Some(&2));
        assert_eq!(m.remove(&1), Some(2));
        assert!(m.is_empty());
    }
}
