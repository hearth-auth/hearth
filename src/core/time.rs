use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(i64);

impl Timestamp {
    pub fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    pub fn as_micros(&self) -> i64 {
        self.0
    }

    pub fn as_secs(&self) -> i64 {
        self.0.div_euclid(1_000_000)
    }

    pub fn as_unix_secs(&self) -> u64 {
        u64::try_from(self.as_secs()).unwrap_or(0)
    }

    #[must_use]
    pub fn add_micros(&self, micros: i64) -> Self {
        Self(self.0.saturating_add(micros))
    }

    #[must_use]
    pub fn sub_micros(&self, micros: i64) -> Self {
        Self(self.0.saturating_sub(micros))
    }
}

pub trait Clock: Send + Sync + std::fmt::Debug {
    fn now(&self) -> Timestamp;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[expect(clippy::disallowed_methods)]
    fn now(&self) -> Timestamp {
        let duration = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp::from_micros(i64::try_from(duration.as_micros()).unwrap_or(i64::MAX))
    }
}

#[derive(Debug)]
pub struct FakeClock {
    micros: AtomicI64,
}

impl FakeClock {
    pub fn new(initial: Timestamp) -> Self {
        Self {
            micros: AtomicI64::new(initial.as_micros()),
        }
    }

    pub fn advance(&self, micros: i64) {
        self.micros.fetch_add(micros, Ordering::SeqCst);
    }

    pub fn set(&self, ts: Timestamp) {
        self.micros.store(ts.as_micros(), Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_micros(self.micros.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_from_micros() {
        let ts = Timestamp::from_micros(1_700_000_000_000_000);
        assert_eq!(ts.as_micros(), 1_700_000_000_000_000);
    }

    #[test]
    fn timestamp_as_secs_floors_to_whole_seconds() {
        assert_eq!(
            Timestamp::from_micros(1_700_000_000_999_999).as_secs(),
            1_700_000_000
        );
        assert_eq!(Timestamp::from_micros(-1).as_secs(), -1);
    }

    #[test]
    fn timestamp_arithmetic() {
        let ts = Timestamp::from_micros(1000);
        assert_eq!(ts.add_micros(500).as_micros(), 1500);
        assert_eq!(ts.sub_micros(300).as_micros(), 700);
        assert_eq!(ts.add_micros(i64::MAX).as_micros(), i64::MAX);
        assert_eq!(
            Timestamp::from_micros(-2).sub_micros(i64::MAX).as_micros(),
            i64::MIN
        );
    }

    #[test]
    fn timestamp_ordering() {
        let t1 = Timestamp::from_micros(100);
        let t2 = Timestamp::from_micros(200);
        assert!(t1 < t2);
        assert!(t2 > t1);
        assert_eq!(t1, Timestamp::from_micros(100));
    }

    #[test]
    fn timestamp_serde_round_trip() {
        let ts = Timestamp::from_micros(1_700_000_000_000_000);
        let json = serde_json::to_string(&ts).expect("serialize");
        let deserialized: Timestamp = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(ts, deserialized);
    }

    #[test]
    fn system_clock_returns_reasonable_time() {
        let clock = SystemClock;
        let now = clock.now();
        let after_2024 = 1_704_067_200_000_000_i64;
        let before_2100 = 4_102_444_800_000_000_i64;
        assert!(
            now.as_micros() > after_2024,
            "too early: {}",
            now.as_micros()
        );
        assert!(
            now.as_micros() < before_2100,
            "too late: {}",
            now.as_micros()
        );
    }

    #[test]
    fn fake_clock_deterministic() {
        let clock = FakeClock::new(Timestamp::from_micros(42));
        assert_eq!(clock.now().as_micros(), 42);
        assert_eq!(clock.now().as_micros(), 42);
    }

    #[test]
    fn fake_clock_advance() {
        let clock = FakeClock::new(Timestamp::from_micros(1000));
        clock.advance(500);
        assert_eq!(clock.now().as_micros(), 1500);
        clock.advance(200);
        assert_eq!(clock.now().as_micros(), 1700);
    }

    #[test]
    fn fake_clock_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FakeClock>();
    }
    #[test]
    fn unix_secs_round_down_and_stop_at_the_epoch() {
        assert_eq!(Timestamp::from_micros(1_999_999).as_unix_secs(), 1);
        assert_eq!(
            Timestamp::from_micros(1_700_000_000_000_000).as_unix_secs(),
            1_700_000_000
        );
        assert_eq!(Timestamp::from_micros(0).as_unix_secs(), 0);
        assert_eq!(Timestamp::from_micros(-1).as_unix_secs(), 0);
        assert_eq!(Timestamp::from_micros(i64::MIN).as_unix_secs(), 0);
    }
}
