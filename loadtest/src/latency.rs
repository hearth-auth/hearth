use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

const JOURNEY_NAMES: [&str; 10] = [
    "validate",
    "session_lookup",
    "user_lookup",
    "issuance",
    "revoke_mint",
    "revoke_precheck",
    "revoke",
    "revoke_revalidate",
    "lookup_hot",
    "lookup_cold",
];

const US_EXACT: usize = 4096;
const MS_BUCKETS: usize = 60_000;
const TOTAL_BUCKETS: usize = US_EXACT + MS_BUCKETS;

fn bucket_of(us: u64) -> usize {
    if us < US_EXACT as u64 {
        us as usize
    } else {
        let ms = (us / 1000) as usize;
        (US_EXACT + ms.saturating_sub(4)).min(TOTAL_BUCKETS - 1)
    }
}

fn bucket_repr_us(idx: usize) -> u64 {
    if idx < US_EXACT {
        idx as u64
    } else {
        ((idx - US_EXACT) as u64 + 4) * 1000
    }
}

fn percentiles_from_counts(counts: &[u64], max_us: u64) -> Option<LatencyPercentiles> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let at = |fraction: f64| -> u64 {
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let rank = ((fraction * total as f64).ceil() as u64).max(1);
        let mut cum = 0u64;
        for (idx, &count) in counts.iter().enumerate() {
            cum += count;
            if cum >= rank {
                return bucket_repr_us(idx);
            }
        }
        max_us
    };
    Some(LatencyPercentiles {
        p50_us: at(0.50),
        p60_us: at(0.60),
        p70_us: at(0.70),
        p80_us: at(0.80),
        p90_us: at(0.90),
        p95_us: at(0.95),
        p99_us: at(0.99),
        p100_us: max_us,
    })
}

struct JourneyLatency {
    min_us: AtomicU64,
    max_us: AtomicU64,
    buckets: Box<[AtomicU64]>,
}

impl JourneyLatency {
    fn new() -> Self {
        Self {
            min_us: AtomicU64::new(u64::MAX),
            max_us: AtomicU64::new(0),
            buckets: (0..TOTAL_BUCKETS)
                .map(|_| AtomicU64::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }
    }

    fn reset(&self) {
        self.min_us.store(u64::MAX, Ordering::Relaxed);
        self.max_us.store(0, Ordering::Relaxed);
        for bucket in &self.buckets {
            bucket.store(0, Ordering::Relaxed);
        }
    }

    fn record(&self, us: u64) {
        self.min_us.fetch_min(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
        self.buckets[bucket_of(us)].fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> Option<LatencyExtremes> {
        let min_us = self.min_us.load(Ordering::Relaxed);
        if min_us == u64::MAX {
            return None;
        }
        Some(LatencyExtremes {
            min_us,
            max_us: self.max_us.load(Ordering::Relaxed),
        })
    }

    fn bucket_counts(&self) -> Vec<u64> {
        self.buckets
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyExtremes {
    pub min_us: u64,
    pub max_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyPercentiles {
    pub p50_us: u64,
    pub p60_us: u64,
    pub p70_us: u64,
    pub p80_us: u64,
    pub p90_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub p100_us: u64,
}

#[derive(Debug, Clone)]
pub struct PercentileSnapshot {
    pub per_journey: HashMap<&'static str, LatencyPercentiles>,
    pub aggregate: Option<LatencyPercentiles>,
}

static REGISTRY: OnceLock<HashMap<&'static str, JourneyLatency>> = OnceLock::new();

fn registry() -> &'static HashMap<&'static str, JourneyLatency> {
    REGISTRY.get_or_init(|| {
        JOURNEY_NAMES
            .iter()
            .map(|&name| (name, JourneyLatency::new()))
            .collect()
    })
}

pub fn record(name: &str, elapsed: Duration) {
    if let Some(journey) = registry().get(name) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        journey.record(us);
    }
}

pub fn reset() {
    for journey in registry().values() {
        journey.reset();
    }
}

#[must_use]
pub fn snapshot() -> HashMap<&'static str, LatencyExtremes> {
    registry()
        .iter()
        .filter_map(|(&name, journey)| journey.snapshot().map(|e| (name, e)))
        .collect()
}

#[must_use]
pub fn snapshot_percentiles() -> PercentileSnapshot {
    let mut per_journey = HashMap::new();
    let mut merged = vec![0u64; TOTAL_BUCKETS];
    let mut merged_max = 0u64;
    let mut any = false;
    for (&name, journey) in registry() {
        let counts = journey.bucket_counts();
        let max_us = journey.max_us.load(Ordering::Relaxed);
        if let Some(pct) = percentiles_from_counts(&counts, max_us) {
            per_journey.insert(name, pct);
            for (slot, &count) in merged.iter_mut().zip(&counts) {
                *slot += count;
            }
            merged_max = merged_max.max(max_us);
            any = true;
        }
    }
    let aggregate = if any {
        percentiles_from_counts(&merged, merged_max)
    } else {
        None
    };
    PercentileSnapshot {
        per_journey,
        aggregate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_tracks_microsecond_min_and_max() {
        reset();
        record("validate", Duration::from_micros(120));
        record("validate", Duration::from_micros(40));
        record("validate", Duration::from_micros(900));
        let snap = snapshot();
        let ext = snap.get("validate").copied().expect("recorded journey");
        assert_eq!(ext.min_us, 40);
        assert_eq!(ext.max_us, 900);
    }

    #[test]
    fn reset_clears_prior_samples() {
        record("issuance", Duration::from_micros(500));
        reset();
        assert!(
            !snapshot().contains_key("issuance"),
            "reset must drop journeys with no post-reset samples"
        );
    }

    #[test]
    fn unknown_journey_is_ignored() {
        reset();
        record("not_a_journey", Duration::from_micros(10));
        assert!(!snapshot().contains_key("not_a_journey"));
    }

    #[test]
    fn tier_miss_journeys_are_tracked() {
        reset();
        record("lookup_hot", Duration::from_micros(80));
        record("lookup_cold", Duration::from_micros(2_400));
        let snap = snapshot();
        assert_eq!(snap.get("lookup_hot").map(|e| e.min_us), Some(80));
        assert_eq!(snap.get("lookup_cold").map(|e| e.max_us), Some(2_400));
    }

    #[test]
    fn journey_with_no_samples_is_absent() {
        reset();
        record("user_lookup", Duration::from_micros(200));
        let snap = snapshot();
        assert!(snap.contains_key("user_lookup"));
        assert!(!snap.contains_key("session_lookup"));
    }

    #[test]
    fn bucket_scheme_is_exact_sub_ms_and_ms_above() {
        assert_eq!(bucket_repr_us(bucket_of(37)), 37);
        assert_eq!(bucket_repr_us(bucket_of(4095)), 4095);
        assert_eq!(bucket_repr_us(bucket_of(4096)), 4000);
        assert_eq!(bucket_repr_us(bucket_of(12_500)), 12_000);
    }

    #[test]
    fn percentiles_are_microsecond_accurate_for_sub_ms_journey() {
        reset();
        for us in 1..=100u64 {
            record("validate", Duration::from_micros(us));
        }
        let snap = snapshot_percentiles();
        let p = snap
            .per_journey
            .get("validate")
            .copied()
            .expect("recorded journey");
        assert!(p.p50_us <= 60, "p50 {} µs should be ~50 µs", p.p50_us);
        assert!(p.p99_us < 1000, "p99 {} µs must stay sub-ms", p.p99_us);
        assert_eq!(p.p100_us, 100, "p100 is the exact max");
    }

    #[test]
    fn aggregate_merges_journey_histograms() {
        reset();
        record("validate", Duration::from_micros(10));
        record("session_lookup", Duration::from_micros(20));
        record("issuance", Duration::from_millis(500));
        let snap = snapshot_percentiles();
        let agg = snap.aggregate.expect("aggregate present with samples");
        assert_eq!(agg.p100_us, 500_000);
    }

    #[test]
    fn aggregate_absent_without_samples() {
        reset();
        assert!(snapshot_percentiles().aggregate.is_none());
    }
}
