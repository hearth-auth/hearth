use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub(super) struct AttemptTracker {
    pub(super) failed_count: u32,
    pub(super) last_failure_micros: i64,
}

pub(super) fn remaining_lockout(
    tracker: &AttemptTracker,
    max_attempts: u32,
    lockout_micros: i64,
    now_micros: i64,
) -> Option<std::time::Duration> {
    if tracker.failed_count < max_attempts {
        return None;
    }
    let left =
        lockout_micros.saturating_sub(now_micros.saturating_sub(tracker.last_failure_micros));
    u64::try_from(left)
        .ok()
        .filter(|&micros| micros > 0)
        .map(std::time::Duration::from_micros)
}

pub(super) const FAILURE_MEMORY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

#[derive(Serialize, Deserialize)]
pub(super) struct RateTrackerBlob {
    pub(super) failed_count: u64,
    pub(super) last_failure_micros: i64,
}

#[derive(Deserialize)]
pub(super) struct RateTrackerLastFailure {
    pub(super) last_failure_micros: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PasswordResetWatermark {
    #[serde(default)]
    pub(super) at_micros: i64,
}

pub(super) fn parse_blob(value: &[u8]) -> Option<(u32, i64)> {
    let blob = serde_json::from_slice::<RateTrackerBlob>(value).ok()?;
    Some((blob.failed_count as u32, blob.last_failure_micros))
}

pub(super) fn failure_count_is_forgotten(
    tracker: &AttemptTracker,
    max_attempts: u32,
    now_micros: i64,
) -> bool {
    tracker.failed_count < max_attempts
        && now_micros.saturating_sub(tracker.last_failure_micros) >= FAILURE_MEMORY_MICROS
}

pub(super) fn forget_failure_counts(
    map: &mut HashMap<String, AttemptTracker>,
    prefix: &str,
    max_attempts: u32,
    now_micros: i64,
) -> u64 {
    let before = map.len() as u64;
    map.retain(|key, t| {
        !(key.starts_with(prefix) && failure_count_is_forgotten(t, max_attempts, now_micros))
    });
    before.saturating_sub(map.len() as u64)
}

pub(super) fn prune_rate_tracker(
    map: &mut HashMap<String, AttemptTracker>,
    cutoff_micros: i64,
) -> u64 {
    let before = map.len() as u64;
    map.retain(|_, t| t.last_failure_micros >= cutoff_micros);
    before.saturating_sub(map.len() as u64)
}
