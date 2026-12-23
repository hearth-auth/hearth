use openraft::raft::AppendEntriesRequest;
use openraft::EntryPayload;

use crate::cluster::types::{HearthRaftConfig, RaftCommand};
#[cfg(test)]
use crate::cluster::wire;

const CLOCK_OFFSET_LIMIT_MICROS: i64 = 1_000_000;

const CLOCK_OFFSET_WINDOW_MICROS: i64 = 30_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClockOffset {
    LeaderAhead { ms: u64 },
    FollowerAhead { ms: u64 },
}

pub(super) fn min_in_flight_age(
    req: &AppendEntriesRequest<HearthRaftConfig>,
    now_micros: i64,
) -> Option<i64> {
    let committed = req.leader_commit.map_or(0, |id| id.index);
    req.entries
        .iter()
        .filter(|entry| req.leader_commit.is_none() || entry.log_id.index > committed)
        .filter_map(|entry| match &entry.payload {
            EntryPayload::Normal(
                RaftCommand::Put {
                    leader_timestamp, ..
                }
                | RaftCommand::Delete {
                    leader_timestamp, ..
                }
                | RaftCommand::Batch {
                    leader_timestamp, ..
                }
                | RaftCommand::WriteBatch {
                    leader_timestamp, ..
                }
                | RaftCommand::PutIfAbsent {
                    leader_timestamp, ..
                }
                | RaftCommand::WriteBatchIf {
                    leader_timestamp, ..
                }
                | RaftCommand::IncrementU64 {
                    leader_timestamp, ..
                }
                | RaftCommand::RetireNode {
                    leader_timestamp, ..
                },
            ) => Some(*leader_timestamp),
            _ => None,
        })
        .filter(|&leader_ts| leader_ts != 0)
        .map(|leader_ts| now_micros - leader_ts)
        .min()
}
#[cfg(test)]
pub(super) fn check_clock_skew(payload: &[u8], now: i64) -> Option<i64> {
    let req = wire::decode::<AppendEntriesRequest<HearthRaftConfig>>(payload).ok()?;
    min_in_flight_age(&req, now)
}

#[derive(Debug, Default)]
pub(super) struct ClockOffsetMonitor {
    window: std::sync::Mutex<Option<OffsetWindow>>,
}

#[derive(Debug, Clone, Copy)]
struct OffsetWindow {
    start_micros: i64,
    min_age_micros: i64,
}

impl ClockOffsetMonitor {
    pub(super) fn observe(&self, min_age_micros: i64, now_micros: i64) -> Option<ClockOffset> {
        let mut slot = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let window = slot.get_or_insert(OffsetWindow {
            start_micros: now_micros,
            min_age_micros,
        });
        window.min_age_micros = window.min_age_micros.min(min_age_micros);
        if now_micros - window.start_micros < CLOCK_OFFSET_WINDOW_MICROS {
            return None;
        }
        let min_age = window.min_age_micros;
        *slot = None;
        let ms = min_age.unsigned_abs() / 1_000;
        if min_age < -CLOCK_OFFSET_LIMIT_MICROS {
            Some(ClockOffset::LeaderAhead { ms })
        } else if min_age > CLOCK_OFFSET_LIMIT_MICROS {
            Some(ClockOffset::FollowerAhead { ms })
        } else {
            None
        }
    }
}
