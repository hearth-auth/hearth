use std::sync::Arc;

use openraft::raft::AppendEntriesRequest;
use openraft::RaftMetrics;
use tracing::warn;

use crate::cluster::read_gate::{leader_contact, LeaderContact, ReadGate};
use crate::cluster::types::{HearthNode, HearthRaftConfig};

use super::ELECTION_TIMEOUT_MAX_MS;

pub(super) async fn run_lag_monitor(
    raft: openraft::Raft<HearthRaftConfig>,
    gate: Arc<ReadGate>,
    threshold_ms: u64,
) {
    let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(50));
    let mut metrics = raft.metrics();
    let mut previous_poll_ms: Option<u64> = None;
    let mut was_lagging = false;
    loop {
        interval.tick().await;
        let poll_ms = gate.now_ms();
        let Ok(fresh) = metrics.has_changed() else {
            return;
        };
        let (tick, lagging) = {
            let m = metrics.borrow_and_update();
            let tick = MonitorTick {
                lag_ms: compute_lag_ms(&m),
                contact: leader_contact(
                    m.id,
                    m.current_leader,
                    m.millis_since_quorum_ack,
                    m.membership_config.membership().voter_ids().count(),
                    threshold_ms,
                ),
                quorum_ack_ago_ms: m.millis_since_quorum_ack,
                reported_after_ms: previous_poll_ms.filter(|_| fresh),
                now_ms: poll_ms,
            };
            let lagging = apply_monitor_tick(&gate, &tick, threshold_ms);
            (tick, lagging)
        };
        previous_poll_ms = Some(poll_ms);
        if lagging && !was_lagging {
            warn!(
                lag_ms = tick.lag_ms,
                threshold_ms, "replication lag exceeds threshold — reads refused on this node"
            );
        }
        was_lagging = lagging;
    }
}

pub(super) const MAX_LEADER_ACK_AGE_MS: u64 = ELECTION_TIMEOUT_MAX_MS - 1_000;

pub(super) fn note_append_entries(
    gate: &ReadGate,
    contact_ms: Option<u64>,
    leader_quorum_ack_age_ms: Option<u64>,
    reach: LogReach,
    resp: &openraft::raft::AppendEntriesResponse<u64>,
) {
    let Some(contact_ms) = contact_ms else {
        return;
    };
    let leader_acked = leader_quorum_ack_age_ms.is_some_and(|age| age < MAX_LEADER_ACK_AGE_MS);
    if leader_acked && accepted_through_commit(reach, resp) {
        gate.record_contact_once_applied(contact_ms, reach.leader_commit);
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LogReach {
    leader_commit: Option<u64>,
    last: Option<u64>,
}

impl LogReach {
    pub(super) fn of(req: &AppendEntriesRequest<HearthRaftConfig>) -> Self {
        Self {
            leader_commit: req.leader_commit.map(|id| id.index),
            last: req
                .entries
                .last()
                .map(|entry| entry.log_id.index)
                .or(req.prev_log_id.map(|id| id.index)),
        }
    }
}

pub(super) fn accepted_through_commit(
    reach: LogReach,
    resp: &openraft::raft::AppendEntriesResponse<u64>,
) -> bool {
    use openraft::raft::AppendEntriesResponse as R;
    let accepted_last = match resp {
        R::Success => reach.last,
        R::PartialSuccess(matching) => matching.map(|id| id.index),
        R::Conflict | R::HigherVote(_) => return false,
    };
    match (reach.leader_commit, accepted_last) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(commit), Some(last)) => last >= commit,
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct MonitorTick {
    pub(super) lag_ms: u64,
    pub(super) contact: LeaderContact,
    pub(super) quorum_ack_ago_ms: Option<u64>,
    pub(super) reported_after_ms: Option<u64>,
    pub(super) now_ms: u64,
}

pub(super) fn apply_monitor_tick(gate: &ReadGate, tick: &MonitorTick, threshold_ms: u64) -> bool {
    let lagging = !reads_allowed_for_lag(tick.lag_ms, threshold_ms);
    gate.set_lag_hold(lagging);
    match tick.contact {
        LeaderContact::SoleVoter => {
            gate.record_contact_at(tick.now_ms);
            gate.record_quorum_ack_at(tick.now_ms);
        }
        LeaderContact::AckedAgo { ms } => {
            if let Some(reported_after) = tick.reported_after_ms {
                gate.record_contact_at(reported_after.saturating_sub(ms));
            }
        }
        LeaderContact::NotLeader => gate.clear_quorum_ack(),
        LeaderContact::OutOfContact => {}
    }
    if matches!(
        tick.contact,
        LeaderContact::AckedAgo { .. } | LeaderContact::OutOfContact
    ) {
        if let (Some(ago), Some(reported_after)) = (tick.quorum_ack_ago_ms, tick.reported_after_ms)
        {
            gate.record_quorum_ack_at(reported_after.saturating_sub(ago));
        }
    }
    lagging
}

pub(crate) fn reads_allowed_for_lag(lag_ms: u64, threshold_ms: u64) -> bool {
    lag_ms <= threshold_ms
}

const LAG_MS_PER_ENTRY: u64 = 5;

pub(super) fn writes_below_the_gate(threshold_ms: u64) -> usize {
    let entries = threshold_ms / LAG_MS_PER_ENTRY;
    usize::try_from(entries * 4 / 5).map_or(MAX_PROPOSALS, |n| n.clamp(1, MAX_PROPOSALS))
}

const MAX_PROPOSALS: usize = 512;

pub(crate) fn compute_lag_ms(metrics: &RaftMetrics<u64, HearthNode>) -> u64 {
    let log_idx = metrics.last_log_index.unwrap_or(0);
    let applied_idx = metrics.last_applied.as_ref().map_or(0, |l| l.index);
    if log_idx > applied_idx {
        (log_idx - applied_idx).saturating_mul(LAG_MS_PER_ENTRY)
    } else {
        0
    }
}
