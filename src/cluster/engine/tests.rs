#[test]
fn a_snapshot_install_may_take_minutes() {
    let config = super::raft_config().validate().expect("valid config");
    assert_eq!(
        config.install_snapshot_timeout(),
        std::time::Duration::from_secs(15 * 60)
    );
    assert_eq!(config.snapshot_max_chunk_size, super::SNAPSHOT_CHUNK_BYTES);
}

use super::*;

use std::sync::atomic::Ordering;

use openraft::{CommittedLeaderId, EntryPayload, LogId, ServerState, StoredMembership, Vote};
use tempfile::tempdir;
use uuid::Uuid;

use crate::cluster::read_gate::LeaderContact;
use crate::storage::{EmbeddedStorageEngine, StorageConfig};

use super::clock_offset::check_clock_skew;
use super::lag_monitor::{
    accepted_through_commit, apply_monitor_tick, compute_lag_ms, reads_allowed_for_lag,
    MonitorTick, MAX_LEADER_ACK_AGE_MS,
};

mod adapter;
mod bootstrap;
mod contact;
mod forming;
mod lag_and_clock;
mod readiness;
mod step_down;
mod write_limit;

fn make_realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

fn open_engine(dir: &std::path::Path) -> Arc<EmbeddedStorageEngine> {
    let config = StorageConfig::dev(dir.to_path_buf());
    Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"))
}

fn make_metrics(log_idx: Option<u64>, applied_idx: Option<u64>) -> RaftMetrics<u64, HearthNode> {
    let make_log_id = |idx: u64| Some(LogId::new(CommittedLeaderId::new(1, 0), idx));

    RaftMetrics {
        running_state: Ok(()),
        id: 1,
        current_term: 1,
        vote: Vote::new(1, 1),
        last_log_index: log_idx,
        last_applied: applied_idx.and_then(make_log_id),
        snapshot: None,
        purged: None,
        state: ServerState::Follower,
        current_leader: None,
        millis_since_quorum_ack: None,
        membership_config: Arc::new(StoredMembership::default()),
        replication: None,
    }
}

fn log_id(index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(1, 1), index)
}
