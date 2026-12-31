use crate::cluster::rpc;
use serde::{Deserialize, Serialize};

use crate::core::{RealmId, REPEAT_MARK_KEY_PREFIX};
use crate::storage::{Precondition, RowWrite};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HearthNode {
    pub addr: String,
}

pub type StoreDigest = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClusterId(uuid::Uuid);

impl ClusterId {
    #[must_use]
    pub const fn new(id: uuid::Uuid) -> Self {
        Self(id)
    }

    #[must_use]
    pub fn random() -> Self {
        Self(uuid::Uuid::new_v4())
    }

    #[must_use]
    pub const fn as_uuid(&self) -> &uuid::Uuid {
        &self.0
    }
}

impl std::fmt::Display for ClusterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowerStamp {
    pub process_epoch: u64,
    pub monotonic_ms: u64,
}

impl From<rpc::FollowerStamp> for FollowerStamp {
    fn from(stamp: rpc::FollowerStamp) -> Self {
        Self {
            process_epoch: stamp.process_epoch,
            monotonic_ms: stamp.monotonic_ms,
        }
    }
}

impl From<FollowerStamp> for rpc::FollowerStamp {
    fn from(stamp: FollowerStamp) -> Self {
        Self {
            process_epoch: stamp.process_epoch,
            monotonic_ms: stamp.monotonic_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardDeadline {
    pub leader_stamp: FollowerStamp,
    pub good_for_ms: u64,
}

impl ForwardDeadline {
    pub(crate) fn after(leader_stamp: FollowerStamp, timeout: std::time::Duration) -> Self {
        Self {
            leader_stamp,
            good_for_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        }
    }

    pub(crate) fn received(deadline: Option<rpc::ForwardDeadline>) -> Option<Self> {
        let deadline = deadline?;
        Some(Self {
            leader_stamp: deadline.leader_stamp?.into(),
            good_for_ms: deadline.good_for_ms,
        })
    }
}

impl From<ForwardDeadline> for rpc::ForwardDeadline {
    fn from(deadline: ForwardDeadline) -> Self {
        Self {
            leader_stamp: Some(deadline.leader_stamp.into()),
            good_for_ms: deadline.good_for_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RaftCommand {
    Put {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::bytes")]
        key: Vec<u8>,
        #[serde(with = "crate::cluster::wire::bytes")]
        value: Vec<u8>,
    },
    Delete {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::bytes")]
        key: Vec<u8>,
    },
    Batch {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::byte_pairs")]
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    },
    WriteBatch {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::byte_pairs")]
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        #[serde(with = "crate::cluster::wire::byte_list")]
        deletes: Vec<Vec<u8>>,
    },
    PutIfAbsent {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::bytes")]
        key: Vec<u8>,
        #[serde(with = "crate::cluster::wire::bytes")]
        value: Vec<u8>,
    },
    WriteBatchIf {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::preconditions")]
        conditions: Vec<Precondition>,
        #[serde(with = "crate::cluster::wire::byte_pairs")]
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        #[serde(with = "crate::cluster::wire::byte_list")]
        deletes: Vec<Vec<u8>>,
    },
    IncrementU64 {
        leader_timestamp: i64,
        realm: RealmId,
        #[serde(with = "crate::cluster::wire::bytes")]
        key: Vec<u8>,
    },
    RetireNode {
        leader_timestamp: i64,
        node_id: u64,
    },
}

impl RaftCommand {
    #[must_use]
    pub fn restamped(mut self, now: i64) -> Self {
        match &mut self {
            Self::Put {
                leader_timestamp, ..
            }
            | Self::Delete {
                leader_timestamp, ..
            }
            | Self::Batch {
                leader_timestamp, ..
            }
            | Self::WriteBatch {
                leader_timestamp, ..
            }
            | Self::PutIfAbsent {
                leader_timestamp, ..
            }
            | Self::WriteBatchIf {
                leader_timestamp, ..
            }
            | Self::IncrementU64 {
                leader_timestamp, ..
            }
            | Self::RetireNode {
                leader_timestamp, ..
            } => *leader_timestamp = now,
        }
        self
    }

    pub(crate) fn stores_data(&self) -> bool {
        match self {
            Self::Put { .. }
            | Self::Batch { .. }
            | Self::PutIfAbsent { .. }
            | Self::IncrementU64 { .. } => true,
            Self::WriteBatch { puts, .. } | Self::WriteBatchIf { puts, .. } => puts
                .iter()
                .any(|(key, _)| !key.starts_with(REPEAT_MARK_KEY_PREFIX)),
            Self::Delete { .. } | Self::RetireNode { .. } => false,
        }
    }

    #[must_use]
    pub fn wire_size_estimate(&self) -> usize {
        const ENVELOPE: usize = 128;
        const PER_ITEM: usize = 18;
        let item = |b: &Vec<u8>| b.len() + PER_ITEM;
        let batch = |puts: &[(Vec<u8>, Vec<u8>)], deletes: &[Vec<u8>]| {
            puts.iter()
                .map(|(k, v)| item(k) + item(v) + PER_ITEM)
                .sum::<usize>()
                + deletes.iter().map(item).sum::<usize>()
        };
        ENVELOPE
            + match self {
                Self::Put { key, value, .. } | Self::PutIfAbsent { key, value, .. } => {
                    item(key) + item(value)
                }
                Self::Delete { key, .. } | Self::IncrementU64 { key, .. } => item(key),
                Self::Batch { entries, .. } => batch(entries, &[]),
                Self::WriteBatch { puts, deletes, .. } => batch(puts, deletes),
                Self::WriteBatchIf {
                    conditions,
                    puts,
                    deletes,
                    ..
                } => {
                    batch(puts, deletes)
                        + conditions
                            .iter()
                            .map(|c| item(&c.key) + c.expected.as_ref().map_or(0, item) + PER_ITEM)
                            .sum::<usize>()
                }
                Self::RetireNode { .. } => 0,
            }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ForwardedWriteOutcome {
    Committed {
        log_index: u64,
        response: HearthLogResponse,
    },
    NotLeader {
        leader_id: Option<u64>,
    },
    TooLate,
    Busy,
    Rejected {
        reason: String,
    },
    Unknown {
        reason: String,
    },
    DiskFull,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ForwardedWrite<C> {
    pub(crate) command: C,
    pub(crate) ends_access: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditedWrite {
    pub realm: RealmId,
    #[serde(with = "crate::cluster::wire::bytes")]
    pub event: Vec<u8>,
    #[serde(with = "crate::cluster::wire::preconditions")]
    pub conditions: Vec<Precondition>,
    #[serde(with = "crate::cluster::wire::byte_pairs")]
    pub puts: Vec<(Vec<u8>, Vec<u8>)>,
    #[serde(with = "crate::cluster::wire::byte_list")]
    pub deletes: Vec<Vec<u8>>,
    pub ends_access: bool,
}

impl AuditedWrite {
    pub(crate) fn rows(&self) -> RowWrite<'_> {
        RowWrite {
            conditions: &self.conditions,
            puts: &self.puts,
            deletes: &self.deletes,
        }
    }
}

pub type ChainedWrite = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<ChainedAnswer, crate::storage::StorageError>>
            + Send,
    >,
>;

pub enum ChainedAnswer {
    Written(Vec<u8>),
    ConditionUnmet,
    TooLate,
}

pub type InTime = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ForwardedAuditOutcome {
    Written {
        log_index: u64,
        #[serde(with = "crate::cluster::wire::bytes")]
        event: Vec<u8>,
    },
    ConditionUnmet {
        log_index: u64,
    },
    NotLeader,
    TooLate,
    NotReady,
    Busy,
    Rejected {
        reason: String,
    },
    Unknown {
        reason: String,
    },
    DiskFull,
}

pub type HearthLogData = RaftCommand;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HearthLogResponse {
    pub success: bool,
    #[serde(with = "crate::cluster::wire::bytes")]
    pub payload: Vec<u8>,
}

impl Default for HearthLogResponse {
    fn default() -> Self {
        Self {
            success: true,
            payload: Vec::new(),
        }
    }
}

openraft::declare_raft_types!(
    pub HearthRaftConfig:
        D             = HearthLogData,
        R             = HearthLogResponse,
        NodeId        = u64,
        Node          = HearthNode,
        Entry         = openraft::Entry<HearthRaftConfig>,
        SnapshotData  = crate::cluster::snapshot_file::SnapshotFile,
        AsyncRuntime  = openraft::TokioRuntime,
);
