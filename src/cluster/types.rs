use serde::{Deserialize, Serialize};

use crate::core::RealmId;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HearthNode {
    pub addr: String,
}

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
            | Self::IncrementU64 {
                leader_timestamp, ..
            }
            | Self::RetireNode {
                leader_timestamp, ..
            } => *leader_timestamp = now,
        }
        self
    }

    #[must_use]
    pub fn wire_size_estimate(&self) -> usize {
        const ENVELOPE: usize = 128;
        const PER_ITEM: usize = 18;
        let item = |b: &Vec<u8>| b.len() + PER_ITEM;
        ENVELOPE
            + match self {
                Self::Put { key, value, .. } | Self::PutIfAbsent { key, value, .. } => {
                    item(key) + item(value)
                }
                Self::Delete { key, .. } | Self::IncrementU64 { key, .. } => item(key),
                Self::Batch { entries, .. } => entries
                    .iter()
                    .map(|(k, v)| item(k) + item(v) + PER_ITEM)
                    .sum(),
                Self::WriteBatch { puts, deletes, .. } => {
                    puts.iter()
                        .map(|(k, v)| item(k) + item(v) + PER_ITEM)
                        .sum::<usize>()
                        + deletes.iter().map(item).sum::<usize>()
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
    Busy,
    Rejected {
        reason: String,
    },
    Unknown {
        reason: String,
    },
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
