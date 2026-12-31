mod config;
pub mod engine;
pub(crate) mod entry_pieces;
pub(crate) mod error;
mod leader_stamps;
mod log_file;
mod log_seal;
pub mod log_store;
pub mod members;
pub mod membership_plan;
pub mod network;
pub mod node_info;
pub mod peer_identity;
pub(crate) mod peers_drift;
pub(crate) mod read_gate;
pub(crate) mod removal;
pub(crate) mod rpc;
mod runtime;
pub mod server;
pub mod settings;
pub mod snapshot_file;
pub(crate) mod snapshot_store;
pub(crate) mod snapshot_stream;
pub mod state_machine;
#[cfg(test)]
pub(crate) mod test_fs;
pub mod types;
pub mod wire;

pub trait ReplicatedWriteObserver: Send + Sync {
    fn on_replicated_put(&self, realm_id: &crate::core::RealmId, key: &[u8], value: &[u8]);
    fn on_replicated_delete(&self, realm_id: &crate::core::RealmId, key: &[u8]);
    fn on_replicated_reset(
        &self,
        store: &dyn crate::storage::StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
    fn on_leadership_acquired(&self);
}

pub trait SigningKeyProbe: Send + Sync {
    fn check(&self, store: &dyn crate::storage::StorageEngine) -> SigningKeyCheck;
}

pub trait MembershipAuditor: Send + Sync {
    fn record(&self, change: &members::MembershipAudit);
}

pub trait AuditChainWriter: Send + Sync {
    fn write(self: std::sync::Arc<Self>, write: AuditedWrite, in_time: InTime) -> ChainedWrite;
}

pub use config::{is_wildcard_address, ClusterConfig, PeerConfig};
pub(crate) use engine::CLOCK_OFFSET_LIMIT_MICROS;
pub use engine::{
    is_not_leader, ClusterBuildError, ClusterEngine, ClusterError, ClusterStorageAdapter,
    MembershipChange, StartUpReads, CONFIG_DIFFERS_WAY_OUT, DEFAULT_MAX_WRITES_IN_FLIGHT,
};
pub use entry_pieces::EntryPiece;
pub use log_store::{ClusterIdentity, HearthLogReader, HearthLogStore};
pub use network::{HearthNetworkFactory, PeerFaults};
pub use node_info::{NodeInfo, SigningKeyCheck, BUILD_VERSION};
pub use server::{
    serve, serve_with_shutdown, IncomingRpcDispatch, LeaderRpcAnswer, NoopDispatch, PeerServer,
    RaftRpcHandler,
};
pub use settings::{Differences, NodeSettings, SETTINGS_DIFFER_WAY_OUT};
pub use state_machine::HearthStateMachine;
pub use types::{
    AuditedWrite, ChainedAnswer, ChainedWrite, ClusterId, FollowerStamp, ForwardDeadline,
    ForwardedAuditOutcome, ForwardedWriteOutcome, HearthLogData, HearthLogResponse, HearthNode,
    HearthRaftConfig, InTime, RaftCommand, StoreDigest,
};
pub use wire::{
    APPEND_BATCH_BYTES, MAX_COMMAND_BYTES, MAX_PEER_MESSAGE_BYTES, SNAPSHOT_CHUNK_BYTES,
};
