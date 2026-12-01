//! Cluster layer: Raft consensus via `openraft`.
//!
//! Handles log replication, leader election, membership changes, and snapshots.
//! Invisible in single-node mode — the module is compiled unconditionally but
//! the engine is only started when `config.cluster` is `Some`.
//!
//! ## Architecture
//!
//! ```text
//!  ┌──────────────────────────────────────────────────────┐
//!  │  ClusterEngine (public-facing wrapper)               │
//!  │    • single-node bypass (zero Raft overhead)         │
//!  │    • leader write routing via client_write           │
//!  │    • follower writes forwarded to the leader, then   │
//!  │      awaited locally (read-your-writes)              │
//!  │    • reads only while in contact (ReadGate)          │
//!  └──────────────────────────────────────────────────────┘
//!  ┌──────────────────────────────────────────────────────┐
//!  │  HearthNetworkFactory (outgoing RPCs)                │
//!  │    └─ HearthPeerNetwork per peer                     │
//!  │         • lazy mTLS gRPC channel                     │
//!  │         • CBOR encode/decode openraft payloads       │
//!  │           (size limits: see `wire`)                  │
//!  └──────────────────────────────────────────────────────┘
//!  ┌──────────────────────────────────────────────────────┐
//!  │  RaftRpcHandler / serve() (incoming RPCs)            │
//!  │    • tonic Server with ServerTlsConfig (mTLS)        │
//!  │    • peer identity checks (peer_identity)            │
//!  │    • delegates to IncomingRpcDispatch                │
//!  │      (Raft RPCs + ForwardWrite from followers)       │
//!  └──────────────────────────────────────────────────────┘
//! ```

pub mod engine;
pub(crate) mod error;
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
pub mod server;
pub mod snapshot_file;
pub(crate) mod snapshot_store;
pub(crate) mod snapshot_stream;
pub mod state_machine;
#[cfg(test)]
mod test_fs;
pub mod types;
pub mod wire;

/// Observes storage writes applied outside the node's own API surface —
/// today, Raft state-machine applies on a follower.
///
/// Node-local projections (hot-path caches derived from storage, such as the
/// revoked-JTI blocklist) are updated synchronously by the API handler that
/// performs a write. A write applied by the replication layer bypasses those
/// handlers, so a revocation committed on the leader never reached a
/// follower's projection until that follower restarted (audit 2026-08-28
/// §4.16#5). Implementors project the applied write into their caches here.
///
/// Callbacks run on the state-machine apply path: they MUST be fast,
/// non-blocking and infallible. Mirrors the `SvBumper` pattern — the lower
/// layer defines the trait, the layer above implements it, and the server
/// composition root wires the two together.
pub trait ReplicatedWriteObserver: Send + Sync {
    /// A `put` — or one entry of a batch — was applied for `realm_id`.
    fn on_replicated_put(&self, realm_id: &crate::core::RealmId, key: &[u8], value: &[u8]);
    /// A `delete` was applied for `realm_id`.
    fn on_replicated_delete(&self, realm_id: &crate::core::RealmId, key: &[u8]);
    /// The whole key-space was replaced (snapshot install). Implementors
    /// MUST rebuild their projections from `store`, this node's own storage.
    ///
    /// The read gate refuses every read for the whole install, so a read
    /// through the node's gated storage fails here: read `store`, which is
    /// not gated. Unlike the other callbacks this one runs on the blocking
    /// pool and may fail. The gate stays closed until it returns `Ok`
    /// (`cluster-consistency` R4); on `Err` the install fails, and the node
    /// refuses reads and credentials until it restarts.
    ///
    /// # Errors
    ///
    /// A projection could not be rebuilt.
    fn on_replicated_reset(
        &self,
        store: &dyn crate::storage::StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
    /// This node has just become the Raft leader (once per term it wins).
    ///
    /// Called from the cluster engine's leadership watch, and when the
    /// observer is registered on a node that already leads. Like the other
    /// callbacks it MUST be fast, non-blocking and infallible: an implementor
    /// records the event and acts on it elsewhere.
    fn on_leadership_acquired(&self);
}

/// Checks whether this node can unwrap the system realm's global signing
/// key with its own key-encryption key (KEK): the learner's side of the
/// promotion preflight (`cluster-membership-changes` design decision 3).
///
/// The cluster layer replicates the key's row but holds no KEK. Like
/// [`ReplicatedWriteObserver`], the identity layer implements this, and the
/// server composition root installs it with
/// [`ClusterEngine::set_signing_key_probe`]. Off the hot path: one storage
/// read and one decryption for each `GetNodeInfo` the leader sends.
/// Implementors MUST NOT log or return key material.
pub trait SigningKeyProbe: Send + Sync {
    /// Reads the key from `store`, this node's own storage (not gated by
    /// the read gate), and tries to unwrap it.
    fn check(&self, store: &dyn crate::storage::StorageEngine) -> SigningKeyCheck;
}

/// Records a committed membership change in the audit log
/// (`cluster-membership-changes` task 3.3).
///
/// The cluster layer holds no audit engine. Like [`SigningKeyProbe`], an
/// upper layer implements this: the protocol layer installs one with
/// [`ClusterEngine::set_membership_auditor`] when it attaches the engine to
/// its application state. The leader calls it once for each change an
/// operator's call made, and once for each joint configuration it finishes
/// for a previous leader (design decision 8), after the change commits, on
/// the blocking pool.
/// Implementors record best-effort and log a failure; they MUST NOT log the
/// caller's credentials (they receive none).
pub trait MembershipAuditor: Send + Sync {
    /// Records `change`.
    fn record(&self, change: &members::MembershipAudit);
}

pub use engine::{
    is_not_leader, ClusterBuildError, ClusterEngine, ClusterError, ClusterStorageAdapter,
    MembershipChange, StartUpReads, DEFAULT_MAX_WRITES_IN_FLIGHT,
};
pub use log_store::{ClusterIdentity, HearthLogReader, HearthLogStore};
pub use network::{HearthNetworkFactory, PeerFaults};
pub use node_info::{NodeInfo, SigningKeyCheck, BUILD_VERSION};
pub use server::{
    serve, serve_with_shutdown, IncomingRpcDispatch, LeaderRpcAnswer, NoopDispatch, PeerServer,
    RaftRpcHandler,
};
pub use state_machine::HearthStateMachine;
pub use types::{
    ClusterId, FollowerStamp, ForwardedWriteOutcome, HearthLogData, HearthLogResponse, HearthNode,
    HearthRaftConfig, RaftCommand,
};
pub use wire::{
    APPEND_BATCH_BYTES, MAX_COMMAND_BYTES, MAX_PEER_MESSAGE_BYTES, SNAPSHOT_CHUNK_BYTES,
};
