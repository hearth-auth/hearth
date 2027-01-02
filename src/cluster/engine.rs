use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use openraft::error::RaftError;
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest};
use openraft::{Config as RaftConfig, Membership, RaftMetrics, ServerState};
use tokio::task::spawn_blocking;
use tracing::{info, warn};

use crate::cluster::entry_pieces::{ArrivingEntry, EntryPiece};
use crate::cluster::leader_stamps::LeaderStamps;
use crate::cluster::log_store::{ClusterIdentity, HearthLogStore, RemovedMark};
use crate::cluster::network::{HearthNetworkFactory, LeaderForwarder, PeerFaults};
use crate::cluster::peer_identity::{FirstStart, PeerStanding};
use crate::cluster::peers_drift;
use crate::cluster::read_gate::{ReadGate, Refusal};
use crate::cluster::removal::{self, Removal};
use crate::cluster::runtime::ClusterRuntime;
use crate::cluster::server::{IncomingRpcDispatch, LeaderRpcAnswer};
use crate::cluster::settings::{Comparison, Differences};
use crate::cluster::state_machine::{HearthStateMachine, ObserverSlot, RetiredNodes};
use crate::cluster::types::{
    ClusterId, FollowerStamp, ForwardDeadline, HearthNode, HearthRaftConfig, RaftCommand,
    StoreDigest,
};
use crate::cluster::wire::{self, SNAPSHOT_CHUNK_BYTES};
use crate::cluster::ClusterConfig;
use crate::cluster::{AuditChainWriter, ReplicatedWriteObserver};
use crate::core::{Clock, RealmId};
use crate::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, Precondition, ScanEntry, StorageConfig,
    StorageEngine,
};

#[path = "engine_member_calls.rs"]
mod member_calls;
#[path = "engine_membership.rs"]
mod membership;
#[path = "engine_preflight.rs"]
mod preflight;

mod adapter;
mod audited;
mod clock_offset;
mod elections;
mod forming;
mod forwarding;
mod lag_monitor;
mod step_down;

#[cfg(test)]
pub(crate) use adapter::cluster_to_storage_err;
pub use adapter::{is_not_leader, ClusterStorageAdapter};
pub use membership::MembershipChange;

pub(crate) use clock_offset::CLOCK_OFFSET_LIMIT_MICROS;
use clock_offset::{min_in_flight_age, ClockOffset, ClockOffsetMonitor};
use lag_monitor::{note_append_entries, run_lag_monitor, LogReach};

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ClusterError {
    #[error("not the leader; redirect to {leader_addr}")]
    NotLeader { leader_addr: String },

    #[error("reads fenced ({cause}); redirect to {leader_addr}")]
    ReadsFenced {
        cause: ClusterUnavailableCause,
        leader_addr: String,
    },

    #[error("storage: {0}")]
    Storage(#[from] crate::storage::StorageError),

    #[error(
        "replicated write did not reach quorum commit within {timeout_ms} ms and its outcome \
         is unknown; leadership or quorum was most likely lost mid-write \
         (last known leader: {leader_addr})"
    )]
    WriteTimeout {
        timeout_ms: u64,
        leader_addr: String,
    },

    #[error(
        "the write was forwarded to the leader at {leader_addr} and its outcome is unknown \
         ({reason}); it may or may not have been applied — re-read before retrying"
    )]
    ForwardOutcomeUnknown { leader_addr: String, reason: String },

    #[error(
        "a new leader removed the write from this node's log before it committed; another node \
         may still hold it, so its outcome is unknown"
    )]
    CutOffFromLog,

    #[error("this node's Raft core stopped during the write ({reason}); its outcome is unknown")]
    StoppedDuringWrite { reason: String },

    #[error("the leader at {leader_addr} is at its write limit; retry shortly")]
    LeaderBusy { leader_addr: String },

    #[error("the leader at {leader_addr} refused the forwarded write: {reason}")]
    ForwardRejected { leader_addr: String, reason: String },

    #[error(
        "the write committed at log index {log_index} but this node did not apply it within \
         {timeout_ms} ms; it becomes visible here once replication catches up"
    )]
    NotAppliedLocally { log_index: u64, timeout_ms: u64 },

    #[error(
        "the write is about {size} bytes as a Raft entry, above the {limit}-byte limit for one \
         replicated write; split it"
    )]
    CommandTooLarge { size: usize, limit: usize },

    #[error("the cluster is already initialised: {0}")]
    AlreadyInitialized(String),

    #[error(
        "only node {designated}, the lowest node ID in cluster.peers, may initialise the \
         cluster; it does so itself at start-up. If it cannot start, remove it from \
         cluster.peers on every node before any node is initialised"
    )]
    NotTheInitialiser { designated: u64 },

    #[error(
        "this node has cluster.join_existing set: it joins a running cluster and never \
         initialises one. Add it from a member with `hearth cluster members add`"
    )]
    JoinsExisting,

    #[error(
        "not every peer is confirmed to hold the same data as this node ({peers}). A cluster does \
         not copy data that was there before it formed, so the nodes would differ for ever. If a \
         node holds data, choose the node whose data you want to keep, stop every node, copy its \
         data directory (without raft.db) to the others, and start them again. This node keeps asking and forms the cluster when every \
         peer answers and all match"
    )]
    PeerDataDiffers { peers: String },

    #[error(
        "this node has no record of a cluster, and node {peer} already belongs to one, so this \
         node ends before it takes part in it. If node {node_id} was a member and lost its data \
         directory, replace it by a new node ID with `hearth cluster members replace`. If it was \
         never a member, set cluster.join_existing and add it with `hearth cluster members add`"
    )]
    PeersHaveACluster { node_id: u64, peer: u64 },

    #[error(
        "node {peer} counts this node, {node_id}, as a voter of its cluster, and this node has no \
         record of that cluster: it lost its data directory, and with it votes and writes that it \
         had acknowledged. Do not start it under this ID again: replace it by a new node ID with \
         `hearth cluster members replace`"
    )]
    LostItsStore { node_id: u64, peer: u64 },

    #[error("this node is already stepping down")]
    StepDownInProgress,

    #[error("membership change refused: {0:?}")]
    MembershipRefused(crate::cluster::membership_plan::Refusal),

    #[error(
        "the membership change was proposed and its outcome is unknown ({reason}); re-read the \
         membership before retrying"
    )]
    MembershipOutcomeUnknown { reason: String },

    #[error("raft: {0}")]
    Raft(String),
}

struct Forwarding {
    client: LeaderForwarder,
    permits: tokio::sync::Semaphore,
    chain_writer: OnceLock<Weak<dyn AuditChainWriter>>,
    proposals: tokio::sync::Semaphore,
    all_proposals: u32,
    stamps: LeaderStamps,
    log_cuts: Arc<std::sync::atomic::AtomicU64>,
}

pub const MAX_CONCURRENT_FORWARDED_WRITES: usize = 256;

pub const DEFAULT_MAX_WRITES_IN_FLIGHT: usize = 128;

const FORWARD_GRACE: Duration = Duration::from_millis(ClusterConfig::FORWARD_GRACE_MS);

pub(crate) const ELECTION_TIMEOUT_MAX_MS: u64 = 3000;

const INSTALL_SNAPSHOT_TIMEOUT_MS: u64 = 15 * 60 * 1000;

fn raft_config() -> RaftConfig {
    RaftConfig {
        heartbeat_interval: ClusterConfig::RAFT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min: 1500,
        election_timeout_max: ELECTION_TIMEOUT_MAX_MS,
        snapshot_max_chunk_size: SNAPSHOT_CHUNK_BYTES,
        install_snapshot_timeout: INSTALL_SNAPSHOT_TIMEOUT_MS,
        enable_elect: false,
        ..RaftConfig::default()
    }
}

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ClusterBuildError {
    #[error("failed to open Raft log store: {0}")]
    LogStore(String),
    #[error("cannot read the file '{}' that {key} names: {reason}", path.display())]
    Tls {
        key: &'static str,
        path: std::path::PathBuf,
        reason: std::io::Error,
    },
    #[error("failed to initialise Raft: {0}")]
    RaftInit(String),
}

pub struct StartUpReads {
    gate: Option<Arc<ReadGate>>,
}

impl Drop for StartUpReads {
    fn drop(&mut self) {
        if let Some(gate) = &self.gate {
            gate.end_start_up();
        }
    }
}

pub const CONFIG_DIFFERS_WAY_OUT: &str =
    "put the same hearth.yaml on every node, then run `hearth config reload` on the leader, or \
     restart the other nodes without waiting for this one to become ready";

pub struct ClusterEngine {
    inner: Arc<EmbeddedStorageEngine>,
    pub(in crate::cluster) raft: Option<openraft::Raft<HearthRaftConfig>>,
    read_gate: Option<Arc<ReadGate>>,
    read_lag_threshold_ms: u64,
    write_timeout: Duration,
    self_node_id: Option<u64>,
    initial_members: Option<BTreeMap<u64, HearthNode>>,
    forming: Option<Arc<forming::Forming>>,
    arriving_entry: ArrivingEntry,
    observer_slot: Option<ObserverSlot>,
    forwarding: Option<Forwarding>,
    clock_offset: ClockOffsetMonitor,
    clock: Arc<dyn Clock>,
    cluster_identity: Option<Arc<ClusterIdentity>>,
    retired: Option<Arc<RetiredNodes>>,
    state_machine_alive: Option<Weak<()>>,
    membership: Option<membership::MembershipOps>,
    preflight: Option<preflight::Preflight>,
    removal: Option<Arc<Removal>>,
    join_existing: bool,
    peers_drift: Option<Arc<std::sync::atomic::AtomicBool>>,
    config_differs: std::sync::atomic::AtomicBool,
    pub(in crate::cluster) settings: Comparison,
    elections: Option<Arc<elections::Elections>>,
    runtime: Option<ClusterRuntime>,
}

impl ClusterEngine {
    pub fn single_node(inner: Arc<EmbeddedStorageEngine>) -> Self {
        Self {
            clock: inner.clock(),
            inner,
            raft: None,
            read_gate: None,
            read_lag_threshold_ms: ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS,
            write_timeout: Duration::from_millis(ClusterConfig::DEFAULT_WRITE_TIMEOUT_MS),
            self_node_id: None,
            initial_members: None,
            forming: None,
            arriving_entry: ArrivingEntry::default(),
            observer_slot: None,
            forwarding: None,
            clock_offset: ClockOffsetMonitor::default(),
            cluster_identity: None,
            retired: None,
            state_machine_alive: None,
            membership: None,
            preflight: None,
            removal: None,
            join_existing: false,
            peers_drift: None,
            config_differs: false.into(),
            settings: Comparison::default(),
            elections: None,
            runtime: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_read_gate(inner: Arc<EmbeddedStorageEngine>, gate: Arc<ReadGate>) -> Self {
        Self {
            read_gate: Some(gate),
            ..Self::single_node(inner)
        }
    }

    #[must_use = "the exemption ends when the guard drops"]
    pub fn start_up_reads(&self) -> StartUpReads {
        if let Some(gate) = &self.read_gate {
            gate.begin_start_up();
        }
        StartUpReads {
            gate: self.read_gate.clone(),
        }
    }

    pub fn set_replicated_write_observer(&self, observer: &Arc<dyn ReplicatedWriteObserver>) {
        if let Some(slot) = &self.observer_slot {
            if !slot.set(observer) {
                warn!("replicated-write observer already set; ignoring second registration");
                return;
            }
            if let Some(raft) = &self.raft {
                if raft.metrics().borrow().state == ServerState::Leader {
                    observer.on_leadership_acquired();
                }
            }
        }
    }

    pub fn set_audit_chain_writer(&self, writer: &Arc<dyn AuditChainWriter>) {
        if let Some(forwarding) = &self.forwarding {
            if forwarding.chain_writer.set(Arc::downgrade(writer)).is_err() {
                warn!("audit-chain writer already set; ignoring second registration");
            }
        }
    }

    pub async fn build_clustered(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
    ) -> Result<Self, ClusterBuildError> {
        Self::build_on_its_runtime(inner, config, storage_config, None).await
    }

    pub async fn build_clustered_with_peer_faults(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
        faults: Arc<PeerFaults>,
    ) -> Result<Self, ClusterBuildError> {
        Self::build_on_its_runtime(inner, config, storage_config, Some(faults)).await
    }

    async fn build_on_its_runtime(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
        faults: Option<Arc<PeerFaults>>,
    ) -> Result<Self, ClusterBuildError> {
        let runtime = ClusterRuntime::start()
            .map_err(|e| ClusterBuildError::RaftInit(format!("cannot start its threads: {e}")))?;
        let (config, storage_config) = (config.clone(), storage_config.clone());
        let built = runtime
            .handle()
            .spawn(async move {
                Self::build_clustered_inner(inner, &config, &storage_config, faults).await
            })
            .await
            .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))??;
        Ok(Self {
            runtime: Some(runtime),
            ..built
        })
    }

    pub fn runtime(&self) -> tokio::runtime::Handle {
        self.runtime
            .as_ref()
            .map_or_else(tokio::runtime::Handle::current, ClusterRuntime::handle)
    }

    async fn build_clustered_inner(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
        faults: Option<Arc<PeerFaults>>,
    ) -> Result<Self, ClusterBuildError> {
        let raft_db_path = storage_config.data_dir.join("raft.db");
        let mut log_store = HearthLogStore::open(&raft_db_path, &inner.sealed_files())
            .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;

        let sm_engine = Arc::clone(&inner);
        let observer_slot = ObserverSlot::default();
        let threshold = config
            .read_lag_threshold_ms
            .unwrap_or(ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS);
        let read_gate = Arc::new(ReadGate::new(threshold));
        let (state_machine, held) =
            open_state(&mut log_store, sm_engine, &observer_slot, &raft_db_path).await?;
        let state_machine = state_machine.with_read_gate(Arc::clone(&read_gate));
        let retired = state_machine.retired_nodes();
        let state_machine_alive = state_machine.alive();

        let cluster_identity = log_store
            .cluster_identity()
            .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;
        if let Some(held) = &held {
            held.tell(&cluster_identity);
        }
        let (removal, removed_mark) = open_removal(&log_store).await?;

        let network_factory = build_network_factory(config, &cluster_identity, &read_gate, faults)
            .await?
            .with_removal(Arc::clone(&removal));
        let membership = membership::MembershipOps::new(&network_factory);
        let preflight = preflight::Preflight::new(network_factory.node_info_client());
        let forming = Arc::new(forming::Forming::new(
            held,
            network_factory.node_info_client(),
        ));
        let (asks_when_silent, asks_for_a_leader) = (
            network_factory.node_info_client(),
            network_factory.node_info_client(),
        );
        let acks = network_factory.peer_acks();
        let forwarding = new_forwarding(&network_factory, &log_store, threshold);

        let seen_members = network_factory.seen_members();
        let raft = new_raft(config.node_id, network_factory, log_store, state_machine).await?;
        let _ = seen_members.set(raft.metrics());
        removal::start(
            &raft,
            config.node_id,
            &removal,
            removed_mark,
            &retired,
            asks_when_silent,
        );
        let peers_drift = peers_drift::start(&raft, config);

        let elections =
            elections::Elections::start(&raft, &read_gate, &removal, asks_for_a_leader, acks);

        let write_timeout = write_timeout_of(config);

        tokio::spawn(run_lag_monitor(
            raft.clone(),
            Arc::clone(&read_gate),
            threshold,
        ));
        tokio::spawn(watch_leadership(
            raft.clone(),
            observer_slot.clone(),
            membership.clone(),
            write_timeout,
        ));

        let initial_members = initial_members_of(config);
        forming::start(&raft, &cluster_identity, &forming, config, &initial_members).await?;

        info!(
            node_id = config.node_id,
            peer_address = %config.peer_address,
            read_lag_threshold_ms = threshold,
            write_timeout_ms = write_timeout.as_millis(),
            "ClusterEngine initialised in cluster mode"
        );

        Ok(Self {
            clock: inner.clock(),
            inner,
            raft: Some(raft),
            read_gate: Some(read_gate),
            read_lag_threshold_ms: threshold,
            write_timeout,
            self_node_id: Some(config.node_id),
            initial_members: Some(initial_members),
            forming: Some(forming),
            arriving_entry: ArrivingEntry::default(),
            observer_slot: Some(observer_slot),
            forwarding: Some(forwarding),
            clock_offset: ClockOffsetMonitor::default(),
            cluster_identity: Some(cluster_identity),
            retired: Some(retired),
            state_machine_alive: Some(state_machine_alive),
            membership: Some(membership),
            preflight: Some(preflight),
            removal: Some(removal),
            join_existing: config.join_existing,
            peers_drift: Some(peers_drift),
            config_differs: false.into(),
            settings: Comparison::default(),
            elections: Some(elections),
            runtime: None,
        })
    }

    pub async fn initialize_cluster(
        &self,
        members: BTreeMap<u64, HearthNode>,
    ) -> Result<(), ClusterError> {
        let (Some(raft), Some(identity), Some(forming), Some(node_id)) = (
            self.raft.as_ref(),
            self.cluster_identity.as_ref(),
            self.forming.as_ref(),
            self.self_node_id,
        ) else {
            return Err(ClusterError::Raft(
                "cannot initialise cluster on a single-node engine".to_string(),
            ));
        };
        if self.join_existing {
            return Err(ClusterError::JoinsExisting);
        }
        initialize_with_cluster_id(raft, identity, forming, node_id, members)
            .await
            .map(|_| ())
    }

    pub fn cluster_id(&self) -> Option<ClusterId> {
        self.cluster_identity.as_ref().and_then(|c| c.get())
    }

    pub fn raft_metrics(&self) -> Option<RaftMetrics<u64, HearthNode>> {
        self.raft.as_ref().map(|r| r.metrics().borrow().clone())
    }

    pub async fn shutdown(&self) {
        if let Some(raft) = &self.raft {
            if let Err(e) = raft.shutdown().await {
                warn!(error = %e, "Raft core did not shut down cleanly");
            }
        }
    }

    pub fn end_reason(&self) -> Option<String> {
        self.forming.as_ref()?.end_reason()
    }

    pub async fn must_end(&self) -> String {
        let never_joins = async {
            match &self.forming {
                Some(forming) => forming.ended().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            reason = never_joins => reason,
            reason = self.core_stopped() => format!(
                "this node's Raft core stopped, so it can no longer take part in its cluster: \
                 {reason}. The process ends so that its supervisor starts it again. If it stops \
                 again, look for a full or failing disk under `storage.data_dir`"
            ),
        }
    }

    async fn core_stopped(&self) -> String {
        let Some(raft) = &self.raft else {
            return std::future::pending().await;
        };
        let mut reports = raft.metrics();
        loop {
            if let Err(e) = &reports.borrow_and_update().running_state {
                return e.to_string();
            }
            if reports.changed().await.is_err() {
                return "it ended without a reason".to_string();
            }
        }
    }

    pub fn read_lag_threshold_ms(&self) -> u64 {
        self.read_lag_threshold_ms
    }

    pub fn node_id(&self) -> Option<u64> {
        self.self_node_id
    }

    pub fn accepts_writes(&self) -> bool {
        let Some(raft) = self.raft.as_ref() else {
            return true;
        };
        let metrics = raft.metrics().borrow().clone();
        metrics.current_leader == Some(metrics.id)
    }

    pub fn not_ready_reason(&self) -> Option<&'static str> {
        if self.removal.as_ref().is_some_and(|r| r.is_removed()) {
            return Some("removed");
        }
        let leader = self.raft.as_ref().and_then(|raft| {
            let metrics = raft.metrics();
            let state_machine_gone = self
                .state_machine_alive
                .as_ref()
                .is_some_and(|alive| alive.strong_count() == 0);
            let log_half_written = self
                .cluster_identity
                .as_ref()
                .is_some_and(|identity| identity.log_is_half_written());
            if state_machine_gone || log_half_written || metrics.has_changed().is_err() {
                return Some("raft_stopped");
            }
            let m = metrics.borrow();
            if waits_as_learner(m.id, m.membership_config.membership(), self.join_existing) {
                return Some("learner");
            }
            leader_gap(
                m.id,
                m.current_leader,
                m.millis_since_quorum_ack,
                m.membership_config.membership().voter_ids().count(),
            )
        });
        leader
            .or_else(|| {
                let gate = self.read_gate.as_ref()?;
                gate.refusal_at(gate.now_ms()).map(|refusal| match refusal {
                    Refusal::NotInContact => "not_in_contact",
                    Refusal::ReplicationLag => "replication_lag",
                    Refusal::InstallingSnapshot => "installing_snapshot",
                })
            })
            .or_else(|| self.config_differs().then_some("config_differs"))
            .or_else(|| self.settings.not_ready_reason())
    }

    pub fn settings_differ(&self) -> Differences {
        self.settings.found()
    }

    pub(in crate::cluster) fn leader_id(&self) -> Option<u64> {
        self.raft.as_ref()?.metrics().borrow().current_leader
    }

    pub fn config_differs(&self) -> bool {
        self.config_differs
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn set_config_differs(&self, differs: bool) -> bool {
        self.config_differs
            .swap(differs, std::sync::atomic::Ordering::AcqRel)
    }

    pub fn peers_drift(&self) -> bool {
        self.peers_drift
            .as_ref()
            .is_some_and(|drift| drift.load(std::sync::atomic::Ordering::Acquire))
    }

    pub fn joined(&self) -> bool {
        if self.removal.as_ref().is_some_and(|r| r.is_removed()) {
            return true;
        }
        self.raft.as_ref().is_none_or(|raft| {
            let metrics = raft.metrics();
            let m = metrics.borrow();
            m.membership_config.membership().get_node(&m.id).is_some()
        })
    }

    fn heard_from_leader(&self, leader_quorum_ack_age_ms: Option<u64>) {
        if let Some(removal) = &self.removal {
            removal.heard_from_leader();
        }
        if let Some(elections) = &self.elections {
            elections.heard_from_leader(leader_quorum_ack_age_ms);
        }
    }

    pub fn initial_members(&self) -> Option<&BTreeMap<u64, HearthNode>> {
        self.initial_members.as_ref()
    }

    pub async fn compact_log(&self) -> Result<u64, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(|| {
            ClusterError::Raft("compact_log called on a single-node engine".to_string())
        })?;
        let applied = raft.metrics().borrow().last_applied.map_or(0, |l| l.index);
        raft.trigger()
            .snapshot()
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?;
        let upto = raft
            .wait(Some(self.write_timeout))
            .metrics(
                |m| m.snapshot.is_some_and(|s| s.index >= applied),
                "a snapshot of every applied entry",
            )
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .snapshot
            .map_or(applied, |s| s.index);
        raft.trigger()
            .purge_log(upto)
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?;
        raft.wait(Some(self.write_timeout))
            .metrics(
                |m| m.purged.is_some_and(|p| p.index >= upto),
                "the log purged up to the snapshot",
            )
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?;
        Ok(upto)
    }

    fn current_leader_addr(&self) -> String {
        let Some(raft) = &self.raft else {
            return "unknown".to_string();
        };
        let metrics = raft.metrics().borrow().clone();
        let Some(leader_id) = metrics.current_leader else {
            return "unknown".to_string();
        };
        for (id, node) in metrics.membership_config.nodes() {
            if *id == leader_id {
                return node.addr.clone();
            }
        }
        "unknown".to_string()
    }

    pub(super) fn leader_timestamp_now(&self) -> i64 {
        self.clock.now().as_micros()
    }

    fn note_clock_offset(&self, req: &AppendEntriesRequest<HearthRaftConfig>) {
        let now = self.leader_timestamp_now();
        let Some(age) = min_in_flight_age(req, now) else {
            return;
        };
        match self.clock_offset.observe(age, now) {
            Some(ClockOffset::LeaderAhead { ms }) => warn!(
                offset_ms = ms,
                "clock offset from the leader exceeds 1 s: the leader's clock is ahead of this \
                 node's — ensure NTP is configured"
            ),
            Some(ClockOffset::FollowerAhead { ms }) => warn!(
                offset_ms = ms,
                "clock offset from the leader may exceed 1 s: for 30 s no entry arrived less than \
                 offset_ms after the leader proposed it, so this node's clock may be ahead — \
                 ensure NTP is configured"
            ),
            None => {}
        }
    }

    pub(crate) fn reads_ok(&self) -> bool {
        self.read_gate.as_ref().is_none_or(|gate| gate.allows())
    }

    fn reads_fenced(&self) -> ClusterError {
        let refusal = self
            .read_gate
            .as_ref()
            .and_then(|gate| gate.refusal_at(gate.now_ms()));
        let cause = match refusal {
            Some(Refusal::ReplicationLag) => ClusterUnavailableCause::ReplicationLag,
            Some(Refusal::InstallingSnapshot) => ClusterUnavailableCause::InstallingSnapshot,
            Some(Refusal::NotInContact) | None => ClusterUnavailableCause::NotInContact,
        };
        ClusterError::ReadsFenced {
            cause,
            leader_addr: self.current_leader_addr(),
        }
    }

    fn read_inline<T>(
        &self,
        read: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Result<T, ClusterError> {
        if !self.reads_ok() {
            return Err(self.reads_fenced());
        }
        read(&self.inner).map_err(ClusterError::Storage)
    }

    pub async fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, ClusterError> {
        if !self.reads_ok() {
            return Err(self.reads_fenced());
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        spawn_blocking(move || inner.get(&realm_id, &key))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), ClusterError> {
        if self.raft.is_some() {
            return self
                .propose(RaftCommand::Put {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm: realm_id.clone(),
                    key: key.to_vec(),
                    value: value.to_vec(),
                })
                .await;
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        let value = value.to_vec();
        spawn_blocking(move || inner.put(&realm_id, &key, &value))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), ClusterError> {
        if self.raft.is_some() {
            return self
                .propose(RaftCommand::Delete {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm: realm_id.clone(),
                    key: key.to_vec(),
                })
                .await;
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        spawn_blocking(move || inner.delete(&realm_id, &key))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, ClusterError> {
        if !self.reads_ok() {
            return Err(self.reads_fenced());
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let start = start.to_vec();
        let end = end.to_vec();
        spawn_blocking(move || inner.scan(&realm_id, &start, &end))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), ClusterError> {
        if self.raft.is_some() {
            return self
                .propose(RaftCommand::Batch {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm: realm_id.clone(),
                    entries: entries.to_vec(),
                })
                .await;
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let entries = entries.to_vec();
        spawn_blocking(move || inner.put_batch(&realm_id, &entries))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), ClusterError> {
        if self.raft.is_some() {
            return self
                .propose(RaftCommand::WriteBatch {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm: realm_id.clone(),
                    puts: puts.to_vec(),
                    deletes: deletes.to_vec(),
                })
                .await;
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let puts = puts.to_vec();
        let deletes = deletes.to_vec();
        spawn_blocking(move || inner.write_batch(&realm_id, &puts, &deletes))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub fn read_snapshot(
        &self,
    ) -> Result<Option<Arc<dyn StorageEngine>>, crate::storage::StorageError> {
        self.inner.read_snapshot()
    }

    pub async fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, ClusterError> {
        if self.raft.is_some() {
            let resp = self
                .propose_with_response(RaftCommand::PutIfAbsent {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm: realm_id.clone(),
                    key: key.to_vec(),
                    value: value.to_vec(),
                })
                .await?;
            return Ok(resp.success);
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        let value = value.to_vec();
        spawn_blocking(move || inner.put_if_absent(&realm_id, &key, &value))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, ClusterError> {
        let (realm, conditions, puts, deletes) = (
            realm_id.clone(),
            conditions.to_vec(),
            puts.to_vec(),
            deletes.to_vec(),
        );
        if self.raft.is_some() {
            let resp = self
                .propose_with_response(RaftCommand::WriteBatchIf {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm,
                    conditions,
                    puts,
                    deletes,
                })
                .await?;
            return Ok(resp.success);
        }
        let inner = Arc::clone(&self.inner);
        spawn_blocking(move || inner.write_batch_if(&realm, &conditions, &puts, &deletes))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub async fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, ClusterError> {
        if self.raft.is_some() {
            let resp = self
                .propose_with_response(RaftCommand::IncrementU64 {
                    leader_timestamp: self.leader_timestamp_now(),
                    realm: realm_id.clone(),
                    key: key.to_vec(),
                })
                .await?;
            if !resp.success {
                return Err(ClusterError::Storage(
                    crate::storage::StorageError::DeserializationFailed {
                        reason: "the replicated counter is corrupted; the increment was refused"
                            .to_string(),
                    },
                ));
            }
            return crate::storage::decode_u64_counter(Some(&resp.payload))
                .map_err(ClusterError::Storage);
        }
        let inner = Arc::clone(&self.inner);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        spawn_blocking(move || inner.increment_u64(&realm_id, &key))
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?
            .map_err(ClusterError::Storage)
    }

    pub(crate) fn list_realms(
        &self,
    ) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }

    pub(crate) fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    pub(crate) fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }

    pub(crate) fn flush_memtable(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.flush_memtable()
    }
}

impl IncomingRpcDispatch for ClusterEngine {
    fn cluster_id(&self) -> Option<ClusterId> {
        ClusterEngine::cluster_id(self)
    }

    fn peer_standing(&self, node: u64) -> PeerStanding {
        let (Some(raft), Some(retired)) = (self.raft.as_ref(), self.retired.as_ref()) else {
            return PeerStanding::Pristine;
        };
        let metrics = raft.metrics();
        let metrics = metrics.borrow();
        let membership = metrics.membership_config.membership();
        if membership.nodes().next().is_none() {
            PeerStanding::Pristine
        } else if membership.get_node(&node).is_some() {
            PeerStanding::Member
        } else if retired.load().contains(&node) {
            PeerStanding::Retired
        } else {
            PeerStanding::NotAMember
        }
    }

    fn expect_cluster_id(&self) {
        if let Some(identity) = &self.cluster_identity {
            identity.expect();
        }
    }

    fn unshared_data(&self) -> Option<StoreDigest> {
        self.cluster_identity.as_ref()?.unshared_data()
    }

    fn first_start(&self) -> FirstStart {
        let forming = self.forming.as_ref();
        forming.map_or(FirstStart::Over, |forming| forming.first_start())
    }

    fn lost_its_store(&self, peer: u64) {
        if let (Some(forming), Some(node_id)) = (&self.forming, self.self_node_id) {
            forming.end(&ClusterError::LostItsStore { node_id, peer });
        }
    }

    async fn adopt_cluster_id(
        &self,
        id: ClusterId,
        formed_from: Option<StoreDigest>,
    ) -> Result<ClusterId, String> {
        let identity = self
            .cluster_identity
            .as_ref()
            .ok_or("Raft not initialised")?;
        identity
            .adopt(id, formed_from)
            .await
            .map_err(|e| e.to_string())
    }

    async fn append_entries(
        &self,
        payload: &[u8],
        leader_quorum_ack_age_ms: Option<u64>,
        follower_stamp_echo: Option<FollowerStamp>,
        leader_stamp: Option<FollowerStamp>,
        arrived: std::time::Instant,
        piece: Option<EntryPiece>,
    ) -> Result<LeaderRpcAnswer, String> {
        let raft = self.raft.as_ref().ok_or("Raft not initialised")?;
        let mut req: AppendEntriesRequest<HearthRaftConfig> = wire::decode(payload)?;
        self.note_clock_offset(&req);
        let entry_bytes_held = self.arriving_entry.take_in(piece, &mut req)?;
        let gate = self.read_gate.as_ref().ok_or("Raft not initialised")?;
        let contact_ms = gate.echoed_ms_at(follower_stamp_echo, gate.ms_at(arrived));
        let reach = LogReach::of(&req);
        let leader = req.vote.leader_id.node_id;
        let resp = raft.append_entries(req).await.map_err(|e| e.to_string())?;
        note_append_entries(gate, contact_ms, leader_quorum_ack_age_ms, reach, &resp);
        let accepted = matches!(
            resp,
            openraft::raft::AppendEntriesResponse::Success
                | openraft::raft::AppendEntriesResponse::PartialSuccess(_)
        );
        if let Some(forming) = self.forming.as_ref().filter(|_| accepted) {
            forming.joined();
        }
        if !matches!(resp, openraft::raft::AppendEntriesResponse::HigherVote(_)) {
            self.heard_from_leader(leader_quorum_ack_age_ms);
            if let (Some(forwarding), Some(stamp)) = (self.forwarding.as_ref(), leader_stamp) {
                forwarding.stamps.note(leader, stamp);
            }
        }
        Ok(LeaderRpcAnswer {
            payload: wire::encode(&resp)?,
            accepted,
            follower_stamp: Some(gate.stamp()),
            entry_bytes_held,
        })
    }

    async fn vote(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let raft = self.raft.as_ref().ok_or("Raft not initialised")?;
        if self.removal.as_ref().is_some_and(|r| r.is_removed()) {
            return Err("this node was removed from the cluster and does not vote".to_string());
        }
        let req: VoteRequest<u64> = wire::decode(payload)?;
        let resp = raft.vote(req).await.map_err(|e| e.to_string())?;
        wire::encode(&resp)
    }

    async fn install_snapshot(&self, payload: &[u8]) -> Result<LeaderRpcAnswer, String> {
        let raft = self.raft.as_ref().ok_or("Raft not initialised")?;
        let req: InstallSnapshotRequest<HearthRaftConfig> =
            wire::decode::<wire::WireInstallSnapshot>(payload)?.into();
        let sender_vote = req.vote;
        let resp = raft
            .install_snapshot(req)
            .await
            .map_err(|e| e.to_string())?;
        let accepted = sender_vote >= resp.vote;
        if accepted {
            if let Some(forming) = &self.forming {
                forming.joined();
            }
            self.heard_from_leader(Some(0));
        }
        Ok(LeaderRpcAnswer {
            payload: wire::encode(&resp)?,
            accepted,
            follower_stamp: None,
            entry_bytes_held: None,
        })
    }

    async fn forward_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        let outcome = self.serve_forwarded_write(payload, deadline).await;
        wire::encode(&outcome)
    }

    async fn forward_audited_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        let outcome = self.serve_audited_write(payload, deadline).await;
        wire::encode(&outcome)
    }

    async fn node_info(&self) -> Result<crate::cluster::NodeInfo, String> {
        self.local_node_info().await
    }

    fn has_leader(&self) -> bool {
        self.elections
            .as_ref()
            .is_some_and(|elections| elections.has_leader())
    }

    async fn take_leadership(&self, leader: u64) -> Result<(), String> {
        self.campaign_for(leader).await
    }

    async fn forward_membership_change(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        let outcome = self.serve_forwarded_members_call(payload, deadline).await?;
        wire::encode(&outcome)
    }
}

async fn initialize_with_cluster_id(
    raft: &openraft::Raft<HearthRaftConfig>,
    identity: &ClusterIdentity,
    forming: &forming::Forming,
    node_id: u64,
    members: BTreeMap<u64, HearthNode>,
) -> Result<ClusterId, ClusterError> {
    let initialised = raft
        .is_initialized()
        .await
        .map_err(|e| ClusterError::Raft(e.to_string()))?;
    if initialised {
        return Err(ClusterError::AlreadyInitialized(
            "this node already holds a Raft log or vote".to_string(),
        ));
    }
    if let Some(&designated) = members.keys().next() {
        if designated != node_id {
            return Err(ClusterError::NotTheInitialiser { designated });
        }
    }
    forming.check_peers(node_id, &members).await?;
    let cluster_id = identity
        .adopt(ClusterId::random(), identity.store_digest())
        .await
        .map_err(|e| ClusterError::Raft(format!("cannot persist the cluster ID: {e}")))?;
    raft.initialize(members).await.map_err(|e| match e {
        RaftError::APIError(openraft::error::InitializeError::NotAllowed(not_allowed)) => {
            ClusterError::AlreadyInitialized(not_allowed.to_string())
        }
        other => ClusterError::Raft(other.to_string()),
    })?;
    Ok(cluster_id)
}

fn refuse_restart_without_applied_state(
    last_purged: Option<openraft::LogId<u64>>,
) -> Result<(), ClusterBuildError> {
    match last_purged {
        None => Ok(()),
        Some(purged) => Err(ClusterBuildError::RaftInit(format!(
            "this node's Raft log is purged through index {} but its data directory holds no \
             persisted applied state (it was written by an earlier Hearth release, which kept \
             its applied state and membership in memory only, or an interrupted snapshot \
             install cleared it): it cannot be restarted in place, and the older build cannot \
             restart it either. Do not move its data directory aside to bring the node back \
             with an empty one under the same node id: raft.db holds this node's Raft vote, \
             and a node that forgets its vote can help elect a second leader in one term \
             (docs/dev/CONSISTENCY.md G9). Rebuild the cluster from the backup taken before \
             the upgrade, which also works when no node can start (every node's log was \
             purged, as in the full-cluster restart this release requires). Restore it \
             offline with `hearth backup restore` into one empty data \
             directory and copy that directory to every node before the new cluster first \
             starts; restoring into a cluster that has already started leaves every realm \
             empty under a new id (see the upgrading guide, \"Upgrading a cluster whose Raft \
             logs were purged\")",
            purged.index
        ))),
    }
}

fn refuse_restart_without_raft_log(raft_db: &std::path::Path) -> ClusterBuildError {
    ClusterBuildError::RaftInit(format!(
        "this node's store holds the state of a cluster, but its Raft log '{}' is missing or \
         empty. That file held the node's vote, and a node that forgets its vote can help elect a \
         second leader in one term, so this node must not rejoin under its old node ID. Put the \
         file back if it was only moved. Otherwise replace the node: start it with an empty data \
         directory, a new node ID and `cluster.join_existing: true`, and run \
         `hearth cluster members replace` on a running member (docs/guides/clustering.md, \
         \"Replace a dead voter\")",
        raft_db.display()
    ))
}

fn write_timeout_of(config: &ClusterConfig) -> Duration {
    Duration::from_millis(
        config
            .write_timeout_ms
            .unwrap_or(ClusterConfig::DEFAULT_WRITE_TIMEOUT_MS),
    )
}

fn new_forwarding(
    network: &HearthNetworkFactory,
    log_store: &HearthLogStore,
    threshold: u64,
) -> Forwarding {
    let places = lag_monitor::writes_below_the_gate(threshold);
    Forwarding {
        client: network.leader_forwarder(),
        permits: tokio::sync::Semaphore::new(MAX_CONCURRENT_FORWARDED_WRITES),
        chain_writer: OnceLock::new(),
        proposals: tokio::sync::Semaphore::new(places),
        all_proposals: u32::try_from(places).unwrap_or(u32::MAX),
        stamps: LeaderStamps::default(),
        log_cuts: log_store.cuts(),
    }
}

fn initial_members_of(config: &ClusterConfig) -> BTreeMap<u64, HearthNode> {
    let peers = if config.join_existing {
        &[][..]
    } else {
        &config.peers[..]
    };
    std::iter::once((config.node_id, config.peer_address.clone()))
        .chain(peers.iter().map(|p| (p.id, p.address.clone())))
        .map(|(id, addr)| (id, HearthNode { addr }))
        .collect()
}

fn waits_as_learner(
    id: u64,
    membership: &Membership<u64, HearthNode>,
    join_existing: bool,
) -> bool {
    !membership.voter_ids().any(|voter| voter == id)
        && (join_existing || membership.get_node(&id).is_some())
}

fn leader_gap(
    id: u64,
    current_leader: Option<u64>,
    millis_since_quorum_ack: Option<u64>,
    voters: usize,
) -> Option<&'static str> {
    match current_leader {
        None => Some("no_leader"),
        Some(leader) if leader == id && voters > 1 => match millis_since_quorum_ack {
            Some(ms) if ms <= ELECTION_TIMEOUT_MAX_MS => None,
            _ => Some("no_quorum"),
        },
        Some(_) => None,
    }
}

async fn new_raft(
    node_id: u64,
    network_factory: HearthNetworkFactory,
    log_store: HearthLogStore,
    state_machine: HearthStateMachine,
) -> Result<openraft::Raft<HearthRaftConfig>, ClusterBuildError> {
    let raft_config = Arc::new(
        raft_config()
            .validate()
            .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?,
    );
    openraft::Raft::<HearthRaftConfig>::new(
        node_id,
        raft_config,
        network_factory,
        log_store,
        state_machine,
    )
    .await
    .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))
}

async fn open_removal(
    log_store: &HearthLogStore,
) -> Result<(Arc<Removal>, RemovedMark), ClusterBuildError> {
    let mark = log_store.removed_mark();
    let reader = mark.clone();
    let removed = spawn_blocking(move || reader.is_set())
        .await
        .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?
        .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;
    Ok((Arc::new(Removal::new(removed)), mark))
}

async fn open_state(
    log_store: &mut HearthLogStore,
    store: Arc<EmbeddedStorageEngine>,
    observer: &ObserverSlot,
    raft_db_path: &std::path::Path,
) -> Result<(HearthStateMachine, Option<forming::HeldData>), ClusterBuildError> {
    let log_state = openraft::storage::RaftLogStorage::get_log_state(log_store)
        .await
        .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;
    let last_purged = log_state.last_purged_log_id;
    let vote = openraft::storage::RaftLogStorage::read_vote(log_store)
        .await
        .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;
    let log_is_empty = log_state.last_log_id.is_none() && vote.is_none();
    let (observer, state_store) = (observer.clone(), Arc::clone(&store));
    let state_machine =
        spawn_blocking(move || HearthStateMachine::open(state_store, observer, last_purged))
            .await
            .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?
            .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?;
    if state_machine.has_no_applied_state() {
        refuse_restart_without_applied_state(last_purged)?;
    } else if log_is_empty {
        return Err(refuse_restart_without_raft_log(raft_db_path));
    }
    if !log_is_empty {
        return Ok((state_machine, None));
    }
    let held = spawn_blocking(move || forming::HeldData::of(&*store))
        .await
        .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?
        .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?;
    Ok((state_machine, Some(held)))
}

async fn read_tls(
    (key, path): (&'static str, &std::path::Path),
) -> Result<Vec<u8>, ClusterBuildError> {
    tokio::fs::read(path)
        .await
        .map_err(|reason| ClusterBuildError::Tls {
            key,
            path: path.to_path_buf(),
            reason,
        })
}

async fn build_network_factory(
    config: &ClusterConfig,
    cluster_identity: &Arc<ClusterIdentity>,
    read_gate: &Arc<ReadGate>,
    faults: Option<Arc<PeerFaults>>,
) -> Result<HearthNetworkFactory, ClusterBuildError> {
    let [cert, key, ca] = config.tls_files();
    let (cert_pem, key_pem, ca_pem) = (
        read_tls(cert).await?,
        read_tls(key).await?,
        read_tls(ca).await?,
    );
    let network_factory = HearthNetworkFactory::new(
        config.node_id,
        Arc::clone(cluster_identity),
        cert_pem,
        key_pem,
        ca_pem,
    )
    .with_read_gate(Arc::clone(read_gate));
    Ok(match faults {
        Some(f) => network_factory.with_peer_faults(f),
        None => network_factory,
    })
}

async fn watch_leadership(
    raft: openraft::Raft<HearthRaftConfig>,
    observer: ObserverSlot,
    membership: membership::MembershipOps,
    write_timeout: Duration,
) {
    let mut metrics = raft.metrics();
    let mut led_term: Option<u64> = None;
    loop {
        let won = {
            let m = metrics.borrow_and_update();
            let won = m.state == ServerState::Leader && led_term != Some(m.current_term);
            if won {
                led_term = Some(m.current_term);
            }
            won.then_some(m.current_term)
        };
        if let Some(term) = won {
            if let Some(observer) = observer.get() {
                observer.on_leadership_acquired();
            }
            membership.finish_joint(&raft, term, write_timeout);
            step_down::send_first_heartbeats(raft.clone());
        }
        if metrics.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
