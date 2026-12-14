use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use openraft::error::{ClientWriteError, RaftError};
use openraft::metrics::WaitError;
use openraft::raft::ClientWriteResponse;
use openraft::raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest};
use openraft::{Config as RaftConfig, EntryPayload, Membership, RaftMetrics, ServerState};
use tokio::task::spawn_blocking;
use tracing::{info, warn};

use crate::cluster::log_store::{ClusterIdentity, HearthLogStore, RemovedMark};
use crate::cluster::network::{ForwardFailure, HearthNetworkFactory, LeaderForwarder, PeerFaults};
use crate::cluster::peer_identity::PeerStanding;
use crate::cluster::peers_drift;
use crate::cluster::read_gate::{leader_contact, LeaderContact, ReadGate, Refusal};
use crate::cluster::removal::{self, Removal};
use crate::cluster::server::{IncomingRpcDispatch, LeaderRpcAnswer};
use crate::cluster::state_machine::{HearthStateMachine, RetiredNodes};
use crate::cluster::types::{
    ClusterId, FollowerStamp, ForwardedWriteOutcome, HearthLogResponse, HearthNode,
    HearthRaftConfig, RaftCommand,
};
use crate::cluster::wire::{self, MAX_COMMAND_BYTES, SNAPSHOT_CHUNK_BYTES};
use crate::cluster::ClusterConfig;
use crate::cluster::ReplicatedWriteObserver;
use crate::core::{Clock, RealmId};
use crate::metrics::ForwardedWriteOutcomeLabel;
use crate::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine,
};

#[path = "engine_member_calls.rs"]
mod member_calls;
#[path = "engine_membership.rs"]
mod membership;
#[path = "engine_preflight.rs"]
mod preflight;

pub use membership::MembershipChange;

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

    #[error("the leader at {leader_addr} is at its forwarded-write limit; retry shortly")]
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

fn check_command_size(cmd: &RaftCommand) -> Result<(), ClusterError> {
    let size = cmd.wire_size_estimate();
    if size > MAX_COMMAND_BYTES {
        return Err(ClusterError::CommandTooLarge {
            size,
            limit: MAX_COMMAND_BYTES,
        });
    }
    Ok(())
}

enum LocalProposal {
    NotLeader(Option<u64>),
    Failed(ClusterError),
}

enum ForwardAttempt {
    Committed {
        log_index: u64,
        response: HearthLogResponse,
    },
    Retryable(Option<u64>),
    Failed(ClusterError),
}

struct Forwarding {
    client: LeaderForwarder,
    permits: tokio::sync::Semaphore,
}

pub const MAX_CONCURRENT_FORWARDED_WRITES: usize = 256;

pub const DEFAULT_MAX_WRITES_IN_FLIGHT: usize = 32;

const FORWARD_GRACE: Duration = Duration::from_secs(2);

const MAX_ROUTING_ROUNDS: usize = 4;

pub(crate) const ELECTION_TIMEOUT_MAX_MS: u64 = 3000;

const INSTALL_SNAPSHOT_TIMEOUT_MS: u64 = 15 * 60 * 1000;

fn raft_config() -> RaftConfig {
    RaftConfig {
        heartbeat_interval: ClusterConfig::RAFT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min: 1500,
        election_timeout_max: ELECTION_TIMEOUT_MAX_MS,
        snapshot_max_chunk_size: SNAPSHOT_CHUNK_BYTES,
        install_snapshot_timeout: INSTALL_SNAPSHOT_TIMEOUT_MS,
        ..RaftConfig::default()
    }
}

#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ClusterBuildError {
    #[error("failed to open Raft log store: {0}")]
    LogStore(String),
    #[error("failed to read TLS material: {0}")]
    Tls(#[from] std::io::Error),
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

pub struct ClusterEngine {
    inner: Arc<EmbeddedStorageEngine>,
    raft: Option<openraft::Raft<HearthRaftConfig>>,
    read_gate: Option<Arc<ReadGate>>,
    read_lag_threshold_ms: u64,
    write_timeout: Duration,
    self_node_id: Option<u64>,
    initial_members: Option<BTreeMap<u64, HearthNode>>,
    observer_slot: Option<Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>>>,
    forwarding: Option<Forwarding>,
    clock_offset: ClockOffsetMonitor,
    clock: Arc<dyn Clock>,
    cluster_identity: Option<Arc<ClusterIdentity>>,
    retired: Option<Arc<RetiredNodes>>,
    membership: Option<membership::MembershipOps>,
    preflight: Option<preflight::Preflight>,
    removal: Option<Arc<Removal>>,
    join_existing: bool,
    peers_drift: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl ClusterEngine {
    const STEP_DOWN_WAIT: Duration = Duration::from_secs(20);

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
            observer_slot: None,
            forwarding: None,
            clock_offset: ClockOffsetMonitor::default(),
            cluster_identity: None,
            retired: None,
            membership: None,
            preflight: None,
            removal: None,
            join_existing: false,
            peers_drift: None,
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

    pub fn set_replicated_write_observer(&self, observer: Arc<dyn ReplicatedWriteObserver>) {
        if let Some(slot) = &self.observer_slot {
            if slot.set(Arc::clone(&observer)).is_err() {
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

    pub async fn build_clustered(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
    ) -> Result<Self, ClusterBuildError> {
        Self::build_clustered_inner(inner, config, storage_config, None).await
    }

    pub async fn build_clustered_with_peer_faults(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
        faults: Arc<PeerFaults>,
    ) -> Result<Self, ClusterBuildError> {
        Self::build_clustered_inner(inner, config, storage_config, Some(faults)).await
    }

    async fn build_clustered_inner(
        inner: Arc<EmbeddedStorageEngine>,
        config: &ClusterConfig,
        storage_config: &StorageConfig,
        faults: Option<Arc<PeerFaults>>,
    ) -> Result<Self, ClusterBuildError> {
        let raft_db_path = storage_config.data_dir.join("raft.db");
        let mut log_store = HearthLogStore::open(&raft_db_path)
            .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;

        let sm_engine = Arc::clone(&inner);
        let observer_slot: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>> =
            Arc::new(OnceLock::new());
        let threshold = config
            .read_lag_threshold_ms
            .unwrap_or(ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS);
        let read_gate = Arc::new(ReadGate::new(threshold));
        let last_purged = openraft::storage::RaftLogStorage::get_log_state(&mut log_store)
            .await
            .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?
            .last_purged_log_id;
        let slot = Arc::clone(&observer_slot);
        let state_machine = tokio::task::spawn_blocking(move || {
            HearthStateMachine::open(sm_engine, slot, last_purged)
        })
        .await
        .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?
        .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?
        .with_read_gate(Arc::clone(&read_gate));
        let retired = state_machine.retired_nodes();
        if state_machine.has_no_applied_state() {
            refuse_restart_without_applied_state(last_purged)?;
        }

        let cluster_identity = log_store
            .cluster_identity()
            .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;
        let (removal, removed_mark) = open_removal(&log_store).await?;

        let network_factory = build_network_factory(config, &cluster_identity, &read_gate, faults)
            .await?
            .with_removal(Arc::clone(&removal));
        let membership = membership::MembershipOps::new(&network_factory);
        let preflight = preflight::Preflight::new(network_factory.node_info_client());
        let asks_when_silent = network_factory.node_info_client();
        let forwarding = Forwarding {
            client: network_factory.leader_forwarder(),
            permits: tokio::sync::Semaphore::new(MAX_CONCURRENT_FORWARDED_WRITES),
        };

        let raft = new_raft(config.node_id, network_factory, log_store, state_machine).await?;
        removal::start(
            &raft,
            config.node_id,
            &removal,
            removed_mark,
            &retired,
            asks_when_silent,
        );
        let peers_drift = peers_drift::start(&raft, config);

        let write_timeout = write_timeout_of(config);

        tokio::spawn(run_lag_monitor(
            raft.clone(),
            Arc::clone(&read_gate),
            threshold,
        ));
        tokio::spawn(watch_leadership(
            raft.clone(),
            Arc::clone(&observer_slot),
            membership.clone(),
            write_timeout,
        ));

        let initial_members = initial_members_of(config);
        Self::self_initialise_if_designated(&raft, &cluster_identity, config, &initial_members)
            .await;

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
            observer_slot: Some(observer_slot),
            forwarding: Some(forwarding),
            clock_offset: ClockOffsetMonitor::default(),
            cluster_identity: Some(cluster_identity),
            retired: Some(retired),
            membership: Some(membership),
            preflight: Some(preflight),
            removal: Some(removal),
            join_existing: config.join_existing,
            peers_drift: Some(peers_drift),
        })
    }

    async fn self_initialise_if_designated(
        raft: &openraft::Raft<HearthRaftConfig>,
        cluster_identity: &ClusterIdentity,
        config: &ClusterConfig,
        initial_members: &BTreeMap<u64, HearthNode>,
    ) {
        let designated_initialiser = initial_members.keys().copied().min();
        if !config.join_existing
            && !config.peers.is_empty()
            && designated_initialiser == Some(config.node_id)
        {
            match raft.is_initialized().await {
                Ok(false) => match initialize_with_cluster_id(
                    raft,
                    cluster_identity,
                    config.node_id,
                    initial_members.clone(),
                )
                .await
                {
                    Ok(cluster_id) => info!(
                        node_id = config.node_id,
                        members = initial_members.len(),
                        %cluster_id,
                        "cold cluster: Raft membership initialised from cluster.peers"
                    ),
                    Err(e) => warn!(
                        node_id = config.node_id,
                        error = %e,
                        "cold cluster: self-initialisation refused; the cluster may need an \
                         explicit POST /admin/cluster/bootstrap"
                    ),
                },
                Ok(true) => {}
                Err(e) => warn!(
                    error = %e,
                    "could not read Raft initialisation state; skipping self-initialisation"
                ),
            }
        }
    }

    pub async fn initialize_cluster(
        &self,
        members: BTreeMap<u64, HearthNode>,
    ) -> Result<(), ClusterError> {
        let (Some(raft), Some(identity), Some(node_id)) = (
            self.raft.as_ref(),
            self.cluster_identity.as_ref(),
            self.self_node_id,
        ) else {
            return Err(ClusterError::Raft(
                "cannot initialise cluster on a single-node engine".to_string(),
            ));
        };
        if self.join_existing {
            return Err(ClusterError::JoinsExisting);
        }
        initialize_with_cluster_id(raft, identity, node_id, members)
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
        leader.or_else(|| {
            let gate = self.read_gate.as_ref()?;
            gate.refusal_at(gate.now_ms()).map(|refusal| match refusal {
                Refusal::NotInContact => "not_in_contact",
                Refusal::ReplicationLag => "replication_lag",
                Refusal::InstallingSnapshot => "installing_snapshot",
            })
        })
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

    fn heard_from_leader(&self) {
        if let Some(removal) = &self.removal {
            removal.heard_from_leader();
        }
    }

    pub fn initial_members(&self) -> Option<&BTreeMap<u64, HearthNode>> {
        self.initial_members.as_ref()
    }

    pub async fn transfer_leadership(&self) -> Result<u64, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(|| {
            ClusterError::Raft("transfer_leadership called on single-node engine".to_string())
        })?;

        let my_id = {
            let metrics = raft.metrics().borrow().clone();
            if metrics.state != ServerState::Leader {
                return Err(ClusterError::NotLeader {
                    leader_addr: self.current_leader_addr(),
                });
            }
            metrics.id
        };

        raft.runtime_config().heartbeat(false);
        raft.runtime_config().elect(false);

        let result = tokio::time::timeout(Self::STEP_DOWN_WAIT, async {
            loop {
                tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                let metrics = raft.metrics().borrow().clone();
                if metrics.state == ServerState::Leader {
                    continue;
                }
                if let Some(leader_id) = metrics.current_leader {
                    if leader_id != my_id {
                        return leader_id;
                    }
                }
            }
        })
        .await;

        raft.runtime_config().elect(true);
        raft.runtime_config().heartbeat(true);

        result.map_err(|_| {
            ClusterError::Raft(format!(
                "leadership step-down did not complete within {} s: this node is still the \
                 leader and no replacement was elected. A voter must be reachable and \
                 up-to-date enough to win an election; check /admin/cluster/status for \
                 unhealthy peers",
                Self::STEP_DOWN_WAIT.as_secs()
            ))
        })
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

    fn leader_timestamp_now(&self) -> i64 {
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

    async fn propose(&self, cmd: RaftCommand) -> Result<(), ClusterError> {
        self.propose_with_response(cmd).await.map(|_| ())
    }

    async fn propose_with_response(
        &self,
        cmd: RaftCommand,
    ) -> Result<HearthLogResponse, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(|| {
            ClusterError::Raft("propose called on single-node engine".to_string())
        })?;
        check_command_size(&cmd)?;
        let deadline = tokio::time::Instant::now() + self.write_timeout + FORWARD_GRACE;
        let mut forwards = 0_u8;
        let mut refused_by: Option<u64> = None;
        let mut named: Option<u64> = None;

        for _ in 0..MAX_ROUTING_ROUNDS {
            let hint = match self.propose_local(raft, cmd.clone()).await {
                Ok(resp) => return Ok(resp.data),
                Err(LocalProposal::NotLeader(hint)) => hint,
                Err(LocalProposal::Failed(e)) => return Err(e),
            };
            let Some(forwarding) = self.forwarding.as_ref() else {
                return Err(ClusterError::NotLeader {
                    leader_addr: self.current_leader_addr(),
                });
            };
            let leader = match named.take().or(hint).filter(|l| Some(*l) != refused_by) {
                Some(leader) => leader,
                None => self.await_leader(raft, refused_by, deadline).await?,
            };
            if Some(leader) == self.self_node_id {
                continue;
            }
            self.await_cluster_id(deadline).await?;
            let leader_addr = self.node_addr(leader);
            forwards += 1;
            match self
                .forward_once(forwarding, leader, &leader_addr, &cmd, deadline)
                .await
            {
                ForwardAttempt::Committed {
                    log_index,
                    response,
                } => {
                    let applied = self.await_applied(raft, log_index).await;
                    crate::metrics::metrics().record_forwarded_write(if applied.is_ok() {
                        ForwardedWriteOutcomeLabel::Committed
                    } else {
                        ForwardedWriteOutcomeLabel::NotAppliedLocally
                    });
                    applied?;
                    return Ok(response);
                }
                ForwardAttempt::Retryable(next) if forwards < 2 => {
                    refused_by = Some(leader);
                    named = next;
                }
                ForwardAttempt::Retryable(_) => {
                    return Err(ClusterError::NotLeader { leader_addr });
                }
                ForwardAttempt::Failed(e) => return Err(e),
            }
        }
        Err(ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        })
    }

    async fn propose_local(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        cmd: RaftCommand,
    ) -> Result<ClientWriteResponse<HearthRaftConfig>, LocalProposal> {
        let Ok(outcome) = tokio::time::timeout(self.write_timeout, raft.client_write(cmd)).await
        else {
            let timeout_ms = u64::try_from(self.write_timeout.as_millis()).unwrap_or(u64::MAX);
            let leader_addr = self.current_leader_addr();
            warn!(
                timeout_ms,
                leader_addr = %leader_addr,
                "replicated write did not reach quorum commit within the configured bound"
            );
            return Err(LocalProposal::Failed(ClusterError::WriteTimeout {
                timeout_ms,
                leader_addr,
            }));
        };
        outcome.map_err(|e| match e {
            RaftError::APIError(ClientWriteError::ForwardToLeader(fwd)) => {
                LocalProposal::NotLeader(fwd.leader_id)
            }
            other => LocalProposal::Failed(ClusterError::Raft(other.to_string())),
        })
    }

    async fn await_leader(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        exclude: Option<u64>,
        deadline: tokio::time::Instant,
    ) -> Result<u64, ClusterError> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let found = raft
            .wait(Some(remaining))
            .metrics(
                |m| m.current_leader.is_some_and(|l| Some(l) != exclude),
                "a leader to forward a write to",
            )
            .await;
        match found.ok().and_then(|m| m.current_leader) {
            Some(leader) => Ok(leader),
            None => Err(ClusterError::NotLeader {
                leader_addr: self.current_leader_addr(),
            }),
        }
    }

    async fn await_cluster_id(&self, deadline: tokio::time::Instant) -> Result<(), ClusterError> {
        let Some(identity) = self.cluster_identity.as_ref() else {
            return Ok(());
        };
        if identity.await_forwardable(deadline).await {
            return Ok(());
        }
        warn!(
            "a leader offered this node a cluster ID that it has not adopted within the write \
             bound; no write was forwarded"
        );
        Err(ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        })
    }

    fn node_addr(&self, node: u64) -> String {
        let Some(raft) = &self.raft else {
            return "unknown".to_string();
        };
        let metrics = raft.metrics().borrow().clone();
        let addr = metrics
            .membership_config
            .nodes()
            .find(|(id, _)| **id == node)
            .map_or_else(|| "unknown".to_string(), |(_, n)| n.addr.clone());
        addr
    }

    async fn forward_once(
        &self,
        forwarding: &Forwarding,
        leader: u64,
        leader_addr: &str,
        cmd: &RaftCommand,
        deadline: tokio::time::Instant,
    ) -> ForwardAttempt {
        let (attempt, label) = self
            .forward_once_unrecorded(forwarding, leader, leader_addr, cmd, deadline)
            .await;
        if let Some(label) = label {
            crate::metrics::metrics().record_forwarded_write(label);
        }
        attempt
    }

    async fn forward_once_unrecorded(
        &self,
        forwarding: &Forwarding,
        leader: u64,
        leader_addr: &str,
        cmd: &RaftCommand,
        deadline: tokio::time::Instant,
    ) -> (ForwardAttempt, Option<ForwardedWriteOutcomeLabel>) {
        use ForwardedWriteOutcomeLabel as L;
        let payload = match wire::encode(cmd) {
            Ok(p) => p,
            Err(e) => {
                return (
                    ForwardAttempt::Failed(ClusterError::Raft(format!(
                        "could not encode a write to forward: {e}"
                    ))),
                    Some(L::Rejected),
                )
            }
        };
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        let unknown = |reason: String| {
            ForwardAttempt::Failed(ClusterError::ForwardOutcomeUnknown {
                leader_addr: leader_addr.to_string(),
                reason,
            })
        };
        let answer = match forwarding
            .client
            .forward(leader, leader_addr, payload, timeout)
            .await
        {
            Ok(answer) => answer,
            Err(ForwardFailure::NotSent(e)) => {
                warn!(leader, leader_addr, error = %e, "could not reach the leader to forward a write");
                return (ForwardAttempt::Retryable(None), Some(L::Unreachable));
            }
            Err(ForwardFailure::Unsupported(e)) => {
                return (
                    ForwardAttempt::Failed(ClusterError::ForwardRejected {
                        leader_addr: leader_addr.to_string(),
                        reason: format!(
                            "the leader runs a Hearth build without follower write forwarding \
                             ({e}); mixed-version clusters are not supported"
                        ),
                    }),
                    Some(L::Rejected),
                );
            }
            Err(ForwardFailure::Unknown(e)) => {
                warn!(
                    leader,
                    leader_addr,
                    error = %e,
                    "lost the leader's answer to a forwarded write; its outcome is unknown"
                );
                return (unknown(e.to_string()), Some(L::OutcomeUnknown));
            }
        };
        match wire::decode::<ForwardedWriteOutcome>(&answer) {
            Ok(ForwardedWriteOutcome::Committed {
                log_index,
                response,
            }) => (
                ForwardAttempt::Committed {
                    log_index,
                    response,
                },
                None,
            ),
            Ok(ForwardedWriteOutcome::NotLeader { leader_id }) => {
                (ForwardAttempt::Retryable(leader_id), Some(L::NotLeader))
            }
            Ok(ForwardedWriteOutcome::Busy) => (
                ForwardAttempt::Failed(ClusterError::LeaderBusy {
                    leader_addr: leader_addr.to_string(),
                }),
                Some(L::Busy),
            ),
            Ok(ForwardedWriteOutcome::Rejected { reason }) => (
                ForwardAttempt::Failed(ClusterError::ForwardRejected {
                    leader_addr: leader_addr.to_string(),
                    reason,
                }),
                Some(L::Rejected),
            ),
            Ok(ForwardedWriteOutcome::Unknown { reason }) => {
                (unknown(reason), Some(L::OutcomeUnknown))
            }
            Err(_) => (
                unknown("the leader's answer could not be decoded".to_string()),
                Some(L::OutcomeUnknown),
            ),
        }
    }

    async fn await_applied(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        log_index: u64,
    ) -> Result<(), ClusterError> {
        match raft
            .wait(Some(self.write_timeout))
            .applied_index_at_least(Some(log_index), "a forwarded write to apply locally")
            .await
        {
            Ok(_) => Ok(()),
            Err(WaitError::Timeout(..)) => Err(ClusterError::NotAppliedLocally {
                log_index,
                timeout_ms: u64::try_from(self.write_timeout.as_millis()).unwrap_or(u64::MAX),
            }),
            Err(WaitError::ShuttingDown) => Err(ClusterError::Raft(
                "this node's Raft core stopped while a forwarded write was being applied"
                    .to_string(),
            )),
        }
    }

    async fn serve_forwarded_write(&self, payload: &[u8]) -> ForwardedWriteOutcome {
        let (Some(raft), Some(forwarding)) = (self.raft.as_ref(), self.forwarding.as_ref()) else {
            return ForwardedWriteOutcome::Rejected {
                reason: "this node does not run in cluster mode".to_string(),
            };
        };
        let Ok(_permit) = forwarding.permits.try_acquire() else {
            return ForwardedWriteOutcome::Busy;
        };
        let Ok(cmd) = wire::decode::<RaftCommand>(payload) else {
            return ForwardedWriteOutcome::Rejected {
                reason: "the forwarded command could not be decoded (are all nodes on the same \
                         Hearth build?)"
                    .to_string(),
            };
        };
        if let Err(e) = check_command_size(&cmd) {
            return ForwardedWriteOutcome::Rejected {
                reason: e.to_string(),
            };
        }
        if raft.metrics().borrow().running_state.is_err() {
            return ForwardedWriteOutcome::NotLeader { leader_id: None };
        }
        let cmd = cmd.restamped(self.leader_timestamp_now());
        match self.propose_local(raft, cmd).await {
            Ok(resp) => ForwardedWriteOutcome::Committed {
                log_index: resp.log_id.index,
                response: resp.data,
            },
            Err(LocalProposal::NotLeader(leader_id)) => ForwardedWriteOutcome::NotLeader {
                leader_id: leader_id.filter(|l| Some(*l) != self.self_node_id),
            },
            Err(LocalProposal::Failed(e)) => ForwardedWriteOutcome::Unknown {
                reason: e.to_string(),
            },
        }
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

    async fn adopt_cluster_id(&self, id: ClusterId) -> Result<ClusterId, String> {
        let identity = self
            .cluster_identity
            .as_ref()
            .ok_or("Raft not initialised")?;
        identity.adopt(id).await.map_err(|e| e.to_string())
    }

    async fn append_entries(
        &self,
        payload: &[u8],
        leader_quorum_ack_age_ms: Option<u64>,
        follower_stamp_echo: Option<FollowerStamp>,
        arrived: std::time::Instant,
    ) -> Result<LeaderRpcAnswer, String> {
        let raft = self.raft.as_ref().ok_or("Raft not initialised")?;
        let req: AppendEntriesRequest<HearthRaftConfig> = wire::decode(payload)?;
        self.note_clock_offset(&req);
        let gate = self.read_gate.as_ref().ok_or("Raft not initialised")?;
        let contact_ms = gate.echoed_ms_at(follower_stamp_echo, gate.ms_at(arrived));
        let reach = LogReach::of(&req);
        let resp = raft.append_entries(req).await.map_err(|e| e.to_string())?;
        note_append_entries(gate, contact_ms, leader_quorum_ack_age_ms, reach, &resp);
        let accepted = matches!(
            resp,
            openraft::raft::AppendEntriesResponse::Success
                | openraft::raft::AppendEntriesResponse::PartialSuccess(_)
        );
        if !matches!(resp, openraft::raft::AppendEntriesResponse::HigherVote(_)) {
            self.heard_from_leader();
        }
        Ok(LeaderRpcAnswer {
            payload: wire::encode(&resp)?,
            accepted,
            follower_stamp: Some(gate.stamp()),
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
            self.heard_from_leader();
        }
        Ok(LeaderRpcAnswer {
            payload: wire::encode(&resp)?,
            accepted,
            follower_stamp: None,
        })
    }

    async fn forward_write(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let outcome = self.serve_forwarded_write(payload).await;
        wire::encode(&outcome)
    }

    async fn node_info(&self) -> Result<crate::cluster::NodeInfo, String> {
        self.local_node_info().await
    }

    async fn forward_membership_change(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let outcome = self.serve_forwarded_members_call(payload).await?;
        wire::encode(&outcome)
    }
}

async fn initialize_with_cluster_id(
    raft: &openraft::Raft<HearthRaftConfig>,
    identity: &ClusterIdentity,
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
    let cluster_id = identity
        .adopt(ClusterId::random())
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

async fn run_lag_monitor(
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

const MAX_LEADER_ACK_AGE_MS: u64 = ELECTION_TIMEOUT_MAX_MS - 1_000;

fn note_append_entries(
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
struct LogReach {
    leader_commit: Option<u64>,
    last: Option<u64>,
}

impl LogReach {
    fn of(req: &AppendEntriesRequest<HearthRaftConfig>) -> Self {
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

fn accepted_through_commit(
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
struct MonitorTick {
    lag_ms: u64,
    contact: LeaderContact,
    quorum_ack_ago_ms: Option<u64>,
    reported_after_ms: Option<u64>,
    now_ms: u64,
}

fn apply_monitor_tick(gate: &ReadGate, tick: &MonitorTick, threshold_ms: u64) -> bool {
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

pub(crate) fn compute_lag_ms(metrics: &RaftMetrics<u64, HearthNode>) -> u64 {
    let log_idx = metrics.last_log_index.unwrap_or(0);
    let applied_idx = metrics.last_applied.as_ref().map(|l| l.index).unwrap_or(0);
    if log_idx > applied_idx {
        (log_idx - applied_idx).saturating_mul(5)
    } else {
        0
    }
}

fn write_timeout_of(config: &ClusterConfig) -> Duration {
    Duration::from_millis(
        config
            .write_timeout_ms
            .unwrap_or(ClusterConfig::DEFAULT_WRITE_TIMEOUT_MS),
    )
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

const CLOCK_OFFSET_LIMIT_MICROS: i64 = 1_000_000;

const CLOCK_OFFSET_WINDOW_MICROS: i64 = 30_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClockOffset {
    LeaderAhead { ms: u64 },
    FollowerAhead { ms: u64 },
}

fn min_in_flight_age(req: &AppendEntriesRequest<HearthRaftConfig>, now_micros: i64) -> Option<i64> {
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

#[cfg(test)]
fn check_clock_skew(payload: &[u8], now: i64) -> Option<i64> {
    let req = wire::decode::<AppendEntriesRequest<HearthRaftConfig>>(payload).ok()?;
    min_in_flight_age(&req, now)
}

#[derive(Debug, Default)]
struct ClockOffsetMonitor {
    window: std::sync::Mutex<Option<OffsetWindow>>,
}

#[derive(Debug, Clone, Copy)]
struct OffsetWindow {
    start_micros: i64,
    min_age_micros: i64,
}

impl ClockOffsetMonitor {
    fn observe(&self, min_age_micros: i64, now_micros: i64) -> Option<ClockOffset> {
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

pub struct ClusterStorageAdapter {
    engine: Arc<ClusterEngine>,
    writes_in_flight: AtomicUsize,
    max_writes_in_flight: usize,
}

impl ClusterStorageAdapter {
    pub fn new(engine: Arc<ClusterEngine>) -> Self {
        Self::with_max_writes_in_flight(engine, DEFAULT_MAX_WRITES_IN_FLIGHT)
    }

    pub fn with_max_writes_in_flight(engine: Arc<ClusterEngine>, max: usize) -> Self {
        let max = max.max(1);
        #[allow(clippy::cast_precision_loss)]
        crate::metrics::metrics()
            .storage_write_permits
            .set(max as f64);
        Self {
            engine,
            writes_in_flight: AtomicUsize::new(0),
            max_writes_in_flight: max,
        }
    }

    fn try_start_write(&self, ceiling: usize) -> Option<WriteInFlight<'_>> {
        #[allow(deprecated)]
        self.writes_in_flight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < ceiling).then_some(n + 1)
            })
            .ok()?;
        Some(WriteInFlight::counted(&self.writes_in_flight))
    }

    fn audit_write_ceiling(&self) -> usize {
        self.max_writes_in_flight.saturating_mul(2)
    }

    fn single_node_write<T>(
        &self,
        write: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Option<Result<T, crate::storage::StorageError>> {
        self.single_node_write_below(self.max_writes_in_flight, write)
    }

    fn single_node_write_below<T>(
        &self,
        ceiling: usize,
        write: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Option<Result<T, crate::storage::StorageError>> {
        if self.engine.raft.is_some() {
            return None;
        }
        let Some(_in_flight) = self.try_start_write(ceiling) else {
            crate::metrics::metrics().storage_writes_shed_total.inc();
            return Some(Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                reason: format!(
                    "{ceiling} single-node writes already in progress (storage.max_writes_in_flight)"
                ),
            }));
        };
        Some(tokio::task::block_in_place(|| write(&self.engine.inner)))
    }

    fn point_read<T>(
        &self,
        read: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Result<T, crate::storage::StorageError> {
        if self.engine.raft.is_none() {
            return self
                .engine
                .read_inline(read)
                .map_err(cluster_to_storage_err);
        }
        tokio::task::block_in_place(|| self.engine.read_inline(read))
            .map_err(cluster_to_storage_err)
    }
}

struct WriteInFlight<'a>(&'a AtomicUsize);

impl<'a> WriteInFlight<'a> {
    fn counted(count: &'a AtomicUsize) -> Self {
        crate::metrics::metrics().storage_writes_in_flight.inc();
        Self(count)
    }
}

impl Drop for WriteInFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
        crate::metrics::metrics().storage_writes_in_flight.dec();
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

async fn build_network_factory(
    config: &ClusterConfig,
    cluster_identity: &Arc<ClusterIdentity>,
    read_gate: &Arc<ReadGate>,
    faults: Option<Arc<PeerFaults>>,
) -> Result<HearthNetworkFactory, ClusterBuildError> {
    let cert_pem = tokio::fs::read(&config.tls_cert_path).await?;
    let key_pem = tokio::fs::read(&config.tls_key_path).await?;
    let ca_pem = tokio::fs::read(&config.tls_ca_cert_path).await?;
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
    observer: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>>,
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
        }
        if metrics.changed().await.is_err() {
            return;
        }
    }
}

pub fn is_not_leader(err: &crate::storage::StorageError) -> bool {
    matches!(
        err,
        crate::storage::StorageError::ClusterUnavailable {
            cause: crate::storage::ClusterUnavailableCause::NoLeader,
            ..
        }
    )
}

pub(crate) fn cluster_to_storage_err(e: ClusterError) -> crate::storage::StorageError {
    use crate::storage::{ClusterUnavailableCause as Cause, StorageError};
    let unavailable = |cause, e: &ClusterError| StorageError::ClusterUnavailable {
        cause,
        reason: format!("raft: {e}"),
    };
    match e {
        ClusterError::Storage(se) => se,
        ClusterError::NotLeader { .. } => unavailable(Cause::NoLeader, &e),
        ClusterError::LeaderBusy { .. } => unavailable(Cause::LeaderBusy, &e),
        ClusterError::ReadsFenced { cause, .. } => unavailable(cause, &e),
        ClusterError::WriteTimeout { .. }
        | ClusterError::ForwardOutcomeUnknown { .. }
        | ClusterError::NotAppliedLocally { .. }
        | ClusterError::MembershipOutcomeUnknown { .. } => {
            StorageError::ClusterWriteOutcomeUnknown {
                reason: format!("raft: {e}"),
            }
        }
        e @ (ClusterError::CommandTooLarge { .. }
        | ClusterError::ForwardRejected { .. }
        | ClusterError::AlreadyInitialized(_)
        | ClusterError::NotTheInitialiser { .. }
        | ClusterError::JoinsExisting
        | ClusterError::MembershipRefused(_)) => {
            StorageError::Io(std::io::Error::other(format!("raft: {e}")))
        }
        ClusterError::Raft(msg) => StorageError::Io(std::io::Error::other(format!("raft: {msg}"))),
    }
}

impl StorageEngine for ClusterStorageAdapter {
    fn accepts_writes(&self) -> bool {
        self.engine.accepts_writes()
    }

    fn serves_reads(&self) -> Result<(), crate::storage::StorageError> {
        if self.engine.reads_ok() {
            Ok(())
        } else {
            Err(cluster_to_storage_err(self.engine.reads_fenced()))
        }
    }

    fn put_node_local(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.engine.inner.put(realm_id, key, value)
    }

    fn delete_node_local(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.engine.inner.delete(realm_id, key)
    }

    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.point_read(|inner| inner.get(realm_id, key))
    }

    fn get_uncached(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.point_read(|inner| inner.get_uncached(realm_id, key))
    }

    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(|inner| inner.put(realm_id, key, value)) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        let value = value.to_vec();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { engine.put(&realm_id, &key, &value).await })
        })
        .map_err(cluster_to_storage_err)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(|inner| inner.delete(realm_id, key)) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { engine.delete(&realm_id, &key).await })
        })
        .map_err(cluster_to_storage_err)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.scan(realm_id, start, end))
        })
        .map_err(cluster_to_storage_err)
    }

    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.scan_keys(realm_id, start, end))
        })
        .map_err(cluster_to_storage_err)
    }

    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<(), crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.visit_keys(realm_id, start, end, visit))
        })
        .map_err(cluster_to_storage_err)
    }

    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut crate::storage::EntryVisitor<'_>,
    ) -> Result<(), crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.visit_entries(realm_id, start, end, visit))
        })
        .map_err(cluster_to_storage_err)
    }

    fn count_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        cap: u64,
    ) -> Result<u64, crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.count_prefix(realm_id, prefix, cap))
        })
        .map_err(cluster_to_storage_err)
    }

    fn scan_prefix_paged(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        offset: u64,
        limit: u32,
        cap: u64,
    ) -> Result<(Vec<ScanEntry>, u64), crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.scan_prefix_paged(realm_id, prefix, offset, limit, cap))
        })
        .map_err(cluster_to_storage_err)
    }

    fn is_write_fenced(&self) -> bool {
        self.engine.inner.is_write_fenced()
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(|inner| inner.put_batch(realm_id, entries)) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let entries = entries.to_vec();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { engine.put_batch(&realm_id, &entries).await })
        })
        .map_err(cluster_to_storage_err)
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<crate::storage::StorageDurabilityHandle, crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(|inner| inner.enqueue_batch(realm_id, entries)) {
            return done;
        }
        self.put_batch(realm_id, entries)?;
        Ok(crate::storage::StorageDurabilityHandle(
            crate::storage::StorageDurabilityHandleKind::Immediate,
        ))
    }

    fn enqueue_audit_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<crate::storage::StorageDurabilityHandle, crate::storage::StorageError> {
        if let Some(done) = self.single_node_write_below(self.audit_write_ceiling(), |inner| {
            inner.enqueue_batch(realm_id, entries)
        }) {
            return done;
        }
        self.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(
        &self,
        handle: crate::storage::StorageDurabilityHandle,
    ) -> Result<(), crate::storage::StorageError> {
        let _in_flight = self.engine.raft.is_none().then(|| {
            self.writes_in_flight.fetch_add(1, Ordering::SeqCst);
            WriteInFlight::counted(&self.writes_in_flight)
        });
        tokio::task::block_in_place(|| self.engine.inner.await_batch_durable(handle))
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        if let Some(done) =
            self.single_node_write(|inner| inner.write_batch(realm_id, puts, deletes))
        {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let puts = puts.to_vec();
        let deletes = deletes.to_vec();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { engine.write_batch(&realm_id, &puts, &deletes).await })
        })
        .map_err(cluster_to_storage_err)
    }

    fn read_snapshot(
        &self,
    ) -> Result<Option<Arc<dyn StorageEngine>>, crate::storage::StorageError> {
        self.engine.read_snapshot()
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        if let Some(done) =
            self.single_node_write(|inner| inner.put_if_absent(realm_id, key, value))
        {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        let value = value.to_vec();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { engine.put_if_absent(&realm_id, &key, &value).await })
        })
        .map_err(cluster_to_storage_err)
    }

    fn enqueue_batch_if_absent(
        &self,
        realm_id: &RealmId,
        guard_key: &[u8],
        guard_value: &[u8],
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<crate::storage::StorageDurabilityHandle>, crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(|inner| {
            inner.enqueue_batch_if_absent(realm_id, guard_key, guard_value, entries)
        }) {
            return done;
        }
        if !self.put_if_absent(realm_id, guard_key, guard_value)? {
            return Ok(None);
        }
        self.enqueue_batch(realm_id, entries).map(Some)
    }

    fn increment_u64(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<u64, crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(|inner| inner.increment_u64(realm_id, key)) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { engine.increment_u64(&realm_id, &key).await })
        })
        .map_err(cluster_to_storage_err)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, crate::storage::StorageError> {
        self.engine.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.engine.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.engine.complete_snapshot_restore()
    }

    fn flush_memtable(&self) -> Result<(), crate::storage::StorageError> {
        self.engine.flush_memtable()
    }
}

#[cfg(test)]
mod tests {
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

    use openraft::{CommittedLeaderId, LogId, ServerState, StoredMembership, Vote};
    use tempfile::tempdir;
    use uuid::Uuid;

    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    fn make_realm() -> RealmId {
        RealmId::new(Uuid::new_v4())
    }

    #[test]
    fn leader_gap_requires_a_leader_and_a_leader_requires_a_recent_quorum() {
        assert_eq!(leader_gap(2, Some(1), None, 3), None);
        assert_eq!(leader_gap(2, None, None, 3), Some("no_leader"));
        assert_eq!(leader_gap(1, Some(1), Some(0), 3), None);
        assert_eq!(
            leader_gap(1, Some(1), Some(ELECTION_TIMEOUT_MAX_MS), 3),
            None
        );
        assert_eq!(
            leader_gap(1, Some(1), Some(ELECTION_TIMEOUT_MAX_MS + 1), 3),
            Some("no_quorum")
        );
        assert_eq!(leader_gap(1, Some(1), None, 3), Some("no_quorum"));
        assert_eq!(leader_gap(1, Some(1), None, 1), None);
    }

    #[test]
    fn a_node_waits_as_a_learner_until_it_is_a_voter() {
        use std::collections::{BTreeMap, BTreeSet};

        let membership = |voters: &[u64], learners: &[u64]| {
            let nodes = voters
                .iter()
                .chain(learners)
                .map(|id| (*id, HearthNode::default()))
                .collect::<BTreeMap<_, _>>();
            Membership::new(vec![voters.iter().copied().collect::<BTreeSet<_>>()], nodes)
        };
        assert!(waits_as_learner(4, &membership(&[1, 2, 3], &[4]), false));
        assert!(waits_as_learner(4, &membership(&[1, 2, 3], &[4]), true));
        assert!(
            waits_as_learner(4, &membership(&[], &[]), true),
            "a joining node before a member adds it"
        );
        assert!(
            waits_as_learner(4, &membership(&[1, 2, 3], &[]), true),
            "a joining node catching up through memberships without it"
        );
        assert!(
            !waits_as_learner(2, &membership(&[], &[]), false),
            "a pristine voter of a cold cluster"
        );
        assert!(!waits_as_learner(4, &membership(&[1, 2, 3, 4], &[]), true));
        assert!(!waits_as_learner(1, &membership(&[1, 2, 3], &[]), false));
    }

    #[test]
    fn a_purged_log_without_persisted_applied_state_is_refused_with_instructions() {
        assert!(refuse_restart_without_applied_state(None).is_ok());
        let err = refuse_restart_without_applied_state(Some(LogId::new(
            CommittedLeaderId::new(1, 1),
            5_000,
        )))
        .expect_err("refused");
        let msg = err.to_string();
        assert!(msg.contains("5000"), "{msg}");
        assert!(
            !msg.contains("start it empty") && !msg.contains("Re-seed"),
            "the refusal must not tell the operator to start the node empty: {msg}"
        );
        assert!(
            msg.contains("raft.db") && msg.contains("vote") && msg.contains("G9"),
            "the refusal must say why the node must not start empty: {msg}"
        );
        assert!(
            msg.contains("no node") && msg.contains("backup") && msg.contains("upgrading guide"),
            "the refusal must give the procedure for when no node can start: {msg}"
        );
        assert!(
            msg.contains("hearth backup restore") && msg.contains("before"),
            "the refusal must name the offline restore, before the first start: {msg}"
        );
        assert!(
            !msg.contains("start a fresh cluster with empty data directories and restore"),
            "restoring into a started cluster loses every realm's id and keys: {msg}"
        );
        assert!(msg.contains("older build"), "{msg}");
    }

    fn open_engine(dir: &std::path::Path) -> Arc<EmbeddedStorageEngine> {
        let config = StorageConfig::dev(dir.to_path_buf());
        Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"))
    }

    fn make_metrics(
        log_idx: Option<u64>,
        applied_idx: Option<u64>,
    ) -> RaftMetrics<u64, HearthNode> {
        let make_log_id = |idx: u64| Some(LogId::new(CommittedLeaderId::new(1, 0), idx));

        RaftMetrics {
            running_state: Ok(()),
            id: 1,
            current_term: 1,
            vote: Vote::new(1, 1),
            last_log_index: log_idx,
            last_applied: applied_idx.and_then(|i| make_log_id(i)),
            snapshot: None,
            purged: None,
            state: ServerState::Follower,
            current_leader: None,
            millis_since_quorum_ack: None,
            membership_config: Arc::new(StoredMembership::default()),
            replication: None,
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn serves_reads_follows_the_read_gate_only_on_a_cluster_node() {
        let dir = tempdir().unwrap();
        let local = open_engine(dir.path());
        let ok = |s: &dyn StorageEngine| s.serves_reads().map_err(|e| e.to_string());
        assert_eq!(ok(local.as_ref()), Ok(()));
        let single =
            ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&local))));
        assert_eq!(ok(&single), Ok(()));

        let gate = Arc::new(ReadGate::new(60_000));
        let clustered = ClusterStorageAdapter::new(Arc::new(ClusterEngine::with_read_gate(
            local,
            Arc::clone(&gate),
        )));
        let refused = clustered.serves_reads().unwrap_err();
        assert!(
            matches!(
                refused,
                crate::storage::StorageError::ClusterUnavailable {
                    cause: ClusterUnavailableCause::NotInContact,
                    ..
                }
            ),
            "{refused:?}"
        );
        gate.record_contact_at(gate.now_ms());
        assert_eq!(ok(&clustered), Ok(()));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_closed_read_gate_makes_the_node_not_ready() {
        let dir = tempdir().unwrap();
        let gate = Arc::new(ReadGate::new(60_000));
        let engine = ClusterEngine::with_read_gate(open_engine(dir.path()), Arc::clone(&gate));
        assert_eq!(engine.not_ready_reason(), Some("not_in_contact"));
        gate.record_contact_at(gate.now_ms());
        assert_eq!(engine.not_ready_reason(), None);
        gate.set_lag_hold(true);
        assert_eq!(engine.not_ready_reason(), Some("replication_lag"));
        gate.begin_install();
        assert_eq!(engine.not_ready_reason(), Some("installing_snapshot"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_closed_read_gate_refuses_reads_as_not_in_contact() {
        let dir = tempdir().unwrap();
        let gate = Arc::new(ReadGate::new(60_000));
        let engine = Arc::new(ClusterEngine::with_read_gate(
            open_engine(dir.path()),
            Arc::clone(&gate),
        ));
        let adapter = ClusterStorageAdapter::new(Arc::clone(&engine));
        let realm = make_realm();

        let refused = adapter.get(&realm, b"k").unwrap_err();
        assert!(
            matches!(
                refused,
                crate::storage::StorageError::ClusterUnavailable {
                    cause: ClusterUnavailableCause::NotInContact,
                    ..
                }
            ),
            "{refused:?}"
        );

        gate.record_contact_at(gate.now_ms());
        assert_eq!(adapter.get(&realm, b"k").unwrap(), None);

        gate.close();
        assert!(adapter.get(&realm, b"k").is_err_and(|e| matches!(
            e,
            crate::storage::StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::NotInContact,
                ..
            }
        )));

        gate.begin_install();
        assert!(adapter.get(&realm, b"k").is_err_and(|e| matches!(
            e,
            crate::storage::StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::InstallingSnapshot,
                ..
            }
        )));
    }

    #[test]
    fn an_apply_lag_above_the_threshold_closes_the_gate() {
        let gate = ReadGate::new(500);
        gate.record_contact_at(1_000);

        let tick = |lag_ms| MonitorTick {
            lag_ms,
            contact: LeaderContact::NotLeader,
            quorum_ack_ago_ms: None,
            reported_after_ms: None,
            now_ms: 1_001,
        };

        let lagging = compute_lag_ms(&make_metrics(Some(101), Some(0)));
        assert!(apply_monitor_tick(&gate, &tick(lagging), 500), "lagging");
        assert!(!gate.allows_at(1_001));

        let caught_up = compute_lag_ms(&make_metrics(Some(100), Some(0)));
        assert!(
            !apply_monitor_tick(&gate, &tick(caught_up), 500),
            "not lagging"
        );
        assert!(gate.allows_at(1_001), "the contact was kept");
    }

    #[test]
    fn a_leader_acked_within_the_threshold_extends_the_deadline() {
        let gate = ReadGate::new(500);
        let tick = MonitorTick {
            lag_ms: 0,
            contact: LeaderContact::AckedAgo { ms: 100 },
            quorum_ack_ago_ms: Some(100),
            reported_after_ms: Some(1_000),
            now_ms: 1_050,
        };
        assert!(!apply_monitor_tick(&gate, &tick, 500));
        assert!(gate.allows_at(1_399));
        assert!(!gate.allows_at(1_400));
    }

    #[test]
    fn an_undated_leader_report_moves_no_deadline() {
        let gate = ReadGate::new(500);
        let tick = MonitorTick {
            lag_ms: 0,
            contact: LeaderContact::AckedAgo { ms: 0 },
            quorum_ack_ago_ms: Some(0),
            reported_after_ms: None,
            now_ms: 1_000,
        };
        apply_monitor_tick(&gate, &tick, 500);
        assert!(!gate.allows_at(1_000));
    }

    #[test]
    fn a_leader_out_of_contact_lets_its_deadline_run_out_and_a_sole_voter_never_does() {
        let gate = ReadGate::new(500);
        gate.record_contact_at(1_000);
        let out = MonitorTick {
            lag_ms: 0,
            contact: LeaderContact::OutOfContact,
            quorum_ack_ago_ms: None,
            reported_after_ms: Some(1_400),
            now_ms: 1_450,
        };
        apply_monitor_tick(&gate, &out, 500);
        assert!(!gate.allows_at(1_500));

        let sole = MonitorTick {
            lag_ms: 0,
            contact: LeaderContact::SoleVoter,
            quorum_ack_ago_ms: None,
            reported_after_ms: None,
            now_ms: 2_000,
        };
        apply_monitor_tick(&gate, &sole, 500);
        assert!(gate.allows_at(2_000));
    }

    #[test]
    fn an_accepted_append_entries_is_contact_and_a_refused_one_is_not() {
        use openraft::raft::AppendEntriesResponse as R;

        let gate = ReadGate::new(500);
        gate.note_applied(7);
        let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
        let age = Some(100);
        note_append_entries(&gate, Some(1_000), age, reach, &R::Conflict);
        note_append_entries(
            &gate,
            Some(1_000),
            age,
            reach,
            &R::HigherVote(Vote::new(9, 9)),
        );
        assert!(!gate.allows_at(1_000), "refused requests are no contact");

        note_append_entries(&gate, Some(1_000), age, reach, &R::Success);
        assert!(gate.allows_at(1_499));
        assert!(!gate.allows_at(1_500), "dated from its echoed stamp");

        note_append_entries(
            &gate,
            Some(2_000),
            age,
            reach,
            &R::PartialSuccess(Some(log_id(7))),
        );
        assert!(gate.allows_at(2_499));
    }

    fn log_id(index: u64) -> LogId<u64> {
        LogId::new(CommittedLeaderId::new(1, 1), index)
    }

    fn append_request(
        prev: Option<u64>,
        entries: &[u64],
        commit: Option<u64>,
    ) -> AppendEntriesRequest<HearthRaftConfig> {
        AppendEntriesRequest {
            vote: Vote::new_committed(1, 1),
            prev_log_id: prev.map(log_id),
            entries: entries
                .iter()
                .map(|&i| openraft::Entry {
                    log_id: log_id(i),
                    payload: EntryPayload::Blank,
                })
                .collect(),
            leader_commit: commit.map(log_id),
        }
    }

    #[test]
    fn an_accepted_append_entries_counts_only_when_it_reaches_the_leader_commit() {
        use openraft::raft::AppendEntriesResponse as R;
        let ok = |prev, entries: &[u64], commit, resp: &R<u64>| {
            accepted_through_commit(LogReach::of(&append_request(prev, entries, commit)), resp)
        };
        assert!(
            ok(Some(10), &[], Some(10), &R::Success),
            "a heartbeat at the commit"
        );
        assert!(ok(Some(10), &[11, 12], Some(11), &R::Success));
        assert!(ok(None, &[], None, &R::Success), "nothing committed yet");
        assert!(
            !ok(Some(10), &[], Some(11), &R::Success),
            "a heartbeat behind the commit"
        );
        assert!(
            !ok(Some(10), &[11, 12], Some(20), &R::Success),
            "a batch short of the commit"
        );
        assert!(!ok(None, &[], Some(1), &R::Success));
        assert!(
            ok(
                Some(10),
                &[11, 12],
                Some(11),
                &R::PartialSuccess(Some(log_id(11)))
            ),
            "accepted through the commit"
        );
        assert!(
            !ok(
                Some(10),
                &[11, 12],
                Some(12),
                &R::PartialSuccess(Some(log_id(11)))
            ),
            "accepted short of the commit"
        );
        assert!(!ok(Some(10), &[], Some(10), &R::Conflict));
        assert!(!ok(
            Some(10),
            &[],
            Some(10),
            &R::HigherVote(Vote::new(9, 9))
        ));
    }

    #[test]
    fn an_append_entries_counts_once_its_commit_index_is_applied() {
        use openraft::raft::AppendEntriesResponse as R;
        let gate = ReadGate::new(500);
        gate.note_applied(5);
        let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
        note_append_entries(&gate, Some(1_000), Some(100), reach, &R::Success);
        assert!(!gate.allows_at(1_000), "index 7 is not applied yet");
        gate.note_applied(7);
        assert!(gate.allows_at(1_000));
        assert!(!gate.allows_at(1_500), "dated from the echoed stamp");
    }

    #[test]
    fn an_append_entries_delivered_long_after_it_was_sent_is_no_contact() {
        use openraft::raft::AppendEntriesResponse as R;
        let gate = ReadGate::new(1_000);
        gate.note_applied(7);
        let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
        let contact_ms = gate.echoed_ms_at(Some(gate.stamp_at(0)), 6_400);
        note_append_entries(&gate, contact_ms, Some(100), reach, &R::Success);
        assert!(
            !gate.allows_at(6_450),
            "a request 6.4 s on the wire carries a commit index 6.4 s old"
        );
    }

    #[test]
    fn an_append_entries_without_a_valid_echo_is_no_contact() {
        use openraft::raft::AppendEntriesResponse as R;
        let gate = ReadGate::new(1_000);
        gate.note_applied(7);
        let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
        note_append_entries(&gate, None, Some(100), reach, &R::Success);
        assert!(!gate.allows_at(1_000));
        let earlier_process = ReadGate::new(1_000).stamp_at(900);
        let contact_ms = gate.echoed_ms_at(Some(earlier_process), 1_000);
        note_append_entries(&gate, contact_ms, Some(100), reach, &R::Success);
        assert!(!gate.allows_at(1_000));
    }

    fn first_refusal_of_an_idle_follower(lost: &[u64]) -> Option<u64> {
        use openraft::raft::AppendEntriesResponse as R;
        let gate = ReadGate::new(ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS);
        gate.note_applied(7);
        let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
        let tick = ClusterConfig::RAFT_TICK_INTERVAL_MS;
        let slack = 100;
        let first = 10_000;
        let mut echoed = first - tick;
        for beat in 0..40 {
            let arrival = first + beat * tick;
            let contact_ms = gate.echoed_ms_at(Some(gate.stamp_at(echoed)), arrival);
            note_append_entries(&gate, contact_ms, Some(100), reach, &R::Success);
            if !lost.contains(&beat) {
                echoed = arrival;
            }
            let next_contact = arrival + tick + slack;
            if let Some(now) = (arrival..next_contact).find(|&now| !gate.allows_at(now)) {
                return Some(now);
            }
        }
        None
    }

    #[test]
    fn idle_heartbeats_keep_a_follower_in_contact_at_the_default_threshold() {
        assert_eq!(first_refusal_of_an_idle_follower(&[]), None);
    }

    #[test]
    fn an_idle_follower_stays_in_contact_through_one_lost_heartbeat_answer() {
        assert_eq!(
            first_refusal_of_an_idle_follower(&[10]),
            None,
            "refused a read after the answer to heartbeat 10 was lost"
        );
    }

    #[test]
    fn an_append_entries_from_a_leader_without_a_recent_quorum_is_no_contact() {
        use openraft::raft::AppendEntriesResponse as R;
        let gate = ReadGate::new(500);
        gate.note_applied(7);
        let reach = LogReach::of(&append_request(Some(7), &[], Some(7)));
        note_append_entries(
            &gate,
            Some(1_000),
            Some(MAX_LEADER_ACK_AGE_MS),
            reach,
            &R::Success,
        );
        assert!(!gate.allows_at(1_000), "an acknowledgement too old");
        note_append_entries(&gate, Some(1_000), None, reach, &R::Success);
        assert!(!gate.allows_at(1_000), "no acknowledgement on record");
        note_append_entries(
            &gate,
            Some(1_000),
            Some(MAX_LEADER_ACK_AGE_MS - 1),
            reach,
            &R::Success,
        );
        assert!(gate.allows_at(1_000), "an acknowledgement within the lease");
        assert_eq!(MAX_LEADER_ACK_AGE_MS, 2_000);
    }

    #[test]
    fn a_leader_records_its_quorum_ack_and_a_follower_forgets_it() {
        let gate = ReadGate::new(500);
        let tick = |contact, quorum_ack_ago_ms, reported_after| MonitorTick {
            lag_ms: 0,
            contact,
            quorum_ack_ago_ms,
            reported_after_ms: Some(reported_after),
            now_ms: reported_after + 50,
        };
        apply_monitor_tick(
            &gate,
            &tick(LeaderContact::AckedAgo { ms: 100 }, Some(100), 9_950),
            500,
        );
        assert_eq!(gate.quorum_ack_age_at(10_000), Some(150));
        apply_monitor_tick(
            &gate,
            &tick(LeaderContact::OutOfContact, Some(900), 10_950),
            500,
        );
        assert_eq!(gate.quorum_ack_age_at(11_000), Some(950));
        apply_monitor_tick(&gate, &tick(LeaderContact::NotLeader, None, 11_950), 500);
        assert_eq!(gate.quorum_ack_age_at(12_000), None);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn start_up_reads_skip_the_contact_check_until_the_guard_drops() {
        let dir = tempdir().unwrap();
        let gate = Arc::new(ReadGate::new(60_000));
        let engine = Arc::new(ClusterEngine::with_read_gate(
            open_engine(dir.path()),
            Arc::clone(&gate),
        ));
        let adapter = ClusterStorageAdapter::new(Arc::clone(&engine));
        let realm = make_realm();

        let guard = engine.start_up_reads();
        assert_eq!(adapter.get(&realm, b"k").unwrap(), None);
        drop(guard);
        assert!(adapter.get(&realm, b"k").is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_single_node_engine_always_serves_reads() {
        let dir = tempdir().unwrap();
        let engine = Arc::new(ClusterEngine::single_node(open_engine(dir.path())));
        assert!(engine.reads_ok());
        let _guard = engine.start_up_reads();
        assert!(engine.reads_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::unwrap_used)]
    async fn a_single_node_point_read_does_not_use_block_in_place() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let realm = RealmId::generate();
        inner.put(&realm, b"k", b"v").unwrap();
        let adapter = ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(inner)));

        assert_eq!(adapter.get(&realm, b"k").unwrap(), Some(b"v".to_vec()));
        assert_eq!(
            adapter.get_uncached(&realm, b"k").unwrap(),
            Some(b"v".to_vec())
        );
    }

    fn wait_for_writes_in_flight(adapter: &ClusterStorageAdapter, count: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while adapter.writes_in_flight.load(Ordering::SeqCst) < count {
            assert!(
                std::time::Instant::now() < deadline,
                "{count} writes never parked"
            );
            std::thread::yield_now();
        }
    }

    struct ParkedWrites(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

    impl ParkedWrites {
        fn install(inner: &EmbeddedStorageEngine) -> Self {
            let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
            let hook_gate = Arc::clone(&gate);
            inner.set_pre_wal_hook(Arc::new(move || {
                let (open, cv) = &*hook_gate;
                let mut open = open
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while !*open {
                    open = cv
                        .wait(open)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }));
            Self(gate)
        }
    }

    impl Drop for ParkedWrites {
        fn drop(&mut self) {
            let (open, cv) = &*self.0;
            *open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            cv.notify_all();
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_single_node_write_over_the_limit_is_refused_before_it_starts() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let parked_writes = ParkedWrites::install(&inner);
        let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::new(ClusterEngine::single_node(inner)),
            2,
        ));
        let realm = RealmId::generate();

        let parked: Vec<_> = (0..2u8)
            .map(|i| {
                let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
                std::thread::spawn(move || adapter.put(&realm, &[b'p', i], b"v"))
            })
            .collect();
        wait_for_writes_in_flight(&adapter, 2);

        let refused = adapter.put(&realm, b"over", b"v");
        assert!(
            matches!(
                refused,
                Err(crate::storage::StorageError::ClusterUnavailable {
                    cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                    ..
                })
            ),
            "a third write over a limit of 2 must be refused: {refused:?}"
        );
        assert_eq!(
            crate::storage::StorageError::retry_class_of(&refused.unwrap_err()),
            Some(crate::storage::RetryClass::Unavailable),
            "a refused write is a 503: nothing was written"
        );

        drop(parked_writes);
        for writer in parked {
            writer.join().unwrap().expect("a parked write completes");
        }
        assert_eq!(adapter.writes_in_flight.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.get(&realm, b"over").unwrap(), None);
        adapter
            .put(&realm, b"after", b"v")
            .expect("the limit is free again");
        assert_eq!(adapter.get(&realm, b"after").unwrap(), Some(b"v".to_vec()));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_conditional_batch_over_the_limit_writes_neither_the_guard_nor_the_entries() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let parked_writes = ParkedWrites::install(&inner);
        let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::new(ClusterEngine::single_node(inner)),
            2,
        ));
        let realm = RealmId::generate();
        let entries = [(b"family".to_vec(), b"rotated".to_vec())];

        let parked: Vec<_> = (0..2u8)
            .map(|i| {
                let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
                std::thread::spawn(move || adapter.put(&realm, &[b'p', i], b"v"))
            })
            .collect();
        wait_for_writes_in_flight(&adapter, 2);

        let refused = adapter.enqueue_batch_if_absent(&realm, b"claim", b"1", &entries);
        assert!(
            matches!(
                refused,
                Err(crate::storage::StorageError::ClusterUnavailable {
                    cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                    ..
                })
            ),
            "a conditional batch over a limit of 2 must be refused: {:?}",
            refused.map(|handle| handle.is_some())
        );
        drop(parked_writes);
        for writer in parked {
            writer.join().unwrap().expect("a parked write completes");
        }
        assert_eq!(adapter.get(&realm, b"claim").unwrap(), None);
        assert_eq!(adapter.get(&realm, b"family").unwrap(), None);

        let handle = adapter
            .enqueue_batch_if_absent(&realm, b"claim", b"1", &entries)
            .expect("below the limit")
            .expect("the guard is still absent");
        adapter.await_batch_durable(handle).expect("durable");
        assert_eq!(adapter.get(&realm, b"claim").unwrap(), Some(b"1".to_vec()));
        assert_eq!(
            adapter.get(&realm, b"family").unwrap(),
            Some(b"rotated".to_vec())
        );
        assert!(
            adapter
                .enqueue_batch_if_absent(&realm, b"claim", b"2", &entries)
                .expect("a present guard is not an error")
                .is_none(),
            "a second claim loses"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn an_audit_batch_is_admitted_above_the_write_limit_up_to_twice_the_limit() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let parked_writes = ParkedWrites::install(&inner);
        let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::new(ClusterEngine::single_node(inner)),
            2,
        ));
        let realm = RealmId::generate();

        let parked: Vec<_> = (0..2u8)
            .map(|i| {
                let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
                std::thread::spawn(move || adapter.put(&realm, &[b'p', i], b"v"))
            })
            .collect();
        wait_for_writes_in_flight(&adapter, 2);
        assert!(
            adapter.put(&realm, b"over", b"v").is_err(),
            "the write limit of 2 is full"
        );

        let admitted = adapter
            .enqueue_audit_batch(&realm, &[(b"audit".to_vec(), b"v".to_vec())])
            .expect("an audit batch at a full write limit must be admitted");
        adapter
            .await_batch_durable(admitted)
            .expect("the admitted audit batch is durable");
        assert_eq!(adapter.get(&realm, b"audit").unwrap(), Some(b"v".to_vec()));

        let audit_places: Vec<_> = (0..2)
            .map(|_| {
                adapter
                    .try_start_write(adapter.audit_write_ceiling())
                    .expect("an audit place below twice the limit")
            })
            .collect();
        let refused = adapter.enqueue_audit_batch(&realm, &[(b"a-over".to_vec(), b"v".to_vec())]);
        assert!(
            matches!(
                refused,
                Err(crate::storage::StorageError::ClusterUnavailable {
                    cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                    ..
                })
            ),
            "an audit batch at twice the limit must be refused: {:?}",
            refused.err()
        );

        drop(audit_places);
        drop(parked_writes);
        for writer in parked {
            writer.join().unwrap().expect("a parked write completes");
        }
        assert_eq!(adapter.writes_in_flight.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.get(&realm, b"a-over").unwrap(), None);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_wait_for_a_queued_write_is_not_refused_at_the_limit() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let inner_handle = Arc::clone(&inner);
        let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
            Arc::new(ClusterEngine::single_node(inner)),
            1,
        ));
        let realm = RealmId::generate();
        let queued = adapter
            .enqueue_batch(&realm, &[(b"queued".to_vec(), b"v".to_vec())])
            .unwrap();

        let parked_writes = ParkedWrites::install(&inner_handle);
        let parked = {
            let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
            std::thread::spawn(move || adapter.put(&realm, b"parked", b"v"))
        };
        wait_for_writes_in_flight(&adapter, 1);

        adapter
            .await_batch_durable(queued)
            .expect("a wait for a queued write must not be refused");

        drop(parked_writes);
        parked.join().unwrap().expect("the parked write completes");
        assert_eq!(adapter.writes_in_flight.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.get(&realm, b"queued").unwrap(), Some(b"v".to_vec()));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn adapter_forwards_the_inner_read_snapshot() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let realm = RealmId::generate();
        inner.put(&realm, b"before", b"v").unwrap();
        let adapter =
            ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));

        let snapshot = adapter
            .read_snapshot()
            .unwrap()
            .expect("the adapter must forward the snapshot, not swallow it");
        inner.put(&realm, b"after", b"v").unwrap();

        assert_eq!(
            snapshot.get(&realm, b"before").unwrap(),
            Some(b"v".to_vec())
        );
        assert_eq!(snapshot.get(&realm, b"after").unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn adapter_hands_back_the_inner_group_commit_handle() {
        let dir = tempdir().unwrap();
        let mut config = StorageConfig::dev(dir.path().join("data"));
        config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
        let inner = Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
        let adapter =
            ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));
        let realm = RealmId::generate();

        let handle = adapter
            .enqueue_batch(&realm, &[(b"k".to_vec(), b"v".to_vec())])
            .expect("enqueue");
        assert!(
            matches!(
                handle.0,
                crate::storage::StorageDurabilityHandleKind::Pending(_)
            ),
            "the adapter must return the inner engine's group-commit handle, \
             so the caller waits for the fsync outside its own lock"
        );
        adapter.await_batch_durable(handle).expect("durable");
        assert!(
            inner.wal_sync_count() >= 1,
            "awaiting the handle must leave the batch fsynced"
        );
        assert_eq!(adapter.get(&realm, b"k").unwrap(), Some(b"v".to_vec()));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn adapter_reports_the_inner_wal_write_fence() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let adapter =
            ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));
        assert!(
            !adapter.is_write_fenced(),
            "an unfenced engine must not report a fence"
        );

        inner.engage_wal_fence_for_test();

        assert!(
            inner.is_write_fenced(),
            "precondition: the inner engine is fenced"
        );
        assert!(
            adapter.is_write_fenced(),
            "the adapter must report the inner engine's WAL write fence"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn adapter_key_only_scans_match_the_inner_engine() {
        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let adapter =
            ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));
        let realm = make_realm();
        for k in [b"p:a".as_slice(), b"p:b", b"p:c", b"q:z"] {
            adapter.put(&realm, k, b"v").unwrap();
        }
        adapter.delete(&realm, b"p:b").unwrap();

        let keys = adapter.scan_keys(&realm, b"p:", b"p;").unwrap();
        assert_eq!(keys, vec![b"p:a".to_vec(), b"p:c".to_vec()]);
        assert_eq!(keys, inner.scan_keys(&realm, b"p:", b"p;").unwrap());
        let mut visited = Vec::new();
        adapter
            .visit_keys(&realm, b"p:", b"p;", &mut |key| {
                visited.push(key.to_vec());
                std::ops::ControlFlow::Continue(())
            })
            .unwrap();
        assert_eq!(visited, keys);
        let mut entries = Vec::new();
        adapter
            .visit_entries(&realm, b"p:", b"p;", &mut |key, value| {
                entries.push((key.to_vec(), value.to_vec()));
                std::ops::ControlFlow::Continue(())
            })
            .unwrap();
        assert_eq!(
            entries,
            vec![
                (b"p:a".to_vec(), b"v".to_vec()),
                (b"p:c".to_vec(), b"v".to_vec())
            ]
        );
        assert_eq!(
            adapter.get_uncached(&realm, b"p:a").unwrap(),
            Some(b"v".to_vec())
        );
        assert_eq!(adapter.get_uncached(&realm, b"p:b").unwrap(), None);
        assert_eq!(adapter.count_prefix(&realm, b"p:", 0).unwrap(), 2);
        assert_eq!(adapter.count_prefix(&realm, b"p:", 1).unwrap(), 1);
        let (window, total) = adapter.scan_prefix_paged(&realm, b"p:", 1, 5, 0).unwrap();
        assert_eq!(total, 2);
        assert_eq!(
            window.iter().map(|e| e.key.clone()).collect::<Vec<_>>(),
            vec![b"p:c".to_vec()]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn adapter_write_batch_applies_puts_and_deletes() {
        let dir = tempdir().unwrap();
        let adapter = ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(
            open_engine(dir.path().join("data").as_path()),
        )));
        let realm = make_realm();

        adapter.put(&realm, b"stale", b"v").unwrap();
        adapter
            .write_batch(
                &realm,
                &[(b"fresh".to_vec(), b"v2".to_vec())],
                &[b"stale".to_vec()],
            )
            .unwrap();

        assert_eq!(adapter.get(&realm, b"fresh").unwrap(), Some(b"v2".to_vec()));
        assert_eq!(adapter.get(&realm, b"stale").unwrap(), None);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn single_node_put_get_roundtrip() {
        let dir = tempdir().unwrap();
        let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
        let realm = make_realm();
        engine.put(&realm, b"k", b"v").await.expect("put");
        let got = engine.get(&realm, b"k").await.expect("get");
        assert_eq!(got, Some(b"v".to_vec()));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn single_node_delete_removes_value() {
        let dir = tempdir().unwrap();
        let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
        let realm = make_realm();
        engine.put(&realm, b"k", b"v").await.expect("put");
        engine.delete(&realm, b"k").await.expect("delete");
        assert!(engine.get(&realm, b"k").await.expect("get").is_none());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn single_node_put_batch_writes_all() {
        let dir = tempdir().unwrap();
        let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
        let realm = make_realm();
        let pairs = vec![
            (b"a".to_vec(), b"1".to_vec()),
            (b"b".to_vec(), b"2".to_vec()),
        ];
        engine.put_batch(&realm, &pairs).await.expect("put_batch");
        assert_eq!(
            engine.get(&realm, b"a").await.expect("get a"),
            Some(b"1".to_vec())
        );
        assert_eq!(
            engine.get(&realm, b"b").await.expect("get b"),
            Some(b"2".to_vec())
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn single_node_scan_returns_entries() {
        let dir = tempdir().unwrap();
        let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
        let realm = make_realm();
        engine.put(&realm, b"a", b"1").await.expect("put a");
        engine.put(&realm, b"b", b"2").await.expect("put b");
        let results = engine.scan(&realm, b"a", &[0xFF; 4]).await.expect("scan");
        assert_eq!(results.len(), 2);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn single_node_reads_ok_always_true() {
        let dir = tempdir().unwrap();
        let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
        assert!(engine.reads_ok(), "single-node never blocks reads");
    }

    #[test]
    fn reads_allowed_when_lag_at_or_below_threshold() {
        assert!(reads_allowed_for_lag(0, 500));
        assert!(reads_allowed_for_lag(500, 500));
    }

    #[test]
    fn reads_fenced_when_lag_exceeds_threshold() {
        assert!(
            !reads_allowed_for_lag(501, 500),
            "reads must be fenced once replication lag exceeds the threshold"
        );
        assert!(!reads_allowed_for_lag(10_000, 500));
    }

    #[test]
    fn lag_monitor_decision_fences_reads_for_lagged_metrics() {
        let m = make_metrics(Some(120), Some(20));
        let lag = compute_lag_ms(&m);
        assert_eq!(lag, 500);
        assert!(
            !reads_allowed_for_lag(lag, 200),
            "500 ms lag > 200 ms → fenced"
        );
        assert!(
            reads_allowed_for_lag(lag, 600),
            "500 ms lag ≤ 600 ms → open"
        );
    }

    #[test]
    fn lag_zero_when_caught_up() {
        let m = make_metrics(Some(7), Some(7));
        assert_eq!(compute_lag_ms(&m), 0);
    }

    #[test]
    fn lag_zero_when_no_log() {
        let m = make_metrics(None, None);
        assert_eq!(compute_lag_ms(&m), 0);
    }

    #[test]
    fn lag_proportional_to_pending_entries() {
        let m = make_metrics(Some(20), Some(10));
        assert_eq!(compute_lag_ms(&m), 50);
    }

    #[test]
    fn lag_zero_when_applied_ahead_of_log() {
        let m = make_metrics(Some(5), Some(10));
        assert_eq!(compute_lag_ms(&m), 0);
    }

    #[test]
    fn leader_timestamp_reads_the_storage_clock() {
        let dir = tempdir().expect("tempdir");
        let clock = Arc::new(crate::core::FakeClock::new(
            crate::core::Timestamp::from_micros(1_234_567_000_000),
        ));
        let config = StorageConfig {
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            ..StorageConfig::dev(dir.path().to_path_buf())
        };
        let engine = ClusterEngine::single_node(Arc::new(
            EmbeddedStorageEngine::open(config).expect("open engine"),
        ));
        assert_eq!(engine.leader_timestamp_now(), 1_234_567_000_000);
        clock.advance(5_000_000);
        assert_eq!(engine.leader_timestamp_now(), 1_234_572_000_000);
    }

    #[test]
    fn check_clock_skew_returns_none_on_unparseable_payload() {
        assert_eq!(check_clock_skew(b"not cbor", 0), None);
        assert_eq!(check_clock_skew(b"{}", 0), None);
        assert_eq!(check_clock_skew(b"", 0), None);
    }

    fn append_with(
        entries: &[(u64, i64)],
        leader_commit: Option<u64>,
    ) -> AppendEntriesRequest<HearthRaftConfig> {
        let log_id = |index| LogId::new(CommittedLeaderId::new(1, 1), index);
        AppendEntriesRequest {
            vote: Vote::new_committed(1, 1),
            prev_log_id: None,
            entries: entries
                .iter()
                .map(|&(index, leader_timestamp)| openraft::Entry {
                    log_id: log_id(index),
                    payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
                        leader_timestamp,
                        realm: RealmId::new(Uuid::nil()),
                        key: b"ctr".to_vec(),
                    }),
                })
                .collect(),
            leader_commit: leader_commit.map(log_id),
        }
    }

    const NOW: i64 = 1_800_000_000_000_000;
    const SEC: i64 = 1_000_000;

    #[test]
    fn a_catch_up_of_committed_entries_gives_no_clock_sample() {
        let req = append_with(&[(1, NOW - 300 * SEC), (2, NOW - 200 * SEC)], Some(2));
        assert_eq!(min_in_flight_age(&req, NOW), None);
    }

    #[test]
    fn the_freshest_in_flight_entry_gives_the_clock_sample() {
        let req = append_with(
            &[(3, NOW - 300 * SEC), (4, NOW - 5 * SEC), (5, NOW - 10_000)],
            Some(3),
        );
        assert_eq!(min_in_flight_age(&req, NOW), Some(10_000));
    }

    #[test]
    fn entries_without_a_timestamp_give_no_clock_sample() {
        assert_eq!(min_in_flight_age(&append_with(&[(1, 0)], None), NOW), None);
        assert_eq!(min_in_flight_age(&append_with(&[], None), NOW), None);
    }

    #[test]
    fn a_late_entry_does_not_warn_when_a_fresh_one_arrives_in_the_window() {
        let m = ClockOffsetMonitor::default();
        assert_eq!(m.observe(2_234_000, NOW), None);
        assert_eq!(m.observe(12_000, NOW + SEC), None);
        assert_eq!(m.observe(2_234_000, NOW + 31 * SEC), None);
    }

    #[test]
    fn a_follower_clock_ahead_warns_once_per_window() {
        let m = ClockOffsetMonitor::default();
        assert_eq!(m.observe(2_100_000, NOW), None);
        assert_eq!(m.observe(2_000_000, NOW + 10 * SEC), None);
        assert_eq!(
            m.observe(2_050_000, NOW + 30 * SEC),
            Some(ClockOffset::FollowerAhead { ms: 2_000 })
        );
        assert_eq!(m.observe(2_000_000, NOW + 31 * SEC), None, "a new window");
    }

    #[test]
    fn a_leader_clock_ahead_warns() {
        let m = ClockOffsetMonitor::default();
        assert_eq!(m.observe(-1_400_000, NOW), None);
        assert_eq!(
            m.observe(-1_500_000, NOW + 30 * SEC),
            Some(ClockOffset::LeaderAhead { ms: 1_500 })
        );
    }

    #[test]
    fn an_offset_within_one_second_does_not_warn() {
        for age in [-1_000_000, -400_000, 0, 900_000, 1_000_000] {
            let m = ClockOffsetMonitor::default();
            assert_eq!(m.observe(age, NOW), None);
            assert_eq!(m.observe(age, NOW + 30 * SEC), None, "age {age} µs");
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn adapter_list_realms_delegates_to_inner() {
        use crate::storage::StorageEngine as _;

        let dir = tempdir().unwrap();
        let inner = open_engine(dir.path().join("data").as_path());
        let realm_a = make_realm();
        let realm_b = make_realm();

        inner.put(&realm_a, b"key", b"val").expect("put realm_a");
        inner.put(&realm_b, b"key", b"val").expect("put realm_b");

        let cluster_engine = Arc::new(ClusterEngine::single_node(Arc::clone(&inner)));
        let adapter = ClusterStorageAdapter::new(cluster_engine);

        let mut realms = adapter.list_realms().expect("list_realms");
        realms.sort();
        let mut expected = vec![realm_a, realm_b];
        expected.sort();
        assert_eq!(
            realms, expected,
            "adapter must report all realms held by inner engine"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn adapter_begin_snapshot_restore_delegates_to_inner() {
        use crate::storage::{StorageConfig, StorageEngine as _};

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let inner = open_engine(data_dir.as_path());
        let cluster_engine = Arc::new(ClusterEngine::single_node(Arc::clone(&inner)));
        let adapter = ClusterStorageAdapter::new(cluster_engine);

        adapter
            .begin_snapshot_restore("snap-delegate-begin")
            .expect("begin_snapshot_restore");
        drop(adapter);
        drop(inner);

        let torn = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir));
        assert!(
            matches!(
                torn,
                Err(crate::storage::StorageError::TornSnapshotRestore { .. })
            ),
            "re-open after begin_snapshot_restore via adapter must return TornSnapshotRestore; \
             got: {torn:?}"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn adapter_complete_snapshot_restore_delegates_to_inner() {
        use crate::storage::{StorageConfig, StorageEngine as _};

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let inner = open_engine(data_dir.as_path());
        let cluster_engine = Arc::new(ClusterEngine::single_node(Arc::clone(&inner)));
        let adapter = ClusterStorageAdapter::new(cluster_engine);

        adapter
            .begin_snapshot_restore("snap-delegate-complete")
            .expect("begin_snapshot_restore");
        adapter
            .complete_snapshot_restore()
            .expect("complete_snapshot_restore");
        drop(adapter);
        drop(inner);

        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
            .expect("engine must open cleanly after complete_snapshot_restore via adapter");
    }

    use crate::cluster::peer_identity::test_pki::TestCa;

    #[allow(clippy::unwrap_used)]
    async fn clustered_node(dir: &std::path::Path, node_id: u64, peers: &[u64]) -> ClusterEngine {
        clustered_node_of(&TestCa::new(), dir, node_id, peers).await
    }

    async fn clustered_node_of(
        ca: &TestCa,
        dir: &std::path::Path,
        node_id: u64,
        peers: &[u64],
    ) -> ClusterEngine {
        clustered_node_with(ca, dir, node_id, peers, false).await
    }

    #[allow(clippy::unwrap_used)]
    async fn clustered_node_with(
        ca: &TestCa,
        dir: &std::path::Path,
        node_id: u64,
        peers: &[u64],
        join_existing: bool,
    ) -> ClusterEngine {
        use crate::cluster::PeerConfig;

        let leaf = ca.leaf_for_node(node_id);
        let ca_path = dir.join("ca.pem");
        let cert_path = dir.join("node.pem");
        let key_path = dir.join("node.key");
        std::fs::write(&ca_path, ca.pem()).unwrap();
        std::fs::write(&cert_path, &leaf.cert_pem).unwrap();
        std::fs::write(&key_path, &leaf.key_pem).unwrap();
        let data_dir = dir.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let storage_cfg = StorageConfig::dev(data_dir);
        let inner = Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).unwrap());
        let config = ClusterConfig {
            node_id,
            peer_address: format!("127.0.0.1:{}", 40_000 + node_id),
            peers: peers
                .iter()
                .map(|&id| PeerConfig {
                    id,
                    address: format!("127.0.0.1:{}", 40_000 + id),
                })
                .collect(),
            tls_cert_path: cert_path,
            tls_key_path: key_path,
            tls_ca_cert_path: ca_path,
            read_lag_threshold_ms: None,
            write_timeout_ms: None,
            experimental_opt_in: true,
            join_existing,
        };
        ClusterEngine::build_clustered(inner, &config, &storage_cfg)
            .await
            .unwrap()
    }

    #[allow(clippy::unwrap_used)]
    fn persisted_cluster_id(engine: &ClusterEngine) -> Option<ClusterId> {
        engine
            .cluster_identity
            .as_ref()
            .unwrap()
            .persisted()
            .unwrap()
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn bootstrap_on_an_initialised_node_writes_no_cluster_id() {
        let dir = tempdir().unwrap();
        let engine = clustered_node(dir.path(), 1, &[]).await;
        let members = engine.initial_members().cloned().unwrap();
        engine
            .raft
            .as_ref()
            .unwrap()
            .initialize(members.clone())
            .await
            .unwrap();

        let refused = engine.initialize_cluster(members).await;

        assert!(
            matches!(refused, Err(ClusterError::AlreadyInitialized(_))),
            "{refused:?}"
        );
        assert_eq!(engine.cluster_id(), None);
        assert_eq!(persisted_cluster_id(&engine), None);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_retired_node_id_stands_as_retired() {
        use crate::cluster::server::IncomingRpcDispatch;

        let dir = tempdir().unwrap();
        let engine = clustered_node(dir.path(), 1, &[]).await;
        assert_eq!(engine.peer_standing(7), PeerStanding::Pristine);
        let members = engine.initial_members().cloned().unwrap();
        engine.initialize_cluster(members).await.unwrap();
        assert_eq!(engine.peer_standing(7), PeerStanding::NotAMember);

        for node_id in [7, 1] {
            engine
                .propose(RaftCommand::RetireNode {
                    leader_timestamp: 0,
                    node_id,
                })
                .await
                .unwrap();
        }

        assert_eq!(engine.peer_standing(7), PeerStanding::Retired);
        assert_eq!(engine.peer_standing(1), PeerStanding::Member);
        assert_eq!(engine.peer_standing(8), PeerStanding::NotAMember);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_removed_node_refuses_to_vote() {
        use crate::cluster::server::IncomingRpcDispatch;

        let request = VoteRequest::new(
            Vote::new(9, 1),
            Some(LogId::new(CommittedLeaderId::new(9, 1), 100)),
        );
        let payload = wire::encode(&request).unwrap();

        let live_dir = tempdir().unwrap();
        let live = clustered_node(live_dir.path(), 2, &[1, 3]).await;
        let granted: openraft::raft::VoteResponse<u64> =
            wire::decode(&IncomingRpcDispatch::vote(&live, &payload).await.unwrap()).unwrap();
        assert!(granted.vote_granted, "a live node grants the vote");

        let removed_dir = tempdir().unwrap();
        let removed = clustered_node(removed_dir.path(), 2, &[1, 3]).await;
        removed.removal.as_ref().unwrap().told();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while removed.not_ready_reason() != Some("removed") {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the node became removed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let term = removed.raft_metrics().unwrap().current_term;
        let refused = IncomingRpcDispatch::vote(&removed, &payload).await;
        assert!(
            matches!(&refused, Err(e) if e.contains("removed")),
            "a removed node refuses the vote: {refused:?}"
        );
        assert_eq!(removed.raft_metrics().unwrap().current_term, term);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn bootstrap_on_a_node_that_is_not_the_designated_initialiser_is_refused() {
        let dir = tempdir().unwrap();
        let engine = clustered_node(dir.path(), 2, &[1, 3]).await;
        let members = engine.initial_members().cloned().unwrap();

        let refused = engine.initialize_cluster(members).await;

        assert!(
            matches!(
                refused,
                Err(ClusterError::NotTheInitialiser { designated: 1 })
            ),
            "{refused:?}"
        );
        assert_eq!(engine.cluster_id(), None);
        assert_eq!(persisted_cluster_id(&engine), None);
        assert!(!engine
            .raft
            .as_ref()
            .unwrap()
            .is_initialized()
            .await
            .unwrap());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_joining_node_never_initialises_a_cluster() {
        let ca = TestCa::new();
        let dir = tempdir().unwrap();
        let joining = clustered_node_with(&ca, dir.path(), 1, &[2, 3], true).await;
        let members = joining.initial_members().cloned().unwrap();
        assert_eq!(
            members.keys().copied().collect::<Vec<_>>(),
            [1],
            "a joining node does not read cluster.peers"
        );

        let refused = joining.initialize_cluster(members).await;

        assert!(
            matches!(refused, Err(ClusterError::JoinsExisting)),
            "{refused:?}"
        );
        assert_eq!(joining.cluster_id(), None);
        assert_eq!(persisted_cluster_id(&joining), None);
        let raft = joining.raft.as_ref().unwrap();
        assert!(!raft.is_initialized().await.unwrap());
        assert_eq!(joining.not_ready_reason(), Some("learner"));

        let control_dir = tempdir().unwrap();
        let designated = clustered_node_with(&ca, control_dir.path(), 1, &[2, 3], false).await;
        assert!(
            designated.cluster_id().is_some(),
            "the lowest node ID initialises itself without the key"
        );
        assert_eq!(
            designated.not_ready_reason(),
            Some("no_leader"),
            "a voter that cannot reach a quorum is not a learner"
        );
    }

    async fn accepted_heartbeat(
        handler: &crate::cluster::server::RaftRpcHandler<ClusterEngine>,
        ca: &TestCa,
        echo: Option<crate::cluster::rpc::FollowerStamp>,
    ) -> crate::cluster::rpc::FollowerStamp {
        use crate::cluster::peer_identity::PeerClaim;
        use crate::cluster::rpc::AppendEntriesRequest as WireAppendEntries;
        use openraft::raft::AppendEntriesRequest;
        use tokio_rustls::rustls::pki_types::CertificateDer;
        use tonic::metadata::MetadataMap;

        let mut md = MetadataMap::new();
        PeerClaim {
            cluster_id: Some(ClusterId::new(Uuid::from_u128(0xA))),
            source: 1,
            target: 2,
        }
        .stamp(&mut md);
        let certs = vec![CertificateDer::from(ca.leaf_for_node(1).der)];
        let heartbeat: AppendEntriesRequest<HearthRaftConfig> = AppendEntriesRequest {
            vote: Vote::new_committed(1, 1),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        };
        let request = WireAppendEntries {
            payload: wire::encode(&heartbeat).expect("encode"),
            leader_quorum_ack_age_ms: Some(1),
            follower_stamp_echo: echo,
        };
        let answer = handler
            .serve_append_entries(&md, Some(&certs), request)
            .await
            .expect("answered");
        let resp: openraft::raft::AppendEntriesResponse<u64> =
            wire::decode(&answer.payload).expect("decode");
        assert!(resp.is_success(), "{resp:?}");
        answer.follower_stamp.expect("an answer without a stamp")
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn the_engine_counts_an_append_entries_only_from_a_valid_echo() {
        use crate::cluster::rpc::FollowerStamp as WireStamp;
        use crate::cluster::server::RaftRpcHandler;

        let ca = TestCa::new();
        let dir = tempdir().unwrap();
        let engine = Arc::new(clustered_node_of(&ca, dir.path(), 2, &[1, 3]).await);
        let gate = Arc::clone(engine.read_gate.as_ref().unwrap());
        let handler = RaftRpcHandler::new(2, Arc::clone(&engine));
        assert!(!gate.allows(), "open before any contact");

        let first = accepted_heartbeat(&handler, &ca, None).await;
        assert!(!gate.allows(), "a request without an echo opened the gate");
        let other_process = WireStamp {
            process_epoch: first.process_epoch ^ 1,
            ..first
        };
        accepted_heartbeat(&handler, &ca, Some(other_process)).await;
        assert!(!gate.allows(), "an echo of another process opened the gate");
        let future = WireStamp {
            monotonic_ms: gate.now_ms() + 60_000,
            ..first
        };
        accepted_heartbeat(&handler, &ca, Some(future)).await;
        assert!(!gate.allows(), "an echo from the future opened the gate");

        let threshold = ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS;
        tokio::time::sleep(std::time::Duration::from_millis(threshold + 50)).await;
        let latest = accepted_heartbeat(&handler, &ca, Some(first)).await;
        assert!(
            !gate.allows(),
            "an echo older than the threshold opened the gate"
        );

        accepted_heartbeat(&handler, &ca, Some(latest)).await;
        assert!(gate.allows(), "the echo of the previous answer is contact");
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_pristine_node_adopts_a_cluster_id_only_from_an_append_entries_raft_accepts() {
        use crate::cluster::peer_identity::PeerClaim;
        use crate::cluster::rpc::AppendEntriesRequest as WireAppendEntries;
        use crate::cluster::server::RaftRpcHandler;
        use openraft::raft::AppendEntriesRequest;
        use tokio_rustls::rustls::pki_types::CertificateDer;
        use tonic::metadata::MetadataMap;

        const A: ClusterId = ClusterId::new(Uuid::from_u128(0xA));
        let ca = TestCa::new();
        let dir = tempdir().unwrap();
        let engine = Arc::new(clustered_node_of(&ca, dir.path(), 2, &[1, 3]).await);
        let handler = RaftRpcHandler::new(2, Arc::clone(&engine));
        let mut md = MetadataMap::new();
        PeerClaim {
            cluster_id: Some(A),
            source: 1,
            target: 2,
        }
        .stamp(&mut md);
        let certs = vec![CertificateDer::from(ca.leaf_for_node(1).der)];
        let aer = |prev_log_id: Option<LogId<u64>>| {
            let req: AppendEntriesRequest<HearthRaftConfig> = AppendEntriesRequest {
                vote: Vote::new_committed(1, 1),
                prev_log_id,
                entries: vec![],
                leader_commit: None,
            };
            WireAppendEntries {
                payload: wire::encode(&req).unwrap(),
                leader_quorum_ack_age_ms: Some(1),
                follower_stamp_echo: None,
            }
        };

        let garbage = WireAppendEntries {
            payload: b"not an AppendEntries".to_vec(),
            leader_quorum_ack_age_ms: Some(1),
            follower_stamp_echo: None,
        };
        let undecodable = handler
            .serve_append_entries(&md, Some(&certs), garbage)
            .await;
        assert!(
            undecodable.is_err(),
            "garbage was answered: {undecodable:?}"
        );
        assert_eq!(engine.cluster_id(), None, "adopted from an undecodable RPC");
        assert_eq!(persisted_cluster_id(&engine), None);

        let unknown_prev = Some(LogId::new(CommittedLeaderId::new(1, 1), 5));
        let conflict = handler
            .serve_append_entries(&md, Some(&certs), aer(unknown_prev))
            .await
            .expect("answered");
        let conflict: openraft::raft::AppendEntriesResponse<u64> =
            wire::decode(&conflict.payload).unwrap();
        assert!(conflict.is_conflict(), "{conflict:?}");
        assert_eq!(engine.cluster_id(), None, "adopted from a rejected RPC");
        assert_eq!(persisted_cluster_id(&engine), None);

        let accepted = handler
            .serve_append_entries(&md, Some(&certs), aer(None))
            .await
            .expect("answered");
        let accepted: openraft::raft::AppendEntriesResponse<u64> =
            wire::decode(&accepted.payload).unwrap();
        assert!(accepted.is_success(), "{accepted:?}");
        assert_eq!(engine.cluster_id(), Some(A));
        assert_eq!(persisted_cluster_id(&engine), Some(A));
    }
}
