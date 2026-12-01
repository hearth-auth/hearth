//! AC-1 through AC-4: multi-node Raft HA failover simulation (HEA-738).
//!
//! Tests use an in-memory network factory to create 3-node Raft clusters
//! entirely in-process — no TLS, no gRPC, no real ports.
//!
//! AC-1 — Partition: tokens committed before a network partition are readable
//!         on every node after the partition heals.
//! AC-2 — Leader kill: a new leader is elected within 10 s; no data loss.
//! AC-3 — Rolling restart: zero read errors while nodes restart one at a time.
//! AC-4 — Snapshot catch-up: a cold follower reaches parity via snapshot install.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openraft::{
    error::{InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError},
    network::{RPCOption, RaftNetwork, RaftNetworkFactory},
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    Config as RaftConfig, SnapshotPolicy,
};
use uuid::Uuid;

use hearth::cluster::types::RaftCommand;
use hearth::cluster::{HearthLogStore, HearthNode, HearthRaftConfig, HearthStateMachine};
use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

// ── Shared registry types ─────────────────────────────────────────────────────

type NodeRegistry = Arc<Mutex<HashMap<u64, openraft::Raft<HearthRaftConfig>>>>;
type PartitionSet = Arc<Mutex<HashSet<(u64, u64)>>>;

// ── In-memory network factory ─────────────────────────────────────────────────

/// Per-node network factory. Each node gets its own copy (with its own node ID)
/// but all copies share the cluster-wide registry and partition set via Arc.
#[derive(Clone)]
struct InMemoryNetworkFactory {
    self_id: u64,
    nodes: NodeRegistry,
    partitioned: PartitionSet,
}

impl InMemoryNetworkFactory {
    fn new(self_id: u64, nodes: NodeRegistry, partitioned: PartitionSet) -> Self {
        Self {
            self_id,
            nodes,
            partitioned,
        }
    }
}

impl RaftNetworkFactory<HearthRaftConfig> for InMemoryNetworkFactory {
    type Network = InMemoryPeer;

    async fn new_client(&mut self, target: u64, _node: &HearthNode) -> InMemoryPeer {
        InMemoryPeer {
            source_id: self.self_id,
            target,
            nodes: Arc::clone(&self.nodes),
            partitioned: Arc::clone(&self.partitioned),
        }
    }
}

// ── In-memory peer connection ─────────────────────────────────────────────────

struct InMemoryPeer {
    source_id: u64,
    target: u64,
    nodes: NodeRegistry,
    partitioned: PartitionSet,
}

impl InMemoryPeer {
    fn is_partitioned(&self) -> bool {
        self.partitioned
            .lock()
            .unwrap()
            .contains(&(self.source_id, self.target))
    }

    fn get_raft(&self) -> Option<openraft::Raft<HearthRaftConfig>> {
        self.nodes.lock().unwrap().get(&self.target).cloned()
    }
}

impl RaftNetwork<HearthRaftConfig> for InMemoryPeer {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<HearthRaftConfig>,
        _opt: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, HearthNode, RaftError<u64>>> {
        if self.is_partitioned() {
            let e = io::Error::new(io::ErrorKind::ConnectionRefused, "simulated partition");
            return Err(RPCError::Network(NetworkError::new(&e)));
        }
        match self.get_raft() {
            None => {
                let e = io::Error::new(io::ErrorKind::NotConnected, "node not in registry");
                Err(RPCError::Network(NetworkError::new(&e)))
            }
            Some(raft) => raft.append_entries(rpc).await.map_err(|source| {
                RPCError::RemoteError(RemoteError {
                    target: self.target,
                    target_node: None,
                    source,
                })
            }),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<HearthRaftConfig>,
        _opt: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, HearthNode, RaftError<u64, InstallSnapshotError>>,
    > {
        if self.is_partitioned() {
            let e = io::Error::new(io::ErrorKind::ConnectionRefused, "simulated partition");
            return Err(RPCError::Network(NetworkError::new(&e)));
        }
        match self.get_raft() {
            None => {
                let e = io::Error::new(io::ErrorKind::NotConnected, "node not in registry");
                Err(RPCError::Network(NetworkError::new(&e)))
            }
            Some(raft) => raft.install_snapshot(rpc).await.map_err(|source| {
                RPCError::RemoteError(RemoteError {
                    target: self.target,
                    target_node: None,
                    source,
                })
            }),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _opt: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, HearthNode, RaftError<u64>>> {
        if self.is_partitioned() {
            let e = io::Error::new(io::ErrorKind::ConnectionRefused, "simulated partition");
            return Err(RPCError::Network(NetworkError::new(&e)));
        }
        match self.get_raft() {
            None => {
                let e = io::Error::new(io::ErrorKind::NotConnected, "node not in registry");
                Err(RPCError::Network(NetworkError::new(&e)))
            }
            Some(raft) => raft.vote(rpc).await.map_err(|source| {
                RPCError::RemoteError(RemoteError {
                    target: self.target,
                    target_node: None,
                    source,
                })
            }),
        }
    }
}

// ── Test cluster helpers ──────────────────────────────────────────────────────

struct NodeHandle {
    id: u64,
    /// `None` once [`TestCluster::crash_node`] has released it to simulate process death.
    raft: Option<openraft::Raft<HearthRaftConfig>>,
    /// `None` once [`TestCluster::crash_node`] has released it. Dropping the last `Arc`
    /// releases the engine's exclusive `data_dir` lock, which is what lets the same
    /// directory be reopened afterwards.
    storage: Option<Arc<EmbeddedStorageEngine>>,
    data_dir: std::path::PathBuf,
    log_db_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl NodeHandle {
    /// The node's Raft handle. Panics if the node has been crashed.
    fn raft(&self) -> &openraft::Raft<HearthRaftConfig> {
        self.raft
            .as_ref()
            .expect("node has been crashed; its Raft handle was released")
    }

    /// The node's storage engine. Panics if the node has been crashed.
    fn storage(&self) -> &Arc<EmbeddedStorageEngine> {
        self.storage
            .as_ref()
            .expect("node has been crashed; its storage engine was released")
    }
}

struct TestCluster {
    nodes: Vec<NodeHandle>,
    registry: NodeRegistry,
    partitioned: PartitionSet,
    realm: RealmId,
    raft_config: Arc<RaftConfig>,
}

fn make_raft_config(snapshot_policy: SnapshotPolicy) -> Arc<RaftConfig> {
    Arc::new(
        RaftConfig {
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            max_in_snapshot_log_to_keep: 0,
            snapshot_policy,
            ..RaftConfig::default()
        }
        .validate()
        .expect("valid raft config"),
    )
}

impl TestCluster {
    async fn new(n: usize, snapshot_policy: SnapshotPolicy) -> Self {
        let registry: NodeRegistry = Arc::new(Mutex::new(HashMap::new()));
        let partitioned: PartitionSet = Arc::new(Mutex::new(HashSet::new()));
        let raft_config = make_raft_config(snapshot_policy);

        let mut members: BTreeMap<u64, HearthNode> = BTreeMap::new();
        for i in 0..n {
            let id = (i + 1) as u64;
            members.insert(
                id,
                HearthNode {
                    addr: format!("mem-node-{id}"),
                },
            );
        }

        let mut nodes: Vec<NodeHandle> = Vec::new();
        for i in 0..n {
            let id = (i + 1) as u64;
            let dir = tempfile::tempdir().expect("tempdir");
            let log_db_path = dir.path().join("raft.db");
            let data_dir = dir.path().join("data");

            let log_store = HearthLogStore::open(&log_db_path).expect("log store");
            let storage_config = StorageConfig::dev(data_dir.clone());
            let storage =
                Arc::new(EmbeddedStorageEngine::open(storage_config).expect("storage engine"));
            let sm = HearthStateMachine::new(Arc::clone(&storage)).expect("state machine");
            let factory =
                InMemoryNetworkFactory::new(id, Arc::clone(&registry), Arc::clone(&partitioned));
            let raft = openraft::Raft::<HearthRaftConfig>::new(
                id,
                Arc::clone(&raft_config),
                factory,
                log_store,
                sm,
            )
            .await
            .expect("raft new");

            registry.lock().unwrap().insert(id, raft.clone());
            nodes.push(NodeHandle {
                id,
                raft: Some(raft),
                storage: Some(storage),
                data_dir,
                log_db_path,
                _dir: dir,
            });
        }

        // Bootstrap from node 1.
        nodes[0]
            .raft()
            .initialize(members)
            .await
            .expect("initialize cluster");

        // Wait up to 5 s for a leader to emerge.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let has_leader = nodes
                .iter()
                .any(|n| n.raft().metrics().borrow().current_leader.is_some());
            if has_leader {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no leader elected within 5 s during cluster setup"
            );
            tokio::time::sleep(Duration::from_millis(50)).await; // AUDIT: justified-sleep: polling Raft leader election, no event-driven alternative
        }

        let realm = RealmId::new(Uuid::new_v4());
        TestCluster {
            nodes,
            registry,
            partitioned,
            realm,
            raft_config,
        }
    }

    /// Index of the node that currently believes itself to be leader.
    fn leader_idx(&self) -> Option<usize> {
        self.nodes.iter().position(|n| {
            let m = n.raft().metrics().borrow().clone();
            m.current_leader == Some(n.id)
        })
    }

    /// Index of the node that currently believes itself to be leader,
    /// excluding nodes with the given IDs.
    fn leader_idx_excluding(&self, exclude: &[u64]) -> Option<usize> {
        self.nodes.iter().position(|n| {
            if exclude.contains(&n.id) {
                return false;
            }
            let m = n.raft().metrics().borrow().clone();
            m.current_leader == Some(n.id)
        })
    }

    /// Write a key-value pair through the current leader. Retries up to 5 s.
    async fn write_kv(&self, key: &[u8], value: &[u8]) -> u64 {
        self.write_kv_excluding(key, value, &[]).await
    }

    /// Write through the leader, skipping excluded node IDs (e.g., killed nodes).
    async fn write_kv_excluding(&self, key: &[u8], value: &[u8], exclude: &[u64]) -> u64 {
        let cmd = RaftCommand::Put {
            leader_timestamp: 0,
            realm: self.realm.clone(),
            key: key.to_vec(),
            value: value.to_vec(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(idx) = self.leader_idx_excluding(exclude) {
                if let Ok(resp) = self.nodes[idx].raft().client_write(cmd.clone()).await {
                    return resp.log_id.index;
                }
            }
            assert!(Instant::now() < deadline, "write_kv timed out after 5 s");
            tokio::time::sleep(Duration::from_millis(50)).await; // AUDIT: justified-sleep: polling Raft leader election, no event-driven alternative
        }
    }

    /// Read a key directly from a node's storage (bypasses Raft read path).
    fn read_from(&self, node_idx: usize, key: &[u8]) -> Option<Vec<u8>> {
        self.nodes[node_idx]
            .storage()
            .get(&self.realm, key)
            .expect("storage read")
    }

    /// Partition all traffic between `a_id` and `b_id` (both directions).
    fn partition(&self, a_id: u64, b_id: u64) {
        let mut p = self.partitioned.lock().unwrap();
        p.insert((a_id, b_id));
        p.insert((b_id, a_id));
    }

    /// Heal the partition between `a_id` and `b_id`.
    fn heal(&self, a_id: u64, b_id: u64) {
        let mut p = self.partitioned.lock().unwrap();
        p.remove(&(a_id, b_id));
        p.remove(&(b_id, a_id));
    }

    /// Remove a node from the registry (simulates crash/shutdown for routing).
    fn unregister(&self, id: u64) {
        self.registry.lock().unwrap().remove(&id);
    }

    /// Re-register a raft instance in the registry.
    fn register(&self, id: u64, raft: openraft::Raft<HearthRaftConfig>) {
        self.registry.lock().unwrap().insert(id, raft);
    }

    /// Simulates process death for node `pos`: shuts the Raft node down, removes it from
    /// the in-memory network registry, and drops every handle to its storage engine.
    ///
    /// Dropping the engine is what releases the exclusive `data_dir` advisory lock — the
    /// same thing the kernel does when a real process exits. Without it, reopening the
    /// node's `data_dir` fails with `StorageError::AlreadyLocked`, because a crashed
    /// process cannot still be holding its own database open.
    ///
    /// The node's `TempDir` is deliberately kept alive so the on-disk state survives for
    /// the reopen/replay path.
    async fn crash_node(&mut self, pos: usize) -> u64 {
        let id = self.nodes[pos].id;
        let raft = self.nodes[pos]
            .raft
            .take()
            .expect("node has already been crashed");
        raft.shutdown().await.expect("shutdown (crash)");
        self.unregister(id);
        drop(raft);
        drop(self.nodes[pos].storage.take());
        id
    }

    /// Reinstalls the handles of a node previously released by [`Self::crash_node`], so
    /// later iterations read through the *restarted* engine rather than the dead one.
    fn restore_node(
        &mut self,
        pos: usize,
        raft: openraft::Raft<HearthRaftConfig>,
        storage: Arc<EmbeddedStorageEngine>,
    ) {
        self.nodes[pos].raft = Some(raft);
        self.nodes[pos].storage = Some(storage);
    }

    /// Wait until all listed node indices have applied at least `min_index`.
    async fn wait_applied_on(&self, indices: &[usize], min_index: u64, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let all_ok = indices.iter().all(|&i| {
                let m = self.nodes[i].raft().metrics().borrow().clone();
                m.last_applied.as_ref().map(|id| id.index).unwrap_or(0) >= min_index
            });
            if all_ok {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "nodes did not reach applied index {min_index} within timeout"
            );
            tokio::time::sleep(Duration::from_millis(100)).await; // AUDIT: justified-sleep: polling Raft state convergence, no event-driven alternative
        }
    }

    /// Wait until all nodes have applied at least `min_index`.
    async fn wait_applied(&self, min_index: u64, timeout: Duration) {
        let all: Vec<usize> = (0..self.nodes.len()).collect();
        self.wait_applied_on(&all, min_index, timeout).await;
    }
}

// ── AC-1: Network partition and convergence ───────────────────────────────────

/// Given a 3-node cluster with a simulated network partition between the leader
/// and one follower, when the partition heals, all 3 nodes converge to the same
/// `last_applied_index` and all tokens written before the partition are readable
/// on every node.
#[tokio::test]
async fn simulation_partition_and_convergence() {
    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    // Write 5 tokens before the partition.
    let mut last_idx = 0u64;
    for i in 0u8..5 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }

    // Identify leader and a follower to isolate.
    let leader_id = cluster.nodes[cluster.leader_idx().expect("leader")].id;
    let follower_id = cluster.nodes.iter().find(|n| n.id != leader_id).unwrap().id;
    let follower_idx = cluster
        .nodes
        .iter()
        .position(|n| n.id == follower_id)
        .unwrap();

    // Partition leader from one follower. Leader still has quorum with the other.
    cluster.partition(leader_id, follower_id);

    // Write 5 more tokens — succeeds because leader + one follower = quorum.
    for i in 5u8..10 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }

    // ── The assertion that makes the partition load-bearing (task 26.48) ─────
    //
    // Without this the test proved nothing: it partitioned, wrote, healed and
    // asserted convergence — and convergence holds just as well when no
    // partition was ever injected. Rewriting `InMemoryPeer::is_partitioned` to
    // return `false` unconditionally left it passing (`1 test run: 1 passed`).
    //
    // While the partition holds, the isolated follower cannot have received
    // the post-partition entries: `append_entries` to it is refused at the
    // network layer, and Raft followers never forward to one another. So this
    // is deterministic, not a race — and it is exactly what a vacuous
    // `is_partitioned()` breaks, because the entries would then arrive.
    let isolated_applied = cluster.nodes[follower_idx]
        .raft()
        .metrics()
        .borrow()
        .last_applied
        .as_ref()
        .map(|id| id.index)
        .unwrap_or(0);
    assert!(
        isolated_applied < last_idx,
        "AC-1 FAIL: the partition is not being injected — the isolated follower \
         (node {follower_id}) applied index {isolated_applied}, which has already reached the \
         leader's {last_idx}. Check InMemoryPeer::is_partitioned"
    );
    for i in 5u8..10 {
        assert_eq!(
            cluster.read_from(follower_idx, &[i]),
            None,
            "AC-1 FAIL: key={i} was written after the partition yet is readable on the \
             isolated follower (node {follower_id}) — the partition is not being injected"
        );
    }

    // Heal partition.
    cluster.heal(leader_id, follower_id);

    // AC-1 convergence gate: all 3 nodes must reach last_idx.
    cluster
        .wait_applied(last_idx, Duration::from_secs(10))
        .await;

    // Small propagation buffer before asserting storage reads.
    tokio::time::sleep(Duration::from_millis(200)).await; // AUDIT: justified-sleep: polling Raft state convergence, no event-driven alternative

    // Verify convergence on all applied indices.
    let applied: Vec<u64> = cluster
        .nodes
        .iter()
        .map(|n| {
            n.raft()
                .metrics()
                .borrow()
                .last_applied
                .as_ref()
                .map(|id| id.index)
                .unwrap_or(0)
        })
        .collect();
    assert!(
        applied.iter().all(|&i| i >= last_idx),
        "AC-1 FAIL: not all nodes converged — applied indices: {:?}, expected >= {last_idx}",
        applied
    );

    // All 10 tokens must be readable on the formerly-partitioned follower.
    for i in 0u8..10 {
        let got = cluster.read_from(follower_idx, &[i]);
        assert_eq!(
            got,
            Some(vec![i * 10]),
            "AC-1 FAIL: token key={i} missing on follower (node {follower_id}) after heal"
        );
    }
}

// ── Split-brain: a minority leader cannot commit ─────────────────────────────

/// Task 26.48 — before this test the repository contained **zero** split-brain
/// tests. `simulation_partition_and_convergence` partitions the leader from
/// *one* follower, so the leader keeps quorum throughout and the two halves
/// never disagree about anything.
///
/// This isolates the leader into a **minority** — cut off from both followers
/// of a three-node cluster — and asserts the three properties that together
/// say "no split brain":
///
/// 1. The isolated leader cannot commit. Its write neither succeeds nor lands
///    on the majority side.
/// 2. The majority side elects a new leader, and it does so at a **strictly
///    higher term** than the isolated node's. Two nodes may each believe they
///    lead, but never in the same term — which is what makes the stale one's
///    writes unable to commit.
/// 3. After the partition heals, the isolated node's uncommitted entry is gone
///    everywhere, overwritten by the real leader's log.
#[tokio::test]
async fn simulation_minority_leader_cannot_commit_and_terms_never_collide() {
    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    // Committed baseline, visible on all three nodes.
    let mut baseline_idx = 0u64;
    for i in 0u8..3 {
        baseline_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }
    cluster
        .wait_applied(baseline_idx, Duration::from_secs(10))
        .await;

    let old_leader_pos = cluster.leader_idx().expect("leader");
    let old_leader_id = cluster.nodes[old_leader_pos].id;
    let old_term = cluster.nodes[old_leader_pos]
        .raft()
        .metrics()
        .borrow()
        .current_term;
    let majority: Vec<usize> = (0..3).filter(|&i| i != old_leader_pos).collect();

    // Isolate the leader from BOTH followers: it is now a minority of one.
    for &pos in &majority {
        cluster.partition(old_leader_id, cluster.nodes[pos].id);
    }

    // ── Property 1: the minority leader cannot commit ────────────────────────
    const STALE_KEY: &[u8] = b"written-while-isolated";
    let stale_write = tokio::time::timeout(
        Duration::from_secs(3),
        cluster.nodes[old_leader_pos]
            .raft()
            .client_write(RaftCommand::Put {
                leader_timestamp: 0,
                realm: cluster.realm.clone(),
                key: STALE_KEY.to_vec(),
                value: b"never-committed".to_vec(),
            }),
    )
    .await;
    assert!(
        !matches!(stale_write, Ok(Ok(_))),
        "SPLIT-BRAIN FAIL: a leader isolated from every peer committed a write \
         (node {old_leader_id}) — a minority of one cannot reach quorum, so either the \
         partition is not being injected or quorum is not being enforced"
    );

    // ── Property 2: the majority elects a new leader at a higher term ────────
    let deadline = Instant::now() + Duration::from_secs(10);
    let new_leader_pos = loop {
        if let Some(pos) = cluster.leader_idx_excluding(&[old_leader_id]) {
            break pos;
        }
        assert!(
            Instant::now() < deadline,
            "SPLIT-BRAIN FAIL: the majority side never elected a replacement leader \
             within 10 s after the leader was isolated"
        );
        tokio::time::sleep(Duration::from_millis(50)).await; // AUDIT: justified-sleep: polling Raft leader election, no event-driven alternative
    };
    let new_leader_id = cluster.nodes[new_leader_pos].id;
    let new_term = cluster.nodes[new_leader_pos]
        .raft()
        .metrics()
        .borrow()
        .current_term;
    assert_ne!(
        new_leader_id, old_leader_id,
        "SPLIT-BRAIN FAIL: the isolated node is still being reported as leader by the \
         majority side"
    );
    assert!(
        new_term > old_term,
        "SPLIT-BRAIN FAIL: the replacement leader (node {new_leader_id}) holds term \
         {new_term}, which is not above the isolated node's term {old_term} — two nodes \
         would then be leader for the same term"
    );

    // The uncommitted write never reached the majority side.
    for &pos in &majority {
        assert_eq!(
            cluster.read_from(pos, STALE_KEY),
            None,
            "SPLIT-BRAIN FAIL: an uncommitted write from the isolated leader is readable \
             on node {} of the majority side",
            cluster.nodes[pos].id
        );
    }

    // ── Property 3: healing erases the minority's uncommitted entry ──────────
    for &pos in &majority {
        cluster.heal(old_leader_id, cluster.nodes[pos].id);
    }
    let after_heal_idx = cluster
        .write_kv_excluding(b"after-heal", b"committed", &[])
        .await;
    cluster
        .wait_applied(after_heal_idx, Duration::from_secs(10))
        .await;
    for pos in 0..3 {
        assert_eq!(
            cluster.read_from(pos, STALE_KEY),
            None,
            "SPLIT-BRAIN FAIL: the isolated leader's uncommitted write survived the heal \
             on node {}",
            cluster.nodes[pos].id
        );
        assert_eq!(
            cluster.read_from(pos, b"after-heal"),
            Some(b"committed".to_vec()),
            "SPLIT-BRAIN FAIL: node {} did not converge on the post-heal write",
            cluster.nodes[pos].id
        );
    }
}

// ── AC-2: Leader kill and re-election ────────────────────────────────────────

/// Given a 3-node cluster actively processing writes, when the leader is killed,
/// a new leader is elected within 10 s, in-flight writes succeed on the new
/// leader, and no token is duplicated.
#[tokio::test]
async fn simulation_leader_kill_and_election() {
    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    // Write 3 tokens to establish committed baseline.
    let mut last_idx = 0u64;
    for i in 0u8..3 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }
    // Let state machines apply before kill.
    cluster.wait_applied(last_idx, Duration::from_secs(5)).await;

    // Record and kill the leader.
    let leader_idx = cluster.leader_idx().expect("leader before kill");
    let killed_id = cluster.nodes[leader_idx].id;
    cluster.nodes[leader_idx]
        .raft()
        .shutdown()
        .await
        .expect("shutdown");
    cluster.unregister(killed_id);

    // AC-2(a): new leader must emerge within 10 s.
    let election_start = Instant::now();
    let deadline = election_start + Duration::from_secs(10);
    loop {
        if cluster.leader_idx_excluding(&[killed_id]).is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "AC-2 FAIL: no new leader elected within 10 s after leader kill"
        );
        tokio::time::sleep(Duration::from_millis(100)).await; // AUDIT: justified-sleep: polling Raft state convergence, no event-driven alternative
    }
    let election_ms = election_start.elapsed().as_millis();

    // AC-2(b): write 3 more tokens on the new leader (retry path exercises
    // in-flight recovery after the old leader died).
    for i in 3u8..6 {
        last_idx = cluster
            .write_kv_excluding(&[i], &[i * 10], &[killed_id])
            .await;
    }

    // Wait for the 2 surviving nodes to apply all entries.
    let survivors: Vec<usize> = cluster
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.id != killed_id)
        .map(|(i, _)| i)
        .collect();
    cluster
        .wait_applied_on(&survivors, last_idx, Duration::from_secs(5))
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await; // AUDIT: justified-sleep: polling Raft state convergence, no event-driven alternative

    // All 6 tokens must be readable on both surviving nodes.
    for &sidx in &survivors {
        // Tokens 0-2 committed before kill.
        for i in 0u8..3 {
            let got = cluster.read_from(sidx, &[i]);
            assert_eq!(
                got,
                Some(vec![i * 10]),
                "AC-2 FAIL: pre-kill token {i} missing on node {}",
                cluster.nodes[sidx].id
            );
        }
        // Tokens 3-5 written after re-election.
        for i in 3u8..6 {
            let got = cluster.read_from(sidx, &[i]);
            assert_eq!(
                got,
                Some(vec![i * 10]),
                "AC-2 FAIL: post-election token {i} missing on node {}",
                cluster.nodes[sidx].id
            );
        }
    }

    // AC-2(c): no duplication — each key has exactly one value.
    for &sidx in &survivors {
        for i in 0u8..6 {
            // Compare the Option directly: `unwrap_or_default()` would fold a
            // missing key into an empty vec, blurring "absent" and "wrong value".
            let v = cluster.read_from(sidx, &[i]);
            assert_eq!(
                v,
                Some(vec![i * 10]),
                "AC-2 FAIL: missing, duplicate, or corrupted value for token {i} on node {}",
                cluster.nodes[sidx].id
            );
        }
    }

    assert!(
        election_ms <= 10_000,
        "AC-2 FAIL: election took {election_ms} ms, exceeds 10 s limit"
    );
}

// ── AC-3: Rolling restart with zero read errors ───────────────────────────────

/// Given a 3-node cluster under load, when each node is restarted one at a
/// time (the restarted node rejoins before the next is stopped), zero
/// validate_token (read) errors are returned from the two non-restarting nodes.
#[tokio::test]
async fn simulation_rolling_restart_zero_errors() {
    let mut cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    // Establish committed baseline.
    let mut last_idx = 0u64;
    for i in 0u8..5 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }
    cluster.wait_applied(last_idx, Duration::from_secs(5)).await;

    let mut read_errors: u64 = 0;

    for restart_pos in 0..3usize {
        // Shut down the node, remove it from routing, and release its storage engine so
        // the exclusive `data_dir` lock is free for the reopen below.
        let restart_id = cluster.crash_node(restart_pos).await;

        // While the node is down, verify the two peers serve reads without error.
        for _ in 0..5 {
            for peer_pos in 0..3usize {
                if peer_pos == restart_pos {
                    continue;
                }
                for i in 0u8..5 {
                    match cluster.nodes[peer_pos].storage().get(&cluster.realm, &[i]) {
                        Ok(_) => {}
                        Err(_) => read_errors += 1,
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await; // AUDIT: justified-sleep: polling Raft leader election, no event-driven alternative
        }

        // Reopen the node from the same on-disk state (simulates process restart).
        let log_store =
            HearthLogStore::open(&cluster.nodes[restart_pos].log_db_path).expect("reopen log");
        let storage_config = StorageConfig::dev(cluster.nodes[restart_pos].data_dir.clone());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(storage_config).expect("reopen storage"));
        let sm = HearthStateMachine::new(Arc::clone(&storage)).expect("state machine");
        let factory = InMemoryNetworkFactory::new(
            restart_id,
            Arc::clone(&cluster.registry),
            Arc::clone(&cluster.partitioned),
        );
        let restarted = openraft::Raft::<HearthRaftConfig>::new(
            restart_id,
            Arc::clone(&cluster.raft_config),
            factory,
            log_store,
            sm,
        )
        .await
        .expect("raft new after restart");

        cluster.register(restart_id, restarted.clone());
        // Reinstall the live handles so later loop iterations read this node through the
        // restarted engine, not the one that was just released.
        cluster.restore_node(restart_pos, restarted.clone(), Arc::clone(&storage));

        // Wait for the restarted node to catch up before continuing.
        let catch_up_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let m = restarted.metrics().borrow().clone();
            if m.last_applied.as_ref().map(|id| id.index).unwrap_or(0) >= last_idx {
                break;
            }
            assert!(
                Instant::now() < catch_up_deadline,
                "AC-3 FAIL: restarted node {restart_id} did not rejoin within 10 s"
            );
            tokio::time::sleep(Duration::from_millis(100)).await; // AUDIT: justified-sleep: polling Raft state convergence, no event-driven alternative
        }
    }

    assert_eq!(
        read_errors, 0,
        "AC-3 FAIL: {read_errors} read errors observed during rolling restart window"
    );
}

// ── AC-4: Snapshot catch-up for a cold follower ───────────────────────────────

/// Given a 3-node cluster where a follower is isolated immediately (simulating a
/// cold start with no prior log), when the isolation is healed after the leader
/// has taken a snapshot, the cold node reaches `last_applied_index` parity within
/// 30 s via snapshot installation.
#[tokio::test]
async fn simulation_snapshot_catchup_new_follower() {
    // Never auto-snapshot during writes — manual trigger below forces compaction
    // after the 20-write loop completes, so the cold node must use snapshot catch-up.
    let mut cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    // Always isolate a FOLLOWER — isolating the leader would block all writes
    // because the leader cannot reach quorum with itself alone.
    let leader_idx = cluster.leader_idx().expect("leader at start");
    let leader_id = cluster.nodes[leader_idx].id;

    // Pick the first non-leader as the cold node.
    let cold_idx = (0..3).find(|&i| cluster.nodes[i].id != leader_id).unwrap();
    let cold_id = cluster.nodes[cold_idx].id;

    // Collect the IDs of the two active (non-cold) nodes.
    let peer_ids: Vec<u64> = cluster
        .nodes
        .iter()
        .filter(|n| n.id != cold_id)
        .map(|n| n.id)
        .collect();

    // Partition cold from all peers.
    for &pid in &peer_ids {
        cluster.partition(cold_id, pid);
    }

    // Write 20 tokens on the 2-node quorum; explicitly skip the cold node.
    let mut last_idx = 0u64;
    for i in 0u8..20 {
        last_idx = cluster.write_kv_excluding(&[i], &[i * 2], &[cold_id]).await;
    }

    // Wait for the two active nodes to apply all entries.
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != cold_idx).collect();
    cluster
        .wait_applied_on(&active_indices, last_idx, Duration::from_secs(10))
        .await;

    // Force a snapshot on the leader so old log entries are compacted away.
    cluster.nodes[leader_idx]
        .raft()
        .trigger()
        .snapshot()
        .await
        .expect("trigger snapshot");

    // Allow the snapshot to build and log purge to settle.
    tokio::time::sleep(Duration::from_millis(500)).await; // AUDIT: justified-sleep: waiting for snapshot install completion, no event-driven alternative

    // Heal partition — cold node reconnects with empty log (no prior state).
    for &pid in &peer_ids {
        cluster.heal(cold_id, pid);
    }

    // AC-4 parity gate: cold node must catch up within 30 s via snapshot install.
    let parity_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let m = cluster.nodes[cold_idx].raft().metrics().borrow().clone();
        let applied = m.last_applied.as_ref().map(|id| id.index).unwrap_or(0);
        if applied >= last_idx {
            break;
        }
        assert!(
            Instant::now() < parity_deadline,
            "AC-4 FAIL: cold node {cold_id} has not reached applied index {last_idx} \
             within 30 s (current applied = {applied})"
        );
        tokio::time::sleep(Duration::from_millis(200)).await; // AUDIT: justified-sleep: polling Raft state convergence, no event-driven alternative
    }

    // Verify data by reopening storage from disk: snapshot install atomically renames a
    // freshly-replayed directory over `data_dir`, so the cold node's original `Arc` still
    // points at the renamed-away inode and is genuinely stale. Shut the node down first so
    // its engine (and the exclusive `data_dir` lock) is released before reopening.
    cluster.crash_node(cold_idx).await;
    let fresh_storage =
        EmbeddedStorageEngine::open(StorageConfig::dev(cluster.nodes[cold_idx].data_dir.clone()))
            .expect("reopen cold-node storage after snapshot install");

    for i in 0u8..20 {
        let got = fresh_storage
            .get(&cluster.realm, &[i])
            .expect("storage read");
        assert_eq!(
            got,
            Some(vec![i * 2]),
            "AC-4 FAIL: token key={i} missing on cold node {cold_id} after snapshot catch-up"
        );
    }
}

// ── H1: restart after the log was purged ──────────────────────────────────────

/// Given a cluster whose snapshot policy purges the Raft log (every 10
/// entries, keeping none), when a follower is restarted in place, it comes
/// back: it resumes from its persisted applied index instead of asking the log
/// for index 0 (which the purge removed), and it does not re-count an
/// increment it had already applied.
///
/// Before the applied state was persisted, the restart failed inside
/// `Raft::new` ("Failed to get log entries, expected index: [0, N)") once the
/// log had been purged — with the default policy, after about 5,000 writes.
#[tokio::test]
async fn simulation_restart_after_log_purge() {
    let mut cluster = TestCluster::new(3, SnapshotPolicy::LogsSinceLast(10)).await;
    let counter = b"counter".to_vec();
    let increment = RaftCommand::IncrementU64 {
        leader_timestamp: 0,
        realm: cluster.realm.clone(),
        key: counter.clone(),
    };

    let mut last_idx = 0;
    let mut increments = 0_u64;
    for i in 0u8..40 {
        last_idx = cluster.write_kv(&[i], &[i]).await;
        if i % 4 == 0 {
            let leader = cluster.leader_idx().expect("leader");
            last_idx = cluster.nodes[leader]
                .raft()
                .client_write(increment.clone())
                .await
                .expect("increment")
                .log_id
                .index;
            increments += 1;
        }
    }
    cluster
        .wait_applied(last_idx, Duration::from_secs(10))
        .await;

    let leader = cluster.leader_idx().expect("leader");
    let follower = (0..3).find(|&i| i != leader).expect("a follower");
    // The follower's own snapshot policy purges its log too.
    let deadline = Instant::now() + Duration::from_secs(10);
    while cluster.nodes[follower]
        .raft()
        .metrics()
        .borrow()
        .purged
        .is_none()
    {
        assert!(
            Instant::now() < deadline,
            "the follower never purged its log"
        );
        tokio::time::sleep(Duration::from_millis(50)).await; // AUDIT: justified-sleep: polling Raft metrics, no event-driven alternative
    }

    let restart_id = cluster.crash_node(follower).await;
    let log_store = HearthLogStore::open(&cluster.nodes[follower].log_db_path).expect("reopen log");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(cluster.nodes[follower].data_dir.clone()))
            .expect("reopen storage"),
    );
    let sm = HearthStateMachine::new(Arc::clone(&storage)).expect("state machine");
    let factory = InMemoryNetworkFactory::new(
        restart_id,
        Arc::clone(&cluster.registry),
        Arc::clone(&cluster.partitioned),
    );
    let restarted = openraft::Raft::<HearthRaftConfig>::new(
        restart_id,
        Arc::clone(&cluster.raft_config),
        factory,
        log_store,
        sm,
    )
    .await
    .expect("a follower whose log was purged must restart in place");
    // Before it is reachable again (not yet registered), its applied index
    // can only come from its own disk.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !restarted
        .metrics()
        .borrow()
        .last_applied
        .is_some_and(|l| l.index >= last_idx)
    {
        assert!(
            Instant::now() < deadline,
            "the restarted node resumes from its persisted applied index"
        );
        tokio::time::sleep(Duration::from_millis(20)).await; // AUDIT: justified-sleep: polling Raft metrics, no event-driven alternative
    }
    cluster.register(restart_id, restarted.clone());
    cluster.restore_node(follower, restarted, Arc::clone(&storage));

    // It keeps applying new entries after the restart.
    let after = cluster.write_kv(b"after-restart", b"v").await;
    cluster.wait_applied(after, Duration::from_secs(10)).await;
    assert_eq!(
        cluster.read_from(follower, b"after-restart"),
        Some(b"v".to_vec())
    );
    for i in 0u8..40 {
        assert_eq!(cluster.read_from(follower, &[i]), Some(vec![i]), "key {i}");
    }
    assert_eq!(
        cluster.read_from(follower, &counter),
        Some(increments.to_le_bytes().to_vec()),
        "every increment counted exactly once across the restart"
    );
}

// ── #982: a learner killed during its snapshot install ───────────────────────

/// Where the kill lands in a learner's snapshot install.
#[derive(Clone, Copy, Debug, PartialEq)]
enum InstallKill {
    /// Before the restore changes the store. openraft purges the log for
    /// the snapshot while the state machine starts to install it, so the
    /// learner's log is purged and its store is still empty.
    BeforeRestore,
    /// Inside the restore: the marker is in place and the store holds part
    /// of the snapshot's rows.
    InsideRestore,
}

/// Rows the cluster holds, more than two restore batches (4,096 rows each).
const LEARNER_ROWS: u32 = 9_000;

fn learner_row(i: u32) -> (Vec<u8>, Vec<u8>) {
    (
        format!("row-{i:05}").into_bytes(),
        format!("value-{i}").into_bytes(),
    )
}

/// A learner added to a cluster whose leader purged its log catches up by
/// snapshot (#977). It is killed during that install, then restarted the way
/// `hearth serve` starts a cluster node. It must start from its own disk
/// with every row of the snapshot, with its Raft state (vote and log)
/// untouched by the start, and follow the leader again (#982).
async fn a_learner_killed_during_its_snapshot_install_restarts(kill: InstallKill) {
    use openraft::storage::RaftLogStorage;

    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;
    let mut last = 0;
    for chunk in 0..3 {
        let rows = (chunk * 3_000..(chunk + 1) * 3_000)
            .map(learner_row)
            .collect();
        let cmd = RaftCommand::Batch {
            leader_timestamp: 0,
            realm: cluster.realm.clone(),
            entries: rows,
        };
        let leader = cluster.leader_idx().expect("leader");
        last = cluster.nodes[leader]
            .raft()
            .client_write(cmd)
            .await
            .expect("batch write")
            .log_id
            .index;
    }
    cluster.wait_applied(last, Duration::from_secs(10)).await;
    let leader = cluster.nodes[cluster.leader_idx().expect("leader")]
        .raft()
        .clone();
    leader.trigger().snapshot().await.expect("trigger snapshot");
    let snapshot = leader
        .wait(Some(Duration::from_secs(10)))
        .metrics(
            |m| m.snapshot.is_some_and(|s| s.index >= last),
            "a snapshot of every row",
        )
        .await
        .expect("snapshot")
        .snapshot
        .expect("snapshot");
    leader
        .trigger()
        .purge_log(snapshot.index)
        .await
        .expect("trigger purge");
    leader
        .wait(Some(Duration::from_secs(10)))
        .metrics(
            |m| m.purged.is_some_and(|p| p.index >= snapshot.index),
            "the leader's log purged",
        )
        .await
        .expect("purge");

    // Learner 4 runs on a file system that kills it during the install.
    let id = 4;
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let log_db_path = dir.path().join("raft.db");
    let fs = Arc::new(crate::FaultFs::new());
    match kill {
        InstallKill::BeforeRestore => fs.config.kill_at_marker(),
        InstallKill::InsideRestore => fs.config.kill_after_marker_ops(3),
    }
    let storage = Arc::new(
        EmbeddedStorageEngine::open_with_fs(
            StorageConfig::dev(data_dir.clone()),
            Arc::clone(&fs) as Arc<dyn hearth::storage::Fs>,
        )
        .expect("learner storage"),
    );
    let learner = openraft::Raft::<HearthRaftConfig>::new(
        id,
        Arc::clone(&cluster.raft_config),
        InMemoryNetworkFactory::new(
            id,
            Arc::clone(&cluster.registry),
            Arc::clone(&cluster.partitioned),
        ),
        HearthLogStore::open(&log_db_path).expect("learner log"),
        HearthStateMachine::new(Arc::clone(&storage)).expect("learner state machine"),
    )
    .await
    .expect("learner raft");
    cluster.register(id, learner.clone());
    leader
        .add_learner(
            id,
            HearthNode {
                addr: format!("mem-node-{id}"),
            },
            false,
        )
        .await
        .expect("add learner");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !fs.config.killed() {
        assert!(
            Instant::now() < deadline,
            "{kill:?}: the kill never landed in the install"
        );
        tokio::time::sleep(Duration::from_millis(20)).await; // AUDIT: justified-sleep: polling for the injected kill, no event-driven alternative
    }
    // The process is gone.
    cluster.unregister(id);
    let _ = learner.shutdown().await;
    drop(learner);
    drop(storage);

    let marker = data_dir.join(crate::RESTORE_MARKER);
    let mut log_store = HearthLogStore::open(&log_db_path).expect("reopen learner log");
    let vote = log_store.read_vote().await.expect("vote");
    let log_state = log_store.get_log_state().await.expect("log state");
    match kill {
        InstallKill::BeforeRestore => {
            assert!(!marker.exists(), "the restore never began");
            assert_eq!(
                log_state.last_purged_log_id,
                Some(snapshot),
                "openraft purged the learner's log for the snapshot"
            );
        }
        InstallKill::InsideRestore => assert!(marker.exists(), "the store is torn"),
    }

    // The start, as `hearth serve` runs it for a cluster node.
    let storage = Arc::new(
        hearth::cluster::state_machine::open_storage(
            StorageConfig::dev(data_dir.clone()),
            Arc::new(hearth::storage::RealFs),
        )
        .unwrap_or_else(|e| panic!("{kill:?}: the learner does not start: {e}")),
    );
    let sm = HearthStateMachine::open(
        Arc::clone(&storage),
        Arc::new(std::sync::OnceLock::new()),
        log_state.last_purged_log_id,
    )
    .unwrap_or_else(|e| panic!("{kill:?}: the learner's state machine does not open: {e}"));
    assert_eq!(
        log_store.read_vote().await.expect("vote"),
        vote,
        "{kill:?}: the start keeps the vote"
    );
    let after_start = log_store.get_log_state().await.expect("log state");
    assert_eq!(
        (after_start.last_purged_log_id, after_start.last_log_id),
        (log_state.last_purged_log_id, log_state.last_log_id),
        "{kill:?}: the start changes no log entry"
    );
    // Every row, from its own disk, before it hears from the leader again.
    let missing = (0..LEARNER_ROWS)
        .map(learner_row)
        .filter(|(k, v)| storage.get(&cluster.realm, k).expect("read").as_ref() != Some(v))
        .count();
    assert_eq!(missing, 0, "{kill:?}: rows missing after the restart");

    let restarted = openraft::Raft::<HearthRaftConfig>::new(
        id,
        Arc::clone(&cluster.raft_config),
        InMemoryNetworkFactory::new(
            id,
            Arc::clone(&cluster.registry),
            Arc::clone(&cluster.partitioned),
        ),
        log_store,
        sm,
    )
    .await
    .unwrap_or_else(|e| panic!("{kill:?}: the learner's Raft does not start: {e}"));
    // Still unreachable for the leader (not registered): the applied state
    // comes from its own disk. The core reports metrics once it runs.
    restarted
        .wait(Some(Duration::from_secs(5)))
        .metrics(
            |m| m.last_applied.is_some_and(|l| l.index >= snapshot.index),
            "the learner resumes from the snapshot",
        )
        .await
        .unwrap_or_else(|e| panic!("{kill:?}: the learner does not resume from the snapshot: {e}"));
    cluster.register(id, restarted.clone());
    let after = cluster.write_kv(b"after-restart", b"v").await;
    restarted
        .wait(Some(Duration::from_secs(10)))
        .metrics(
            |m| m.last_applied.is_some_and(|l| l.index >= after),
            "the restarted learner applies a new write",
        )
        .await
        .unwrap_or_else(|e| panic!("{kill:?}: the learner does not follow the leader: {e}"));
    assert_eq!(
        storage.get(&cluster.realm, b"after-restart").expect("read"),
        Some(b"v".to_vec())
    );
    cluster.unregister(id);
    let _ = restarted.shutdown().await;
}

/// The Jepsen `membership` failure of 2026-11-30: killed inside the restore,
/// the learner refused every start (#982).
#[tokio::test(flavor = "multi_thread")]
async fn simulation_a_learner_killed_inside_its_snapshot_restore_restarts() {
    a_learner_killed_during_its_snapshot_install_restarts(InstallKill::InsideRestore).await;
}

/// Killed after openraft purged its log for the snapshot, but before the
/// restore began: the learner's store is behind its log.
#[tokio::test(flavor = "multi_thread")]
async fn simulation_a_learner_killed_before_its_snapshot_restore_restarts() {
    a_learner_killed_during_its_snapshot_install_restarts(InstallKill::BeforeRestore).await;
}
