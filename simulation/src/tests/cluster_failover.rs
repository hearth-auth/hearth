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

use super::poll;

type NodeRegistry = Arc<Mutex<HashMap<u64, openraft::Raft<HearthRaftConfig>>>>;
type PartitionSet = Arc<Mutex<HashSet<(u64, u64)>>>;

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

struct NodeHandle {
    id: u64,
    raft: Option<openraft::Raft<HearthRaftConfig>>,
    storage: Option<Arc<EmbeddedStorageEngine>>,
    data_dir: std::path::PathBuf,
    log_db_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl NodeHandle {
    fn raft(&self) -> &openraft::Raft<HearthRaftConfig> {
        self.raft
            .as_ref()
            .expect("node has been crashed; its Raft handle was released")
    }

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

            let storage_config = StorageConfig::dev(data_dir.clone());
            let storage =
                Arc::new(EmbeddedStorageEngine::open(storage_config).expect("storage engine"));
            let log_store =
                HearthLogStore::open(&log_db_path, &storage.sealed_files()).expect("log store");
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

        nodes[0]
            .raft()
            .initialize(members)
            .await
            .expect("initialize cluster");

        poll::eventually(Duration::from_secs(5), async || {
            let has_leader = nodes
                .iter()
                .any(|n| n.raft().metrics().borrow().current_leader.is_some());
            if has_leader {
                Ok(())
            } else {
                Err("no leader elected during cluster setup")
            }
        })
        .await;

        let realm = RealmId::new(Uuid::new_v4());
        TestCluster {
            nodes,
            registry,
            partitioned,
            realm,
            raft_config,
        }
    }

    fn leader_idx(&self) -> Option<usize> {
        self.nodes.iter().position(|n| {
            let m = n.raft().metrics().borrow().clone();
            m.current_leader == Some(n.id)
        })
    }

    fn leader_idx_excluding(&self, exclude: &[u64]) -> Option<usize> {
        self.nodes.iter().position(|n| {
            if exclude.contains(&n.id) {
                return false;
            }
            let m = n.raft().metrics().borrow().clone();
            m.current_leader == Some(n.id)
        })
    }

    async fn write_kv(&self, key: &[u8], value: &[u8]) -> u64 {
        self.write_kv_excluding(key, value, &[]).await
    }

    async fn write_kv_excluding(&self, key: &[u8], value: &[u8], exclude: &[u64]) -> u64 {
        let cmd = RaftCommand::Put {
            leader_timestamp: 0,
            realm: self.realm.clone(),
            key: key.to_vec(),
            value: value.to_vec(),
        };
        poll::eventually(Duration::from_secs(5), async || {
            let idx = self
                .leader_idx_excluding(exclude)
                .ok_or("write_kv: no leader")?;
            self.nodes[idx]
                .raft()
                .client_write(cmd.clone())
                .await
                .map(|resp| resp.log_id.index)
                .map_err(|_| "write_kv: the write did not commit")
        })
        .await
    }

    fn read_from(&self, node_idx: usize, key: &[u8]) -> Option<Vec<u8>> {
        self.nodes[node_idx]
            .storage()
            .get(&self.realm, key)
            .expect("storage read")
    }

    fn partition(&self, a_id: u64, b_id: u64) {
        let mut p = self.partitioned.lock().unwrap();
        p.insert((a_id, b_id));
        p.insert((b_id, a_id));
    }

    fn heal(&self, a_id: u64, b_id: u64) {
        let mut p = self.partitioned.lock().unwrap();
        p.remove(&(a_id, b_id));
        p.remove(&(b_id, a_id));
    }

    fn unregister(&self, id: u64) {
        self.registry.lock().unwrap().remove(&id);
    }

    fn register(&self, id: u64, raft: openraft::Raft<HearthRaftConfig>) {
        self.registry.lock().unwrap().insert(id, raft);
    }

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

    fn restore_node(
        &mut self,
        pos: usize,
        raft: openraft::Raft<HearthRaftConfig>,
        storage: Arc<EmbeddedStorageEngine>,
    ) {
        self.nodes[pos].raft = Some(raft);
        self.nodes[pos].storage = Some(storage);
    }

    async fn wait_applied_on(&self, indices: &[usize], min_index: u64, timeout: Duration) {
        poll::eventually(timeout, async || {
            let applied: Vec<u64> = indices
                .iter()
                .map(|&i| {
                    let m = self.nodes[i].raft().metrics().borrow().clone();
                    m.last_applied.as_ref().map(|id| id.index).unwrap_or(0)
                })
                .collect();
            if applied.iter().all(|&a| a >= min_index) {
                Ok(())
            } else {
                Err(format!(
                    "nodes did not reach applied index {min_index}: applied {applied:?}"
                ))
            }
        })
        .await;
    }

    async fn wait_applied(&self, min_index: u64, timeout: Duration) {
        let all: Vec<usize> = (0..self.nodes.len()).collect();
        self.wait_applied_on(&all, min_index, timeout).await;
    }
}

#[tokio::test]
async fn simulation_partition_and_convergence() {
    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    let mut last_idx = 0u64;
    for i in 0u8..5 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }

    let leader_id = cluster.nodes[cluster.leader_idx().expect("leader")].id;
    let follower_id = cluster.nodes.iter().find(|n| n.id != leader_id).unwrap().id;
    let follower_idx = cluster
        .nodes
        .iter()
        .position(|n| n.id == follower_id)
        .unwrap();

    cluster.partition(leader_id, follower_id);

    for i in 5u8..10 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }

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

    cluster.heal(leader_id, follower_id);

    cluster
        .wait_applied(last_idx, Duration::from_secs(10))
        .await;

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

    for i in 0u8..10 {
        let got = cluster.read_from(follower_idx, &[i]);
        assert_eq!(
            got,
            Some(vec![i * 10]),
            "AC-1 FAIL: token key={i} missing on follower (node {follower_id}) after heal"
        );
    }
}

#[tokio::test]
async fn simulation_minority_leader_cannot_commit_and_terms_never_collide() {
    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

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

    for &pos in &majority {
        cluster.partition(old_leader_id, cluster.nodes[pos].id);
    }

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

    let new_leader_pos = poll::eventually(Duration::from_secs(10), async || {
        cluster.leader_idx_excluding(&[old_leader_id]).ok_or(
            "SPLIT-BRAIN FAIL: the majority side never elected a replacement leader \
             after the leader was isolated",
        )
    })
    .await;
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

    for &pos in &majority {
        assert_eq!(
            cluster.read_from(pos, STALE_KEY),
            None,
            "SPLIT-BRAIN FAIL: an uncommitted write from the isolated leader is readable \
             on node {} of the majority side",
            cluster.nodes[pos].id
        );
    }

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

#[tokio::test]
async fn simulation_leader_kill_and_election() {
    let cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    let mut last_idx = 0u64;
    for i in 0u8..3 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }
    cluster.wait_applied(last_idx, Duration::from_secs(5)).await;

    let leader_idx = cluster.leader_idx().expect("leader before kill");
    let killed_id = cluster.nodes[leader_idx].id;
    cluster.nodes[leader_idx]
        .raft()
        .shutdown()
        .await
        .expect("shutdown");
    cluster.unregister(killed_id);

    let election_start = Instant::now();
    poll::eventually(Duration::from_secs(10), async || {
        cluster
            .leader_idx_excluding(&[killed_id])
            .ok_or("AC-2 FAIL: no new leader elected after leader kill")
    })
    .await;
    let election_ms = election_start.elapsed().as_millis();

    for i in 3u8..6 {
        last_idx = cluster
            .write_kv_excluding(&[i], &[i * 10], &[killed_id])
            .await;
    }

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

    for &sidx in &survivors {
        for i in 0u8..3 {
            let got = cluster.read_from(sidx, &[i]);
            assert_eq!(
                got,
                Some(vec![i * 10]),
                "AC-2 FAIL: pre-kill token {i} missing on node {}",
                cluster.nodes[sidx].id
            );
        }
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

    for &sidx in &survivors {
        for i in 0u8..6 {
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

#[tokio::test]
async fn simulation_rolling_restart_zero_errors() {
    let mut cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    let mut last_idx = 0u64;
    for i in 0u8..5 {
        last_idx = cluster.write_kv(&[i], &[i * 10]).await;
    }
    cluster.wait_applied(last_idx, Duration::from_secs(5)).await;

    for restart_pos in 0..3usize {
        let restart_id = cluster.crash_node(restart_pos).await;

        poll::throughout(Duration::from_millis(250), async || {
            for peer_pos in 0..3usize {
                if peer_pos == restart_pos {
                    continue;
                }
                for i in 0u8..5 {
                    if let Err(e) = cluster.nodes[peer_pos].storage().get(&cluster.realm, &[i]) {
                        return Err(format!(
                            "AC-3 FAIL: read error on node {} while node {restart_id} was down: {e}",
                            cluster.nodes[peer_pos].id
                        ));
                    }
                }
            }
            Ok(())
        })
        .await;

        let storage_config = StorageConfig::dev(cluster.nodes[restart_pos].data_dir.clone());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(storage_config).expect("reopen storage"));
        let log_store = HearthLogStore::open(
            &cluster.nodes[restart_pos].log_db_path,
            &storage.sealed_files(),
        )
        .expect("reopen log");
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
        cluster.restore_node(restart_pos, restarted.clone(), Arc::clone(&storage));

        poll::eventually(Duration::from_secs(10), async || {
            let m = restarted.metrics().borrow().clone();
            if m.last_applied.as_ref().map(|id| id.index).unwrap_or(0) >= last_idx {
                Ok(())
            } else {
                Err(format!(
                    "AC-3 FAIL: restarted node {restart_id} did not rejoin: {:?}",
                    m.last_applied
                ))
            }
        })
        .await;
    }
}

#[tokio::test]
async fn simulation_snapshot_catchup_new_follower() {
    let mut cluster = TestCluster::new(3, SnapshotPolicy::Never).await;

    let leader_idx = cluster.leader_idx().expect("leader at start");
    let leader_id = cluster.nodes[leader_idx].id;

    let cold_idx = (0..3).find(|&i| cluster.nodes[i].id != leader_id).unwrap();
    let cold_id = cluster.nodes[cold_idx].id;

    let peer_ids: Vec<u64> = cluster
        .nodes
        .iter()
        .filter(|n| n.id != cold_id)
        .map(|n| n.id)
        .collect();

    for &pid in &peer_ids {
        cluster.partition(cold_id, pid);
    }

    let mut last_idx = 0u64;
    for i in 0u8..20 {
        last_idx = cluster.write_kv_excluding(&[i], &[i * 2], &[cold_id]).await;
    }

    let active_indices: Vec<usize> = (0..3).filter(|&i| i != cold_idx).collect();
    cluster
        .wait_applied_on(&active_indices, last_idx, Duration::from_secs(10))
        .await;

    cluster.nodes[leader_idx]
        .raft()
        .trigger()
        .snapshot()
        .await
        .expect("trigger snapshot");

    poll::eventually(Duration::from_secs(10), async || {
        let purged = cluster.nodes[leader_idx].raft().metrics().borrow().purged;
        if purged.is_some_and(|p| p.index >= last_idx) {
            Ok(())
        } else {
            Err(format!(
                "the leader did not purge its log up to {last_idx}: purged {purged:?}"
            ))
        }
    })
    .await;

    for &pid in &peer_ids {
        cluster.heal(cold_id, pid);
    }

    poll::eventually(Duration::from_secs(30), async || {
        let m = cluster.nodes[cold_idx].raft().metrics().borrow().clone();
        let applied = m.last_applied.as_ref().map(|id| id.index).unwrap_or(0);
        if applied >= last_idx {
            Ok(())
        } else {
            Err(format!(
                "AC-4 FAIL: cold node {cold_id} has not reached applied index {last_idx} \
                 (current applied = {applied})"
            ))
        }
    })
    .await;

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
    poll::eventually(Duration::from_secs(10), async || {
        let purged = cluster.nodes[follower].raft().metrics().borrow().purged;
        purged.ok_or("the follower never purged its log")
    })
    .await;

    let restart_id = cluster.crash_node(follower).await;
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(cluster.nodes[follower].data_dir.clone()))
            .expect("reopen storage"),
    );
    let log_store = HearthLogStore::open(
        &cluster.nodes[follower].log_db_path,
        &storage.sealed_files(),
    )
    .expect("reopen log");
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
    poll::eventually(Duration::from_secs(2), async || {
        let applied = restarted.metrics().borrow().last_applied;
        if applied.is_some_and(|l| l.index >= last_idx) {
            Ok(())
        } else {
            Err(format!(
                "the restarted node resumes from its persisted applied index: {applied:?}"
            ))
        }
    })
    .await;
    cluster.register(restart_id, restarted.clone());
    cluster.restore_node(follower, restarted, Arc::clone(&storage));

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

#[derive(Clone, Copy, Debug, PartialEq)]
enum InstallKill {
    BeforeRestore,
    InsideRestore,
}

const LEARNER_ROWS: u32 = 9_000;

fn learner_row(i: u32) -> (Vec<u8>, Vec<u8>) {
    (
        format!("row-{i:05}").into_bytes(),
        format!("value-{i}").into_bytes(),
    )
}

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
        HearthLogStore::open(&log_db_path, &storage.sealed_files()).expect("learner log"),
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
    poll::eventually(Duration::from_secs(30), async || {
        if fs.config.killed() {
            Ok(())
        } else {
            Err(format!("{kill:?}: the kill never landed in the install"))
        }
    })
    .await;
    cluster.unregister(id);
    let _ = learner.shutdown().await;
    drop(learner);
    let sealed_files = storage.sealed_files();
    drop(storage);

    let marker = data_dir.join(crate::RESTORE_MARKER);
    let mut log_store =
        HearthLogStore::open(&log_db_path, &sealed_files).expect("reopen learner log");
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

#[tokio::test(flavor = "multi_thread")]
async fn simulation_a_learner_killed_inside_its_snapshot_restore_restarts() {
    a_learner_killed_during_its_snapshot_install_restarts(InstallKill::InsideRestore).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn simulation_a_learner_killed_before_its_snapshot_restore_restarts() {
    a_learner_killed_during_its_snapshot_install_restarts(InstallKill::BeforeRestore).await;
}
