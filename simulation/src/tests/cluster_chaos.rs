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

struct ChaosCluster {
    nodes: Vec<NodeHandle>,
    registry: NodeRegistry,
    partitioned: PartitionSet,
    realm: RealmId,
    raft_config: Arc<RaftConfig>,
}

fn make_raft_config() -> Arc<RaftConfig> {
    Arc::new(
        RaftConfig {
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            max_in_snapshot_log_to_keep: 0,
            snapshot_policy: SnapshotPolicy::Never,
            ..RaftConfig::default()
        }
        .validate()
        .expect("valid raft config"),
    )
}

impl ChaosCluster {
    async fn new(n: usize) -> Self {
        let registry: NodeRegistry = Arc::new(Mutex::new(HashMap::new()));
        let partitioned: PartitionSet = Arc::new(Mutex::new(HashSet::new()));
        let raft_config = make_raft_config();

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
            .expect("initialize");

        poll::eventually(Duration::from_secs(5), async || {
            if nodes
                .iter()
                .any(|n| n.raft().metrics().borrow().current_leader.is_some())
            {
                Ok(())
            } else {
                Err("no leader during setup")
            }
        })
        .await;

        let realm = RealmId::new(Uuid::new_v4());
        ChaosCluster {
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
            let killed = !self.registry.lock().unwrap().contains_key(&n.id);
            if killed || exclude.contains(&n.id) {
                return false;
            }
            let m = n.raft().metrics().borrow().clone();
            m.current_leader == Some(n.id)
        })
    }

    async fn try_write(&self, key: &[u8], value: &[u8], exclude: &[u64]) -> Option<u64> {
        let cmd = RaftCommand::Put {
            leader_timestamp: 0,
            realm: self.realm.clone(),
            key: key.to_vec(),
            value: value.to_vec(),
        };
        let idx = self.leader_idx_excluding(exclude)?;
        self.nodes[idx]
            .raft()
            .client_write(cmd)
            .await
            .ok()
            .map(|r| r.log_id.index)
    }

    async fn write_with_retry(
        &self,
        key: &[u8],
        value: &[u8],
        exclude: &[u64],
        timeout: Duration,
    ) -> Option<u64> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(idx) = self.try_write(key, value, exclude).await {
                return Some(idx);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn read_from(&self, node_idx: usize, key: &[u8]) -> Option<Vec<u8>> {
        self.nodes[node_idx]
            .storage()
            .get(&self.realm, key)
            .expect("storage read")
    }

    fn unregister(&self, id: u64) {
        self.registry.lock().unwrap().remove(&id);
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

    fn register(&self, id: u64, raft: openraft::Raft<HearthRaftConfig>) {
        self.registry.lock().unwrap().insert(id, raft);
    }

    async fn wait_applied_on(&self, indices: &[usize], min_index: u64, timeout: Duration) {
        poll::eventually(timeout, async || {
            let applied: Vec<u64> = indices.iter().map(|&i| self.applied(i)).collect();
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

    async fn wait_converged_on(&self, indices: &[usize], timeout: Duration) {
        poll::eventually(timeout, async || {
            let logged = indices
                .iter()
                .filter_map(|&i| self.nodes[i].raft().metrics().borrow().last_log_index)
                .max()
                .unwrap_or(0);
            let applied: Vec<u64> = indices.iter().map(|&i| self.applied(i)).collect();
            if applied.iter().all(|&a| a >= logged) {
                Ok(())
            } else {
                Err(format!(
                    "nodes did not apply their logs up to index {logged}: applied {applied:?}"
                ))
            }
        })
        .await;
    }

    fn applied(&self, node_idx: usize) -> u64 {
        let m = self.nodes[node_idx].raft().metrics().borrow().clone();
        m.last_applied.as_ref().map(|id| id.index).unwrap_or(0)
    }
}

#[tokio::test]
async fn simulation_leader_kill_mid_write_sequence() {
    const WRITE_COUNT: u8 = 50;

    let cluster = Arc::new(ChaosCluster::new(3).await);

    let committed: Arc<Mutex<HashMap<u8, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut handles = Vec::new();

    for i in 0..WRITE_COUNT {
        let cluster_ref = Arc::clone(&cluster);
        let committed_ref = Arc::clone(&committed);
        handles.push(tokio::spawn(async move {
            let result = cluster_ref
                .write_with_retry(&[i], &[i.wrapping_mul(3)], &[], Duration::from_secs(12))
                .await;
            if let Some(idx) = result {
                committed_ref.lock().unwrap().insert(i, idx);
            }
        }));
    }

    tokio::time::sleep(Duration::from_millis(30)).await;

    let killed_id = cluster
        .leader_idx()
        .map(|i| cluster.nodes[i].id)
        .expect("leader must exist before kill");

    cluster.nodes[cluster.leader_idx().unwrap()]
        .raft()
        .shutdown()
        .await
        .expect("shutdown killed leader");
    cluster.unregister(killed_id);

    for handle in handles {
        let _ = handle.await;
    }

    let committed = committed.lock().unwrap().clone();
    assert!(
        committed.len() > usize::from(WRITE_COUNT) / 2,
        "the two survivors are a majority, so most writes must commit: {} of {WRITE_COUNT}",
        committed.len()
    );

    if let Some(&max_idx) = committed.values().max() {
        let survivor_indices: Vec<usize> = cluster
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.id != killed_id)
            .map(|(i, _)| i)
            .collect();
        cluster
            .wait_applied_on(&survivor_indices, max_idx, Duration::from_secs(10))
            .await;
        cluster
            .wait_converged_on(&survivor_indices, Duration::from_secs(10))
            .await;
    }

    let survivor_indices: Vec<usize> = cluster
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.id != killed_id)
        .map(|(i, _)| i)
        .collect();

    for (&key, &_idx) in &committed {
        for &sidx in &survivor_indices {
            let got = cluster.read_from(sidx, &[key]);
            assert_eq!(
                got,
                Some(vec![key.wrapping_mul(3)]),
                "AC-5(a) FAIL: committed key={key} missing on survivor node {} \
                 (node_idx={sidx})",
                cluster.nodes[sidx].id
            );
        }
    }

    for i in 0..WRITE_COUNT {
        if committed.contains_key(&i) {
            continue;
        }
        let values: Vec<Option<Vec<u8>>> = survivor_indices
            .iter()
            .map(|&si| cluster.read_from(si, &[i]))
            .collect();
        let all_present = values.iter().all(|v| v.is_some());
        let all_absent = values.iter().all(|v| v.is_none());
        assert!(
            all_present || all_absent,
            "AC-5(b) FAIL: uncommitted key={i} is partially visible across survivors — \
             split-brain violation! values={values:?}"
        );
    }
}

#[tokio::test]
async fn simulation_wal_replay_after_crash() {
    let mut cluster = ChaosCluster::new(3).await;

    let mut last_idx = 0u64;
    for i in 0u8..30 {
        last_idx = cluster
            .write_with_retry(&[i], &[i.wrapping_mul(7)], &[], Duration::from_secs(5))
            .await
            .expect("write must succeed before crash");
    }

    let all_indices: Vec<usize> = (0..3).collect();
    cluster
        .wait_applied_on(&all_indices, last_idx, Duration::from_secs(10))
        .await;

    let leader_id = cluster.nodes[cluster.leader_idx().expect("leader")].id;
    let crash_pos = cluster
        .nodes
        .iter()
        .position(|n| n.id != leader_id)
        .unwrap();

    let crash_id = cluster.crash_node(crash_pos).await;

    for i in 30u8..40 {
        let logged = cluster
            .write_with_retry(
                &[i],
                &[i.wrapping_mul(7)],
                &[crash_id],
                Duration::from_secs(5),
            )
            .await
            .expect("write while follower down");
        last_idx = last_idx.max(logged);
    }

    let storage_config = StorageConfig::dev(cluster.nodes[crash_pos].data_dir.clone());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(storage_config).expect("reopen storage engine"));
    let log_store = HearthLogStore::open(
        &cluster.nodes[crash_pos].log_db_path,
        &storage.sealed_files(),
    )
    .expect("reopen log store");
    let sm = HearthStateMachine::new(Arc::clone(&storage)).expect("state machine");
    let factory = InMemoryNetworkFactory::new(
        crash_id,
        Arc::clone(&cluster.registry),
        Arc::clone(&cluster.partitioned),
    );
    let restarted = openraft::Raft::<HearthRaftConfig>::new(
        crash_id,
        Arc::clone(&cluster.raft_config),
        factory,
        log_store,
        sm,
    )
    .await
    .expect("raft new after crash");

    cluster.register(crash_id, restarted.clone());

    poll::eventually(Duration::from_secs(15), async || {
        let m = restarted.metrics().borrow().clone();
        let applied = m.last_applied.as_ref().map(|id| id.index).unwrap_or(0);
        if applied >= last_idx {
            Ok(())
        } else {
            Err(format!(
                "AC-6 FAIL: restarted node {crash_id} did not reach applied index {last_idx} \
                 after WAL replay (current applied = {applied})"
            ))
        }
    })
    .await;

    for i in 0u8..40 {
        let got = storage.get(&cluster.realm, &[i]).expect("storage read");
        assert_eq!(
            got,
            Some(vec![i.wrapping_mul(7)]),
            "AC-6 FAIL: key={i} missing on node {crash_id} after WAL replay"
        );
    }
}

#[tokio::test]
async fn simulation_committed_writes_survive_sequential_leadership_changes() {
    let cluster = Arc::new(ChaosCluster::new(5).await);

    let mut committed_keys: HashMap<u8, u8> = HashMap::new();
    let mut killed_ids: Vec<u64> = Vec::new();

    for round in 0u8..2 {
        let offset = round * 20;
        let leader_idx = cluster
            .leader_idx_excluding(&killed_ids)
            .expect("leader at round start");
        let leader_id = cluster.nodes[leader_idx].id;

        for i in 0u8..10 {
            let key = offset + i;
            let val = key.wrapping_mul(5);
            let result = cluster
                .write_with_retry(&[key], &[val], &killed_ids, Duration::from_secs(8))
                .await;
            assert!(result.is_some(), "round {round}: key={key} did not commit");
            committed_keys.insert(key, val);
        }

        cluster.nodes[leader_idx]
            .raft()
            .shutdown()
            .await
            .expect("shutdown");
        cluster.unregister(leader_id);
        killed_ids.push(leader_id);

        poll::eventually(Duration::from_secs(10), async || {
            cluster
                .leader_idx_excluding(&killed_ids)
                .ok_or_else(|| format!("AC-7 FAIL (round {round}): no new leader"))
        })
        .await;
    }

    let survivor_indices: Vec<usize> = cluster
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !killed_ids.contains(&n.id))
        .map(|(i, _)| i)
        .collect();

    poll::eventually(Duration::from_millis(500), async || {
        for (&key, &val) in &committed_keys {
            for &sidx in &survivor_indices {
                let got = cluster.read_from(sidx, &[key]);
                if got != Some(vec![val]) {
                    return Err(format!(
                        "AC-7 FAIL: committed key={key} (val={val}) missing on survivor node {} \
                         after 2 leadership changes: {got:?}",
                        cluster.nodes[sidx].id
                    ));
                }
            }
        }
        Ok(())
    })
    .await;
}
