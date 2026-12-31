use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::cluster::membership_plan::{MembershipRequest, Refusal};
use hearth::cluster::{
    serve, AuditChainWriter, ClusterEngine, ClusterError, ClusterStorageAdapter, FollowerStamp,
    HearthNode, HearthRaftConfig, IncomingRpcDispatch, PeerFaults,
};
use hearth::config::ClusterConfig;
use hearth::core::{RealmId, SystemClock};
use hearth::metrics::ForwardedWriteOutcomeLabel;
use hearth::storage::{
    EmbeddedStorageEngine, Precondition, StorageConfig, StorageEngine, StorageError, WriteTrace,
};
use tempfile::TempDir;
use uuid::Uuid;

fn generate_cluster_certs(dir: &Path, n_nodes: usize) -> (PathBuf, Vec<(PathBuf, PathBuf)>) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca keygen");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).expect("write ca cert");

    let mut leafs = Vec::with_capacity(n_nodes);
    for i in 1..=n_nodes {
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("leaf params");
        leaf_params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(format!("urn:hearth:node:{i}")).expect("node uri"),
        ));
        let leaf_key = rcgen::KeyPair::generate().expect("leaf keygen");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf sign");

        let cert_path = dir.join(format!("node-{i}.crt.pem"));
        let key_path = dir.join(format!("node-{i}.key.pem"));
        std::fs::write(&cert_path, leaf_cert.pem()).expect("write leaf cert");
        std::fs::write(&key_path, leaf_key.serialize_pem()).expect("write leaf key");

        leafs.push((cert_path, key_path));
    }
    (ca_path, leafs)
}

async fn listening(addr: &str) {
    poll::eventually(Duration::from_secs(10), async || {
        tokio::net::TcpStream::connect(addr).await.map(drop)
    })
    .await;
}

struct TestCluster {
    engines: Vec<Arc<ClusterEngine>>,
    faults: Vec<Arc<PeerFaults>>,
    server_handles: Vec<tokio::task::JoinHandle<()>>,
    tempdir: TempDir,
}

impl TestCluster {
    async fn build(n: usize) -> Self {
        Self::build_with_write_timeout(n, None).await
    }

    async fn build_with_write_timeout(n: usize, write_timeout_ms: Option<u64>) -> Self {
        Self::build_with_limits(n, write_timeout_ms, Some(10_000)).await
    }

    async fn build_with_limits(
        n: usize,
        write_timeout_ms: Option<u64>,
        read_lag_threshold_ms: Option<u64>,
    ) -> Self {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let (ca_path, leaf_certs) = generate_cluster_certs(tempdir.path(), n);
        let ports: Vec<u16> = (0..n).map(|_| free_port()).collect();

        hearth_test_support::cluster_threads::end_before_this_test();
        let mut engines = Vec::with_capacity(n);
        let mut faults = Vec::with_capacity(n);
        let mut server_handles = Vec::with_capacity(n);
        let mut configs = Vec::with_capacity(n);

        for i in 0..n {
            let node_id = (i + 1) as u64;
            let data_dir = tempdir.path().join(format!("node-{node_id}-data"));
            std::fs::create_dir_all(&data_dir).expect("create data dir");

            let storage_cfg = StorageConfig::dev(data_dir);
            let storage =
                Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).expect("open storage"));

            let (cert_path, key_path) = leaf_certs[i].clone();
            let cluster_cfg = ClusterConfig {
                node_id,
                peer_address: format!("127.0.0.1:{}", ports[i]),
                peers: vec![],
                tls_cert_path: cert_path,
                tls_key_path: key_path,
                tls_ca_cert_path: ca_path.clone(),
                read_lag_threshold_ms,
                write_timeout_ms,
                experimental_opt_in: true,
                join_existing: false,
            };

            let node_faults = PeerFaults::new();
            let engine = ClusterEngine::build_clustered_with_peer_faults(
                storage,
                &cluster_cfg,
                &storage_cfg,
                Arc::clone(&node_faults),
            )
            .await
            .expect("build_clustered_with_peer_faults");
            let engine = Arc::new(engine);
            faults.push(node_faults);

            let server_engine = Arc::clone(&engine);
            let serve_cfg = cluster_cfg.clone();
            let handle = tokio::spawn(async move {
                let _ = serve(&serve_cfg, server_engine).await;
            });

            engines.push(engine);
            configs.push(cluster_cfg);
            server_handles.push(handle);
        }

        for cfg in &configs {
            listening(&cfg.peer_address).await;
        }

        let mut members = BTreeMap::new();
        for cfg in &configs {
            members.insert(
                cfg.node_id,
                HearthNode {
                    addr: cfg.peer_address.clone(),
                },
            );
        }
        engines[0]
            .initialize_cluster(members)
            .await
            .expect("initialize_cluster from node 1");

        Self {
            engines,
            faults,
            server_handles,
            tempdir,
        }
    }

    async fn wait_for_leader(&self, timeout: Duration) -> u64 {
        poll::eventually(timeout, async || {
            for engine in &self.engines {
                let Some(metrics) = engine.raft_metrics() else {
                    continue;
                };
                let Some(leader) = metrics.current_leader else {
                    continue;
                };
                let self_view = self
                    .engines
                    .iter()
                    .find_map(|e| e.raft_metrics().filter(|m| m.id == leader));
                if let Some(m) = self_view {
                    if m.current_leader == Some(leader) {
                        return Ok(leader);
                    }
                }
            }
            Err(format!(
                "no leader elected; (node, state, current_leader): {:?}",
                self.engines
                    .iter()
                    .filter_map(|e| e.raft_metrics())
                    .map(|m| (m.id, m.state, m.current_leader))
                    .collect::<Vec<_>>()
            ))
        })
        .await
    }

    fn pos_of(&self, node_id: u64) -> usize {
        self.engines
            .iter()
            .position(|e| e.raft_metrics().is_some_and(|m| m.id == node_id))
            .expect("node id present in cluster")
    }

    fn peers_of(&self, node_id: u64) -> Vec<u64> {
        self.engines
            .iter()
            .filter_map(|e| e.raft_metrics().map(|m| m.id))
            .filter(|id| *id != node_id)
            .collect()
    }

    fn partition(&self, a: u64, b: u64) {
        self.faults[self.pos_of(a)].isolate(b);
        self.faults[self.pos_of(b)].isolate(a);
    }

    fn heal_all(&self) {
        for f in &self.faults {
            f.heal_all();
        }
    }

    fn current_term(&self, node_id: u64) -> u64 {
        self.engines[self.pos_of(node_id)]
            .raft_metrics()
            .expect("metrics")
            .current_term
    }

    fn leader_excluding(&self, excluded: u64) -> Option<u64> {
        self.engines
            .iter()
            .filter_map(|e| e.raft_metrics())
            .find(|m| m.id != excluded && m.current_leader == Some(m.id))
            .map(|m| m.id)
    }

    async fn wait_for_value(&self, nodes: &[u64], key: &[u8], value: &[u8], within: Duration) {
        let realm = baseline_realm();
        poll::eventually(within, async || {
            for &node in nodes {
                let got = self.engine_for(node).get(&realm, key).await;
                if !matches!(&got, Ok(Some(held)) if held == value) {
                    return Err(format!(
                        "node {node} does not serve the committed value of {}: {got:?}",
                        String::from_utf8_lossy(key)
                    ));
                }
            }
            Ok(())
        })
        .await;
    }

    fn ids(&self) -> Vec<u64> {
        self.engines
            .iter()
            .filter_map(|e| e.raft_metrics().map(|m| m.id))
            .collect()
    }

    fn node_address(&self, node_id: u64) -> String {
        let metrics = self.engines[0].raft_metrics().expect("metrics");
        let node = metrics.membership_config.membership().get_node(&node_id);
        node.expect("a member").addr.clone()
    }

    fn engine_for(&self, node_id: u64) -> &Arc<ClusterEngine> {
        self.engines
            .iter()
            .find(|e| e.raft_metrics().is_some_and(|m| m.id == node_id))
            .expect("engine present for node id")
    }

    fn shutdown(self) {
        for h in self.server_handles {
            h.abort();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn three_node_grpc_loopback_replicates_ten_writes() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = tracing_subscriber::fmt::try_init();

    let cluster = TestCluster::build(3).await;

    let leader_id = cluster.wait_for_leader(Duration::from_secs(15)).await;
    assert!(
        (1..=3).contains(&leader_id),
        "elected leader {leader_id} outside expected range 1..=3"
    );

    let leader = cluster.engine_for(leader_id);
    let realm = baseline_realm();

    for i in 0..10u32 {
        let key = format!("k{i}");
        let val = format!("v{i}");
        leader
            .put(&realm, key.as_bytes(), val.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("put {key} on leader {leader_id} failed: {e}"));
    }

    cluster
        .wait_for_value(&cluster.ids(), b"k9", b"v9", Duration::from_secs(10))
        .await;

    for engine in &cluster.engines {
        let node_id = engine.raft_metrics().expect("metrics").id;
        poll::eventually(Duration::from_secs(10), async || {
            engine.not_ready_reason().map_or(Ok(()), Err)
        })
        .await;
        for i in 0..10u32 {
            let key = format!("k{i}");
            let expected = format!("v{i}");
            let got = engine
                .get(&realm, key.as_bytes())
                .await
                .unwrap_or_else(|e| panic!("get {key} on node {node_id} failed: {e}"));
            assert_eq!(
                got.as_deref(),
                Some(expected.as_bytes()),
                "node {node_id} returned {got:?} for {key}, expected {expected}"
            );
        }
    }

    cluster.shutdown();
}

async fn cluster_with_committed_baseline(
    write_timeout_ms: Option<u64>,
    n: u32,
) -> (TestCluster, u64) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = tracing_subscriber::fmt::try_init();

    let cluster = TestCluster::build_with_write_timeout(3, write_timeout_ms).await;
    commit_baseline(cluster, n).await
}

async fn commit_baseline(cluster: TestCluster, n: u32) -> (TestCluster, u64) {
    let leader_id = cluster.wait_for_leader(Duration::from_secs(15)).await;
    let realm = baseline_realm();

    for i in 0..n {
        cluster
            .engine_for(leader_id)
            .put(&realm, format!("base{i}").as_bytes(), b"v")
            .await
            .expect("baseline put on leader");
    }

    let last = format!("base{}", n - 1);
    cluster
        .wait_for_value(
            &cluster.ids(),
            last.as_bytes(),
            b"v",
            Duration::from_secs(15),
        )
        .await;
    (cluster, leader_id)
}

fn baseline_realm() -> RealmId {
    RealmId::new(Uuid::parse_str("11111111-2222-3333-4444-555555555555").expect("fixed uuid"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_isolated_over_the_real_grpc_transport_is_replaced_and_writes_survive() {
    let (cluster, old_leader_id) = cluster_with_committed_baseline(Some(3_000), 3).await;
    let old_term = cluster.current_term(old_leader_id);
    let followers = cluster.peers_of(old_leader_id);

    for &f in &followers {
        cluster.partition(old_leader_id, f);
    }

    let new_leader_id = poll::eventually(Duration::from_secs(25), async || {
        cluster.leader_excluding(old_leader_id).ok_or_else(|| {
            format!(
                "FAILOVER FAIL: node {old_leader_id} was isolated from both peers over the real \
                 gRPC transport, yet the remaining majority never elected a replacement within \
                 25 s. Either the partition is not being injected (check PeerFaults::plan) or \
                 election is not happening"
            )
        })
    })
    .await;
    let new_term = cluster.current_term(new_leader_id);
    assert!(
        new_term > old_term,
        "FAILOVER FAIL: replacement leader {new_leader_id} holds term {new_term}, which is not \
         above the isolated node's term {old_term} — two nodes would then lead the same term"
    );

    let realm = baseline_realm();
    cluster
        .engine_for(new_leader_id)
        .put(&realm, b"post-failover", b"committed")
        .await
        .unwrap_or_else(|e| panic!("post-failover put on new leader {new_leader_id} failed: {e}"));

    let isolated_pos = cluster.pos_of(old_leader_id);
    assert_eq!(
        cluster.engines[isolated_pos]
            .get(&realm, b"post-failover")
            .await
            .expect("get on isolated node"),
        None,
        "FAILOVER FAIL: the isolated node {old_leader_id} can read the write the replacement \
         leader {new_leader_id} committed after the partition — its inbound edge is cut, so it \
         can only have received it if the partition is not being injected"
    );

    cluster.heal_all();
    cluster
        .wait_for_value(
            &[old_leader_id],
            b"post-failover",
            b"committed",
            Duration::from_secs(20),
        )
        .await;

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_write_on_a_leader_that_lost_its_quorum_is_bounded_and_says_so() {
    const BOUND_MS: u64 = 3_000;
    let (cluster, leader_id) = cluster_with_committed_baseline(Some(BOUND_MS), 2).await;

    for f in cluster.peers_of(leader_id) {
        cluster.partition(leader_id, f);
    }

    let realm = baseline_realm();
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        cluster
            .engine_for(leader_id)
            .put(&realm, b"racing-write", b"unknown-outcome"),
    )
    .await;

    let Ok(result) = outcome else {
        panic!(
            "LIVENESS FAIL: a put on node {leader_id}, isolated from every peer, had not \
             returned after 20 s — the configured {BOUND_MS} ms write bound is not being \
             applied and the caller is hung on an unbounded distributed write"
        )
    };
    let err = result.expect_err(
        "a leader isolated from every peer cannot reach quorum, so the write must not report \
         success",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("did not reach quorum commit") && msg.contains("outcome is unknown"),
        "the bound fired but the error does not say what happened; a caller cannot tell a \
         timed-out write (outcome unknown, must re-read) from a rejected one. Got: {msg}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the write returned after {:?}, far past the configured {BOUND_MS} ms bound",
        started.elapsed()
    );

    cluster.heal_all();
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn transfer_leadership_moves_leadership_off_this_node() {
    let (cluster, old_leader_id) = cluster_with_committed_baseline(None, 2).await;

    let new_leader_id = cluster
        .engine_for(old_leader_id)
        .transfer_leadership()
        .await
        .unwrap_or_else(|e| {
            panic!(
                "STEP-DOWN FAIL: transfer_leadership on the healthy three-node cluster's leader \
                 (node {old_leader_id}) returned an error instead of moving leadership: {e}"
            )
        });

    assert_ne!(
        new_leader_id, old_leader_id,
        "STEP-DOWN FAIL: transfer_leadership reported node {new_leader_id} as the new leader, \
         which is the node that was asked to step down"
    );
    let old_state = cluster.engines[cluster.pos_of(old_leader_id)]
        .raft_metrics()
        .expect("metrics")
        .state;
    assert_ne!(
        old_state,
        openraft::ServerState::Leader,
        "STEP-DOWN FAIL: transfer_leadership returned success but node {old_leader_id} still \
         reports itself as Leader"
    );

    let realm = baseline_realm();
    cluster
        .engine_for(new_leader_id)
        .put(&realm, b"after-step-down", b"committed")
        .await
        .unwrap_or_else(|e| {
            panic!(
                "STEP-DOWN FAIL: the cluster is not writable through the new leader \
                 (node {new_leader_id}) after the step-down: {e}"
            )
        });

    cluster
        .wait_for_value(
            &cluster.ids(),
            b"after-step-down",
            b"committed",
            Duration::from_secs(20),
        )
        .await;

    cluster.shutdown();
}

fn peer_material(cluster: &TestCluster, node_id: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let dir = cluster.tempdir.path();
    let read = |name: String| std::fs::read(dir.join(name)).expect("read test PKI");
    (
        read(format!("node-{node_id}.crt.pem")),
        read(format!("node-{node_id}.key.pem")),
        read("ca.pem".to_string()),
    )
}

async fn peer_client(
    cluster: &TestCluster,
    source: u64,
    cert_of: u64,
    target: u64,
    addr: &str,
) -> hearth::cluster::network::HearthPeerNetwork {
    use openraft::network::RaftNetworkFactory;
    let (cert, key, ca) = peer_material(cluster, cert_of);
    let cluster_id = cluster.engines[0].cluster_id();
    let identity = hearth::cluster::ClusterIdentity::in_memory(cluster_id);
    let mut factory = hearth::cluster::HearthNetworkFactory::new(source, identity, cert, key, ca);
    factory
        .new_client(
            target,
            &HearthNode {
                addr: addr.to_string(),
            },
        )
        .await
}

async fn stale_vote(
    client: &mut hearth::cluster::network::HearthPeerNetwork,
    candidate: u64,
) -> Result<(), String> {
    use openraft::network::{RPCOption, RaftNetwork};
    let request = openraft::raft::VoteRequest::new(openraft::Vote::new(0, candidate), None);
    client
        .vote(request, RPCOption::new(Duration::from_secs(5)))
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_certificate_that_names_another_node_is_refused_on_both_sides() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = tracing_subscriber::fmt::try_init();
    let cluster = TestCluster::build(3).await;
    cluster.wait_for_leader(Duration::from_secs(15)).await;

    let cluster_id = cluster.engines[0]
        .cluster_id()
        .expect("node 1 initialised the cluster under a cluster ID");
    poll::eventually(Duration::from_secs(15), async || {
        if cluster
            .engines
            .iter()
            .any(|e| e.cluster_id() != Some(cluster_id))
        {
            Err("a follower did not adopt the cluster ID")
        } else {
            Ok(())
        }
    })
    .await;

    let addr = |node: u64| {
        cluster.engines[0]
            .raft_metrics()
            .expect("metrics")
            .membership_config
            .membership()
            .get_node(&node)
            .expect("member")
            .addr
            .clone()
    };
    let term_before = cluster.current_term(1);

    let mut impostor = peer_client(&cluster, 5, 2, 1, &addr(1)).await;
    let refused = stale_vote(&mut impostor, 5)
        .await
        .expect_err("node 1 served an impostor");
    assert!(refused.contains("CERTIFICATE_MISMATCH"), "{refused}");
    let mut honest = peer_client(&cluster, 2, 2, 1, &addr(1)).await;
    stale_vote(&mut honest, 2)
        .await
        .expect("node 1 refused node 2");

    let mut misdialled = peer_client(&cluster, 1, 1, 5, &addr(2)).await;
    let refused = stale_vote(&mut misdialled, 1)
        .await
        .expect_err("node 1 accepted node 2's certificate as node 5's");
    assert!(refused.contains("names node 2, not node 5"), "{refused}");
    let mut dialled = peer_client(&cluster, 1, 1, 2, &addr(2)).await;
    stale_vote(&mut dialled, 1)
        .await
        .expect("node 1 could not reach node 2");

    assert_eq!(
        cluster.current_term(1),
        term_before,
        "a refused RPC moved the term"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_forwarded_write_delivered_after_its_caller_gave_up_is_not_written() {
    let (cluster, leader_id) = cluster_with_committed_baseline(Some(500), 1).await;
    let follower = cluster.peers_of(leader_id)[0];
    let faults = &cluster.faults[cluster.pos_of(follower)];
    let realm = baseline_realm();
    cluster
        .engine_for(follower)
        .put(&realm, b"row", b"first")
        .await
        .expect("a forwarded put on a healthy cluster");

    faults.hold_forwards(leader_id);
    let old = cluster
        .engine_for(follower)
        .put(&realm, b"row", b"old")
        .await;
    assert!(
        matches!(old, Err(ClusterError::ForwardOutcomeUnknown { .. })),
        "a forward held on the wire has an unknown outcome: {old:?}"
    );
    cluster
        .engine_for(leader_id)
        .put(&realm, b"row", b"new")
        .await
        .expect("a newer put on the leader");
    assert_eq!(faults.deliver_held_forwards(leader_id).await, 1);

    assert_eq!(
        cluster
            .engine_for(leader_id)
            .get(&realm, b"row")
            .await
            .expect("get"),
        Some(b"new".to_vec()),
        "the write its caller gave up on replaced a newer confirmed write"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_forwarded_write_that_spends_a_second_on_the_way_is_written() {
    let (cluster, leader_id) = cluster_with_committed_baseline(None, 1).await;
    let follower = cluster.peers_of(leader_id)[0];
    let faults = &cluster.faults[cluster.pos_of(follower)];
    let realm = baseline_realm();

    faults.delay(leader_id, Duration::from_secs(1));
    let sent_before = faults.forwards_sent(leader_id);
    cluster
        .engine_for(follower)
        .put(&realm, b"row", b"slow")
        .await
        .expect("a second on the way is no reason to refuse a write");
    assert_eq!(
        faults.forwards_sent(leader_id) - sent_before,
        1,
        "the leader took the write the first time"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_first_write_after_an_election_is_forwarded_to_the_new_leader() {
    let (cluster, old_leader) = cluster_with_committed_baseline(None, 1).await;
    let new_leader = cluster
        .engine_for(old_leader)
        .transfer_leadership()
        .await
        .expect("transfer");
    for node in cluster.peers_of(new_leader) {
        cluster
            .engine_for(node)
            .put(&baseline_realm(), format!("from{node}").as_bytes(), b"v")
            .await
            .unwrap_or_else(|e| panic!("the first write of node {node} failed: {e}"));
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_forwarded_membership_change_delivered_after_its_caller_gave_up_changes_nothing() {
    let (cluster, leader_id) = cluster_with_committed_baseline(Some(500), 1).await;
    let follower = cluster.peers_of(leader_id)[0];
    let faults = &cluster.faults[cluster.pos_of(follower)];
    let add = MembershipRequest::Add {
        node_id: 4,
        addr: "127.0.0.1:1".to_string(),
    };

    faults.hold_forwards(leader_id);
    let old = cluster
        .engine_for(follower)
        .change_members(add, "an operator")
        .await;
    assert!(
        matches!(old, Err(ClusterError::MembershipOutcomeUnknown { .. })),
        "a change held on the wire has an unknown outcome: {old:?}"
    );
    assert_eq!(faults.deliver_held_forwards(leader_id).await, 1);

    let members: Vec<u64> = cluster
        .engine_for(leader_id)
        .raft_metrics()
        .expect("metrics")
        .membership_config
        .nodes()
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(members, [1, 2, 3], "the late change was made");
    cluster.shutdown();
}

async fn plant_a_stale_stamp(cluster: &TestCluster, leader_id: u64, follower_id: u64) {
    let follower = cluster.engine_for(follower_id);
    let heartbeats = &cluster.faults[cluster.pos_of(leader_id)];
    heartbeats.isolate(follower_id);
    let heartbeat = openraft::raft::AppendEntriesRequest::<HearthRaftConfig> {
        vote: follower.raft_metrics().expect("metrics").vote,
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    let mut payload = Vec::new();
    ciborium::into_writer(&heartbeat, &mut payload).expect("encode");
    let of_an_earlier_process = FollowerStamp {
        process_epoch: 0,
        monotonic_ms: 0,
    };
    let plant = async || {
        IncomingRpcDispatch::append_entries(
            &**follower,
            &payload,
            None,
            None,
            Some(of_an_earlier_process),
            Instant::now(),
            None,
        )
        .await
        .map(drop)
    };
    poll::eventually(Duration::from_secs(10), async || {
        plant().await?;
        match heartbeats.dropped(follower_id) {
            0 => Err("the leader may still have a heartbeat on the way".to_string()),
            _ => Ok(()),
        }
    })
    .await;
    plant().await.expect("a heartbeat of the present leader");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_write_refused_as_too_late_is_sent_again_with_a_newer_stamp() {
    let (cluster, leader_id) = cluster_with_committed_baseline(None, 1).await;
    let follower_id = cluster.peers_of(leader_id)[0];
    let too_late =
        || hearth::metrics::metrics().forwarded_writes(ForwardedWriteOutcomeLabel::TooLate);
    let refused_before = too_late();
    plant_a_stale_stamp(&cluster, leader_id, follower_id).await;

    let writer = Arc::clone(cluster.engine_for(follower_id));
    let write = tokio::spawn(async move { writer.put(&baseline_realm(), b"row", b"v").await });
    poll::eventually(Duration::from_secs(10), async || {
        match too_late() - refused_before {
            0 => Err("the leader has not refused the write yet"),
            _ => Ok(()),
        }
    })
    .await;
    cluster.faults[cluster.pos_of(leader_id)].heal(follower_id);
    write
        .await
        .expect("join")
        .expect("the write goes through with the next stamp");
    cluster.shutdown();
}

fn audit_on_leader_and_follower(
    cluster: &TestCluster,
    leader_id: u64,
    follower_id: u64,
) -> (Arc<EmbeddedAuditEngine>, Arc<EmbeddedAuditEngine>) {
    let audit_on = |node| {
        let engine = cluster.engine_for(node);
        let storage: Arc<dyn StorageEngine> =
            Arc::new(ClusterStorageAdapter::new(Arc::clone(engine)));
        Arc::new(EmbeddedAuditEngine::new(storage, Arc::new(SystemClock)))
    };
    let on_leader = audit_on(leader_id);
    let writer: Arc<dyn AuditChainWriter> = Arc::clone(&on_leader) as _;
    cluster
        .engine_for(leader_id)
        .set_audit_chain_writer(&writer);
    (on_leader, audit_on(follower_id))
}

fn a_user_created_event() -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: baseline_realm(),
        actor: "system".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "u-1".to_string(),
        metadata: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_refused_as_too_late_is_sent_again_with_a_newer_stamp() {
    let (cluster, leader_id) = cluster_with_committed_baseline(None, 1).await;
    let follower_id = cluster.peers_of(leader_id)[0];
    let (_on_leader, audit) = audit_on_leader_and_follower(&cluster, leader_id, follower_id);
    let too_late =
        || hearth::metrics::metrics().forwarded_writes(ForwardedWriteOutcomeLabel::TooLate);
    let refused_before = too_late();
    plant_a_stale_stamp(&cluster, leader_id, follower_id).await;

    let event = a_user_created_event();
    let append = tokio::spawn(async move { audit.append(&event) });
    poll::eventually(Duration::from_secs(10), async || {
        match too_late() - refused_before {
            0 => Err("the leader has not refused the event yet"),
            _ => Ok(()),
        }
    })
    .await;
    cluster.faults[cluster.pos_of(leader_id)].heal(follower_id);
    let written = append
        .await
        .expect("join")
        .expect("the event goes through with the next stamp");
    assert_eq!(written.resource_id, "u-1");
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_that_reaches_a_leader_before_its_followers_answer_is_sent_to_it_again() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cluster = TestCluster::build_with_limits(3, None, None).await;
    let (cluster, leader_id) = commit_baseline(cluster, 1).await;
    let peers = cluster.peers_of(leader_id);
    let (_on_leader, audit) = audit_on_leader_and_follower(&cluster, leader_id, peers[0]);
    let forwards = &cluster.faults[cluster.pos_of(peers[0])];
    let sent_before = forwards.forwards_sent(leader_id);
    let heartbeats = &cluster.faults[cluster.pos_of(leader_id)];
    for peer in &peers {
        heartbeats.isolate(*peer);
    }
    let leader = cluster.engine_for(leader_id);
    poll::eventually(Duration::from_secs(5), async || {
        match leader.get(&baseline_realm(), b"base0").await {
            Err(ClusterError::ReadsFenced { .. }) => Ok(()),
            other => Err(format!("the leader still reads: {other:?}")),
        }
    })
    .await;

    let append = tokio::spawn(async move { audit.append(&a_user_created_event()) });
    poll::eventually(Duration::from_secs(5), async || {
        match forwards.forwards_sent(leader_id) - sent_before {
            0 => Err("the event is not sent yet"),
            _ => Ok(()),
        }
    })
    .await;
    heartbeats.heal_all();

    let written = append
        .await
        .expect("join")
        .expect("the leader still leads, so the event goes to it again");
    assert_eq!(written.resource_id, "u-1");
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_membership_change_refused_as_too_late_is_sent_again_with_a_newer_stamp() {
    let (cluster, leader_id) = cluster_with_committed_baseline(None, 1).await;
    let follower_id = cluster.peers_of(leader_id)[0];
    let forwards = &cluster.faults[cluster.pos_of(follower_id)];
    let sent_before = forwards.forwards_sent(leader_id);
    plant_a_stale_stamp(&cluster, leader_id, follower_id).await;

    let operator = Arc::clone(cluster.engine_for(follower_id));
    let add = MembershipRequest::Add {
        node_id: 4,
        addr: "127.0.0.1:1".to_string(),
    };
    let change = tokio::spawn(async move { operator.change_members(add, "an operator").await });
    poll::eventually(Duration::from_secs(20), async || {
        match forwards.forwards_sent(leader_id) - sent_before {
            0 => Err("the change is not sent yet"),
            _ => Ok(()),
        }
    })
    .await;
    cluster.faults[cluster.pos_of(leader_id)].heal(follower_id);
    change
        .await
        .expect("join")
        .expect("the change goes through with the next stamp");
    assert_eq!(
        forwards.forwards_sent(leader_id) - sent_before,
        2,
        "the first one was refused"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_leader_counts_a_late_forward_whose_caller_is_gone() {
    let (cluster, leader_id) = cluster_with_committed_baseline(Some(500), 1).await;
    let follower = cluster.peers_of(leader_id)[0];
    let faults = &cluster.faults[cluster.pos_of(follower)];
    let too_late =
        || hearth::metrics::metrics().forwarded_writes(ForwardedWriteOutcomeLabel::TooLate);
    let refused_before = too_late();

    faults.hold_forwards(leader_id);
    let old = cluster
        .engine_for(follower)
        .put(&baseline_realm(), b"row", b"old")
        .await;
    assert!(
        matches!(old, Err(ClusterError::ForwardOutcomeUnknown { .. })),
        "a forward held on the wire has an unknown outcome: {old:?}"
    );
    assert_eq!(faults.deliver_held_forwards(leader_id).await, 1);

    assert_eq!(too_late() - refused_before, 1);
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_step_down_finishes_while_every_node_keeps_writing() {
    let (cluster, old_leader) = cluster_with_committed_baseline(None, 2).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writers: Vec<_> = cluster
        .engines
        .iter()
        .enumerate()
        .map(|(node, engine)| {
            let (engine, stop) = (Arc::clone(engine), Arc::clone(&stop));
            tokio::spawn(async move {
                let realm = baseline_realm();
                let mut acknowledged = Vec::new();
                for i in 0_u64.. {
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let key = format!("w-{node}-{i}").into_bytes();
                    if engine.put(&realm, &key, b"v").await.is_ok() {
                        acknowledged.push(key);
                    }
                }
                acknowledged
            })
        })
        .collect();

    let moved = cluster.engine_for(old_leader).transfer_leadership().await;
    stop.store(true, std::sync::atomic::Ordering::Release);
    let mut acknowledged = Vec::new();
    for writer in writers {
        acknowledged.extend(writer.await.expect("writer"));
    }

    let new_leader = moved.expect("the step-down finishes under writes");
    assert_ne!(new_leader, old_leader);
    let reader = cluster.engine_for(new_leader);
    poll::eventually(Duration::from_secs(10), async || {
        reader.get(&baseline_realm(), b"any").await
    })
    .await;
    for key in acknowledged {
        let found = reader.get(&baseline_realm(), &key).await.expect("read");
        assert_eq!(
            found.as_deref(),
            Some(&b"v"[..]),
            "{key:?} was acknowledged"
        );
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_second_step_down_is_refused_while_the_first_one_runs() {
    let (cluster, leader) = cluster_with_committed_baseline(None, 2).await;
    let engine = cluster.engine_for(leader);
    for follower in cluster.peers_of(leader) {
        cluster.partition(leader, follower);
    }
    let mut first = Box::pin(engine.transfer_leadership());
    let started = tokio::time::timeout(Duration::from_millis(100), first.as_mut()).await;
    assert!(
        matches!(started, Err(tokio::time::error::Elapsed { .. })),
        "the first step-down was still running"
    );

    let second = engine.transfer_leadership().await;
    assert!(
        matches!(second, Err(ClusterError::StepDownInProgress)),
        "{second:?}"
    );
    let removed = engine.remove(cluster.peers_of(leader)[0]).await;
    assert!(
        matches!(
            removed,
            Err(ClusterError::MembershipRefused(Refusal::Unavailable))
        ),
        "{removed:?}"
    );

    cluster.heal_all();
    let new_leader = first.as_mut().await.expect("the first step-down goes on");
    assert_ne!(new_leader, leader);
    drop(first);
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_cancelled_step_down_leaves_the_leader_in_place() {
    let (cluster, leader) = cluster_with_committed_baseline(None, 2).await;
    let term = |cluster: &TestCluster| {
        let metrics = cluster.engine_for(leader).raft_metrics().expect("metrics");
        (metrics.current_term, metrics.current_leader)
    };
    let before = term(&cluster);
    for follower in cluster.peers_of(leader) {
        cluster.partition(leader, follower);
    }

    let cancelled = tokio::time::timeout(
        Duration::from_millis(300),
        cluster.engine_for(leader).transfer_leadership(),
    )
    .await;
    assert!(
        matches!(cancelled, Err(tokio::time::error::Elapsed { .. })),
        "the step-down was still running"
    );
    cluster.heal_all();

    poll::throughout(Duration::from_secs(8), async || {
        let now = term(&cluster);
        if now == before {
            Ok(())
        } else {
            Err(format!("(term, leader) went from {before:?} to {now:?}"))
        }
    })
    .await;
    cluster.shutdown();
}

async fn gated_cluster(n: usize) -> (TestCluster, u64) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = tracing_subscriber::fmt::try_init();
    let (cluster, leader) =
        commit_baseline(TestCluster::build_with_limits(n, None, None).await, 2).await;
    (cluster, leader)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_node_that_was_cut_off_comes_back_without_an_election() {
    let (cluster, leader) = gated_cluster(3).await;
    let peers = cluster.peers_of(leader);
    let (cut_off, healthy) = (peers[0], peers[1]);
    let term = cluster.current_term(leader);
    let still_led = |phase: &str| {
        for node in [leader, healthy] {
            let now = cluster.current_term(node);
            if now != term {
                return Err(format!(
                    "{phase}: node {node} went from term {term} to {now}"
                ));
            }
            if let Some(reason) = cluster.engine_for(node).not_ready_reason() {
                return Err(format!("{phase}: node {node} is not ready: {reason}"));
            }
        }
        Ok(())
    };
    poll::eventually(Duration::from_secs(10), async || {
        still_led("before the cut")
    })
    .await;

    for other in [leader, healthy] {
        cluster.partition(cut_off, other);
    }
    poll::throughout(Duration::from_secs(9), async || still_led("during the cut")).await;
    assert_eq!(
        cluster.current_term(cut_off),
        term,
        "a node that no majority would vote for starts no election"
    );

    cluster.heal_all();
    poll::throughout(Duration::from_secs(4), async || still_led("after the cut")).await;
    assert_eq!(cluster.engine_for(cut_off).not_ready_reason(), None);
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_write_that_waits_for_an_election_goes_to_the_leader_that_is_elected_again() {
    let (cluster, leader) = gated_cluster(3).await;
    let peers = cluster.peers_of(leader);
    let (cut_off, writer) = (peers[0], peers[1]);
    let term = cluster.current_term(leader);
    poll::eventually(Duration::from_secs(10), async || {
        let metrics = cluster.engine_for(writer).raft_metrics().expect("metrics");
        if metrics.current_leader == Some(leader) {
            Ok(())
        } else {
            Err(format!("{:?}", metrics.current_leader))
        }
    })
    .await;
    for other in [leader, writer] {
        cluster.partition(cut_off, other);
    }

    let addr = cluster.node_address(leader);
    let as_the_cut_off =
        tokio::sync::Mutex::new(peer_client(&cluster, cut_off, cut_off, leader, &addr).await);
    poll::eventually(Duration::from_secs(10), async || {
        use openraft::network::{RPCOption, RaftNetwork};
        let last_log = cluster
            .engine_for(leader)
            .raft_metrics()
            .and_then(|m| m.last_applied);
        let vote = openraft::Vote::new(term + 1, cut_off);
        let request = openraft::raft::VoteRequest::new(vote, last_log);
        let answer = as_the_cut_off
            .lock()
            .await
            .vote(request, RPCOption::new(Duration::from_secs(5)))
            .await
            .map_err(|e| e.to_string())?;
        if answer.vote_granted {
            Ok(())
        } else {
            Err(format!("{answer:?}"))
        }
    })
    .await;

    let started = Instant::now();
    let written = cluster
        .engine_for(writer)
        .put(&baseline_realm(), b"during-the-election", b"v")
        .await;
    let took = started.elapsed();
    let elected = cluster.engine_for(writer).raft_metrics().expect("metrics");
    assert_eq!(
        elected.current_leader,
        Some(leader),
        "the same node was elected again"
    );
    assert!(elected.current_term > term);
    written.unwrap_or_else(|e| panic!("the write failed after {took:?}: {e}"));
    assert!(
        took < Duration::from_secs(8),
        "the write took {took:?}, longer than the election"
    );
    cluster.shutdown();
}

async fn longest_refusal(engine: Arc<ClusterEngine>, stop: Arc<AtomicBool>) -> Duration {
    let realm = baseline_realm();
    let mut longest = Duration::ZERO;
    let mut last_served = Instant::now();
    let mut ticks = tokio::time::interval(Duration::from_millis(5));
    while !stop.load(Ordering::Acquire) {
        if engine.get(&realm, b"base0").await.is_ok() {
            longest = longest.max(last_served.elapsed());
            last_served = Instant::now();
        }
        ticks.tick().await;
    }
    longest.max(last_served.elapsed())
}

async fn a_step_down_is_short(nodes: usize) {
    let (cluster, leader) = gated_cluster(nodes).await;
    let stop = Arc::new(AtomicBool::new(false));
    poll::eventually(Duration::from_secs(10), async || {
        for engine in &cluster.engines {
            engine
                .get(&baseline_realm(), b"base0")
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok::<(), String>(())
    })
    .await;
    let readers: Vec<_> = cluster
        .engines
        .iter()
        .map(|e| tokio::spawn(longest_refusal(Arc::clone(e), Arc::clone(&stop))))
        .collect();

    let started = Instant::now();
    let new_leader = cluster
        .engine_for(leader)
        .transfer_leadership()
        .await
        .expect("the step-down finishes");
    let took = started.elapsed();
    assert_ne!(new_leader, leader);
    for engine in &cluster.engines {
        engine
            .put(&baseline_realm(), b"after", b"v")
            .await
            .expect("every node writes after the step-down");
    }
    let writes_back = started.elapsed();
    poll::throughout(Duration::from_secs(2), || async {
        let report = cluster.engine_for(new_leader).raft_metrics();
        let leader = report.and_then(|m| m.current_leader);
        (leader == Some(new_leader)).then_some(()).ok_or(leader)
    })
    .await;
    stop.store(true, Ordering::Release);
    let mut refused = Vec::new();
    for reader in readers {
        refused.push(reader.await.expect("reader"));
    }

    assert!(took < Duration::from_secs(2), "the step-down took {took:?}");
    assert!(
        writes_back < Duration::from_secs(3),
        "every node took a write again after {writes_back:?}"
    );
    assert!(
        refused.iter().all(|gap| *gap < Duration::from_secs(1)),
        "the longest time without a served read on each node: {refused:?}"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_step_down_of_three_nodes_keeps_reads_and_soon_takes_writes() {
    a_step_down_is_short(3).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_step_down_of_five_nodes_keeps_reads_and_soon_takes_writes() {
    a_step_down_is_short(5).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_checked_write_is_refused_on_any_node_once_another_node_changed_what_was_checked() {
    let (cluster, leader_id) = cluster_with_committed_baseline(None, 1).await;
    let realm = baseline_realm();
    let on = |node: u64| ClusterStorageAdapter::new(Arc::clone(cluster.engine_for(node)));
    let nodes: Vec<u64> = (0..3).map(|n| (leader_id - 1 + n) % 3 + 1).collect();
    for (node, other) in [
        (nodes[0], nodes[1]),
        (nodes[1], nodes[0]),
        (nodes[2], nodes[1]),
    ] {
        let (serving, elsewhere) = (on(node), on(other));
        let (checked, change) = (format!("checked{node}"), format!("change{node}"));
        let (checked, change) = (checked.as_bytes(), change.as_bytes());
        let step = |overtaken: bool| {
            let (serving, elsewhere, realm) = (&serving, &elsewhere, &realm);
            WriteTrace::in_one_step(async move {
                let expected = (!overtaken).then(|| b"new".to_vec());
                WriteTrace::next_write_only_while(
                    realm,
                    Precondition {
                        key: checked.to_vec(),
                        expected,
                    },
                );
                if overtaken {
                    std::thread::scope(|other_request| {
                        let put = other_request.spawn(|| elsewhere.put(realm, checked, b"new"));
                        put.join().expect("other request").expect("its write");
                    });
                }
                serving.put(realm, change, b"1")
            })
        };
        let mark = Some(format!("req:done:{node}").into_bytes());
        WriteTrace::over_repeatable_request(mark, async {
            assert!(step(true).await.is_none(), "the check has to run again");
            let stored = elsewhere.get(&realm, change).expect("read");
            assert_eq!(stored, None, "nothing is written on node {node}");
            let written = step(false).await.expect("nothing changed since");
            written.expect("the change goes through");
        })
        .await;
        let stored = serving.get(&realm, change).expect("read");
        assert_eq!(stored, Some(b"1".to_vec()));
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_request_writes_nothing_on_any_node_and_a_failed_one_can_be_sent_again() {
    let (cluster, leader_id) = cluster_with_committed_baseline(None, 1).await;
    let realm = baseline_realm();
    let request = async |node: u64, mark: &[u8], write: &dyn Fn(&dyn StorageEngine)| {
        let adapter = ClusterStorageAdapter::new(Arc::clone(cluster.engine_for(node)));
        WriteTrace::over_repeatable_request(Some(mark.to_vec()), async { write(&adapter) }).await;
    };
    let nodes: Vec<u64> = (0..3).map(|n| (leader_id - 1 + n) % 3 + 1).collect();

    request(nodes[1], b"req:done:a", &|storage| {
        storage.put(&realm, b"first", b"1").expect("first write");
        storage.put(&realm, b"second", b"1").expect("later write");
    })
    .await;
    for node in &nodes {
        request(*node, b"req:done:a", &|storage| {
            let repeated = storage.put(&realm, b"first", b"2");
            assert!(
                matches!(repeated, Err(StorageError::RequestRepeated)),
                "{repeated:?}"
            );
            let repeated = storage.write_batch(&realm, &[], &[b"second".to_vec()]);
            assert!(
                matches!(repeated, Err(StorageError::RequestRepeated)),
                "{repeated:?}"
            );
        })
        .await;
    }
    let written = cluster.engine_for(leader_id);
    assert_eq!(
        written.get(&realm, b"first").await.expect("read"),
        Some(b"1".to_vec())
    );
    assert_eq!(
        written.get(&realm, b"second").await.expect("read"),
        Some(b"1".to_vec())
    );

    let taken = |storage: &dyn StorageEngine, name: &[u8]| {
        storage
            .put_if_absent(&realm, name, b"3")
            .expect("an answer")
    };
    request(nodes[2], b"req:done:b", &|storage| {
        assert!(!taken(storage, b"first"));
    })
    .await;
    request(nodes[0], b"req:done:b", &|storage| {
        assert!(taken(storage, b"third"));
    })
    .await;
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn only_the_leader_a_node_knows_can_ask_it_to_take_over() {
    let (cluster, leader) = gated_cluster(3).await;
    let peers = cluster.peers_of(leader);
    let (asked, asking) = (peers[0], peers[1]);
    let term = cluster.current_term(leader);

    let refused =
        IncomingRpcDispatch::take_leadership(cluster.engine_for(asked).as_ref(), asking).await;
    assert_eq!(
        refused,
        Err("the sender is not the leader this node knows".to_string())
    );
    let leads =
        IncomingRpcDispatch::take_leadership(cluster.engine_for(leader).as_ref(), asking).await;
    assert_eq!(leads, Ok(()), "it leads already, so it has nothing to do");
    poll::throughout(Duration::from_secs(1), async || {
        for node in [leader, asked, asking] {
            let metrics = cluster
                .engine_for(node)
                .raft_metrics()
                .ok_or("no metrics")?;
            if metrics.current_term != term || metrics.current_leader != Some(leader) {
                return Err(format!("node {node} saw an election: {metrics:?}"));
            }
        }
        Ok(())
    })
    .await;

    let taken =
        IncomingRpcDispatch::take_leadership(cluster.engine_for(asked).as_ref(), leader).await;
    assert_eq!(taken, Ok(()), "the leader itself may ask");
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_hands_over_to_the_live_follower_and_not_to_a_dead_one() {
    let (cluster, leader) = gated_cluster(3).await;
    let peers = cluster.peers_of(leader);
    let (live, dead) = (peers[0].min(peers[1]), peers[0].max(peers[1]));
    poll::eventually(Duration::from_secs(10), async || {
        let report = cluster.engine_for(leader).raft_metrics().ok_or("metrics")?;
        let copied = report.replication.unwrap_or_default();
        let caught_up = |node| copied.get(node).copied().flatten().map(|log| log.index);
        if peers
            .iter()
            .all(|node| caught_up(node) == report.last_log_index)
        {
            Ok(())
        } else {
            Err(format!("{copied:?}"))
        }
    })
    .await;
    for other in [leader, live] {
        cluster.partition(dead, other);
    }

    for round in 0..2 {
        let asked = Instant::now();
        let from = cluster.leader_excluding(dead).expect("a leader");
        let taken = cluster.engine_for(from).transfer_leadership().await;
        let took = asked.elapsed();
        let to = if from == leader { live } else { leader };
        assert_eq!(taken.expect("the live node takes over"), to);
        assert!(took < Duration::from_secs(4), "round {round} took {took:?}");
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_asks_another_follower_when_the_first_one_wins_no_votes() {
    let (cluster, _) = gated_cluster(3).await;
    for round in 0..4 {
        let from = poll::eventually(Duration::from_secs(20), async || {
            let leader = cluster.leader_excluding(0).ok_or("no leader")?;
            let known = cluster.engines.iter().filter_map(|e| e.raft_metrics());
            let known: Vec<_> = known.map(|m| m.current_leader).collect();
            if known.iter().all(|k| *k == Some(leader)) {
                Ok(leader)
            } else {
                Err(format!("{known:?}"))
            }
        })
        .await;
        let peers = cluster.peers_of(from);
        let mute = peers[round % 2];
        for other in cluster.peers_of(mute) {
            cluster.faults[cluster.pos_of(mute)].isolate(other);
        }
        let asked = Instant::now();
        let taken = cluster.engine_for(from).transfer_leadership().await;
        let took = asked.elapsed();
        assert_eq!(taken.expect("the other one"), peers[(round + 1) % 2]);
        assert!(took < Duration::from_secs(3), "round {round} took {took:?}");
        cluster.heal_all();
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_that_stops_without_a_successor_stops_in_time() {
    let (cluster, leader) = gated_cluster(3).await;
    for other in cluster.peers_of(leader) {
        cluster.partition(leader, other);
    }
    let asked = Instant::now();
    let stops = cluster.engine_for(leader);
    stops.step_down_before_stop(Duration::from_secs(2)).await;
    assert!(
        asked.elapsed() < Duration::from_secs(4),
        "{:?}",
        asked.elapsed()
    );
    cluster.shutdown();
}
