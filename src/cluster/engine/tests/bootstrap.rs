use super::*;

use crate::cluster::test_fs::eventually;
use crate::cluster::ReplicatedWriteObserver;

use crate::cluster::peer_identity::test_pki::TestCa;

pub(super) async fn clustered_node(
    dir: &std::path::Path,
    node_id: u64,
    peers: &[u64],
) -> ClusterEngine {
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

async fn clustered_node_with(
    ca: &TestCa,
    dir: &std::path::Path,
    node_id: u64,
    peers: &[u64],
    join_existing: bool,
) -> ClusterEngine {
    try_clustered_node(ca, dir, node_id, peers, join_existing)
        .await
        .unwrap()
}

async fn open_once_released(config: &StorageConfig) -> EmbeddedStorageEngine {
    let mut opened = None;
    let released = eventually(|| {
        let result = EmbeddedStorageEngine::open(config.clone());
        let held = matches!(
            result,
            Err(crate::storage::StorageError::AlreadyLocked { .. })
        );
        opened = Some(result);
        !held
    })
    .await;
    assert!(released, "the last node on this directory never closed it");
    opened.unwrap().unwrap()
}

async fn try_clustered_node(
    ca: &TestCa,
    dir: &std::path::Path,
    node_id: u64,
    peers: &[u64],
    join_existing: bool,
) -> Result<ClusterEngine, ClusterBuildError> {
    use crate::cluster::PeerConfig;

    hearth_test_support::cluster_threads::end_before_this_test();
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
    let inner = Arc::new(open_once_released(&storage_cfg).await);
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
    ClusterEngine::build_clustered(inner, &config, &storage_cfg).await
}

async fn form_without_asking(node: &ClusterEngine) {
    let members = node.initial_members().cloned().unwrap();
    let raft = node.raft.as_ref().unwrap();
    raft.initialize(members).await.unwrap();
}

fn persisted_cluster_id(engine: &ClusterEngine) -> Option<ClusterId> {
    engine
        .cluster_identity
        .as_ref()
        .unwrap()
        .persisted()
        .unwrap()
}

#[tokio::test]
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
async fn a_store_with_cluster_state_does_not_start_without_its_raft_log() {
    let dir = tempdir().unwrap();
    let ca = TestCa::new();
    let engine = clustered_node_of(&ca, dir.path(), 1, &[]).await;
    let members = engine.initial_members().cloned().unwrap();
    engine.initialize_cluster(members).await.unwrap();
    engine.put(&make_realm(), b"key", b"value").await.unwrap();
    engine.shutdown().await;
    drop(engine);
    let raft_db = dir.path().join("data").join("raft.db");
    std::fs::remove_file(&raft_db).unwrap();

    for start in ["raft.db is gone", "the refused start left an empty raft.db"] {
        let refused = try_clustered_node(&ca, dir.path(), 1, &[], false).await;
        let message = refused.err().expect(start).to_string();
        for part in ["raft.db", "vote", "new node ID", "members replace"] {
            assert!(message.contains(part), "{start}: {message}");
        }
    }
}

#[tokio::test]
async fn a_retired_node_id_stands_as_retired() {
    use crate::cluster::server::IncomingRpcDispatch;
    use crate::cluster::test_fs::eventually;

    let dir = tempdir().unwrap();
    let engine = clustered_node(dir.path(), 1, &[]).await;
    assert_eq!(engine.peer_standing(7), PeerStanding::Pristine);
    let members = engine.initial_members().cloned().unwrap();
    engine.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| engine.peer_standing(7) == PeerStanding::NotAMember).await);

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
async fn one_voter_cannot_talk_a_member_out_of_its_cluster() {
    use crate::cluster::test_fs::eventually;

    let dir = tempdir().unwrap();
    let node = clustered_node(dir.path(), 1, &[2, 3]).await;
    form_without_asking(&node).await;
    let voters = || {
        let metrics = node.raft_metrics().unwrap();
        metrics.membership_config.membership().voter_ids().count()
    };
    assert!(eventually(|| voters() == 3).await, "node 1 is initialised");
    let removed = || node.not_ready_reason() == Some("removed");
    let told = |peer| node.removal.as_ref().unwrap().told(peer);

    told(3);
    let one = tokio::time::timeout(Duration::from_millis(500), eventually(removed)).await;
    assert!(one.is_err(), "one voter of three said so");

    told(2);
    assert!(eventually(removed).await, "every other voter said so");
}

#[tokio::test]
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
    for peer in [1, 3] {
        removed.removal.as_ref().unwrap().told(peer);
    }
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
    let members = designated.initial_members().cloned().unwrap();
    let waits = designated.initialize_cluster(members).await;
    assert!(
        matches!(&waits, Err(ClusterError::PeerDataDiffers { peers })
            if peers.contains("node 2: no answer") && peers.contains("node 3: no answer")),
        "without the key the lowest node ID asks its peers: {waits:?}"
    );
    form_without_asking(&designated).await;
    assert_eq!(
        designated.not_ready_reason(),
        Some("no_leader"),
        "a voter that cannot reach a quorum is not a learner"
    );

    designated.shutdown().await;
    assert_eq!(
        designated.not_ready_reason(),
        Some("raft_stopped"),
        "the last report of a stopped Raft core says nothing about the node now"
    );
}

#[tokio::test]
async fn a_node_skips_the_question_to_its_peers_only_when_it_has_a_past_or_no_peers() {
    use crate::cluster::peer_identity::FirstStart::{AsksItsPeers, JoinsOnly, Over};

    let ca = TestCa::new();
    let first_start = |node: &ClusterEngine| node.forming.as_ref().unwrap().first_start();
    for (peers, joins, starts) in [
        (&[2, 3][..], false, AsksItsPeers),
        (&[2, 3], true, JoinsOnly),
        (&[], false, Over),
    ] {
        let dir = tempdir().unwrap();
        let node = clustered_node_with(&ca, dir.path(), 1, peers, joins).await;
        assert_eq!(first_start(&node), starts, "{peers:?} {joins}");
    }

    for asked_its_peers in [true, false] {
        let dir = tempdir().unwrap();
        let node = clustered_node_of(&ca, dir.path(), 1, &[2, 3]).await;
        if asked_its_peers {
            let identity = node.cluster_identity.as_ref().unwrap();
            identity.note_no_cluster().await.unwrap();
        } else {
            form_without_asking(&node).await;
        }
        node.shutdown().await;
        drop(node);
        let again = hearth_test_support::poll::eventually(Duration::from_secs(5), async || {
            try_clustered_node(&ca, dir.path(), 1, &[2, 3], false).await
        })
        .await;
        assert_eq!(first_start(&again), Over, "asked: {asked_its_peers}");
    }
}

struct HoldsTheNode {
    _node: Arc<ClusterEngine>,
}

impl ReplicatedWriteObserver for HoldsTheNode {
    fn on_replicated_put(&self, _realm: &RealmId, _key: &[u8], _value: &[u8]) {}

    fn on_replicated_delete(&self, _realm: &RealmId, _key: &[u8]) {}

    fn on_replicated_reset(
        &self,
        _storage: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }

    fn on_leadership_acquired(&self) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_node_ends_its_threads_though_its_observer_holds_it() {
    use hearth_test_support::cluster_threads::running;

    let dir = tempdir().unwrap();
    let node = Arc::new(clustered_node(dir.path(), 1, &[]).await);
    assert!(running() > 0, "the node's threads have another name");
    let observer: Arc<dyn ReplicatedWriteObserver> = Arc::new(HoldsTheNode {
        _node: Arc::clone(&node),
    });
    node.set_replicated_write_observer(&observer);
    drop((observer, node));
    assert!(
        eventually(|| running() == 0).await,
        "{} threads still run",
        running()
    );
}

#[tokio::test]
async fn a_joining_node_that_the_cluster_counts_as_a_voter_ends() {
    use crate::cluster::peer_identity::PeerClaim;
    use crate::cluster::rpc::AppendEntriesRequest as WireAppendEntries;
    use crate::cluster::server::RaftRpcHandler;
    use tokio_rustls::rustls::pki_types::CertificateDer;
    use tonic::metadata::MetadataMap;

    let ca = TestCa::new();
    let dir = tempdir().unwrap();
    let node = Arc::new(clustered_node_with(&ca, dir.path(), 2, &[], true).await);
    assert_eq!(node.end_reason(), None);
    let handler = RaftRpcHandler::new(2, Arc::clone(&node));
    let mut md = MetadataMap::new();
    PeerClaim {
        cluster_id: Some(ClusterId::new(Uuid::from_u128(0xA))),
        source: 1,
        target: 2,
        store: None,
        target_votes: true,
    }
    .stamp(&mut md);
    let certs = vec![CertificateDer::from(ca.leaf_for_node(1).der)];
    let refused = handler
        .serve_append_entries(&md, Some(&certs), WireAppendEntries::default())
        .await;
    assert!(refused.is_err(), "{refused:?}");
    let lost = ClusterError::LostItsStore {
        node_id: 2,
        peer: 1,
    };
    assert_eq!(node.end_reason(), Some(lost.to_string()));
    let ends = tokio::time::timeout(Duration::from_secs(5), node.must_end());
    assert_eq!(ends.await.unwrap(), lost.to_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follower_names_its_leader_and_takes_no_write_in_its_place() {
    use crate::cluster::types::{
        AuditedWrite, ForwardedAuditOutcome, ForwardedWrite, ForwardedWriteOutcome,
    };

    let dir = tempdir().unwrap();
    let node = Arc::new(clustered_node(dir.path(), 2, &[1, 3]).await);
    let members = node.initial_members().cloned().unwrap();
    let voters = vec![members.keys().copied().collect()];
    let membership = openraft::Entry {
        log_id: log_id(0),
        payload: EntryPayload::Membership(openraft::Membership::new(voters, members)),
    };
    let from_the_leader = openraft::raft::AppendEntriesRequest {
        vote: Vote::new_committed(1, 1),
        prev_log_id: None,
        entries: vec![membership],
        leader_commit: Some(log_id(0)),
    };
    let raft = node.raft.as_ref().unwrap();
    assert!(raft
        .append_entries(from_the_leader)
        .await
        .unwrap()
        .is_success());
    assert!(eventually(|| node.leader_id() == Some(1)).await);

    let adapter = ClusterStorageAdapter::new(Arc::clone(&node));
    assert!(!node.accepts_writes());
    assert!(!adapter.accepts_writes());

    let deadline = Some(crate::cluster::types::ForwardDeadline::after(
        node.read_gate.as_ref().unwrap().stamp(),
        Duration::from_secs(60),
    ));
    let write = wire::encode(&ForwardedWrite {
        command: RaftCommand::Put {
            leader_timestamp: 0,
            realm: make_realm(),
            key: b"key".to_vec(),
            value: b"v".to_vec(),
        },
        ends_access: false,
    })
    .unwrap();
    let outcome = node.serve_forwarded_write(&write, deadline).await;
    assert!(
        matches!(
            outcome,
            ForwardedWriteOutcome::NotLeader { leader_id: Some(1) }
        ),
        "{outcome:?}"
    );
    let audited = wire::encode(&AuditedWrite {
        realm: make_realm(),
        event: Vec::new(),
        conditions: Vec::new(),
        puts: Vec::new(),
        deletes: Vec::new(),
        ends_access: false,
    })
    .unwrap();
    let outcome = node.serve_audited_write(&audited, deadline).await;
    assert!(
        matches!(outcome, ForwardedAuditOutcome::NotLeader),
        "{outcome:?}"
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
        store: None,
        target_votes: false,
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
        leader_stamp: None,
        entry_piece: None,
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
async fn the_engine_counts_an_append_entries_only_from_a_valid_echo() {
    use crate::cluster::rpc::FollowerStamp as WireStamp;
    use crate::cluster::server::RaftRpcHandler;

    let ca = TestCa::new();
    let dir = tempdir().unwrap();
    let engine = Arc::new(clustered_node_of(&ca, dir.path(), 2, &[1, 3]).await);
    engine.forming.as_ref().unwrap().every_peer_has_answered();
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
    engine.forming.as_ref().unwrap().every_peer_has_answered();
    let handler = RaftRpcHandler::new(2, Arc::clone(&engine));
    let mut md = MetadataMap::new();
    PeerClaim {
        cluster_id: Some(A),
        source: 1,
        target: 2,
        store: None,
        target_votes: false,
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
            leader_stamp: None,
            entry_piece: None,
        }
    };

    let garbage = WireAppendEntries {
        payload: b"not an AppendEntries".to_vec(),
        leader_quorum_ack_age_ms: Some(1),
        follower_stamp_echo: None,
        leader_stamp: None,
        entry_piece: None,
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

struct PanicsOnPut;

impl ReplicatedWriteObserver for PanicsOnPut {
    fn on_replicated_put(&self, _realm: &RealmId, _key: &[u8], _value: &[u8]) {
        panic!("the observer panics");
    }

    fn on_replicated_delete(&self, _realm: &RealmId, _key: &[u8]) {}

    fn on_replicated_reset(
        &self,
        _storage: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }

    fn on_leadership_acquired(&self) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_while_a_write_is_applied_is_reported_at_once() {
    let dir = tempdir().unwrap();
    let node = Arc::new(clustered_node(dir.path(), 1, &[]).await);
    let members = node.initial_members().unwrap().clone();
    node.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| node.not_ready_reason().is_none()).await);
    let observer: Arc<dyn ReplicatedWriteObserver> = Arc::new(PanicsOnPut);
    node.set_replicated_write_observer(&observer);

    let writer = Arc::clone(&node);
    let write = tokio::spawn(async move { writer.put(&make_realm(), b"k", b"v").await });
    let reported = eventually(|| node.not_ready_reason() == Some("raft_stopped"));
    let at_once = std::time::Duration::from_secs(2);
    assert_eq!(tokio::time::timeout(at_once, reported).await, Ok(true));
    write.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_while_the_raft_log_is_written_is_reported_at_once() {
    let dir = tempdir().unwrap();
    let node = clustered_node(dir.path(), 1, &[]).await;
    let members = node.initial_members().unwrap().clone();
    node.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| node.not_ready_reason().is_none()).await);

    let identity = node.cluster_identity.as_ref().unwrap();
    identity.panic_under_the_log_lock();

    assert_eq!(node.not_ready_reason(), Some("raft_stopped"));
}
