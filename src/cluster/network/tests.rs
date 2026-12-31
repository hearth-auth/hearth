use super::*;
use openraft::LogId;

mod recording_peer {
    use std::sync::Mutex;

    use tonic::{Request, Response, Status};

    use crate::cluster::peer_identity::PeerClaim;
    use crate::cluster::rpc::{
        raft_service_server::RaftService, AppendEntriesRequest, AppendEntriesResponse,
        ForwardAuditedWriteRequest, ForwardAuditedWriteResponse, ForwardMembershipChangeRequest,
        ForwardMembershipChangeResponse, ForwardWriteRequest, ForwardWriteResponse,
        GetLeaderContactRequest, GetLeaderContactResponse, GetNodeInfoRequest, GetNodeInfoResponse,
        InstallSnapshotRequest, InstallSnapshotResponse, TakeLeadershipRequest,
        TakeLeadershipResponse, VoteRequest, VoteResponse,
    };

    #[derive(Default)]
    pub(super) struct RecordingPeer {
        pub(super) seen: Mutex<Vec<(&'static str, Result<PeerClaim, String>)>>,
    }

    impl RecordingPeer {
        fn record<T>(&self, rpc: &'static str, request: &Request<T>) -> Status {
            let claim = PeerClaim::read(request.metadata()).map_err(|r| r.to_string());
            self.seen.lock().expect("recording lock").push((rpc, claim));
            Status::unavailable("recorded")
        }
    }

    #[tonic::async_trait]
    impl RaftService for RecordingPeer {
        async fn append_entries(
            &self,
            request: Request<AppendEntriesRequest>,
        ) -> Result<Response<AppendEntriesResponse>, Status> {
            Err(self.record("append_entries", &request))
        }
        async fn vote(
            &self,
            request: Request<VoteRequest>,
        ) -> Result<Response<VoteResponse>, Status> {
            Err(self.record("vote", &request))
        }
        async fn install_snapshot(
            &self,
            request: Request<InstallSnapshotRequest>,
        ) -> Result<Response<InstallSnapshotResponse>, Status> {
            Err(self.record("install_snapshot", &request))
        }
        async fn forward_write(
            &self,
            request: Request<ForwardWriteRequest>,
        ) -> Result<Response<ForwardWriteResponse>, Status> {
            Err(self.record("forward_write", &request))
        }
        async fn forward_audited_write(
            &self,
            request: Request<ForwardAuditedWriteRequest>,
        ) -> Result<Response<ForwardAuditedWriteResponse>, Status> {
            Err(self.record("forward_audited_write", &request))
        }
        async fn get_node_info(
            &self,
            request: Request<GetNodeInfoRequest>,
        ) -> Result<Response<GetNodeInfoResponse>, Status> {
            Err(self.record("get_node_info", &request))
        }
        async fn forward_membership_change(
            &self,
            request: Request<ForwardMembershipChangeRequest>,
        ) -> Result<Response<ForwardMembershipChangeResponse>, Status> {
            Err(self.record("forward_membership_change", &request))
        }
        async fn get_leader_contact(
            &self,
            request: Request<GetLeaderContactRequest>,
        ) -> Result<Response<GetLeaderContactResponse>, Status> {
            Err(self.record("get_leader_contact", &request))
        }
        async fn take_leadership(
            &self,
            request: Request<TakeLeadershipRequest>,
        ) -> Result<Response<TakeLeadershipResponse>, Status> {
            Err(self.record("take_leadership", &request))
        }
    }
}

mod stamping_peer {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Mutex;

    use tonic::{Request, Response, Status};

    use crate::cluster::entry_pieces::ArrivingEntry;
    use crate::cluster::rpc::{
        raft_service_server::RaftService, AppendEntriesRequest, AppendEntriesResponse,
        FollowerStamp, ForwardAuditedWriteRequest, ForwardAuditedWriteResponse,
        ForwardMembershipChangeRequest, ForwardMembershipChangeResponse, ForwardWriteRequest,
        ForwardWriteResponse, GetLeaderContactRequest, GetLeaderContactResponse,
        GetNodeInfoRequest, GetNodeInfoResponse, InstallSnapshotRequest, InstallSnapshotResponse,
        TakeLeadershipRequest, TakeLeadershipResponse, VoteRequest, VoteResponse,
    };
    use crate::cluster::wire;

    pub(super) const EPOCH: u64 = 0x5EED;

    #[derive(Default)]
    pub(super) struct StampingPeer {
        answers: AtomicU64,
        pub(super) echoes: Mutex<Vec<Option<FollowerStamp>>>,
        pub(super) entries: Mutex<Vec<Vec<u64>>>,
        pub(super) bytes_per_ms: AtomicU64,
        pub(super) is_an_older_build: AtomicBool,
        arriving: ArrivingEntry,
    }

    #[tonic::async_trait]
    impl RaftService for StampingPeer {
        async fn append_entries(
            &self,
            request: Request<AppendEntriesRequest>,
        ) -> Result<Response<AppendEntriesResponse>, Status> {
            let mut request = request.into_inner();
            let piece = request.entry_piece.take();
            let in_piece = piece.as_ref().map_or(0, |p| p.data.len());
            let size = u64::try_from(request.payload.len() + in_piece).expect("size");
            let on_the_way = size.checked_div(self.bytes_per_ms.load(Ordering::SeqCst));
            tokio::time::sleep(std::time::Duration::from_millis(on_the_way.unwrap_or(0))).await;
            let mut rpc: openraft::raft::AppendEntriesRequest<crate::cluster::HearthRaftConfig> =
                wire::decode(&request.payload).expect("decode");
            let entry_bytes_held = if self.is_an_older_build.load(Ordering::SeqCst) {
                None
            } else {
                let piece = piece.map(Into::into);
                self.arriving.take_in(piece, &mut rpc).expect("a piece")
            };
            let indexes = rpc.entries.iter().map(|e| e.log_id.index).collect();
            self.entries.lock().expect("entries lock").push(indexes);
            let echo = request.follower_stamp_echo;
            self.echoes.lock().expect("echoes lock").push(echo);
            let n = self.answers.fetch_add(1, Ordering::SeqCst) + 1;
            let success = openraft::raft::AppendEntriesResponse::<u64>::Success;
            Ok(Response::new(AppendEntriesResponse {
                payload: wire::encode(&success).expect("encode"),
                follower_stamp: Some(FollowerStamp {
                    process_epoch: EPOCH,
                    monotonic_ms: 100 * n,
                }),
                entry_bytes_held,
            }))
        }
        async fn vote(&self, _: Request<VoteRequest>) -> Result<Response<VoteResponse>, Status> {
            Err(Status::unimplemented("vote"))
        }
        async fn install_snapshot(
            &self,
            _: Request<InstallSnapshotRequest>,
        ) -> Result<Response<InstallSnapshotResponse>, Status> {
            Err(Status::unimplemented("install_snapshot"))
        }
        async fn forward_write(
            &self,
            _: Request<ForwardWriteRequest>,
        ) -> Result<Response<ForwardWriteResponse>, Status> {
            Err(Status::unimplemented("forward_write"))
        }
        async fn forward_audited_write(
            &self,
            _: Request<ForwardAuditedWriteRequest>,
        ) -> Result<Response<ForwardAuditedWriteResponse>, Status> {
            Err(Status::unimplemented("forward_audited_write"))
        }
        async fn get_node_info(
            &self,
            _: Request<GetNodeInfoRequest>,
        ) -> Result<Response<GetNodeInfoResponse>, Status> {
            Err(Status::unimplemented("get_node_info"))
        }
        async fn forward_membership_change(
            &self,
            _: Request<ForwardMembershipChangeRequest>,
        ) -> Result<Response<ForwardMembershipChangeResponse>, Status> {
            Err(Status::unimplemented("forward_membership_change"))
        }
        async fn get_leader_contact(
            &self,
            _: Request<GetLeaderContactRequest>,
        ) -> Result<Response<GetLeaderContactResponse>, Status> {
            Err(Status::unimplemented("get_leader_contact"))
        }
        async fn take_leadership(
            &self,
            _: Request<TakeLeadershipRequest>,
        ) -> Result<Response<TakeLeadershipResponse>, Status> {
            Err(Status::unimplemented("take_leadership"))
        }
    }
}

fn serve_stamping_peer() -> (
    Arc<stamping_peer::StampingPeer>,
    HearthNetworkFactory,
    HearthNode,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
) {
    use crate::cluster::peer_identity::test_pki::TestCa;
    use crate::cluster::rpc::raft_service_server::RaftServiceServer;
    use crate::cluster::types::ClusterId;
    use tonic::transport::{Certificate, Server, ServerTlsConfig};

    let ca = TestCa::new();
    let server_leaf = ca.leaf_for_node(2);
    let client_leaf = ca.leaf_for_node(1);
    let peer = Arc::new(stamping_peer::StampingPeer::default());
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = incoming.local_addr().unwrap().to_string();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            &server_leaf.cert_pem,
            &server_leaf.key_pem,
        ))
        .client_ca_root(Certificate::from_pem(ca.pem()));
    let server = Server::builder()
        .tls_config(tls)
        .unwrap()
        .add_service(RaftServiceServer::from_arc(Arc::clone(&peer)))
        .serve_with_incoming(incoming);
    let server = tokio::spawn(server);

    let cluster_id = ClusterId::new(uuid::Uuid::from_u128(0xC1));
    let factory = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(Some(cluster_id)),
        client_leaf.cert_pem.into_bytes(),
        client_leaf.key_pem.into_bytes(),
        ca.pem().into_bytes(),
    );
    (peer, factory, HearthNode { addr }, server)
}

#[tokio::test]
async fn a_peer_client_echoes_the_stamp_of_its_latest_answer() {
    use openraft::network::RaftNetworkFactory;

    let (peer, mut factory, node, server) = serve_stamping_peer();
    let heartbeat = || AppendEntriesRequest {
        vote: openraft::Vote::new_committed(1, 1),
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    let option = || RPCOption::new(Duration::from_secs(5));
    let stamp = |ms| {
        Some(crate::cluster::rpc::FollowerStamp {
            process_epoch: stamping_peer::EPOCH,
            monotonic_ms: ms,
        })
    };

    let mut client = factory.new_client(2, &node).await;
    for _ in 0..3 {
        let answer = client.append_entries(heartbeat(), option()).await.unwrap();
        assert_eq!(answer, AppendEntriesResponse::Success);
    }
    assert_eq!(
        *peer.echoes.lock().unwrap(),
        [None, stamp(100), stamp(200)],
        "each request echoes the stamp of the answer before it, the first none"
    );

    let mut next_leadership = factory.new_client(2, &node).await;
    next_leadership
        .append_entries(heartbeat(), option())
        .await
        .unwrap();
    server.abort();
    assert_eq!(
        peer.echoes.lock().unwrap().last().copied(),
        Some(None),
        "a new client has received no answer, so it echoes none"
    );
}

#[tokio::test]
async fn both_ends_of_a_peer_link_use_the_post_quantum_key_exchange() {
    use crate::cluster::peer_identity::test_pki::{TestCa, TestLeaf};
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
    use rustls::NamedGroup::X25519MLKEM768;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups.retain(|g| g.name() == X25519MLKEM768);
    let provider = Arc::new(provider);
    let chain = |leaf: &TestLeaf| {
        (
            vec![CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).unwrap(),
        )
    };

    let ca = TestCa::new();
    let (certs, key) = chain(&ca.leaf_for_node(2));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let accepted = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(tcp)
            .await
            .map(|_| ())
    });
    let leaf = ca.leaf_for_node(1);
    let creds = TlsCredentials {
        cert: leaf.cert_pem.into_bytes(),
        key: leaf.key_pem.into_bytes(),
        ca: ca.pem().into_bytes(),
        runtime: tokio::runtime::Handle::current(),
    };
    let _ = connect_mtls(&creds, 2, &addr).await;
    assert!(
        matches!(accepted.await, Ok(Ok(()))),
        "a node connects to a peer that takes only the post-quantum key exchange"
    );

    let (_peer, _factory, node, server) = serve_stamping_peer();
    let verifier = super::NodeIdServerVerifier::new(ca.pem().as_bytes(), 2).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(&node.addr).await.unwrap();
    let refused = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap_err()
        .to_string();
    server.abort();
    assert!(
        refused.contains("invalid peer certificate"),
        "the key exchange is agreed, then the certificate of the other CA is refused: {refused}"
    );
}

#[tokio::test]
async fn a_batch_past_a_log_cut_goes_as_a_heartbeat_and_reads_as_unreachable() {
    use openraft::network::RaftNetworkFactory;

    let (peer, factory, node, server) = serve_stamping_peer();
    let faults = PeerFaults::new();
    let mut factory = factory.with_peer_faults(Arc::clone(&faults));
    faults.withhold_after_next_membership(2);
    let option = || RPCOption::new(Duration::from_secs(5));
    let mut client = factory.new_client(2, &node).await;

    let batch = request(vec![entry(1, 8), membership(2), entry(3, 8)]);
    let cut = client.append_entries(batch, option()).await.unwrap();
    assert_eq!(
        cut,
        AppendEntriesResponse::PartialSuccess(Some(membership(2).log_id)),
        "openraft hears the batch went up to the membership entry"
    );
    let withheld = client
        .append_entries(request(vec![entry(3, 8)]), option())
        .await;
    assert!(
        matches!(withheld, Err(RPCError::Unreachable(_))),
        "a batch with every entry withheld reads as unreachable: {withheld:?}"
    );
    server.abort();
    assert_eq!(
        *peer.entries.lock().unwrap(),
        [vec![1, 2], vec![]],
        "the peer got entries 1 and 2, then a heartbeat"
    );
}

fn any_deadline() -> ForwardDeadline {
    ForwardDeadline::after(ReadGate::new(1250).stamp(), Duration::from_secs(5))
}

#[tokio::test]
async fn every_outgoing_rpc_carries_the_identity_metadata() {
    use crate::cluster::peer_identity::test_pki::TestCa;
    use crate::cluster::types::ClusterId;
    use openraft::network::RaftNetworkFactory;

    let ca = TestCa::new();
    let client_leaf = ca.leaf_for_node(1);
    let peer = Arc::new(recording_peer::RecordingPeer::default());
    let (addr, server) = serve_test_peer(&ca, 2, Arc::clone(&peer));

    let cluster_id = ClusterId::new(uuid::Uuid::from_u128(0xC1));
    let mut factory = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(Some(cluster_id)),
        client_leaf.cert_pem.into_bytes(),
        client_leaf.key_pem.into_bytes(),
        ca.pem().into_bytes(),
    );
    let node = HearthNode { addr: addr.clone() };
    let mut client = factory.new_client(2, &node).await;
    let option = || RPCOption::new(Duration::from_secs(5));
    let vote = openraft::Vote::new(1, 1);
    let aer = AppendEntriesRequest {
        vote,
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    let _ = client.append_entries(aer, option()).await;
    let _ = client.vote(VoteRequest::new(vote, None), option()).await;
    let isr = InstallSnapshotRequest {
        vote,
        meta: openraft::SnapshotMeta::default(),
        offset: 0,
        data: vec![],
        done: true,
    };
    let _ = client.install_snapshot(isr, option()).await;
    let (forwarder, wait) = (factory.leader_forwarder(), Duration::from_secs(5));
    for call in [ForwardedCall::Write, ForwardedCall::AuditedWrite] {
        let sent = forwarder.forward(call, 2, &addr, vec![], any_deadline(), wait);
        let _ = sent.await;
    }
    let node_info = factory
        .node_info_client()
        .get(2, &addr, Duration::from_secs(5))
        .await;
    assert!(
        matches!(node_info, Err(NodeInfoFailure::NoAnswer(_))),
        "a peer that fails the call gives no answer: {node_info:?}"
    );
    let members = factory
        .members_forwarder()
        .forward(2, &addr, vec![], None, Duration::from_secs(5))
        .await;
    assert!(
        matches!(members, Err(ForwardFailure::Unknown(_))),
        "a peer that fails a delivered call leaves its outcome unknown: {members:?}"
    );
    let peers = factory.node_info_client();
    let contact = peers.has_leader(2, &addr, wait).await;
    let handed_over = peers.take_leadership(2, &addr, wait).await;
    assert!(
        matches!(contact, Err(NodeInfoFailure::NoAnswer(_)))
            && matches!(handed_over, Err(NodeInfoFailure::NoAnswer(_))),
        "a peer that fails the call gives no answer: {contact:?}, {handed_over:?}"
    );
    server.abort();

    let expected = Ok(PeerClaim {
        cluster_id: Some(cluster_id),
        source: 1,
        target: 2,
        store: None,
        target_votes: false,
    });
    let seen = peer.seen.lock().unwrap().clone();
    let rpcs: Vec<_> = seen.iter().map(|(rpc, _)| *rpc).collect();
    assert_eq!(
        rpcs,
        [
            "append_entries",
            "vote",
            "install_snapshot",
            "forward_write",
            "forward_audited_write",
            "get_node_info",
            "forward_membership_change",
            "get_leader_contact",
            "take_leadership"
        ],
        "every RPC reached the peer"
    );
    for (rpc, claim) in seen {
        assert_eq!(claim, expected, "{rpc}");
    }
}

fn serve_test_peer<S>(
    ca: &crate::cluster::peer_identity::test_pki::TestCa,
    node: u64,
    service: Arc<S>,
) -> (
    String,
    tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
)
where
    S: crate::cluster::rpc::raft_service_server::RaftService,
{
    use crate::cluster::rpc::raft_service_server::RaftServiceServer;
    use tonic::transport::{Certificate, Server, ServerTlsConfig};

    let leaf = ca.leaf_for_node(node);
    let incoming =
        tonic::transport::server::TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = incoming.local_addr().unwrap().to_string();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(&leaf.cert_pem, &leaf.key_pem))
        .client_ca_root(Certificate::from_pem(ca.pem()));
    let server = Server::builder()
        .tls_config(tls)
        .unwrap()
        .add_service(RaftServiceServer::from_arc(service))
        .serve_with_incoming(incoming);
    (addr, tokio::spawn(server))
}

#[tokio::test]
async fn a_peer_that_answers_an_append_entries_has_acknowledged_its_vote() {
    use crate::cluster::peer_identity::test_pki::TestCa;
    use crate::cluster::types::ClusterId;
    use openraft::network::RaftNetworkFactory;

    let ca = TestCa::new();
    let answering = Arc::new(stamping_peer::StampingPeer::default());
    let refusing = Arc::new(recording_peer::RecordingPeer::default());
    let (answering_addr, answering_server) = serve_test_peer(&ca, 2, answering);
    let (refusing_addr, refusing_server) = serve_test_peer(&ca, 3, refusing);
    let client_leaf = ca.leaf_for_node(1);
    let mut factory = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(Some(ClusterId::new(uuid::Uuid::from_u128(0xC1)))),
        client_leaf.cert_pem.into_bytes(),
        client_leaf.key_pem.into_bytes(),
        ca.pem().into_bytes(),
    );
    let vote = openraft::Vote::new_committed(1, 1);
    let heartbeat = || AppendEntriesRequest {
        vote,
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    let option = || RPCOption::new(Duration::from_secs(5));

    let before = std::time::Instant::now();
    let mut to_2 = factory
        .new_client(
            2,
            &HearthNode {
                addr: answering_addr,
            },
        )
        .await;
    to_2.append_entries(heartbeat(), option()).await.unwrap();
    let mut to_3 = factory
        .new_client(
            3,
            &HearthNode {
                addr: refusing_addr,
            },
        )
        .await;
    assert!(to_3.append_entries(heartbeat(), option()).await.is_err());
    let after = std::time::Instant::now();
    answering_server.abort();
    refusing_server.abort();

    let acks = factory.peer_acks();
    assert_eq!(
        acks.acknowledged_since(&vote, before),
        BTreeSet::from([2]),
        "only the peer that answered acknowledged the vote"
    );
    assert_eq!(
        acks.acknowledged_since(&openraft::Vote::new_committed(2, 1), before),
        BTreeSet::new(),
        "an acknowledgement counts for the vote its request carried only"
    );
    assert_eq!(
        acks.acknowledged_since(&vote, after),
        BTreeSet::new(),
        "an acknowledgement is dated when its request was sent"
    );
}

#[test]
fn every_append_entries_answer_but_a_higher_vote_acknowledges_the_leader() {
    assert!(acknowledges(&AppendEntriesResponse::Success));
    assert!(acknowledges(&AppendEntriesResponse::PartialSuccess(None)));
    assert!(acknowledges(&AppendEntriesResponse::Conflict));
    assert!(!acknowledges(&AppendEntriesResponse::HigherVote(
        openraft::Vote::new(5, 2)
    )));
}

#[tokio::test]
async fn a_peer_isolated_during_an_rpc_delay_gets_nothing() {
    let faults = PeerFaults::new();
    faults.delay(2, Duration::from_millis(100));
    let gated = tokio::spawn({
        let faults = Arc::clone(&faults);
        async move { faults.gate(2).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    faults.isolate(2);
    let outcome = gated.await.expect("the gate task ran");
    assert!(
        matches!(outcome, Err(TransportError::InjectedPartition(2))),
        "an RPC still delayed when its peer is isolated is dropped: {outcome:?}"
    );
    faults.heal(2);
    let healed = faults.gate(2).await;
    assert!(
        matches!(healed, Ok(())),
        "a healed, slow peer is reached: {healed:?}"
    );
}

fn indexes(entries: &[openraft::Entry<HearthRaftConfig>]) -> Vec<u64> {
    entries.iter().map(|e| e.log_id.index).collect()
}

#[test]
fn a_cut_after_the_next_membership_entry_withholds_only_the_entries_after_it() {
    let faults = PeerFaults::new();
    faults.withhold_after_next_membership(2);

    let mut before = vec![entry(1, 8), entry(2, 8)];
    assert!(!faults.withhold(2, &mut before));
    assert_eq!(indexes(&before), [1, 2], "no membership entry sent yet");

    let mut batch = vec![entry(3, 8), membership(4), entry(5, 8), membership(6)];
    assert!(faults.withhold(2, &mut batch));
    assert_eq!(
        indexes(&batch),
        [3, 4],
        "the batch ends at the membership entry"
    );

    let mut resent = vec![membership(4), entry(5, 8)];
    assert!(faults.withhold(2, &mut resent));
    assert_eq!(
        indexes(&resent),
        [4],
        "a batch sent again is cut at the same entry"
    );

    let mut after = vec![entry(5, 8)];
    assert!(faults.withhold(2, &mut after));
    assert!(after.is_empty(), "every later entry is withheld");

    let mut heartbeat = Vec::new();
    assert!(!faults.withhold(2, &mut heartbeat), "a heartbeat goes");

    let mut other_peer = vec![entry(5, 8)];
    assert!(!faults.withhold(3, &mut other_peer));
    assert_eq!(indexes(&other_peer), [5], "another peer gets everything");

    faults.heal_all();
    let mut healed = vec![entry(5, 8), membership(6)];
    assert!(!faults.withhold(2, &mut healed));
    assert_eq!(indexes(&healed), [5, 6], "heal_all ends the cut");
}

#[test]
fn a_cut_at_the_next_membership_entry_withholds_it_and_every_entry_after_it() {
    let faults = PeerFaults::new();
    faults.withhold_from_next_membership(2);

    let mut batch = vec![entry(1, 8), membership(2), entry(3, 8)];
    assert!(faults.withhold(2, &mut batch));
    assert_eq!(
        indexes(&batch),
        [1],
        "the batch ends before the membership entry"
    );

    let mut resent = vec![membership(2)];
    assert!(faults.withhold(2, &mut resent));
    assert!(resent.is_empty(), "the membership entry is withheld");
}

#[test]
fn a_peer_ack_record_keeps_the_latest_ack_of_the_newest_vote() {
    let acks = PeerAcks::default();
    let older = openraft::Vote::new_committed(1, 1);
    let newer = openraft::Vote::new_committed(2, 1);
    let t0 = std::time::Instant::now();
    let t1 = t0 + Duration::from_millis(10);
    let t2 = t0 + Duration::from_millis(20);

    acks.record(2, older, t1);
    acks.record(2, older, t0);
    assert_eq!(acks.acknowledged_since(&older, t1), BTreeSet::from([2]));
    acks.record(2, newer, t0);
    acks.record(2, older, t2);
    assert_eq!(acks.acknowledged_since(&newer, t0), BTreeSet::from([2]));
    assert_eq!(acks.acknowledged_since(&older, t0), BTreeSet::new());
}

#[test]
fn latest_reports_each_peers_latest_ack_of_one_vote() {
    let acks = PeerAcks::default();
    let older = openraft::Vote::new_committed(1, 1);
    let newer = openraft::Vote::new_committed(2, 1);
    let t0 = std::time::Instant::now();
    let t1 = t0 + Duration::from_millis(10);

    acks.record(2, newer, t0);
    acks.record(2, newer, t1);
    acks.record(3, older, t1);
    assert_eq!(acks.latest(&newer), BTreeMap::from([(2, t1)]));
    assert_eq!(acks.latest(&older), BTreeMap::from([(3, t1)]));
}

#[test]
fn an_older_peer_refusing_an_unknown_command_is_recognised() {
    let refused = tonic::Status::internal(
        "unknown variant `IncrementU64`, expected one of `Put`, `Delete`, `Batch`, \
             `WriteBatch`, `PutIfAbsent` at line 1 column 312",
    );
    assert!(is_unknown_command_refusal(&refused));
    assert!(!is_unknown_command_refusal(&tonic::Status::internal(
        "Raft not initialised"
    )));
    assert!(!is_unknown_command_refusal(&tonic::Status::unavailable(
        "unknown variant"
    )));
}

fn entry(index: u64, value_len: usize) -> openraft::Entry<HearthRaftConfig> {
    openraft::Entry {
        log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), index),
        payload: openraft::EntryPayload::Normal(crate::cluster::RaftCommand::Put {
            leader_timestamp: 1,
            realm: crate::core::RealmId::new(uuid::Uuid::nil()),
            key: b"k".to_vec(),
            value: vec![7; value_len],
        }),
    }
}

fn membership(index: u64) -> openraft::Entry<HearthRaftConfig> {
    openraft::Entry {
        log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), index),
        payload: openraft::EntryPayload::Membership(openraft::Membership::new(
            vec![BTreeSet::from([1, 2, 3])],
            (),
        )),
    }
}

fn request(
    entries: Vec<openraft::Entry<HearthRaftConfig>>,
) -> AppendEntriesRequest<HearthRaftConfig> {
    AppendEntriesRequest {
        vote: openraft::Vote::new_committed(1, 1),
        prev_log_id: None,
        entries,
        leader_commit: None,
    }
}

#[test]
fn an_oversized_append_batch_is_cut_to_the_budget() {
    let size = 700 * 1024;
    let mut rpc = request((1..=10).map(|i| entry(i, size)).collect());
    let last = fit_append_batch(&mut rpc, APPEND_BATCH_BYTES).unwrap();
    let kept = rpc.entries.len();
    assert!((1..10).contains(&kept), "kept {kept} of 10");
    assert_eq!(last.map(|l| l.index), Some(kept as u64));
    assert!(wire::encode(&rpc).unwrap().len() <= APPEND_BATCH_BYTES);
    let mut one_more = request((1..=kept as u64 + 1).map(|i| entry(i, size)).collect());
    assert!(wire::encode(&one_more.entries).unwrap().len() > APPEND_BATCH_BYTES);
    assert!(fit_append_batch(&mut one_more, APPEND_BATCH_BYTES)
        .unwrap()
        .is_some());
}

#[test]
fn a_fitting_batch_is_untouched_and_a_huge_entry_travels_alone() {
    let mut small = request((1..=3).map(|i| entry(i, 1024)).collect());
    assert_eq!(
        fit_append_batch(&mut small, APPEND_BATCH_BYTES).unwrap(),
        None
    );
    assert_eq!(small.entries.len(), 3);

    let mut huge = request(vec![entry(1, 3 * 1024 * 1024), entry(2, 10)]);
    let last = fit_append_batch(&mut huge, APPEND_BATCH_BYTES).unwrap();
    assert_eq!(huge.entries.len(), 1);
    assert_eq!(last.map(|l| l.index), Some(1));
    assert!(encode_bounded(&huge).unwrap().len() <= MAX_PEER_MESSAGE_BYTES);
}

#[tokio::test]
async fn a_follower_far_behind_a_slow_link_catches_up() {
    use openraft::network::RaftNetworkFactory;
    const LAST: u64 = 24;
    let in_time = Duration::from_millis(crate::cluster::ClusterConfig::RAFT_HEARTBEAT_INTERVAL_MS);

    let (peer, mut factory, node, server) = serve_stamping_peer();
    peer.bytes_per_ms
        .store(2_000, std::sync::atomic::Ordering::SeqCst);
    let mut client = factory.new_client(2, &node).await;
    let mut next = 1;
    let mut dropped_after = Vec::new();
    for attempt in 0..40 {
        if next > LAST {
            break;
        }
        let rpc = request((next..=LAST).map(|i| entry(i, 100 * 1024)).collect());
        let sending = client.append_entries(rpc, RPCOption::new(in_time));
        match tokio::time::timeout(in_time, sending).await {
            Ok(Ok(AppendEntriesResponse::PartialSuccess(Some(last)))) => next = last.index + 1,
            Ok(Ok(AppendEntriesResponse::Success)) => next = LAST + 1,
            Ok(Ok(AppendEntriesResponse::PartialSuccess(None))) => {}
            Ok(other) => panic!("the peer answers every request: {other:?}"),
            Err(_) => dropped_after.push(attempt),
        }
    }
    server.abort();

    assert_eq!(next, LAST + 1, "sends dropped: {dropped_after:?}");
    assert!(dropped_after.len() <= 2, "dropped: {dropped_after:?}");
    let sizes: Vec<usize> = peer.entries.lock().unwrap().iter().map(Vec::len).collect();
    assert!(
        sizes.windows(2).any(|sends| sends[1] > sends[0]),
        "a send grows again after an answer: {sizes:?}"
    );
}

#[tokio::test]
async fn an_entry_too_large_for_one_heartbeat_crosses_a_slow_link() {
    use openraft::network::RaftNetworkFactory;
    let in_time = Duration::from_millis(crate::cluster::ClusterConfig::RAFT_HEARTBEAT_INTERVAL_MS);
    let largest = || request(vec![entry(1, 4 * 1024 * 1024 - 1024), entry(2, 10)]);

    let (peer, mut factory, node, server) = serve_stamping_peer();
    peer.bytes_per_ms
        .store(2_000, std::sync::atomic::Ordering::SeqCst);
    let mut client = factory.new_client(2, &node).await;
    let mut answers = Vec::new();
    for _ in 0..60 {
        let sending = client.append_entries(largest(), RPCOption::new(in_time));
        let answer = tokio::time::timeout(in_time, sending).await;
        answers.push(answer.map(|answered| answered.expect("the peer answers")));
        if peer
            .entries
            .lock()
            .unwrap()
            .last()
            .is_some_and(|e| !e.is_empty())
        {
            break;
        }
    }
    server.abort();

    assert_eq!(peer.entries.lock().unwrap().last(), Some(&vec![1]));
    let last = answers.pop().unwrap().expect("in time");
    assert_eq!(
        last,
        AppendEntriesResponse::PartialSuccess(Some(entry(1, 0).log_id))
    );
    let in_a_row = answers.split(Result::is_ok).map(<[_]>::len).max();
    assert!(
        in_a_row <= Some(3),
        "the peer hears from the leader during the transfer: {answers:?}"
    );
}

#[tokio::test]
async fn a_peer_hears_from_the_leader_all_the_time_that_a_large_entry_is_on_the_way() {
    use openraft::network::RaftNetworkFactory;
    let in_time = Duration::from_millis(crate::cluster::ClusterConfig::RAFT_HEARTBEAT_INTERVAL_MS);
    let (peer, mut factory, node, server) = serve_stamping_peer();
    peer.bytes_per_ms
        .store(600, std::sync::atomic::Ordering::SeqCst);
    let mut client = factory.new_client(2, &node).await;
    let (mut sends, mut lost) = (0, 0);
    let arrived = || peer.entries.lock().unwrap().iter().any(|e| !e.is_empty());
    while !arrived() {
        let large = request(vec![entry(1, 9 << 18)]);
        let sending = client.append_entries(large, RPCOption::new(in_time));
        let answer = tokio::time::timeout(in_time, sending).await;
        sends += 1;
        lost += u32::from(answer.is_err());
        assert!(sends < 60, "the entry does not arrive");
    }
    server.abort();
    assert!(
        lost <= 2,
        "{lost} of {sends} sends were too large for the link"
    );
}

#[tokio::test]
async fn a_peer_that_does_not_take_pieces_gets_a_large_entry_whole() {
    use openraft::network::RaftNetworkFactory;
    let largest = || request(vec![entry(1, 3 * 1024 * 1024)]);
    let option = || RPCOption::new(Duration::from_secs(30));

    let (peer, mut factory, node, server) = serve_stamping_peer();
    peer.is_an_older_build
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut client = factory.new_client(2, &node).await;
    let asked = client.append_entries(largest(), option()).await.unwrap();
    assert_eq!(asked, AppendEntriesResponse::PartialSuccess(None));
    let sent = client.append_entries(largest(), option()).await.unwrap();
    server.abort();

    assert_eq!(sent, AppendEntriesResponse::Success);
    assert_eq!(*peer.entries.lock().unwrap(), [vec![], vec![1]]);
}

#[tokio::test]
async fn a_lost_send_shrinks_only_the_batch_of_its_peer_until_the_link_is_quick_again() {
    use openraft::network::RaftNetworkFactory;
    let backlog = || request((1..=24).map(|i| entry(i, 100 * 1024)).collect());
    let option = || RPCOption::new(Duration::from_secs(30));

    let (peer, mut factory, node, server) = serve_stamping_peer();
    let pace = |bytes_per_ms| {
        peer.bytes_per_ms
            .store(bytes_per_ms, std::sync::atomic::Ordering::SeqCst);
    };
    let mut slow = factory.new_client(2, &node).await;
    let mut other = factory.new_client(2, &node).await;
    pace(1);
    for _ in 0..7 {
        let lost = tokio::time::timeout(
            Duration::from_millis(500),
            slow.append_entries(backlog(), option()),
        );
        assert!(lost.await.is_err(), "the peer does not answer in time");
    }
    pace(0);

    let (first_piece, last_piece) = (
        slow.append_entries(backlog(), option()).await.unwrap(),
        slow.append_entries(backlog(), option()).await.unwrap(),
    );
    assert_eq!(first_piece, AppendEntriesResponse::PartialSuccess(None));
    let first = AppendEntriesResponse::PartialSuccess(Some(entry(1, 0).log_id));
    assert_eq!(last_piece, first, "an entry above the limit goes in pieces");
    other.append_entries(backlog(), option()).await.unwrap();
    for i in 1..=40 {
        let small = request(vec![entry(i, 10)]);
        slow.append_entries(small, option()).await.unwrap();
    }
    slow.append_entries(backlog(), option()).await.unwrap();
    server.abort();

    let sizes: Vec<usize> = peer.entries.lock().unwrap().iter().map(Vec::len).collect();
    let full = 20;
    assert_eq!(sizes[..2], [0, 1], "the last piece brings the entry");
    assert_eq!(sizes[2], full, "the other peer still gets a full batch");
    assert_eq!(sizes.last(), Some(&full), "the limit is back after answers");
}

#[tokio::test]
async fn a_removed_answer_to_get_node_info_tells_the_removal() {
    let removal = Arc::new(Removal::new(false));
    let client = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(None),
        b"cert".to_vec(),
        b"key".to_vec(),
        b"ca".to_vec(),
    )
    .with_removal(Arc::clone(&removal))
    .node_info_client();

    let other = client.failure(2, &PeerRefusal::NotAMember.to_status());
    assert!(
        matches!(other, NodeInfoFailure::Refused(PeerRefusal::NotAMember)),
        "{other:?}"
    );
    assert_eq!(
        removal.told_by(),
        BTreeSet::new(),
        "a NOT_A_MEMBER answer tells nothing"
    );

    let removed = client.failure(2, &PeerRefusal::Removed.to_status());
    assert!(
        matches!(removed, NodeInfoFailure::Refused(PeerRefusal::Removed)),
        "{removed:?}"
    );
    assert_eq!(removal.told_by(), BTreeSet::from([2]));
}

async fn silent_after_the_handshake(
    upstream: String,
) -> (String, Arc<std::sync::atomic::AtomicBool>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cut = Arc::clone(&silent);
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let far = tokio::net::TcpStream::connect(&upstream).await.unwrap();
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            for (mut from, mut to) in [(near_read, far_write), (far_read, near_write)] {
                let cut = Arc::clone(&cut);
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 8192];
                    while let Ok(n @ 1..) = from.read(&mut buffer).await {
                        if !cut.load(std::sync::atomic::Ordering::Acquire)
                            && to.write_all(&buffer[..n]).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        }
    });
    (addr, silent)
}

#[tokio::test]
async fn the_last_part_of_a_snapshot_ends_soon_when_the_connection_dies_silently() {
    use openraft::network::RaftNetworkFactory;

    let (_peer, mut factory, node, server) = serve_stamping_peer();
    let (addr, silent) = silent_after_the_handshake(node.addr).await;
    let mut client = factory.new_client(2, &HearthNode { addr }).await;
    let option = || RPCOption::new(Duration::from_secs(5));
    let heartbeat = AppendEntriesRequest {
        vote: openraft::Vote::new_committed(1, 1),
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    client.append_entries(heartbeat, option()).await.unwrap();

    silent.store(true, std::sync::atomic::Ordering::Release);
    let last_part = InstallSnapshotRequest {
        vote: openraft::Vote::new_committed(1, 1),
        meta: openraft::SnapshotMeta::default(),
        offset: 0,
        data: vec![0; 16],
        done: true,
    };
    let sent = tokio::time::timeout(
        Duration::from_secs(30),
        client.install_snapshot(last_part, option()),
    )
    .await;
    server.abort();
    assert!(
        matches!(sent, Ok(Err(_))),
        "the call was still waiting on a dead connection after 30 s"
    );
}

#[tokio::test]
async fn an_rpc_tells_its_target_whether_that_node_votes() {
    let factory =
        HearthNetworkFactory::new(1, ClusterIdentity::in_memory(None), vec![], vec![], vec![]);
    let says = |target| {
        let request = factory.local.request(target, ());
        PeerClaim::read(request.metadata()).unwrap().target_votes
    };
    assert!(!says(2), "no membership is known yet");

    let node = HearthNode {
        addr: "127.0.0.1:8421".to_string(),
    };
    let nodes = BTreeMap::from([(1, node.clone()), (2, node.clone()), (3, node)]);
    let members = openraft::Membership::new(vec![BTreeSet::from([1, 2])], nodes);
    let mut metrics = RaftMetrics::new_initial(1);
    metrics.membership_config = Arc::new(openraft::StoredMembership::new(None, members));
    let (_raft, seen) = watch::channel(metrics);
    assert!(factory.seen_members().set(seen).is_ok());
    assert_eq!([1, 2, 3, 4].map(says), [true, true, false, false]);
}

#[tokio::test]
async fn factory_creates_peer_with_correct_addr() {
    let mut factory = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(None),
        b"cert".to_vec(),
        b"key".to_vec(),
        b"ca".to_vec(),
    );
    let node = HearthNode {
        addr: "127.0.0.1:8421".to_string(),
    };
    let peer = factory.new_client(2, &node).await;
    assert_eq!(peer.addr, "127.0.0.1:8421");
    assert_eq!(peer.target, 2);
}

#[tokio::test]
async fn append_entries_reports_a_peer_that_cannot_be_connected_as_unreachable() {
    let mut factory = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(None),
        b"bad".to_vec(),
        b"bad".to_vec(),
        b"bad".to_vec(),
    );
    let node = HearthNode {
        addr: "127.0.0.1:19999".to_string(),
    };
    let mut peer = factory.new_client(99, &node).await;

    let dummy = AppendEntriesRequest::<HearthRaftConfig> {
        vote: openraft::Vote::new(0, 1),
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    let result = peer
        .append_entries(dummy, RPCOption::new(std::time::Duration::from_millis(100)))
        .await;

    assert!(
        result.is_err(),
        "expected error on unreachable peer, got Ok"
    );
    let e = result.unwrap_err();
    assert!(
        matches!(e, RPCError::Unreachable(_)),
        "expected RPCError::Unreachable, got {e:?}"
    );
}

#[tokio::test]
async fn vote_returns_network_error_on_connection_failure() {
    let mut factory = HearthNetworkFactory::new(
        1,
        ClusterIdentity::in_memory(None),
        b"bad".to_vec(),
        b"bad".to_vec(),
        b"bad".to_vec(),
    );
    let node = HearthNode {
        addr: "127.0.0.1:19999".to_string(),
    };
    let mut peer = factory.new_client(99, &node).await;

    let dummy = VoteRequest::<u64> {
        vote: openraft::Vote::new(0, 1),
        last_log_id: Some(LogId::new(openraft::CommittedLeaderId::new(0, 1), 0)),
    };
    let result = peer
        .vote(dummy, RPCOption::new(std::time::Duration::from_millis(100)))
        .await;

    let e = result.expect_err("expected error on unreachable peer, got Ok");
    assert!(
        matches!(e, RPCError::Network(_)),
        "expected RPCError::Network on connection failure, got {e:?}"
    );
}

#[tokio::test]
async fn a_peer_that_cannot_be_reached_is_tried_again_after_a_pause() {
    use openraft::network::RaftNetworkFactory;

    let (_peer, mut factory, node, server) = serve_stamping_peer();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    let mut client = factory.new_client(2, &node).await;

    let refused = client
        .append_entries(request(Vec::new()), RPCOption::new(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(refused, Err(RPCError::Unreachable(_))),
        "openraft pauses only after this kind of error: {refused:?}"
    );
    let snapshot = client
        .install_snapshot(
            openraft::raft::InstallSnapshotRequest {
                vote: openraft::Vote::new_committed(1, 1),
                meta: openraft::SnapshotMeta::default(),
                offset: 0,
                data: Vec::new(),
                done: false,
            },
            RPCOption::new(Duration::from_secs(5)),
        )
        .await;
    assert!(
        matches!(snapshot, Err(RPCError::Unreachable(_))),
        "a snapshot must not be offered again without a pause: {snapshot:?}"
    );

    let mut pauses = client.backoff();
    let pauses: Vec<_> = std::iter::from_fn(|| pauses.next())
        .take(6)
        .map(|pause| pause.as_millis())
        .collect();
    assert_eq!(pauses, [50, 100, 200, 500, 500, 500]);
}
