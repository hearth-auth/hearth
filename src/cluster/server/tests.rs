use super::*;
use crate::cluster::log_store::{ClusterIdentity, HearthLogStore};
use crate::cluster::peer_identity::test_pki::TestCa;
use crate::storage::SealedFiles;
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex;

const A: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xA));
const B: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xB));
const GARBAGE: &[u8] = b"garbage";
const REJECTED: &[u8] = b"rejected";
const STAMP: FollowerStamp = FollowerStamp {
    process_epoch: 0xE,
    monotonic_ms: 4_200,
};

struct FakeDispatch {
    identity: Arc<ClusterIdentity>,
    pristine: bool,
    served: AtomicUsize,
    persisted_when_served: Mutex<Vec<Option<ClusterId>>>,
    standing_looked_up: Mutex<Vec<Instant>>,
    arrivals: Mutex<Vec<Instant>>,
    asked_to_lead: Mutex<Vec<u64>>,
    echoes: Mutex<Vec<Option<FollowerStamp>>>,
    expected_after: Mutex<Vec<usize>>,
    hold: Option<AdoptionHold>,
}

struct AdoptionHold {
    reached: tokio::sync::watch::Sender<bool>,
    release: tokio::sync::watch::Receiver<bool>,
}

impl FakeDispatch {
    fn new(identity: Arc<ClusterIdentity>, pristine: bool) -> Arc<Self> {
        Self::with_hold(identity, pristine, None)
    }

    fn with_hold(
        identity: Arc<ClusterIdentity>,
        pristine: bool,
        hold: Option<AdoptionHold>,
    ) -> Arc<Self> {
        Arc::new(Self {
            identity,
            pristine,
            served: AtomicUsize::new(0),
            persisted_when_served: Mutex::new(Vec::new()),
            standing_looked_up: Mutex::new(Vec::new()),
            arrivals: Mutex::new(Vec::new()),
            asked_to_lead: Mutex::new(Vec::new()),
            echoes: Mutex::new(Vec::new()),
            expected_after: Mutex::new(Vec::new()),
            hold,
        })
    }

    fn serve(&self) -> Result<Vec<u8>, String> {
        self.served.fetch_add(1, Ordering::SeqCst);
        let persisted = self.identity.persisted().map_err(|e| e.to_string())?;
        self.persisted_when_served.lock().unwrap().push(persisted);
        Ok(b"ok".to_vec())
    }

    fn serve_leader_rpc(&self, payload: &[u8]) -> Result<LeaderRpcAnswer, String> {
        if payload == GARBAGE {
            return Err("undecodable".to_string());
        }
        Ok(LeaderRpcAnswer {
            payload: self.serve()?,
            accepted: payload != REJECTED,
            follower_stamp: None,
            entry_bytes_held: None,
        })
    }
}

impl IncomingRpcDispatch for FakeDispatch {
    fn cluster_id(&self) -> Option<ClusterId> {
        self.identity.get()
    }

    fn peer_standing(&self, node: u64) -> PeerStanding {
        self.standing_looked_up.lock().unwrap().push(Instant::now());
        match node {
            _ if self.pristine => PeerStanding::Pristine,
            1 | 2 => PeerStanding::Member,
            3 => PeerStanding::Retired,
            _ => PeerStanding::NotAMember,
        }
    }

    fn expect_cluster_id(&self) {
        let served = self.served.load(Ordering::SeqCst);
        self.expected_after.lock().unwrap().push(served);
        self.identity.expect();
    }

    fn unshared_data(&self) -> Option<StoreDigest> {
        self.identity.unshared_data()
    }

    fn first_start(&self) -> FirstStart {
        FirstStart::Over
    }

    fn lost_its_store(&self, peer: u64) {
        panic!("a refusal of node {peer} for another reason ends this node");
    }

    async fn adopt_cluster_id(
        &self,
        id: ClusterId,
        formed_from: Option<StoreDigest>,
    ) -> Result<ClusterId, String> {
        if let Some(hold) = &self.hold {
            hold.reached.send_replace(true);
            let mut release = hold.release.clone();
            release
                .wait_for(|released| *released)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.identity
            .adopt(id, formed_from)
            .await
            .map_err(|e| e.to_string())
    }

    async fn append_entries(
        &self,
        payload: &[u8],
        _: Option<u64>,
        echo: Option<FollowerStamp>,
        _: Option<FollowerStamp>,
        arrived: Instant,
        _: Option<EntryPiece>,
    ) -> Result<LeaderRpcAnswer, String> {
        self.arrivals.lock().unwrap().push(arrived);
        self.echoes.lock().unwrap().push(echo);
        let answer = self.serve_leader_rpc(payload)?;
        Ok(LeaderRpcAnswer {
            follower_stamp: Some(STAMP),
            ..answer
        })
    }

    async fn vote(&self, _: &[u8]) -> Result<Vec<u8>, String> {
        self.serve()
    }

    async fn install_snapshot(&self, payload: &[u8]) -> Result<LeaderRpcAnswer, String> {
        self.serve_leader_rpc(payload)
    }

    async fn forward_write(&self, _: &[u8], _: Option<ForwardDeadline>) -> Result<Vec<u8>, String> {
        self.serve()
    }

    async fn forward_audited_write(
        &self,
        _: &[u8],
        _: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        self.serve()
    }

    fn has_leader(&self) -> bool {
        true
    }

    async fn take_leadership(&self, leader: u64) -> Result<(), String> {
        self.asked_to_lead.lock().unwrap().push(leader);
        Ok(())
    }

    async fn node_info(&self) -> Result<NodeInfo, String> {
        self.serve()?;
        Ok(NodeInfo {
            node_id: 2,
            cluster_id: self.identity.get(),
            build_version: crate::cluster::BUILD_VERSION.to_string(),
            signing_key: crate::cluster::SigningKeyCheck::Unwrapped,
            store_digest: None,
            holds_raft_log: None,
            settings: None,
        })
    }

    async fn forward_membership_change(
        &self,
        _: &[u8],
        _: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        self.serve()
    }
}

fn metadata(cluster_id: Option<ClusterId>, source: u64, target: u64) -> MetadataMap {
    let mut md = MetadataMap::new();
    PeerClaim {
        cluster_id,
        source,
        target,
        store: None,
        target_votes: false,
    }
    .stamp(&mut md);
    md
}

fn cert_of(ca: &TestCa, node: u64) -> Vec<CertificateDer<'static>> {
    vec![CertificateDer::from(ca.leaf_for_node(node).der)]
}

fn aer() -> AppendEntriesRequest {
    AppendEntriesRequest {
        payload: b"entries".to_vec(),
        leader_quorum_ack_age_ms: Some(1),
        follower_stamp_echo: None,
        leader_stamp: None,
        entry_piece: None,
    }
}

async fn send(
    handler: &RaftRpcHandler<FakeDispatch>,
    ca: &TestCa,
    claim: (Option<ClusterId>, u64, u64),
    cert_node: u64,
) -> Result<AppendEntriesResponse, Status> {
    let certs = cert_of(ca, cert_node);
    handler
        .serve_append_entries(&metadata(claim.0, claim.1, claim.2), Some(&certs), aer())
        .await
}

fn refusal(result: Result<AppendEntriesResponse, Status>) -> PeerRefusal {
    let status = result.expect_err("the RPC was served");
    PeerRefusal::from_status(&status).expect("a peer refusal")
}

#[tokio::test]
async fn each_wrong_identity_is_refused_with_its_own_code() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));

    let wrong_target = send(&handler, &ca, (Some(A), 1, 3), 1).await;
    assert_eq!(refusal(wrong_target), PeerRefusal::WrongNode);
    let wrong_cluster = send(&handler, &ca, (Some(B), 1, 2), 1).await;
    assert_eq!(refusal(wrong_cluster), PeerRefusal::WrongCluster);
    let non_member = handler
        .serve_forward_write(
            &metadata(Some(A), 7, 2),
            Some(&cert_of(&ca, 7)),
            ForwardWriteRequest::default(),
        )
        .await
        .expect_err("a non-member's forwarded write was served");
    assert_eq!(
        PeerRefusal::from_status(&non_member),
        Some(PeerRefusal::NotAMember)
    );
    let retired = send(&handler, &ca, (Some(A), 3, 2), 3).await;
    assert_eq!(refusal(retired), PeerRefusal::Removed);
    let wrong_cert = send(&handler, &ca, (Some(A), 1, 2), 5).await;
    assert_eq!(refusal(wrong_cert), PeerRefusal::CertificateMismatch);
    let no_cert = handler
        .serve_append_entries(&metadata(Some(A), 1, 2), None, aer())
        .await;
    assert_eq!(refusal(no_cert), PeerRefusal::CertificateMismatch);
    let no_claim = handler
        .serve_append_entries(&MetadataMap::new(), Some(&cert_of(&ca, 1)), aer())
        .await;
    assert_eq!(refusal(no_claim), PeerRefusal::MissingIdentity);
    assert_eq!(
        dispatch.served.load(Ordering::SeqCst),
        0,
        "a refused RPC was dispatched"
    );

    let served = send(&handler, &ca, (Some(A), 1, 2), 1)
        .await
        .expect("served");
    assert_eq!(served.payload, b"ok");
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn every_rpc_kind_is_checked() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let md = metadata(Some(A), 1, 3);
    let certs = cert_of(&ca, 1);
    let vote = handler
        .serve_vote(&md, Some(&certs), VoteRequest { payload: vec![] })
        .await;
    let snapshot = handler
        .serve_install_snapshot(
            &md,
            Some(&certs),
            InstallSnapshotRequest { payload: vec![] },
        )
        .await;
    let forward = handler
        .serve_forward_write(&md, Some(&certs), ForwardWriteRequest::default())
        .await;
    let audited = handler
        .serve_forward_audited_write(
            &md,
            Some(&certs),
            ForwardAuditedWriteRequest {
                payload: vec![],
                deadline: None,
            },
        )
        .await;
    let node_info = handler
        .serve_get_node_info(&md, Some(&certs), GetNodeInfoRequest {})
        .await;
    let members = handler
        .serve_forward_membership_change(
            &md,
            Some(&certs),
            ForwardMembershipChangeRequest::default(),
        )
        .await;
    let contact = handler.serve_get_leader_contact(&md, Some(&certs), GetLeaderContactRequest {});
    let leadership = handler
        .serve_take_leadership(&md, Some(&certs), TakeLeadershipRequest {})
        .await;
    for status in [
        contact.err(),
        leadership.err(),
        vote.err(),
        snapshot.err(),
        forward.err(),
        audited.err(),
        node_info.err(),
        members.err(),
    ] {
        let status = status.expect("refused");
        assert_eq!(
            PeerRefusal::from_status(&status),
            Some(PeerRefusal::WrongNode)
        );
    }
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 0);
}

async fn refusal_of_each_kind(
    handler: &RaftRpcHandler<FakeDispatch>,
    md: &MetadataMap,
    certs: &[CertificateDer<'static>],
) -> Vec<(PeerRpc, Option<PeerRefusal>)> {
    let certs = Some(certs);
    let refused = |status: Option<Status>| {
        status.map(|s| PeerRefusal::from_status(&s).expect("a peer refusal"))
    };
    vec![
        (
            PeerRpc::AppendEntries,
            refused(handler.serve_append_entries(md, certs, aer()).await.err()),
        ),
        (
            PeerRpc::InstallSnapshot,
            refused(
                handler
                    .serve_install_snapshot(md, certs, InstallSnapshotRequest { payload: vec![] })
                    .await
                    .err(),
            ),
        ),
        (
            PeerRpc::Vote,
            refused(
                handler
                    .serve_vote(md, certs, VoteRequest { payload: vec![] })
                    .await
                    .err(),
            ),
        ),
        (
            PeerRpc::ForwardWrite,
            refused(
                handler
                    .serve_forward_write(md, certs, ForwardWriteRequest::default())
                    .await
                    .err(),
            ),
        ),
        (
            PeerRpc::ForwardAuditedWrite,
            refused(
                handler
                    .serve_forward_audited_write(
                        md,
                        certs,
                        ForwardAuditedWriteRequest {
                            payload: vec![],
                            deadline: None,
                        },
                    )
                    .await
                    .err(),
            ),
        ),
        (
            PeerRpc::ForwardMembershipChange,
            refused(
                handler
                    .serve_forward_membership_change(
                        md,
                        certs,
                        ForwardMembershipChangeRequest::default(),
                    )
                    .await
                    .err(),
            ),
        ),
        (
            PeerRpc::GetNodeInfo,
            refused(
                handler
                    .serve_get_node_info(md, certs, GetNodeInfoRequest {})
                    .await
                    .err(),
            ),
        ),
    ]
}

#[tokio::test]
async fn a_non_member_is_served_its_raft_rpcs_and_refused_its_other_calls() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));

    let md = metadata(Some(A), 7, 2);
    let got = refusal_of_each_kind(&handler, &md, &cert_of(&ca, 7)).await;
    assert_eq!(
        got,
        vec![
            (PeerRpc::AppendEntries, None),
            (PeerRpc::InstallSnapshot, None),
            (PeerRpc::Vote, None),
            (PeerRpc::ForwardWrite, Some(PeerRefusal::NotAMember)),
            (PeerRpc::ForwardAuditedWrite, Some(PeerRefusal::NotAMember)),
            (
                PeerRpc::ForwardMembershipChange,
                Some(PeerRefusal::NotAMember)
            ),
            (PeerRpc::GetNodeInfo, Some(PeerRefusal::NotAMember)),
        ]
    );
    assert_eq!(
        dispatch.served.load(Ordering::SeqCst),
        3,
        "only the three Raft RPCs reached the dispatcher"
    );

    let md = metadata(Some(A), 3, 2);
    let got = refusal_of_each_kind(&handler, &md, &cert_of(&ca, 3)).await;
    assert!(
        got.iter().all(|(_, r)| *r == Some(PeerRefusal::Removed)),
        "a retired node is refused every RPC: {got:?}"
    );
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_retired_node_gets_no_answer_and_only_a_member_may_hand_over() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let refusal = |status: &Status| PeerRefusal::from_status(status);
    for (source, contact_refused, handover_refused) in [
        (1, None, None),
        (7, None, Some(PeerRefusal::NotAMember)),
        (3, Some(PeerRefusal::Removed), Some(PeerRefusal::Removed)),
    ] {
        let (md, certs) = (metadata(Some(A), source, 2), cert_of(&ca, source));
        let contact =
            handler.serve_get_leader_contact(&md, Some(&certs), GetLeaderContactRequest {});
        assert_eq!(contact.err().as_ref().and_then(refusal), contact_refused);
        let handover = handler
            .serve_take_leadership(&md, Some(&certs), TakeLeadershipRequest {})
            .await;
        assert_eq!(handover.err().as_ref().and_then(refusal), handover_refused);
    }
    assert_eq!(*dispatch.asked_to_lead.lock().unwrap(), [1]);
}

#[tokio::test]
async fn get_node_info_answers_only_a_peer_that_passes_the_identity_checks() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let ask = |claim: (Option<ClusterId>, u64, u64), cert_node: u64| {
        let certs = cert_of(&ca, cert_node);
        let md = metadata(claim.0, claim.1, claim.2);
        let handler = &handler;
        async move {
            handler
                .serve_get_node_info(&md, Some(&certs), GetNodeInfoRequest {})
                .await
        }
    };
    let refused = |r: Result<GetNodeInfoResponse, Status>| {
        PeerRefusal::from_status(&r.expect_err("the RPC was served")).expect("a refusal")
    };
    assert_eq!(
        refused(ask((Some(B), 1, 2), 1).await),
        PeerRefusal::WrongCluster
    );
    assert_eq!(
        refused(ask((Some(A), 7, 2), 7).await),
        PeerRefusal::NotAMember
    );
    assert_eq!(
        refused(ask((Some(A), 1, 2), 5).await),
        PeerRefusal::CertificateMismatch
    );
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 0);

    let answer = ask((Some(A), 1, 2), 1).await.expect("served");
    assert_eq!(
        NodeInfo::from_response(answer),
        Ok(NodeInfo {
            node_id: 2,
            cluster_id: Some(A),
            build_version: crate::cluster::BUILD_VERSION.to_string(),
            signing_key: crate::cluster::SigningKeyCheck::Unwrapped,
            store_digest: None,
            holds_raft_log: None,
            settings: None,
        })
    );

    let pristine = FakeDispatch::new(ClusterIdentity::in_memory(None), true);
    let handler = RaftRpcHandler::new(2, Arc::clone(&pristine));
    handler
        .serve_get_node_info(
            &metadata(Some(A), 1, 2),
            Some(&cert_of(&ca, 1)),
            GetNodeInfoRequest {},
        )
        .await
        .expect("served");
    assert_eq!(
        pristine.cluster_id(),
        None,
        "GetNodeInfo made the node adopt"
    );
    assert!(pristine.expected_after.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_forwarded_membership_call_is_served_only_after_the_identity_checks() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let call = |claim: (Option<ClusterId>, u64, u64), cert_node: u64| {
        let certs = cert_of(&ca, cert_node);
        let md = metadata(claim.0, claim.1, claim.2);
        let handler = &handler;
        async move {
            handler
                .serve_forward_membership_change(
                    &md,
                    Some(&certs),
                    ForwardMembershipChangeRequest {
                        payload: b"call".to_vec(),
                        deadline: None,
                    },
                )
                .await
        }
    };
    let refused = |r: Result<ForwardMembershipChangeResponse, Status>| {
        PeerRefusal::from_status(&r.expect_err("the RPC was served")).expect("a refusal")
    };
    assert_eq!(
        refused(call((Some(B), 1, 2), 1).await),
        PeerRefusal::WrongCluster
    );
    assert_eq!(
        refused(call((Some(A), 3, 2), 3).await),
        PeerRefusal::Removed
    );
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 0);
    let answer = call((Some(A), 1, 2), 1).await.expect("served");
    assert_eq!(answer.payload, b"ok");
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 1);

    let pristine = FakeDispatch::new(ClusterIdentity::in_memory(None), true);
    let handler = RaftRpcHandler::new(2, Arc::clone(&pristine));
    handler
        .serve_forward_membership_change(
            &metadata(Some(A), 1, 2),
            Some(&cert_of(&ca, 1)),
            ForwardMembershipChangeRequest::default(),
        )
        .await
        .expect("served");
    assert_eq!(
        pristine.cluster_id(),
        None,
        "ForwardMembershipChange made the node adopt"
    );
}

#[tokio::test]
async fn a_pristine_node_persists_the_first_cluster_id_before_it_answers() {
    let ca = TestCa::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raft.db");
    {
        let store = HearthLogStore::open(&path, &SealedFiles::for_tests(dir.path())).unwrap();
        let identity = store.cluster_identity().unwrap();
        assert_eq!(identity.get(), None);
        let dispatch = FakeDispatch::new(identity, true);
        let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));

        let certs = cert_of(&ca, 1);
        handler
            .serve_vote(
                &metadata(Some(B), 1, 2),
                Some(&certs),
                VoteRequest { payload: vec![] },
            )
            .await
            .expect("vote served");
        assert_eq!(dispatch.cluster_id(), None);

        send(&handler, &ca, (Some(A), 1, 2), 1)
            .await
            .expect("served");
        assert_eq!(dispatch.cluster_id(), Some(A));
        assert_eq!(
            dispatch.identity.persisted().unwrap(),
            Some(A),
            "the cluster ID was not in raft.db when the RPC was answered"
        );
        assert_eq!(
            *dispatch.persisted_when_served.lock().unwrap(),
            vec![None, None],
            "the cluster ID was adopted before Raft accepted the RPC"
        );
    }

    let store = HearthLogStore::open(&path, &SealedFiles::for_tests(dir.path())).unwrap();
    let identity = store.cluster_identity().unwrap();
    assert_eq!(
        identity.get(),
        Some(A),
        "the cluster ID did not survive a restart"
    );
    let dispatch = FakeDispatch::new(identity, true);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let other = send(&handler, &ca, (Some(B), 1, 2), 1).await;
    assert_eq!(refusal(other), PeerRefusal::WrongCluster);
    assert_eq!(dispatch.served.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_node_without_a_cluster_id_expects_one_before_raft_sees_the_offer() {
    let ca = TestCa::new();
    let certs = cert_of(&ca, 1);
    let member = FakeDispatch::new(ClusterIdentity::in_memory(None), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&member));
    send(&handler, &ca, (Some(A), 1, 2), 1)
        .await
        .expect("served");
    assert_eq!(
        *member.expected_after.lock().unwrap(),
        vec![0],
        "a member without a cluster ID was not told to expect one"
    );

    let pristine = FakeDispatch::new(ClusterIdentity::in_memory(None), true);
    let handler = RaftRpcHandler::new(2, Arc::clone(&pristine));
    handler
        .serve_vote(
            &metadata(Some(A), 1, 2),
            Some(&certs),
            VoteRequest { payload: vec![] },
        )
        .await
        .expect("vote served");
    send(&handler, &ca, (None, 1, 2), 1).await.expect("served");
    assert_eq!(
        *pristine.expected_after.lock().unwrap(),
        Vec::<usize>::new(),
        "expected a cluster ID nobody offered"
    );

    let rejected = AppendEntriesRequest {
        payload: REJECTED.to_vec(),
        ..aer()
    };
    handler
        .serve_append_entries(&metadata(Some(A), 1, 2), Some(&certs), rejected)
        .await
        .expect("answered");
    assert_eq!(pristine.cluster_id(), None);
    assert_eq!(
        *pristine.expected_after.lock().unwrap(),
        vec![2],
        "the offer was recorded after the RPC reached the dispatcher"
    );
}

#[tokio::test]
async fn an_append_entries_is_dated_before_its_identity_check() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    send(&handler, &ca, (Some(A), 1, 2), 1)
        .await
        .expect("served");
    let arrived = dispatch.arrivals.lock().unwrap().clone();
    let checked = dispatch.standing_looked_up.lock().unwrap().clone();
    assert_eq!((arrived.len(), checked.len()), (1, 1));
    assert!(
        arrived[0] <= checked[0],
        "dated after its identity check began"
    );
}

#[tokio::test]
async fn an_append_entries_carries_the_echo_in_and_the_stamp_out() {
    let ca = TestCa::new();
    let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let certs = cert_of(&ca, 1);
    let echoed = crate::cluster::rpc::FollowerStamp {
        process_epoch: 0xE,
        monotonic_ms: 4_000,
    };
    let request = AppendEntriesRequest {
        follower_stamp_echo: Some(echoed),
        ..aer()
    };
    let answer = handler
        .serve_append_entries(&metadata(Some(A), 1, 2), Some(&certs), request)
        .await
        .expect("served");
    let no_echo = send(&handler, &ca, (Some(A), 1, 2), 1)
        .await
        .expect("served");

    assert_eq!(
        *dispatch.echoes.lock().unwrap(),
        [
            Some(FollowerStamp {
                process_epoch: 0xE,
                monotonic_ms: 4_000,
            }),
            None,
        ]
    );
    let stamp = Some(crate::cluster::rpc::FollowerStamp {
        process_epoch: STAMP.process_epoch,
        monotonic_ms: STAMP.monotonic_ms,
    });
    assert_eq!(answer.follower_stamp, stamp);
    assert_eq!(
        no_echo.follower_stamp, stamp,
        "answered without an echo too"
    );
}

#[tokio::test]
async fn a_pristine_node_adopts_nothing_from_a_leader_rpc_raft_does_not_accept() {
    let ca = TestCa::new();
    let dir = tempfile::tempdir().unwrap();
    let store = HearthLogStore::open(
        &dir.path().join("raft.db"),
        &SealedFiles::for_tests(dir.path()),
    )
    .unwrap();
    let dispatch = FakeDispatch::new(store.cluster_identity().unwrap(), true);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let md = metadata(Some(A), 1, 2);
    let certs = cert_of(&ca, 1);
    for payload in [GARBAGE, REJECTED] {
        let entries = AppendEntriesRequest {
            payload: payload.to_vec(),
            ..aer()
        };
        let _ = handler
            .serve_append_entries(&md, Some(&certs), entries)
            .await;
        let chunk = InstallSnapshotRequest {
            payload: payload.to_vec(),
        };
        let _ = handler
            .serve_install_snapshot(&md, Some(&certs), chunk)
            .await;
    }
    assert_eq!(dispatch.cluster_id(), None);
    assert_eq!(dispatch.identity.persisted().unwrap(), None);

    let chunk = InstallSnapshotRequest {
        payload: b"chunk".to_vec(),
    };
    handler
        .serve_install_snapshot(&md, Some(&certs), chunk)
        .await
        .expect("served");
    assert_eq!(dispatch.identity.persisted().unwrap(), Some(A));
}

#[tokio::test]
async fn a_member_without_a_cluster_id_adopts_one_from_a_leader_rpc_raft_accepts() {
    let ca = TestCa::new();
    let dir = tempfile::tempdir().unwrap();
    let store = HearthLogStore::open(
        &dir.path().join("raft.db"),
        &SealedFiles::for_tests(dir.path()),
    )
    .unwrap();
    let dispatch = FakeDispatch::new(store.cluster_identity().unwrap(), false);
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
    let md = metadata(Some(A), 1, 2);
    let certs = cert_of(&ca, 1);

    send(&handler, &ca, (None, 1, 2), 1)
        .await
        .expect("an RPC without a cluster ID is served");
    assert_eq!(dispatch.cluster_id(), None);
    assert_eq!(dispatch.identity.persisted().unwrap(), None);

    let entries = AppendEntriesRequest {
        payload: REJECTED.to_vec(),
        ..aer()
    };
    handler
        .serve_append_entries(&md, Some(&certs), entries)
        .await
        .expect("answered");
    let chunk = InstallSnapshotRequest {
        payload: REJECTED.to_vec(),
    };
    handler
        .serve_install_snapshot(&md, Some(&certs), chunk)
        .await
        .expect("answered");
    assert_eq!(dispatch.cluster_id(), None, "adopted from a rejected RPC");
    assert_eq!(dispatch.identity.persisted().unwrap(), None);

    let identity = Arc::clone(&dispatch.identity);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let write = tokio::spawn(async move { identity.await_forwardable(deadline).await });
    tokio::task::yield_now().await;
    assert!(
        !write.is_finished(),
        "a write was forwardable before the member held the ID its leader offered"
    );
    send(&handler, &ca, (Some(A), 1, 2), 1)
        .await
        .expect("served");
    assert_eq!(
        dispatch.identity.persisted().unwrap(),
        Some(A),
        "a member without a cluster ID did not adopt its leader's"
    );
    assert_eq!(dispatch.cluster_id(), Some(A));
    assert!(
        write.await.unwrap(),
        "the adoption did not wake a write that waits to be forwarded"
    );
    assert_eq!(
        *dispatch.persisted_when_served.lock().unwrap(),
        vec![None, None, None, None],
        "the cluster ID was adopted before Raft accepted the RPC"
    );

    for other in [Some(B), None] {
        let refused = send(&handler, &ca, (other, 1, 2), 1).await;
        assert_eq!(refusal(refused), PeerRefusal::WrongCluster, "{other:?}");
    }
    assert_eq!(dispatch.identity.persisted().unwrap(), Some(A));
}

#[tokio::test]
async fn a_dropped_handler_does_not_cut_off_the_cluster_id_adoption() {
    let ca = TestCa::new();
    let dir = tempfile::tempdir().unwrap();
    let store = HearthLogStore::open(
        &dir.path().join("raft.db"),
        &SealedFiles::for_tests(dir.path()),
    )
    .unwrap();
    let (reached, mut adoption_waits) = tokio::sync::watch::channel(false);
    let (release, gate) = tokio::sync::watch::channel(false);
    let hold = AdoptionHold {
        reached,
        release: gate,
    };
    let identity = store.cluster_identity().unwrap();
    let dispatch = FakeDispatch::with_hold(identity, true, Some(hold));
    let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));

    {
        let answer = send(&handler, &ca, (Some(A), 1, 2), 1);
        tokio::pin!(answer);
        tokio::select! {
            done = &mut answer => panic!("answered before the adoption ended: {done:?}"),
            waits = adoption_waits.wait_for(|waits| *waits) => {
                waits.unwrap();
            }
        }
    }
    release.send(true).unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    assert!(
        dispatch.identity.await_forwardable(deadline).await,
        "the dropped handler cut off the cluster-ID adoption"
    );
    assert_eq!(dispatch.cluster_id(), Some(A));
    assert_eq!(dispatch.identity.persisted().unwrap(), Some(A));
}

#[test]
fn handler_is_clone() {
    let handler = RaftRpcHandler::new(1, Arc::new(NoopDispatch));
    let _clone = handler.clone();
}

#[tokio::test]
async fn noop_dispatch_returns_error() {
    let d = NoopDispatch;
    let result = d
        .append_entries(b"{}", None, None, None, Instant::now(), None)
        .await;
    assert!(result.is_err());
}
