use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio_rustls::rustls::pki_types::CertificateDer;
use tonic::metadata::MetadataMap;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tracing::{debug, info, warn};

use crate::cluster::node_info::NodeInfo;
use crate::cluster::peer_identity::{
    admit, certificate_node_id, Admission, LocalPeer, PeerClaim, PeerRefusal, PeerRpc, PeerStanding,
};
use crate::cluster::types::{ClusterId, FollowerStamp, ForwardDeadline};

use crate::cluster::rpc::{
    raft_service_server::{RaftService, RaftServiceServer},
    AppendEntriesRequest, AppendEntriesResponse, ForwardAuditedWriteRequest,
    ForwardAuditedWriteResponse, ForwardMembershipChangeRequest, ForwardMembershipChangeResponse,
    ForwardWriteRequest, ForwardWriteResponse, GetNodeInfoRequest, GetNodeInfoResponse,
    InstallSnapshotRequest, InstallSnapshotResponse, VoteRequest, VoteResponse,
};
use crate::cluster::wire::MAX_PEER_MESSAGE_BYTES;
use crate::cluster::ClusterConfig;

pub trait IncomingRpcDispatch: Send + Sync + 'static {
    fn cluster_id(&self) -> Option<ClusterId>;

    fn peer_standing(&self, node: u64) -> PeerStanding;

    fn expect_cluster_id(&self);

    fn adopt_cluster_id(
        &self,
        id: ClusterId,
    ) -> impl std::future::Future<Output = Result<ClusterId, String>> + Send;

    fn append_entries(
        &self,
        payload: &[u8],
        leader_quorum_ack_age_ms: Option<u64>,
        follower_stamp_echo: Option<FollowerStamp>,
        leader_stamp: Option<FollowerStamp>,
        arrived: Instant,
    ) -> impl std::future::Future<Output = Result<LeaderRpcAnswer, String>> + Send;

    fn vote(
        &self,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;

    fn install_snapshot(
        &self,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<LeaderRpcAnswer, String>> + Send;

    fn forward_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;

    fn forward_audited_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;

    fn node_info(&self) -> impl std::future::Future<Output = Result<NodeInfo, String>> + Send;

    fn forward_membership_change(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;
}

#[derive(Debug)]
pub struct LeaderRpcAnswer {
    pub payload: Vec<u8>,
    pub accepted: bool,
    pub follower_stamp: Option<FollowerStamp>,
}

const REFUSAL_WARN_INTERVAL_MS: u64 = 30_000;

#[derive(Clone)]
pub struct RaftRpcHandler<D> {
    dispatch: Arc<D>,
    node_id: u64,
    started: Instant,
    last_refusal_warn_ms: Arc<AtomicU64>,
}

impl<D: IncomingRpcDispatch> RaftRpcHandler<D> {
    pub fn new(node_id: u64, dispatch: Arc<D>) -> Self {
        Self {
            dispatch,
            node_id,
            started: Instant::now(),
            last_refusal_warn_ms: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }

    pub(crate) fn admit(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        rpc: PeerRpc,
    ) -> Result<Admitted, Status> {
        let claim = PeerClaim::read(metadata).map_err(|r| self.refuse(r, None, rpc))?;
        let cert_node = peer_certs
            .and_then(<[CertificateDer<'static>]>::first)
            .and_then(|leaf| certificate_node_id(leaf));
        let local = LocalPeer {
            node_id: self.node_id,
            cluster_id: self.dispatch.cluster_id(),
        };
        let admission = admit(local, &claim, cert_node, rpc, |node| {
            self.dispatch.peer_standing(node)
        })
        .map_err(|r| self.refuse(r, Some(&claim), rpc))?;
        let offered = match admission {
            Admission::AdoptClusterId(id) => {
                self.dispatch.expect_cluster_id();
                Some(id)
            }
            Admission::Serve => None,
        };
        Ok(Admitted { claim, offered })
    }

    async fn adopt_if_accepted(
        &self,
        admitted: &Admitted,
        accepted: bool,
        rpc: PeerRpc,
    ) -> Result<(), Status> {
        let Some(id) = admitted.offered.filter(|_| accepted) else {
            return Ok(());
        };
        let dispatch = Arc::clone(&self.dispatch);
        let (node_id, leader) = (self.node_id, admitted.claim.source);
        let adoption = tokio::spawn(async move {
            let held = dispatch.adopt_cluster_id(id).await;
            match &held {
                Ok(held) if *held == id => info!(
                    node_id,
                    cluster_id = %id,
                    leader,
                    "joined cluster: adopted the cluster ID of the first leader whose RPC Raft \
                     accepted"
                ),
                Ok(_) => {}
                Err(e) => warn!(error = %e, "could not persist the cluster ID a leader sent"),
            }
            held
        });
        let held = adoption
            .await
            .unwrap_or_else(|e| {
                warn!(error = %e, "the cluster ID adoption task ended before it finished");
                Err(e.to_string())
            })
            .map_err(|e| Status::unavailable(format!("could not persist the cluster ID: {e}")))?;
        if held != id {
            return Err(self.refuse(PeerRefusal::WrongCluster, Some(&admitted.claim), rpc));
        }
        Ok(())
    }

    fn refuse(&self, refusal: PeerRefusal, claim: Option<&PeerClaim>, rpc: PeerRpc) -> Status {
        let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.last_refusal_warn_ms.load(Ordering::Relaxed);
        let due = last == u64::MAX || now.saturating_sub(last) >= REFUSAL_WARN_INTERVAL_MS;
        let source = claim.map(|c| c.source);
        let target = claim.map(|c| c.target);
        if due
            && self
                .last_refusal_warn_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            warn!(
                node_id = self.node_id,
                ?rpc,
                ?source,
                ?target,
                refusal = refusal.code(),
                "refused a peer RPC (logged at most every 30 s)"
            );
        } else {
            debug!(
                node_id = self.node_id,
                ?rpc,
                ?source,
                ?target,
                refusal = refusal.code(),
                "refused a peer RPC"
            );
        }
        refusal.to_status()
    }
}

#[derive(Debug)]
pub(crate) struct Admitted {
    claim: PeerClaim,
    offered: Option<ClusterId>,
}

impl<D: IncomingRpcDispatch> RaftRpcHandler<D> {
    pub(crate) async fn serve_append_entries(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: AppendEntriesRequest,
    ) -> Result<AppendEntriesResponse, Status> {
        let arrived = Instant::now();
        let rpc = PeerRpc::AppendEntries;
        let admitted = self.admit(metadata, peer_certs, rpc)?;
        debug!("received AppendEntries from peer");
        let answer = self
            .dispatch
            .append_entries(
                &request.payload,
                request.leader_quorum_ack_age_ms,
                request.follower_stamp_echo.map(Into::into),
                request.leader_stamp.map(Into::into),
                arrived,
            )
            .await
            .map_err(|e| {
                warn!(error = %e, "AppendEntries dispatch error");
                Status::internal(e)
            })?;
        self.adopt_if_accepted(&admitted, answer.accepted, rpc)
            .await?;
        Ok(AppendEntriesResponse {
            payload: answer.payload,
            follower_stamp: answer.follower_stamp.map(Into::into),
        })
    }

    pub(crate) async fn serve_vote(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: VoteRequest,
    ) -> Result<VoteResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::Vote)?;
        debug!("received Vote from peer");
        self.dispatch
            .vote(&request.payload)
            .await
            .map(|payload| VoteResponse { payload })
            .map_err(|e| {
                warn!(error = %e, "Vote dispatch error");
                Status::internal(e)
            })
    }

    pub(crate) async fn serve_install_snapshot(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: InstallSnapshotRequest,
    ) -> Result<InstallSnapshotResponse, Status> {
        let rpc = PeerRpc::InstallSnapshot;
        let admitted = self.admit(metadata, peer_certs, rpc)?;
        debug!("received InstallSnapshot chunk from peer");
        let answer = self
            .dispatch
            .install_snapshot(&request.payload)
            .await
            .map_err(|e| {
                warn!(error = %e, "InstallSnapshot dispatch error");
                Status::internal(e)
            })?;
        self.adopt_if_accepted(&admitted, answer.accepted, rpc)
            .await?;
        Ok(InstallSnapshotResponse {
            payload: answer.payload,
        })
    }

    pub(crate) async fn serve_forward_write(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: ForwardWriteRequest,
    ) -> Result<ForwardWriteResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::ForwardWrite)?;
        debug!("received ForwardWrite from peer");
        self.dispatch
            .forward_write(
                &request.payload,
                ForwardDeadline::received(request.deadline),
            )
            .await
            .map(|payload| ForwardWriteResponse { payload })
            .map_err(|e| {
                warn!(error = %e, "ForwardWrite dispatch error");
                Status::internal(e)
            })
    }

    pub(crate) async fn serve_forward_audited_write(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: ForwardAuditedWriteRequest,
    ) -> Result<ForwardAuditedWriteResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::ForwardAuditedWrite)?;
        debug!("received ForwardAuditedWrite from peer");
        self.dispatch
            .forward_audited_write(
                &request.payload,
                ForwardDeadline::received(request.deadline),
            )
            .await
            .map(|payload| ForwardAuditedWriteResponse { payload })
            .map_err(|e| {
                warn!(error = %e, "ForwardAuditedWrite dispatch error");
                Status::internal(e)
            })
    }

    pub(crate) async fn serve_forward_membership_change(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: ForwardMembershipChangeRequest,
    ) -> Result<ForwardMembershipChangeResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::ForwardMembershipChange)?;
        debug!("received ForwardMembershipChange from peer");
        self.dispatch
            .forward_membership_change(
                &request.payload,
                ForwardDeadline::received(request.deadline),
            )
            .await
            .map(|payload| ForwardMembershipChangeResponse { payload })
            .map_err(|e| {
                warn!(error = %e, "ForwardMembershipChange dispatch error");
                Status::internal(e)
            })
    }

    pub(crate) async fn serve_get_node_info(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        _request: GetNodeInfoRequest,
    ) -> Result<GetNodeInfoResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::GetNodeInfo)?;
        debug!("received GetNodeInfo from peer");
        self.dispatch
            .node_info()
            .await
            .map(|info| info.to_response())
            .map_err(|e| {
                warn!(error = %e, "GetNodeInfo dispatch error");
                Status::unavailable(e)
            })
    }
}

#[tonic::async_trait]
impl<D: IncomingRpcDispatch> RaftService for RaftRpcHandler<D> {
    async fn append_entries(
        &self,
        request: Request<AppendEntriesRequest>,
    ) -> Result<Response<AppendEntriesResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_append_entries(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }

    async fn vote(&self, request: Request<VoteRequest>) -> Result<Response<VoteResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_vote(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }

    async fn install_snapshot(
        &self,
        request: Request<InstallSnapshotRequest>,
    ) -> Result<Response<InstallSnapshotResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_install_snapshot(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }

    async fn forward_write(
        &self,
        request: Request<ForwardWriteRequest>,
    ) -> Result<Response<ForwardWriteResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_forward_write(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }

    async fn forward_audited_write(
        &self,
        request: Request<ForwardAuditedWriteRequest>,
    ) -> Result<Response<ForwardAuditedWriteResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_forward_audited_write(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }

    async fn get_node_info(
        &self,
        request: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_get_node_info(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }

    async fn forward_membership_change(
        &self,
        request: Request<ForwardMembershipChangeRequest>,
    ) -> Result<Response<ForwardMembershipChangeResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_forward_membership_change(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .await
            .map(Response::new)
    }
}

pub async fn serve<D: IncomingRpcDispatch>(
    config: &ClusterConfig,
    dispatch: Arc<D>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_with_shutdown(config, dispatch, std::future::pending()).await
}

pub async fn serve_with_shutdown<D, F>(
    config: &ClusterConfig,
    dispatch: Arc<D>,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    D: IncomingRpcDispatch,
    F: std::future::Future<Output = ()>,
{
    PeerServer::bind(config)
        .await?
        .serve_with_shutdown(dispatch, shutdown)
        .await
}

pub struct PeerServer {
    server: Server,
    incoming: TcpIncoming,
    addr: SocketAddr,
    node_id: u64,
}

impl PeerServer {
    pub async fn bind(
        config: &ClusterConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let read = |path: &std::path::Path| {
            let path = path.to_path_buf();
            async move {
                tokio::fs::read(&path)
                    .await
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))
            }
        };
        let cert = read(&config.tls_cert_path).await?;
        let key = read(&config.tls_key_path).await?;
        let ca = read(&config.tls_ca_cert_path).await?;

        let tls = ServerTlsConfig::new()
            .identity(Identity::from_pem(cert, key))
            .client_ca_root(Certificate::from_pem(ca));
        let server = Server::builder().tls_config(tls)?;

        let addr: SocketAddr = config
            .peer_address
            .parse()
            .map_err(|e| format!("invalid peer_address '{}': {e}", config.peer_address))?;
        let incoming = TcpIncoming::bind(addr)
            .map_err(|e| format!("cannot bind peer_address '{addr}': {e}"))?
            .with_nodelay(Some(true));
        let addr = incoming.local_addr().unwrap_or(addr);

        Ok(Self {
            server,
            incoming,
            addr,
            node_id: config.node_id,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn serve_with_shutdown<D, F>(
        mut self,
        dispatch: Arc<D>,
        shutdown: F,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        D: IncomingRpcDispatch,
        F: std::future::Future<Output = ()>,
    {
        info!(
            node_id = self.node_id,
            addr = %self.addr,
            "Raft peer gRPC server starting (mTLS)"
        );

        self.server
            .add_service(
                RaftServiceServer::new(RaftRpcHandler::new(self.node_id, dispatch))
                    .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES),
            )
            .serve_with_incoming_shutdown(self.incoming, shutdown)
            .await?;

        Ok(())
    }
}

#[derive(Clone)]
pub struct NoopDispatch;

impl IncomingRpcDispatch for NoopDispatch {
    fn cluster_id(&self) -> Option<ClusterId> {
        None
    }

    fn peer_standing(&self, _node: u64) -> PeerStanding {
        PeerStanding::Pristine
    }

    fn expect_cluster_id(&self) {}

    async fn adopt_cluster_id(&self, _id: ClusterId) -> Result<ClusterId, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn append_entries(
        &self,
        _payload: &[u8],
        _age: Option<u64>,
        _echo: Option<FollowerStamp>,
        _leader: Option<FollowerStamp>,
        _arrived: Instant,
    ) -> Result<LeaderRpcAnswer, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn vote(&self, _payload: &[u8]) -> Result<Vec<u8>, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn install_snapshot(&self, _payload: &[u8]) -> Result<LeaderRpcAnswer, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn forward_write(
        &self,
        _payload: &[u8],
        _: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn forward_audited_write(
        &self,
        _payload: &[u8],
        _: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn node_info(&self) -> Result<NodeInfo, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn forward_membership_change(
        &self,
        _payload: &[u8],
        _: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        Err("Raft engine not initialised".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::log_store::{ClusterIdentity, HearthLogStore};
    use crate::cluster::peer_identity::test_pki::TestCa;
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

        async fn adopt_cluster_id(&self, id: ClusterId) -> Result<ClusterId, String> {
            if let Some(hold) = &self.hold {
                hold.reached.send_replace(true);
                let mut release = hold.release.clone();
                release
                    .wait_for(|released| *released)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            self.identity.adopt(id).await.map_err(|e| e.to_string())
        }

        async fn append_entries(
            &self,
            payload: &[u8],
            _: Option<u64>,
            echo: Option<FollowerStamp>,
            _: Option<FollowerStamp>,
            arrived: Instant,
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

        async fn forward_write(
            &self,
            _: &[u8],
            _: Option<ForwardDeadline>,
        ) -> Result<Vec<u8>, String> {
            self.serve()
        }

        async fn forward_audited_write(
            &self,
            _: &[u8],
            _: Option<ForwardDeadline>,
        ) -> Result<Vec<u8>, String> {
            self.serve()
        }

        async fn node_info(&self) -> Result<NodeInfo, String> {
            self.serve()?;
            Ok(NodeInfo {
                node_id: 2,
                cluster_id: self.identity.get(),
                build_version: crate::cluster::BUILD_VERSION.to_string(),
                signing_key: crate::cluster::SigningKeyCheck::Unwrapped,
                store_digest: None,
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
        for status in [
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
                        .serve_install_snapshot(
                            md,
                            certs,
                            InstallSnapshotRequest { payload: vec![] },
                        )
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
            let store = HearthLogStore::open(&path).unwrap();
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

        let store = HearthLogStore::open(&path).unwrap();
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
        let store = HearthLogStore::open(&dir.path().join("raft.db")).unwrap();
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
        let store = HearthLogStore::open(&dir.path().join("raft.db")).unwrap();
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
        let store = HearthLogStore::open(&dir.path().join("raft.db")).unwrap();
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
            .append_entries(b"{}", None, None, None, Instant::now())
            .await;
        assert!(result.is_err());
    }
}
