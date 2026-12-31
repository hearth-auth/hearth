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

use crate::cluster::entry_pieces::EntryPiece;
use crate::cluster::node_info::NodeInfo;
use crate::cluster::peer_identity::{
    admit, certificate_node_id, Admission, FirstStart, LocalPeer, PeerClaim, PeerRefusal, PeerRpc,
    PeerStanding,
};
use crate::cluster::types::{ClusterId, FollowerStamp, ForwardDeadline, StoreDigest};

use crate::cluster::rpc::{
    raft_service_server::{RaftService, RaftServiceServer},
    AppendEntriesRequest, AppendEntriesResponse, ForwardAuditedWriteRequest,
    ForwardAuditedWriteResponse, ForwardMembershipChangeRequest, ForwardMembershipChangeResponse,
    ForwardWriteRequest, ForwardWriteResponse, GetLeaderContactRequest, GetLeaderContactResponse,
    GetNodeInfoRequest, GetNodeInfoResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    TakeLeadershipRequest, TakeLeadershipResponse, VoteRequest, VoteResponse,
};
use crate::cluster::wire::MAX_PEER_MESSAGE_BYTES;
use crate::cluster::ClusterConfig;

pub trait IncomingRpcDispatch: Send + Sync + 'static {
    fn cluster_id(&self) -> Option<ClusterId>;

    fn peer_standing(&self, node: u64) -> PeerStanding;

    fn unshared_data(&self) -> Option<StoreDigest>;

    fn first_start(&self) -> FirstStart;

    fn lost_its_store(&self, peer: u64);

    fn expect_cluster_id(&self);

    fn adopt_cluster_id(
        &self,
        id: ClusterId,
        formed_from: Option<StoreDigest>,
    ) -> impl std::future::Future<Output = Result<ClusterId, String>> + Send;

    fn append_entries(
        &self,
        payload: &[u8],
        leader_quorum_ack_age_ms: Option<u64>,
        follower_stamp_echo: Option<FollowerStamp>,
        leader_stamp: Option<FollowerStamp>,
        arrived: Instant,
        piece: Option<EntryPiece>,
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

    fn has_leader(&self) -> bool;

    fn take_leadership(
        &self,
        leader: u64,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send;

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
    pub entry_bytes_held: Option<u64>,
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
            first_start: self.dispatch.first_start(),
            unshared_data: self.dispatch.unshared_data(),
        };
        let admission = admit(local, &claim, cert_node, rpc, |node| {
            self.dispatch.peer_standing(node)
        })
        .map_err(|r| {
            if r == PeerRefusal::LostItsStore {
                self.dispatch.lost_its_store(claim.source);
            }
            self.refuse(r, Some(&claim), rpc)
        })?;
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
        let formed_from = admitted.claim.store;
        let adoption = tokio::spawn(async move {
            let held = dispatch.adopt_cluster_id(id, formed_from).await;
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
                reason = refusal.message(),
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
                request.entry_piece.map(Into::into),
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
            entry_bytes_held: answer.entry_bytes_held,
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

    pub(crate) fn serve_get_leader_contact(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        _request: GetLeaderContactRequest,
    ) -> Result<GetLeaderContactResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::GetLeaderContact)?;
        Ok(GetLeaderContactResponse {
            has_leader: self.dispatch.has_leader(),
        })
    }

    pub(crate) async fn serve_take_leadership(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        _request: TakeLeadershipRequest,
    ) -> Result<TakeLeadershipResponse, Status> {
        let admitted = self.admit(metadata, peer_certs, PeerRpc::TakeLeadership)?;
        self.dispatch
            .take_leadership(admitted.claim.source)
            .await
            .map(|()| TakeLeadershipResponse {})
            .map_err(Status::failed_precondition)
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

    async fn get_leader_contact(
        &self,
        request: Request<GetLeaderContactRequest>,
    ) -> Result<Response<GetLeaderContactResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_get_leader_contact(&metadata, certs.as_deref().map(Vec::as_slice), body)
            .map(Response::new)
    }

    async fn take_leadership(
        &self,
        request: Request<TakeLeadershipRequest>,
    ) -> Result<Response<TakeLeadershipResponse>, Status> {
        let certs = request.peer_certs();
        let (metadata, _, body) = request.into_parts();
        self.serve_take_leadership(&metadata, certs.as_deref().map(Vec::as_slice), body)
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

    fn unshared_data(&self) -> Option<StoreDigest> {
        None
    }

    fn first_start(&self) -> FirstStart {
        FirstStart::Over
    }

    fn lost_its_store(&self, _peer: u64) {}

    fn expect_cluster_id(&self) {}

    async fn adopt_cluster_id(
        &self,
        _id: ClusterId,
        _formed_from: Option<StoreDigest>,
    ) -> Result<ClusterId, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn append_entries(
        &self,
        _payload: &[u8],
        _age: Option<u64>,
        _echo: Option<FollowerStamp>,
        _leader: Option<FollowerStamp>,
        _arrived: Instant,
        _piece: Option<EntryPiece>,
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

    fn has_leader(&self) -> bool {
        false
    }

    async fn take_leadership(&self, _leader: u64) -> Result<(), String> {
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
mod tests;
