//! Raft peer gRPC server: listens for incoming RPCs from cluster peers,
//! authenticates them via mutual TLS, and forwards to the local Raft node.
//!
//! The server is independent of the generic openraft `Raft<C, ...>` type by
//! accepting an `Arc<dyn IncomingRpcDispatch>` — callers wire this up once the
//! full Raft engine is initialised (see HEA-600).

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
use crate::cluster::types::{ClusterId, FollowerStamp};

use crate::cluster::rpc::{
    self,
    raft_service_server::{RaftService, RaftServiceServer},
    AppendEntriesRequest, AppendEntriesResponse, ForwardMembershipChangeRequest,
    ForwardMembershipChangeResponse, ForwardWriteRequest, ForwardWriteResponse, GetNodeInfoRequest,
    GetNodeInfoResponse, InstallSnapshotRequest, InstallSnapshotResponse, VoteRequest,
    VoteResponse,
};
use crate::cluster::wire::MAX_PEER_MESSAGE_BYTES;
use crate::config::ClusterConfig;

// ── IncomingRpcDispatch ───────────────────────────────────────────────────────

/// Dispatch interface for incoming peer RPCs.
///
/// Implemented by the Raft engine integration once a `openraft::Raft` handle
/// is available. Until then, the server returns `UNAVAILABLE`.
pub trait IncomingRpcDispatch: Send + Sync + 'static {
    /// This node's cluster ID, or `None` while it has none (a pristine node).
    fn cluster_id(&self) -> Option<ClusterId>;

    /// Where `node` stands in the membership this node holds: a voter or a
    /// learner, not a member, retired, or unknown on a pristine node.
    fn peer_standing(&self, node: u64) -> PeerStanding;

    /// Records that a leader RPC which passed the identity checks offers a
    /// cluster ID to this node, which holds none. Called before Raft sees
    /// the RPC: Raft may name that leader before the node holds the ID, and
    /// from now on the node forwards no write until it does, since the
    /// leader refuses a forwarded write that carries no cluster ID (#961).
    fn expect_cluster_id(&self);

    /// Makes `id` this node's cluster ID unless it has one, durably, and
    /// returns the one it holds afterwards. Called once Raft has accepted
    /// the leader RPC that carried `id`, and before it is answered, so the
    /// node never answers a leader before its cluster ID is on disk.
    fn adopt_cluster_id(
        &self,
        id: ClusterId,
    ) -> impl std::future::Future<Output = Result<ClusterId, String>> + Send;

    /// Handle an `AppendEntries` RPC from the cluster leader.
    ///
    /// `leader_quorum_ack_age_ms` is the request's field of that name: how
    /// long before sending it a quorum last acknowledged the leader (see
    /// the read gate). `None` from a leader with none on record, or from an
    /// older build. `follower_stamp_echo` is the request's echo of this
    /// node's latest [`FollowerStamp`] the leader received, if any: the read
    /// gate dates the contact from it (#957). `arrived` is when the request
    /// arrived, before its identity check: no stamp of this node that the
    /// request echoes can be later.
    ///
    /// The answer carries this node's stamp
    /// ([`LeaderRpcAnswer::follower_stamp`]), which the leader echoes in its
    /// next request.
    fn append_entries(
        &self,
        payload: &[u8],
        leader_quorum_ack_age_ms: Option<u64>,
        follower_stamp_echo: Option<FollowerStamp>,
        arrived: Instant,
    ) -> impl std::future::Future<Output = Result<LeaderRpcAnswer, String>> + Send;

    /// Handle a `Vote` RPC from a cluster candidate.
    fn vote(
        &self,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;

    /// Handle one snapshot chunk from the leader.
    /// Payload is JSON-encoded `InstallSnapshotRequest<HearthRaftConfig>`.
    fn install_snapshot(
        &self,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<LeaderRpcAnswer, String>> + Send;

    /// Handle a write a follower forwarded to this node (see
    /// [`ClusterEngine`](crate::cluster::ClusterEngine)'s write path).
    ///
    /// Payload is a JSON-encoded [`RaftCommand`](crate::cluster::RaftCommand);
    /// the answer is a JSON-encoded
    /// [`ForwardedWriteOutcome`](crate::cluster::ForwardedWriteOutcome). Every
    /// refusal the receiver decides on travels in-band in that outcome, so an
    /// `Err` here means only that the answer could not be encoded.
    fn forward_write(
        &self,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;

    /// What this node says about itself when the leader asks before a
    /// promotion (`GetNodeInfo`, `cluster-membership-changes` design
    /// decision 3): its configured node ID, its cluster ID, its build
    /// version and whether it can unwrap the system realm's global signing
    /// key. An `Err` is a node that cannot answer yet.
    fn node_info(&self) -> impl std::future::Future<Output = Result<NodeInfo, String>> + Send;

    /// Handle an `/admin/cluster/members` call a follower forwarded to this
    /// node (`cluster-membership-changes` task 3.2).
    ///
    /// Payload is a CBOR-encoded
    /// [`MembersCall`](crate::cluster::members::MembersCall); the answer is
    /// a CBOR-encoded
    /// [`ForwardedMembersOutcome`](crate::cluster::members::ForwardedMembersOutcome).
    /// Every refusal the receiver decides on travels in-band in that
    /// outcome, so an `Err` here means only that the call did not decode or
    /// the answer could not be encoded.
    fn forward_membership_change(
        &self,
        payload: &[u8],
    ) -> impl std::future::Future<Output = Result<Vec<u8>, String>> + Send;
}

/// Raft's answer to an RPC only a leader sends (`AppendEntries`,
/// `InstallSnapshot`).
#[derive(Debug)]
pub struct LeaderRpcAnswer {
    /// The encoded answer.
    pub payload: Vec<u8>,
    /// Whether Raft accepted the RPC: an `AppendEntries` it answered with
    /// success, or a snapshot chunk from a leader whose vote is not below
    /// this node's. Only an accepted RPC makes a node without a cluster ID
    /// adopt the one it carried.
    pub accepted: bool,
    /// This node's read-gate clock once it made the answer to an
    /// `AppendEntries`, sent with it for the leader to echo in its next
    /// request (#957); `None` for a snapshot chunk.
    pub follower_stamp: Option<FollowerStamp>,
}

// ── RaftRpcHandler ────────────────────────────────────────────────────────────

/// How often a node logs a refused peer RPC at `WARN`; the others in between
/// go to `DEBUG`. A refused peer retries every heartbeat.
const REFUSAL_WARN_INTERVAL_MS: u64 = 30_000;

/// tonic service handler that checks each request's peer identity, then
/// forwards it to an [`IncomingRpcDispatch`].
#[derive(Clone)]
pub struct RaftRpcHandler<D> {
    dispatch: Arc<D>,
    /// This node's ID: every RPC must name it as its target.
    node_id: u64,
    /// When this handler was made; the base of `last_refusal_warn_ms`.
    started: Instant,
    /// Milliseconds after `started` of the last refusal logged at `WARN`
    /// (`u64::MAX` before the first).
    last_refusal_warn_ms: Arc<AtomicU64>,
}

impl<D: IncomingRpcDispatch> RaftRpcHandler<D> {
    /// Creates a handler for node `node_id`, wrapping the given dispatcher.
    pub fn new(node_id: u64, dispatch: Arc<D>) -> Self {
        Self {
            dispatch,
            node_id,
            started: Instant::now(),
            last_refusal_warn_ms: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }

    /// Checks a peer RPC's identity before it is served
    /// (`cluster-membership-changes` design decision 5): the sender's
    /// certificate, its claimed node ID, the target node ID, the cluster ID
    /// and the sender's standing in this node's membership. Returns the
    /// cluster ID a node without one adopts if Raft accepts the RPC
    /// ([`Self::adopt_if_accepted`]), pristine or a member (#966).
    ///
    /// Runs before the dispatcher sees the RPC, so a refused RPC never
    /// reaches Raft and never counts as contact for the read gate (design
    /// decision 12).
    ///
    /// # Errors
    ///
    /// The refusal as the gRPC status the sender gets.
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

    /// Adopts, and persists, the cluster ID a node without one was offered
    /// ([`Self::admit`]) once Raft has accepted the leader RPC that carried
    /// it, before the RPC is answered (design decision 5: the ID comes from
    /// a leader). An RPC that does not decode, or that Raft rejects, adopts
    /// nothing: one bad RPC from any peer the cluster CA signed cannot tie
    /// the node to another cluster.
    ///
    /// The adoption runs on a task of its own, which this awaits (#966).
    /// The leader drops this handler when its RPC times out (one heartbeat),
    /// and a dropped handler must not stop the adoption between the write to
    /// `raft.db` and the ID held in memory. The answer still waits for it,
    /// so a leader never hears back before the ID is on disk.
    ///
    /// # Errors
    ///
    /// `UNAVAILABLE` when the cluster ID could not be persisted, and
    /// `WRONG_CLUSTER` when another leader's ID was adopted first.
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

    /// Logs a refusal (at `WARN` at most once per
    /// [`REFUSAL_WARN_INTERVAL_MS`]) and returns its status.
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

/// A peer RPC that passed [`RaftRpcHandler::admit`].
#[derive(Debug)]
pub(crate) struct Admitted {
    /// Who sent it, to whom, in which cluster.
    claim: PeerClaim,
    /// The cluster ID a node without one adopts if Raft accepts the RPC.
    offered: Option<ClusterId>,
}

impl<D: IncomingRpcDispatch> RaftRpcHandler<D> {
    /// Serves an `AppendEntries` whose metadata and client certificates are
    /// given apart from its body (tests have no TLS connection to take them
    /// from).
    pub(crate) async fn serve_append_entries(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: AppendEntriesRequest,
    ) -> Result<AppendEntriesResponse, Status> {
        // Taken before the identity check: the read gate dates the contact
        // from the request's echo, which no stamp of this node can make
        // later than this (#957).
        let arrived = Instant::now();
        let rpc = PeerRpc::AppendEntries;
        let admitted = self.admit(metadata, peer_certs, rpc)?;
        debug!("received AppendEntries from peer");
        let echo = request.follower_stamp_echo.map(|e| FollowerStamp {
            process_epoch: e.process_epoch,
            monotonic_ms: e.monotonic_ms,
        });
        let answer = self
            .dispatch
            .append_entries(
                &request.payload,
                request.leader_quorum_ack_age_ms,
                echo,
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
            follower_stamp: answer.follower_stamp.map(|stamp| rpc::FollowerStamp {
                process_epoch: stamp.process_epoch,
                monotonic_ms: stamp.monotonic_ms,
            }),
        })
    }

    /// Serves a `Vote` (see [`Self::serve_append_entries`]).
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

    /// Serves an `InstallSnapshot` chunk (see [`Self::serve_append_entries`]).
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

    /// Serves a `ForwardWrite` (see [`Self::serve_append_entries`]).
    pub(crate) async fn serve_forward_write(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: ForwardWriteRequest,
    ) -> Result<ForwardWriteResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::ForwardWrite)?;
        debug!("received ForwardWrite from peer");
        self.dispatch
            .forward_write(&request.payload)
            .await
            .map(|payload| ForwardWriteResponse { payload })
            .map_err(|e| {
                warn!(error = %e, "ForwardWrite dispatch error");
                Status::internal(e)
            })
    }

    /// Serves a `ForwardMembershipChange` (see [`Self::serve_append_entries`]).
    pub(crate) async fn serve_forward_membership_change(
        &self,
        metadata: &MetadataMap,
        peer_certs: Option<&[CertificateDer<'static>]>,
        request: ForwardMembershipChangeRequest,
    ) -> Result<ForwardMembershipChangeResponse, Status> {
        self.admit(metadata, peer_certs, PeerRpc::ForwardMembershipChange)?;
        debug!("received ForwardMembershipChange from peer");
        self.dispatch
            .forward_membership_change(&request.payload)
            .await
            .map(|payload| ForwardMembershipChangeResponse { payload })
            .map_err(|e| {
                warn!(error = %e, "ForwardMembershipChange dispatch error");
                Status::internal(e)
            })
    }

    /// Serves a `GetNodeInfo` (see [`Self::serve_append_entries`]).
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

// ── serve ─────────────────────────────────────────────────────────────────────

/// Starts the Raft peer gRPC server bound to `config.peer_address`.
///
/// Requires `tls_cert_path`, `tls_key_path`, and `tls_ca_cert_path` to be
/// readable PEM files. Enforces mutual TLS — unauthenticated peers are
/// rejected at the TLS handshake.
///
/// Returns when the server shuts down (caller should run this in a task).
pub async fn serve<D: IncomingRpcDispatch>(
    config: &ClusterConfig,
    dispatch: Arc<D>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_with_shutdown(config, dispatch, std::future::pending()).await
}

/// Variant of [`serve`] that stops accepting peer RPCs and returns once
/// `shutdown` resolves (GA audit 2026-09-28 L24: the peer server used to run
/// until the process exited, outside the graceful drain).
///
/// # Errors
///
/// Returns an error when [`PeerServer::bind`] fails or the server fails.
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

/// The Raft peer gRPC server, bound and ready to serve.
///
/// [`PeerServer::bind`] does every step that can fail on a bad config: it
/// reads the TLS material, parses `peer_address` and binds it. `serve` awaits
/// it before it spawns the server, so a node that cannot take part in the
/// cluster exits at start-up. The spawned task used to do all of this and
/// only log an error, and the node went on serving without a peer server.
pub struct PeerServer {
    server: Server,
    incoming: TcpIncoming,
    addr: SocketAddr,
    node_id: u64,
}

impl PeerServer {
    /// Reads the peer TLS material and binds `config.peer_address`.
    ///
    /// # Errors
    ///
    /// Returns an error, naming the file or the address, when a TLS file
    /// cannot be read, the TLS material is unusable, `peer_address` is not
    /// an IP address and port, or the bind fails (for example, port in use).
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
        // The settings tonic's own `serve` binds with: TCP_NODELAY on, no
        // keepalive.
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

    /// The bound address (useful when `peer_address` names port 0).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Serves peer RPCs until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Returns an error when the server fails.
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

// ── NoopDispatch (test helper) ────────────────────────────────────────────────

/// A no-op dispatcher that returns UNAVAILABLE for all RPCs.
///
/// Useful in tests and before the Raft engine is initialised.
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

    async fn forward_write(&self, _payload: &[u8]) -> Result<Vec<u8>, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn node_info(&self) -> Result<NodeInfo, String> {
        Err("Raft engine not initialised".to_string())
    }

    async fn forward_membership_change(&self, _payload: &[u8]) -> Result<Vec<u8>, String> {
        Err("Raft engine not initialised".to_string())
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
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
    /// The stamp [`FakeDispatch`] answers each `AppendEntries` with.
    const STAMP: FollowerStamp = FollowerStamp {
        process_epoch: 0xE,
        monotonic_ms: 4_200,
    };

    /// A dispatcher that records what reaches it. Node 1 and 2 are members,
    /// node 3 is retired, every other ID is not a member.
    struct FakeDispatch {
        identity: Arc<ClusterIdentity>,
        pristine: bool,
        served: AtomicUsize,
        /// The cluster ID `raft.db` held when an RPC reached the dispatcher.
        persisted_when_served: Mutex<Vec<Option<ClusterId>>>,
        /// When the identity check looked up a sender's standing.
        standing_looked_up: Mutex<Vec<Instant>>,
        /// The arrival time of each `AppendEntries`.
        arrivals: Mutex<Vec<Instant>>,
        /// The echo each `AppendEntries` carried.
        echoes: Mutex<Vec<Option<FollowerStamp>>>,
        /// How many RPCs had reached the dispatcher at each
        /// `expect_cluster_id`.
        expected_after: Mutex<Vec<usize>>,
        /// Holds each cluster-ID adoption, as a slow `raft.db` fsync does.
        hold: Option<AdoptionHold>,
    }

    /// A cluster-ID adoption that waits until the test releases it.
    struct AdoptionHold {
        /// Set to `true` once an adoption waits.
        reached: tokio::sync::watch::Sender<bool>,
        /// The adoption goes on once this is `true`.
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

        /// A leader RPC: `garbage` does not decode, `rejected` is one Raft
        /// refuses, anything else Raft accepts.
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

        async fn forward_write(&self, _: &[u8]) -> Result<Vec<u8>, String> {
            self.serve()
        }

        async fn node_info(&self) -> Result<NodeInfo, String> {
            self.serve()?;
            Ok(NodeInfo {
                node_id: 2,
                cluster_id: self.identity.get(),
                build_version: crate::cluster::BUILD_VERSION.to_string(),
                signing_key: crate::cluster::SigningKeyCheck::Unwrapped,
            })
        }

        async fn forward_membership_change(&self, _: &[u8]) -> Result<Vec<u8>, String> {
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
        }
    }

    /// Sends node 2 an `AppendEntries` from `source`, signed for `cert_node`.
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

    /// Task 1.1: each identity check refuses with its own code, a correct
    /// RPC is served, and no refused RPC reaches the dispatcher (so it never
    /// counts as contact for the read gate: design decision 12).
    #[tokio::test]
    async fn each_wrong_identity_is_refused_with_its_own_code() {
        let ca = TestCa::new();
        let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
        let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));

        let wrong_target = send(&handler, &ca, (Some(A), 1, 3), 1).await;
        assert_eq!(refusal(wrong_target), PeerRefusal::WrongNode);
        let wrong_cluster = send(&handler, &ca, (Some(B), 1, 2), 1).await;
        assert_eq!(refusal(wrong_cluster), PeerRefusal::WrongCluster);
        // A non-member is refused its forwarded calls only (#988).
        let non_member = handler
            .serve_forward_write(
                &metadata(Some(A), 7, 2),
                Some(&cert_of(&ca, 7)),
                ForwardWriteRequest { payload: vec![] },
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

    /// Task 1.1: every RPC kind is checked, not only `AppendEntries`.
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
            .serve_forward_write(&md, Some(&certs), ForwardWriteRequest { payload: vec![] })
            .await;
        let node_info = handler
            .serve_get_node_info(&md, Some(&certs), GetNodeInfoRequest {})
            .await;
        let members = handler
            .serve_forward_membership_change(
                &md,
                Some(&certs),
                ForwardMembershipChangeRequest { payload: vec![] },
            )
            .await;
        for status in [
            vote.err(),
            snapshot.err(),
            forward.err(),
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

    /// Sends node 2 one RPC of each kind, with `md` and `certs`. Returns
    /// each kind with its refusal, `None` when it was served.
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
                        .serve_forward_write(md, certs, ForwardWriteRequest { payload: vec![] })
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
                            ForwardMembershipChangeRequest { payload: vec![] },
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

    /// #988: a node that is behind holds a membership that may lack its
    /// current leader, or a voter that asks for its vote. It serves the Raft
    /// RPCs of a sender its membership lacks, and refuses that sender's
    /// forwarded write, forwarded membership call and preflight with
    /// `NOT_A_MEMBER`. A retired node is refused every RPC with `REMOVED`.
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

    /// Task 2.10: a `GetNodeInfo` that passes the identity checks gets the
    /// node's answer, and one that fails them never reaches the dispatcher.
    /// It is no leader RPC: a node without a cluster ID adopts none from it.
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

    /// `cluster-membership-changes` 3.2: a `ForwardMembershipChange` that
    /// passes the identity checks gets the dispatcher's answer, and one that
    /// fails them never reaches it. A follower sends it, so a node without a
    /// cluster ID adopts none from it.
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
                ForwardMembershipChangeRequest { payload: vec![] },
            )
            .await
            .expect("served");
        assert_eq!(
            pristine.cluster_id(),
            None,
            "ForwardMembershipChange made the node adopt"
        );
    }

    /// Task 1.2: a pristine node adopts the first cluster ID a leader sends
    /// it once Raft has accepted the RPC, has it in `raft.db` before the RPC
    /// is answered, and refuses another one after a restart.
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

            // A candidate's vote does not make a pristine node join.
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

    /// #961: a node without a cluster ID is told to expect one by each
    /// leader RPC that offers one, before the RPC reaches the dispatcher
    /// (Raft can name the leader before the ID is adopted), and also when
    /// Raft then rejects it. A vote and a leader that sends no ID (a cluster
    /// an older release formed) offer none. Since #966 a node that holds a
    /// membership is offered the ID too.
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

    /// Finding 4 on #955: an `AppendEntries`'s arrival is taken before the
    /// identity check, so the check's work (a pristine node's first contact
    /// also waits for a cluster-ID fsync) never moves it later. Since #957
    /// the contact is dated from the request's echo, and the arrival only
    /// bounds it: an echo after the arrival is no stamp of this node.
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

    /// #957: the server hands the dispatcher the stamp the request echoes,
    /// and answers with the dispatcher's stamp for the leader to echo next.
    #[tokio::test]
    async fn an_append_entries_carries_the_echo_in_and_the_stamp_out() {
        let ca = TestCa::new();
        let dispatch = FakeDispatch::new(ClusterIdentity::in_memory(Some(A)), false);
        let handler = RaftRpcHandler::new(2, Arc::clone(&dispatch));
        let certs = cert_of(&ca, 1);
        let echoed = rpc::FollowerStamp {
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
        let stamp = Some(rpc::FollowerStamp {
            process_epoch: STAMP.process_epoch,
            monotonic_ms: STAMP.monotonic_ms,
        });
        assert_eq!(answer.follower_stamp, stamp);
        assert_eq!(
            no_echo.follower_stamp, stamp,
            "answered without an echo too"
        );
    }

    /// Finding 2 on #955: an `AppendEntries` or `InstallSnapshot` that does
    /// not decode, or that Raft rejects, leaves a pristine node pristine,
    /// although its sender's certificate passed.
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

    /// #966: a node holds a membership but no cluster ID when its first
    /// adoption was cut off or its write failed: Raft appended the leader's
    /// entries first. It adopts the ID from a later leader RPC that Raft
    /// accepts, has it in `raft.db` before it answers, and wakes a write
    /// that waits to be forwarded. An RPC Raft rejects adopts nothing, and a
    /// leader that sends no ID (a cluster an older release formed) keeps
    /// being served. Once held, the ID never changes.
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

    /// #966: the leader drops the handler of an `AppendEntries` that
    /// outlives its timeout (one heartbeat, 250 ms), and a first append with
    /// a large batch and an fsync can. A handler dropped while the adoption
    /// runs must not cut it off between the write to `raft.db` and the ID
    /// held in memory, and the answer still waits for the adoption.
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
            // The handler is dropped here, as the leader's client drops an
            // RPC that timed out.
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

    /// Verifies the handler can be created and cloned (tonic requires Clone).
    #[test]
    fn handler_is_clone() {
        let handler = RaftRpcHandler::new(1, Arc::new(NoopDispatch));
        let _clone = handler.clone();
    }

    /// Verifies NoopDispatch returns an error rather than panicking.
    #[tokio::test]
    async fn noop_dispatch_returns_error() {
        let d = NoopDispatch;
        let result = d.append_entries(b"{}", None, None, Instant::now()).await;
        assert!(result.is_err());
    }
}
