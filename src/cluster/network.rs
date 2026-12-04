//! Outgoing Raft peer transport: implements openraft's `RaftNetworkFactory` and
//! `RaftNetwork` traits over tonic gRPC with mutual TLS.
//!
//! Each peer gets its own lazy `tonic::Channel` (created on first use and
//! cached thereafter). On any transport failure the channel is invalidated so
//! the next call attempts a fresh connection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openraft::{
    error::{
        InstallSnapshotError, NetworkError as OraftNetworkError, RPCError, RaftError, Unreachable,
    },
    network::{RPCOption, RaftNetwork, RaftNetworkFactory},
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    Vote,
};
use serde::Serialize;
use tonic::transport::{Channel, ClientTlsConfig, Identity};
use tracing::{debug, warn};

use crate::cluster::error::TransportError;
use crate::cluster::log_store::ClusterIdentity;
use crate::cluster::node_info::NodeInfo;
use crate::cluster::peer_identity::{NodeIdServerVerifier, PeerClaim, PeerRefusal};
use crate::cluster::read_gate::ReadGate;
use crate::cluster::removal::Removal;
use crate::cluster::rpc::{
    raft_service_client::RaftServiceClient, AppendEntriesRequest as GrpcAer,
    FollowerStamp as GrpcStamp, ForwardMembershipChangeRequest as GrpcFmc,
    ForwardWriteRequest as GrpcFwr, GetNodeInfoRequest as GrpcGni,
    InstallSnapshotRequest as GrpcIsr, VoteRequest as GrpcVr,
};
use crate::cluster::types::{FollowerStamp, HearthNode, HearthRaftConfig};
use crate::cluster::wire::{self, APPEND_BATCH_BYTES, MAX_PEER_MESSAGE_BYTES};

/// How long the leader waits for the answer to a snapshot chunk other than
/// the last: one 4 MiB write into the follower's snapshot file
/// (`cluster-file-snapshots`).
const SNAPSHOT_CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

// ── TLS credential bundle ────────────────────────────────────────────────────

/// PEM-encoded TLS credentials shared by all peer connections from this node.
#[allow(clippy::struct_field_names)]
pub(crate) struct TlsCredentials {
    pub(crate) cert_pem: Vec<u8>,
    pub(crate) key_pem: Vec<u8>,
    pub(crate) ca_pem: Vec<u8>,
}

// ── Fault injection ──────────────────────────────────────────────────────────

/// Drop-and-delay control over this node's **outbound** Raft RPCs, per peer.
///
/// This is the seam that lets a test partition a real, socket-backed cluster.
/// It exists because a failover test cannot be written any other way: killing
/// a leader's own gRPC server does not depose it (the leader is the one that
/// *dials*, so it keeps reaching its followers and keeps their leases alive),
/// and killing the followers' servers leaves nobody able to elect. What has to
/// be cut is the leader's outbound edge, which is exactly what this cuts. It
/// is the `FaultFs` pattern from `simulation/src/lib.rs` moved one layer up:
/// a real transport with a controllable failure surface, not a mock.
///
/// A partition is directional. To sever a link both ways, isolate each end
/// from the other:
///
/// ```text
/// leader_faults.isolate(follower_id);
/// follower_faults.isolate(leader_id);
/// ```
///
/// An isolated peer's RPCs are failed with
/// [`TransportError::InjectedPartition`] *before* the channel is touched, so
/// nothing reaches the socket and openraft sees the same `RPCError::Network`
/// it would see from an unreachable host. A delay is applied before the drop
/// check, so a peer can be both slow and reachable.
///
/// A peer's log can also be cut at a membership entry, so a test holds a
/// membership change between its joint and its uniform entry on the peers
/// it picks, however slow the host is: see
/// [`Self::withhold_after_next_membership`].
///
/// Production never constructs one: [`HearthNetworkFactory::new`] leaves the
/// slot `None` and the gate is a null check on an `Option`.
#[derive(Debug, Default)]
pub struct PeerFaults {
    state: Mutex<FaultState>,
}

#[derive(Debug, Default)]
struct FaultState {
    isolated: HashSet<u64>,
    delays: HashMap<u64, Duration>,
    /// Peers whose replies to a forwarded write are discarded after they
    /// arrive, as if the connection dropped once the leader had answered.
    lost_forward_replies: HashSet<u64>,
    /// Forwarded writes put on the wire, per peer.
    forwards_sent: HashMap<u64, u64>,
    /// Peers whose log is cut at a membership entry.
    cuts: HashMap<u64, LogCut>,
}

/// Where a peer's log is cut: at the next membership entry this node sends
/// it, or just after that entry.
#[derive(Debug, Clone, Copy)]
struct LogCut {
    /// Whether the peer still gets the membership entry itself.
    keeps_membership: bool,
    /// The index of the first entry withheld, once the membership entry
    /// has been sent.
    from: Option<u64>,
}

impl PeerFaults {
    /// A fresh injector with no faults armed.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Drop every outbound RPC to `peer` until [`Self::heal`] is called.
    pub fn isolate(&self, peer: u64) {
        self.with_state(|s| {
            s.isolated.insert(peer);
        });
    }

    /// Stop dropping outbound RPCs to `peer`.
    pub fn heal(&self, peer: u64) {
        self.with_state(|s| {
            s.isolated.remove(&peer);
        });
    }

    /// Clear every drop, every delay, every log cut and every lost-reply
    /// fault.
    pub fn heal_all(&self) {
        self.with_state(|s| {
            s.isolated.clear();
            s.delays.clear();
            s.lost_forward_replies.clear();
            s.cuts.clear();
        });
    }

    /// Withhold from `peer` every log entry after the next membership entry
    /// this node sends it, until [`Self::heal_all`]: `peer` gets that entry
    /// and every entry before it. Arm it once `peer` holds every membership
    /// entry already in this node's log.
    ///
    /// Each `AppendEntries` to `peer` is cut before the first entry
    /// withheld. One with no entry left still goes, empty, so `peer` keeps
    /// hearing from its leader and starts no election; openraft is then told
    /// `peer` is unreachable, and backs off before it sends the entries
    /// again. Snapshots are not cut.
    pub fn withhold_after_next_membership(&self, peer: u64) {
        self.cut_at_next_membership(peer, true);
    }

    /// Withhold from `peer` the next membership entry this node sends it,
    /// and every entry after it, until [`Self::heal_all`]. Otherwise as
    /// [`Self::withhold_after_next_membership`].
    pub fn withhold_from_next_membership(&self, peer: u64) {
        self.cut_at_next_membership(peer, false);
    }

    fn cut_at_next_membership(&self, peer: u64, keeps_membership: bool) {
        self.with_state(|s| {
            let cut = LogCut {
                keeps_membership,
                from: None,
            };
            s.cuts.insert(peer, cut);
        });
    }

    /// Cuts `entries`, bound for `peer`, before the first entry withheld
    /// from it, and reports whether it cut any.
    fn withhold(&self, peer: u64, entries: &mut Vec<openraft::Entry<HearthRaftConfig>>) -> bool {
        let Ok(mut s) = self.state.lock() else {
            // Fail closed, as `plan` does: a poisoned injector withholds all.
            let cut = !entries.is_empty();
            entries.clear();
            return cut;
        };
        let Some(cut) = s.cuts.get_mut(&peer) else {
            return false;
        };
        if cut.from.is_none() {
            cut.from = entries
                .iter()
                .find(|e| matches!(e.payload, openraft::EntryPayload::Membership(_)))
                .map(|e| e.log_id.index + u64::from(cut.keeps_membership));
        }
        let Some(from) = cut.from else {
            return false;
        };
        let kept = entries.iter().take_while(|e| e.log_id.index < from).count();
        let cut_any = kept < entries.len();
        entries.truncate(kept);
        cut_any
    }

    /// Discard the reply to every write this node forwards to `peer`, after
    /// the peer has sent it: the request is delivered and served, and the
    /// forwarding node sees the connection fail. This is the one case where a
    /// forwarded write's outcome is unknowable, which is what makes it the
    /// case an exactly-once test has to exercise.
    pub fn lose_forward_replies(&self, peer: u64) {
        self.with_state(|s| {
            s.lost_forward_replies.insert(peer);
        });
    }

    /// How many writes this node has put on the wire to `peer` as a
    /// forwarded write (lost replies included, isolated attempts excluded).
    #[must_use]
    pub fn forwards_sent(&self, peer: u64) -> u64 {
        match self.state.lock() {
            Ok(s) => s.forwards_sent.get(&peer).copied().unwrap_or(0),
            Err(_) => 0,
        }
    }

    /// Delay every outbound RPC to `peer` by `delay` before sending it.
    pub fn delay(&self, peer: u64, delay: Duration) {
        self.with_state(|s| {
            s.delays.insert(peer, delay);
        });
    }

    /// Whether outbound RPCs to `peer` are currently being dropped.
    #[must_use]
    pub fn is_isolated(&self, peer: u64) -> bool {
        self.plan(peer).0
    }

    /// Reads the fault plan for `peer` under one short lock. The guard is
    /// dropped before the caller awaits anything.
    fn plan(&self, peer: u64) -> (bool, Option<Duration>) {
        match self.state.lock() {
            Ok(s) => (s.isolated.contains(&peer), s.delays.get(&peer).copied()),
            // A poisoned injector must not silently become "no faults": that
            // would make a partition test pass for the wrong reason. Fail
            // closed — treat the peer as isolated.
            Err(_) => (true, None),
        }
    }

    /// Applies any injected delay to `peer`, then fails with
    /// [`TransportError::InjectedPartition`] if it is isolated once the delay
    /// is over: a peer isolated while an RPC waits gets nothing more. The
    /// lock is released before the delay is awaited.
    async fn gate(&self, peer: u64) -> Result<(), TransportError> {
        if let (_, Some(d)) = self.plan(peer) {
            tokio::time::sleep(d).await;
        }
        let (isolated, _) = self.plan(peer);
        if isolated {
            debug!(node_id = peer, "outbound RPC dropped by injected partition");
            return Err(TransportError::InjectedPartition(peer));
        }
        Ok(())
    }

    /// Records a forwarded write put on the wire to `peer` and reports
    /// whether its reply is to be discarded.
    fn on_forward_sent(&self, peer: u64) -> bool {
        match self.state.lock() {
            Ok(mut s) => {
                *s.forwards_sent.entry(peer).or_insert(0) += 1;
                s.lost_forward_replies.contains(&peer)
            }
            // Fail closed, as `plan` does: a poisoned injector loses the reply.
            Err(_) => true,
        }
    }

    fn with_state(&self, f: impl FnOnce(&mut FaultState)) {
        if let Ok(mut s) = self.state.lock() {
            f(&mut s);
        }
    }
}

// ── LocalIdentity ────────────────────────────────────────────────────────────

/// This node's side of every peer RPC's identity metadata.
struct LocalIdentity {
    node_id: u64,
    cluster_identity: Arc<ClusterIdentity>,
}

impl LocalIdentity {
    /// `body` as a request to `target`, carrying this node's claim.
    fn request<T>(&self, target: u64, body: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(body);
        PeerClaim {
            cluster_id: self.cluster_identity.get(),
            source: self.node_id,
            target,
        }
        .stamp(request.metadata_mut());
        request
    }
}

/// Logs a peer's refusal of this node's RPCs at `WARN` when its code differs
/// from the last one logged for that peer, so a peer that refuses every
/// heartbeat logs once, not every 250 ms. A `REMOVED` refusal also tells
/// this node's [`Removal`] (`cluster-membership-changes` design decision 6).
struct RefusalReporter {
    last: Mutex<Option<PeerRefusal>>,
    removal: Option<Arc<Removal>>,
}

impl RefusalReporter {
    fn new(removal: Option<Arc<Removal>>) -> Self {
        Self {
            last: Mutex::new(None),
            removal,
        }
    }

    fn report(&self, target: u64, addr: &str, status: &tonic::Status) {
        let Some(refusal) = PeerRefusal::from_status(status) else {
            return;
        };
        if refusal == PeerRefusal::Removed {
            if let Some(removal) = &self.removal {
                removal.told();
            }
        }
        let Ok(mut last) = self.last.lock() else {
            return;
        };
        if *last != Some(refusal) {
            *last = Some(refusal);
            warn!(
                node_id = target,
                addr = %addr,
                refusal = refusal.code(),
                message = status.message(),
                "peer refused this node's RPC (logged once per code)"
            );
        }
    }
}

// ── Peer acknowledgements ────────────────────────────────────────────────────

/// When each peer last acknowledged this node as leader: the send time of
/// the latest `AppendEntries` it answered, and the vote that request
/// carried.
///
/// openraft 0.9 reports only when a quorum last acknowledged the leader, not
/// each follower; the membership planner needs each member's
/// (`cluster-membership-changes` design decision 7, "acknowledged the
/// leader"). Every peer client of this node writes it; the membership
/// operations read it. Off the hot path: a write per `AppendEntries` answer.
#[derive(Debug, Default)]
pub(crate) struct PeerAcks {
    acks: Mutex<HashMap<u64, (Vote<u64>, Instant)>>,
}

impl PeerAcks {
    /// Records that `peer` answered an `AppendEntries` sent at `sent` under
    /// `vote`. Keeps the newest vote, and under it the latest send time: a
    /// late answer never moves the record back.
    pub(crate) fn record(&self, peer: u64, vote: Vote<u64>, sent: Instant) {
        let Ok(mut acks) = self.acks.lock() else {
            return;
        };
        let newer = match acks.get(&peer) {
            None => true,
            Some((held, at)) if *held == vote => sent > *at,
            Some((held, _)) => vote > *held,
        };
        if newer {
            acks.insert(peer, (vote, sent));
        }
    }

    /// The peers whose latest acknowledgement is of `vote`, for a request
    /// sent at or after `since`.
    pub(crate) fn acknowledged_since(&self, vote: &Vote<u64>, since: Instant) -> BTreeSet<u64> {
        let Ok(acks) = self.acks.lock() else {
            return BTreeSet::new();
        };
        acks.iter()
            .filter(|(_, (held, at))| held == vote && *at >= since)
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// Each peer's latest acknowledgement of `vote`: the send time of the
    /// latest `AppendEntries` under it that the peer answered.
    pub(crate) fn latest(&self, vote: &Vote<u64>) -> BTreeMap<u64, Instant> {
        let Ok(acks) = self.acks.lock() else {
            return BTreeMap::new();
        };
        acks.iter()
            .filter(|(_, (held, _))| held == vote)
            .map(|(peer, (_, at))| (*peer, *at))
            .collect()
    }
}

/// Whether a follower's answer to an `AppendEntries` acknowledges the leader
/// that sent it: any answer but a higher vote. A conflict still accepted the
/// leader's vote; only its log did not match.
fn acknowledges(resp: &AppendEntriesResponse<u64>) -> bool {
    !matches!(resp, AppendEntriesResponse::HigherVote(_))
}

// ── HearthNetworkFactory ─────────────────────────────────────────────────────

/// Creates per-peer gRPC connections on demand.
///
/// Implements [`openraft::network::RaftNetworkFactory`] — openraft calls
/// `new_client(target, node)` whenever it needs a connection to a peer.
pub struct HearthNetworkFactory {
    creds: Arc<TlsCredentials>,
    /// Who this node is: every RPC carries its node ID and cluster ID.
    local: Arc<LocalIdentity>,
    /// Test-only outbound-RPC fault injector. `None` on every node built by
    /// `ClusterEngine::build_clustered`, which is the only constructor
    /// `serve` reaches.
    faults: Option<Arc<PeerFaults>>,
    /// This node's read gate: the source of the quorum-acknowledgement age
    /// every `AppendEntries` carries. `None` sends no age, which a follower
    /// counts as no contact.
    read_gate: Option<Arc<ReadGate>>,
    /// Each peer's latest acknowledgement of this node as leader, written by
    /// every peer client this factory makes.
    acks: Arc<PeerAcks>,
    /// Told when a peer answers this node `REMOVED`. `None` tells nothing.
    removal: Option<Arc<Removal>>,
}

impl HearthNetworkFactory {
    /// Creates a new factory for node `node_id` from PEM-encoded certificate
    /// material.
    ///
    /// `cert_pem` and `key_pem` are this node's identity presented to peers;
    /// the certificate must name `node_id` (URI SAN `urn:hearth:node:<id>`).
    /// `ca_pem` is the CA used to verify peer certificates. Every RPC carries
    /// `node_id`, the target's node ID and `cluster_identity`'s cluster ID
    /// (`cluster-membership-changes` design decision 5).
    pub fn new(
        node_id: u64,
        cluster_identity: Arc<ClusterIdentity>,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        ca_pem: Vec<u8>,
    ) -> Self {
        Self {
            creds: Arc::new(TlsCredentials {
                cert_pem,
                key_pem,
                ca_pem,
            }),
            local: Arc::new(LocalIdentity {
                node_id,
                cluster_identity,
            }),
            faults: None,
            read_gate: None,
            acks: Arc::default(),
            removal: None,
        }
    }

    /// Each peer's latest acknowledgement of this node as leader (see
    /// [`PeerAcks`]).
    pub(crate) fn peer_acks(&self) -> Arc<PeerAcks> {
        Arc::clone(&self.acks)
    }

    /// Routes every outbound RPC this factory's peers send through `faults`.
    ///
    /// Test-only. See [`PeerFaults`].
    #[must_use]
    pub fn with_peer_faults(mut self, faults: Arc<PeerFaults>) -> Self {
        self.faults = Some(faults);
        self
    }
    /// Sends `gate`'s quorum-acknowledgement age with every `AppendEntries`.
    #[must_use]
    pub(crate) fn with_read_gate(mut self, gate: Arc<ReadGate>) -> Self {
        self.read_gate = Some(gate);
        self
    }

    /// Tells `removal` when a peer answers any RPC of this node `REMOVED`.
    #[must_use]
    pub(crate) fn with_removal(mut self, removal: Arc<Removal>) -> Self {
        self.removal = Some(removal);
        self
    }

    /// A client for forwarding this node's writes to the leader, over the
    /// same mTLS identity (and, in tests, the same fault injector) as the
    /// Raft peer RPCs.
    pub(crate) fn leader_forwarder(&self) -> LeaderForwarder {
        LeaderForwarder {
            creds: Arc::clone(&self.creds),
            local: Arc::clone(&self.local),
            faults: self.faults.clone(),
            channel: Mutex::new(None),
            refusals: RefusalReporter::new(self.removal.clone()),
        }
    }

    /// A client for forwarding this node's `/admin/cluster/members` calls
    /// to the leader (`ForwardMembershipChange`), over the same mTLS
    /// identity and fault injector as the Raft peer RPCs.
    pub(crate) fn members_forwarder(&self) -> MembersForwarder {
        MembersForwarder {
            creds: Arc::clone(&self.creds),
            local: Arc::clone(&self.local),
            faults: self.faults.clone(),
            refusals: RefusalReporter::new(self.removal.clone()),
        }
    }

    /// A client for asking a learner about itself before a promotion
    /// (`GetNodeInfo`), over the same mTLS identity and fault injector as
    /// the Raft peer RPCs.
    pub(crate) fn node_info_client(&self) -> NodeInfoClient {
        NodeInfoClient {
            creds: Arc::clone(&self.creds),
            local: Arc::clone(&self.local),
            faults: self.faults.clone(),
            removal: self.removal.clone(),
        }
    }
}

impl RaftNetworkFactory<HearthRaftConfig> for HearthNetworkFactory {
    type Network = HearthPeerNetwork;

    async fn new_client(&mut self, target: u64, node: &HearthNode) -> HearthPeerNetwork {
        debug!(node_id = target, addr = %node.addr, "allocating peer network slot");
        HearthPeerNetwork {
            target,
            addr: node.addr.clone(),
            creds: Arc::clone(&self.creds),
            local: Arc::clone(&self.local),
            channel: Mutex::new(None),
            faults: self.faults.clone(),
            read_gate: self.read_gate.clone(),
            acks: Arc::clone(&self.acks),
            reported_older_build: std::sync::atomic::AtomicBool::new(false),
            refusals: RefusalReporter::new(self.removal.clone()),
            echo: None,
        }
    }
}

// ── HearthPeerNetwork ────────────────────────────────────────────────────────

/// gRPC connection to a single Raft peer.
///
/// Implements [`openraft::network::RaftNetwork`] — openraft calls the RPC
/// methods on this struct when it needs to replicate entries or vote.
///
/// The underlying [`Channel`] is lazily established and cached. Any transport
/// error invalidates the cache so the next call attempts a reconnect.
pub struct HearthPeerNetwork {
    target: u64,
    addr: String,
    creds: Arc<TlsCredentials>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    local: Arc<LocalIdentity>,
    /// Cached tonic `Channel`.
    ///
    /// Lock is held only long enough to clone the channel value — NEVER across
    /// an `.await`. Drop the guard, then await the cloned channel.
    channel: Mutex<Option<Channel>>,
    /// Test-only fault injector; `None` in production. See [`PeerFaults`].
    faults: Option<Arc<PeerFaults>>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    read_gate: Option<Arc<ReadGate>>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    acks: Arc<PeerAcks>,
    /// Set once this peer has been reported as unable to decode our log.
    reported_older_build: std::sync::atomic::AtomicBool,
    /// The last refusal code this peer answered with that was logged.
    refusals: RefusalReporter,
    /// The [`FollowerStamp`] of the peer's latest `AppendEntries` answer to
    /// this client, echoed in each request it sends next. openraft builds a
    /// request on one client only after the previous call returned, so the
    /// echo is older than the request and the commit index it carries (#957).
    /// A new client (a new leadership) has none: the peer counts no contact
    /// until one round trip.
    echo: Option<FollowerStamp>,
}

impl HearthPeerNetwork {
    /// Returns the cached channel, or establishes a fresh mTLS connection.
    async fn get_or_connect(&self) -> Result<Channel, TransportError> {
        let cached = self
            .channel
            .lock()
            .map_err(|e| TransportError::Internal(e.to_string()))?
            .clone();

        if let Some(ch) = cached {
            return Ok(ch);
        }

        // Lock fully dropped before this await.
        let ch = self.connect_mtls().await?;

        // Store for next call; concurrent connections are harmless.
        if let Ok(mut guard) = self.channel.lock() {
            *guard = Some(ch.clone());
        }
        Ok(ch)
    }

    /// Opens a new mTLS-secured tonic channel to this peer.
    async fn connect_mtls(&self) -> Result<Channel, TransportError> {
        connect_mtls(&self.creds, self.target, &self.addr).await
    }

    /// Applies any injected delay, then fails the call if this peer is
    /// currently isolated. A no-op (one `Option` check) when no injector is
    /// installed, which is every production node.
    async fn gate(&self) -> Result<(), TransportError> {
        match self.faults.as_ref() {
            Some(faults) => faults.gate(self.target).await,
            None => Ok(()),
        }
    }

    /// Logs, once per peer, that `status` shows the peer runs an older build
    /// that cannot decode a Raft command this build writes. Replication to it
    /// retries for ever and never succeeds; a rolling upgrade is not
    /// supported (see `docs/guides/upgrading.md`).
    fn report_older_build(&self, status: &tonic::Status) {
        if is_unknown_command_refusal(status)
            && !self
                .reported_older_build
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::error!(
                node_id = self.target,
                addr = %self.addr,
                "peer cannot decode this node's Raft log: it runs an older Hearth build. \
                 Mixed-version clusters are not supported — replication to it is stalled. \
                 Stop every node and start them all on the same build (full-cluster \
                 restart); see the upgrading guide"
            );
        }
    }

    /// Drops the cached channel so the next call reconnects.
    fn invalidate_channel(&self) {
        if let Ok(mut guard) = self.channel.lock() {
            *guard = None;
            debug!(node_id = self.target, addr = %self.addr, "peer channel invalidated");
        }
    }
}

// ── RaftNetwork impl ─────────────────────────────────────────────────────────

impl RaftNetwork<HearthRaftConfig> for HearthPeerNetwork {
    /// Sends `rpc`, or — when its entries would make the message larger than
    /// [`APPEND_BATCH_BYTES`] — the longest prefix that fits (at least one
    /// entry), reporting the rest as openraft's `PartialSuccess` so it sends
    /// them next. A follower clamps its commit index to the entries it has
    /// accepted, so `leader_commit` needs no adjustment.
    async fn append_entries(
        &mut self,
        mut rpc: AppendEntriesRequest<HearthRaftConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, HearthNode, RaftError<u64>>> {
        self.gate().await.map_err(net_err)?;
        let vote = rpc.vote;
        let withheld = self
            .faults
            .as_ref()
            .is_some_and(|faults| faults.withhold(self.target, &mut rpc.entries));
        let sent_through = match fit_append_batch(&mut rpc).map_err(net_err)? {
            None if withheld => rpc.entries.last().map(|e| e.log_id),
            fitted => fitted,
        };
        let payload = encode_bounded(&rpc).map_err(net_err)?;
        let ch = self.get_or_connect().await.map_err(net_err)?;
        let mut client = RaftServiceClient::new(ch)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);

        // Read last, just before sending: the age is never younger than it is.
        let leader_quorum_ack_age_ms = self
            .read_gate
            .as_ref()
            .and_then(|gate| gate.quorum_ack_age_ms());
        let follower_stamp_echo = self.echo.map(|e| GrpcStamp {
            process_epoch: e.process_epoch,
            monotonic_ms: e.monotonic_ms,
        });
        let request = self.local.request(
            self.target,
            GrpcAer {
                payload,
                leader_quorum_ack_age_ms,
                follower_stamp_echo,
            },
        );
        let sent = Instant::now();
        let resp = client
            .append_entries(request)
            .await
            .map_err(|e| {
                self.invalidate_channel();
                self.report_older_build(&e);
                self.refusals.report(self.target, &self.addr, &e);
                net_err(TransportError::Rpc(e))
            })?
            .into_inner();

        if let Some(stamp) = resp.follower_stamp {
            self.echo = Some(FollowerStamp {
                process_epoch: stamp.process_epoch,
                monotonic_ms: stamp.monotonic_ms,
            });
        }
        let resp: AppendEntriesResponse<u64> =
            wire::decode(&resp.payload).map_err(|e| net_err(TransportError::Deserialize(e)))?;
        if acknowledges(&resp) {
            self.acks.record(self.target, vote, sent);
        }
        Ok(match (resp, sent_through) {
            (AppendEntriesResponse::Success, Some(last)) => {
                AppendEntriesResponse::PartialSuccess(Some(last))
            }
            // Every entry was withheld, so the request went as a heartbeat.
            (AppendEntriesResponse::Success, None) if withheld => {
                return Err(unreachable(TransportError::InjectedPartition(self.target)));
            }
            (other, _) => other,
        })
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<HearthRaftConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, HearthNode, RaftError<u64, InstallSnapshotError>>,
    > {
        self.gate().await.map_err(net_err_ise)?;
        let last_chunk = rpc.done;
        let payload = encode_bounded(&wire::WireInstallSnapshot::from(rpc)).map_err(net_err_ise)?;
        let ch = self.get_or_connect().await.map_err(net_err_ise)?;
        let mut client = RaftServiceClient::new(ch)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);

        // openraft bounds every chunk by `install_snapshot_timeout`, sized
        // for the last chunk, whose answer waits for the follower's check
        // and restore. Any other chunk is one write: a follower that does not
        // answer it within `SNAPSHOT_CHUNK_TIMEOUT` is not waited for.
        let call = client.install_snapshot(self.local.request(self.target, GrpcIsr { payload }));
        let answer = if last_chunk {
            call.await
        } else {
            match tokio::time::timeout(SNAPSHOT_CHUNK_TIMEOUT, call).await {
                Ok(answer) => answer,
                Err(_) => {
                    self.invalidate_channel();
                    return Err(net_err_ise(TransportError::Timeout(SNAPSHOT_CHUNK_TIMEOUT)));
                }
            }
        };
        let resp = answer.map_err(|e| {
            self.invalidate_channel();
            self.refusals.report(self.target, &self.addr, &e);
            net_err_ise(TransportError::Rpc(e))
        })?;

        wire::decode(&resp.into_inner().payload)
            .map_err(|e| net_err_ise(TransportError::Deserialize(e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, HearthNode, RaftError<u64>>> {
        self.gate().await.map_err(net_err)?;
        let payload = encode_bounded(&rpc).map_err(net_err)?;
        let ch = self.get_or_connect().await.map_err(net_err)?;
        let mut client = RaftServiceClient::new(ch)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);

        let request = self.local.request(self.target, GrpcVr { payload });
        let resp = client.vote(request).await.map_err(|e| {
            self.invalidate_channel();
            self.refusals.report(self.target, &self.addr, &e);
            net_err(TransportError::Rpc(e))
        })?;

        wire::decode(&resp.into_inner().payload)
            .map_err(|e| net_err(TransportError::Deserialize(e)))
    }
}

/// Cuts `rpc`'s entries to the longest prefix whose encoding fits
/// [`APPEND_BATCH_BYTES`] (never fewer than one entry). Returns the last
/// entry kept when anything was cut.
fn fit_append_batch(
    rpc: &mut AppendEntriesRequest<HearthRaftConfig>,
) -> Result<Option<openraft::LogId<u64>>, TransportError> {
    let mut total = 0_usize;
    let mut keep = rpc.entries.len();
    for (i, entry) in rpc.entries.iter().enumerate() {
        total += wire::encoded_len(entry).map_err(TransportError::Serialize)?;
        if total > APPEND_BATCH_BYTES && i > 0 {
            keep = i;
            break;
        }
    }
    if keep == rpc.entries.len() {
        return Ok(None);
    }
    rpc.entries.truncate(keep);
    Ok(rpc.entries.last().map(|e| e.log_id))
}

/// Encodes a peer payload, refusing one the receiver would not accept.
fn encode_bounded<T: Serialize>(value: &T) -> Result<Vec<u8>, TransportError> {
    let payload = wire::encode(value).map_err(TransportError::Serialize)?;
    if payload.len() > MAX_PEER_MESSAGE_BYTES {
        return Err(TransportError::TooLarge(payload.len()));
    }
    Ok(payload)
}

// ── Leader forwarding (follower side) ────────────────────────────────────────

/// Why a forwarded write produced no answer from the leader.
///
/// The split is the whole point: only a write that provably never left this
/// node may be retried against another leader. Once the request may have been
/// delivered, the leader may have proposed it, and a conditional command
/// (`PutIfAbsent`, `IncrementU64`) applied twice is a different result.
#[derive(Debug)]
pub(crate) enum ForwardFailure {
    /// The request never left this node: the connection could not be
    /// established (or a test partition dropped it before the socket).
    NotSent(TransportError),
    /// The request may have reached the leader; its outcome is unknown.
    Unknown(TransportError),
    /// The leader does not serve `ForwardWrite` at all (gRPC
    /// `UNIMPLEMENTED`): it runs an older build. Nothing was proposed, but a
    /// retry cannot help — mixed-version clusters are unsupported.
    Unsupported(TransportError),
}

/// Follower-side client of the `ForwardWrite` peer RPC.
///
/// Holds one cached mTLS channel, to the leader it last forwarded to; a
/// change of leader or any failed call replaces it. It is authenticated
/// exactly like the Raft RPCs: this node's certificate, verified by the
/// leader against the cluster CA, and the leader's, verified against it here.
pub(crate) struct LeaderForwarder {
    creds: Arc<TlsCredentials>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    /// `(leader node id, address, channel)`. Lock held only to clone or
    /// replace the value — never across an `.await`.
    channel: Mutex<Option<(u64, String, Channel)>>,
    /// The last refusal code a leader answered with that was logged.
    refusals: RefusalReporter,
}

impl LeaderForwarder {
    /// Sends one serialized [`RaftCommand`](crate::cluster::types::RaftCommand)
    /// to `leader_id` at `addr` and returns the serialized
    /// [`ForwardedWriteOutcome`](crate::cluster::types::ForwardedWriteOutcome).
    ///
    /// `timeout` bounds the whole call; a call that exceeds it may still be
    /// served by the leader, so it is [`ForwardFailure::Unknown`].
    pub(crate) async fn forward(
        &self,
        leader_id: u64,
        addr: &str,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, ForwardFailure> {
        if let Some(faults) = self.faults.as_ref() {
            faults
                .gate(leader_id)
                .await
                .map_err(ForwardFailure::NotSent)?;
        }
        let channel = self
            .channel_to(leader_id, addr)
            .await
            .map_err(ForwardFailure::NotSent)?;
        let lose_reply = self
            .faults
            .as_ref()
            .is_some_and(|f| f.on_forward_sent(leader_id));

        let mut client = RaftServiceClient::new(channel)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);
        let request = self.local.request(leader_id, GrpcFwr { payload });
        let answer = tokio::time::timeout(timeout, client.forward_write(request)).await;
        let reply = match answer {
            Ok(Ok(resp)) => resp.into_inner().payload,
            Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => {
                return Err(ForwardFailure::Unsupported(TransportError::Rpc(status)));
            }
            Ok(Err(status)) => {
                self.invalidate(leader_id);
                self.refusals.report(leader_id, addr, &status);
                return Err(ForwardFailure::Unknown(TransportError::Rpc(status)));
            }
            Err(_) => {
                self.invalidate(leader_id);
                return Err(ForwardFailure::Unknown(TransportError::Timeout(timeout)));
            }
        };
        if lose_reply {
            self.invalidate(leader_id);
            return Err(ForwardFailure::Unknown(TransportError::InjectedLostReply(
                leader_id,
            )));
        }
        Ok(reply)
    }

    /// The cached channel to `leader_id`, or a fresh mTLS connection to it.
    async fn channel_to(&self, leader_id: u64, addr: &str) -> Result<Channel, TransportError> {
        let cached = self
            .channel
            .lock()
            .map_err(|e| TransportError::Internal(e.to_string()))?
            .as_ref()
            .filter(|(id, a, _)| *id == leader_id && a == addr)
            .map(|(_, _, ch)| ch.clone());
        if let Some(ch) = cached {
            return Ok(ch);
        }
        let ch = connect_mtls(&self.creds, leader_id, addr).await?;
        if let Ok(mut guard) = self.channel.lock() {
            *guard = Some((leader_id, addr.to_string(), ch.clone()));
        }
        Ok(ch)
    }

    /// Drops the cached channel if it points at `leader_id`.
    fn invalidate(&self, leader_id: u64) {
        if let Ok(mut guard) = self.channel.lock() {
            if guard.as_ref().is_some_and(|(id, _, _)| *id == leader_id) {
                *guard = None;
            }
        }
    }
}

// ── MembersForwarder ─────────────────────────────────────────────────────────

/// Follower-side client of the `ForwardMembershipChange` peer RPC: an
/// operator's `/admin/cluster/members` call, sent to the leader. A fresh
/// mTLS connection for each call: an operator makes them one at a time, so
/// there is no channel to keep. Its failures split as a forwarded write's
/// do ([`ForwardFailure`]): only a call that provably never left this node
/// may be sent to another leader.
pub(crate) struct MembersForwarder {
    creds: Arc<TlsCredentials>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    /// The last refusal code a leader answered with that was logged.
    refusals: RefusalReporter,
}

impl MembersForwarder {
    /// Sends one serialized [`MembersCall`](crate::cluster::members::MembersCall)
    /// to `leader_id` at `addr` and returns the serialized
    /// [`ForwardedMembersOutcome`](crate::cluster::members::ForwardedMembersOutcome).
    ///
    /// `timeout` bounds the call once it is sent; a call that exceeds it may
    /// still be served by the leader, so it is [`ForwardFailure::Unknown`].
    pub(crate) async fn forward(
        &self,
        leader_id: u64,
        addr: &str,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, ForwardFailure> {
        if let Some(faults) = self.faults.as_ref() {
            faults
                .gate(leader_id)
                .await
                .map_err(ForwardFailure::NotSent)?;
        }
        let channel = tokio::time::timeout(timeout, connect_mtls(&self.creds, leader_id, addr))
            .await
            .unwrap_or(Err(TransportError::Timeout(timeout)))
            .map_err(ForwardFailure::NotSent)?;
        let mut client = RaftServiceClient::new(channel)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);
        let request = self.local.request(leader_id, GrpcFmc { payload });
        match tokio::time::timeout(timeout, client.forward_membership_change(request)).await {
            Ok(Ok(resp)) => Ok(resp.into_inner().payload),
            Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => {
                Err(ForwardFailure::Unsupported(TransportError::Rpc(status)))
            }
            Ok(Err(status)) => {
                self.refusals.report(leader_id, addr, &status);
                Err(ForwardFailure::Unknown(TransportError::Rpc(status)))
            }
            Err(_) => Err(ForwardFailure::Unknown(TransportError::Timeout(timeout))),
        }
    }
}

// ── NodeInfoClient ───────────────────────────────────────────────────────────

/// Why a node gave no usable answer to `GetNodeInfo`.
#[derive(Debug)]
pub(crate) enum NodeInfoFailure {
    /// The node refused the call in its peer identity checks.
    Refused(PeerRefusal),
    /// The node does not serve `GetNodeInfo` (gRPC `UNIMPLEMENTED`): it runs
    /// an older build.
    Unsupported,
    /// No answer: the node could not be reached, did not answer in time,
    /// failed the call, or sent an answer that does not decode.
    NoAnswer(String),
}

impl std::fmt::Display for NodeInfoFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "the node refused the call: {refusal}"),
            Self::Unsupported => {
                f.write_str("the node does not serve GetNodeInfo (an older build)")
            }
            Self::NoAnswer(why) => write!(f, "no answer: {why}"),
        }
    }
}

/// Leader-side client of the `GetNodeInfo` peer RPC (the promotion
/// preflight). A fresh mTLS connection for each call: an operator's promote
/// or replace calls it once, so there is no channel to keep.
pub(crate) struct NodeInfoClient {
    creds: Arc<TlsCredentials>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    /// See [`HearthNetworkFactory`]'s field of the same name.
    removal: Option<Arc<Removal>>,
}

impl NodeInfoClient {
    /// Asks node `target` at `addr` about itself. `timeout` bounds the
    /// connection and the call together.
    pub(crate) async fn get(
        &self,
        target: u64,
        addr: &str,
        timeout: Duration,
    ) -> Result<NodeInfo, NodeInfoFailure> {
        let call = async {
            if let Some(faults) = self.faults.as_ref() {
                faults
                    .gate(target)
                    .await
                    .map_err(|e| NodeInfoFailure::NoAnswer(e.to_string()))?;
            }
            let channel = connect_mtls(&self.creds, target, addr)
                .await
                .map_err(|e| NodeInfoFailure::NoAnswer(e.to_string()))?;
            let mut client = RaftServiceClient::new(channel)
                .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);
            let request = self.local.request(target, GrpcGni {});
            match client.get_node_info(request).await {
                Ok(resp) => {
                    NodeInfo::from_response(resp.into_inner()).map_err(NodeInfoFailure::NoAnswer)
                }
                Err(status) => Err(self.failure(&status)),
            }
        };
        tokio::time::timeout(timeout, call)
            .await
            .unwrap_or_else(|_| {
                Err(NodeInfoFailure::NoAnswer(
                    TransportError::Timeout(timeout).to_string(),
                ))
            })
    }

    /// What a failed `GetNodeInfo` call answered. A `REMOVED` refusal also
    /// tells this node's [`Removal`], as it does for every other peer RPC.
    fn failure(&self, status: &tonic::Status) -> NodeInfoFailure {
        if status.code() == tonic::Code::Unimplemented {
            return NodeInfoFailure::Unsupported;
        }
        let Some(refusal) = PeerRefusal::from_status(status) else {
            return NodeInfoFailure::NoAnswer(status.to_string());
        };
        if refusal == PeerRefusal::Removed {
            if let Some(removal) = &self.removal {
                removal.told();
            }
        }
        NodeInfoFailure::Refused(refusal)
    }
}

/// Opens a new mTLS-secured tonic channel to peer `target` at `addr`.
async fn connect_mtls(
    creds: &TlsCredentials,
    target: u64,
    addr: &str,
) -> Result<Channel, TransportError> {
    let identity = Identity::from_pem(&creds.cert_pem, &creds.key_pem);
    // Verifies the chain to the cluster CA and the dialled address as
    // tonic's default does, and also that the certificate names `target`
    // (URI SAN `urn:hearth:node:<id>`): a node now listening at a dead
    // node's address is not taken for it.
    let verifier = NodeIdServerVerifier::new(&creds.ca_pem, target).map_err(TransportError::Tls)?;
    let tls = ClientTlsConfig::new().identity(identity);

    let endpoint = format!("https://{addr}");
    debug!(node_id = target, addr = %endpoint, "connecting to peer over mTLS");

    Channel::from_shared(endpoint.clone())
        .map_err(|e| TransportError::Connect(Box::new(e)))?
        .tls_config_with_verifier(tls, Arc::new(verifier))
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .connect()
        .await
        .map_err(|e| {
            // tonic's error says only "transport error"; the cause (here a
            // refused certificate) is in its source chain.
            let error = error_chain(&e);
            warn!(node_id = target, addr = %endpoint, %error, "peer connection failed");
            TransportError::Connect(error.into())
        })
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// `e` and each of its sources, joined by `": "`.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.ends_with(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

/// Whether `status` is a peer refusing an entry because it does not know one of
/// its [`RaftCommand`](crate::cluster::types::RaftCommand) variants — the peer
/// runs an older build. The receiving side maps its decode error to
/// `Status::internal` carrying serde's message verbatim.
fn is_unknown_command_refusal(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Internal && status.message().contains("unknown variant")
}

/// Wraps a [`TransportError`] as `RPCError::Network` for non-snapshot RPCs.
fn net_err<E: std::error::Error>(e: TransportError) -> RPCError<u64, HearthNode, E> {
    let io = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
    RPCError::Network(OraftNetworkError::new(&io))
}

/// Wraps a [`TransportError`] as `RPCError::Unreachable`, after which
/// openraft backs off before it calls the peer again.
fn unreachable<E: std::error::Error>(e: TransportError) -> RPCError<u64, HearthNode, E> {
    let io = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
    RPCError::Unreachable(Unreachable::new(&io))
}

/// Wraps a [`TransportError`] as `RPCError::Network` for `install_snapshot`.
fn net_err_ise(
    e: TransportError,
) -> RPCError<u64, HearthNode, RaftError<u64, InstallSnapshotError>> {
    let io = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
    RPCError::Network(OraftNetworkError::new(&io))
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::LogId;

    /// What a recording peer saw of each RPC's identity metadata.
    #[allow(clippy::expect_used)]
    mod recording_peer {
        use std::sync::Mutex;

        use tonic::{Request, Response, Status};

        use crate::cluster::peer_identity::PeerClaim;
        use crate::cluster::rpc::{
            raft_service_server::RaftService, AppendEntriesRequest, AppendEntriesResponse,
            ForwardMembershipChangeRequest, ForwardMembershipChangeResponse, ForwardWriteRequest,
            ForwardWriteResponse, GetNodeInfoRequest, GetNodeInfoResponse, InstallSnapshotRequest,
            InstallSnapshotResponse, VoteRequest, VoteResponse,
        };

        /// A peer that records each RPC's claim and refuses it.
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
        }
    }

    /// A follower stand-in for the contact-dating echo (#957).
    #[allow(clippy::expect_used)]
    mod stamping_peer {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Mutex;

        use tonic::{Request, Response, Status};

        use crate::cluster::rpc::{
            raft_service_server::RaftService, AppendEntriesRequest, AppendEntriesResponse,
            FollowerStamp, ForwardMembershipChangeRequest, ForwardMembershipChangeResponse,
            ForwardWriteRequest, ForwardWriteResponse, GetNodeInfoRequest, GetNodeInfoResponse,
            InstallSnapshotRequest, InstallSnapshotResponse, VoteRequest, VoteResponse,
        };
        use crate::cluster::wire;

        /// The epoch of every stamp a [`StampingPeer`] answers with.
        pub(super) const EPOCH: u64 = 0x5EED;

        /// Answers each `AppendEntries` with `Success` and a stamp 100 ms
        /// later than the one before, and records the echo each carried and
        /// the indexes of the entries each carried.
        #[derive(Default)]
        pub(super) struct StampingPeer {
            answers: AtomicU64,
            pub(super) echoes: Mutex<Vec<Option<FollowerStamp>>>,
            pub(super) entries: Mutex<Vec<Vec<u64>>>,
        }

        #[tonic::async_trait]
        impl RaftService for StampingPeer {
            async fn append_entries(
                &self,
                request: Request<AppendEntriesRequest>,
            ) -> Result<Response<AppendEntriesResponse>, Status> {
                let request = request.into_inner();
                let rpc: openraft::raft::AppendEntriesRequest<crate::cluster::HearthRaftConfig> =
                    wire::decode(&request.payload).expect("decode");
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
                }))
            }
            async fn vote(
                &self,
                _: Request<VoteRequest>,
            ) -> Result<Response<VoteResponse>, Status> {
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
        }
    }

    /// A [`stamping_peer::StampingPeer`] served as node 2 over mTLS, node 1's
    /// network factory, node 2's address, and the server task.
    #[allow(clippy::unwrap_used)]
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

    /// #957 (`cluster-read-echo-dating` 2.3), over mTLS: the leader's peer
    /// client echoes, in each `AppendEntries`, the stamp of the answer before
    /// it. Its first request echoes none, and so does a new client (a new
    /// leadership): the follower then counts no contact until one round trip.
    #[tokio::test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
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
            Some(GrpcStamp {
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

    /// A peer whose log is cut gets each batch up to the cut, and openraft
    /// hears the last entry sent (`PartialSuccess`). A batch with nothing
    /// before the cut still goes, empty, as a heartbeat, and openraft hears
    /// the peer is unreachable, so it backs off before it sends it again.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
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

    /// Task 1.4: every outgoing RPC (the three Raft RPCs and `ForwardWrite`)
    /// carries this node's cluster ID, its node ID and the target's node ID.
    #[tokio::test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    async fn every_outgoing_rpc_carries_the_identity_metadata() {
        use crate::cluster::peer_identity::test_pki::TestCa;
        use crate::cluster::rpc::raft_service_server::RaftServiceServer;
        use crate::cluster::types::ClusterId;
        use openraft::network::RaftNetworkFactory;
        use tonic::transport::{Certificate, Server, ServerTlsConfig};

        let ca = TestCa::new();
        let server_leaf = ca.leaf_for_node(2);
        let client_leaf = ca.leaf_for_node(1);
        let peer = Arc::new(recording_peer::RecordingPeer::default());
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
        let _ = factory
            .leader_forwarder()
            .forward(2, &addr, vec![], Duration::from_secs(5))
            .await;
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
            .forward(2, &addr, vec![], Duration::from_secs(5))
            .await;
        assert!(
            matches!(members, Err(ForwardFailure::Unknown(_))),
            "a peer that fails a delivered call leaves its outcome unknown: {members:?}"
        );
        server.abort();

        let expected = Ok(PeerClaim {
            cluster_id: Some(cluster_id),
            source: 1,
            target: 2,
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
                "get_node_info",
                "forward_membership_change"
            ],
            "every RPC reached the peer"
        );
        for (rpc, claim) in seen {
            assert_eq!(claim, expected, "{rpc}");
        }
    }

    /// A peer gRPC server for `node`, serving `service` over mTLS. Returns
    /// its address and its task.
    #[allow(clippy::unwrap_used)]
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

    /// `cluster-membership-changes` 2.4 (planner gap 5): a peer that answers
    /// an `AppendEntries` is recorded as having acknowledged the vote the
    /// request carried, at the time the request was sent. A peer that
    /// refuses the RPC is not.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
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

    /// Any answer but a higher vote acknowledges the leader: the follower
    /// accepted its vote, whether or not its log matched.
    #[test]
    fn every_append_entries_answer_but_a_higher_vote_acknowledges_the_leader() {
        assert!(acknowledges(&AppendEntriesResponse::Success));
        assert!(acknowledges(&AppendEntriesResponse::PartialSuccess(None)));
        assert!(acknowledges(&AppendEntriesResponse::Conflict));
        assert!(!acknowledges(&AppendEntriesResponse::HigherVote(
            openraft::Vote::new(5, 2)
        )));
    }

    /// A delay is applied before the drop check: an RPC that waits out its
    /// delay while its peer is isolated is dropped, so a test that cuts a
    /// slowed link off knows nothing more leaves on it.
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

    /// A peer cut after the next membership entry gets that entry and every
    /// entry before it, also when a batch is sent again, and no entry after
    /// it. Heartbeats and other peers are untouched, and `heal_all` ends it.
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

    /// A peer cut at the next membership entry gets every entry before it,
    /// and neither that entry nor any after it.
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

    /// A peer's record keeps its newest vote, and the latest send time under
    /// it: an answer that arrives late, from an earlier request or an earlier
    /// leadership, never moves it back.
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

    /// `latest` reports, for one vote, each peer's latest acknowledgement of
    /// it, and no peer whose record is of another vote: the last contact
    /// `GET /admin/cluster/members` shows.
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

    /// A peer on an older build refuses an entry it cannot decode with serde's
    /// "unknown variant" message; that is recognised so the operator is told
    /// the cluster is mixed-version rather than seeing a bare RPC error.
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

    /// A batch whose entries exceed `APPEND_BATCH_BYTES` is cut to the
    /// longest prefix that fits and reports the last entry kept, which the
    /// caller turns into openraft's `PartialSuccess`.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn an_oversized_append_batch_is_cut_to_the_budget() {
        let size = 700 * 1024;
        let mut rpc = request((1..=10).map(|i| entry(i, size)).collect());
        let last = fit_append_batch(&mut rpc).unwrap();
        let kept = rpc.entries.len();
        assert!((1..10).contains(&kept), "kept {kept} of 10");
        assert_eq!(last.map(|l| l.index), Some(kept as u64));
        assert!(wire::encode(&rpc).unwrap().len() <= APPEND_BATCH_BYTES);
        // One more entry would not have fitted.
        let mut one_more = request((1..=kept as u64 + 1).map(|i| entry(i, size)).collect());
        assert!(wire::encode(&one_more.entries).unwrap().len() > APPEND_BATCH_BYTES);
        assert!(fit_append_batch(&mut one_more).unwrap().is_some());
    }

    /// A batch that fits is sent whole, and an entry larger than the budget
    /// still travels (alone) rather than never.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_fitting_batch_is_untouched_and_a_huge_entry_travels_alone() {
        let mut small = request((1..=3).map(|i| entry(i, 1024)).collect());
        assert_eq!(fit_append_batch(&mut small).unwrap(), None);
        assert_eq!(small.entries.len(), 3);

        let mut huge = request(vec![entry(1, 3 * 1024 * 1024), entry(2, 10)]);
        let last = fit_append_batch(&mut huge).unwrap();
        assert_eq!(huge.entries.len(), 1);
        assert_eq!(last.map(|l| l.index), Some(1));
        assert!(encode_bounded(&huge).unwrap().len() <= MAX_PEER_MESSAGE_BYTES);
    }

    /// A `REMOVED` answer to `GetNodeInfo` tells this node's [`Removal`], as
    /// an answer to any other peer RPC does; another refusal does not.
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

        let other = client.failure(&PeerRefusal::NotAMember.to_status());
        assert!(
            matches!(other, NodeInfoFailure::Refused(PeerRefusal::NotAMember)),
            "{other:?}"
        );
        let told = tokio::time::timeout(Duration::from_millis(50), removal.wait_told()).await;
        assert!(told.is_err(), "a NOT_A_MEMBER answer tells nothing");

        let removed = client.failure(&PeerRefusal::Removed.to_status());
        assert!(
            matches!(removed, NodeInfoFailure::Refused(PeerRefusal::Removed)),
            "{removed:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), removal.wait_told())
            .await
            .expect("a REMOVED answer to GetNodeInfo tells the removal");
    }

    /// Verifies factory produces a peer network with the expected address.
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

    /// Confirms that a connection failure surfaces as `RPCError::Network`
    /// (no panic) so openraft can handle retries gracefully.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn append_entries_returns_network_error_on_connection_failure() {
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
            matches!(e, RPCError::Network(_)),
            "expected RPCError::Network, got {e:?}"
        );
    }

    /// Same guarantee for Vote.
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

        // Pin the variant (matching the AppendEntries sibling): a bare is_err()
        // would also pass on an unrelated failure (e.g. a serialization error),
        // masking a regression where connection loss stopped mapping to Network.
        let e = result.expect_err("expected error on unreachable peer, got Ok");
        assert!(
            matches!(e, RPCError::Network(_)),
            "expected RPCError::Network on connection failure, got {e:?}"
        );
    }
}
