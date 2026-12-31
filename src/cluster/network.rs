use crate::core::LockUnpoisoned;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use openraft::RaftMetrics;
use openraft::{
    error::{
        InstallSnapshotError, NetworkError as OraftNetworkError, RPCError, RaftError, Unreachable,
    },
    network::{Backoff, RPCOption, RaftNetwork, RaftNetworkFactory},
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    Vote,
};
use serde::Serialize;
use tokio::sync::watch;
use tonic::transport::{Channel, ClientTlsConfig, Identity};
use tracing::{debug, warn};

use crate::cluster::entry_pieces::{EntryPiece, OutgoingEntry};
use crate::cluster::error::TransportError;
use crate::cluster::log_store::ClusterIdentity;
use crate::cluster::node_info::NodeInfo;
use crate::cluster::peer_identity::{NodeIdServerVerifier, PeerClaim, PeerRefusal};
use crate::cluster::read_gate::ReadGate;
use crate::cluster::removal::Removal;
use crate::cluster::rpc::{
    raft_service_client::RaftServiceClient, AppendEntriesRequest as GrpcAer,
    ForwardAuditedWriteRequest as GrpcFaw, ForwardMembershipChangeRequest as GrpcFmc,
    ForwardWriteRequest as GrpcFwr, GetLeaderContactRequest as GrpcGlc,
    GetNodeInfoRequest as GrpcGni, InstallSnapshotRequest as GrpcIsr,
    TakeLeadershipRequest as GrpcTl, VoteRequest as GrpcVr,
};
use crate::cluster::types::{FollowerStamp, ForwardDeadline, HearthNode, HearthRaftConfig};
use crate::cluster::wire::{self, APPEND_BATCH_BYTES, BATCH_STEP_BYTES, MAX_PEER_MESSAGE_BYTES};

const PEER_PING_INTERVAL: Duration = Duration::from_secs(5);

const PEER_SILENCE_LIMIT: Duration = Duration::from_secs(10);

const UNREACHABLE_PAUSE: Duration = Duration::from_millis(500);

const SNAPSHOT_CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) struct TlsCredentials {
    pub(crate) cert: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) ca: Vec<u8>,
    pub(crate) runtime: tokio::runtime::Handle,
}

#[derive(Debug, Default)]
pub struct PeerFaults {
    state: Mutex<FaultState>,
}

#[derive(Debug, Default)]
struct FaultState {
    isolated: HashSet<u64>,
    delays: HashMap<u64, Duration>,
    bytes_per_ms: HashMap<u64, u64>,
    lost_forward_replies: HashSet<u64>,
    forwards_sent: HashMap<u64, u64>,
    dropped: HashMap<u64, u64>,
    cuts: HashMap<u64, LogCut>,
    held_forwards: HashMap<u64, HeldForwards>,
}

#[derive(Debug)]
struct HeldForwards {
    wire: Arc<tokio::sync::Semaphore>,
    calls: Vec<tokio::task::JoinHandle<()>>,
}

#[derive(Debug, Clone, Copy)]
struct LogCut {
    keeps_membership: bool,
    from: Option<u64>,
}

impl PeerFaults {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn isolate(&self, peer: u64) {
        self.with_state(|s| {
            s.isolated.insert(peer);
        });
    }

    pub fn heal(&self, peer: u64) {
        self.with_state(|s| {
            s.isolated.remove(&peer);
        });
    }

    pub fn heal_all(&self) {
        self.with_state(|s| {
            s.isolated.clear();
            s.delays.clear();
            s.bytes_per_ms.clear();
            s.lost_forward_replies.clear();
            s.cuts.clear();
        });
    }

    pub fn withhold_after_next_membership(&self, peer: u64) {
        self.cut_at_next_membership(peer, true);
    }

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

    fn withhold(&self, peer: u64, entries: &mut Vec<openraft::Entry<HearthRaftConfig>>) -> bool {
        let mut s = self.state.lock_unpoisoned();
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

    pub fn lose_forward_replies(&self, peer: u64) {
        self.with_state(|s| {
            s.lost_forward_replies.insert(peer);
        });
    }

    pub fn hold_forwards(&self, peer: u64) {
        self.with_state(|s| {
            let held = HeldForwards {
                wire: Arc::new(tokio::sync::Semaphore::new(0)),
                calls: Vec::new(),
            };
            s.held_forwards.insert(peer, held);
        });
    }

    pub async fn deliver_held_forwards(&self, peer: u64) -> usize {
        let held = self.state.lock_unpoisoned().held_forwards.remove(&peer);
        let Some(HeldForwards { wire, calls }) = held else {
            return 0;
        };
        wire.close();
        let mut delivered = 0;
        for call in calls {
            delivered += usize::from(call.await.is_ok());
        }
        delivered
    }

    fn holds_forwards(&self, peer: u64) -> bool {
        let s = self.state.lock_unpoisoned();
        s.held_forwards.contains_key(&peer)
    }

    fn hold(&self, peer: u64, call: impl Future<Output = ()> + Send + 'static) {
        self.with_state(|s| {
            if let Some(held) = s.held_forwards.get_mut(&peer) {
                let wire = Arc::clone(&held.wire);
                held.calls.push(tokio::spawn(async move {
                    if wire.acquire().await.is_err() {
                        call.await;
                    }
                }));
            }
        });
    }

    #[must_use]
    pub fn forwards_sent(&self, peer: u64) -> u64 {
        let s = self.state.lock_unpoisoned();
        s.forwards_sent.get(&peer).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn dropped(&self, peer: u64) -> u64 {
        let s = self.state.lock_unpoisoned();
        s.dropped.get(&peer).copied().unwrap_or(0)
    }

    pub fn delay(&self, peer: u64, delay: Duration) {
        self.with_state(|s| {
            s.delays.insert(peer, delay);
        });
    }

    pub fn slow_link(&self, peer: u64, bytes_per_ms: u64) {
        self.with_state(|s| {
            s.bytes_per_ms.insert(peer, bytes_per_ms);
        });
    }

    async fn carry(&self, peer: u64, bytes: usize) {
        let pace = {
            let s = self.state.lock_unpoisoned();
            s.bytes_per_ms.get(&peer).copied()
        };
        if let Some(on_the_way) = pace.and_then(|pace| (bytes as u64).checked_div(pace)) {
            tokio::time::sleep(Duration::from_millis(on_the_way)).await;
        }
    }

    #[must_use]
    pub fn is_isolated(&self, peer: u64) -> bool {
        self.plan(peer).0
    }

    fn plan(&self, peer: u64) -> (bool, Option<Duration>) {
        let s = self.state.lock_unpoisoned();
        (s.isolated.contains(&peer), s.delays.get(&peer).copied())
    }

    async fn gate(&self, peer: u64) -> Result<(), TransportError> {
        if let (_, Some(d)) = self.plan(peer) {
            tokio::time::sleep(d).await;
        }
        let (isolated, _) = self.plan(peer);
        if isolated {
            self.with_state(|s| *s.dropped.entry(peer).or_insert(0) += 1);
            debug!(node_id = peer, "outbound RPC dropped by injected partition");
            return Err(TransportError::InjectedPartition(peer));
        }
        Ok(())
    }

    fn on_forward_sent(&self, peer: u64) -> bool {
        let mut s = self.state.lock_unpoisoned();
        *s.forwards_sent.entry(peer).or_insert(0) += 1;
        s.lost_forward_replies.contains(&peer)
    }

    fn with_state(&self, f: impl FnOnce(&mut FaultState)) {
        f(&mut self.state.lock_unpoisoned());
    }
}

async fn send_forward<T: 'static>(
    faults: Option<&Arc<PeerFaults>>,
    leader_id: u64,
    timeout: Duration,
    call: impl Future<Output = Result<tonic::Response<T>, tonic::Status>> + Send + 'static,
) -> Result<Result<T, tonic::Status>, tokio::time::error::Elapsed> {
    if let Some(faults) = faults.filter(|f| f.holds_forwards(leader_id)) {
        faults.hold(leader_id, async move {
            let _answer = call.await;
        });
        return tokio::time::timeout(timeout, std::future::pending()).await;
    }
    tokio::time::timeout(timeout, call)
        .await
        .map(|answer| answer.map(tonic::Response::into_inner))
}

pub(crate) type SeenMembers = Arc<OnceLock<watch::Receiver<RaftMetrics<u64, HearthNode>>>>;

struct LocalIdentity {
    node_id: u64,
    cluster_identity: Arc<ClusterIdentity>,
    members: SeenMembers,
}

impl LocalIdentity {
    fn request<T>(&self, target: u64, body: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(body);
        PeerClaim {
            cluster_id: self.cluster_identity.get(),
            source: self.node_id,
            target,
            store: self.cluster_identity.store_digest(),
            target_votes: self.is_voter(target),
        }
        .stamp(request.metadata_mut());
        request
    }

    fn is_voter(&self, node: u64) -> bool {
        self.members.get().is_some_and(|raft| {
            let metrics = raft.borrow();
            let membership = metrics.membership_config.membership();
            membership.voter_ids().any(|id| id == node)
        })
    }
}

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
                removal.told(target);
            }
        }
        let mut last = self.last.lock_unpoisoned();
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

#[derive(Debug, Default)]
pub(crate) struct PeerAcks {
    acks: Mutex<HashMap<u64, (Vote<u64>, Instant)>>,
}

impl PeerAcks {
    pub(crate) fn record(&self, peer: u64, vote: Vote<u64>, sent: Instant) {
        let mut acks = self.acks.lock_unpoisoned();
        let newer = match acks.get(&peer) {
            None => true,
            Some((held, at)) if *held == vote => sent > *at,
            Some((held, _)) => vote > *held,
        };
        if newer {
            acks.insert(peer, (vote, sent));
        }
    }

    pub(crate) fn acknowledged_since(&self, vote: &Vote<u64>, since: Instant) -> BTreeSet<u64> {
        let acks = self.acks.lock_unpoisoned();
        acks.iter()
            .filter(|(_, (held, at))| held == vote && *at >= since)
            .map(|(peer, _)| *peer)
            .collect()
    }

    pub(crate) fn latest(&self, vote: &Vote<u64>) -> BTreeMap<u64, Instant> {
        let acks = self.acks.lock_unpoisoned();
        acks.iter()
            .filter(|(_, (held, _))| held == vote)
            .map(|(peer, (_, at))| (*peer, *at))
            .collect()
    }
}

fn acknowledges(resp: &AppendEntriesResponse<u64>) -> bool {
    !matches!(resp, AppendEntriesResponse::HigherVote(_))
}

pub struct HearthNetworkFactory {
    creds: Arc<TlsCredentials>,
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    read_gate: Option<Arc<ReadGate>>,
    acks: Arc<PeerAcks>,
    removal: Option<Arc<Removal>>,
}

impl HearthNetworkFactory {
    pub fn new(
        node_id: u64,
        cluster_identity: Arc<ClusterIdentity>,
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        ca_pem: Vec<u8>,
    ) -> Self {
        Self {
            creds: Arc::new(TlsCredentials {
                cert: cert_pem,
                key: key_pem,
                ca: ca_pem,
                runtime: tokio::runtime::Handle::current(),
            }),
            local: Arc::new(LocalIdentity {
                node_id,
                cluster_identity,
                members: SeenMembers::default(),
            }),
            faults: None,
            read_gate: None,
            acks: Arc::default(),
            removal: None,
        }
    }

    pub(crate) fn peer_acks(&self) -> Arc<PeerAcks> {
        Arc::clone(&self.acks)
    }

    #[must_use]
    pub fn with_peer_faults(mut self, faults: Arc<PeerFaults>) -> Self {
        self.faults = Some(faults);
        self
    }
    #[must_use]
    pub(crate) fn seen_members(&self) -> SeenMembers {
        Arc::clone(&self.local.members)
    }

    pub(crate) fn with_read_gate(mut self, gate: Arc<ReadGate>) -> Self {
        self.read_gate = Some(gate);
        self
    }

    #[must_use]
    pub(crate) fn with_removal(mut self, removal: Arc<Removal>) -> Self {
        self.removal = Some(removal);
        self
    }

    pub(crate) fn leader_forwarder(&self) -> LeaderForwarder {
        LeaderForwarder {
            creds: Arc::clone(&self.creds),
            local: Arc::clone(&self.local),
            faults: self.faults.clone(),
            channel: Mutex::new(None),
            refusals: RefusalReporter::new(self.removal.clone()),
        }
    }

    pub(crate) fn members_forwarder(&self) -> MembersForwarder {
        MembersForwarder {
            creds: Arc::clone(&self.creds),
            local: Arc::clone(&self.local),
            faults: self.faults.clone(),
            refusals: RefusalReporter::new(self.removal.clone()),
        }
    }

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
            batch_bytes: APPEND_BATCH_BYTES,
            outgoing: None,
            takes_pieces: true,
        }
    }
}

pub struct HearthPeerNetwork {
    target: u64,
    addr: String,
    creds: Arc<TlsCredentials>,
    local: Arc<LocalIdentity>,
    channel: Mutex<Option<Channel>>,
    faults: Option<Arc<PeerFaults>>,
    read_gate: Option<Arc<ReadGate>>,
    acks: Arc<PeerAcks>,
    reported_older_build: std::sync::atomic::AtomicBool,
    refusals: RefusalReporter,
    echo: Option<FollowerStamp>,
    batch_bytes: usize,
    outgoing: Option<OutgoingEntry>,
    takes_pieces: bool,
}

impl HearthPeerNetwork {
    fn next_piece(
        &mut self,
        rpc: &mut AppendEntriesRequest<HearthRaftConfig>,
    ) -> Result<Option<EntryPiece>, TransportError> {
        let Some(first) = rpc.entries.first().filter(|_| self.takes_pieces) else {
            return Ok(None);
        };
        let outgoing = match self.outgoing.take() {
            Some(outgoing) if outgoing.entry == first.log_id => outgoing,
            _ if wire::encoded_len(first).map_err(TransportError::Serialize)?
                <= self.batch_bytes =>
            {
                return Ok(None);
            }
            _ => OutgoingEntry::new(first).map_err(TransportError::Serialize)?,
        };
        rpc.entries.clear();
        let piece = outgoing.next_piece(self.batch_bytes);
        self.outgoing = Some(outgoing);
        Ok(Some(piece))
    }

    fn after_a_piece(
        &mut self,
        resp: AppendEntriesResponse<u64>,
        held: Option<u64>,
        before: Option<openraft::LogId<u64>>,
    ) -> AppendEntriesResponse<u64> {
        if resp != AppendEntriesResponse::Success {
            return resp;
        }
        self.takes_pieces = held.is_some();
        let arrived = self
            .outgoing
            .take_if(|outgoing| held.is_none_or(|held| outgoing.peer_holds(held)))
            .filter(|_| held.is_some());
        AppendEntriesResponse::PartialSuccess(arrived.map(|o| o.entry).or(before))
    }

    async fn get_or_connect(&self) -> Result<Channel, TransportError> {
        let cached = self.channel.lock_unpoisoned().clone();

        if let Some(ch) = cached {
            return Ok(ch);
        }

        let ch = self.connect_mtls().await?;

        *self.channel.lock_unpoisoned() = Some(ch.clone());
        Ok(ch)
    }

    async fn connect_mtls(&self) -> Result<Channel, TransportError> {
        connect_mtls(&self.creds, self.target, &self.addr).await
    }

    async fn gate(&self) -> Result<(), TransportError> {
        match self.faults.as_ref() {
            Some(faults) => faults.gate(self.target).await,
            None => Ok(()),
        }
    }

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

    fn invalidate_channel(&self) {
        *self.channel.lock_unpoisoned() = None;
        debug!(node_id = self.target, addr = %self.addr, "peer channel invalidated");
    }
}

impl RaftNetwork<HearthRaftConfig> for HearthPeerNetwork {
    async fn append_entries(
        &mut self,
        mut rpc: AppendEntriesRequest<HearthRaftConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, HearthNode, RaftError<u64>>> {
        self.gate().await.map_err(|e| unreachable(&e))?;
        let vote = rpc.vote;
        let withheld = self
            .faults
            .as_ref()
            .is_some_and(|faults| faults.withhold(self.target, &mut rpc.entries));
        let before = rpc.prev_log_id;
        let piece = self.next_piece(&mut rpc).map_err(|e| unreachable(&e))?;
        let sent_piece = piece.is_some();
        let sent_through =
            match fit_append_batch(&mut rpc, self.batch_bytes).map_err(|e| unreachable(&e))? {
                None if withheld => rpc.entries.last().map(|e| e.log_id),
                fitted => fitted,
            };
        let payload = encode_bounded(&rpc).map_err(|e| unreachable(&e))?;
        let carries_entries = sent_piece || !rpc.entries.is_empty();
        let size = payload.len() + piece.as_ref().map_or(0, |p| p.data.len());
        let ch = match self.get_or_connect().await {
            Ok(ch) => ch,
            Err(e) => {
                self.batch_bytes = BATCH_STEP_BYTES;
                return Err(unreachable(&e));
            }
        };
        let mut client = RaftServiceClient::new(ch)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);

        let leader_quorum_ack_age_ms = self
            .read_gate
            .as_ref()
            .and_then(|gate| gate.quorum_ack_age_ms());
        let leader_stamp = self.read_gate.as_ref().map(|gate| gate.stamp().into());
        let request = self.local.request(
            self.target,
            GrpcAer {
                payload,
                leader_quorum_ack_age_ms,
                follower_stamp_echo: self.echo.map(Into::into),
                leader_stamp,
                entry_piece: piece.map(Into::into),
            },
        );
        let sent = Instant::now();
        let batch_bytes = self.batch_bytes;
        if carries_entries {
            self.batch_bytes = if sent_piece {
                BATCH_STEP_BYTES
            } else {
                batch_after_a_lost_send(batch_bytes, size)
            };
        }
        if let Some(faults) = &self.faults {
            faults.carry(self.target, size).await;
        }
        let resp = client
            .append_entries(request)
            .await
            .map_err(|e| {
                self.invalidate_channel();
                self.takes_pieces = true;
                self.report_older_build(&e);
                self.refusals.report(self.target, &self.addr, &e);
                unreachable(&TransportError::Rpc(e))
            })?
            .into_inner();

        if sent_piece && sent.elapsed() > PIECE_IS_QUICK {
            self.batch_bytes = batch_bytes;
        } else if carries_entries {
            self.batch_bytes = (batch_bytes + BATCH_STEP_BYTES).min(APPEND_BATCH_BYTES);
        }
        if let Some(stamp) = resp.follower_stamp {
            self.echo = Some(stamp.into());
        }
        let held = resp.entry_bytes_held;
        let resp: AppendEntriesResponse<u64> = wire::decode(&resp.payload)
            .map_err(|e| unreachable(&TransportError::Deserialize(e)))?;
        if acknowledges(&resp) {
            self.acks.record(self.target, vote, sent);
        }
        if sent_piece {
            return Ok(self.after_a_piece(resp, held, before));
        }
        Ok(match (resp, sent_through) {
            (AppendEntriesResponse::Success, Some(last)) => {
                AppendEntriesResponse::PartialSuccess(Some(last))
            }
            (AppendEntriesResponse::Success, None) if withheld => {
                return Err(unreachable(&TransportError::InjectedPartition(self.target)));
            }
            (other, _) => other,
        })
    }

    fn backoff(&self) -> Backoff {
        let first = [50, 100, 200].map(Duration::from_millis);
        Backoff::new(
            first
                .into_iter()
                .chain(std::iter::repeat(UNREACHABLE_PAUSE)),
        )
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<HearthRaftConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, HearthNode, RaftError<u64, InstallSnapshotError>>,
    > {
        self.gate().await.map_err(|e| net_err_ise(&e))?;
        let last_chunk = rpc.done;
        let payload =
            encode_bounded(&wire::WireInstallSnapshot::from(rpc)).map_err(|e| net_err_ise(&e))?;
        let ch = self.get_or_connect().await.map_err(|e| net_err_ise(&e))?;
        let mut client = RaftServiceClient::new(ch)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);

        let call = client.install_snapshot(self.local.request(self.target, GrpcIsr { payload }));
        let answer = if last_chunk {
            call.await
        } else if let Ok(answer) = tokio::time::timeout(SNAPSHOT_CHUNK_TIMEOUT, call).await {
            answer
        } else {
            self.invalidate_channel();
            return Err(net_err_ise(&TransportError::Timeout(
                SNAPSHOT_CHUNK_TIMEOUT,
            )));
        };
        let resp = answer.map_err(|e| {
            self.invalidate_channel();
            self.refusals.report(self.target, &self.addr, &e);
            net_err_ise(&TransportError::Rpc(e))
        })?;

        wire::decode(&resp.into_inner().payload)
            .map_err(|e| net_err_ise(&TransportError::Deserialize(e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, HearthNode, RaftError<u64>>> {
        self.gate().await.map_err(|e| net_err(&e))?;
        let payload = encode_bounded(&rpc).map_err(|e| net_err(&e))?;
        let ch = self.get_or_connect().await.map_err(|e| net_err(&e))?;
        let mut client = RaftServiceClient::new(ch)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);

        let request = self.local.request(self.target, GrpcVr { payload });
        let resp = client.vote(request).await.map_err(|e| {
            self.invalidate_channel();
            self.refusals.report(self.target, &self.addr, &e);
            net_err(&TransportError::Rpc(e))
        })?;

        wire::decode(&resp.into_inner().payload)
            .map_err(|e| net_err(&TransportError::Deserialize(e)))
    }
}

const PIECE_IS_QUICK: Duration =
    Duration::from_millis(crate::cluster::ClusterConfig::RAFT_HEARTBEAT_INTERVAL_MS / 3);

fn batch_after_a_lost_send(limit: usize, sent: usize) -> usize {
    (limit.min(sent) / 2).max(BATCH_STEP_BYTES)
}

fn fit_append_batch(
    rpc: &mut AppendEntriesRequest<HearthRaftConfig>,
    limit: usize,
) -> Result<Option<openraft::LogId<u64>>, TransportError> {
    let mut total = 0_usize;
    let mut keep = rpc.entries.len();
    for (i, entry) in rpc.entries.iter().enumerate() {
        total += wire::encoded_len(entry).map_err(TransportError::Serialize)?;
        if total > limit && i > 0 {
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

fn encode_bounded<T: Serialize>(value: &T) -> Result<Vec<u8>, TransportError> {
    let payload = wire::encode(value).map_err(TransportError::Serialize)?;
    if payload.len() > MAX_PEER_MESSAGE_BYTES {
        return Err(TransportError::TooLarge(payload.len()));
    }
    Ok(payload)
}

#[derive(Debug)]
pub(crate) enum ForwardFailure {
    NotSent(TransportError),
    Unknown(TransportError),
    Unsupported(TransportError),
}

pub(crate) struct LeaderForwarder {
    creds: Arc<TlsCredentials>,
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    channel: Mutex<Option<(u64, String, Channel)>>,
    refusals: RefusalReporter,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ForwardedCall {
    Write,
    AuditedWrite,
}

impl LeaderForwarder {
    pub(crate) async fn forward(
        &self,
        call: ForwardedCall,
        leader_id: u64,
        addr: &str,
        payload: Vec<u8>,
        deadline: ForwardDeadline,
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
        let faults = self.faults.as_ref();
        let answer = match call {
            ForwardedCall::Write => {
                let deadline = Some(deadline.into());
                let body = GrpcFwr { payload, deadline };
                let request = self.local.request(leader_id, body);
                let call = async move { client.forward_write(request).await };
                let answer = send_forward(faults, leader_id, timeout, call).await;
                answer.map(|sent| sent.map(|resp| resp.payload))
            }
            ForwardedCall::AuditedWrite => {
                let deadline = Some(deadline.into());
                let body = GrpcFaw { payload, deadline };
                let request = self.local.request(leader_id, body);
                let call = async move { client.forward_audited_write(request).await };
                let answer = send_forward(faults, leader_id, timeout, call).await;
                answer.map(|sent| sent.map(|resp| resp.payload))
            }
        };
        let reply = match answer {
            Ok(Ok(payload)) => payload,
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

    async fn channel_to(&self, leader_id: u64, addr: &str) -> Result<Channel, TransportError> {
        let cached = self
            .channel
            .lock_unpoisoned()
            .as_ref()
            .filter(|(id, a, _)| *id == leader_id && a == addr)
            .map(|(_, _, ch)| ch.clone());
        if let Some(ch) = cached {
            return Ok(ch);
        }
        let ch = connect_mtls(&self.creds, leader_id, addr).await?;
        *self.channel.lock_unpoisoned() = Some((leader_id, addr.to_string(), ch.clone()));
        Ok(ch)
    }

    fn invalidate(&self, leader_id: u64) {
        let mut guard = self.channel.lock_unpoisoned();
        if guard.as_ref().is_some_and(|(id, _, _)| *id == leader_id) {
            *guard = None;
        }
    }
}

pub(crate) struct MembersForwarder {
    creds: Arc<TlsCredentials>,
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    refusals: RefusalReporter,
}

impl MembersForwarder {
    pub(crate) async fn forward(
        &self,
        leader_id: u64,
        addr: &str,
        payload: Vec<u8>,
        deadline: Option<ForwardDeadline>,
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
        if let Some(faults) = self.faults.as_ref() {
            faults.on_forward_sent(leader_id);
        }
        let mut client = RaftServiceClient::new(channel)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES);
        let request = self.local.request(
            leader_id,
            GrpcFmc {
                payload,
                deadline: deadline.map(Into::into),
            },
        );
        let call = async move { client.forward_membership_change(request).await };
        match send_forward(self.faults.as_ref(), leader_id, timeout, call).await {
            Ok(Ok(resp)) => Ok(resp.payload),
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

#[derive(Debug)]
pub(crate) enum NodeInfoFailure {
    Refused(PeerRefusal),
    Unsupported,
    NoAnswer(String),
}

impl std::fmt::Display for NodeInfoFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "the node refused the call: {refusal}"),
            Self::Unsupported => f.write_str("the node does not serve this call (an older build)"),
            Self::NoAnswer(why) => write!(f, "no answer: {why}"),
        }
    }
}

pub(crate) struct NodeInfoClient {
    creds: Arc<TlsCredentials>,
    local: Arc<LocalIdentity>,
    faults: Option<Arc<PeerFaults>>,
    removal: Option<Arc<Removal>>,
}

impl NodeInfoClient {
    pub(crate) async fn get(
        &self,
        target: u64,
        addr: &str,
        timeout: Duration,
    ) -> Result<NodeInfo, NodeInfoFailure> {
        in_time(timeout, async {
            let mut client = self.connect(target, addr).await?;
            let request = self.local.request(target, GrpcGni {});
            match client.get_node_info(request).await {
                Ok(resp) => {
                    NodeInfo::from_response(resp.into_inner()).map_err(NodeInfoFailure::NoAnswer)
                }
                Err(status) => Err(self.failure(target, &status)),
            }
        })
        .await
    }

    pub(crate) async fn has_leader(
        &self,
        target: u64,
        addr: &str,
        timeout: Duration,
    ) -> Result<bool, NodeInfoFailure> {
        in_time(timeout, async {
            let mut client = self.connect(target, addr).await?;
            let request = self.local.request(target, GrpcGlc {});
            let answer = client.get_leader_contact(request).await;
            answer
                .map(|answer| answer.into_inner().has_leader)
                .map_err(|status| self.failure(target, &status))
        })
        .await
    }

    pub(crate) async fn take_leadership(
        &self,
        target: u64,
        addr: &str,
        timeout: Duration,
    ) -> Result<(), NodeInfoFailure> {
        in_time(timeout, async {
            let mut client = self.connect(target, addr).await?;
            let request = self.local.request(target, GrpcTl {});
            let answer = client.take_leadership(request).await;
            answer
                .map(drop)
                .map_err(|status| self.failure(target, &status))
        })
        .await
    }

    async fn connect(
        &self,
        target: u64,
        addr: &str,
    ) -> Result<RaftServiceClient<Channel>, NodeInfoFailure> {
        let no_answer = |e: TransportError| NodeInfoFailure::NoAnswer(e.to_string());
        if let Some(faults) = self.faults.as_ref() {
            faults.gate(target).await.map_err(no_answer)?;
        }
        let channel = connect_mtls(&self.creds, target, addr)
            .await
            .map_err(no_answer)?;
        Ok(RaftServiceClient::new(channel)
            .max_decoding_message_size(MAX_PEER_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_PEER_MESSAGE_BYTES))
    }

    fn failure(&self, target: u64, status: &tonic::Status) -> NodeInfoFailure {
        if status.code() == tonic::Code::Unimplemented {
            return NodeInfoFailure::Unsupported;
        }
        let Some(refusal) = PeerRefusal::from_status(status) else {
            return NodeInfoFailure::NoAnswer(status.to_string());
        };
        if refusal == PeerRefusal::Removed {
            if let Some(removal) = &self.removal {
                removal.told(target);
            }
        }
        NodeInfoFailure::Refused(refusal)
    }
}

async fn in_time<T>(
    timeout: Duration,
    call: impl Future<Output = Result<T, NodeInfoFailure>>,
) -> Result<T, NodeInfoFailure> {
    tokio::time::timeout(timeout, call)
        .await
        .unwrap_or_else(|_| {
            Err(NodeInfoFailure::NoAnswer(
                TransportError::Timeout(timeout).to_string(),
            ))
        })
}

async fn connect_mtls(
    creds: &TlsCredentials,
    target: u64,
    addr: &str,
) -> Result<Channel, TransportError> {
    let identity = Identity::from_pem(&creds.cert, &creds.key);
    let verifier = NodeIdServerVerifier::new(&creds.ca, target).map_err(TransportError::Tls)?;
    let tls = ClientTlsConfig::new().identity(identity);

    let endpoint = format!("https://{addr}");
    debug!(node_id = target, addr = %endpoint, "connecting to peer over mTLS");

    let connect = Channel::from_shared(endpoint.clone())
        .map_err(|e| TransportError::Connect(Box::new(e)))?
        .connect_timeout(PEER_SILENCE_LIMIT)
        .http2_keep_alive_interval(PEER_PING_INTERVAL)
        .keep_alive_timeout(PEER_SILENCE_LIMIT)
        .keep_alive_while_idle(true)
        .tls_config_with_verifier(tls, Arc::new(verifier))
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    creds
        .runtime
        .spawn(async move { connect.connect().await })
        .await
        .map_err(|e| TransportError::Connect(Box::new(e)))?
        .map_err(|e| {
            let error = error_chain(&e);
            warn!(node_id = target, addr = %endpoint, %error, "peer connection failed");
            TransportError::Connect(error.into())
        })
}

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

fn is_unknown_command_refusal(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::Internal && status.message().contains("unknown variant")
}

fn net_err<E: std::error::Error>(e: &TransportError) -> RPCError<u64, HearthNode, E> {
    let io = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
    RPCError::Network(OraftNetworkError::new(&io))
}

fn unreachable<E: std::error::Error>(e: &TransportError) -> RPCError<u64, HearthNode, E> {
    let io = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
    RPCError::Unreachable(Unreachable::new(&io))
}

fn net_err_ise(
    e: &TransportError,
) -> RPCError<u64, HearthNode, RaftError<u64, InstallSnapshotError>> {
    let io = io::Error::new(io::ErrorKind::BrokenPipe, e.to_string());
    RPCError::Unreachable(Unreachable::new(&io))
}

#[cfg(test)]
mod tests;
