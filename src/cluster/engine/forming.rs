use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{error, info, warn};

use super::{initialize_with_cluster_id, ClusterBuildError, ClusterError, ELECTION_TIMEOUT_MAX_MS};
use crate::cluster::log_store::ClusterIdentity;
use crate::cluster::network::{NodeInfoClient, NodeInfoFailure};
use crate::cluster::peer_identity::{FirstStart, PeerRefusal};
use crate::cluster::types::{HearthNode, HearthRaftConfig, StoreDigest};
use crate::cluster::ClusterConfig;
use crate::core::NODE_LOCAL_KEY_PREFIX;
use crate::storage::{StorageEngine, StorageError};

const PEER_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

const RETRY_EVERY: Duration = Duration::from_secs(1);

const PEERS_MAY_STILL_START: Duration = Duration::from_secs(5);

const REPORT_EVERY: Duration = Duration::from_secs(30);

pub(super) struct HeldData {
    value: StoreDigest,
    empty: bool,
}

impl HeldData {
    pub(super) fn of(store: &dyn StorageEngine) -> Result<Self, StorageError> {
        let started = std::time::Instant::now();
        let realms = store.list_realms()?;
        if !realms.is_empty() {
            info!(
                realms = realms.len(),
                "no cluster yet: reading the whole store once, to compare it with the other nodes; \
                 this node answers no request before that is done"
            );
        }
        let mut hash = Sha256::new();
        let mut rows = 0_u64;
        for realm in realms {
            let mut realm_rows = 0_u64;
            store.visit_entries(&realm, &[], &[0xFF; 256], &mut |key, value| {
                if !key.starts_with(NODE_LOCAL_KEY_PREFIX) {
                    if realm_rows == 0 {
                        hash.update(realm.as_uuid().as_bytes());
                    }
                    realm_rows += 1;
                    for part in [key, value] {
                        hash.update(part.len().to_be_bytes());
                        hash.update(part);
                    }
                }
                ControlFlow::Continue(())
            })?;
            if realm_rows > 0 {
                hash.update(realm_rows.to_be_bytes());
            }
            rows += realm_rows;
        }
        if rows > 0 {
            let elapsed_ms = started.elapsed().as_millis();
            info!(rows, elapsed_ms, "no cluster yet: the store is read");
        }
        Ok(Self {
            value: hash.finalize().into(),
            empty: rows == 0,
        })
    }

    pub(super) fn tell(&self, identity: &ClusterIdentity) {
        identity.started_with(self.value, self.empty);
    }
}

pub(super) struct Forming {
    held: Option<HeldData>,
    client: NodeInfoClient,
    first_start: watch::Sender<FirstStart>,
    ended: watch::Sender<Option<String>>,
}

impl Forming {
    pub(super) fn new(held: Option<HeldData>, client: NodeInfoClient) -> Self {
        Self {
            held,
            client,
            first_start: watch::Sender::new(FirstStart::AsksItsPeers),
            ended: watch::Sender::new(None),
        }
    }

    pub(super) fn digest(&self) -> Option<Vec<u8>> {
        let says = self.first_start() == FirstStart::Over;
        let held = self.held.as_ref().filter(|_| says);
        held.map(|held| held.value.to_vec())
    }

    fn holds_data(&self) -> bool {
        self.held.as_ref().is_some_and(|held| !held.empty)
    }

    pub(super) async fn check_peers(
        &self,
        node_id: u64,
        members: &BTreeMap<u64, HearthNode>,
    ) -> Result<(), ClusterError> {
        let mut differ = Vec::new();
        if self.first_start() != FirstStart::Over {
            differ
                .push("this node: still asking its peers whether they belong to a cluster".into());
        }
        for (&peer, node) in members.iter().filter(|(id, _)| **id != node_id) {
            let why = match self.client.get(peer, &node.addr, PEER_WAIT).await {
                Err(e) => e.to_string(),
                Ok(info) if info.belongs_to_a_cluster() == Some(true) => {
                    "it already belongs to a cluster".to_string()
                }
                Ok(info) if info.store_digest.is_none() => {
                    "it did not say what it holds (it is still asking its own peers, or has \
                     cluster.join_existing set, or runs an older build)"
                        .to_string()
                }
                Ok(info) if info.store_digest == self.digest() => continue,
                Ok(_) if self.holds_data() => "it holds other data, or none".to_string(),
                Ok(_) => "it holds data, and this node holds none".to_string(),
            };
            differ.push(format!("node {peer}: {why}"));
        }
        if differ.is_empty() {
            return Ok(());
        }
        Err(ClusterError::PeerDataDiffers {
            peers: differ.join("; "),
        })
    }

    pub(super) fn first_start(&self) -> FirstStart {
        *self.first_start.borrow()
    }

    async fn begin(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        identity: &ClusterIdentity,
        config: &ClusterConfig,
    ) -> Result<(), ClusterBuildError> {
        let over = identity.get().is_some()
            || raft
                .is_initialized()
                .await
                .map_err(|e| ClusterBuildError::RaftInit(e.to_string()))?
            || identity
                .started_beside_no_cluster()
                .await
                .map_err(|e| ClusterBuildError::LogStore(e.to_string()))?;
        self.first_start.send_replace(match over {
            true => FirstStart::Over,
            false if config.join_existing => FirstStart::JoinsOnly,
            false if config.peers.is_empty() => FirstStart::Over,
            false => FirstStart::AsksItsPeers,
        });
        Ok(())
    }

    pub(super) fn joined(&self) {
        self.first_start.send_if_modified(|now| {
            let joins = *now == FirstStart::JoinsOnly;
            if joins {
                *now = FirstStart::Over;
            }
            joins
        });
    }

    pub(super) fn end(&self, reason: &ClusterError) {
        self.ended.send_replace(Some(reason.to_string()));
    }

    pub(super) fn end_reason(&self) -> Option<String> {
        self.ended.borrow().clone()
    }

    #[cfg(test)]
    pub(super) fn every_peer_has_answered(&self) {
        self.first_start.send_replace(FirstStart::Over);
    }

    pub(super) async fn ended(&self) -> String {
        let mut ended = self.ended.subscribe();
        let reason = ended.wait_for(Option::is_some).await;
        match reason.ok().and_then(|reason| reason.clone()) {
            Some(reason) => reason,
            None => std::future::pending().await,
        }
    }

    async fn ask_every_peer(
        &self,
        identity: &ClusterIdentity,
        node_id: u64,
        members: &BTreeMap<u64, HearthNode>,
    ) -> bool {
        let mut report_at = Instant::now() + PEERS_MAY_STILL_START;
        loop {
            let mut open = Vec::new();
            for (&peer, node) in members.iter().filter(|(id, _)| **id != node_id) {
                match self.client.get(peer, &node.addr, PEER_WAIT).await {
                    Ok(info) if info.belongs_to_a_cluster() == Some(false) => {}
                    Ok(info) if info.belongs_to_a_cluster().is_none() => open.push(format!(
                        "node {peer}: its build, {}, does not say whether it belongs to a cluster",
                        info.build_version
                    )),
                    Ok(_)
                    | Err(NodeInfoFailure::Refused(
                        PeerRefusal::WrongCluster | PeerRefusal::NotAMember | PeerRefusal::Removed,
                    )) => {
                        self.end(&ClusterError::PeersHaveACluster { node_id, peer });
                        return false;
                    }
                    Err(e) => open.push(format!("node {peer}: {e}")),
                }
            }
            if open.is_empty() {
                match identity.note_no_cluster().await {
                    Ok(()) => {
                        self.first_start.send_replace(FirstStart::Over);
                        return true;
                    }
                    Err(e) => open.push(format!("raft.db: {e}")),
                }
            }
            if Instant::now() >= report_at {
                error!(
                    node_id,
                    waits_for = %open.join("; "),
                    "first start: this node takes part in no cluster until every peer has \
                     answered that it belongs to none; asking again"
                );
                report_at = Instant::now() + REPORT_EVERY;
            }
            tokio::time::sleep(RETRY_EVERY).await;
        }
    }
}

pub(super) async fn start(
    raft: &openraft::Raft<HearthRaftConfig>,
    identity: &Arc<ClusterIdentity>,
    forming: &Arc<Forming>,
    config: &ClusterConfig,
    members: &BTreeMap<u64, HearthNode>,
) -> Result<(), ClusterBuildError> {
    forming.begin(raft, identity, config).await?;
    if config.join_existing || config.peers.is_empty() {
        return Ok(());
    }
    let node_id = config.node_id;
    let asks = forming.first_start() == FirstStart::AsksItsPeers;
    let forms = members.keys().next() == Some(&node_id)
        && match raft.is_initialized().await {
            Ok(initialised) => !initialised,
            Err(e) => {
                warn!(
                    error = %e,
                    "could not read Raft initialisation state; skipping self-initialisation"
                );
                false
            }
        };
    if !asks && !forms {
        return Ok(());
    }
    let (raft, identity) = (raft.clone(), Arc::clone(identity));
    let (forming, members) = (Arc::clone(forming), members.clone());
    tokio::spawn(async move {
        if asks && !forming.ask_every_peer(&identity, node_id, &members).await {
            return;
        }
        if forms {
            initialise_when_peers_match(&raft, &identity, &forming, node_id, members).await;
        }
    });
    Ok(())
}

async fn initialise_when_peers_match(
    raft: &openraft::Raft<HearthRaftConfig>,
    identity: &ClusterIdentity,
    forming: &Forming,
    node_id: u64,
    members: BTreeMap<u64, HearthNode>,
) {
    let mut report_at = Instant::now() + PEERS_MAY_STILL_START;
    loop {
        let formed =
            initialize_with_cluster_id(raft, identity, forming, node_id, members.clone()).await;
        match formed {
            Ok(cluster_id) => {
                info!(
                    node_id,
                    members = members.len(),
                    %cluster_id,
                    "cold cluster: Raft membership initialised from cluster.peers"
                );
                return;
            }
            Err(e @ ClusterError::PeerDataDiffers { .. }) => {
                if Instant::now() >= report_at {
                    error!(node_id, error = %e, "cold cluster: not formed; trying again");
                    report_at = Instant::now() + REPORT_EVERY;
                }
                tokio::time::sleep(RETRY_EVERY).await;
            }
            Err(e) => {
                warn!(
                    node_id,
                    error = %e,
                    "cold cluster: self-initialisation refused; the cluster may need an \
                     explicit POST /admin/cluster/bootstrap"
                );
                return;
            }
        }
    }
}
