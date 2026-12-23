use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tracing::{error, info, warn};

use super::{initialize_with_cluster_id, ClusterError, ELECTION_TIMEOUT_MAX_MS};
use crate::cluster::log_store::ClusterIdentity;
use crate::cluster::network::NodeInfoClient;
use crate::cluster::types::{HearthNode, HearthRaftConfig};
use crate::core::{RealmId, NODE_LOCAL_KEY_PREFIX};
use crate::storage::{StorageEngine, StorageError};

const PEER_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

const RETRY_EVERY: Duration = Duration::from_secs(1);

const PEERS_MAY_STILL_START: Duration = Duration::from_secs(5);

const REPORT_EVERY: Duration = Duration::from_secs(30);

pub(super) struct StoreDigest {
    value: [u8; 32],
    empty: bool,
}

impl StoreDigest {
    pub(super) fn of(store: &dyn StorageEngine) -> Result<Self, StorageError> {
        let mut hash = Sha256::new();
        let mut empty = true;
        for realm in store.list_realms()? {
            empty = false;
            hash.update(realm.as_uuid().as_bytes());
        }
        store.visit_entries(&RealmId::system(), &[], &[0xFF; 256], &mut |key, value| {
            if !key.starts_with(NODE_LOCAL_KEY_PREFIX) {
                for part in [key, value] {
                    hash.update(part.len().to_be_bytes());
                    hash.update(part);
                }
            }
            ControlFlow::Continue(())
        })?;
        Ok(Self {
            value: hash.finalize().into(),
            empty,
        })
    }
}

pub(super) struct Forming {
    held: Option<StoreDigest>,
    client: NodeInfoClient,
}

impl Forming {
    pub(super) fn new(held: Option<StoreDigest>, client: NodeInfoClient) -> Self {
        Self { held, client }
    }

    pub(super) fn digest(&self) -> Option<Vec<u8>> {
        self.held.as_ref().map(|held| held.value.to_vec())
    }

    fn holds_data(&self) -> bool {
        self.held.as_ref().is_some_and(|held| !held.empty)
    }

    pub(super) async fn check_peers(
        &self,
        node_id: u64,
        members: &BTreeMap<u64, HearthNode>,
    ) -> Result<(), ClusterError> {
        if !self.holds_data() {
            return Ok(());
        }
        for (&peer, node) in members.iter().filter(|(id, _)| **id != node_id) {
            let why = match self.client.get(peer, &node.addr, PEER_WAIT).await {
                Err(e) => e.to_string(),
                Ok(info) if info.cluster_id.is_some() => {
                    "it already belongs to a cluster".to_string()
                }
                Ok(info) if info.store_digest.is_none() => {
                    "it did not say what it holds (it may run an older build)".to_string()
                }
                Ok(info) if info.store_digest == self.digest() => continue,
                Ok(_) => "it holds other data, or none".to_string(),
            };
            return Err(ClusterError::PeerDataDiffers { peer, why });
        }
        Ok(())
    }
}

pub(super) async fn self_initialise(
    raft: &openraft::Raft<HearthRaftConfig>,
    identity: &Arc<ClusterIdentity>,
    forming: &Arc<Forming>,
    node_id: u64,
    members: BTreeMap<u64, HearthNode>,
) {
    match raft.is_initialized().await {
        Ok(false) => {}
        Ok(true) => return,
        Err(e) => {
            warn!(
                error = %e,
                "could not read Raft initialisation state; skipping self-initialisation"
            );
            return;
        }
    }
    if forming.holds_data() {
        let (raft, identity) = (raft.clone(), Arc::clone(identity));
        let forming = Arc::clone(forming);
        tokio::spawn(async move {
            initialise_when_peers_match(&raft, &identity, &forming, node_id, members).await;
        });
    } else {
        initialise_when_peers_match(raft, identity, forming, node_id, members).await;
    }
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
