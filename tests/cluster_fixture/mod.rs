//! Shared three-node loopback cluster fixture for the cluster test binaries
//! (`cluster_follower_write_forwarding`, `cluster_peer_message_size`,
//! `cluster_membership`).
//!
//! Three real nodes — three `EmbeddedStorageEngine`s under three
//! `ClusterEngine`s, talking openraft over real mTLS gRPC sockets on
//! loopback, each with a `PeerFaults` injector on its outbound peer RPCs.
//! Spare nodes `4` and `5` start later, pristine, to be added to the
//! cluster ([`ThreeNodes::start_spare`]). The voters can also start on
//! copies of one seeded store ([`ThreeNodes::start_on_seeded_store`]).
//!
//! Every node answers the promotion preflight's KEK question with the
//! identity layer's probe, under [`CLUSTER_KEK`] unless a test starts a
//! spare with another one ([`ThreeNodes::start_spare_with_kek`]).

#![allow(dead_code, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::cluster::{
    serve_with_shutdown, ClusterEngine, ClusterStorageAdapter, HearthNode, PeerFaults,
};
use hearth::config::{ClusterConfig, PeerConfig};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::signing_key_probe::GlobalSigningKeyProbe;
use hearth::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tempfile::TempDir;
use uuid::Uuid;

// ── Throwaway mTLS bundle ────────────────────────────────────────────────────

pub fn generate_cluster_certs(dir: &Path, n_nodes: usize) -> (PathBuf, Vec<(PathBuf, PathBuf)>) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mut leafs = Vec::with_capacity(n_nodes);
    for i in 1..=n_nodes {
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        // Each peer certificate names its node ID (cluster-membership-changes 1.3).
        leaf_params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::Ia5String::try_from(format!("urn:hearth:node:{i}")).unwrap(),
        ));
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let cert_path = dir.join(format!("node-{i}.crt.pem"));
        let key_path = dir.join(format!("node-{i}.key.pem"));
        std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
        leafs.push((cert_path, key_path));
    }
    (ca_path, leafs)
}

pub fn pick_free_loopback_ports(n: usize) -> Vec<u16> {
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect()
}

// ── The cluster ──────────────────────────────────────────────────────────────

/// One `hearth serve` process: its Raft engine, the storage handle the
/// application layer uses, the fault injector on its outbound peer RPCs, and
/// the peer gRPC server task.
pub struct Node {
    pub id: u64,
    /// Its peer address.
    pub addr: String,
    pub cluster: Arc<ClusterEngine>,
    pub storage: Arc<dyn StorageEngine>,
    pub faults: Arc<PeerFaults>,
    pub server: tokio::task::JoinHandle<()>,
    /// Stops the peer server gracefully: it drains its connections, which
    /// hold handles on the engine.
    stop_server: tokio::sync::oneshot::Sender<()>,
    /// Its peer certificate and key, and its key-encryption key, kept for a
    /// restart.
    cert: PathBuf,
    key: PathBuf,
    kek: Option<[u8; 32]>,
}

pub struct ThreeNodes {
    pub nodes: Vec<Node>,
    pub leader_id: u64,
    /// The cluster CA, and the certificate and key of each spare node.
    ca_path: PathBuf,
    spare_certs: BTreeMap<u64, (PathBuf, PathBuf)>,
    /// Whether the identity engine's start-up rows (the global signing key
    /// among them) are written yet.
    identity_rows: bool,
    tempdir: TempDir,
}

/// The node IDs of the first three voters, and of the spare nodes.
const VOTERS: RangeInclusive<u64> = 1..=3;
const SPARES: RangeInclusive<u64> = 4..=5;

/// The key-encryption key every node holds unless a test says otherwise:
/// `HEARTH_KEK` on a real node.
pub const CLUSTER_KEK: [u8; 32] = [0x4B; 32];

/// Starts node `id` on its data directory under `dir` (created empty on the
/// first start), serving peer RPCs on `port`, with `leaf` as its peer
/// certificate and key, `kek` as its key-encryption key and `peers` as its
/// `cluster.peers`. A new node holds
/// no cluster until one initialises it or a leader adds it.
///
/// A restarted node's previous process may still hold its storage and
/// `raft.db` for a moment while its tasks wind down, so opening either is
/// retried for a few seconds.
async fn start_node(
    dir: &Path,
    id: u64,
    port: u16,
    ca: &Path,
    (cert, key): (PathBuf, PathBuf),
    kek: Option<[u8; 32]>,
    peers: Vec<PeerConfig>,
) -> Node {
    let data_dir = dir.join(format!("node-{id}-data"));
    std::fs::create_dir_all(&data_dir).unwrap();
    let storage_cfg = StorageConfig::dev(data_dir);
    let cfg = ClusterConfig {
        node_id: id,
        peer_address: format!("127.0.0.1:{port}"),
        peers,
        tls_cert_path: cert.clone(),
        tls_key_path: key.clone(),
        tls_ca_cert_path: ca.to_path_buf(),
        // Generous: follower reads must not be fenced by the lag
        // monitor during the brief window between commit and apply.
        read_lag_threshold_ms: Some(30_000),
        write_timeout_ms: None,
        experimental_opt_in: true,
        join_existing: false,
    };
    let faults = PeerFaults::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let cluster = loop {
        let opened = match EmbeddedStorageEngine::open(storage_cfg.clone()) {
            Ok(inner) => ClusterEngine::build_clustered_with_peer_faults(
                Arc::new(inner),
                &cfg,
                &storage_cfg,
                Arc::clone(&faults),
            )
            .await
            .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match opened {
            Ok(engine) => break Arc::new(engine),
            Err(e) => {
                assert!(Instant::now() < deadline, "node {id} did not open: {e}");
                // AUDIT: justified-sleep: retry while the previous process of a restarted node releases its storage lock
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    // As `hearth serve` does once it knows its KEK.
    cluster.set_signing_key_probe(Arc::new(GlobalSigningKeyProbe::new(
        kek.map(StorageKek::new),
    )));
    let serve_engine = Arc::clone(&cluster);
    let serve_cfg = cfg.clone();
    let (stop_server, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let stop = async {
            let _ = stopped.await;
        };
        let _ = serve_with_shutdown(&serve_cfg, serve_engine, stop).await;
    });
    let storage: Arc<dyn StorageEngine> =
        Arc::new(ClusterStorageAdapter::new(Arc::clone(&cluster)));
    Node {
        id,
        addr: cfg.peer_address,
        cluster,
        storage,
        faults,
        server,
        stop_server,
        cert,
        key,
        kek,
    }
}

/// Copies a stopped node's data directory, file by file.
fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

impl ThreeNodes {
    pub async fn start() -> Self {
        Self::form(tempfile::tempdir().unwrap()).await
    }

    /// Starts three voters as [`Self::start`] does, each on its own copy of
    /// one store that `seed` wrote before the cluster formed, as the
    /// clustering guide forms a cluster from a seeded or restored store. The
    /// seeded rows are in every voter's store and in no Raft log.
    pub async fn start_on_seeded_store(
        seed: impl FnOnce(&dyn StorageEngine) + Send + 'static,
    ) -> Self {
        let tempdir = tempfile::tempdir().unwrap();
        let root = tempdir.path().to_path_buf();
        blocking(move || {
            let store = root.join("seeded-store");
            std::fs::create_dir(&store).unwrap();
            let engine = EmbeddedStorageEngine::open(StorageConfig::dev(store.clone())).unwrap();
            seed(&engine);
            drop(engine);
            for id in VOTERS {
                copy_dir(&store, &root.join(format!("node-{id}-data")));
            }
        })
        .await;
        Self::form(tempdir).await
    }

    /// Starts the three voters on their data directories under `tempdir`
    /// and forms the cluster.
    async fn form(tempdir: TempDir) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let all = usize::try_from(*SPARES.end()).unwrap();
        let (ca_path, leaf_certs) = generate_cluster_certs(tempdir.path(), all);
        let mut leaf_certs: BTreeMap<u64, (PathBuf, PathBuf)> = (1..).zip(leaf_certs).collect();
        let ports = pick_free_loopback_ports(VOTERS.count());

        let mut nodes = Vec::with_capacity(VOTERS.count());
        let mut members = BTreeMap::new();
        for (id, port) in VOTERS.zip(ports) {
            let (cert, key) = leaf_certs.remove(&id).unwrap();
            let node = start_node(
                tempdir.path(),
                id,
                port,
                &ca_path,
                (cert, key),
                Some(CLUSTER_KEK),
                vec![],
            )
            .await;
            members.insert(
                id,
                HearthNode {
                    addr: node.addr.clone(),
                },
            );
            nodes.push(node);
        }

        // AUDIT: justified-sleep: gRPC listeners need OS scheduling time to bind before the bootstrap RPC attempts connections
        tokio::time::sleep(Duration::from_millis(400)).await;
        nodes[0].cluster.initialize_cluster(members).await.unwrap();
        let engines: Vec<Arc<ClusterEngine>> =
            nodes.iter().map(|n| Arc::clone(&n.cluster)).collect();
        let leader_id = wait_for_leader(&engines, &[], Duration::from_secs(20)).await;
        wait_converged(&engines, Duration::from_secs(20)).await;
        wait_ready(&engines, Duration::from_secs(20)).await;
        Self {
            nodes,
            leader_id,
            ca_path,
            spare_certs: leaf_certs,
            identity_rows: false,
            tempdir,
        }
    }

    /// Starts spare node `id` (4 or 5), pristine, with [`CLUSTER_KEK`]: it
    /// serves peer RPCs and waits for a leader to add it. Returns it.
    pub async fn start_spare(&mut self, id: u64) -> &Node {
        self.start_spare_with_kek(id, Some(CLUSTER_KEK)).await
    }

    /// Starts spare node `id` (4 or 5) as [`Self::start_spare`] does, with
    /// `kek` as its key-encryption key (`None`: it has none).
    ///
    /// A learner passes the promotion preflight only once it holds the
    /// global signing key, so the first spare to start has the identity
    /// engine write its start-up rows through the leader first, under
    /// [`CLUSTER_KEK`], as the voters' `hearth serve` would have.
    pub async fn start_spare_with_kek(&mut self, id: u64, kek: Option<[u8; 32]>) -> &Node {
        assert!(SPARES.contains(&id), "spare nodes are {SPARES:?}");
        if !self.identity_rows {
            write_identity_rows(Arc::clone(&self.leader().storage)).await;
            self.identity_rows = true;
        }
        let (cert, key) = self
            .spare_certs
            .remove(&id)
            .expect("each spare starts once");
        let port = pick_free_loopback_ports(1)[0];
        let node = start_node(
            self.tempdir.path(),
            id,
            port,
            &self.ca_path,
            (cert, key),
            kek,
            vec![],
        )
        .await;
        // AUDIT: justified-sleep: the spare's gRPC listener needs OS scheduling time to bind before a leader dials it
        tokio::time::sleep(Duration::from_millis(400)).await;
        self.nodes.push(node);
        self.node(id)
    }

    pub fn node(&self, id: u64) -> &Node {
        self.nodes.iter().find(|n| n.id == id).unwrap()
    }

    pub fn leader(&self) -> &Node {
        self.node(self.leader_id)
    }

    pub fn followers(&self) -> Vec<&Node> {
        self.nodes
            .iter()
            .filter(|n| n.id != self.leader_id)
            .collect()
    }

    pub fn engines(&self) -> Vec<Arc<ClusterEngine>> {
        self.nodes.iter().map(|n| Arc::clone(&n.cluster)).collect()
    }

    pub async fn converge(&self) {
        wait_converged(&self.engines(), Duration::from_secs(20)).await;
    }

    /// Cuts every link between a node of `side_a` and a node of `side_b`,
    /// both ways.
    pub fn partition(&self, side_a: &[u64], side_b: &[u64]) {
        for a in side_a {
            for b in side_b {
                self.node(*a).faults.isolate(*b);
                self.node(*b).faults.isolate(*a);
            }
        }
    }

    /// Clears every fault on every node: drops, delays and lost replies.
    pub fn heal(&self) {
        for n in &self.nodes {
            n.faults.heal_all();
        }
    }

    /// Restarts node `id` on its data directory, at its address: stops its
    /// Raft core and peer server, waits until nothing holds its engine, and
    /// starts it again. The caller must hold no handle on the node's engine
    /// or storage. Returns the restarted node.
    pub async fn restart(&mut self, id: u64) -> &Node {
        self.restart_with_peers(id, vec![]).await
    }

    /// [`Self::restart`], with `peers` as the node's `cluster.peers`.
    pub async fn restart_with_peers(&mut self, id: u64, peers: Vec<PeerConfig>) -> &Node {
        let at = self.nodes.iter().position(|n| n.id == id).unwrap();
        let Node {
            addr,
            cluster,
            storage,
            server,
            stop_server,
            cert,
            key,
            kek,
            ..
        } = self.nodes.remove(at);
        cluster.shutdown().await;
        let _ = stop_server.send(());
        if tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .is_err()
        {
            panic!("node {id}'s peer server did not drain within 10 s");
        }
        drop(storage);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cluster = cluster;
        loop {
            match Arc::try_unwrap(cluster) {
                Ok(engine) => {
                    drop(engine);
                    break;
                }
                Err(held) => {
                    assert!(
                        Instant::now() < deadline,
                        "node {id}'s engine is still held ({} handles)",
                        Arc::strong_count(&held)
                    );
                    cluster = held;
                    // AUDIT: justified-sleep: poll interval while the stopped node's tasks drop their engine handles
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        let port = addr.rsplit(':').next().unwrap().parse().unwrap();
        let node = start_node(
            self.tempdir.path(),
            id,
            port,
            &self.ca_path,
            (cert, key),
            kek,
            peers,
        )
        .await;
        self.nodes.push(node);
        self.node(id)
    }

    pub fn shutdown(self) {
        for n in self.nodes {
            n.server.abort();
        }
    }
}

/// Builds an identity engine on `storage` with [`CLUSTER_KEK`], which
/// writes its start-up rows (the KEK marker, the global signing key and the
/// system realm), then drops it.
async fn write_identity_rows(storage: Arc<dyn StorageEngine>) {
    blocking(move || {
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>;
        let config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            key_encryption_key: Some(StorageKek::new(CLUSTER_KEK)),
            ..IdentityConfig::default()
        };
        drop(EmbeddedIdentityEngine::new(storage, clock, config, audit).unwrap());
    })
    .await;
}

/// The node every live node agrees leads, ignoring nodes in `dead`.
pub async fn wait_for_leader(
    engines: &[Arc<ClusterEngine>],
    dead: &[u64],
    timeout: Duration,
) -> u64 {
    let deadline = Instant::now() + timeout;
    loop {
        let live: Vec<_> = engines
            .iter()
            .filter_map(|e| e.raft_metrics())
            .filter(|m| !dead.contains(&m.id))
            .collect();
        if let Some(leader) = live[0].current_leader {
            if !dead.contains(&leader) && live.iter().all(|m| m.current_leader == Some(leader)) {
                return leader;
            }
        }
        assert!(
            Instant::now() <= deadline,
            "no leader elected in {timeout:?}"
        );
        // AUDIT: justified-sleep: poll interval inside leader-election loop; openraft exposes no ready-signal channel
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Blocks until every node reports ready (`not_ready_reason` is `None`): it
/// has a leader with a quorum, and its read gate is open. `serve` builds the
/// application stack under the start-up read exemption; this fixture has
/// none. A new leader's first heartbeats carry no quorum acknowledgement, so
/// its followers are out of contact for a moment after the election.
pub async fn wait_ready(engines: &[Arc<ClusterEngine>], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let reasons: Vec<_> = engines.iter().map(|e| e.not_ready_reason()).collect();
        if reasons.iter().all(Option::is_none) {
            return;
        }
        assert!(
            Instant::now() <= deadline,
            "not every node was ready within {timeout:?}: {reasons:?}"
        );
        // AUDIT: justified-sleep: poll interval for the nodes' read gates; a gate opens on a heartbeat, with no notification hook
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn applied(engine: &ClusterEngine) -> u64 {
    engine
        .raft_metrics()
        .and_then(|m| m.last_applied.map(|l| l.index))
        .unwrap_or(0)
}

/// Waits until every engine has applied every entry any of them has logged.
pub async fn wait_converged(engines: &[Arc<ClusterEngine>], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let target = engines
            .iter()
            .filter_map(|e| e.raft_metrics().and_then(|m| m.last_log_index))
            .max()
            .unwrap_or(0);
        if target > 0 && engines.iter().all(|e| applied(e) >= target) {
            return;
        }
        assert!(
            Instant::now() <= deadline,
            "replication did not converge within {timeout:?}"
        );
        // AUDIT: justified-sleep: poll interval inside replication-convergence loop; log commit is async with no notification hook
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub fn realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

pub fn counter(bytes: Option<Vec<u8>>) -> u64 {
    let bytes = bytes.expect("the counter row exists");
    u64::from_le_bytes(bytes.as_slice().try_into().expect("8-byte LE counter"))
}

/// Runs a synchronous storage call off the async worker (the adapter blocks).
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}
