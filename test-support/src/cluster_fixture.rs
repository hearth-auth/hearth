use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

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

use crate::poll;
use crate::small_disk::SmallDisk;

pub fn generate_cluster_certs(dir: &Path, n_nodes: usize) -> (PathBuf, Vec<(PathBuf, PathBuf)>) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed CA");
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).expect("write CA cert");

    let mut leafs = Vec::with_capacity(n_nodes);
    for i in 1..=n_nodes {
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("leaf params");
        leaf_params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::Ia5String::try_from(format!("urn:hearth:node:{i}")).expect("node URI SAN"),
        ));
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .expect("sign leaf cert");
        let cert_path = dir.join(format!("node-{i}.crt.pem"));
        let key_path = dir.join(format!("node-{i}.key.pem"));
        std::fs::write(&cert_path, leaf_cert.pem()).expect("write leaf cert");
        std::fs::write(&key_path, leaf_key.serialize_pem()).expect("write leaf key");
        leafs.push((cert_path, key_path));
    }
    (ca_path, leafs)
}

pub fn pick_free_loopback_ports(n: usize) -> Vec<u16> {
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("bind a free port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().expect("local addr").port())
        .collect()
}

pub struct Node {
    pub id: u64,
    pub addr: String,
    pub cluster: Arc<ClusterEngine>,
    pub storage: Arc<dyn StorageEngine>,
    pub faults: Arc<PeerFaults>,
    pub free_space: Arc<AtomicU64>,
    pub server: tokio::task::JoinHandle<()>,
    stop_server: tokio::sync::oneshot::Sender<()>,
    cert: PathBuf,
    key: PathBuf,
    kek: Option<[u8; 32]>,
}

pub struct ThreeNodes {
    pub nodes: Vec<Node>,
    pub leader_id: u64,
    ca_path: PathBuf,
    spare_certs: BTreeMap<u64, (PathBuf, PathBuf)>,
    identity_rows: bool,
    read_lag_threshold_ms: u64,
    tempdir: TempDir,
}

const VOTERS: RangeInclusive<u64> = 1..=3;
const SPARES: RangeInclusive<u64> = 4..=5;
const READS_STAY_OPEN_MS: u64 = 30_000;

pub const CLUSTER_KEK: [u8; 32] = [0x4B; 32];

async fn start_node(
    dir: &Path,
    id: u64,
    port: u16,
    ca: &Path,
    (cert, key): (PathBuf, PathBuf),
    kek: Option<[u8; 32]>,
    peers: Vec<PeerConfig>,
    read_lag_threshold_ms: u64,
) -> Node {
    let data_dir = dir.join(format!("node-{id}-data"));
    std::fs::create_dir_all(&data_dir).expect("create data dir");
    let storage_cfg = StorageConfig::dev(data_dir);
    let cfg = ClusterConfig {
        node_id: id,
        peer_address: format!("127.0.0.1:{port}"),
        peers,
        tls_cert_path: cert.clone(),
        tls_key_path: key.clone(),
        tls_ca_cert_path: ca.to_path_buf(),
        read_lag_threshold_ms: Some(read_lag_threshold_ms),
        write_timeout_ms: None,
        experimental_opt_in: true,
        join_existing: false,
    };
    let faults = PeerFaults::new();
    let free_space = Arc::new(AtomicU64::new(u64::MAX));
    let cluster = poll::eventually(Duration::from_secs(10), async || {
        let inner = EmbeddedStorageEngine::open_with_fs(
            storage_cfg.clone(),
            Arc::new(SmallDisk(Arc::clone(&free_space))),
        )
        .map_err(|e| format!("node {id} did not open: {e}"))?;
        ClusterEngine::build_clustered_with_peer_faults(
            Arc::new(inner),
            &cfg,
            &storage_cfg,
            Arc::clone(&faults),
        )
        .await
        .map(Arc::new)
        .map_err(|e| format!("node {id} did not open: {e}"))
    })
    .await;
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
        free_space,
        server,
        stop_server,
        cert,
        key,
        kek,
    }
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create copy target");
    for entry in std::fs::read_dir(src).expect("read dir") {
        let entry = entry.expect("dir entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).expect("copy file");
        }
    }
}

impl ThreeNodes {
    pub async fn start() -> Self {
        Self::start_with_read_lag_threshold(READS_STAY_OPEN_MS).await
    }

    pub async fn start_with_read_lag_threshold(read_lag_threshold_ms: u64) -> Self {
        let tempdir = tempfile::tempdir().expect("tempdir");
        Self::form(tempdir, read_lag_threshold_ms).await
    }

    pub async fn start_on_seeded_store(
        seed: impl FnOnce(&dyn StorageEngine) + Send + 'static,
    ) -> Self {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let root = tempdir.path().to_path_buf();
        blocking(move || {
            let store = root.join("seeded-store");
            std::fs::create_dir(&store).expect("create store dir");
            let engine =
                EmbeddedStorageEngine::open(StorageConfig::dev(store.clone())).expect("open store");
            seed(&engine);
            drop(engine);
            for id in VOTERS {
                copy_dir(&store, &root.join(format!("node-{id}-data")));
            }
        })
        .await;
        Self::form(tempdir, READS_STAY_OPEN_MS).await
    }

    async fn form(tempdir: TempDir, read_lag_threshold_ms: u64) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let all = usize::try_from(*SPARES.end()).expect("spare count fits usize");
        let (ca_path, leaf_certs) = generate_cluster_certs(tempdir.path(), all);
        let mut leaf_certs: BTreeMap<u64, (PathBuf, PathBuf)> = (1..).zip(leaf_certs).collect();
        let ports = pick_free_loopback_ports(VOTERS.count());

        let mut nodes = Vec::with_capacity(VOTERS.count());
        let mut members = BTreeMap::new();
        for (id, port) in VOTERS.zip(ports) {
            let (cert, key) = leaf_certs.remove(&id).expect("leaf cert for node");
            let node = start_node(
                tempdir.path(),
                id,
                port,
                &ca_path,
                (cert, key),
                Some(CLUSTER_KEK),
                vec![],
                read_lag_threshold_ms,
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

        for node in &nodes {
            listening(&node.addr).await;
        }
        nodes[0]
            .cluster
            .initialize_cluster(members)
            .await
            .expect("initialize cluster");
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
            read_lag_threshold_ms,
            tempdir,
        }
    }

    pub async fn start_spare(&mut self, id: u64) -> &Node {
        self.start_spare_with_kek(id, Some(CLUSTER_KEK)).await
    }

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
            self.read_lag_threshold_ms,
        )
        .await;
        listening(&node.addr).await;
        self.nodes.push(node);
        self.node(id)
    }

    pub fn node(&self, id: u64) -> &Node {
        self.nodes
            .iter()
            .find(|n| n.id == id)
            .expect("node with that id")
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

    pub fn partition(&self, side_a: &[u64], side_b: &[u64]) {
        for a in side_a {
            for b in side_b {
                self.node(*a).faults.isolate(*b);
                self.node(*b).faults.isolate(*a);
            }
        }
    }

    pub fn heal(&self) {
        for n in &self.nodes {
            n.faults.heal_all();
        }
    }

    pub async fn restart(&mut self, id: u64) -> &Node {
        self.restart_with_peers(id, vec![]).await
    }

    pub async fn restart_with_peers(&mut self, id: u64, peers: Vec<PeerConfig>) -> &Node {
        let at = self
            .nodes
            .iter()
            .position(|n| n.id == id)
            .expect("node with that id");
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
        let mut cluster = Some(cluster);
        let engine = poll::eventually(Duration::from_secs(10), || {
            let shared = cluster
                .take()
                .expect("the engine is put back while it is held");
            std::future::ready(Arc::try_unwrap(shared).map_err(|held| {
                let handles = Arc::strong_count(&held);
                cluster = Some(held);
                format!("node {id}'s engine is still held ({handles} handles)")
            }))
        })
        .await;
        drop(engine);
        let port = addr
            .rsplit(':')
            .next()
            .expect("port in addr")
            .parse()
            .expect("numeric port");
        let node = start_node(
            self.tempdir.path(),
            id,
            port,
            &self.ca_path,
            (cert, key),
            kek,
            peers,
            self.read_lag_threshold_ms,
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
        drop(EmbeddedIdentityEngine::new(storage, clock, config, audit).expect("identity engine"));
    })
    .await;
}

pub async fn wait_for_leader(
    engines: &[Arc<ClusterEngine>],
    dead: &[u64],
    timeout: Duration,
) -> u64 {
    poll::eventually(timeout, async || {
        let live: Vec<_> = engines
            .iter()
            .filter_map(|e| e.raft_metrics())
            .filter(|m| !dead.contains(&m.id))
            .collect();
        match live[0].current_leader {
            Some(leader)
                if !dead.contains(&leader)
                    && live.iter().all(|m| m.current_leader == Some(leader)) =>
            {
                Ok(leader)
            }
            _ => Err(format!(
                "no leader elected; leaders seen: {:?}",
                live.iter()
                    .map(|m| (m.id, m.current_leader))
                    .collect::<Vec<_>>()
            )),
        }
    })
    .await
}

pub async fn wait_ready(engines: &[Arc<ClusterEngine>], timeout: Duration) {
    poll::eventually(timeout, async || {
        let reasons: Vec<_> = engines.iter().map(|e| e.not_ready_reason()).collect();
        if reasons.iter().all(Option::is_none) {
            Ok(())
        } else {
            Err(format!("not every node was ready: {reasons:?}"))
        }
    })
    .await;
}

pub fn applied(engine: &ClusterEngine) -> u64 {
    engine
        .raft_metrics()
        .and_then(|m| m.last_applied.map(|l| l.index))
        .unwrap_or(0)
}

pub async fn wait_converged(engines: &[Arc<ClusterEngine>], timeout: Duration) {
    poll::eventually(timeout, async || {
        let target = engines
            .iter()
            .filter_map(|e| e.raft_metrics().and_then(|m| m.last_log_index))
            .max()
            .unwrap_or(0);
        if target > 0 && engines.iter().all(|e| applied(e) >= target) {
            Ok(())
        } else {
            Err(format!(
                "replication did not converge to index {target}: applied {:?}",
                engines.iter().map(|e| applied(e)).collect::<Vec<_>>()
            ))
        }
    })
    .await;
}

async fn listening(addr: &str) {
    poll::eventually(Duration::from_secs(10), async || {
        tokio::net::TcpStream::connect(addr).await.map(drop)
    })
    .await;
}

pub fn realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

pub fn counter(bytes: Option<Vec<u8>>) -> u64 {
    let bytes = bytes.expect("the counter row exists");
    u64::from_le_bytes(bytes.as_slice().try_into().expect("8-byte LE counter"))
}

pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("blocking task")
}
