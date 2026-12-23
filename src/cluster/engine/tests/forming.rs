use super::*;

use hearth_test_support::poll;

use crate::cluster::peer_identity::test_pki::TestCa;
use crate::cluster::{serve_with_shutdown, PeerConfig};
use crate::storage::StorageEngine;

struct Running {
    engine: Arc<ClusterEngine>,
    stop: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        let _ = self.stop.send(());
        self.server.await.unwrap();
        self.engine.shutdown().await;
    }
}

fn free_ports() -> [u16; 2] {
    let held = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    held.map(|listener| listener.local_addr().unwrap().port())
}

async fn start(ca: &TestCa, node_id: u64, ports: [u16; 2], rows: &[(&[u8], &[u8])]) -> Running {
    let dir = tempdir().unwrap().keep();
    let leaf = ca.leaf_for_node(node_id);
    let (ca_path, cert, key) = (dir.join("ca"), dir.join("cert"), dir.join("key"));
    std::fs::write(&ca_path, ca.pem()).unwrap();
    std::fs::write(&cert, &leaf.cert_pem).unwrap();
    std::fs::write(&key, &leaf.key_pem).unwrap();
    let storage_cfg = StorageConfig::dev(dir.join("data"));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let store = Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).unwrap());
    for (key, value) in rows {
        store.put(&RealmId::system(), key, value).unwrap();
    }
    let addresses = ports.map(|port| format!("127.0.0.1:{port}"));
    let peers = (1..).zip(&addresses).filter(|(id, _)| *id != node_id);
    let config = ClusterConfig {
        node_id,
        peer_address: addresses[usize::try_from(node_id - 1).unwrap()].clone(),
        peers: peers
            .map(|(id, address)| PeerConfig {
                id,
                address: address.clone(),
            })
            .collect(),
        tls_cert_path: cert,
        tls_key_path: key,
        tls_ca_cert_path: ca_path,
        read_lag_threshold_ms: None,
        write_timeout_ms: None,
        experimental_opt_in: true,
        join_existing: false,
    };
    let engine = Arc::new(
        ClusterEngine::build_clustered(store, &config, &storage_cfg)
            .await
            .unwrap(),
    );
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let serving = Arc::clone(&engine);
    let server = tokio::spawn(async move {
        let stopped = async {
            let _ = stopped.await;
        };
        serve_with_shutdown(&config, serving, stopped)
            .await
            .unwrap();
    });
    Running {
        engine,
        stop,
        server,
    }
}

async fn refusal(node: &Running) -> String {
    let members = node.engine.initial_members().cloned().unwrap();
    match node.engine.initialize_cluster(members).await {
        Err(ClusterError::PeerDataDiffers { peers }) => peers
            .split_once("node 2: ")
            .expect("names node 2")
            .1
            .to_string(),
        other => panic!("not refused for the data of node 2: {other:?}"),
    }
}

const SEED: (&[u8], &[u8]) = (b"realm:id:a", b"the realm that was restored");

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_data_forms_a_cluster_only_when_its_peer_holds_the_same() {
    let ca = TestCa::new();
    let ports = free_ports();
    let first = start(&ca, 1, ports, &[SEED]).await;
    assert!(refusal(&first).await.starts_with("no answer"));

    let empty = start(&ca, 2, ports, &[]).await;
    poll::eventually(Duration::from_secs(10), async || {
        let why = refusal(&first).await;
        why.starts_with("it holds other data")
            .then_some(())
            .ok_or(why)
    })
    .await;
    poll::throughout(Duration::from_secs(3), async || {
        match (first.engine.cluster_id(), empty.engine.cluster_id()) {
            (None, None) => Ok(()),
            formed => Err(format!("{formed:?}")),
        }
    })
    .await;
    empty.stop().await;

    let own_rate_limit: (&[u8], &[u8]) = (b"rl:ip-login:192.0.2.1", b"{}");
    let copied = start(&ca, 2, ports, &[SEED, own_rate_limit]).await;
    poll::eventually(Duration::from_secs(20), async || {
        match (first.engine.cluster_id(), copied.engine.cluster_id()) {
            (Some(a), Some(b)) if a == b => Ok(()),
            waiting => Err(format!("{waiting:?}")),
        }
    })
    .await;
    copied.stop().await;
    first.stop().await;
}
