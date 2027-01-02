use super::*;

use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

use crate::cluster::engine::forming::HeldData;
use crate::cluster::peer_identity::test_pki::TestCa;
use crate::cluster::{serve_with_shutdown, PeerConfig};
use crate::storage::StorageEngine;

pub(super) struct Running {
    pub(super) engine: Arc<ClusterEngine>,
    stop: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
}

impl Running {
    pub(super) async fn stop(self) {
        let _ = self.stop.send(());
        self.server.await.unwrap();
        self.engine.shutdown().await;
    }
}

pub(super) type Rows<'a> = &'a [(&'a [u8], &'a [u8])];

pub(super) async fn start(ca: &TestCa, node_id: u64, ports: [u16; 2], rows: Rows<'_>) -> Running {
    start_with_users(ca, node_id, ports, rows, &[]).await
}

async fn start_with_users(
    ca: &TestCa,
    node_id: u64,
    ports: [u16; 2],
    rows: Rows<'_>,
    users: Rows<'_>,
) -> Running {
    hearth_test_support::cluster_threads::end_before_this_test();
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
    for (key, value) in users {
        let realm = RealmId::new(uuid::Uuid::from_u128(7));
        store.put(&realm, key, value).unwrap();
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
    let ports = [free_port(), free_port()];
    let first = start(&ca, 1, ports, &[SEED]).await;
    assert!(refusal(&first).await.starts_with("no answer"));
    assert!(first.engine.unshared_data().is_some());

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

#[tokio::test(flavor = "multi_thread")]
async fn nodes_with_the_same_realms_and_another_user_form_no_cluster() {
    const USER: (&[u8], &[u8]) = (b"usr:id:x", b"a user");
    const CHANGED: (&[u8], &[u8]) = (b"usr:id:x", b"the user, changed later");
    let ca = TestCa::new();
    let ports = [free_port(), free_port()];
    let first = start_with_users(&ca, 1, ports, &[SEED], &[USER]).await;
    let older = start_with_users(&ca, 2, ports, &[SEED], &[CHANGED]).await;
    poll::eventually(Duration::from_secs(10), async || {
        let why = refusal(&first).await;
        why.starts_with("it holds other data")
            .then_some(())
            .ok_or(why)
    })
    .await;
    poll::throughout(Duration::from_secs(3), async || {
        match (first.engine.cluster_id(), older.engine.cluster_id()) {
            (None, None) => Ok(()),
            formed => Err(format!("{formed:?}")),
        }
    })
    .await;
    older.stop().await;

    let own_rate_limit: (&[u8], &[u8]) = (b"rl:ip-login:192.0.2.1", b"{}");
    let copied = start_with_users(&ca, 2, ports, &[SEED], &[USER, own_rate_limit]).await;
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

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_node_forms_no_cluster_with_a_peer_that_holds_data_or_has_a_cluster() {
    let ca = TestCa::new();
    let ports = [free_port(), free_port()];
    let first = start(&ca, 1, ports, &[]).await;
    assert_eq!(first.engine.unshared_data(), None);
    let with_data = start(&ca, 2, ports, &[SEED]).await;
    poll::eventually(Duration::from_secs(10), async || {
        let why = refusal(&first).await;
        (why == "it holds data, and this node holds none")
            .then_some(())
            .ok_or(why)
    })
    .await;
    with_data.stop().await;
    first.stop().await;

    let ports = [free_port(), free_port()];
    let has_a_cluster = start(&ca, 2, ports, &[]).await;
    let members = has_a_cluster.engine.initial_members().cloned().unwrap();
    let raft = has_a_cluster.engine.raft.as_ref().unwrap();
    raft.initialize(members).await.unwrap();
    let forming = has_a_cluster.engine.forming.as_ref().unwrap();
    forming.every_peer_has_answered();
    let late = start(&ca, 1, ports, &[]).await;
    assert_eq!(refusal(&late).await, "it already belongs to a cluster");
    assert_eq!(late.engine.cluster_id(), None);
    late.stop().await;
    has_a_cluster.stop().await;
}

#[test]
fn two_stores_hold_the_same_only_when_each_realm_has_the_same_rows() {
    type Row<'a> = (&'a [u8], &'a [u8]);
    const ROW: Row<'_> = (b"note:x", b"the only row of its realm");
    let held = |rows: &[(u128, Row<'_>)]| {
        let dir = tempdir().unwrap();
        let store = open_engine(dir.path());
        for (realm, (key, value)) in rows {
            let realm = RealmId::new(Uuid::from_u128(*realm));
            store.put(&realm, key, value).unwrap();
        }
        let identity = ClusterIdentity::in_memory(None);
        HeldData::of(&*store).unwrap().tell(&identity);
        identity.unshared_data()
    };
    assert_eq!(held(&[]), None);
    let one = held(&[(7, ROW)]);
    assert!(one.is_some());
    assert_ne!(one, held(&[(8, ROW)]), "the row of another realm");
    let local: Row<'_> = (b"rl:ip-login:192.0.2.1", b"{}");
    assert_eq!(held(&[(8, local)]), None);
    assert_eq!(one, held(&[(7, ROW), (8, local)]), "a row of one node");
}
