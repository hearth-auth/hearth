//! `/admin/cluster/*` on a real `hearth serve` process in cluster mode.
//!
//! The cluster admin handlers answer `503 not in cluster mode` when the HTTP
//! state holds no cluster engine. `serve` built the engine but never handed it
//! to the HTTP state, so on a running cluster every node answered that 503 to
//! `GET /admin/cluster/status`, `POST /admin/cluster/bootstrap` and
//! `POST /admin/cluster/transfer-leadership`. The handler tests build their
//! state by hand, so only a test through `serve` catches the wiring.
//!
//! Production mode throughout: three `hearth serve` processes with HTTPS, peer
//! mTLS, a key-encryption key and `HEARTH_MASTER_KEY`, started from copies of
//! one store, and an operator token from `hearth admin token` minted into that
//! store before the copy (the documented rebuild).

use std::hash::{BuildHasher, RandomState};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::{
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig,
};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const MASTER_KEY: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
const KEK_HEX: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const ISSUER: &str = "https://auth.hearth.example";
const OPERATOR: &str = "ops@hearth.example";
const SYSTEM_REALM: &str = "00000000-0000-0000-0000-000000000000";

/// Kills the server when the test ends, whatever the outcome.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A port `p` with `p - 1` free too: with TLS on, `serve` also binds an
/// HTTP-to-HTTPS redirect listener on `port - 1`.
fn free_port_pair() -> u16 {
    for _ in 0..100 {
        let redirect = next_ports(2);
        if is_free(redirect) && is_free(redirect + 1) {
            return redirect + 1;
        }
    }
    panic!("no free port pair below the ephemeral range on 127.0.0.1");
}

fn free_port() -> u16 {
    for _ in 0..100 {
        let port = next_ports(1);
        if is_free(port) {
            return port;
        }
    }
    panic!("no free port below the ephemeral range on 127.0.0.1");
}

fn is_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// The lowest port the tests use: local services often hold lower ones.
const LOWEST_TEST_PORT: u16 = 20_000;

/// The first of `count` consecutive ports below the ephemeral range. Each
/// call in this process gets new ports. The counter starts at a random point,
/// so two test processes seldom try the same ports.
fn next_ports(count: u16) -> u16 {
    static NEXT: OnceLock<AtomicU32> = OnceLock::new();
    let span = u32::from(ephemeral_low().saturating_sub(LOWEST_TEST_PORT));
    assert!(
        span >= 1_000,
        "fewer than 1,000 ports below the ephemeral range"
    );
    let next = NEXT.get_or_init(|| {
        let start = RandomState::new().hash_one(std::process::id()) % u64::from(span);
        AtomicU32::new(u32::try_from(start).expect("start is below span"))
    });
    loop {
        let offset = next.fetch_add(u32::from(count), Ordering::Relaxed) % span;
        if offset + u32::from(count) <= span {
            return LOWEST_TEST_PORT + u16::try_from(offset).expect("offset is below span");
        }
    }
}

/// The first port of the kernel's ephemeral range, from which `bind(0)` and
/// outgoing connections get their local port. 32768 (the Linux default) when
/// `ip_local_port_range` is missing.
fn ephemeral_low() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768)
}

/// The tests stop nodes and start them again on the same ports. While a node
/// is down, a port from the ephemeral range can go to any `bind(0)` or
/// outgoing connection on the host, and the restart then fails with "Address
/// already in use". No `bind(0)` or outgoing connection gets a port from
/// below that range.
#[test]
fn node_ports_come_from_below_the_ephemeral_range() {
    let low = ephemeral_low();
    let mut ports = Vec::new();
    for _ in 0..3 {
        let port = free_port_pair();
        ports.extend([port - 1, port, free_port()]);
    }
    for port in &ports {
        assert!(
            *port < low,
            "port {port} is in the ephemeral range (from {low}): {ports:?}"
        );
    }
    let mut distinct = ports.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        ports.len(),
        "every node port is different: {ports:?}"
    );
}

/// A CA and one leaf for `localhost` / `127.0.0.1`, used for both HTTPS and
/// peer mTLS. Returns the CA certificate PEM.
fn write_certs(dir: &Path) -> String {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca = ca_params.self_signed(&ca_key).expect("ca cert");
    let leaf = |name: &str, node: Option<u64>| {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
                .expect("leaf params");
        // A peer certificate names its node ID (cluster-membership-changes 1.3).
        if let Some(node) = node {
            params.subject_alt_names.push(rcgen::SanType::URI(
                rcgen::Ia5String::try_from(format!("urn:hearth:node:{node}")).expect("node uri"),
            ));
        }
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &ca, &ca_key).expect("leaf cert");
        std::fs::write(dir.join(format!("{name}.crt")), cert.pem()).expect("write leaf");
        std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).expect("write key");
    };
    // The HTTPS listener's certificate, shared by every node.
    leaf("node", None);
    for id in 1..=3 {
        leaf(&format!("peer{id}"), Some(id));
    }
    std::fs::write(dir.join("ca.crt"), ca.pem()).expect("write ca");
    ca.pem()
}

/// An empty production store whose system realm holds one operator account
/// with `realm.admin`. Every engine is dropped on return, which releases the
/// data-directory lock.
fn seed_operator(data_dir: &Path) {
    // nextest runs each test in its own process, so this cannot leak.
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    std::env::remove_var("HEARTH_KEK");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::production(
            data_dir.to_path_buf(),
            64 * 1024 * 1024,
            4 * 1024 * 1024,
            10_000,
        ))
        .expect("open the production store"),
    );
    let kek: [u8; 32] = hex::decode(KEK_HEX)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock)).with_kek(Some(kek)),
    );
    let identity = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            key_encryption_key: Some(StorageKek::new(kek)),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac) as Arc<dyn RbacEngine>,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");

    let sys = RealmId::new(uuid::Uuid::nil());
    rbac.seed_realm(&sys).expect("seed system realm roles");
    let role = rbac
        .get_role_by_name(&sys, "realm.admin")
        .expect("look up realm.admin")
        .expect("realm.admin seeded");
    let user = hearth::identity::IdentityEngine::create_admin_user(
        &identity,
        &CreateUserRequest {
            email: OPERATOR.into(),
            display_name: "Operator".into(),
            ..Default::default()
        },
    )
    .expect("operator account");
    rbac.assign_role(
        &sys,
        &AssignRoleRequest {
            subject: Subject::User(user.id().clone()),
            role_id: role.id.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("grant realm.admin");
}

/// One node of the test cluster.
#[derive(Clone)]
struct NodeSpec {
    id: u64,
    port: u16,
    peer_port: u16,
}

/// A production `hearth.yaml` for `node`, whose `cluster.peers` lists every
/// other node of `cluster`.
fn write_config(dir: &Path, node: &NodeSpec, cluster: &[NodeSpec]) -> PathBuf {
    let d = dir.display();
    let id = node.id;
    let peers: String = cluster
        .iter()
        .filter(|n| n.id != id)
        .map(|n| {
            format!(
                "    - id: {}\n      address: \"localhost:{}\"\n",
                n.id, n.peer_port
            )
        })
        .collect();
    let path = dir.join(format!("node{id}.yaml"));
    std::fs::write(
        &path,
        format!(
            "oidc:\n  issuer: \"{ISSUER}\"\n\
             server:\n  bind_address: \"127.0.0.1\"\n  port: {port}\n\
             \x20 tls_cert_path: \"{d}/node.crt\"\n  tls_key_path: \"{d}/node.key\"\n\
             security:\n  key_encryption_key: \"{KEK_HEX}\"\n\
             \x20 allowed_hosts: [\"auth.hearth.example\", \"localhost\"]\n\
             storage:\n  data_dir: \"{d}/data{id}\"\n\
             email:\n  transport: log\n  allow_log_transport_in_production: true\n\
             cluster:\n  node_id: {id}\n  experimental_opt_in: true\n\
             \x20 peer_address: \"127.0.0.1:{peer_port}\"\n\
             \x20 peers:\n{peers}\
             \x20 tls_cert_path: \"{d}/peer{id}.crt\"\n  tls_key_path: \"{d}/peer{id}.key\"\n\
             \x20 tls_ca_cert_path: \"{d}/ca.crt\"\n",
            port = node.port,
            peer_port = node.peer_port,
        ),
    )
    .expect("write config");
    path
}

/// Copies a stopped node's data directory, file by file.
fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir(dst).expect("create the node's data directory");
    for entry in std::fs::read_dir(src).expect("read the seed store") {
        let entry = entry.expect("entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).expect("copy a store file");
        }
    }
}

fn hearth() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hearth"));
    cmd.env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY);
    cmd
}

/// `GET` or `POST` an `/admin/cluster/*` route with the system-realm token.
async fn cluster_admin(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    token: &str,
) -> (u16, String) {
    let resp = client
        .request(method, url)
        .bearer_auth(token)
        .header("X-Realm-ID", SYSTEM_REALM)
        .send()
        .await
        .expect("request");
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap_or_default())
}

/// Mints a 10-minute system-realm token into the stopped store `seed` with
/// `hearth admin token`, reading the issuer and KEK from `config`.
fn mint_token(seed: &Path, config: &Path) -> String {
    let mint = hearth()
        .args([
            "admin",
            "token",
            "--user",
            OPERATOR,
            "--ttl",
            "10m",
            "--data-dir",
        ])
        .arg(seed)
        .arg("--config")
        .arg(config)
        .output()
        .expect("run hearth admin token");
    assert!(
        mint.status.success(),
        "hearth admin token: {}",
        String::from_utf8_lossy(&mint.stderr)
    );
    String::from_utf8(mint.stdout)
        .expect("utf-8")
        .trim()
        .to_string()
}

/// Starts one `hearth serve` per node, each on its own copy of `seed`. Returns
/// the running servers and their log files.
fn start_nodes(
    dir: &Path,
    seed: &Path,
    cluster: &[NodeSpec],
    configs: &[PathBuf],
) -> (Vec<Server>, Vec<PathBuf>) {
    let mut servers = Vec::new();
    let mut logs = Vec::new();
    for (node, config) in cluster.iter().zip(configs) {
        copy_dir(seed, &dir.join(format!("data{}", node.id)));
        let (server, log_path) = spawn_node(dir, node, config);
        servers.push(server);
        logs.push(log_path);
    }
    (servers, logs)
}

/// Starts `hearth serve` for `node` on the data directory it already has.
/// Returns the server and its log file (truncated on each start).
fn spawn_node(dir: &Path, node: &NodeSpec, config: &Path) -> (Server, PathBuf) {
    let log_path = dir.join(format!("node{}.log", node.id));
    let log = std::fs::File::create(&log_path).expect("log file");
    let server = Server(
        hearth()
            .args(["serve", "--config"])
            .arg(config)
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn hearth serve"),
    );
    (server, log_path)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cluster_admin_api_reaches_the_raft_engine_of_every_serving_node() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_pem = write_certs(dir.path());
    let cluster: Vec<NodeSpec> = (1..=3)
        .map(|id| NodeSpec {
            id,
            port: free_port_pair(),
            peer_port: free_port(),
        })
        .collect();
    let configs: Vec<PathBuf> = cluster
        .iter()
        .map(|n| write_config(dir.path(), n, &cluster))
        .collect();

    // The documented rebuild: seed one store, mint the token into it while it
    // holds no raft.db, then start every node from a copy of it.
    let seed = dir.path().join("seed");
    seed_operator(&seed);
    let token = mint_token(&seed, &configs[0]);

    let (_servers, logs) = start_nodes(dir.path(), &seed, &cluster, &configs);
    let server_logs = || {
        logs.iter()
            .map(|p| std::fs::read_to_string(p).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n----\n")
    };

    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("ca"))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut leaders = 0;
    for node in &cluster {
        let url = format!("https://localhost:{}/admin/cluster/status", node.port);
        // Ready means serving, and a node serves once the cluster has a leader.
        let (status, body) = loop {
            let ready = client
                .get(format!("https://localhost:{}/readyz", node.port))
                .send()
                .await;
            if ready.is_ok_and(|r| r.status().is_success()) {
                break cluster_admin(&client, reqwest::Method::GET, &url, &token).await;
            }
            assert!(
                Instant::now() < deadline,
                "node {} did not become ready in 40 s:\n{}",
                node.id,
                server_logs()
            );
            // AUDIT: justified-sleep: poll interval for /readyz on a child process, bounded by the 40 s deadline
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(
            status, 200,
            "node {}: GET /admin/cluster/status: {body}",
            node.id
        );
        let status: serde_json::Value = serde_json::from_str(&body).expect("status JSON");
        let mut peer_ids: Vec<u64> = status["peers"]
            .as_array()
            .expect("peers is a list")
            .iter()
            .map(|p| p["id"].as_u64().expect("peer id"))
            .collect();
        peer_ids.sort_unstable();
        let others: Vec<u64> = cluster
            .iter()
            .map(|n| n.id)
            .filter(|&id| id != node.id)
            .collect();
        assert_eq!(
            peer_ids, others,
            "node {}: the peers are the other nodes: {status}",
            node.id
        );
        assert!(
            status["last_applied_index"].is_u64(),
            "node {}: an applied index: {status}",
            node.id
        );
        // cluster-membership-changes 3.6: every node's cluster.peers names
        // the voters (the address of node 1, the initialiser, is written
        // differently, which is not drift).
        assert_eq!(
            status["peers_drift"], false,
            "node {}: no drift: {status}",
            node.id
        );
        if status["role"] == "leader" {
            leaders += 1;
        }
    }
    assert_eq!(leaders, 1, "exactly one node reports itself leader");

    // The cluster formed on its own, so bootstrap is refused as already done:
    // 409 comes from Raft, not the 503 of a node without a Raft engine.
    let (status, body) = cluster_admin(
        &client,
        reqwest::Method::POST,
        &format!(
            "https://localhost:{}/admin/cluster/bootstrap",
            cluster[0].port
        ),
        &token,
    )
    .await;
    assert_eq!(status, 409, "POST /admin/cluster/bootstrap: {body}");
}

/// `/readyz` on a node that cannot commit a write. A node whose store needs
/// no start-up writes (a restart, or a store seeded through `/ui/setup`)
/// serves HTTP before any quorum exists, and `/readyz` answered `200` there:
/// it checked storage and the write fence, never Raft. A node restarted on
/// its own committed vote even resumes as leader, with no quorum.
#[tokio::test(flavor = "multi_thread")]
async fn readyz_is_not_ready_while_the_node_cannot_commit_a_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_pem = write_certs(dir.path());
    let cluster: Vec<NodeSpec> = (1..=3)
        .map(|id| NodeSpec {
            id,
            port: free_port_pair(),
            peer_port: free_port(),
        })
        .collect();
    let configs: Vec<PathBuf> = cluster
        .iter()
        .map(|n| write_config(dir.path(), n, &cluster))
        .collect();
    let seed = dir.path().join("seed");
    seed_operator(&seed);
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("ca"))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let probe = |node: &NodeSpec| {
        let req = client.get(format!("https://localhost:{}/readyz", node.port));
        async move {
            let resp = req.send().await.ok()?;
            let status = resp.status().as_u16();
            Some((status, resp.text().await.unwrap_or_default()))
        }
    };
    let log_of = |id: u64| {
        std::fs::read_to_string(dir.path().join(format!("node{id}.log"))).unwrap_or_default()
    };
    let await_ready = |node: &NodeSpec| {
        let probe = &probe;
        let log_of = &log_of;
        let id = node.id;
        let node = node.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(40);
            loop {
                if let Some((200, body)) = probe(&node).await {
                    assert!(body.contains("\"ready\""), "node {id} ready body: {body}");
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "node {id} was not ready in 40 s:\n{}",
                    log_of(id)
                );
                // AUDIT: justified-sleep: poll interval for /readyz on a child process, bounded by the 40 s deadline
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    };

    // First run: every start-up write is applied, on every node.
    let (servers, _) = start_nodes(dir.path(), &seed, &cluster, &configs);
    for node in &cluster {
        await_ready(node).await;
    }
    drop(servers);

    // Node 1 alone: nothing to write, so HTTP comes up; one of three is no
    // quorum, so no leader.
    let (_first, _) = spawn_node(dir.path(), &cluster[0], &configs[0]);
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if probe(&cluster[0]).await.is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "node 1 did not serve HTTP in 40 s:\n{}",
            log_of(1)
        );
        // AUDIT: justified-sleep: poll interval for node 1's HTTP listener, bounded by the 40 s deadline
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // A follower keeps a dead leader until its election timeout (at most
    // 3 s) passes; after that, and for longer than another election
    // timeout, node 1 must not be ready. If node 1 led the first run, it
    // resumes as leader with no quorum and is `no_quorum` from the start.
    // AUDIT: justified-sleep: node 1 must stay not ready past a real election timeout (3 s) of separate processes
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let mut answer = probe(&cluster[0]).await.expect("node 1 still serves HTTP");
    let watch_until = Instant::now() + Duration::from_secs(4);
    loop {
        assert_eq!(
            answer.0,
            503,
            "a node with no leader or no quorum must not be ready: {}\n{}",
            answer.1,
            log_of(1)
        );
        assert!(
            answer.1.contains("no_leader") || answer.1.contains("no_quorum"),
            "the body names the reason: {}",
            answer.1
        );
        if Instant::now() >= watch_until {
            break;
        }
        // AUDIT: justified-sleep: probe interval while watching node 1 stay not ready for a span of real time
        tokio::time::sleep(Duration::from_millis(250)).await;
        answer = probe(&cluster[0]).await.expect("node 1 still serves HTTP");
    }

    // The other two come back; a leader is elected, and node 1 is ready.
    let _rest: Vec<_> = cluster[1..]
        .iter()
        .zip(&configs[1..])
        .map(|(node, config)| spawn_node(dir.path(), node, config))
        .collect();
    await_ready(&cluster[0]).await;
}

/// `/readyz` on a follower cut off from its leader (cluster-read-fencing
/// 4.1). Until its election timeout passes (at least 1.5 s), the follower
/// still knows a leader, so `/readyz` checked nothing more and answered
/// `200` while the node served state it could no longer confirm. Its read
/// gate closes once no `AppendEntries` arrived within the threshold
/// (500 ms), and `/readyz` names that reason.
#[tokio::test(flavor = "multi_thread")]
async fn readyz_is_not_in_contact_on_a_follower_cut_off_from_its_leader() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_pem = write_certs(dir.path());
    let cluster: Vec<NodeSpec> = (1..=3)
        .map(|id| NodeSpec {
            id,
            port: free_port_pair(),
            peer_port: free_port(),
        })
        .collect();
    let configs: Vec<PathBuf> = cluster
        .iter()
        .map(|n| write_config(dir.path(), n, &cluster))
        .collect();
    let seed = dir.path().join("seed");
    seed_operator(&seed);
    let token = mint_token(&seed, &configs[0]);
    let (mut servers, logs) = start_nodes(dir.path(), &seed, &cluster, &configs);
    let server_logs = || {
        logs.iter()
            .map(|p| std::fs::read_to_string(p).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n----\n")
    };
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("ca"))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");
    let readyz = |node: &NodeSpec| {
        let req = client.get(format!("https://localhost:{}/readyz", node.port));
        async move {
            let resp = req.send().await.ok()?;
            let status = resp.status().as_u16();
            Some((status, resp.text().await.unwrap_or_default()))
        }
    };

    // Every node ready; then find the leader.
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut leader = None;
    for (i, node) in cluster.iter().enumerate() {
        while !matches!(readyz(node).await, Some((200, _))) {
            assert!(
                Instant::now() < deadline,
                "node {} was not ready in 40 s:\n{}",
                node.id,
                server_logs()
            );
            // AUDIT: justified-sleep: poll interval for /readyz on a child process, bounded by the 40 s deadline
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let url = format!("https://localhost:{}/admin/cluster/status", node.port);
        let (status, body) = cluster_admin(&client, reqwest::Method::GET, &url, &token).await;
        assert_eq!(status, 200, "node {}: cluster status: {body}", node.id);
        let status: serde_json::Value = serde_json::from_str(&body).expect("status JSON");
        if status["role"] == "leader" {
            leader = Some(i);
        }
    }
    let leader = leader.expect("one node leads");
    let follower = &cluster[(leader + 1) % cluster.len()];

    // Kill the leader. The follower keeps it as its leader until its own
    // election timeout (at least 1.5 s); before that, `/readyz` must name
    // the lost contact.
    let killed_at = Instant::now();
    drop(servers.remove(leader));
    let mut answers = Vec::new();
    while killed_at.elapsed() < Duration::from_millis(1_400) {
        if let Some((status, body)) = readyz(follower).await {
            if status == 503 && body.contains("not_in_contact") {
                return;
            }
            answers.push(format!("{:?} {status} {body}", killed_at.elapsed()));
        }
        // AUDIT: justified-sleep: probe interval while the follower's read gate closes, bounded by the 1.4 s window
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "node {} never answered /readyz 503 not_in_contact within 1.4 s of losing its leader:\n{}\n{}",
        follower.id,
        answers.join("\n"),
        server_logs()
    );
}
