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
    for id in 1..=4 {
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
    let peers = if peers.is_empty() {
        " []\n".to_string()
    } else {
        format!("\n{peers}")
    };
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
             \x20 peers:{peers}\
             \x20 tls_cert_path: \"{d}/peer{id}.crt\"\n  tls_key_path: \"{d}/peer{id}.key\"\n\
             \x20 tls_ca_cert_path: \"{d}/ca.crt\"\n",
            port = node.port,
            peer_port = node.peer_port,
        ),
    )
    .expect("write config");
    path
}

/// As [`write_config`], for a node that joins a running cluster
/// (`cluster.join_existing`).
fn write_joining_config(dir: &Path, node: &NodeSpec, cluster: &[NodeSpec]) -> PathBuf {
    let path = write_config(dir, node, cluster);
    let mut yaml = std::fs::read_to_string(&path).expect("read config");
    // The cluster section is the file's last.
    yaml.push_str("  join_existing: true\n");
    std::fs::write(&path, yaml).expect("write config");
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

/// Sends an `/admin/cluster/*` request with the system-realm token and an
/// optional JSON body. Returns the status and the body (`Null` when it is
/// not JSON, or the request failed: status 0).
async fn admin_json(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut req = client
        .request(method, url)
        .bearer_auth(token)
        .header("X-Realm-ID", SYSTEM_REALM);
    if let Some(body) = body {
        req = req.json(&body);
    }
    let Ok(resp) = req.send().await else {
        return (0, serde_json::Value::Null);
    };
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or_default())
}

/// Sends a membership change until it is no longer refused as a learner that
/// is not caught up (`409 HEARTH_CLUSTER_LEARNER_NOT_READY`, also while its
/// key check has not run) or as a cluster without a leader (`503`), for up
/// to 60 s. Returns the last answer.
async fn change_until_ready(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let answer = admin_json(client, reqwest::Method::POST, url, token, body.clone()).await;
        let retry = (answer.0 == 409
            && answer.1["error_code"] == "HEARTH_CLUSTER_LEARNER_NOT_READY")
            || answer.0 == 503
            || answer.0 == 0;
        if !retry || Instant::now() >= deadline {
            return answer;
        }
        // AUDIT: justified-sleep: retry interval while a learner catches up on a child process, bounded by the 60 s deadline
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// `GET /readyz` on the node serving HTTPS on `port`: its status and body,
/// or `None` while it does not serve HTTP.
async fn readyz_of(client: &reqwest::Client, port: u16) -> Option<(u16, String)> {
    let resp = client
        .get(format!("https://localhost:{port}/readyz"))
        .send()
        .await
        .ok()?;
    let status = resp.status().as_u16();
    Some((status, resp.text().await.unwrap_or_default()))
}

/// Waits up to `secs` for `/readyz` on `port` to answer `status` with a body
/// that contains `needle`. Panics with `logs()` otherwise.
async fn await_readyz(
    client: &reqwest::Client,
    port: u16,
    (status, needle): (u16, &str),
    secs: u64,
    logs: impl Fn() -> String,
) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last = None;
    loop {
        let answer = readyz_of(client, port).await;
        if answer
            .as_ref()
            .is_some_and(|(s, body)| *s == status && body.contains(needle))
        {
            return;
        }
        last = answer.or(last);
        assert!(
            Instant::now() < deadline,
            "/readyz on port {port} did not answer {status} {needle} in {secs} s (last: \
             {last:?}):\n{}",
            logs()
        );
        // AUDIT: justified-sleep: poll interval for /readyz on a child process, bounded by the caller's deadline
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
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

/// Four nodes' ports and certificates, a seeded store holding the operator,
/// and an HTTPS client that trusts the nodes.
struct FourNodes {
    dir: tempfile::TempDir,
    nodes: Vec<NodeSpec>,
    seed: PathBuf,
    client: reqwest::Client,
}

impl FourNodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_pem = write_certs(dir.path());
        let nodes = (1..=4)
            .map(|id| NodeSpec {
                id,
                port: free_port_pair(),
                peer_port: free_port(),
            })
            .collect();
        let seed = dir.path().join("seed");
        seed_operator(&seed);
        let client = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("ca"))
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");
        Self {
            dir,
            nodes,
            seed,
            client,
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Every node's log so far.
    fn logs(&self) -> String {
        self.nodes
            .iter()
            .map(|n| format!("node {}:\n{}", n.id, self.log_of(n.id)))
            .collect::<Vec<_>>()
            .join("\n----\n")
    }

    fn log_of(&self, id: u64) -> String {
        std::fs::read_to_string(self.path().join(format!("node{id}.log"))).unwrap_or_default()
    }

    fn url(&self, node: &NodeSpec, path: &str) -> String {
        format!("https://localhost:{}{path}", node.port)
    }

    /// Adds `node` as a learner by `POST /admin/cluster/members` on `on`.
    async fn add(&self, on: &NodeSpec, node: &NodeSpec, token: &str) {
        let (status, body) = change_until_ready(
            &self.client,
            &self.url(on, "/admin/cluster/members"),
            token,
            Some(serde_json::json!({
                "node_id": node.id,
                "address": format!("127.0.0.1:{}", node.peer_port),
            })),
        )
        .await;
        assert_eq!(status, 202, "add node {}: {body}\n{}", node.id, self.logs());
    }

    /// `peers_drift` in the answer of `GET path` on `node`.
    async fn drift_of(&self, node: &NodeSpec, path: &str, token: &str) -> bool {
        let url = self.url(node, path);
        let (status, body) =
            admin_json(&self.client, reqwest::Method::GET, &url, token, None).await;
        assert_eq!(status, 200, "GET {url}: {body}");
        body["peers_drift"]
            .as_bool()
            .expect("peers_drift is a bool")
    }
}

/// Watches the joining node on `port` for `wait_past` since `started`: it
/// keeps running, and while it serves HTTP it reports `learner`.
async fn watch_unadded(
    fixture: &FourNodes,
    joining: &mut Server,
    port: u16,
    started: Instant,
    wait_past: Duration,
) {
    while started.elapsed() < wait_past {
        assert!(
            joining.0.try_wait().expect("try_wait").is_none(),
            "the joining node exited while it waited to be added:\n{}",
            fixture.logs()
        );
        if let Some((status, body)) = readyz_of(&fixture.client, port).await {
            assert!(
                status == 503 && body.contains("learner"),
                "an unadded joining node is a learner: {status} {body}"
            );
        }
        // AUDIT: justified-sleep: watch the joining node stay unadded for a span of real time (past the 120 s deadline)
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// cluster-membership-changes 3.5 (design decision 4): node 1 has the lowest
/// node ID and `cluster.peers` naming nodes 2-4, which form the cluster, so
/// without `cluster.join_existing` it would initialise a cluster of its own.
/// With the key it does not: it waits, unadded and still running, past the
/// 120 s start-up deadline of a cold cluster, logging the command that adds
/// it every 30 s. Added over HTTP it reports `learner` on `/readyz` and
/// refuses bootstrap, and answers `200` once promoted.
///
/// Every node starts on a copy of one seeded store, as the clustering guide
/// describes: the joining node holds the system realm before it is added,
/// and still waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_joining_node_with_the_lowest_id_waits_unadded_and_is_ready_once_promoted() {
    let wait_past = Duration::from_secs(125);
    let f = FourNodes::new();
    let (joiner, voters) = (&f.nodes[0], &f.nodes[1..]);
    let voter_configs: Vec<PathBuf> = voters
        .iter()
        .map(|n| write_config(f.path(), n, voters))
        .collect();
    let joiner_config = write_joining_config(f.path(), joiner, &f.nodes);
    let token = mint_token(&f.seed, &voter_configs[0]);
    let logs = || f.logs();

    copy_dir(&f.seed, &f.path().join("data1"));
    let (mut joining, _) = spawn_node(f.path(), joiner, &joiner_config);
    let started = Instant::now();
    let (_voters, _) = start_nodes(f.path(), &f.seed, voters, &voter_configs);
    for voter in voters {
        await_readyz(&f.client, voter.port, (200, "\"ready\""), 40, logs).await;
    }

    watch_unadded(&f, &mut joining, joiner.port, started, wait_past).await;
    let log = f.log_of(1);
    assert!(
        !log.contains("Raft membership initialised"),
        "the joining node initialised a cluster:\n{log}"
    );
    // Logged at once, then every 30 s.
    let logged = log
        .matches("hearth cluster members add --node-id 1")
        .count();
    let expected = 1 + wait_past.as_secs() / 30;
    assert!(
        u64::try_from(logged).is_ok_and(|n| n >= expected),
        "the add command logged {logged} times in {wait_past:?}:\n{log}"
    );

    // Added over HTTP, on a member: a learner, which refuses bootstrap.
    f.add(&voters[0], joiner, &token).await;
    await_readyz(&f.client, joiner.port, (503, "\"learner\""), 60, logs).await;
    let bootstrap = f.url(joiner, "/admin/cluster/bootstrap");
    let (status, body) =
        admin_json(&f.client, reqwest::Method::POST, &bootstrap, &token, None).await;
    assert_eq!(status, 409, "bootstrap on the joining node: {body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("join_existing")),
        "refused for cluster.join_existing: {body}"
    );

    // Promoted: ready.
    let promote = f.url(&voters[0], "/admin/cluster/members/1/promote");
    let (status, body) = change_until_ready(&f.client, &promote, &token, None).await;
    assert_eq!(status, 200, "promote node 1: {body}\n{}", logs());
    await_readyz(&f.client, joiner.port, (200, "\"ready\""), 30, logs).await;
}

/// cluster-membership-changes 3.6 (design decision 9): node 3 dies and is
/// replaced by node 4. Node 2, restarted with `cluster.peers` still naming
/// node 3, rejoins and reports `peers_drift: true` on
/// `/admin/cluster/status` and `GET /admin/cluster/members`, and logs a
/// `WARN`. Node 1, never restarted, reports it too once it applies the
/// change.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_voter_whose_peers_name_a_replaced_node_reports_drift() {
    let f = FourNodes::new();
    let (first, newcomer) = (&f.nodes[..3], &f.nodes[3]);
    let configs: Vec<PathBuf> = first
        .iter()
        .map(|n| write_config(f.path(), n, first))
        .collect();
    let newcomer_config = write_joining_config(f.path(), newcomer, std::slice::from_ref(newcomer));
    let token = mint_token(&f.seed, &configs[0]);
    let logs = || f.logs();

    let (mut servers, _) = start_nodes(f.path(), &f.seed, first, &configs);
    for node in first {
        await_readyz(&f.client, node.port, (200, "\"ready\""), 40, logs).await;
    }
    assert!(
        !f.drift_of(&first[0], "/admin/cluster/members", &token)
            .await,
        "every file names the voters"
    );

    // Node 3 dies; node 4, from a copy of the same store, replaces it.
    drop(servers.remove(2));
    copy_dir(&f.seed, &f.path().join("data4"));
    let (_newcomer, _) = spawn_node(f.path(), newcomer, &newcomer_config);
    f.add(&first[0], newcomer, &token).await;
    let replace = f.url(&first[0], "/admin/cluster/members/3/replace");
    let (status, body) = change_until_ready(
        &f.client,
        &replace,
        &token,
        Some(serde_json::json!({"new_node_id": 4})),
    )
    .await;
    assert_eq!(status, 200, "replace node 3 by node 4: {body}\n{}", logs());
    let mut voters: Vec<u64> = body["voters"]
        .as_array()
        .expect("voters")
        .iter()
        .map(|v| v["node_id"].as_u64().expect("node_id"))
        .collect();
    voters.sort_unstable();
    assert_eq!(voters, [1, 2, 4], "{body}");

    // Node 2 restarts on its unchanged file, which still names node 3.
    drop(servers.remove(1));
    let _restarted = spawn_node(f.path(), &first[1], &configs[1]);
    await_readyz(&f.client, first[1].port, (200, "\"ready\""), 40, logs).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f.drift_of(&first[1], "/admin/cluster/status", &token).await {
        assert!(
            Instant::now() < deadline,
            "node 2 reported no drift in 20 s:\n{}",
            logs()
        );
        // AUDIT: justified-sleep: poll interval for the drift check on a child process, bounded by the 20 s deadline
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        f.drift_of(&first[1], "/admin/cluster/members", &token)
            .await,
        "GET /admin/cluster/members reports the answering node's drift"
    );
    let log = f.log_of(2);
    assert!(
        log.contains("cluster.peers differs from the cluster's voters"),
        "node 2 logs the drift:\n{log}"
    );
    assert!(
        f.drift_of(&first[0], "/admin/cluster/status", &token).await,
        "node 1 applied the change, and its file names node 3"
    );
}

impl FourNodes {
    /// Runs `hearth cluster members <args>` against `node`'s base URL, with
    /// the token in `HEARTH_TEST_TOKEN` and the test CA trusted. Returns the
    /// exit code, stdout and stderr.
    async fn members_cli(
        &self,
        node: &NodeSpec,
        token: &str,
        args: &[&str],
    ) -> (i32, String, String) {
        let mut cmd = hearth();
        cmd.args(["cluster", "members"])
            .args(args)
            .arg("--url")
            .arg(self.url(node, ""))
            .args(["--token-env", "HEARTH_TEST_TOKEN", "--ca-cert"])
            .arg(self.path().join("ca.crt"))
            .env("HEARTH_TEST_TOKEN", token);
        let out = tokio::task::spawn_blocking(move || cmd.output())
            .await
            .expect("the CLI task")
            .expect("run hearth cluster members");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

/// The node IDs of a `voters` or `learners` array of a members body.
fn member_ids(members: &serde_json::Value) -> Vec<u64> {
    let mut ids: Vec<u64> = members
        .as_array()
        .expect("a member array")
        .iter()
        .map(|m| m["node_id"].as_u64().expect("node_id"))
        .collect();
    ids.sort_unstable();
    ids
}

/// cluster-membership-changes 3.7 (design decisions 1 and 6): node 3 dies.
/// The operator starts node 4 with `cluster.join_existing` and runs
/// `hearth cluster members replace --dead 3 --new 4 --address <addr>`
/// against node 1. The CLI adds node 4 as a learner, waits until the leader
/// no longer refuses it as not caught up, and replaces node 3: the voters
/// are 1, 2 and 4, node ID 3 is retired, and node 4 is ready. `list` shows
/// the membership. A refused change prints its code and message and exits
/// 1. No output holds the token.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_replaces_a_dead_voter_end_to_end() {
    let f = FourNodes::new();
    let (first, newcomer) = (&f.nodes[..3], &f.nodes[3]);
    let configs: Vec<PathBuf> = first
        .iter()
        .map(|n| write_config(f.path(), n, first))
        .collect();
    let newcomer_config = write_joining_config(f.path(), newcomer, std::slice::from_ref(newcomer));
    let token = mint_token(&f.seed, &configs[0]);
    let logs = || f.logs();

    let (mut servers, _) = start_nodes(f.path(), &f.seed, first, &configs);
    for node in first {
        await_readyz(&f.client, node.port, (200, "\"ready\""), 40, logs).await;
    }

    // Node 3 dies; node 4, from a copy of the same store, joins.
    drop(servers.remove(2));
    copy_dir(&f.seed, &f.path().join("data4"));
    let (_newcomer, _) = spawn_node(f.path(), newcomer, &newcomer_config);
    let address = format!("127.0.0.1:{}", newcomer.peer_port);
    let mut outputs = Vec::new();
    let replace = [
        "replace",
        "--dead",
        "3",
        "--new",
        "4",
        "--address",
        &address,
    ];
    let (code, out, err) = f.members_cli(&first[0], &token, &replace).await;
    assert_eq!(code, 0, "replace:\n{out}\n{err}\n{}", logs());
    assert!(
        out.contains("Node 4 is a learner") && out.contains("Node 3 is replaced by node 4"),
        "the replace reports each step:\n{out}"
    );
    outputs.extend([out, err]);

    let members = f.url(&first[1], "/admin/cluster/members");
    let (status, body) = admin_json(&f.client, reqwest::Method::GET, &members, &token, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(member_ids(&body["voters"]), [1, 2, 4], "{body}");
    assert_eq!(member_ids(&body["learners"]), Vec::<u64>::new(), "{body}");
    assert_eq!(body["retired"], serde_json::json!([3]), "{body}");
    await_readyz(&f.client, newcomer.port, (200, "\"ready\""), 30, logs).await;

    // A repeated replace changes nothing and succeeds.
    let (code, out, err) = f.members_cli(&first[1], &token, &replace).await;
    assert_eq!(code, 0, "repeated replace:\n{out}\n{err}");
    assert!(out.contains("already a voter"), "{out}");
    outputs.extend([out, err]);

    // `list`, on another member.
    let (code, out, err) = f.members_cli(&first[1], &token, &["list"]).await;
    assert_eq!(code, 0, "list:\n{out}\n{err}");
    for needle in ["Leader: node ", "Retired node IDs: 3", &address] {
        assert!(out.contains(needle), "list shows {needle:?}:\n{out}");
    }
    outputs.extend([out, err]);

    // A refused change: 3 voters cannot drop to 2.
    let (code, out, err) = f
        .members_cli(&first[0], &token, &["remove", "--node-id", "2"])
        .await;
    assert_eq!(code, 1, "a refused remove exits 1:\n{out}\n{err}");
    assert!(
        err.contains("HEARTH_CLUSTER_TOO_FEW_VOTERS") && err.contains("fewer than 3"),
        "the refusal's code and message:\n{err}"
    );
    outputs.extend([out, err]);

    for output in &outputs {
        assert!(!output.contains(&token), "the token was printed:\n{output}");
    }
}
