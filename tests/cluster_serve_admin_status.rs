use hearth_test_support::poll;
use hearth_test_support::ports::{
    ephemeral_low, free_port, free_port_pair, Block, PORTS_PER_PROCESS,
};
use hearth_test_support::server_output::ServerOutput;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::cluster::HearthLogStore;
use hearth::core::{Clock, PageRequest, RealmId, SystemClock};
use hearth::identity::key_encryption::StorageKek;
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, OidcConfig, RealmStatus, SessionContext, TokenConfig, UpdateRealmRequest,
};
use hearth::rbac::{
    prelude::*, AssignRoleRequest, CreateRoleRequest, EmbeddedRbacEngine, Permission, Scope,
    Subject,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const MASTER_KEY: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
const KEK_HEX: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const ISSUER: &str = "https://auth.hearth.example";
const OPERATOR: &str = "ops@hearth.example";
const SYSTEM_REALM: &str = "00000000-0000-0000-0000-000000000000";
const REALMS: [&str; 3] = ["work-one", "work-two", "work-three"];

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn two_processes_never_hold_the_same_ports() {
    let blocks: Vec<Block> = (0..5).map(|_| Block::take()).collect();
    let mut first: Vec<u16> = blocks.iter().map(|block| block.first).collect();
    first.sort_unstable();
    for pair in first.windows(2) {
        assert!(pair[1] - pair[0] >= PORTS_PER_PROCESS, "{first:?}");
    }
}

#[test]
fn node_ports_are_distinct_and_below_the_ephemeral_range() {
    let mut ports = Vec::new();
    for _ in 0..3 {
        let port = free_port_pair();
        ports.extend([port - 1, port, free_port()]);
    }
    ports.sort_unstable();
    assert!(ports.windows(2).all(|pair| pair[0] < pair[1]), "{ports:?}");
    assert!(*ports.last().expect("ports") < ephemeral_low(), "{ports:?}");
}

fn write_certs(dir: &Path) -> String {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca = ca_params.self_signed(&ca_key).expect("ca cert");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = |name: &str, node: Option<u64>| {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
                .expect("leaf params");
        if let Some(node) = node {
            params.subject_alt_names.push(rcgen::SanType::URI(
                rcgen::string::Ia5String::try_from(format!("urn:hearth:node:{node}"))
                    .expect("node uri"),
            ));
        }
        let key = rcgen::KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &issuer).expect("leaf cert");
        std::fs::write(dir.join(format!("{name}.crt")), cert.pem()).expect("write leaf");
        std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).expect("write key");
    };
    leaf("node", None);
    for id in 1..=4 {
        leaf(&format!("peer{id}"), Some(id));
    }
    std::fs::write(dir.join("ca.crt"), ca.pem()).expect("write ca");
    ca.pem()
}

fn open_seed(data_dir: &Path) -> (EmbeddedIdentityEngine, Arc<EmbeddedRbacEngine>) {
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
            token: TokenConfig {
                issuer: ISSUER.to_string(),
                ..TokenConfig::default()
            },
            oidc: OidcConfig {
                issuer: ISSUER.to_string(),
                ..OidcConfig::default()
            },
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac) as Arc<dyn RbacEngine>,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    (identity, rbac)
}

struct RoleByHand {
    realm: String,
    role: String,
    token: String,
}

fn seed_role_by_hand(data_dir: &Path) -> RoleByHand {
    let (identity, rbac) = open_seed(data_dir);
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".into(),
            config: None,
        })
        .expect("realm");
    rbac.seed_realm(realm.id()).expect("seed the realm roles");
    let role = rbac
        .create_role(
            realm.id(),
            &CreateRoleRequest {
                name: "clerk".into(),
                permissions: vec![Permission::new("till.close").expect("permission")],
                ..Default::default()
            },
        )
        .expect("role made by hand");
    let admin = rbac.get_role_by_name(realm.id(), "realm.admin");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "admin@acme.example".into(),
                display_name: "Admin".into(),
                ..Default::default()
            },
        )
        .expect("user");
    rbac.assign_role(
        realm.id(),
        &AssignRoleRequest {
            subject: Subject::User(user.id().clone()),
            role_id: admin.expect("read").expect("realm.admin").id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("grant realm.admin");
    let session = identity
        .create_session(realm.id(), user.id(), &SessionContext::default())
        .expect("session");
    let tokens = identity
        .issue_tokens(realm.id(), user.id(), session.id())
        .expect("tokens");
    RoleByHand {
        realm: realm.id().as_uuid().to_string(),
        role: role.id.as_uuid().to_string(),
        token: tokens.access_token().to_string(),
    }
}

fn seed_operator(data_dir: &Path) {
    let (identity, rbac) = open_seed(data_dir);
    for name in REALMS {
        identity
            .create_realm(&CreateRealmRequest {
                name: name.into(),
                config: None,
            })
            .expect("a realm to suspend");
    }
    let sys = RealmId::new(uuid::Uuid::nil());
    rbac.seed_realm(&sys).expect("seed system realm roles");
    let role = rbac
        .get_role_by_name(&sys, "realm.admin")
        .expect("look up realm.admin")
        .expect("realm.admin seeded");
    let user = identity
        .create_admin_user(&CreateUserRequest {
            email: OPERATOR.into(),
            display_name: "Operator".into(),
            ..Default::default()
        })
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

fn seed_realm_admin(data_dir: &Path) -> (String, String) {
    let (identity, rbac) = open_seed(data_dir);
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "busy".to_string(),
            config: None,
        })
        .expect("realm");
    let realm = realm.id();
    rbac.seed_realm(realm).expect("seed the realm's roles");
    let role = rbac
        .get_role_by_name(realm, "realm.admin")
        .expect("look up realm.admin")
        .expect("realm.admin seeded");
    let user = identity
        .create_user(
            realm,
            &CreateUserRequest {
                email: "admin@hearth.example".into(),
                display_name: "Realm admin".into(),
                ..Default::default()
            },
        )
        .expect("the realm's admin");
    rbac.assign_role(
        realm,
        &AssignRoleRequest {
            subject: Subject::User(user.id().clone()),
            role_id: role.id.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("grant realm.admin");
    let session = identity
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = identity
        .issue_tokens(realm, user.id(), session.id())
        .expect("tokens");
    (
        realm.as_uuid().to_string(),
        tokens.access_token().to_string(),
    )
}

#[derive(Clone)]
struct NodeSpec {
    id: u64,
    port: u16,
    peer_port: u16,
}

fn node_url(node: &NodeSpec, path: &str) -> String {
    format!("https://localhost:{}{path}", node.port)
}

fn write_config(dir: &Path, node: &NodeSpec, cluster: &[NodeSpec]) -> PathBuf {
    let d = dir.display();
    let id = node.id;
    let peers: String = cluster
        .iter()
        .filter(|n| n.id != id)
        .fold(String::new(), |mut out, n| {
            write!(
                out,
                "    - id: {}\n      address: \"localhost:{}\"\n",
                n.id, n.peer_port
            )
            .expect("write to a String");
            out
        });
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
             cluster:\n  node_id: {id}\n\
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

fn write_joining_config(dir: &Path, node: &NodeSpec, cluster: &[NodeSpec]) -> PathBuf {
    let path = write_config(dir, node, cluster);
    let mut yaml = std::fs::read_to_string(&path).expect("read config");
    yaml.push_str("  join_existing: true\n");
    std::fs::write(&path, yaml).expect("write config");
    path
}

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

fn open_store(dir: &Path) -> (Arc<dyn StorageEngine>, EmbeddedIdentityEngine) {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let config =
        StorageConfig::production(dir.to_path_buf(), 64 * 1024 * 1024, 4 * 1024 * 1024, 10_000);
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open the store"));
    let kek: [u8; 32] = hex::decode(KEK_HEX)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        key_encryption_key: Some(StorageKek::new(kek)),
        ..IdentityConfig::default()
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = Arc::new(
        EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock)).with_kek(Some(kek)),
    );
    let engine = EmbeddedIdentityEngine::new(Arc::clone(&storage), clock, config, audit)
        .expect("identity engine");
    (storage, engine)
}

fn users_of(engine: &EmbeddedIdentityEngine, name: &str) -> u64 {
    let realm = engine
        .get_realm_by_name(name)
        .expect("read realm")
        .unwrap_or_else(|| panic!("realm {name}"));
    engine
        .list_users(realm.id(), &PageRequest::new(0, 1))
        .expect("list users")
        .total
}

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

async fn change_until_ready(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    body: Option<serde_json::Value>,
    logs: impl Fn() -> String,
) -> (u16, serde_json::Value) {
    let logs = &logs;
    poll::eventually(Duration::from_secs(60), async || {
        let answer = admin_json(client, reqwest::Method::POST, url, token, body.clone()).await;
        let retry = (answer.0 == 409
            && answer.1["error_code"] == "HEARTH_CLUSTER_LEARNER_NOT_READY")
            || answer.0 == 503
            || answer.0 == 0;
        if retry {
            Err(Diagnosis(move || {
                format!("POST {url} still refused: {answer:?}\n{}", logs())
            }))
        } else {
            Ok(answer)
        }
    })
    .await
}

struct Diagnosis<F>(F);

impl<F: Fn() -> String> std::fmt::Debug for Diagnosis<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&(self.0)())
    }
}

async fn readyz_of(client: &reqwest::Client, port: u16) -> Option<(u16, String)> {
    let resp = client
        .get(format!("https://localhost:{port}/readyz"))
        .send()
        .await
        .ok()?;
    let status = resp.status().as_u16();
    Some((status, resp.text().await.unwrap_or_default()))
}

async fn await_readyz(
    client: &reqwest::Client,
    port: u16,
    (status, needle): (u16, &str),
    secs: u64,
    logs: impl Fn() -> String,
) {
    let logs = &logs;
    let last = std::cell::Cell::new(None);
    poll::eventually(Duration::from_secs(secs), async || {
        let answer = readyz_of(client, port).await;
        if answer
            .as_ref()
            .is_some_and(|(s, body)| *s == status && body.contains(needle))
        {
            return Ok(());
        }
        let seen = answer.or(last.take());
        last.set(seen.clone());
        Err(Diagnosis(move || {
            format!(
                "/readyz on port {port} did not answer {status} {needle} (last: {seen:?}):\n{}",
                logs()
            )
        }))
    })
    .await;
}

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
        let within = deadline.saturating_duration_since(Instant::now());
        poll::eventually(within, async || {
            let ready = readyz_of(&client, node.port).await;
            if ready.is_some_and(|(status, _)| (200..300).contains(&status)) {
                return Ok(());
            }
            Err(Diagnosis(move || {
                format!(
                    "node {} did not become ready in 40 s:\n{}",
                    node.id,
                    server_logs()
                )
            }))
        })
        .await;
        let (status, body) = cluster_admin(&client, reqwest::Method::GET, &url, &token).await;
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
            let body =
                poll::eventually(Duration::from_secs(40), async || match probe(&node).await {
                    Some((200, body)) => Ok(body),
                    _ => Err(Diagnosis(move || {
                        format!("node {id} was not ready in 40 s:\n{}", log_of(id))
                    })),
                })
                .await;
            assert!(body.contains("\"ready\""), "node {id} ready body: {body}");
        }
    };

    let (servers, _) = start_nodes(dir.path(), &seed, &cluster, &configs);
    for node in &cluster {
        await_ready(node).await;
    }
    drop(servers);

    let (_first, _) = spawn_node(dir.path(), &cluster[0], &configs[0]);
    poll::eventually(Duration::from_secs(40), async || {
        probe(&cluster[0]).await.map(drop).ok_or(Diagnosis(move || {
            format!("node 1 did not serve HTTP in 40 s:\n{}", log_of(1))
        }))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    poll::throughout(Duration::from_secs(4), async || {
        let (status, body) = probe(&cluster[0]).await.expect("node 1 still serves HTTP");
        if status == 503 && (body.contains("no_leader") || body.contains("no_quorum")) {
            Ok(())
        } else {
            Err(Diagnosis(move || {
                format!(
                    "a node with no leader or no quorum must not be ready, and the body names \
                     the reason: {status} {body}\n{}",
                    log_of(1)
                )
            }))
        }
    })
    .await;

    let _rest: Vec<_> = cluster[1..]
        .iter()
        .zip(&configs[1..])
        .map(|(node, config)| spawn_node(dir.path(), node, config))
        .collect();
    await_ready(&cluster[0]).await;
}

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

    let deadline = Instant::now() + Duration::from_secs(40);
    let mut leader = None;
    for (i, node) in cluster.iter().enumerate() {
        poll::eventually(
            deadline.saturating_duration_since(Instant::now()),
            async || {
                if matches!(readyz(node).await, Some((200, _))) {
                    Ok(())
                } else {
                    Err(Diagnosis(move || {
                        format!("node {} was not ready in 40 s:\n{}", node.id, server_logs())
                    }))
                }
            },
        )
        .await;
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

    let killed_at = Instant::now();
    drop(servers.remove(leader));
    let window = Duration::from_millis(1_400);
    let answers = std::cell::RefCell::new(Vec::new());
    poll::eventually(window.saturating_sub(killed_at.elapsed()), async || {
        let asked_at = killed_at.elapsed();
        if let Some((status, body)) = readyz(follower).await {
            if asked_at < window && status == 503 && body.contains("not_in_contact") {
                return Ok(());
            }
            answers
                .borrow_mut()
                .push(format!("{asked_at:?} {status} {body}"));
        }
        let history = answers.borrow().join("\n");
        Err(Diagnosis(move || {
            format!(
                "node {} never answered /readyz 503 not_in_contact within 1.4 s of losing its \
                 leader:\n{history}\n{}",
                follower.id,
                server_logs()
            )
        }))
    })
    .await;
}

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

    async fn add(&self, on: &NodeSpec, node: &NodeSpec, token: &str) {
        let (status, body) = change_until_ready(
            &self.client,
            &node_url(on, "/admin/cluster/members"),
            token,
            Some(serde_json::json!({
                "node_id": node.id,
                "address": format!("127.0.0.1:{}", node.peer_port),
            })),
            || self.logs(),
        )
        .await;
        assert_eq!(status, 202, "add node {}: {body}\n{}", node.id, self.logs());
    }

    async fn drift_of(&self, node: &NodeSpec, path: &str, token: &str) -> bool {
        let url = node_url(node, path);
        let (status, body) =
            admin_json(&self.client, reqwest::Method::GET, &url, token, None).await;
        assert_eq!(status, 200, "GET {url}: {body}");
        body["peers_drift"]
            .as_bool()
            .expect("peers_drift is a bool")
    }
}

async fn watch_unadded(
    fixture: &FourNodes,
    joining: &mut Server,
    port: u16,
    started: Instant,
    wait_past: Duration,
) {
    poll::throughout(wait_past.saturating_sub(started.elapsed()), || {
        let exited = joining.0.try_wait().expect("try_wait").is_some();
        async move {
            let why = if exited {
                "the joining node exited while it waited to be added".to_string()
            } else {
                match readyz_of(&fixture.client, port).await {
                    Some((status, body)) if !(status == 503 && body.contains("learner")) => {
                        format!("an unadded joining node is a learner: {status} {body}")
                    }
                    _ => return Ok(()),
                }
            };
            Err(Diagnosis(move || format!("{why}:\n{}", fixture.logs())))
        }
    })
    .await;
}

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
    let logged = log
        .matches("hearth cluster members add --node-id 1")
        .count();
    let expected = 1 + wait_past.as_secs() / 30;
    assert!(
        u64::try_from(logged).is_ok_and(|n| n >= expected),
        "the add command logged {logged} times in {wait_past:?}:\n{log}"
    );

    f.add(&voters[0], joiner, &token).await;
    await_readyz(&f.client, joiner.port, (503, "\"learner\""), 60, logs).await;
    let bootstrap = node_url(joiner, "/admin/cluster/bootstrap");
    let (status, body) =
        admin_json(&f.client, reqwest::Method::POST, &bootstrap, &token, None).await;
    assert_eq!(status, 409, "bootstrap on the joining node: {body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|e| e.contains("join_existing")),
        "refused for cluster.join_existing: {body}"
    );

    let promote = node_url(&voters[0], "/admin/cluster/members/1/promote");
    let (status, body) = change_until_ready(&f.client, &promote, &token, None, logs).await;
    assert_eq!(status, 200, "promote node 1: {body}\n{}", logs());
    await_readyz(&f.client, joiner.port, (200, "\"ready\""), 30, logs).await;
}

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

    drop(servers.remove(2));
    copy_dir(&f.seed, &f.path().join("data4"));
    let (_newcomer, _) = spawn_node(f.path(), newcomer, &newcomer_config);
    f.add(&first[0], newcomer, &token).await;
    let replace = node_url(&first[0], "/admin/cluster/members/3/replace");
    let (status, body) = change_until_ready(
        &f.client,
        &replace,
        &token,
        Some(serde_json::json!({"new_node_id": 4})),
        logs,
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

    drop(servers.remove(1));
    let _restarted = spawn_node(f.path(), &first[1], &configs[1]);
    await_readyz(&f.client, first[1].port, (200, "\"ready\""), 40, logs).await;
    poll::eventually(Duration::from_secs(20), async || {
        if f.drift_of(&first[1], "/admin/cluster/status", &token).await {
            Ok(())
        } else {
            Err(Diagnosis(move || {
                format!("node 2 reported no drift in 20 s:\n{}", logs())
            }))
        }
    })
    .await;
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
            .arg(node_url(node, ""))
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

    let members = node_url(&first[1], "/admin/cluster/members");
    let (status, body) = admin_json(&f.client, reqwest::Method::GET, &members, &token, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(member_ids(&body["voters"]), [1, 2, 4], "{body}");
    assert_eq!(member_ids(&body["learners"]), Vec::<u64>::new(), "{body}");
    assert_eq!(body["retired"], serde_json::json!([3]), "{body}");
    await_readyz(&f.client, newcomer.port, (200, "\"ready\""), 30, logs).await;

    let (code, out, err) = f.members_cli(&first[1], &token, &replace).await;
    assert_eq!(code, 0, "repeated replace:\n{out}\n{err}");
    assert!(out.contains("already a voter"), "{out}");
    outputs.extend([out, err]);

    let (code, out, err) = f.members_cli(&first[1], &token, &["list"]).await;
    assert_eq!(code, 0, "list:\n{out}\n{err}");
    for needle in ["Leader: node ", "Retired node IDs: 3", &address] {
        assert!(out.contains(needle), "list shows {needle:?}:\n{out}");
    }
    outputs.extend([out, err]);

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

fn declare(config: &Path, realms: &str) {
    let yaml = std::fs::read_to_string(config).expect("read config");
    let unlimited = "security:\n  rate_limiting: { admin_per_minute: 0 }\n";
    let yaml = if yaml.contains(unlimited) {
        yaml
    } else {
        yaml.replace("security:\n", unlimited)
    };
    let shared = yaml.split("realms:\n").next().expect("a first part");
    std::fs::write(config, format!("{shared}realms:\n{realms}")).expect("write config");
}

impl FourNodes {
    async fn await_all(&self, nodes: &[NodeSpec], answer: (u16, &str)) {
        for node in nodes {
            await_readyz(&self.client, node.port, answer, 40, || self.logs()).await;
        }
    }

    async fn realms(&self, node: &NodeSpec, token: &str) -> Vec<(String, String)> {
        let url = node_url(node, "/admin/realms");
        let (status, body) =
            admin_json(&self.client, reqwest::Method::GET, &url, token, None).await;
        assert_eq!(status, 200, "GET {url}: {body}");
        let text = |realm: &serde_json::Value, key: &str| {
            realm[key].as_str().unwrap_or_default().to_string()
        };
        let mut realms: Vec<(String, String)> = body["items"]
            .as_array()
            .expect("a page of realms")
            .iter()
            .map(|realm| (text(realm, "name"), text(realm, "status")))
            .filter(|(name, _)| ["acme", "late", "newer"].contains(&name.as_str()))
            .collect();
        realms.sort();
        realms
    }

    async fn await_realms(&self, node: &NodeSpec, token: &str, names: &[&str]) {
        poll::eventually(Duration::from_secs(30), async || {
            let realms = self.realms(node, token).await;
            let seen: Vec<&str> = realms.iter().map(|(name, _)| name.as_str()).collect();
            if seen == names && realms.iter().all(|r| r.1 == realms[0].1) {
                Ok(())
            } else {
                Err(Diagnosis(move || format!("{realms:?}\n{}", self.logs())))
            }
        })
        .await;
    }

    async fn leader(&self, nodes: &[NodeSpec], token: &str) -> usize {
        poll::eventually(Duration::from_secs(20), async || {
            for (i, node) in nodes.iter().enumerate() {
                let url = node_url(node, "/admin/cluster/status");
                let get = reqwest::Method::GET;
                let (_, body) = admin_json(&self.client, get, &url, token, None).await;
                if body["role"] == "leader" {
                    return Ok(i);
                }
            }
            Err(Diagnosis(|| self.logs()))
        })
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_that_start_or_reload_together_create_a_new_realm_once() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }

    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;
    for node in nodes {
        f.await_realms(node, &token, &["acme"]).await;
    }

    for config in &configs {
        declare(config, "  acme: {}\n  late: {}\n");
    }
    for server in &servers {
        ask_for_a_reload(server);
    }
    f.await_realms(&nodes[0], &token, &["acme", "late"]).await;
    f.await_all(nodes, (200, "\"ready\"")).await;
    f.await_realms(&nodes[2], &token, &["acme", "late"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_another_file_changes_nothing_and_is_not_ready() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;
    let before = f.realms(&nodes[0], &token).await;

    let leader = f.leader(nodes, &token).await;
    let follower = (leader + 1) % 3;
    let mut others = nodes.to_vec();
    others.remove(follower);
    drop(servers.remove(follower));
    declare(&configs[follower], "  newer: {}\n");
    let (_restarted, _) = spawn_node(f.path(), &nodes[follower], &configs[follower]);

    f.await_all(&nodes[follower..=follower], (503, "config_differs"))
        .await;
    let way_out = (503, "run `hearth config reload` on the leader");
    f.await_all(&nodes[follower..=follower], way_out).await;
    f.await_all(&others, (200, "\"ready\"")).await;
    assert_eq!(f.realms(&nodes[leader], &token).await, before);
    let log = f.log_of(nodes[follower].id);
    assert!(
        log.contains("differs from the file that the cluster applied: put the same hearth.yaml"),
        "{log}"
    );

    declare(&configs[follower], "  acme: {}\n");
    f.await_all(nodes, (200, "\"ready\"")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_leader_applies_a_new_file_and_never_an_old_one() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let leader = f.leader(nodes, &token).await;
    let mut servers: Vec<Option<Server>> = servers.drain(..).map(Some).collect();
    let followers: Vec<usize> = (0..3).filter(|i| *i != leader).collect();
    for &i in &followers {
        servers[i] = None;
        declare(&configs[i], "  acme: {}\n  late: {}\n");
        servers[i] = Some(spawn_node(f.path(), &nodes[i], &configs[i]).0);
        f.await_all(&nodes[i..=i], (503, "config_differs")).await;
    }
    servers[leader] = None;
    let serving: Vec<NodeSpec> = followers.iter().map(|&i| nodes[i].clone()).collect();
    f.await_all(&serving, (200, "\"ready\"")).await;
    f.await_realms(&serving[0], &token, &["acme", "late"]).await;

    servers[leader] = Some(spawn_node(f.path(), &nodes[leader], &configs[leader]).0);
    f.await_all(&nodes[leader..=leader], (503, "config_differs"))
        .await;
    let ahead = f.leader(&serving, &token).await;
    servers[followers[ahead]] = None;
    f.await_all(&serving[1 - ahead..=1 - ahead], (200, "\"ready\""))
        .await;
    f.await_realms(&serving[1 - ahead], &token, &["acme", "late"])
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_of_each_node_in_turn_brings_a_new_file_in_once() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let mut restarted = Vec::new();
    for ((server, node), config) in servers.into_iter().zip(nodes).zip(&configs) {
        drop(server);
        declare(config, "  acme: {}\n  late: {}\n");
        restarted.push(spawn_node(f.path(), node, config).0);
        poll::eventually(Duration::from_secs(40), async || {
            match readyz_of(&f.client, node.port).await {
                Some((200, _)) => Ok(()),
                Some((503, body)) if body.contains("config_differs") => Ok(()),
                other => Err(Diagnosis(move || format!("{other:?}\n{}", f.logs()))),
            }
        })
        .await;
    }

    f.await_all(nodes, (200, "\"ready\"")).await;
    for node in nodes {
        f.await_realms(node, &token, &["acme", "late"]).await;
    }
    let applied: usize = nodes
        .iter()
        .map(|n| {
            f.log_of(n.id)
                .matches("the cluster applied hearth.yaml")
                .count()
        })
        .sum();
    assert_eq!(applied, 1, "{}", f.logs());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_issuer_on_one_node_after_the_other_ends_with_every_node_ready() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let differs = (503, "\"settings\":[\"oidc.issuer\"]");
    let ready = (200, "\"ready\"");
    for (changed, answers) in [[differs, ready, ready], [ready, ready, differs], [ready; 3]]
        .into_iter()
        .enumerate()
    {
        replace_in(&configs[changed], ISSUER, "https://new.hearth.example");
        servers.remove(0);
        servers.push(spawn_node(f.path(), &nodes[changed], &configs[changed]).0);
        for (node, answer) in nodes.iter().zip(answers) {
            f.await_all(std::slice::from_ref(node), answer).await;
        }
    }

    let logs = f.logs();
    assert!(
        logs.contains("because it has another value than the cluster"),
        "{logs}"
    );
    for node in nodes {
        let (_, body) = readyz_of(&f.client, node.port).await.expect("an answer");
        assert!(!body.contains("hearth.example"), "{body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pepper_that_the_other_nodes_cannot_read_makes_its_node_not_ready() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let old = format!("version: 1, key_hex: \"{}\"", "11".repeat(32));
    let previous = format!(
        ", previous_version: 1, previous_key_hex: \"{}\"",
        "11".repeat(32)
    );
    let new = format!("version: 2, key_hex: \"{}\"{previous}", "22".repeat(32));
    for config in &configs {
        let pepper = format!("security:\n  password: {{ pepper: {{ {old} }} }}\n");
        replace_in(config, "security:\n", &pepper);
    }
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    drop(servers.remove(0));
    replace_in(&configs[0], &old, &new);
    servers.push(spawn_node(f.path(), &nodes[0], &configs[0]).0);

    let differs = (503, "\"settings\":[\"security.password.pepper\"]");
    f.await_all(&nodes[..1], differs).await;
    f.await_all(&nodes[1..], (200, "\"ready\"")).await;
}

fn with_pepper(config: &Path, byte: &str) {
    let key = byte.repeat(32);
    let pepper =
        format!("security:\n  password: {{ pepper: {{ version: 1, key_hex: \"{key}\" }} }}\n");
    replace_in(config, "security:\n", &pepper);
}

const PEPPER_DIFFERS: (u16, &str) = (503, "\"settings\":[\"security.password.pepper\"]");

impl FourNodes {
    async fn never_answers(&self, node: &NodeSpec, answer: (u16, &str), during: Duration) {
        poll::throughout(during, || async move {
            match readyz_of(&self.client, node.port).await {
                Some((status, body)) if status == answer.0 && body.contains(answer.1) => {
                    let id = node.id;
                    Err(Diagnosis(move || {
                        format!("node {id}: {status} {body}\n{}", self.logs())
                    }))
                }
                _ => Ok(()),
            }
        })
        .await;
    }
}

async fn start_together_with_a_wrong_pepper_on(wrong: usize) {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    for (i, config) in configs.iter().enumerate() {
        with_pepper(config, if i == wrong { "22" } else { "11" });
    }
    let (_servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);

    f.never_answers(&nodes[wrong], (200, ""), Duration::from_secs(20))
        .await;
    for (i, node) in nodes.iter().enumerate() {
        let answer = if i == wrong {
            PEPPER_DIFFERS
        } else {
            (200, "\"ready\"")
        };
        f.await_all(std::slice::from_ref(node), answer).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_a_wrong_pepper_is_never_ready_when_all_nodes_start_together() {
    tokio::join!(
        start_together_with_a_wrong_pepper_on(0),
        start_together_with_a_wrong_pepper_on(2)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_a_wrong_pepper_stays_not_ready_when_it_leads_and_another_one_restarts() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    for (i, config) in configs.iter().enumerate() {
        with_pepper(config, if i == 0 { "22" } else { "11" });
    }
    let token = mint_token(&f.seed, &configs[1]);
    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    let mut servers: Vec<Option<Server>> = servers.into_iter().map(Some).collect();
    let all_known = async || {
        f.await_all(&nodes[..1], PEPPER_DIFFERS).await;
        f.await_all(&nodes[1..], (200, "\"ready\"")).await;
    };
    all_known().await;

    let mut stopped = 1;
    for _ in 0..20 {
        let leader = f.leader(nodes, &token).await;
        if leader == 0 {
            break;
        }
        stopped = leader;
        servers[leader] = None;
        let serving = [nodes[0].clone(), nodes[3 - leader].clone()];
        if f.leader(&serving, &token).await == 0 {
            break;
        }
        servers[leader] = Some(spawn_node(f.path(), &nodes[leader], &configs[leader]).0);
        all_known().await;
    }
    servers[stopped] = None;
    assert_eq!(f.leader(&nodes[..1], &token).await, 0);

    let during = Duration::from_secs(15);
    tokio::join!(
        f.never_answers(&nodes[0], (200, ""), during),
        f.never_answers(&nodes[3 - stopped], PEPPER_DIFFERS, during)
    );
    servers[stopped] = Some(spawn_node(f.path(), &nodes[stopped], &configs[stopped]).0);
    all_known().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_setting_that_differs_is_named_and_its_node_stays_ready() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let follower = (f.leader(nodes, &token).await + 1) % 3;
    drop(servers.remove(follower));
    replace_in(
        &configs[follower],
        "storage:\n",
        "token: { access_token_ttl: 7m }\nstorage:\n  max_writes_in_flight: 77\n",
    );
    servers.push(spawn_node(f.path(), &nodes[follower], &configs[follower]).0);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let url = node_url(&nodes[follower], "/admin/cluster/status");
    let (status, body) = admin_json(&f.client, reqwest::Method::GET, &url, &token, None).await;
    assert_eq!(status, 200, "{body}");
    let named = serde_json::json!(["token.access_token_ttl"]);
    assert_eq!(body["settings_differ"], named, "{}", f.logs());
    assert_eq!(body["settings_not_ready"], serde_json::json!([]));
    let log = f.log_of(nodes[follower].id);
    assert!(log.contains("token.access_token_ttl"), "{log}");
}

fn replace_in(config: &Path, from: &str, to: &str) {
    let yaml = std::fs::read_to_string(config).expect("read config");
    assert!(yaml.contains(from), "{from}");
    std::fs::write(config, yaml.replace(from, to)).expect("write config");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_leader_does_not_apply_a_file_that_changed_after_its_start() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let leader = f.leader(nodes, &token).await;
    let mut servers: Vec<Option<Server>> = servers.into_iter().map(Some).collect();
    let followers: Vec<usize> = (0..3).filter(|i| *i != leader).collect();
    for &i in &followers {
        servers[i] = None;
        declare(&configs[i], "  acme: {}\n  late: {}\n");
        servers[i] = Some(spawn_node(f.path(), &nodes[i], &configs[i]).0);
        f.await_all(&nodes[i..=i], (503, "config_differs")).await;
        declare(&configs[i], "  acme: {}\n  newer: {}\n");
    }
    servers[leader] = None;
    let serving: Vec<NodeSpec> = followers.iter().map(|&i| nodes[i].clone()).collect();
    let ahead = f.leader(&serving, &token).await;
    poll::eventually(Duration::from_secs(15), async || {
        let log = f.log_of(serving[ahead].id);
        if log.contains("changed on the disk after this node read it") {
            return Ok(());
        }
        Err(Diagnosis(move || log.clone()))
    })
    .await;
    f.await_all(&serving, (503, "config_differs")).await;
    f.await_realms(&serving[ahead], &token, &["acme"]).await;

    ask_for_a_reload(servers[followers[ahead]].as_ref().expect("the new leader"));
    f.await_realms(&serving[ahead], &token, &["acme", "newer"])
        .await;
    f.await_all(&serving, (200, "\"ready\"")).await;
}

fn ask_for_a_reload(server: &Server) {
    signal(server, "-HUP");
}

fn signal(server: &Server, name: &str) {
    let sent = Command::new("kill")
        .args([name, &server.0.id().to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success());
}

async fn a_reload_without_the_leader(reload_reaches_the_leader: bool) {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let leader = f.leader(nodes, &token).await;
    for config in &configs {
        declare(config, "  acme: {}\n  late: {}\n");
    }
    let old_leader = servers.remove(leader);
    if reload_reaches_the_leader {
        ask_for_a_reload(&old_leader);
    }
    drop(old_leader);
    for server in &servers {
        ask_for_a_reload(server);
    }

    let mut serving = nodes.to_vec();
    serving.remove(leader);
    f.leader(&serving, &token).await;
    f.await_all(&serving, (200, "\"ready\"")).await;
    for node in &serving {
        f.await_realms(node, &token, &["acme", "late"]).await;
    }

    let (_back, _) = spawn_node(f.path(), &nodes[leader], &configs[leader]);
    f.await_all(nodes, (200, "\"ready\"")).await;
    f.await_realms(&nodes[leader], &token, &["acme", "late"])
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leader_that_is_asked_to_stop_hands_over_and_the_others_serve_on() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let (realm, admin) = seed_realm_admin(&f.seed);
    let token = mint_token(&f.seed, &configs[0]);
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;
    let leader = f.leader(nodes, &token).await;
    let others: Vec<&NodeSpec> = (0..3).filter(|i| *i != leader).map(|i| &nodes[i]).collect();

    let asked = Instant::now();
    signal(&servers[leader], "-TERM");
    let write = f
        .client
        .post(node_url(others[0], "/admin/groups"))
        .bearer_auth(&admin)
        .header("X-Realm-ID", &realm)
        .json(&serde_json::json!({ "name": "after-stop", "slug": "after-stop" }))
        .send();
    let reads = poll::throughout(Duration::from_secs(6), || async {
        for node in &others {
            let url = node_url(node, "/admin/realms");
            let answer = cluster_admin(&f.client, reqwest::Method::GET, &url, &token).await;
            if answer.0 != 200 {
                let log = f.logs();
                return Err(Diagnosis(move || format!("{answer:?}\n{log}")));
            }
        }
        Ok(())
    });
    let timed_write = async { (write.await.expect("the write ends"), asked.elapsed()) };
    let ((answer, took), ()) = tokio::join!(timed_write, reads);
    assert_eq!(answer.status(), 201, "{answer:?}\n{}", f.logs());
    assert!(
        took < Duration::from_secs(3),
        "the write waited {took:?} for a new leader\n{}",
        f.logs()
    );
    let exit = servers[leader].0.wait().expect("wait for the old leader");
    assert!(exit.success(), "{exit:?}\n{}", f.logs());
    assert!(
        f.log_of(nodes[leader].id)
            .contains("this node stops; another node leads the cluster now"),
        "{}",
        f.logs()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_follower_that_comes_back_far_behind_starts_and_is_ready() {
    const MISSED_WRITES: usize = 600;
    const AT_ONCE: usize = 16;
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    for config in &configs {
        replace_in(
            config,
            "security:\n",
            "security:\n  rate_limiting:\n    admin_per_minute: 0\n  request_shaper:\n    ip_rps: 0\n",
        );
    }
    let (realm, admin) = seed_realm_admin(&f.seed);
    let token = mint_token(&f.seed, &configs[0]);
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;
    let leader = f.leader(nodes, &token).await;
    let behind = (leader + 1) % 3;
    servers[behind].0.kill().expect("kill the follower");
    servers[behind].0.wait().expect("wait for the follower");

    let mut writers = tokio::task::JoinSet::new();
    for worker in 0..AT_ONCE {
        let (client, url) = (f.client.clone(), node_url(&nodes[leader], "/admin/groups"));
        let (realm, admin) = (realm.clone(), admin.clone());
        writers.spawn(async move {
            for n in 0..MISSED_WRITES / AT_ONCE {
                let slug = format!("missed-{worker}-{n}");
                let write = client.post(&url).bearer_auth(&admin);
                let write = write.header("X-Realm-ID", &realm);
                let write = write.json(&serde_json::json!({ "name": slug, "slug": slug }));
                let answer = write.send().await.expect("the write ends");
                assert_eq!(answer.status(), 201, "{answer:?}");
            }
        });
    }
    while let Some(written) = writers.join_next().await {
        written.unwrap_or_else(|e| panic!("{e}\n{}", f.logs()));
    }

    let (back, _) = spawn_node(f.path(), &nodes[behind], &configs[behind]);
    servers[behind] = back;
    f.await_all(&nodes[behind..=behind], (200, "\"ready\""))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_repeated_with_its_idempotency_key_changes_nothing() {
    let f = &FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let (realm, admin) = seed_realm_admin(&f.seed);
    let operator = mint_token(&f.seed, &configs[0]);
    let second_operator = open_seed(&f.seed)
        .0
        .create_admin_user(&CreateUserRequest {
            email: "second@hearth.example".into(),
            display_name: "Second".into(),
            ..Default::default()
        })
        .expect("a second operator");
    let _servers = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let send = async |node: &NodeSpec, key: Option<&str>| {
        let mut create = f.client.post(node_url(node, "/admin/webhooks"));
        if let Some(key) = key {
            create = create.header("Idempotency-Key", key);
        }
        let create = create.bearer_auth(&admin).header("X-Realm-ID", &realm);
        let hook = serde_json::json!({
            "url": "https://8.8.4.4/in", "secret": "a-secret-of-this-hook-0123456789",
            "event_filters": ["user_created"],
        });
        let answer = create.json(&hook).send().await.expect("the request ends");
        let status = answer.status().as_u16();
        (status, answer.text().await.expect("body"))
    };
    let hooks_on = async |node: &NodeSpec| {
        let list = f.client.get(node_url(node, "/admin/webhooks"));
        let list = list.bearer_auth(&admin).header("X-Realm-ID", &realm);
        let answer = list.send().await.expect("list").text().await.expect("body");
        answer.matches("https://8.8.4.4/in").count()
    };

    let (status, body) = send(&nodes[0], Some("create-1")).await;
    assert_eq!(status, 201, "{body}");
    for node in nodes {
        let (status, body) = send(node, Some("create-1")).await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains("HEARTH_REQUEST_REPEATED"), "{body}");
        assert_eq!(hooks_on(node).await, 1);
    }
    assert_eq!(send(&nodes[1], Some("create-2")).await.0, 201);
    assert_eq!(send(&nodes[1], None).await.0, 201);
    assert_eq!(hooks_on(&nodes[1]).await, 3);
    assert_eq!(send(&nodes[1], Some("not one word")).await.0, 400);

    let post = async |(realm, token): (&str, &str),
                      node: &NodeSpec,
                      path: &str,
                      key: &str,
                      body: &serde_json::Value| {
        let send = f.client.post(node_url(node, path)).bearer_auth(token);
        let send = send.header("X-Realm-ID", realm);
        let answer = send.header("Idempotency-Key", key).json(body).send().await;
        let answer = answer.expect("the request ends");
        let status = answer.status().as_u16();
        (status, answer.text().await.expect("body"))
    };
    let person = serde_json::json!({ "email": "bulk@example.com", "display_name": "Bulk" });
    let (status, body) = post((&realm, &admin), &nodes[0], "/admin/users", "p", &person).await;
    assert_eq!(status, 201, "{body}");
    let created: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let server = uuid::Uuid::nil().to_string();
    for (who, user) in [
        ((&*realm, &*admin), created["id"].clone()),
        (
            (&*server, &*operator),
            serde_json::json!(second_operator.id().as_uuid()),
        ),
    ] {
        let disable = serde_json::json!({ "operation": "disable", "user_ids": [user] });
        let (status, body) = post(who, &nodes[0], "/admin/users/bulk", "bulk", &disable).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"results\""), "{body}");
        let (status, body) = post(who, &nodes[1], "/admin/users/bulk", "bulk", &disable).await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains("HEARTH_REQUEST_REPEATED"), "{body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reload_during_an_election_is_applied_once_by_the_new_leader() {
    a_reload_without_the_leader(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reload_whose_leader_dies_is_finished_by_the_new_leader() {
    a_reload_without_the_leader(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_refuses_the_applied_file_is_not_ready_until_it_can_load_it() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_all(nodes, (200, "\"ready\"")).await;

    let leader = f.leader(nodes, &token).await;
    let follower = (leader + 1) % 3;
    let css = f.path().join("late.css");
    for (i, config) in configs.iter().enumerate() {
        let web = if i == follower {
            format!("web: {{ custom_css: \"{}\" }}", css.display())
        } else {
            String::new()
        };
        declare(config, &format!("  acme: {{}}\n  late: {{ {web} }}\n"));
    }
    ask_for_a_reload(&servers[follower]);
    ask_for_a_reload(&servers[leader]);
    f.await_realms(&nodes[leader], &token, &["acme", "late"])
        .await;
    f.await_all(&nodes[follower..=follower], (503, "config_differs"))
        .await;
    let mut others = nodes.to_vec();
    others.remove(follower);
    f.await_all(&others, (200, "\"ready\"")).await;
    let log = f.log_of(nodes[follower].id);
    assert!(log.contains("hearth.yaml was not loaded"), "{log}");

    std::fs::write(&css, "body { color: red; }").expect("write the style sheet");
    ask_for_a_reload(&servers[follower]);
    f.await_all(nodes, (200, "\"ready\"")).await;
    f.await_realms(&nodes[follower], &token, &["acme", "late"])
        .await;
}

impl FourNodes {
    async fn not_applied(&self, node: &NodeSpec, token: &str) -> String {
        let url = node_url(node, "/admin/cluster/status");
        let (_, body) = admin_json(&self.client, reqwest::Method::GET, &url, token, None).await;
        body["config_not_applied"].to_string()
    }

    async fn await_applied(&self, nodes: &[NodeSpec], token: &str) {
        self.await_all(nodes, (200, "\"ready\"")).await;
        for node in nodes {
            poll::eventually(Duration::from_secs(90), async || {
                match self.not_applied(node, token).await {
                    parts if parts == "[]" => Ok(()),
                    parts => Err(Diagnosis(move || format!("{parts}\n{}", self.logs()))),
                }
            })
            .await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_part_that_failed_is_named_on_every_node_and_tried_again_until_it_works() {
    let f = FourNodes::new();
    let by_hand = seed_role_by_hand(&f.seed);
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n  late: {}\n");
    }
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_applied(nodes, &token).await;
    let leader = f.leader(nodes, &token).await;
    for config in &configs {
        declare(
            config,
            "  acme:\n    permissions: [{ name: till.open, display_name: Open }]\n    roles: \
             [{ name: clerk, permissions: [till.open] }]\n",
        );
    }
    let reload = hearth()
        .args(["config", "reload", "--config"])
        .arg(&configs[leader])
        .output()
        .expect("run hearth config reload");

    let said = String::from_utf8_lossy(&reload.stderr).into_owned();
    assert_eq!(reload.status.code(), Some(1), "{said}");
    assert!(said.contains("realm 'acme', roles.clerk"), "{said}");
    f.await_all(nodes, (200, "\"config\":\"not_applied\""))
        .await;
    for node in nodes {
        let parts = f.not_applied(node, &token).await;
        assert!(parts.contains("realm 'acme', roles.clerk"), "{parts}");
        let (_, public) = readyz_of(&f.client, node.port).await.expect("readyz");
        assert!(!public.contains("acme"), "{public}");
    }
    let realms = f.realms(&nodes[leader], &token).await;
    assert_eq!(realms[0], ("acme".into(), "REALM_STATUS_ACTIVE".into()));
    assert_eq!(realms[1], ("late".into(), "REALM_STATUS_SUSPENDED".into()));

    drop(servers.remove(leader));
    let (_back, _) = spawn_node(f.path(), &nodes[leader], &configs[leader]);
    f.await_all(nodes, (200, "\"config\":\"not_applied\""))
        .await;

    let node = &nodes[f.leader(nodes, &token).await];
    let deleted = f
        .client
        .delete(node_url(node, &format!("/admin/roles/{}", by_hand.role)))
        .bearer_auth(&by_hand.token)
        .header("X-Realm-ID", &by_hand.realm)
        .send()
        .await
        .expect("delete the role made by hand");
    assert!(deleted.status().is_success(), "{deleted:?}");
    f.await_applied(nodes, &token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_the_leader_applies_without_a_majority_is_applied_completely_later() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    for config in &configs {
        declare(config, "  acme: {}\n");
    }
    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_applied(nodes, &token).await;
    let leader = f.leader(nodes, &token).await;
    let apps = (0..20)
        .map(|i| format!("      app{i}: {{ name: App, redirect_uris: [\"https://a.test/{i}\"] }}"))
        .collect::<Vec<_>>()
        .join("\n");
    for config in &configs {
        declare(
            config,
            &format!("  acme:\n    applications:\n{apps}\n  late:\n    applications:\n{apps}\n"),
        );
    }
    let signal = |name: &str| {
        for (_, server) in servers.iter().enumerate().filter(|(i, _)| *i != leader) {
            let sent = Command::new("kill")
                .args([name, &server.0.id().to_string()])
                .status()
                .expect("run kill");
            assert!(sent.success());
        }
    };

    signal("-STOP");
    let reload = hearth()
        .args(["config", "reload", "--config"])
        .arg(&configs[leader])
        .stderr(Stdio::piped())
        .spawn()
        .expect("run hearth config reload");
    f.await_all(&nodes[leader..=leader], (503, "not_ready"))
        .await;
    signal("-CONT");
    let reload = reload.wait_with_output().expect("the answer");
    for (_, server) in servers.iter().enumerate().filter(|(i, _)| *i != leader) {
        ask_for_a_reload(server);
    }

    let said = String::from_utf8_lossy(&reload.stderr).into_owned();
    assert!(
        reload.status.success() || said.contains("hearth.yaml could not be applied"),
        "{said}"
    );
    f.await_all(nodes, (200, "\"ready\"")).await;
    for node in nodes {
        f.await_realms(node, &token, &["acme", "late"]).await;
    }
    f.await_applied(nodes, &token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_with_an_earlier_file_names_the_way_out_and_that_way_works() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    let declare_all = |realms: &str| configs.iter().for_each(|config| declare(config, realms));
    declare_all("  acme: {}\n");
    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    f.await_applied(nodes, &token).await;
    declare_all("  acme: {}\n  late: {}\n");
    for server in &servers {
        ask_for_a_reload(server);
    }
    f.await_realms(&nodes[0], &token, &["acme", "late"]).await;
    f.await_applied(nodes, &token).await;

    drop(servers);
    declare_all("  acme: {}\n");
    let _restarted: Vec<Server> = nodes
        .iter()
        .zip(&configs)
        .map(|(node, config)| spawn_node(f.path(), node, config).0)
        .collect();

    let way_out = "put the same hearth.yaml on every node, then run `hearth config reload` on the \
                   leader";
    f.await_all(nodes, (503, way_out)).await;
    let get = reqwest::Method::GET;
    for node in nodes {
        let url = node_url(node, "/admin/cluster/status");
        let (_, status) = admin_json(&f.client, get.clone(), &url, &token, None).await;
        assert!(
            status["config_differs"].to_string().contains(way_out),
            "{status}"
        );
        assert!(f.log_of(node.id).contains(way_out), "{}", f.log_of(node.id));
    }

    let leader = f.leader(nodes, &token).await;
    let reload = hearth()
        .args(["config", "reload", "--config"])
        .arg(&configs[leader])
        .output()
        .expect("run hearth config reload");
    assert!(reload.status.success(), "{reload:?}");
    let said = String::from_utf8_lossy(&reload.stdout).into_owned();
    assert!(
        said.contains("a node that does not have this file yet is not ready"),
        "{said}"
    );
    f.await_applied(nodes, &token).await;
    let realms = f.realms(&nodes[leader], &token).await;
    assert_eq!(realms[1], ("late".into(), "REALM_STATUS_SUSPENDED".into()));
}

#[cfg(target_os = "linux")]
fn hearth_that_survives_a_full_file() -> Command {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "trap '' XFSZ; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_hearth"))
        .env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY);
    cmd
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_node_whose_raft_log_cannot_be_written_ends_with_the_reason() {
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
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).expect("ca"))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    let (_healthy, _) = start_nodes(dir.path(), &seed, &cluster[..2], &configs[..2]);
    copy_dir(&seed, &dir.path().join("data3"));
    let output = ServerOutput::default();
    let mut third = hearth_that_survives_a_full_file()
        .args(["serve", "--config"])
        .arg(&configs[2])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hearth serve");
    output.capture(third.stdout.take().expect("piped"));
    output.capture(third.stderr.take().expect("piped"));
    let third = std::cell::RefCell::new(Server(third));
    let log = || output.tail(100);
    for node in &cluster {
        await_readyz(&client, node.port, (200, "ready"), 40, log).await;
    }

    let limited = Command::new("prlimit")
        .args(["--pid", &third.borrow().0.id().to_string(), "--fsize=1"])
        .status()
        .expect("run prlimit");
    assert!(limited.success());
    for node in &cluster {
        let url = node_url(node, "/admin/cluster/transfer-leadership");
        admin_json(&client, reqwest::Method::POST, &url, &token, None).await;
    }
    let status = poll::eventually(Duration::from_secs(20), async || {
        let ended = third
            .borrow_mut()
            .0
            .try_wait()
            .expect("the state of node 3");
        ended.ok_or(Diagnosis(log))
    })
    .await;

    assert!(!status.success(), "{status}");
    poll::eventually(Duration::from_secs(5), async || {
        let named = log().contains("this node's Raft core stopped, so it can no longer take part");
        named.then_some(()).ok_or(Diagnosis(log))
    })
    .await;
    await_readyz(&client, cluster[0].port, (200, "ready"), 20, || {
        "node 1".into()
    })
    .await;
}

async fn append_entries_that_are_not_applied(data_dir: &Path, count: u64) {
    use openraft::storage::{RaftLogStorage, RaftLogStorageExt};
    let config = StorageConfig::production(
        data_dir.to_path_buf(),
        64 * 1024 * 1024,
        4 * 1024 * 1024,
        10_000,
    );
    let storage = EmbeddedStorageEngine::open(config).expect("open the store for its keys");
    let mut log = HearthLogStore::open(&data_dir.join("raft.db"), &storage.sealed_files())
        .expect("open the Raft log");
    let state = log.get_log_state().await.expect("log state");
    let last = state.last_log_id.expect("the node has a log");
    let entries = (1..=count).map(|n| openraft::Entry {
        log_id: openraft::LogId::new(last.leader_id, last.index + n),
        payload: openraft::EntryPayload::Blank,
    });
    log.blocking_append(entries).await.expect("append");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_leader_that_stopped_with_a_backlog_starts_again() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    let logs = || f.logs();
    let (mut servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    for node in nodes {
        await_readyz(&f.client, node.port, (200, "\"ready\""), 40, logs).await;
    }
    let mut leader = None;
    for (n, node) in nodes.iter().enumerate() {
        let url = node_url(node, "/admin/cluster/status");
        let (_, status) = admin_json(&f.client, reqwest::Method::GET, &url, &token, None).await;
        if status["role"] == "leader" {
            leader = Some(n);
        }
    }
    let leader = leader.expect("one node leads");

    drop(servers.remove(leader));
    let data = f.path().join(format!("data{}", nodes[leader].id));
    append_entries_that_are_not_applied(&data, 2_000).await;
    let _restarted = spawn_node(f.path(), &nodes[leader], &configs[leader]);

    await_readyz(&f.client, nodes[leader].port, (200, "\"ready\""), 40, logs).await;
}

fn realm_with_users(seed: &Path, name: &str, status: RealmStatus, users: u64) -> uuid::Uuid {
    let (_storage, engine) = open_store(seed);
    let realm = engine.create_realm(&CreateRealmRequest {
        name: name.into(),
        config: None,
    });
    let realm = realm.expect("create realm");
    for n in 0..users {
        let user = CreateUserRequest {
            email: format!("user{n}@example.com"),
            display_name: "User".into(),
            ..Default::default()
        };
        engine.create_user(realm.id(), &user).expect("create user");
    }
    let status = UpdateRealmRequest {
        status: Some(status),
        ..Default::default()
    };
    engine.update_realm(realm.id(), &status).expect("status");
    *realm.id().as_uuid()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_refuses_to_move_users_and_so_does_a_former_node_alone() {
    const USERS: u64 = 3;
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let legacy = realm_with_users(&f.seed, "legacy", RealmStatus::Suspended, USERS);
    let portal = realm_with_users(&f.seed, "portal", RealmStatus::Active, 0);
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    let token = mint_token(&f.seed, &configs[0]);
    let logs = || f.logs();
    let ask = async |node: &NodeSpec| {
        let url = node_url(node, &format!("/admin/realms/{legacy}/move-users"));
        let body = serde_json::json!({ "destination": portal });
        admin_json(&f.client, reqwest::Method::POST, &url, &token, Some(body)).await
    };
    let told = "a cluster does not move or copy the users of a realm";

    let (servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    for node in nodes {
        await_readyz(&f.client, node.port, (200, "\"ready\""), 60, logs).await;
        let (status, answer) = ask(node).await;
        assert_eq!(status, 409, "node {}: {answer}", node.id);
        assert!(answer.to_string().contains(told), "{answer}");
    }
    drop(servers);

    let alone = &f.nodes[3];
    let path = write_config(f.path(), alone, &[]);
    let yaml = std::fs::read_to_string(&path).expect("read config");
    let (yaml, _) = yaml.split_once("cluster:\n").expect("cluster section");
    std::fs::write(&path, yaml).expect("write config");
    for (store, moved) in [(f.path().join("data1"), 0), (f.seed.clone(), USERS)] {
        let one = std::slice::from_ref(alone);
        let (servers, _) = start_nodes(f.path(), &store, one, std::slice::from_ref(&path));
        await_readyz(&f.client, alone.port, (200, ""), 60, logs).await;
        let (status, answer) = ask(alone).await;
        if moved == 0 {
            assert_eq!(status, 409, "{answer}");
            assert!(answer.to_string().contains(told), "{answer}");
        } else {
            assert_eq!((status, &answer["done"]), (200, &USERS.into()), "{answer}");
        }
        drop(servers);
        let data = f.path().join("data4");
        {
            let (_storage, engine) = open_store(&data);
            assert_eq!(users_of(&engine, "legacy"), USERS - moved);
            assert_eq!(users_of(&engine, "portal"), moved);
        }
        std::fs::remove_dir_all(&data).expect("remove the store");
    }
}

const BURST: usize = 700;

fn without_rate_limits(config: &Path) {
    let yaml = std::fs::read_to_string(config).expect("read config");
    let yaml = yaml.replace(
        "security:\n",
        "security:\n  rate_limiting:\n    admin_per_minute: 0\n  request_shaper:\n    ip_rps: 0\n",
    );
    std::fs::write(config, yaml).expect("write config");
}

fn clients_on_many_addresses(ca_pem: &Path) -> Vec<reqwest::Client> {
    let ca = std::fs::read(ca_pem).expect("read the CA");
    (1..=30)
        .map(|host| {
            reqwest::Client::builder()
                .add_root_certificate(reqwest::Certificate::from_pem(&ca).expect("ca"))
                .local_address(std::net::IpAddr::from([127, 0, 1, host]))
                .http1_only()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("client")
        })
        .collect()
}

async fn burst(
    f: &FourNodes,
    node: &NodeSpec,
    token: &str,
    request: impl Fn(&reqwest::Client, usize) -> reqwest::RequestBuilder,
) -> Vec<u16> {
    let clients = clients_on_many_addresses(&f.path().join("ca.crt"));
    let mut calls = tokio::task::JoinSet::new();
    for n in 0..BURST {
        let request = request(&clients[n % clients.len()], n);
        calls.spawn(async move {
            match request.send().await {
                Ok(answer) => answer.status().as_u16(),
                Err(_) => 0,
            }
        });
    }
    let prober = reqwest::Client::builder()
        .add_root_certificate(
            reqwest::Certificate::from_pem(
                &std::fs::read(f.path().join("ca.crt")).expect("read the CA"),
            )
            .expect("ca"),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let status_url = node_url(node, "/admin/cluster/status");
    let mut answers = Vec::new();
    let mut ticks = tokio::time::interval(Duration::from_millis(500));
    while answers.len() < BURST {
        tokio::select! {
            Some(answer) = calls.join_next() => answers.push(answer.expect("the call ends")),
            _ = ticks.tick() => {
                let ready = readyz_of(&prober, node.port).await;
                assert!(ready.is_some(), "/readyz does not answer in the burst");
                let (code, body) =
                    admin_json(&prober, reqwest::Method::GET, &status_url, token, None).await;
                assert!(matches!(code, 200 | 503), "a call with a token: {code} {body}");
            }
        }
    }
    answers
}

async fn applied_on(f: &FourNodes, node: &NodeSpec, token: &str) -> Option<u64> {
    let url = node_url(node, "/admin/cluster/status");
    let (_, status) = admin_json(&f.client, reqwest::Method::GET, &url, token, None).await;
    status["last_applied_index"].as_u64()
}

async fn group_count(f: &FourNodes, node: &NodeSpec, realm: &str, admin: &str) -> u64 {
    let mut count = 0;
    let mut cursor = String::new();
    loop {
        let url = node_url(node, &format!("/admin/groups?limit=100{cursor}"));
        let page = f.client.get(url).bearer_auth(admin);
        let page = page.header("X-Realm-ID", realm).send().await;
        let page: serde_json::Value = page.expect("a page").json().await.expect("JSON");
        let items = page["items"].as_array();
        let items = items.unwrap_or_else(|| panic!("node {}: {page}\n{}", node.id, f.logs()));
        count += items
            .iter()
            .filter(|g| g["name"].as_str().is_some_and(|n| n.starts_with("burst-")))
            .count() as u64;
        match page["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => return count,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_requests_does_not_stop_a_node() {
    let f = FourNodes::new();
    let nodes = &f.nodes[..3];
    let configs: Vec<PathBuf> = nodes
        .iter()
        .map(|n| write_config(f.path(), n, nodes))
        .collect();
    for c in &configs {
        without_rate_limits(c);
    }
    let (realm, admin) = seed_realm_admin(&f.seed);
    let token = mint_token(&f.seed, &configs[0]);
    let logs = || f.logs();
    let (_servers, _) = start_nodes(f.path(), &f.seed, nodes, &configs);
    for node in nodes {
        await_readyz(&f.client, node.port, (200, "\"ready\""), 40, logs).await;
    }

    let mut leads = Vec::new();
    for node in nodes {
        let url = node_url(node, "/admin/cluster/status");
        let (_, status) = admin_json(&f.client, reqwest::Method::GET, &url, &token, None).await;
        leads.push(status["role"] == "leader");
    }
    let leader = leads.iter().position(|leads| *leads).expect("a leader");
    let follower = &nodes[(leader + 1) % nodes.len()];

    let mut created = 0;
    for (n, node) in [&nodes[leader], follower].into_iter().enumerate() {
        let groups = node_url(node, "/admin/groups");
        let answers = burst(&f, node, &token, |client, i| {
            let name = format!("burst-{n}-{i}");
            client
                .post(&groups)
                .bearer_auth(&admin)
                .header("X-Realm-ID", &realm)
                .json(&serde_json::json!({"name": name, "slug": name}))
        })
        .await;
        created += answers.iter().filter(|code| **code == 201).count() as u64;
        assert!(created > 0, "{answers:?}");

        let forgot = node_url(node, "/ui/realms/busy/forgot-password");
        let answers = burst(&f, node, &token, |client, _| {
            client
                .post(&forgot)
                .form(&[("email", "admin@hearth.example")])
        })
        .await;
        assert!(answers.contains(&200), "{answers:?}");
    }

    poll::eventually(Duration::from_secs(30), async || {
        let mut applied = Vec::new();
        for node in nodes {
            applied.push(applied_on(&f, node, &token).await);
        }
        let agree = applied[0].is_some() && applied.iter().all(|index| *index == applied[0]);
        agree.then_some(()).ok_or(format!("{applied:?}"))
    })
    .await;
    for node in nodes {
        let held = group_count(&f, node, &realm, &admin).await;
        assert!(
            held >= created,
            "node {} lost groups: {held} < {created}",
            node.id
        );
    }
}

const FORMED: &str = "Raft membership initialised";
const REFUSED: &str = "this node has no record of a cluster, and node";
const LOST_ITS_STORE: &str = "it lost its data directory, and with it votes and writes";
const PEERS_CAN_ASK_IT: &str = "ClusterEngine initialised in cluster mode";

#[derive(Clone, Copy, PartialEq, Eq)]
enum HasAnId {
    Yes,
    NoAsBefore4160,
}

fn forget_the_cluster_id(data_dir: &Path) {
    const META: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_meta");
    let db = redb::Database::open(data_dir.join("raft.db")).expect("open raft.db");
    let write = db.begin_write().expect("begin");
    {
        let mut meta = write.open_table(META).expect("the meta table");
        assert!(meta.remove("cluster_id").expect("remove").is_some());
        meta.remove("formed_from").expect("remove");
        meta.remove("started_beside_no_cluster").expect("remove");
    }
    write.commit().expect("commit");
}

struct ThreeOfFour {
    all: FourNodes,
    configs: Vec<PathBuf>,
}

impl ThreeOfFour {
    fn new() -> Self {
        let all = FourNodes::new();
        let configs = all.nodes[..3]
            .iter()
            .map(|n| write_config(all.path(), n, &all.nodes[..3]))
            .collect();
        Self { all, configs }
    }

    fn start(&self, id: usize) -> Server {
        spawn_node(
            self.all.path(),
            &self.all.nodes[id - 1],
            &self.configs[id - 1],
        )
        .0
    }

    fn start_seeded(&self, id: usize) -> Server {
        copy_dir(&self.all.seed, &self.all.path().join(format!("data{id}")));
        self.start(id)
    }

    async fn logs_one_of(&self, id: usize, words: &[&str]) {
        poll::eventually(Duration::from_secs(30), async || {
            let log = self.all.log_of(id as u64);
            if words.iter().any(|word| log.contains(word)) {
                Ok(())
            } else {
                Err(Diagnosis(move || format!("no {words:?} in:\n{log}")))
            }
        })
        .await;
    }

    async fn ends_beside_its_cluster(&self, id: usize, node: &mut Server) {
        self.ends_and_says(id, node, &[REFUSED, "members replace", "join_existing"])
            .await;
    }

    async fn ends_and_says(&self, id: usize, node: &mut Server, words: &[&str]) {
        let status = poll::eventually(Duration::from_secs(45), || {
            let ended = node.0.try_wait().expect("try_wait");
            let all = &self.all;
            async move { ended.ok_or(Diagnosis(move || all.logs())) }
        })
        .await;
        assert!(!status.success(), "{status}");
        let log = self.all.log_of(id as u64);
        for word in words.iter().chain(&["new node ID"]) {
            assert!(log.contains(word), "{word}:\n{log}");
        }
        assert!(!log.contains(FORMED), "{log}");
    }

    async fn node_1_logs(&self, words: &[&str]) {
        poll::eventually(Duration::from_secs(30), async || {
            let log = self.all.log_of(1);
            if words.iter().all(|word| log.contains(word)) {
                Ok(())
            } else {
                Err(Diagnosis(move || format!("no {words:?} in:\n{log}")))
            }
        })
        .await;
    }

    async fn no_cluster_forms(&self) {
        poll::throughout(Duration::from_secs(8), async || {
            let log = self.all.log_of(1);
            if log.contains(FORMED) {
                Err(Diagnosis(move || {
                    format!("node 1 formed a cluster:\n{log}")
                }))
            } else {
                Ok(())
            }
        })
        .await;
    }

    fn lose_the_store_of(&self, id: usize) {
        std::fs::remove_dir_all(self.all.path().join(format!("data{id}"))).expect("lose the store");
    }

    async fn realms(&self, on: usize, token: &str) -> Vec<serde_json::Value> {
        let url = node_url(&self.all.nodes[on - 1], "/admin/realms");
        let get = reqwest::Method::GET;
        let (_, body) = admin_json(&self.all.client, get, &url, token, None).await;
        let listed = body["items"]
            .as_array()
            .or_else(|| body["realms"].as_array());
        let work = |realm: &&serde_json::Value| REALMS.iter().any(|name| realm["name"] == *name);
        listed.into_iter().flatten().filter(work).cloned().collect()
    }

    async fn suspend_every_realm(&self, on: usize, token: &str) {
        let realms = self.realms(on, token).await;
        assert_eq!(realms.len(), REALMS.len(), "{realms:?}");
        for realm in realms {
            let id = realm["id"].as_str().expect("a realm ID");
            let path = format!("/admin/realms/{id}/suspend");
            let url = node_url(&self.all.nodes[on - 1], &path);
            let (status, body) =
                change_until_ready(&self.all.client, &url, token, None, || self.all.logs()).await;
            assert_eq!(status, 200, "suspend {id}: {body}\n{}", self.all.logs());
        }
    }

    async fn every_realm_is_suspended(&self, on: usize, token: &str) {
        poll::eventually(Duration::from_secs(30), async || {
            let realms = self.realms(on, token).await;
            let suspended = |realm: &serde_json::Value| {
                let status = realm["status"].to_string().to_lowercase();
                status.contains("suspended")
            };
            if realms.len() == REALMS.len() && realms.iter().all(suspended) {
                Ok(())
            } else {
                let said = format!("node {on} lost an acknowledged write: {realms:?}");
                Err(Diagnosis(move || format!("{said}\n{}", self.all.logs())))
            }
        })
        .await;
    }

    async fn start_a_cluster(&self, has_an_id: HasAnId) -> [Option<Server>; 3] {
        let nodes = [1, 2, 3].map(|id| Some(self.start_seeded(id)));
        self.ready(&[1, 2, 3]).await;
        if has_an_id == HasAnId::Yes {
            return nodes;
        }
        drop(nodes);
        for id in [1, 2, 3] {
            forget_the_cluster_id(&self.all.path().join(format!("data{id}")));
        }
        let nodes = [1, 2, 3].map(|id| Some(self.start(id)));
        self.ready(&[1, 2, 3]).await;
        nodes
    }

    async fn a_wiped_member_loses_no_write(
        &self,
        has_an_id: HasAnId,
        [wiped, away, keeper]: [usize; 3],
    ) {
        let token = mint_token(&self.all.seed, &self.configs[0]);
        let mut nodes = self.start_a_cluster(has_an_id).await;
        drop(nodes[away - 1].take());
        self.ready(&[wiped, keeper]).await;
        self.suspend_every_realm(keeper, &token).await;
        drop(nodes);

        self.lose_the_store_of(wiped);
        let mut lost = self.start(wiped);
        self.logs_one_of(wiped, &[PEERS_CAN_ASK_IT]).await;
        let _away = self.start(away);
        self.ends_beside_its_cluster(wiped, &mut lost).await;
        let _keeper = self.start(keeper);
        self.ready(&[away, keeper]).await;
        for id in [away, keeper] {
            self.every_realm_is_suspended(id, &token).await;
        }
    }

    async fn follow_the_text_and_keep_the_data_of_node_2(&self, token: &str) {
        let data = |id: usize| self.all.path().join(format!("data{id}"));
        for id in [1, 3] {
            std::fs::remove_dir_all(data(id)).expect("remove the store of the other node");
            copy_dir(&data(2), &data(id));
            std::fs::remove_file(data(id).join("raft.db")).expect("remove raft.db");
        }
        let _nodes = [1, 2, 3].map(|id| self.start(id));
        self.ready(&[1, 2, 3]).await;
        for node in &self.all.nodes[..3] {
            let url = node_url(node, "/admin/cluster/members");
            let (status, body) =
                admin_json(&self.all.client, reqwest::Method::GET, &url, token, None).await;
            assert_eq!(status, 200, "node {} lost data: {body}", node.id);
        }
    }

    async fn ready(&self, ids: &[usize]) {
        for id in ids {
            let port = self.all.nodes[id - 1].port;
            let ready = (200, "\"ready\"");
            await_readyz(&self.all.client, port, ready, 60, || self.all.logs()).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_cluster_forms_once_every_peer_has_answered() {
    let f = ThreeOfFour::new();
    let _first = f.start(1);
    f.node_1_logs(&["first start", "node 2: no answer", "node 3: no answer"])
        .await;
    let _second = f.start(2);
    f.no_cluster_forms().await;

    let _third = f.start(3);
    f.ready(&[1, 2, 3]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_lowest_node_forms_no_cluster_beside_a_node_that_holds_data() {
    let f = ThreeOfFour::new();
    let token = mint_token(&f.all.seed, &f.configs[1]);
    let first = f.start(1);
    let second = f.start_seeded(2);
    let third = f.start(3);
    f.node_1_logs(&["not formed; trying again", "node 2", "it holds data"])
        .await;
    f.no_cluster_forms().await;

    drop((first, second, third));
    f.follow_the_text_and_keep_the_data_of_node_2(&token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_holds_data_does_not_start_beside_a_cluster_without_that_data() {
    let f = ThreeOfFour::new();
    let token = mint_token(&f.all.seed, &f.configs[1]);
    let first = f.start(1);
    let second = f.start(2);
    let third = f.start(3);
    f.ready(&[1, 2, 3]).await;

    drop(second);
    f.lose_the_store_of(2);
    let mut second = f.start_seeded(2);
    f.ends_beside_its_cluster(2, &mut second).await;
    f.ready(&[1, 3]).await;

    drop((first, second, third));
    f.follow_the_text_and_keep_the_data_of_node_2(&token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_added_node_that_holds_other_data_does_not_join() {
    let f = ThreeOfFour::new();
    let token = mint_token(&f.all.seed, &f.configs[0]);
    let _members = [1, 2, 3].map(|id| f.start_seeded(id));
    f.ready(&[1, 2, 3]).await;

    let foreign = &f.all.nodes[3];
    seed_operator(&f.all.path().join("data4"));
    let config = write_joining_config(f.all.path(), foreign, std::slice::from_ref(foreign));
    let _fourth = spawn_node(f.all.path(), foreign, &config);
    f.all.add(&f.all.nodes[0], foreign, &token).await;
    poll::eventually(Duration::from_secs(30), async || {
        let log = f.all.log_of(4);
        let words = [
            "OTHER_DATA",
            "replace the data directory",
            "members replace",
        ];
        if words.iter().all(|word| log.contains(word)) {
            Ok(())
        } else {
            Err(Diagnosis(move || format!("node 4 did not refuse:\n{log}")))
        }
    })
    .await;
    assert!(!f.all.log_of(4).contains("joined cluster"));
    f.ready(&[1, 2, 3]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wiped_node_that_starts_before_its_peers_loses_no_write() {
    let round = async |wiped_away_keeper| {
        let f = ThreeOfFour::new();
        f.a_wiped_member_loses_no_write(HasAnId::Yes, wiped_away_keeper)
            .await;
    };
    tokio::join!(round([1, 3, 2]), round([2, 3, 1]), round([3, 1, 2]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wiped_node_of_a_cluster_without_an_id_loses_no_write() {
    let round = async |wiped_away_keeper| {
        let f = ThreeOfFour::new();
        f.a_wiped_member_loses_no_write(HasAnId::NoAsBefore4160, wiped_away_keeper)
            .await;
    };
    tokio::join!(round([1, 3, 2]), round([2, 3, 1]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_added_to_a_cluster_without_an_id_becomes_a_voter() {
    let f = ThreeOfFour::new();
    let token = mint_token(&f.all.seed, &f.configs[0]);
    let mut members = f.start_a_cluster(HasAnId::NoAsBefore4160).await;

    let (first, fourth) = (&f.all.nodes[0], &f.all.nodes[3]);
    let config = write_joining_config(f.all.path(), fourth, std::slice::from_ref(fourth));
    let _joining = spawn_node(f.all.path(), fourth, &config);
    let logs = || f.all.logs();
    f.all.add(first, fourth, &token).await;
    let learner = (503, "\"learner\"");
    await_readyz(&f.all.client, fourth.port, learner, 60, logs).await;
    let promote = node_url(first, "/admin/cluster/members/4/promote");
    let (status, body) = change_until_ready(&f.all.client, &promote, &token, None, logs).await;
    assert_eq!(status, 200, "promote node 4: {body}\n{}", logs());

    drop(members[2].take());
    f.suspend_every_realm(1, &token).await;
    f.every_realm_is_suspended(4, &token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wiped_voter_that_still_has_join_existing_ends() {
    let f = ThreeOfFour::new();
    let _first = f.start_seeded(1);
    let second = f.start_seeded(2);
    let _third = f.start_seeded(3);
    f.ready(&[1, 2, 3]).await;

    drop(second);
    f.lose_the_store_of(2);
    let config = write_joining_config(f.all.path(), &f.all.nodes[1], &f.all.nodes[..3]);
    let (mut wiped, _) = spawn_node(f.all.path(), &f.all.nodes[1], &config);
    f.ends_and_says(2, &mut wiped, &[LOST_ITS_STORE, "members replace"])
        .await;
    assert!(!f.all.log_of(2).contains("joined cluster"));
    f.ready(&[1, 3]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lowest_node_that_lost_its_store_does_not_start_beside_its_cluster() {
    let f = ThreeOfFour::new();
    let first = f.start_seeded(1);
    let _others = [f.start_seeded(2), f.start_seeded(3)];
    f.ready(&[1, 2, 3]).await;

    drop(first);
    std::fs::remove_dir_all(f.all.path().join("data1")).expect("lose the store");
    let mut wiped = f.start(1);
    f.ends_beside_its_cluster(1, &mut wiped).await;
    f.ready(&[2, 3]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_lost_its_store_does_not_start_and_is_replaced_as_the_error_says() {
    let f = ThreeOfFour::new();
    let token = mint_token(&f.all.seed, &f.configs[0]);
    let _first = f.start_seeded(1);
    let second = f.start_seeded(2);
    let third = f.start_seeded(3);
    f.ready(&[1, 2, 3]).await;

    drop(third);
    let _third = f.start(3);
    f.ready(&[3]).await;

    drop(second);
    std::fs::remove_dir_all(f.all.path().join("data2")).expect("lose the store");
    let mut wiped = f.start(2);
    f.ends_beside_its_cluster(2, &mut wiped).await;

    let newcomer = &f.all.nodes[3];
    let config = write_joining_config(f.all.path(), newcomer, std::slice::from_ref(newcomer));
    let (_fourth, _) = spawn_node(f.all.path(), newcomer, &config);
    let address = format!("127.0.0.1:{}", newcomer.peer_port);
    let replace = [
        "replace",
        "--dead",
        "2",
        "--new",
        "4",
        "--address",
        &address,
    ];
    let (code, out, err) = f.all.members_cli(&f.all.nodes[0], &token, &replace).await;
    assert_eq!(code, 0, "replace:\n{out}\n{err}\n{}", f.all.logs());
    f.ready(&[1, 3, 4]).await;

    f.lose_the_store_of(2);
    let mut removed = f.start(2);
    f.ends_beside_its_cluster(2, &mut removed).await;
    f.ready(&[1, 3, 4]).await;
}

const JOINED: &str = "joined cluster";

async fn no_node_is_refused_when_one_restarts_at(moment: &str, first_round: usize) {
    for n in (first_round..20).step_by(5) {
        let f = ThreeOfFour::new();
        let victim = n % 3 + 1;
        let watched = match moment {
            FORMED => 1,
            JOINED if victim == 1 => 2,
            _ => victim,
        };
        let mut nodes = [None, None, None];
        for turn in 0..3 {
            let id = if n.is_multiple_of(2) {
                n + turn
            } else {
                n + 3 - turn
            } % 3;
            nodes[id] = Some(f.start(id + 1));
        }
        f.logs_one_of(watched, &[moment]).await;
        drop(nodes[victim - 1].take());
        nodes[victim - 1] = Some(f.start(victim));
        f.ready(&[1, 2, 3]).await;
        assert!(
            !f.all.logs().contains(REFUSED),
            "round {n}, node {victim} restarted at {moment:?}:\n{}",
            f.all.logs()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_node_of_a_new_cluster_is_refused_when_one_restarts_as_it_starts() {
    no_node_is_refused_when_one_restarts_at("Hearth identity server starting", 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_node_of_a_new_cluster_is_refused_when_one_restarts_with_its_store_open() {
    no_node_is_refused_when_one_restarts_at("storage engine opened", 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_node_of_a_new_cluster_is_refused_when_one_restarts_once_peers_can_ask_it() {
    no_node_is_refused_when_one_restarts_at(PEERS_CAN_ASK_IT, 2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_node_of_a_new_cluster_is_refused_when_one_restarts_as_the_cluster_forms() {
    no_node_is_refused_when_one_restarts_at(FORMED, 3).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_node_of_a_new_cluster_is_refused_when_one_restarts_as_it_joins() {
    no_node_is_refused_when_one_restarts_at(JOINED, 4).await;
}
