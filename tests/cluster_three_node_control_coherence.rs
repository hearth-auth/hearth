use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::cluster::{
    serve, AuditChainWriter, ClusterEngine, ClusterStorageAdapter, HearthNode, PeerFaults,
};
use hearth::config::{ClusterConfig, PeerConfig};
use hearth::core::{AgentId, Clock, FakeClock, PageRequest, RealmId, SessionId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    AgentLoginRequest, AgentOwner, ApplicationStatus, CleartextPassword, ClientCredentialsRequest,
    CreateAgentRequest, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, RealmConfig, RealmStatus,
    SessionContext, UpdateAgentLoginRequest, UpdateAgentRequest, UpdateRealmRequest,
};
use hearth::rbac::{
    prelude::*, AssignRoleRequest, CreateRoleRequest, EmbeddedRbacEngine, Permission, RoleId,
    Scope, Subject,
};
use hearth::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine, StorageError, WriteTrace,
};
use tempfile::TempDir;

fn generate_cluster_certs(dir: &Path, n_nodes: usize) -> (PathBuf, Vec<(PathBuf, PathBuf)>) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mut leafs = Vec::with_capacity(n_nodes);
    for i in 1..=n_nodes {
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap();
        leaf_params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(format!("urn:hearth:node:{i}")).unwrap(),
        ));
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let cert_path = dir.join(format!("node-{i}.crt.pem"));
        let key_path = dir.join(format!("node-{i}.key.pem"));
        std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
        leafs.push((cert_path, key_path));
    }
    (ca_path, leafs)
}

struct Node {
    cluster: Arc<ClusterEngine>,
    rbac: Arc<EmbeddedRbacEngine>,
    identity: Arc<EmbeddedIdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    clock: Arc<FakeClock>,
}

impl Node {
    fn id(&self) -> u64 {
        self.cluster.raft_metrics().map_or(0, |m| m.id)
    }
}

struct ThreeNodeCluster {
    nodes: Vec<Node>,
    handles: Vec<tokio::task::JoinHandle<()>>,
    leader_id: u64,
    _tempdir: TempDir,
}

struct LeaderOnly {
    engines: Vec<Arc<ClusterEngine>>,
    handles: Vec<tokio::task::JoinHandle<()>>,
    leader_id: u64,
    leader_idx: usize,
    leader: Node,
    clocks: NodeClocks,
    tempdir: TempDir,
}

type NodeClocks = [Arc<FakeClock>; 3];

fn one_clock_for_all(clock: &Arc<FakeClock>) -> NodeClocks {
    [(); 3].map(|()| Arc::clone(clock))
}

type AppStack = (
    Arc<EmbeddedRbacEngine>,
    Arc<EmbeddedIdentityEngine>,
    Arc<dyn AuditEngine>,
);

type StorageWrap = dyn Fn(u64, Arc<dyn StorageEngine>) -> Arc<dyn StorageEngine> + Send + Sync;

fn app_stack_over_wrapped(
    cluster: &Arc<ClusterEngine>,
    clock: &Arc<FakeClock>,
    wrap: &StorageWrap,
) -> AppStack {
    let storage: Arc<dyn StorageEngine> = Arc::new(ClusterStorageAdapter::new(Arc::clone(cluster)));
    let storage = wrap(cluster.node_id().unwrap_or(0), storage);
    app_stack_over_storage(cluster, &storage, clock)
}

fn app_stack_over_storage(
    cluster: &Arc<ClusterEngine>,
    storage: &Arc<dyn StorageEngine>,
    clock: &Arc<FakeClock>,
) -> AppStack {
    let storage = Arc::clone(storage);
    let clock_dyn = Arc::clone(clock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock_dyn),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock_dyn),
    ));
    cluster.set_audit_chain_writer(&(Arc::clone(&audit) as Arc<dyn AuditChainWriter>));
    let audit = audit as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&storage),
            clock_dyn,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac) as Arc<dyn RbacEngine>,
            Arc::clone(&audit),
        )
        .unwrap(),
    );
    cluster.set_replicated_write_observer(
        &(Arc::clone(&identity) as Arc<dyn hearth::cluster::ReplicatedWriteObserver>),
    );
    (rbac, identity, audit)
}

impl ThreeNodeCluster {
    async fn build(clock: &Arc<FakeClock>) -> Self {
        Self::build_with(clock, &|_, storage| storage).await
    }

    async fn build_with(clock: &Arc<FakeClock>, wrap: &StorageWrap) -> Self {
        Self::build_inner(one_clock_for_all(clock), wrap, None).await
    }

    async fn build_seeded(clock: &Arc<FakeClock>, seed: &Path) -> Self {
        Self::build_inner(one_clock_for_all(clock), &|_, storage| storage, Some(seed)).await
    }

    async fn build_with_a_clock_per_node(start: Timestamp) -> Self {
        let clocks = [(); 3].map(|()| Arc::new(FakeClock::new(start)));
        Self::build_inner(clocks, &|_, storage| storage, None).await
    }

    async fn build_inner(clocks: NodeClocks, wrap: &StorageWrap, seed: Option<&Path>) -> Self {
        LeaderOnly::start(clocks, wrap, seed)
            .await
            .attach_followers(wrap)
    }

    fn leader(&self) -> &Node {
        self.nodes
            .iter()
            .find(|n| n.id() == self.leader_id)
            .unwrap()
    }

    fn followers(&self) -> Vec<&Node> {
        self.nodes
            .iter()
            .filter(|n| n.id() != self.leader_id)
            .collect()
    }

    async fn converge(&self) {
        let engines: Vec<Arc<ClusterEngine>> =
            self.nodes.iter().map(|n| Arc::clone(&n.cluster)).collect();
        wait_converged(&engines, Duration::from_secs(20)).await;
    }

    fn shutdown(self) {
        for h in self.handles {
            h.abort();
        }
    }
}

impl LeaderOnly {
    async fn start(clocks: NodeClocks, wrap: &StorageWrap, seed: Option<&Path>) -> Self {
        let tempdir = tempfile::tempdir().unwrap();
        let (ca_path, leaf_certs) = generate_cluster_certs(tempdir.path(), 3);
        let ports = [(); 3].map(|()| free_port());

        hearth_test_support::cluster_threads::end_before_this_test();
        let mut engines = Vec::with_capacity(3);
        let mut handles = Vec::with_capacity(3);
        let mut configs = Vec::with_capacity(3);

        for i in 0..3 {
            let node_id = (i + 1) as u64;
            let data_dir = tempdir.path().join(format!("node-{node_id}-data"));
            std::fs::create_dir_all(&data_dir).unwrap();
            if let Some(seed) = seed {
                copy_dir(seed, &data_dir);
            }
            let mut storage_cfg = StorageConfig::dev(data_dir);
            storage_cfg.clock = Arc::clone(&clocks[i]) as Arc<dyn Clock>;
            let storage = Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).unwrap());
            let (cert_path, key_path) = leaf_certs[i].clone();
            let cluster_cfg = ClusterConfig {
                node_id,
                peer_address: format!("127.0.0.1:{}", ports[i]),
                peers: vec![],
                tls_cert_path: cert_path,
                tls_key_path: key_path,
                tls_ca_cert_path: ca_path.clone(),
                read_lag_threshold_ms: Some(30_000),
                write_timeout_ms: None,
                experimental_opt_in: true,
                join_existing: false,
            };
            let engine = Arc::new(
                ClusterEngine::build_clustered(storage, &cluster_cfg, &storage_cfg)
                    .await
                    .unwrap(),
            );
            let serve_engine = Arc::clone(&engine);
            let serve_cfg = cluster_cfg.clone();
            handles.push(tokio::spawn(async move {
                let _ = serve(&serve_cfg, serve_engine).await;
            }));
            engines.push(engine);
            configs.push(cluster_cfg);
        }

        for cfg in &configs {
            listening(&cfg.peer_address).await;
        }

        let mut members = BTreeMap::new();
        for cfg in &configs {
            members.insert(
                cfg.node_id,
                HearthNode {
                    addr: cfg.peer_address.clone(),
                },
            );
        }
        engines[0].initialize_cluster(members).await.unwrap();

        let leader_id = wait_for_leader(&engines, Duration::from_secs(20)).await;
        wait_ready(&engines, Duration::from_secs(20)).await;

        let leader_idx = engines
            .iter()
            .position(|e| e.raft_metrics().map(|m| m.id) == Some(leader_id))
            .unwrap();
        let (leader_rbac, leader_identity, leader_audit) =
            app_stack_over_wrapped(&engines[leader_idx], &clocks[leader_idx], wrap);

        wait_converged(&engines, Duration::from_secs(20)).await;

        let leader = Node {
            cluster: Arc::clone(&engines[leader_idx]),
            rbac: leader_rbac,
            identity: leader_identity,
            audit: leader_audit,
            clock: Arc::clone(&clocks[leader_idx]),
        };
        Self {
            engines,
            handles,
            leader_id,
            leader_idx,
            leader,
            clocks,
            tempdir,
        }
    }

    fn leader(&self) -> &Node {
        &self.leader
    }

    async fn converge(&self) {
        wait_converged(&self.engines, Duration::from_secs(20)).await;
    }

    fn attach_followers(self, wrap: &StorageWrap) -> ThreeNodeCluster {
        let Self {
            engines,
            handles,
            leader_id,
            leader_idx,
            leader,
            clocks,
            tempdir,
        } = self;
        let mut leader = Some(leader);
        let mut nodes = Vec::with_capacity(3);
        for (idx, engine) in engines.iter().enumerate() {
            if idx == leader_idx {
                nodes.push(leader.take().unwrap());
            } else {
                let (rbac, identity, audit) = app_stack_over_wrapped(engine, &clocks[idx], wrap);
                nodes.push(Node {
                    cluster: Arc::clone(engine),
                    rbac,
                    identity,
                    audit,
                    clock: Arc::clone(&clocks[idx]),
                });
            }
        }

        ThreeNodeCluster {
            nodes,
            handles,
            leader_id,
            _tempdir: tempdir,
        }
    }
}

async fn listening(addr: &str) {
    poll::eventually(Duration::from_secs(10), async || {
        tokio::net::TcpStream::connect(addr).await.map(drop)
    })
    .await;
}

async fn wait_for_leader(engines: &[Arc<ClusterEngine>], timeout: Duration) -> u64 {
    poll::eventually(timeout, async || {
        for engine in engines {
            let Some(metrics) = engine.raft_metrics() else {
                continue;
            };
            let Some(leader) = metrics.current_leader else {
                continue;
            };
            let self_view = engines
                .iter()
                .find_map(|e| e.raft_metrics().filter(|m| m.id == leader));
            if let Some(m) = self_view {
                if m.current_leader == Some(leader) {
                    return Ok(leader);
                }
            }
        }
        Err(format!(
            "no leader elected; leaders seen: {:?}",
            engines
                .iter()
                .filter_map(|e| e.raft_metrics())
                .map(|m| (m.id, m.current_leader))
                .collect::<Vec<_>>()
        ))
    })
    .await
}

fn applied(engine: &ClusterEngine) -> u64 {
    engine
        .raft_metrics()
        .and_then(|m| m.last_applied.map(|l| l.index))
        .unwrap_or(0)
}

fn last_log(engine: &ClusterEngine) -> u64 {
    engine
        .raft_metrics()
        .and_then(|m| m.last_log_index)
        .unwrap_or(0)
}

async fn wait_converged(engines: &[Arc<ClusterEngine>], timeout: Duration) {
    poll::eventually(timeout, async || {
        let target = engines.iter().map(|e| last_log(e)).max().unwrap_or(0);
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

async fn wait_ready(engines: &[Arc<ClusterEngine>], timeout: Duration) {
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

fn perm(s: &str) -> Permission {
    Permission::new(s).unwrap()
}

fn make_role(node: &Node, realm: &RealmId, name: &str, permission: &str) -> RoleId {
    node.rbac
        .create_role(
            realm,
            &CreateRoleRequest {
                name: name.to_string(),
                description: None,
                permissions: vec![perm(permission)],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .unwrap()
        .id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_control_asserted_on_the_leader_binds_on_both_followers() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;

    let seeded = seed_realm_user_and_token(&cluster, &clock, "three-node-controls").await;

    for node in cluster.followers() {
        node.identity
            .validate_token(&seeded.realm_id, &seeded.access_token)
            .unwrap_or_else(|e| panic!("node {} rejected a valid token: {e:?}", node.id()));
    }

    assert_session_revocation_binds(&cluster, &clock, &seeded).await;
    assert_realm_suspension_binds(&cluster, &clock, &seeded).await;

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn revoking_a_sessionless_token_on_the_leader_is_prompt_and_binds_on_both_followers() {
    use hearth::identity::{
        ClientCredentialsRequest, ClientTrustLevel, GeneratedClientSecret, RegisterClientRequest,
        TokenRevocationRequest,
    };

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let leader = cluster.leader();

    let realm_id = leader
        .identity
        .create_realm(&CreateRealmRequest {
            name: "three-node-revjti".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap()
        .id()
        .clone();
    let secret = GeneratedClientSecret::generate();
    let client_id = leader
        .identity
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "M2M".to_string(),
                generated_client_secret: Some(secret.clone()),
                grant_types: vec!["client_credentials".to_string()],
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .unwrap()
        .client_id()
        .clone();
    let token = leader
        .identity
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client_id.clone(),
                client_secret: Some(secret.expose().to_string()),
                scope: None,
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .unwrap()
        .access_token()
        .to_string();
    cluster.converge().await;
    for node in cluster.followers() {
        node.identity
            .validate_token(&realm_id, &token)
            .unwrap_or_else(|e| panic!("node {} rejected a valid token: {e:?}", node.id()));
    }

    let started = Instant::now();
    let outcome = leader.identity.revoke_token(
        &realm_id,
        &TokenRevocationRequest {
            token: token.clone(),
            token_type_hint: Some("access_token".to_string()),
            revoking_client_id: Some(client_id),
        },
    );
    let elapsed = started.elapsed();
    assert!(
        outcome.is_ok(),
        "revoking on the leader failed after {elapsed:?}: {outcome:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "revoking a sessionless token on the leader took {elapsed:?}; the replicated-write \
         observer must not write to storage from inside the state machine's apply"
    );

    cluster.converge().await;
    for node in cluster.followers() {
        eventual_rejection(node, &realm_id, &token).await;
    }

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_operator_token_minted_on_the_leader_validates_and_revokes_on_both_followers() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let leader = cluster.leader();
    let sys = RealmId::new(uuid::Uuid::nil());

    leader.rbac.seed_realm(&sys).unwrap();
    let operator = leader
        .identity
        .create_admin_user(&CreateUserRequest {
            email: "ops@cluster.test".to_string(),
            display_name: "Operator".to_string(),
            ..Default::default()
        })
        .unwrap();
    let role = leader
        .rbac
        .get_role_by_name(&sys, "realm.admin")
        .unwrap()
        .expect("realm.admin seeded");
    leader
        .rbac
        .assign_role(
            &sys,
            &AssignRoleRequest {
                subject: Subject::User(operator.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();

    let token = leader
        .identity
        .issue_operator_token(
            operator.id(),
            Duration::from_secs(15 * 60),
            &hearth::identity::OperatorTokenIssuer::Console {
                console_session_id: SessionId::new(uuid::Uuid::new_v4()),
            },
        )
        .expect("the leader mints the token");
    cluster.converge().await;

    for node in cluster.followers() {
        let claims = node
            .identity
            .validate_token(&sys, token.access_token())
            .unwrap_or_else(|e| {
                panic!(
                    "node {} rejects an operator token minted on the leader: {e:?} — its \
                     session did not replicate",
                    node.id()
                )
            });
        assert!(claims.permissions.iter().any(|p| p == "hearth.admin"));
    }

    leader
        .identity
        .revoke_session(&sys, token.session_id())
        .unwrap();
    cluster.converge().await;
    clock.advance(1_000_000);
    for node in cluster.followers() {
        eventual_rejection(node, &sys, token.access_token()).await;
    }

    cluster.shutdown();
}

const RELOAD_DEADLINE: Duration = Duration::from_secs(10);

async fn eventual_rejection(
    node: &Node,
    realm_id: &RealmId,
    token: &str,
) -> hearth::identity::IdentityError {
    eventual_rejection_where(node, realm_id, token, |_| true).await
}

async fn eventual_rejection_where(
    node: &Node,
    realm_id: &RealmId,
    token: &str,
    wanted: impl Fn(&hearth::identity::IdentityError) -> bool,
) -> hearth::identity::IdentityError {
    poll::eventually(RELOAD_DEADLINE, async || {
        match node.identity.validate_token(realm_id, token) {
            Err(e) if wanted(&e) => Ok(e),
            Err(e) => Err(format!("node {} rejected the token with {e:?}", node.id())),
            Ok(_) => Err(format!("node {} still accepts the token", node.id())),
        }
    })
    .await
}

struct SeededRealm {
    realm_id: RealmId,
    user_id: UserId,
    session_id: SessionId,
    access_token: String,
}

async fn seed_realm_user_and_token(
    cluster: &ThreeNodeCluster,
    clock: &Arc<FakeClock>,
    realm_name: &str,
) -> SeededRealm {
    let seeded = seed_on_leader(cluster.leader(), clock, realm_name);
    cluster.converge().await;
    seeded
}

fn seed_on_leader(leader: &Node, clock: &Arc<FakeClock>, realm_name: &str) -> SeededRealm {
    let realm = leader
        .identity
        .create_realm(&CreateRealmRequest {
            name: realm_name.to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();
    let realm_id = realm.id().clone();
    let user = leader
        .identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("coherence@{realm_name}.test"),
                display_name: "Coherence".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                ..Default::default()
            },
        )
        .unwrap();
    let session = leader
        .identity
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .unwrap();
    let pair = leader
        .identity
        .issue_tokens(&realm_id, user.id(), session.id())
        .unwrap();
    let access_token = pair.access_token().to_string();
    clock.advance(1_000_000);
    SeededRealm {
        realm_id,
        user_id: user.id().clone(),
        session_id: session.id().clone(),
        access_token,
    }
}

async fn assert_session_revocation_binds(
    cluster: &ThreeNodeCluster,
    clock: &Arc<FakeClock>,
    seeded: &SeededRealm,
) {
    cluster
        .leader()
        .identity
        .revoke_session(&seeded.realm_id, &seeded.session_id)
        .unwrap();
    cluster.converge().await;
    clock.advance(1_000_000);

    for node in cluster.followers() {
        let err = eventual_rejection(node, &seeded.realm_id, &seeded.access_token).await;
        assert!(
            matches!(err, hearth::identity::IdentityError::InvalidToken),
            "node {} rejected for the wrong reason: {err:?}",
            node.id()
        );
    }
}

async fn assert_realm_suspension_binds(
    cluster: &ThreeNodeCluster,
    clock: &Arc<FakeClock>,
    seeded: &SeededRealm,
) {
    let leader = cluster.leader();
    let fresh_session = leader
        .identity
        .create_session(
            &seeded.realm_id,
            &seeded.user_id,
            &SessionContext::default(),
        )
        .unwrap();
    let fresh_token = leader
        .identity
        .issue_tokens(&seeded.realm_id, &seeded.user_id, fresh_session.id())
        .unwrap()
        .access_token()
        .to_string();
    clock.advance(1_000_000);
    cluster.converge().await;
    for node in cluster.followers() {
        node.identity
            .validate_token(&seeded.realm_id, &fresh_token)
            .unwrap();
    }

    leader
        .identity
        .update_realm(
            &seeded.realm_id,
            &UpdateRealmRequest {
                only_from_status: None,
                name: None,
                status: Some(RealmStatus::Suspended),
                config: None,
            },
        )
        .unwrap();
    cluster.converge().await;
    clock.advance(1_000_000);

    for node in cluster.followers() {
        let err = eventual_rejection_where(node, &seeded.realm_id, &fresh_token, |e| {
            matches!(e, hearth::identity::IdentityError::RealmSuspended)
        })
        .await;
        assert!(
            matches!(err, hearth::identity::IdentityError::RealmSuspended),
            "node {} did not reload realm_status_cache — rejected with {err:?}, \
             expected RealmSuspended",
            node.id()
        );
    }
}

async fn cold_cluster_nodes(
    tempdir: &TempDir,
    n: usize,
    read_lag_threshold_ms: u64,
) -> (
    Vec<Arc<ClusterEngine>>,
    Vec<tokio::task::JoinHandle<()>>,
    Vec<Arc<PeerFaults>>,
) {
    let (ca_path, leaf_certs) = generate_cluster_certs(tempdir.path(), n);
    let ports: Vec<u16> = (0..n).map(|_| free_port()).collect();
    let addrs: Vec<String> = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();

    hearth_test_support::cluster_threads::end_before_this_test();
    let mut engines: Vec<Arc<ClusterEngine>> = Vec::with_capacity(n);
    let mut handles = Vec::with_capacity(n);
    let mut faults = Vec::with_capacity(n);
    for i in 0..n {
        let node_id = (i + 1) as u64;
        let data_dir = tempdir.path().join(format!("node-{node_id}-data"));
        std::fs::create_dir_all(&data_dir).unwrap();
        let storage_cfg = StorageConfig::dev(data_dir);
        let inner = Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).unwrap());
        let peers: Vec<PeerConfig> = (0..n)
            .filter(|j| *j != i)
            .map(|j| PeerConfig {
                id: (j + 1) as u64,
                address: addrs[j].clone(),
            })
            .collect();
        let cluster_cfg = ClusterConfig {
            node_id,
            peer_address: addrs[i].clone(),
            peers,
            tls_cert_path: leaf_certs[i].0.clone(),
            tls_key_path: leaf_certs[i].1.clone(),
            tls_ca_cert_path: ca_path.clone(),
            read_lag_threshold_ms: Some(read_lag_threshold_ms),
            write_timeout_ms: None,
            experimental_opt_in: true,
            join_existing: false,
        };
        let node_faults = PeerFaults::new();
        let engine = Arc::new(
            ClusterEngine::build_clustered_with_peer_faults(
                inner,
                &cluster_cfg,
                &storage_cfg,
                Arc::clone(&node_faults),
            )
            .await
            .unwrap(),
        );
        let serve_engine = Arc::clone(&engine);
        let serve_cfg = cluster_cfg.clone();
        handles.push(tokio::spawn(async move {
            let _ = serve(&serve_cfg, serve_engine).await;
        }));
        engines.push(engine);
        faults.push(node_faults);
    }
    (engines, handles, faults)
}

async fn serve_start_sequence(
    node_id: usize,
    engine: &Arc<ClusterEngine>,
    clock: &Arc<FakeClock>,
) -> Result<String, String> {
    let _start_up_reads = engine.start_up_reads();
    let storage: Arc<dyn StorageEngine> = Arc::new(ClusterStorageAdapter::new(Arc::clone(engine)));
    EmbeddedIdentityEngine::await_cold_start_window(&storage, Duration::from_secs(25))
        .await
        .map_err(|e| format!("node {node_id}: cold-start window never opened: {e}"))?;
    let clock_dyn = Arc::clone(clock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock_dyn),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock_dyn),
    )) as Arc<dyn AuditEngine>;
    let identity = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock_dyn,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn RbacEngine>,
        audit,
    )
    .map_err(|e| {
        format!(
            "node {node_id}: identity engine construction failed: {e} \
             (accepts writes: {}, not ready: {:?})",
            engine.accepts_writes(),
            engine.not_ready_reason()
        )
    })?;
    Ok(identity.signing_key().key_id().to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_cold_three_node_cluster_starts_every_node_without_a_manual_bootstrap() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tempdir = tempfile::tempdir().unwrap();
    let (engines, handles, _faults) = cold_cluster_nodes(&tempdir, 3, 30_000).await;

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let mut starts = Vec::with_capacity(3);
    for (i, engine) in engines.iter().enumerate() {
        let engine = Arc::clone(engine);
        let clock = Arc::clone(&clock);
        starts.push(tokio::spawn(async move {
            serve_start_sequence(i + 1, &engine, &clock).await
        }));
    }

    let mut key_ids = Vec::with_capacity(3);
    for start in starts {
        match start.await.expect("start-up task panicked") {
            Ok(kid) => key_ids.push(kid),
            Err(e) => {
                for h in handles {
                    h.abort();
                }
                panic!(
                    "a cold cluster node could not complete `serve`'s start-up sequence \
                     without a manual bootstrap: {e}"
                );
            }
        }
    }

    assert_eq!(
        key_ids
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        1,
        "the three nodes disagree on the global signing key: {key_ids:?}"
    );

    for h in handles {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn the_start_up_sequence_completes_on_a_leader_whose_read_gate_is_closed() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tempdir = tempfile::tempdir().unwrap();
    let threshold = hearth::config::ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS;
    let (engines, handles, faults) = cold_cluster_nodes(&tempdir, 3, threshold).await;
    wait_for_leader(&engines, Duration::from_secs(20)).await;
    wait_ready(&engines, Duration::from_secs(20)).await;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));

    let mut starts = Vec::with_capacity(3);
    for (i, engine) in engines.iter().enumerate() {
        let engine = Arc::clone(engine);
        let clock = Arc::clone(&clock);
        starts.push(tokio::spawn(async move {
            serve_start_sequence(i + 1, &engine, &clock).await
        }));
    }
    let mut key_ids = Vec::with_capacity(3);
    for start in starts {
        key_ids.push(
            start
                .await
                .expect("start-up task panicked")
                .unwrap_or_else(|e| panic!("cold start-up failed: {e}")),
        );
    }

    let leader_id = wait_for_leader(&engines, Duration::from_secs(20)).await;
    let leader = &engines[usize::try_from(leader_id).unwrap() - 1];
    for other in (1..=3u64).filter(|id| *id != leader_id) {
        faults[usize::try_from(leader_id).unwrap() - 1].isolate(other);
        faults[usize::try_from(other).unwrap() - 1].isolate(leader_id);
    }
    poll::eventually(Duration::from_secs(20), async || {
        match leader.not_ready_reason() {
            Some("no_quorum") => Ok(()),
            other => Err(format!(
                "the cut-off leader never reported no_quorum: {other:?}"
            )),
        }
    })
    .await;
    assert!(
        leader.accepts_writes(),
        "openraft 0.9 keeps a cut-off leader leader"
    );
    let probe = ClusterStorageAdapter::new(Arc::clone(leader));
    let refused = probe
        .get(&RealmId::new(uuid::Uuid::nil()), b"probe")
        .expect_err("the cut-off leader's read gate is closed");
    assert!(
        refused.to_string().contains("not in contact"),
        "the gate refuses for want of contact: {refused}"
    );

    let restarted = serve_start_sequence(usize::try_from(leader_id).unwrap(), leader, &clock)
        .await
        .unwrap_or_else(|e| panic!("start-up failed on a node out of contact: {e}"));
    assert_eq!(
        restarted, key_ids[0],
        "the restart read another signing key"
    );

    for h in handles {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_rbac_grant_revoked_on_the_leader_stops_resolving_on_both_followers() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;

    let leader = cluster.leader();
    let realm = leader
        .identity
        .create_realm(&CreateRealmRequest {
            name: "three-node-rbac".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();
    let realm_id = realm.id().clone();
    let user_id = UserId::generate();

    let role = make_role(leader, &realm_id, "auditor", "docs.view");
    let assignment = leader
        .rbac
        .assign_role(
            &realm_id,
            &AssignRoleRequest {
                subject: Subject::User(user_id.clone()),
                role_id: role.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    cluster.converge().await;

    for node in cluster.followers() {
        let resolved = node
            .rbac
            .resolve_permissions(&user_id, &realm_id, None, None)
            .unwrap();
        assert!(
            resolved.permissions.contains(&perm("docs.view")),
            "node {} did not see the grant before revocation",
            node.id()
        );
    }

    leader
        .rbac
        .unassign_role(&realm_id, &assignment.id)
        .unwrap();
    cluster.converge().await;

    for node in cluster.followers() {
        let resolved = node
            .rbac
            .resolve_permissions(&user_id, &realm_id, None, None)
            .unwrap();
        assert!(
            !resolved.permissions.contains(&perm("docs.view")),
            "node {} still resolves a permission the leader revoked — the RBAC \
             resolution cache is never invalidated by replication",
            node.id()
        );
    }

    cluster.shutdown();
}

async fn list_users(node: &Node, clock: &Arc<FakeClock>, realm: &RealmId, token: &str) -> u16 {
    use tower::ServiceExt as _;
    let state = hearth::protocol::http::AppState::new(
        Arc::clone(&node.identity) as Arc<dyn IdentityEngine>,
        Arc::clone(&node.rbac) as Arc<dyn RbacEngine>,
        Arc::clone(&node.audit),
        Arc::clone(clock) as Arc<dyn Clock>,
    );
    let request = axum::http::Request::builder()
        .uri("/admin/users")
        .header("x-realm-id", realm.as_uuid().to_string())
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    hearth::protocol::http::router(Arc::new(state))
        .oneshot(request)
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_admin_role_removed_on_the_leader_ends_admin_access_on_every_node() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let leader = cluster.leader();
    let realm = leader
        .identity
        .create_realm(&CreateRealmRequest {
            name: "three-node-admin".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap()
        .id()
        .clone();
    let user = leader
        .identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "admin@cluster.test".to_string(),
                display_name: "Admin".to_string(),
                ..Default::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    leader.rbac.seed_realm(&realm).unwrap();
    let role_id = leader
        .rbac
        .get_role_by_name(&realm, "realm.admin")
        .unwrap()
        .expect("realm.admin seeded")
        .id;
    let assignment = leader
        .rbac
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    let session = leader
        .identity
        .create_session(&realm, &user, &SessionContext::default())
        .unwrap();
    let tokens = leader
        .identity
        .issue_tokens(&realm, &user, session.id())
        .unwrap();
    cluster.converge().await;
    for node in &cluster.nodes {
        let status = list_users(node, &clock, &realm, tokens.access_token()).await;
        assert_eq!(status, 200, "node {}", node.id());
    }

    leader.rbac.unassign_role(&realm, &assignment.id).unwrap();
    cluster.converge().await;

    for node in &cluster.nodes {
        let status = list_users(node, &clock, &realm, tokens.access_token()).await;
        assert_eq!(status, 403, "node {}", node.id());
    }

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_persists_and_clears_its_own_rate_limit_tracker_rows() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;

    let leader = cluster.leader();
    let realm = leader
        .identity
        .create_realm(&CreateRealmRequest {
            name: "lockout-clear".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();
    let realm_id = realm.id().clone();
    let user = leader
        .identity
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "lockout@clear.test".to_string(),
                display_name: "Lockout".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                ..Default::default()
            },
        )
        .unwrap();
    let good = CleartextPassword::new(b"correct-horse-battery-staple".to_vec());
    leader
        .identity
        .set_password(&realm_id, user.id(), &good)
        .unwrap();
    cluster.converge().await;

    let tracker_key = format!("rl:user:{}", user.id().as_uuid()).into_bytes();

    let follower = cluster.followers()[0];
    let follower_id = follower.id();

    let bad = CleartextPassword::new(b"wrong-horse-battery-staple".to_vec());
    for _ in 0..2 {
        let _ = follower
            .identity
            .verify_password(&realm_id, user.id(), &bad);
    }
    let persisted = follower.cluster.get(&realm_id, &tracker_key).await.unwrap();
    assert!(
        persisted.is_some(),
        "node {follower_id} counted two failed verifications but persisted nothing: the \
         rehydration row is proposed through Raft and a follower is answered NotLeader, \
         so the durable half of the rate limiter does not exist off the leader (26.49)"
    );

    assert!(
        follower
            .identity
            .verify_password(&realm_id, user.id(), &good)
            .unwrap(),
        "the correct password did not verify on the follower"
    );
    assert_eq!(
        follower.cluster.get(&realm_id, &tracker_key).await.unwrap(),
        None,
        "the durable lockout row on node {follower_id} survived a successful verification \
         — a restart of that node would rehydrate a lockout for a user who has already \
         authenticated (26.49)"
    );

    cluster.shutdown();
}

struct IncrementFault {
    inner: Arc<dyn StorageEngine>,
    probe: Arc<IncrementProbe>,
}

#[derive(Default)]
struct IncrementProbe {
    fail: std::sync::atomic::AtomicBool,
    made: std::sync::atomic::AtomicU64,
}

impl StorageEngine for IncrementFault {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn accepts_writes(&self) -> bool {
        self.inner.accepts_writes()
    }
    fn put_node_local(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<(), StorageError> {
        self.inner.put_node_local(r, k, v)
    }
    fn delete_node_local(&self, r: &RealmId, k: &[u8]) -> Result<(), StorageError> {
        self.inner.delete_node_local(r, k)
    }
    fn get(&self, r: &RealmId, k: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(r, k)
    }
    fn put(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<(), StorageError> {
        self.inner.put(r, k, v)
    }
    fn delete(&self, r: &RealmId, k: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(r, k)
    }
    fn scan(&self, r: &RealmId, a: &[u8], b: &[u8]) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(r, a, b)
    }
    fn put_batch(&self, r: &RealmId, e: &[(Vec<u8>, Vec<u8>)]) -> Result<(), StorageError> {
        self.inner.put_batch(r, e)
    }
    fn write_batch(
        &self,
        r: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(r, puts, deletes)
    }
    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, StorageError> {
        self.inner.read_snapshot()
    }
    fn put_if_absent(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<bool, StorageError> {
        self.inner.put_if_absent(r, k, v)
    }
    fn increment_u64(&self, r: &RealmId, k: &[u8]) -> Result<u64, StorageError> {
        if self.probe.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected: the control-epoch bump was lost",
            )));
        }
        let next = self.inner.increment_u64(r, k)?;
        self.probe
            .made
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(next)
    }
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
    fn flush_memtable(&self) -> Result<(), StorageError> {
        self.inner.flush_memtable()
    }
}

fn owed_gauge() -> i64 {
    hearth::metrics::metrics().control_epoch_bumps_owed.get()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_control_whose_bump_failed_binds_on_every_follower() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let probes: Arc<std::sync::Mutex<BTreeMap<u64, Arc<IncrementProbe>>>> = Arc::default();
    let registry = Arc::clone(&probes);
    let wrap = move |id: u64, storage: Arc<dyn StorageEngine>| -> Arc<dyn StorageEngine> {
        let probe = Arc::new(IncrementProbe::default());
        registry.lock().unwrap().insert(id, Arc::clone(&probe));
        Arc::new(IncrementFault {
            inner: storage,
            probe,
        })
    };

    let partial = LeaderOnly::start(one_clock_for_all(&clock), &wrap, None).await;
    let old_leader_id = partial.leader_id;
    let probe = Arc::clone(&probes.lock().unwrap()[&old_leader_id]);
    poll::eventually(RELOAD_DEADLINE, async || {
        if probe.made.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
            Ok(())
        } else {
            Err("precondition: the leader made its election bump")
        }
    })
    .await;
    let seeded = seed_on_leader(partial.leader(), &clock, "owed-bump-leader-change");
    partial.converge().await;
    let bumps_before_followers = probe.made.load(std::sync::atomic::Ordering::SeqCst);
    let cluster = partial.attach_followers(&wrap);
    for node in &cluster.nodes {
        node.identity
            .validate_token(&seeded.realm_id, &seeded.access_token)
            .unwrap_or_else(|e| panic!("node {} rejected a valid token: {e:?}", node.id()));
    }

    let fail = &probe.fail;
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    cluster
        .leader()
        .identity
        .update_realm(
            &seeded.realm_id,
            &UpdateRealmRequest {
                only_from_status: None,
                name: None,
                status: Some(RealmStatus::Suspended),
                config: None,
            },
        )
        .unwrap();
    cluster.converge().await;
    assert!(owed_gauge() >= 1, "precondition: the lost bump is owed");
    assert_eq!(
        probe.made.load(std::sync::atomic::Ordering::SeqCst),
        bumps_before_followers,
        "precondition: no control epoch bump since the followers were built"
    );
    clock.advance(1_000_000);

    for node in cluster.followers() {
        eventual_rejection_where(node, &seeded.realm_id, &seeded.access_token, |e| {
            matches!(e, IdentityError::RealmSuspended)
        })
        .await;
    }
    assert_eq!(
        probe.made.load(std::sync::atomic::Ordering::SeqCst),
        bumps_before_followers,
        "the followers learned it from the row, not from a bump"
    );

    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    poll::eventually(RELOAD_DEADLINE, async || match owed_gauge() {
        0 => Ok(()),
        owed => Err(format!("the leader still owes bumps: {owed}")),
    })
    .await;

    cluster.shutdown();
}

async fn assert_only_the_change_takes_the_mark(
    nodes: &[(&dyn AuditEngine, &dyn IdentityEngine)],
    converge: impl AsyncFn(),
) {
    let realm = nodes[0].1.create_realm(&CreateRealmRequest {
        name: "repeats".to_string(),
        config: None,
    });
    let realm = realm.expect("a realm").id().clone();
    converge().await;
    let app = hearth::identity::RegisterClientRequest {
        client_name: "Created once".to_string(),
        redirect_uris: vec![SINGLE_USE_REDIRECT.to_string()],
        id_token_signed_response_alg: Some("RS256".to_string()),
        ..Default::default()
    };
    let first_event_of_a_realm = hearth::audit::CreateAuditEvent {
        realm_id: RealmId::generate(),
        actor: "operator".to_string(),
        action: hearth::audit::AuditAction::PasswordCompromisedRejected,
        resource_type: "user".to_string(),
        resource_id: "somebody".to_string(),
        metadata: None,
    };

    for (attempt, (audit, identity)) in nodes.iter().enumerate() {
        let mark = Some(b"req:done:one-app".to_vec());
        let created = WriteTrace::over_repeatable_request(mark, async {
            audit
                .append(&first_event_of_a_realm)
                .expect("an audit event");
            identity
                .get_or_create_saml_signing_key(&realm, "repeats")
                .expect("the SAML key");
            identity.register_client(&realm, &app)
        })
        .await;
        converge().await;
        match created {
            Ok(_) => assert_eq!(attempt, 0, "the repeat made a second app"),
            Err(e) => assert!(
                attempt > 0 && format!("{e:?}").contains("RequestRepeated"),
                "attempt {attempt}: {e:?}"
            ),
        }
        let apps = identity.list_clients(&realm, &PageRequest::default());
        assert_eq!(apps.expect("apps").items.len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn only_the_change_itself_takes_the_mark_of_a_repeatable_request() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let nodes: Vec<(&dyn AuditEngine, &dyn IdentityEngine)> = cluster
        .nodes
        .iter()
        .map(|node| (node.audit.as_ref(), node.identity.as_ref() as _))
        .collect();
    assert_only_the_change_takes_the_mark(&nodes, async || cluster.converge().await).await;
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_change_itself_takes_the_mark_on_a_server_with_one_node() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()));
    let alone = Arc::new(ClusterEngine::single_node(Arc::new(store.expect("store"))));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (_rbac, identity, audit) = app_stack_over_wrapped(&alone, &clock, &|_, storage| storage);
    let node: (&dyn AuditEngine, &dyn IdentityEngine) = (audit.as_ref(), identity.as_ref());
    assert_only_the_change_takes_the_mark(&[node, node], async || ()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_kind_of_control_asserted_on_the_leader_binds_on_both_followers() {
    type Assert = fn(&dyn IdentityEngine, &RealmId);
    type Wanted = fn(&IdentityError) -> bool;
    const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
    let kinds: [(&str, Assert, Wanted); 3] = [
        (
            "shorter-sessions",
            |engine, realm| {
                let config = RealmConfig {
                    absolute_timeout_secs: Some(1),
                    ..RealmConfig::default()
                };
                let change = UpdateRealmRequest {
                    config: Some(config),
                    ..Default::default()
                };
                engine.update_realm(realm, &change).unwrap();
            },
            |e| matches!(e, IdentityError::InvalidToken),
        ),
        (
            "blocked-proof-key",
            |engine, realm| engine.block_dpop_jkt(realm, JKT).unwrap(),
            |e| matches!(e, IdentityError::DPopJktBlocked),
        ),
        (
            "replaced-signing-key",
            |engine, realm| engine.rotate_realm_signing_key(realm, 0).unwrap(),
            |e| matches!(e, IdentityError::InvalidToken),
        ),
    ];

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let start = Timestamp::from_micros(1_700_000_000_000_000);
    let clock = Arc::new(FakeClock::new(start));
    let cluster = ThreeNodeCluster::build(&clock).await;
    for (kind, assert_control, wanted) in kinds {
        let seeded = seed_realm_user_and_token(&cluster, &clock, kind).await;
        let leader = cluster.leader().identity.as_ref();
        let token = if kind == "blocked-proof-key" {
            let client = register_machine_client(leader, &seeded.realm_id);
            let request = ClientCredentialsRequest {
                client_id: client,
                client_secret: Some(MACHINE_SECRET.to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: Some(JKT.to_string()),
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            };
            let issued = leader.client_credentials_token(&seeded.realm_id, &request);
            issued.unwrap().access_token().to_string()
        } else {
            seeded.access_token.clone()
        };
        cluster.converge().await;
        for node in cluster.followers() {
            node.identity
                .validate_token(&seeded.realm_id, &token)
                .unwrap_or_else(|e| panic!("{kind}: node {} refused: {e:?}", node.id()));
        }

        assert_control(leader, &seeded.realm_id);
        cluster.converge().await;
        clock.advance(2_000_000);
        for node in cluster.followers() {
            eventual_rejection_where(node, &seeded.realm_id, &token, wanted).await;
        }
    }
    cluster.shutdown();
}

const MACHINE_SECRET: &str = "machine-secret-42!";

fn register_machine_client(engine: &dyn IdentityEngine, realm: &RealmId) -> hearth::core::ClientId {
    let request = hearth::identity::RegisterClientRequest {
        client_name: "Machine".to_string(),
        client_secret: Some(MACHINE_SECRET.to_string()),
        grant_types: vec!["client_credentials".to_string()],
        require_consent: false,
        ..Default::default()
    };
    let client = engine.register_client(realm, &request).unwrap();
    client.client_id().clone()
}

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

fn seed_by_offline_restore(clock: &Arc<FakeClock>, root: &Path) -> (PathBuf, RealmId, UserId) {
    const MASTER_KEY: &str = "0b5e55ed0b5e55ed0b5e55ed0b5e55ed0b5e55ed0b5e55ed0b5e55ed0b5e55ed";
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let source = root.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let (realm_id, user_id) = {
        let storage: Arc<dyn StorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(source.clone())).unwrap());
        let clock_dyn = Arc::clone(clock) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock_dyn),
        )) as Arc<dyn AuditEngine>;
        let identity = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            clock_dyn,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit,
        )
        .unwrap();
        let realm = identity
            .create_realm(&CreateRealmRequest {
                name: "rebuilt".to_string(),
                config: Some(RealmConfig::default()),
            })
            .unwrap();
        let user = identity
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "survivor@rebuilt.test".to_string(),
                    display_name: "Survivor".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    ..Default::default()
                },
            )
            .unwrap();
        identity
            .create_admin_user(&CreateUserRequest {
                email: "operator@rebuilt.test".to_string(),
                display_name: "Operator".to_string(),
                ..Default::default()
            })
            .unwrap();
        (realm.id().clone(), user.id().clone())
    };
    let source_copy = root.join("source-copy");
    copy_dir(&source, &source_copy);

    let hearth = |args: &[&std::ffi::OsStr]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(args)
            .env_remove("HEARTH_KEK")
            .env("HEARTH_MASTER_KEY", MASTER_KEY)
            .env("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "hearth {args:?} failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let os = std::ffi::OsStr::new;
    let archive = root.join("pre-upgrade.hearth-backup");
    hearth(&[
        os("backup"),
        os("create"),
        os("--data-dir"),
        source_copy.as_os_str(),
        os("--output"),
        archive.as_os_str(),
    ]);
    let seed = root.join("restored");
    std::fs::create_dir(&seed).unwrap();
    hearth(&[
        os("backup"),
        os("restore"),
        os("--input"),
        archive.as_os_str(),
        os("--data-dir"),
        seed.as_os_str(),
        os("--allow-unsigned"),
    ]);
    assert!(
        !seed.join("raft.db").exists(),
        "a restore into an empty directory must leave no raft.db for the copies to carry"
    );

    (seed, realm_id, user_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_cluster_seeded_from_one_offline_restored_directory_serves_it_on_every_node() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let seed_root = tempfile::tempdir().unwrap();
    let (seed, realm_id, user_id) = seed_by_offline_restore(&clock, seed_root.path());

    let cluster = ThreeNodeCluster::build_seeded(&clock, &seed).await;

    let config = hearth::config::Config {
        realms: Some(std::collections::HashMap::from([(
            "rebuilt".to_string(),
            hearth::config::RealmYamlConfig::default(),
        )])),
        ..hearth::config::Config::default()
    };
    let leader = cluster.leader();
    hearth::config::reconcile::reconcile_realms(
        leader.identity.as_ref(),
        leader.rbac.as_ref(),
        &config,
    )
    .unwrap();
    clock.advance(1_000_000);
    cluster.converge().await;

    let system = RealmId::new(uuid::Uuid::nil());
    for node in &cluster.nodes {
        assert!(
            node.identity
                .get_user_by_email(&system, "operator@rebuilt.test")
                .unwrap()
                .is_some(),
            "node {} lost the restored operator-console account",
            node.id()
        );
    }
    for node in &cluster.nodes {
        let realm = node
            .identity
            .get_realm_by_name("rebuilt")
            .unwrap()
            .unwrap_or_else(|| panic!("node {} does not hold the restored realm", node.id()));
        assert_eq!(realm.id(), &realm_id, "node {}", node.id());
        assert!(
            node.identity
                .get_user(&realm_id, &user_id)
                .unwrap()
                .is_some(),
            "node {} lost the restored user",
            node.id()
        );
    }

    let leader = cluster.leader();
    let session = leader
        .identity
        .create_session(
            &realm_id,
            &user_id,
            &SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .unwrap();
    let token = leader
        .identity
        .issue_tokens(&realm_id, &user_id, session.id())
        .unwrap()
        .access_token()
        .to_string();
    clock.advance(1_000_000);
    cluster.converge().await;
    for node in cluster.followers() {
        node.identity
            .validate_token(&realm_id, &token)
            .unwrap_or_else(|e| {
                panic!(
                    "node {} rejected a token the leader signed with the restored realm's \
                     key: {e:?}",
                    node.id()
                )
            });
    }

    cluster.shutdown();
}

#[derive(Default)]
struct ReadGate {
    prefix: std::sync::Mutex<Option<Vec<u8>>>,
    state: std::sync::Mutex<(usize, bool)>,
    cv: std::sync::Condvar,
}

impl ReadGate {
    const PARK_LIMIT: Duration = Duration::from_secs(60);

    fn arm(&self, prefix: &[u8]) {
        *self.prefix.lock().unwrap() = Some(prefix.to_vec());
    }

    fn pass(&self, key: &[u8]) {
        let armed = self
            .prefix
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|p| key.starts_with(p));
        if !armed {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if state.1 {
            return;
        }
        state.0 += 1;
        self.cv.notify_all();
        let (_state, timeout) = self
            .cv
            .wait_timeout_while(state, Self::PARK_LIMIT, |s| !s.1)
            .unwrap();
        assert!(!timeout.timed_out(), "a parked read was never released");
    }

    fn wait_parked(&self, n: usize, timeout: Duration) -> bool {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .cv
            .wait_timeout_while(state, timeout, |s| s.0 < n)
            .unwrap();
        state.0 >= n
    }

    fn open(&self) {
        self.state.lock().unwrap().1 = true;
        self.cv.notify_all();
    }
}

struct GatedReads {
    inner: Arc<dyn StorageEngine>,
    gate: Arc<ReadGate>,
}

impl StorageEngine for GatedReads {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn accepts_writes(&self) -> bool {
        self.inner.accepts_writes()
    }
    fn put_node_local(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<(), StorageError> {
        self.inner.put_node_local(r, k, v)
    }
    fn delete_node_local(&self, r: &RealmId, k: &[u8]) -> Result<(), StorageError> {
        self.inner.delete_node_local(r, k)
    }
    fn get(&self, r: &RealmId, k: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let value = self.inner.get(r, k)?;
        self.gate.pass(k);
        Ok(value)
    }
    fn put(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<(), StorageError> {
        self.inner.put(r, k, v)
    }
    fn delete(&self, r: &RealmId, k: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(r, k)
    }
    fn scan(&self, r: &RealmId, a: &[u8], b: &[u8]) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(r, a, b)
    }
    fn put_batch(&self, r: &RealmId, e: &[(Vec<u8>, Vec<u8>)]) -> Result<(), StorageError> {
        self.inner.put_batch(r, e)
    }
    fn write_batch(
        &self,
        r: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(r, puts, deletes)
    }
    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, StorageError> {
        self.inner.read_snapshot()
    }
    fn put_if_absent(&self, r: &RealmId, k: &[u8], v: &[u8]) -> Result<bool, StorageError> {
        self.inner.put_if_absent(r, k, v)
    }
    fn increment_u64(&self, r: &RealmId, k: &[u8]) -> Result<u64, StorageError> {
        self.inner.increment_u64(r, k)
    }
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
    fn flush_memtable(&self) -> Result<(), StorageError> {
        self.inner.flush_memtable()
    }
}

type GateRegistry = Arc<std::sync::Mutex<BTreeMap<u64, Arc<ReadGate>>>>;

async fn gated_cluster(clock: &Arc<FakeClock>) -> (ThreeNodeCluster, GateRegistry) {
    let gates: GateRegistry = Arc::default();
    let registry = Arc::clone(&gates);
    let wrap = move |id: u64, storage: Arc<dyn StorageEngine>| -> Arc<dyn StorageEngine> {
        let gate = Arc::new(ReadGate::default());
        registry.lock().unwrap().insert(id, Arc::clone(&gate));
        Arc::new(GatedReads {
            inner: storage,
            gate,
        })
    };
    let cluster = ThreeNodeCluster::build_with(clock, &wrap).await;
    (cluster, gates)
}

type Redeem = Arc<dyn Fn(&EmbeddedIdentityEngine) -> bool + Send + Sync>;

async fn redemptions_across_a_leader_change(
    cluster: &ThreeNodeCluster,
    gates: &GateRegistry,
    key_prefix: &[u8],
    redeem: &Redeem,
) -> usize {
    let old_leader_id = cluster.leader_id;
    let mut parked = Vec::new();
    for node in cluster.followers() {
        let gate = Arc::clone(&gates.lock().unwrap()[&node.id()]);
        gate.arm(key_prefix);
        let identity = Arc::clone(&node.identity);
        let redeem = Arc::clone(redeem);
        let racer = tokio::task::spawn_blocking(move || redeem(&identity));
        let waiter = Arc::clone(&gate);
        let loaded =
            tokio::task::spawn_blocking(move || waiter.wait_parked(1, Duration::from_secs(20)))
                .await
                .unwrap();
        assert!(loaded, "node {} never loaded the artifact", node.id());
        parked.push((gate, racer));
    }

    let leader_won = redeem(&cluster.leader().identity);
    assert!(
        leader_won,
        "precondition: the leader must redeem a live artifact"
    );

    let new_leader_id = cluster
        .leader()
        .cluster
        .transfer_leadership()
        .await
        .expect("step down");
    assert_ne!(new_leader_id, old_leader_id);

    let mut wins = usize::from(leader_won);
    for (gate, racer) in parked {
        gate.open();
        wins += usize::from(racer.await.unwrap());
    }
    wins
}

const SINGLE_USE_REDIRECT: &str = "https://app.example.com/cb";
const SINGLE_USE_VERIFIER: &str = "g4-single-use-verifier-0123456789abcdefghijk";

fn single_use_challenge() -> String {
    use base64::Engine as _;
    let digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, SINGLE_USE_VERIFIER.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
}

fn register_client(
    node: &Node,
    realm: &RealmId,
    name: &str,
    grant_types: &[&str],
) -> hearth::core::ClientId {
    node.identity
        .register_client(
            realm,
            &hearth::identity::RegisterClientRequest {
                client_name: name.to_string(),
                redirect_uris: vec![SINGLE_USE_REDIRECT.to_string()],
                grant_types: grant_types.iter().map(|g| (*g).to_string()).collect(),
                require_consent: false,
                ..Default::default()
            },
        )
        .unwrap()
        .client_id()
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_par_request_uri_is_consumed_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "par-single-use").await;
    let leader = cluster.leader();
    let client = register_client(
        leader,
        &seeded.realm_id,
        "par-racer",
        &["authorization_code"],
    );
    let pushed = leader
        .identity
        .push_authorization_request(
            &seeded.realm_id,
            &hearth::identity::PushedAuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client,
                redirect_uri: SINGLE_USE_REDIRECT.to_string(),
                scope: "openid".to_string(),
                state: "st".to_string(),
                resource: None,
                response_type: "code".to_string(),
                code_challenge: Some(single_use_challenge()),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                request: None,
                response_mode: None,
                prompt: None,
                max_age: None,
                id_token_hint: None,
                login_hint: None,
            },
        )
        .unwrap();
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let request_uri = pushed.request_uri.clone();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity.consume_par(&realm, &request_uri).is_ok()
    });
    let wins = redemptions_across_a_leader_change(&cluster, &gates, b"oauth:par:", &redeem).await;
    assert_eq!(wins, 1, "one request_uri was consumed {wins} times");

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_authorization_code_is_redeemed_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "code-single-use").await;
    let leader = cluster.leader();
    let client = register_client(
        leader,
        &seeded.realm_id,
        "code-racer",
        &["authorization_code"],
    );
    let code = leader
        .identity
        .authorize(
            &seeded.realm_id,
            &hearth::identity::AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.clone(),
                redirect_uri: SINGLE_USE_REDIRECT.to_string(),
                scope: "openid".to_string(),
                state: "st".to_string(),
                response_type: "code".to_string(),
                user_id: seeded.user_id.clone(),
                code_challenge: Some(single_use_challenge()),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .unwrap()
        .code()
        .to_string();
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity
            .exchange_authorization_code(
                &realm,
                &hearth::identity::TokenExchangeRequest {
                    client_id: client.clone(),
                    code: code.clone(),
                    redirect_uri: SINGLE_USE_REDIRECT.to_string(),
                    code_verifier: Some(SINGLE_USE_VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .is_ok()
    });
    let wins = redemptions_across_a_leader_change(&cluster, &gates, b"oauth:code:", &redeem).await;
    assert_eq!(wins, 1, "one authorization code was redeemed {wins} times");

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_device_code_is_redeemed_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "device-single-use").await;
    let leader = cluster.leader();
    let client = register_client(
        leader,
        &seeded.realm_id,
        "device-racer",
        &["urn:ietf:params:oauth:grant-type:device_code"],
    );
    let issued = leader
        .identity
        .device_authorize(
            &seeded.realm_id,
            &hearth::identity::DeviceAuthorizationRequest {
                client_id: client.clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .unwrap();
    leader
        .identity
        .approve_device(&seeded.realm_id, &issued.user_code, &seeded.user_id)
        .unwrap();
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let device_code = issued.device_code.clone();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity
            .poll_device_token(&realm, &device_code, &client, None, None)
            .is_ok()
    });
    let wins =
        redemptions_across_a_leader_change(&cluster, &gates, b"oauth:device:", &redeem).await;
    assert_eq!(wins, 1, "one device code was redeemed {wins} times");

    cluster.shutdown();
}

fn seeded_email(realm_name: &str) -> String {
    format!("coherence@{realm_name}.test")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_magic_link_is_redeemed_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "magic-single-use").await;
    let link = cluster
        .leader()
        .identity
        .request_magic_link(&seeded.realm_id, &seeded_email("magic-single-use"))
        .unwrap();
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let token = link.token().to_string();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity.validate_magic_link(&realm, &token).is_ok()
    });
    let wins = redemptions_across_a_leader_change(&cluster, &gates, b"magic:link:", &redeem).await;
    assert_eq!(wins, 1, "one magic link was redeemed {wins} times");

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_password_reset_link_is_redeemed_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "reset-single-use").await;
    let token = cluster
        .leader()
        .identity
        .request_password_reset(&seeded.realm_id, &seeded_email("reset-single-use"))
        .unwrap()
        .expect("a reset link for a known address");
    clock.advance(1_000_000);
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        let password =
            hearth::identity::CleartextPassword::from_string("Correct-Horse-Battery-9".to_string());
        identity
            .reset_password_with_token(&realm, &token, &password)
            .is_ok()
    });
    let wins = redemptions_across_a_leader_change(&cluster, &gates, b"rst:wm:", &redeem).await;
    assert_eq!(wins, 1, "one password-reset link was redeemed {wins} times");

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_email_verification_link_is_redeemed_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "verify-single-use").await;
    let token = cluster
        .leader()
        .identity
        .issue_email_verification_token(&seeded.realm_id, &seeded.user_id)
        .unwrap();
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity.verify_email_token(&realm, &token).is_ok()
    });
    let wins =
        redemptions_across_a_leader_change(&cluster, &gates, b"email:verify:", &redeem).await;
    assert_eq!(
        wins, 1,
        "one email-verification link was redeemed {wins} times"
    );

    cluster.shutdown();
}

fn issue_refresh_token(
    node: &Node,
    seeded: &SeededRealm,
    client: &hearth::core::ClientId,
) -> String {
    let code = node
        .identity
        .authorize(
            &seeded.realm_id,
            &hearth::identity::AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.clone(),
                redirect_uri: SINGLE_USE_REDIRECT.to_string(),
                scope: "openid offline_access".to_string(),
                state: "st".to_string(),
                response_type: "code".to_string(),
                user_id: seeded.user_id.clone(),
                code_challenge: Some(single_use_challenge()),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .unwrap()
        .code()
        .to_string();
    node.identity
        .exchange_authorization_code(
            &seeded.realm_id,
            &hearth::identity::TokenExchangeRequest {
                client_id: client.clone(),
                code,
                redirect_uri: SINGLE_USE_REDIRECT.to_string(),
                code_verifier: Some(SINGLE_USE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .unwrap()
        .refresh_token()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_refresh_token_rotates_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "refresh-single-use").await;
    let leader = cluster.leader();
    let client = register_client(
        leader,
        &seeded.realm_id,
        "refresh-racer",
        &["authorization_code", "refresh_token"],
    );
    leader
        .identity
        .grant_consent(
            &seeded.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: seeded.user_id.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string(), "offline_access".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .unwrap();
    let refresh_token = issue_refresh_token(leader, &seeded, &client);
    assert!(!refresh_token.is_empty(), "precondition: a refresh token");
    clock.advance(1_000_000);
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let redeem: Redeem = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity
            .refresh_tokens(
                &realm,
                &refresh_token,
                None,
                Some(&hearth::identity::RefreshBindContext {
                    authenticated_client_id: Some(client.clone()),
                    dpop_jti: None,
                }),
            )
            .is_ok()
    });
    let wins =
        redemptions_across_a_leader_change(&cluster, &gates, b"oauth:family:", &redeem).await;
    assert_eq!(wins, 1, "one refresh token was rotated {wins} times");

    cluster.shutdown();
}

type Racer<T> = Arc<dyn Fn(&EmbeddedIdentityEngine) -> T + Send + Sync>;

async fn raced_against_the_leader_across_a_leader_change<T: Send + 'static>(
    cluster: &ThreeNodeCluster,
    gates: &GateRegistry,
    key_prefix: &[u8],
    racer: &Racer<T>,
    on_leader: impl FnOnce(&EmbeddedIdentityEngine),
) -> (u64, Vec<T>) {
    let old_leader_id = cluster.leader_id;
    let mut parked = Vec::new();
    for node in cluster.followers() {
        let gate = Arc::clone(&gates.lock().unwrap()[&node.id()]);
        gate.arm(key_prefix);
        let identity = Arc::clone(&node.identity);
        let racer = Arc::clone(racer);
        let task = tokio::task::spawn_blocking(move || racer(&identity));
        let waiter = Arc::clone(&gate);
        let loaded =
            tokio::task::spawn_blocking(move || waiter.wait_parked(1, Duration::from_secs(20)))
                .await
                .unwrap();
        assert!(loaded, "node {} never read the raced key", node.id());
        parked.push((gate, task));
    }

    on_leader(&cluster.leader().identity);

    let new_leader_id = cluster
        .leader()
        .cluster
        .transfer_leadership()
        .await
        .expect("step down");
    assert_ne!(new_leader_id, old_leader_id);

    let mut outcomes = Vec::new();
    for (gate, task) in parked {
        gate.open();
        outcomes.push(task.await.unwrap());
    }
    (new_leader_id, outcomes)
}

fn node_by_id(cluster: &ThreeNodeCluster, id: u64) -> &Node {
    cluster.nodes.iter().find(|n| n.id() == id).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_consent_revocation_is_not_undone_by_a_rotation_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "consent-unrevoke").await;
    let leader = cluster.leader();
    let client = register_client(
        leader,
        &seeded.realm_id,
        "consent-racer",
        &["authorization_code", "refresh_token"],
    );
    leader
        .identity
        .grant_consent(
            &seeded.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: seeded.user_id.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string(), "offline_access".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .unwrap();
    let refresh_token = issue_refresh_token(leader, &seeded, &client);
    clock.advance(1_000_000);
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let bound_client = client.clone();
    let rotate: Racer<Option<String>> = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity
            .refresh_tokens(
                &realm,
                &refresh_token,
                None,
                Some(&hearth::identity::RefreshBindContext {
                    authenticated_client_id: Some(bound_client.clone()),
                    dpop_jti: None,
                }),
            )
            .ok()
            .map(|pair| pair.refresh_token().to_string())
    });
    let (new_leader_id, rotated) = raced_against_the_leader_across_a_leader_change(
        &cluster,
        &gates,
        b"oauth:family:",
        &rotate,
        |identity| {
            identity
                .revoke_consent(
                    &seeded.realm_id,
                    &seeded.user_id,
                    &client,
                    &hearth::audit::Actor::User(seeded.user_id.clone()),
                )
                .unwrap();
        },
    )
    .await;
    cluster.converge().await;

    let new_leader = node_by_id(&cluster, new_leader_id);
    for minted in rotated.iter().flatten() {
        let still_live = new_leader
            .identity
            .refresh_tokens(
                &seeded.realm_id,
                minted,
                None,
                Some(&hearth::identity::RefreshBindContext {
                    authenticated_client_id: Some(client.clone()),
                    dpop_jti: None,
                }),
            )
            .is_ok();
        assert!(
            !still_live,
            "a rotation that read the family before the consent revocation \
             wrote it back live: its refresh token still rotates"
        );
    }
    let minted = rotated.iter().flatten().count();
    assert_eq!(
        minted, 0,
        "a rotation that read the family before the consent revocation minted \
         {minted} pair(s) after it"
    );

    cluster.shutdown();
}

fn pending_invitation(
    node: &Node,
    seeded: &SeededRealm,
    slug: &str,
) -> (
    hearth::core::OrganizationId,
    String,
    hearth::core::InvitationId,
    String,
) {
    use hearth::identity::{CreateInvitationRequest, CreateOrganizationRequest, OrganizationRole};
    let org = node
        .identity
        .create_organization(
            &seeded.realm_id,
            &CreateOrganizationRequest {
                name: slug.to_string(),
                slug: slug.to_string(),
                description: None,
                config: None,
                ..Default::default()
            },
        )
        .unwrap();
    node.identity
        .add_member(
            &seeded.realm_id,
            org.id(),
            &seeded.user_id,
            OrganizationRole::Owner,
        )
        .unwrap();
    let invitee = format!("invitee@{slug}.test");
    let (invitation, token) = node
        .identity
        .create_invitation(
            &seeded.realm_id,
            &CreateInvitationRequest {
                org_id: org.id().clone(),
                email: invitee.clone(),
                role: OrganizationRole::Member,
                invited_by: seeded.user_id.clone(),
            },
        )
        .unwrap();
    (org.id().clone(), invitee, invitation.id().clone(), token)
}

fn is_member(
    node: &Node,
    realm: &RealmId,
    org: &hearth::core::OrganizationId,
    email: &str,
) -> bool {
    node.identity
        .get_user_by_email(realm, email)
        .unwrap()
        .is_some_and(|u| {
            node.identity
                .get_membership(realm, org, u.id())
                .unwrap()
                .is_some()
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_revoked_invitation_is_not_accepted_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "inv-revoke").await;
    let (org, invitee, invitation_id, token) =
        pending_invitation(cluster.leader(), &seeded, "inv-revoke");
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let accept: Racer<bool> = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity
            .accept_invitation(&realm, &token, &hearth_test_support::common::new_member())
            .is_ok()
    });
    let (new_leader_id, accepted) = raced_against_the_leader_across_a_leader_change(
        &cluster,
        &gates,
        b"orgi:id:",
        &accept,
        |identity| {
            identity
                .revoke_invitation(&seeded.realm_id, &invitation_id)
                .unwrap();
        },
    )
    .await;
    cluster.converge().await;

    let admitted = accepted.iter().filter(|a| **a).count();
    assert_eq!(
        admitted, 0,
        "an acceptance that read the invitation before its revocation admitted \
         the invitee {admitted} time(s)"
    );
    assert!(
        !is_member(
            node_by_id(&cluster, new_leader_id),
            &seeded.realm_id,
            &org,
            &invitee
        ),
        "the revoked invitation's invitee is a member"
    );

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_invitation_is_accepted_once_across_a_leader_change() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let (cluster, gates) = gated_cluster(&clock).await;
    let seeded = seed_realm_user_and_token(&cluster, &clock, "inv-once").await;
    let (org, invitee, _, token) = pending_invitation(cluster.leader(), &seeded, "inv-once");
    cluster.converge().await;

    let realm = seeded.realm_id.clone();
    let racer_token = token.clone();
    let accept: Racer<bool> = Arc::new(move |identity: &EmbeddedIdentityEngine| {
        identity
            .accept_invitation(
                &realm,
                &racer_token,
                &hearth_test_support::common::new_member(),
            )
            .is_ok()
    });
    let (new_leader_id, accepted) = raced_against_the_leader_across_a_leader_change(
        &cluster,
        &gates,
        b"orgi:id:",
        &accept,
        |identity| {
            let membership = identity
                .accept_invitation(
                    &seeded.realm_id,
                    &token,
                    &hearth_test_support::common::new_member(),
                )
                .expect("precondition: the leader accepts a pending invitation");
            identity
                .remove_member(&seeded.realm_id, &org, membership.user_id())
                .unwrap();
        },
    )
    .await;
    cluster.converge().await;

    let readmitted = accepted.iter().filter(|a| **a).count();
    assert_eq!(
        readmitted, 0,
        "an acceptance that read the invitation before it was spent admitted \
         the invitee again {readmitted} time(s)"
    );
    assert!(
        !is_member(
            node_by_id(&cluster, new_leader_id),
            &seeded.realm_id,
            &org,
            &invitee
        ),
        "a removed member was re-admitted by a spent invitation"
    );

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_node_reaches_the_same_mfa_decision() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let leader = cluster.leader();

    let realm = leader
        .identity
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: "mfa-coherence".to_string(),
            config: Some(hearth::identity::RealmConfig {
                mfa_required: Some(false).into(),
                ..Default::default()
            }),
        })
        .unwrap();
    let org = leader
        .identity
        .create_organization(
            realm.id(),
            &hearth::identity::CreateOrganizationRequest {
                name: "Strict".to_string(),
                slug: "strict".to_string(),
                description: None,
                config: Some(hearth::identity::OrganizationConfig {
                    mfa_required: true.into(),
                    ..Default::default()
                }),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    let user = leader
        .identity
        .create_user(
            realm.id(),
            &hearth::identity::CreateUserRequest {
                email: "member@mfa-coherence.test".to_string(),
                display_name: "Member".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
    leader
        .identity
        .add_member(
            realm.id(),
            org.id(),
            user.id(),
            hearth::identity::OrganizationRole::Member,
        )
        .unwrap();
    clock.advance(1_000_000);
    cluster.converge().await;

    let decisions = |cluster: &ThreeNodeCluster| -> Vec<bool> {
        cluster
            .nodes
            .iter()
            .map(|node| {
                node.identity
                    .effective_mfa_requirement(realm.id(), user.id(), None)
                    .unwrap_or_else(|e| panic!("node {}: {e:?}", node.id()))
            })
            .collect()
    };
    assert_eq!(decisions(&cluster), vec![true; 3], "the org requires MFA");

    leader
        .identity
        .update_organization(
            realm.id(),
            org.id(),
            &hearth::identity::UpdateOrganizationRequest {
                config: Some(hearth::identity::OrganizationConfig::default()),
                ..Default::default()
            },
        )
        .unwrap();
    clock.advance(1_000_000);
    cluster.converge().await;
    assert_eq!(decisions(&cluster), vec![false; 3], "the org dropped it");

    cluster.shutdown();
}

fn change_agent(engine: &dyn IdentityEngine, realm: &RealmId, agent: &AgentId, round: u64) {
    let done = match round % 3 {
        0 => {
            let scopes = UpdateAgentLoginRequest {
                scopes: Some(vec!["openid".into()]),
                ..UpdateAgentLoginRequest::default()
            };
            engine
                .update_agent_login(realm, agent, &scopes, None)
                .map(drop)
        }
        1 => engine.issue_agent_secret(realm, agent, None).map(drop),
        _ => {
            let rename = UpdateAgentRequest {
                display_name: Some("Renamed".into()),
                ..UpdateAgentRequest::default()
            };
            engine.update_agent(realm, agent, &rename, None).map(drop)
        }
    };
    assert!(
        matches!(
            done,
            Ok(())
                | Err(IdentityError::AgentNotFound
                    | IdentityError::AgentRevoked
                    | IdentityError::ClientNotFound)
        ),
        "{done:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_on_one_node_never_undoes_a_cut_off_on_another() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let seeded = seed_on_leader(cluster.leader(), &clock, "agent-writes");
    let realm = seeded.realm_id.clone();
    let leader = Arc::clone(&cluster.leader().identity);
    let follower = Arc::clone(&cluster.followers()[0].identity);
    for round in 0..120_u64 {
        let made = leader
            .create_agent_with_login(
                &realm,
                &CreateAgentRequest {
                    display_name: format!("agent {round}"),
                    description: None,
                    owner: AgentOwner::User(seeded.user_id.clone()),
                    capabilities: vec![],
                    max_delegation_depth: 1,
                    endpoint_url: None,
                },
                &AgentLoginRequest::default(),
                None,
            )
            .unwrap();
        cluster.converge().await;
        let agent = made.agent.id().clone();
        let deletes = round % 2 == 0;

        let (node, on, id) = (Arc::clone(&follower), realm.clone(), agent.clone());
        let change = tokio::task::spawn_blocking(move || change_agent(&*node, &on, &id, round));
        let (node, on, id) = (Arc::clone(&leader), realm.clone(), agent.clone());
        let cut = tokio::task::spawn_blocking(move || {
            if deletes {
                node.delete_agent(&on, &id, None)
            } else {
                node.suspend_agent(&on, &id, None).map(drop)
            }
        });
        change.await.unwrap();
        cut.await.unwrap().unwrap();
        cluster.converge().await;

        let login = leader.get_client(&realm, made.login.client_id()).unwrap();
        if deletes {
            assert!(leader.get_agent(&realm, &agent).unwrap().is_none());
            assert!(login.is_none(), "round {round}: the login came back");
        } else {
            let status = login.map(|login| login.status());
            assert_eq!(status, Some(ApplicationStatus::Archived), "round {round}");
        }
        clock.advance(2_000_000);
        let secret = made.client_secret.as_ref().unwrap().expose().to_string();
        let answer = leader.client_credentials_token(
            &realm,
            &ClientCredentialsRequest {
                client_id: made.login.client_id().clone(),
                client_secret: Some(secret),
                scope: None,
                resource: None,
                dpop_jkt: None,
                client_assertion: None,
                client_assertion_type: None,
            },
        );
        assert!(
            matches!(
                answer,
                Err(IdentityError::InvalidClientSecret | IdentityError::InvalidClient)
            ),
            "round {round}"
        );
    }
    cluster.shutdown();
}

const SIGN_INS_FOR: Duration = Duration::from_secs(5);
const BROWSERS_PER_NODE: usize = 4;

#[derive(Default)]
struct SignIns {
    done: u64,
    refused: Vec<String>,
}

async fn sign_in_repeatedly(
    identity: Arc<EmbeddedIdentityEngine>,
    realm: RealmId,
    user: UserId,
    until: Instant,
) -> SignIns {
    tokio::task::spawn_blocking(move || {
        let password =
            CleartextPassword::from_string("quartz lantern 4717 meadow orbit".to_string());
        let mut seen = SignIns::default();
        while Instant::now() < until {
            let session = identity
                .verify_password(&realm, &user, &password)
                .and_then(|right| {
                    assert!(right, "the password is right");
                    identity.create_session(&realm, &user, &SessionContext::default())
                });
            match session {
                Ok(_) => seen.done += 1,
                Err(e) => seen.refused.push(e.to_string()),
            }
        }
        seen
    })
    .await
    .expect("sign-ins")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn sign_ins_on_every_node_at_once_write_one_audit_chain() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let cluster = ThreeNodeCluster::build(&clock).await;
    let leader = &cluster.leader().identity;
    let realm = leader
        .create_realm(&CreateRealmRequest {
            name: "busy".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap()
        .id()
        .clone();
    let mut users = Vec::new();
    for n in 0..BROWSERS_PER_NODE * cluster.nodes.len() {
        let user = leader
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: format!("user-{n}@example.com"),
                    display_name: format!("User {n}"),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .unwrap();
        let password =
            CleartextPassword::from_string("quartz lantern 4717 meadow orbit".to_string());
        leader.set_password(&realm, user.id(), &password).unwrap();
        users.push(user.id().clone());
    }
    cluster.converge().await;

    let until = Instant::now() + SIGN_INS_FOR;
    let running: Vec<Vec<_>> = cluster
        .nodes
        .iter()
        .zip(users.chunks(BROWSERS_PER_NODE))
        .map(|(node, users)| {
            users
                .iter()
                .map(|user| {
                    tokio::spawn(sign_in_repeatedly(
                        Arc::clone(&node.identity),
                        realm.clone(),
                        user.clone(),
                        until,
                    ))
                })
                .collect()
        })
        .collect();
    let mut per_node = Vec::new();
    for browsers in running {
        let mut node = SignIns::default();
        for browser in browsers {
            let seen = browser.await.expect("browser");
            node.done += seen.done;
            node.refused.extend(seen.refused);
        }
        per_node.push(node);
    }
    cluster.converge().await;

    let done: Vec<u64> = per_node.iter().map(|seen| seen.done).collect();
    let all: u64 = done.iter().sum();
    for (node, seen) in cluster.nodes.iter().zip(&per_node) {
        let id = node.id();
        assert_eq!(seen.refused, Vec::<String>::new(), "node {id}");
        assert!(
            seen.done * 10 >= all,
            "node {id} got on too slowly: {done:?} sign-ins"
        );
        let created = hearth::audit::AuditQuery {
            action: Some(hearth::audit::AuditAction::SessionCreated),
            ..hearth::audit::AuditQuery::for_realm(realm.clone())
        };
        let recorded = node.audit.query(&created).unwrap().len();
        assert_eq!(u64::try_from(recorded).unwrap(), all, "node {id}");
        let intact = node.audit.verify_integrity(&realm, None, None).unwrap();
        assert!(intact, "node {id}: the chain does not verify");
    }
    cluster.shutdown();
}

async fn cluster_with_a_clock_per_node() -> (ThreeNodeCluster, RealmId) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let start = Timestamp::from_micros(1_700_000_000_000_000);
    let cluster = ThreeNodeCluster::build_with_a_clock_per_node(start).await;
    let request = CreateRealmRequest {
        name: "clocks".to_string(),
        config: Some(RealmConfig::default()),
    };
    let created = cluster.leader().identity.create_realm(&request).unwrap();
    let realm = created.id().clone();
    poll::eventually(Duration::from_secs(20), async || {
        for node in &cluster.nodes {
            if !matches!(node.identity.get_realm(&realm), Ok(Some(_))) {
                return Err(format!("node {} does not hold the realm", node.id()));
            }
        }
        Ok(())
    })
    .await;
    (cluster, realm)
}

fn create_named_user(node: &Node, realm: &RealmId, name: &str) -> UserId {
    let request = CreateUserRequest {
        email: format!("{name}@clocks.test"),
        display_name: name.to_string(),
        ..Default::default()
    };
    let user = node.identity.create_user(realm, &request).unwrap();
    user.id().clone()
}

async fn created_at_on_every_node(
    cluster: &ThreeNodeCluster,
    realm: &RealmId,
    user: &UserId,
) -> Vec<Timestamp> {
    poll::eventually(Duration::from_secs(20), async || {
        cluster
            .nodes
            .iter()
            .map(|node| match node.identity.get_user(realm, user) {
                Ok(Some(held)) => Ok(held.created_at()),
                other => Err(format!("node {}: {other:?}", node.id())),
            })
            .collect::<Result<Vec<_>, _>>()
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_user_created_on_a_follower_with_a_fast_clock_has_its_time_on_every_node() {
    let (cluster, realm) = cluster_with_a_clock_per_node().await;
    let follower = cluster.followers()[0];
    follower.clock.advance(10_000_000);
    let handled_at = follower.clock.now();
    assert_ne!(cluster.leader().clock.now(), handled_at);

    let user = create_named_user(follower, &realm, "fast");

    assert_eq!(
        created_at_on_every_node(&cluster, &realm, &user).await,
        [handled_at; 3],
        "every node stores the time of the follower that handled the request"
    );
    let created = hearth::audit::AuditQuery {
        action: Some(hearth::audit::AuditAction::UserCreated),
        ..hearth::audit::AuditQuery::for_realm(realm)
    };
    let leader = cluster.leader();
    let recorded = leader.audit.query(&created).unwrap();
    let recorded_at: Vec<_> = recorded.iter().map(|event| event.timestamp).collect();
    assert_eq!(
        recorded_at,
        [leader.clock.now()],
        "the leader appends the audit event, so it has the time of the leader"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn records_created_on_nodes_with_skewed_clocks_keep_each_nodes_time() {
    let (cluster, realm) = cluster_with_a_clock_per_node().await;
    let (slow, fast) = (cluster.leader(), cluster.followers()[0]);
    fast.clock.advance(2_000_000);

    let first_at = fast.clock.now();
    let first = create_named_user(fast, &realm, "first");
    for node in &cluster.nodes {
        node.clock.advance(1_000_000);
    }
    let second_at = slow.clock.now();
    let second = create_named_user(slow, &realm, "second");

    assert!(second_at < first_at, "the slow node is 2 s behind");
    assert_eq!(
        created_at_on_every_node(&cluster, &realm, &first).await,
        [first_at; 3]
    );
    assert_eq!(
        created_at_on_every_node(&cluster, &realm, &second).await,
        [second_at; 3]
    );
    cluster.shutdown();
}

const DAY_MICROS: i64 = 86_400 * 1_000_000;

async fn turns_claims_and_counts(cluster: &ThreeNodeCluster, realm: &RealmId, round: u64) {
    let tasks: Vec<_> = cluster
        .nodes
        .iter()
        .map(|node| {
            let storage = ClusterStorageAdapter::new(Arc::clone(&node.cluster));
            let (realm, id) = (realm.clone(), node.id());
            tokio::task::spawn_blocking(move || {
                let mut claimed = 0;
                let mut counts = Vec::new();
                for n in 0..WRITES_PER_ROUND {
                    let value = format!("{round}-{n}").into_bytes();
                    let own = format!("clock-test:own:{id}").into_bytes();
                    storage.put(&realm, &own, &value).unwrap();
                    let read = storage.get_uncached(&realm, &own).unwrap();
                    assert_eq!(read, Some(value), "node {id} reads its own write");
                    let once = format!("clock-test:once:{round}:{n}").into_bytes();
                    claimed += u64::from(storage.put_if_absent(&realm, &once, b"1").unwrap());
                    let count = storage.increment_u64(&realm, b"clock-test:count");
                    counts.push(count.unwrap());
                }
                (claimed, counts)
            })
        })
        .collect();
    let mut claimed = 0;
    let mut counts = Vec::new();
    for task in tasks {
        let (claims, counted) = task.await.unwrap();
        assert!(counted.is_sorted(), "{counted:?}");
        claimed += claims;
        counts.extend(counted);
    }
    assert_eq!(claimed, WRITES_PER_ROUND, "each claim succeeds once");
    counts.sort_unstable();
    let in_a_round = 3 * WRITES_PER_ROUND;
    let first = round * in_a_round + 1;
    let expected: Vec<_> = (first..first + in_a_round).collect();
    assert_eq!(counts, expected, "each increment counts once");
}

const WRITES_PER_ROUND: u64 = 10;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn clocks_that_are_days_apart_break_no_write_or_read_promise() {
    let (cluster, realm) = cluster_with_a_clock_per_node().await;
    let engines: Vec<_> = cluster
        .nodes
        .iter()
        .map(|n| Arc::clone(&n.cluster))
        .collect();
    for (days, node) in (0..).zip(&cluster.nodes) {
        node.clock.advance(days * DAY_MICROS);
    }
    for round in 0..4 {
        turns_claims_and_counts(&cluster, &realm, round).await;
        let leader_id = wait_for_leader(&engines, Duration::from_secs(20)).await;
        let leader = node_by_id(&cluster, leader_id);
        let next = leader.cluster.transfer_leadership().await;
        assert_ne!(next.expect("step down"), leader_id);
        cluster.nodes[usize::try_from(round % 3).unwrap()]
            .clock
            .advance(5 * DAY_MICROS);
        wait_ready(&engines, Duration::from_secs(20)).await;
    }
    turns_claims_and_counts(&cluster, &realm, 4).await;
    wait_converged(&engines, Duration::from_secs(20)).await;
    let rows_on = |node: &Node| {
        let storage = ClusterStorageAdapter::new(Arc::clone(&node.cluster));
        storage
            .scan(&realm, b"clock-test:", b"clock-test;")
            .unwrap()
    };
    let rows = rows_on(&cluster.nodes[0]);
    let claims = rows.iter();
    let claims = claims.filter(|row| row.key.starts_with(b"clock-test:once:"));
    assert_eq!(claims.count(), 5 * 10);
    for node in &cluster.nodes[1..] {
        let same = rows_on(node) == rows;
        assert!(same, "node {} holds other rows", node.id());
    }
    cluster.shutdown();
}
