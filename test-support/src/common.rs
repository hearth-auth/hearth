pub mod routes;

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    hibp::{HibpError, HibpTransport},
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

struct NotPwnedStub;
impl HibpTransport for NotPwnedStub {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        Ok(String::new())
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum TestHarnessError {
    Storage(hearth::storage::StorageError),
    Io(std::io::Error),
}

impl fmt::Display for TestHarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(err) => write!(f, "storage initialization failed: {err}"),
            Self::Io(err) => write!(f, "server bind/start failed: {err}"),
        }
    }
}

impl std::error::Error for TestHarnessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(err) => Some(err),
            Self::Io(err) => Some(err),
        }
    }
}

impl From<hearth::storage::StorageError> for TestHarnessError {
    fn from(err: hearth::storage::StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<std::io::Error> for TestHarnessError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessMode {
    InProcess,
    Server,
}

pub struct TestHarness {
    mode: HarnessMode,
    engine: Arc<EmbeddedStorageEngine>,
    rbac_engine: Arc<EmbeddedRbacEngine>,
    identity_engine: Arc<EmbeddedIdentityEngine>,
    audit_engine: Arc<EmbeddedAuditEngine>,
    clock: Arc<dyn Clock>,
    base_url: Option<String>,
    _server_handle: Option<tokio::task::AbortHandle>,
    _temp_dir: tempfile::TempDir,
}

impl fmt::Debug for TestHarness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestHarness")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl TestHarness {
    pub async fn in_process() -> Result<Self, TestHarnessError> {
        Self::in_process_with_storage(|_| {}).await
    }

    pub async fn in_process_with_storage(
        configure: impl FnOnce(&mut StorageConfig),
    ) -> Result<Self, TestHarnessError> {
        Self::in_process_with(configure, |_| {}, Arc::new(SystemClock)).await
    }

    pub async fn in_process_with_clock(clock: Arc<dyn Clock>) -> Result<Self, TestHarnessError> {
        Self::in_process_with(|_| {}, |_| {}, clock).await
    }

    pub async fn in_process_with_identity(
        configure: impl FnOnce(&mut IdentityConfig),
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TestHarnessError> {
        Self::in_process_with(|_| {}, configure, clock).await
    }

    #[allow(clippy::unused_async)]
    async fn in_process_with(
        configure: impl FnOnce(&mut StorageConfig),
        configure_identity: impl FnOnce(&mut IdentityConfig),
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TestHarnessError> {
        let temp_dir = tempfile::tempdir().map_err(hearth::storage::StorageError::Io)?;
        let mut config = StorageConfig::dev(temp_dir.path().to_path_buf());
        config.clock = Arc::clone(&clock);
        configure(&mut config);
        let engine = Arc::new(EmbeddedStorageEngine::open(config)?);
        let rbac_engine = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let mut identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        configure_identity(&mut identity_config);
        let audit_engine = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_engine = EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
            Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
        )
        .expect("identity engine creation")
        .with_hibp_transport(Arc::new(NotPwnedStub));
        let identity_engine = Arc::new(identity_engine);

        Ok(Self {
            mode: HarnessMode::InProcess,
            engine,
            rbac_engine,
            identity_engine,
            audit_engine,
            clock,
            base_url: None,
            _server_handle: None,
            _temp_dir: temp_dir,
        })
    }

    #[allow(clippy::unused_async)]
    pub async fn in_process_with_kek(kek: [u8; 32]) -> Result<Self, TestHarnessError> {
        let temp_dir = tempfile::tempdir().map_err(hearth::storage::StorageError::Io)?;
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let mut config = StorageConfig::dev(temp_dir.path().to_path_buf());
        config.clock = Arc::clone(&clock);
        let engine = Arc::new(EmbeddedStorageEngine::open(config)?);
        let rbac_engine = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            key_encryption_key: Some(hearth::identity::key_encryption::StorageKek::new(kek)),
            ..IdentityConfig::default()
        };
        let audit_engine = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_engine = EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
            Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
        )
        .expect("identity engine creation")
        .with_hibp_transport(Arc::new(NotPwnedStub));
        let identity_engine = Arc::new(identity_engine);

        Ok(Self {
            mode: HarnessMode::InProcess,
            engine,
            rbac_engine,
            identity_engine,
            audit_engine,
            clock,
            base_url: None,
            _server_handle: None,
            _temp_dir: temp_dir,
        })
    }

    pub async fn server() -> Result<Self, TestHarnessError> {
        let temp_dir = tempfile::tempdir().map_err(hearth::storage::StorageError::Io)?;
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let mut config = StorageConfig::dev(temp_dir.path().to_path_buf());
        config.clock = Arc::clone(&clock);
        let engine = Arc::new(EmbeddedStorageEngine::open(config)?);
        let rbac_engine = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit_engine = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_engine = EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
            Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
        )
        .expect("identity engine creation")
        .with_hibp_transport(Arc::new(NotPwnedStub));
        let identity_engine = Arc::new(identity_engine);

        let app_state = Arc::new(
            hearth::protocol::http::AppState::new_dev(
                Arc::clone(&identity_engine) as Arc<dyn IdentityEngine>,
                Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
                Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
                Arc::clone(&clock),
            )
            .with_webhook(Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
                Arc::clone(&engine) as Arc<dyn StorageEngine>,
                Arc::clone(&clock),
            )))
            .with_agent_identity(true),
        );
        let router = hearth::protocol::http::router(app_state);

        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .ok();
        });

        Ok(Self {
            mode: HarnessMode::Server,
            engine,
            rbac_engine,
            identity_engine,
            audit_engine,
            clock,
            base_url: Some(base_url),
            _server_handle: Some(handle.abort_handle()),
            _temp_dir: temp_dir,
        })
    }

    pub async fn server_with_agent_auth() -> Result<Self, TestHarnessError> {
        Self::agent_server(true, 1_000, Arc::new(SystemClock)).await
    }

    pub async fn server_with_agent_auth_and_clock(
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TestHarnessError> {
        Self::agent_server(true, 1_000, clock).await
    }

    pub async fn server_with_agents_switched_off() -> Result<Self, TestHarnessError> {
        Self::agent_server(false, 1_000, Arc::new(SystemClock)).await
    }

    pub async fn server_with_agent_request_limit(
        requests_per_minute: u64,
    ) -> Result<Self, TestHarnessError> {
        Self::agent_server(true, requests_per_minute, Arc::new(SystemClock)).await
    }

    async fn agent_server(
        agents_enabled: bool,
        agent_requests_per_minute: u64,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TestHarnessError> {
        let temp_dir = tempfile::tempdir().map_err(hearth::storage::StorageError::Io)?;
        let mut config = StorageConfig::dev(temp_dir.path().to_path_buf());
        config.clock = Arc::clone(&clock);
        let engine = Arc::new(EmbeddedStorageEngine::open(config)?);
        let rbac_engine = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            agents_enabled,
            agent_requests_per_minute,
            ..IdentityConfig::default()
        };
        let audit_engine = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_engine = EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
            Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
        )
        .expect("identity engine creation")
        .with_hibp_transport(Arc::new(NotPwnedStub));
        let identity_engine = Arc::new(identity_engine);

        let app_state = Arc::new(
            hearth::protocol::http::AppState::new_dev(
                Arc::clone(&identity_engine) as Arc<dyn IdentityEngine>,
                Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
                Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
                Arc::clone(&clock),
            )
            .with_webhook(Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
                Arc::clone(&engine) as Arc<dyn StorageEngine>,
                Arc::clone(&clock),
            )))
            .with_agent_identity(agents_enabled)
            .with_agent_approval(agents_enabled)
            .with_agent_advanced(agents_enabled),
        );
        let router = hearth::protocol::http::router(app_state);

        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .ok();
        });

        Ok(Self {
            mode: HarnessMode::Server,
            engine,
            rbac_engine,
            identity_engine,
            audit_engine,
            clock,
            base_url: Some(base_url),
            _server_handle: Some(handle.abort_handle()),
            _temp_dir: temp_dir,
        })
    }

    pub async fn server_with_agent_approval() -> Result<Self, TestHarnessError> {
        let temp_dir = tempfile::tempdir().map_err(hearth::storage::StorageError::Io)?;
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let mut config = StorageConfig::dev(temp_dir.path().to_path_buf());
        config.clock = Arc::clone(&clock);
        let engine = Arc::new(EmbeddedStorageEngine::open(config)?);
        let rbac_engine = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit_engine = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
        ));
        let identity_engine = EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
            Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
        )
        .expect("identity engine creation")
        .with_hibp_transport(Arc::new(NotPwnedStub));
        let identity_engine = Arc::new(identity_engine);

        let app_state = Arc::new(
            hearth::protocol::http::AppState::new_dev(
                Arc::clone(&identity_engine) as Arc<dyn IdentityEngine>,
                Arc::clone(&rbac_engine) as Arc<dyn RbacEngine>,
                Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
                Arc::clone(&clock),
            )
            .with_webhook(Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
                Arc::clone(&engine) as Arc<dyn StorageEngine>,
                Arc::clone(&clock),
            )))
            .with_agent_identity(true)
            .with_agent_approval(true),
        );
        let router = hearth::protocol::http::router(app_state);

        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .ok();
        });

        Ok(Self {
            mode: HarnessMode::Server,
            engine,
            rbac_engine,
            identity_engine,
            audit_engine,
            clock,
            base_url: Some(base_url),
            _server_handle: Some(handle.abort_handle()),
            _temp_dir: temp_dir,
        })
    }

    pub fn mode(&self) -> HarnessMode {
        self.mode
    }

    pub fn storage(&self) -> &dyn StorageEngine {
        self.engine.as_ref()
    }

    pub fn storage_arc(&self) -> Arc<dyn StorageEngine> {
        self.engine.clone() as Arc<dyn StorageEngine>
    }

    pub fn rbac(&self) -> &dyn RbacEngine {
        self.rbac_engine.as_ref()
    }

    pub fn authz(&self) -> &dyn RbacEngine {
        self.rbac_engine.as_ref()
    }

    pub fn identity(&self) -> &dyn IdentityEngine {
        self.identity_engine.as_ref()
    }

    pub fn audit(&self) -> &dyn AuditEngine {
        self.audit_engine.as_ref()
    }

    pub fn identity_arc(&self) -> Arc<dyn IdentityEngine> {
        self.identity_engine.clone() as Arc<dyn IdentityEngine>
    }

    pub fn rbac_arc(&self) -> Arc<dyn RbacEngine> {
        self.rbac_engine.clone() as Arc<dyn RbacEngine>
    }

    pub fn authz_arc(&self) -> Arc<dyn RbacEngine> {
        self.rbac_arc()
    }

    pub fn audit_arc(&self) -> Arc<dyn AuditEngine> {
        self.audit_engine.clone() as Arc<dyn AuditEngine>
    }

    pub fn clock_arc(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    pub fn webhooks_arc(&self) -> Arc<dyn hearth::webhook::WebhookEngine> {
        Arc::new(hearth::webhook::EmbeddedWebhookEngine::new(
            self.engine.clone() as Arc<dyn StorageEngine>,
            Arc::clone(&self.clock),
        ))
    }

    pub fn declare_scopes(&self, realm: &hearth::core::RealmId, scopes: &[&str]) {
        declare_scopes(self.rbac(), realm, scopes);
    }

    pub fn create_realm(&self) -> hearth::core::RealmId {
        self.identity()
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create test realm")
            .id()
            .clone()
    }

    pub fn archive_realm(&self, realm_id: &hearth::core::RealmId) {
        self.identity()
            .update_realm(
                realm_id,
                &hearth::identity::UpdateRealmRequest {
                    status: Some(hearth::identity::RealmStatus::Archived),
                    ..Default::default()
                },
            )
            .expect("archive test realm");
    }

    pub fn base_url(&self) -> Option<&str> {
        self.base_url.as_deref()
    }
}

pub fn user_token_pair(
    identity: &dyn IdentityEngine,
    realm_id: &hearth::core::RealmId,
    user_id: &hearth::core::UserId,
) -> hearth::identity::TokenPair {
    let session = identity
        .create_session(
            realm_id,
            user_id,
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");
    identity
        .issue_tokens(realm_id, user_id, session.id())
        .expect("issue tokens")
}

pub fn declare_scopes(rbac: &dyn RbacEngine, realm: &hearth::core::RealmId, scopes: &[&str]) {
    let mut specs: Vec<hearth::rbac::ScopeSpec> = rbac
        .export_all_scopes(realm)
        .expect("export scopes")
        .into_iter()
        .map(|s| hearth::rbac::ScopeSpec {
            name: s.name,
            permissions: s
                .permissions
                .map(|list| list.iter().map(|p| p.as_str().to_string()).collect()),
        })
        .collect();
    for scope in scopes {
        if !specs.iter().any(|s| s.name == *scope) {
            specs.push(hearth::rbac::ScopeSpec {
                name: (*scope).to_string(),
                permissions: Some(Vec::new()),
            });
        }
    }
    rbac.reconcile_scopes(realm, &specs)
        .expect("declare scopes");
}

pub fn holds_since_an_older_version(
    rbac: &dyn RbacEngine,
    realm: &hearth::core::RealmId,
    request: &hearth::rbac::AssignRoleRequest,
) {
    let assignment = hearth::rbac::RoleAssignment {
        id: hearth::rbac::AssignmentId::generate(),
        realm_id: realm.clone(),
        subject: request.subject.clone(),
        role_id: request.role_id.clone(),
        scope: request.scope.clone(),
        assigned_at: hearth::core::Timestamp::from_micros(0),
        assigned_by: None,
    };
    rbac.import_assignment(realm, &assignment, false)
        .expect("an assignment that an older version stored");
}

pub fn holds_an_extra_role_since_an_older_version(
    rbac: &dyn RbacEngine,
    realm: &hearth::core::RealmId,
    org: &hearth::core::OrganizationId,
    user: &hearth::core::UserId,
    role: &str,
) {
    let role_id = rbac
        .get_role_by_name(realm, role)
        .expect("look the role up")
        .expect("the role exists")
        .id;
    let grant = hearth::rbac::OrganizationRoleGrant {
        org_id: org.clone(),
        user_id: user.clone(),
        role_name: role.to_owned(),
        role_id: Some(role_id),
    };
    let records = hearth::rbac::RbacImportRecords::OrganizationRoles(std::slice::from_ref(&grant));
    for stored in rbac.import_records(realm, records, false) {
        stored.expect("an extra role that an older version stored");
    }
}

pub fn issuing_app(
    identity: &dyn IdentityEngine,
    realm: &hearth::core::RealmId,
) -> hearth::core::ClientId {
    identity
        .register_client(
            realm,
            &hearth::identity::RegisterClientRequest {
                client_name: format!("issuing-app-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://issuing-app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                require_pkce: true,
                ..Default::default()
            },
        )
        .expect("register the issuing app")
        .client_id()
        .clone()
}

pub fn list_exchanger(
    identity: &dyn IdentityEngine,
    realm: &hearth::core::RealmId,
    subject_token: &str,
    exchanger: &hearth::core::ClientId,
) {
    let Ok(claims) = hearth::identity::tokens::decode_claims_unverified(subject_token) else {
        return;
    };
    let issued_to = claims
        .act
        .as_ref()
        .map(|act| act.sub.as_str())
        .or_else(|| claims.client_id())
        .and_then(|id| id.parse::<hearth::core::ClientId>().ok());
    let Some(app) = issued_to.and_then(|id| identity.get_client(realm, &id).expect("read app"))
    else {
        return;
    };
    if app.token_exchange_clients().contains(exchanger) {
        return;
    }
    let mut listed = app.token_exchange_clients().to_vec();
    listed.push(exchanger.clone());
    if app.is_agent() {
        identity
            .update_agent_login(
                realm,
                &hearth::core::AgentId::new(*app.client_id().as_uuid()),
                &hearth::identity::UpdateAgentLoginRequest {
                    token_exchange_clients: Some(listed),
                    ..Default::default()
                },
                None,
            )
            .expect("list the exchanger on the agent");
    } else {
        identity
            .update_client(
                realm,
                app.client_id(),
                &hearth::identity::UpdateClientRequest {
                    token_exchange_clients: Some(listed),
                    ..Default::default()
                },
            )
            .expect("list the exchanger");
    }
}

pub trait ListedExchange {
    fn listed_exchange(
        &self,
        realm: &hearth::core::RealmId,
        request: &hearth::identity::Rfc8693Request,
    ) -> Result<hearth::identity::Rfc8693Response, hearth::identity::IdentityError>;
}

impl ListedExchange for dyn IdentityEngine + '_ {
    fn listed_exchange(
        &self,
        realm: &hearth::core::RealmId,
        request: &hearth::identity::Rfc8693Request,
    ) -> Result<hearth::identity::Rfc8693Response, hearth::identity::IdentityError> {
        list_exchanger(self, realm, &request.subject_token, &request.client_id);
        self.rfc8693_token_exchange(realm, request)
    }
}

#[must_use]
pub fn new_member() -> hearth::identity::InvitationAcceptor {
    hearth::identity::InvitationAcceptor::NewMember(hearth::identity::NewMember {
        display_name: "New Member".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        password: Some(hearth::identity::CleartextPassword::from_string(
            "quartz lantern 4717 meadow orbit".to_string(),
        )),
    })
}
