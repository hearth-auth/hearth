use hearth_test_support::common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{AgentId, ClientId, Clock, RealmId, SystemClock, UserId};
use hearth::identity::{
    AgentOwner, AgentStatus, CreateAgentRequest, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, IdentityError,
    IssueAatRequest, RealmStatus, RegisterProtectedResourceRequest, RegisterSpiffeIdRequest,
    Rfc8693Request, SessionContext, TokenIssuanceContext, UpdateProtectedResourceRequest,
    UpdateRealmRequest,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine, StorageError,
};

struct PrefixDeleteFaultEngine {
    inner: Arc<EmbeddedStorageEngine>,
    armed: Arc<AtomicBool>,
    fail_prefix: &'static [u8],
}

impl PrefixDeleteFaultEngine {
    fn should_fail(&self, key: &[u8]) -> bool {
        self.armed.load(Ordering::Relaxed) && key.starts_with(self.fail_prefix)
    }
}

impl StorageEngine for PrefixDeleteFaultEngine {
    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        if self.should_fail(key) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected delete fault",
            )));
        }
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        if self.should_fail(start) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected scan fault",
            )));
        }
        self.inner.scan(realm_id, start, end)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct FaultFixture {
    identity: Arc<dyn IdentityEngine>,
    armed: Arc<AtomicBool>,
    _temp: tempfile::TempDir,
}

fn build_fault_fixture(fail_prefix: &'static [u8]) -> FaultFixture {
    let temp = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("open storage"),
    );
    let armed = Arc::new(AtomicBool::new(false));
    let storage: Arc<dyn StorageEngine> = Arc::new(PrefixDeleteFaultEngine {
        inner,
        armed: Arc::clone(&armed),
        fail_prefix,
    });
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage),
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac) as Arc<dyn RbacEngine>,
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    FaultFixture {
        identity: Arc::new(identity),
        armed,
        _temp: temp,
    }
}

fn make_realm(identity: &dyn IdentityEngine, tag: &str) -> RealmId {
    identity
        .create_realm(&CreateRealmRequest {
            name: format!("{tag}-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_user(identity: &dyn IdentityEngine, realm_id: &RealmId) -> UserId {
    identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("owner-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Agent Owner".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn make_agent(identity: &dyn IdentityEngine, realm_id: &RealmId, owner: &UserId) -> AgentId {
    identity
        .create_agent(
            realm_id,
            &CreateAgentRequest {
                display_name: "hardening-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent")
        .id()
        .clone()
}

fn archive_realm(identity: &dyn IdentityEngine, realm_id: &RealmId) {
    identity
        .update_realm(
            realm_id,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..Default::default()
            },
        )
        .expect("archive realm");
}

fn make_subject_token(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
    scope: &str,
) -> String {
    let session = identity
        .create_session(realm_id, user_id, &SessionContext::default())
        .expect("create session");
    let granted_scopes: BTreeSet<String> = scope.split_whitespace().map(String::from).collect();
    identity
        .issue_tokens_with_context(
            realm_id,
            user_id,
            session.id(),
            &TokenIssuanceContext {
                amr: Vec::new(),
                client_id: None,
                granted_scopes,
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string()
}

#[tokio::test]
async fn delete_agent_keeps_agent_addressable_when_owner_index_delete_fails() {
    let fx = build_fault_fixture(b"agt:owner:");
    let identity = fx.identity.as_ref();
    let realm = make_realm(identity, "cascade-order");
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);

    fx.armed.store(true, Ordering::Relaxed);

    let err = identity
        .delete_agent(&realm, &agent, None)
        .expect_err("a failed owner-index delete must not report success");
    assert!(
        matches!(
            err,
            IdentityError::Storage(_) | IdentityError::Internal { .. }
        ),
        "expected the storage failure to be propagated, got {err:?}"
    );

    fx.armed.store(false, Ordering::Relaxed);
    assert!(
        identity
            .get_agent(&realm, &agent)
            .expect("get after failed delete")
            .is_some(),
        "the primary record must survive a failed cascade so the delete stays retryable"
    );
}

#[tokio::test]
async fn delete_agent_propagates_rbac_purge_failure() {
    let fx = build_fault_fixture(b"rba:");
    let identity = fx.identity.as_ref();
    let realm = make_realm(identity, "cascade-rbac");
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);

    fx.armed.store(true, Ordering::Relaxed);

    let err = identity
        .delete_agent(&realm, &agent, None)
        .expect_err("a failed RBAC purge must not report success");
    assert!(
        matches!(
            err,
            IdentityError::Internal { .. } | IdentityError::Storage(_)
        ),
        "expected the rbac cascade failure to be propagated, got {err:?}"
    );

    fx.armed.store(false, Ordering::Relaxed);
    assert!(
        identity
            .get_agent(&realm, &agent)
            .expect("get after failed delete")
            .is_some(),
        "the agent must remain addressable after a failed RBAC purge"
    );
}

#[tokio::test]
async fn delete_agent_removes_the_spiffe_workload_mapping() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = make_realm(identity, "cascade-spiffe");
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);

    let spiffe_id = format!("spiffe://example.org/agent/{}", agent.as_uuid());
    identity
        .register_spiffe_mapping(
            &realm,
            &RegisterSpiffeIdRequest {
                agent_id: agent.clone(),
                spiffe_id: spiffe_id.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("register spiffe mapping");
    assert!(
        identity
            .lookup_agent_by_spiffe_id(&realm, &spiffe_id)
            .expect("lookup before delete")
            .is_some(),
        "precondition: the SPIFFE mapping resolves"
    );

    identity.delete_agent(&realm, &agent, None).expect("delete");

    assert!(
        identity
            .lookup_agent_by_spiffe_id(&realm, &spiffe_id)
            .expect("lookup after delete")
            .is_none(),
        "the SPIFFE mapping is a credential and must not outlive the agent"
    );
}

#[tokio::test]
async fn delete_agent_invalidates_outstanding_aats() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = make_realm(identity, "cascade-aat");
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);

    let aat = identity
        .issue_aat(
            &realm,
            &IssueAatRequest {
                agent_id: agent.clone(),
                tools: vec![],
                scope: vec!["mcp:tools:invoke".to_string()],
                aud: None,
                expires_in_secs: Some(3600),
            },
        )
        .expect("issue aat");
    identity
        .validate_aat(&realm, &aat.aat, None)
        .expect("precondition: the AAT validates while the agent lives");

    identity.delete_agent(&realm, &agent, None).expect("delete");

    let err = identity
        .validate_aat(&realm, &aat.aat, None)
        .expect_err("a deleted agent's outstanding AAT must stop validating");
    assert!(
        matches!(
            err,
            IdentityError::AgentNotFound | IdentityError::AgentRevoked
        ),
        "expected the AAT to be refused for a dead subject, got {err:?}"
    );
}

#[tokio::test]
async fn suspend_agent_is_frozen_on_an_archived_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = make_realm(identity, "freeze-suspend");
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);

    archive_realm(identity, &realm);

    let err = identity
        .suspend_agent(&realm, &agent, None)
        .expect_err("an archived realm must refuse agent mutations");
    assert!(
        matches!(err, IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
    assert_eq!(
        identity
            .get_agent(&realm, &agent)
            .expect("get")
            .expect("agent")
            .status(),
        AgentStatus::Active,
        "a refused suspension must not have mutated the record"
    );
}

#[tokio::test]
async fn reactivate_agent_is_frozen_on_an_archived_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = make_realm(identity, "freeze-reactivate");
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);

    identity
        .suspend_agent(&realm, &agent, None)
        .expect("suspend while the realm is active");
    archive_realm(identity, &realm);

    let err = identity
        .reactivate_agent(&realm, &agent, None)
        .expect_err("an archived realm must refuse agent mutations");
    assert!(
        matches!(err, IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
    assert_eq!(
        identity
            .get_agent(&realm, &agent)
            .expect("get")
            .expect("agent")
            .status(),
        AgentStatus::Suspended,
        "a refused reactivation must not have mutated the record"
    );
}

fn register_exchange_client_at(
    harness: &common::TestHarness,
    realm_id: &RealmId,
    uuid: uuid::Uuid,
) {
    let registered = harness
        .identity()
        .register_client(
            realm_id,
            &hearth::identity::RegisterClientRequest {
                client_name: format!("agent-client-{uuid}"),
                client_secret: Some("agent-client-secret!".to_string()),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client");
    let old_uuid = registered.client_id().as_uuid().to_string();
    let old_key = format!("oauth:client:{old_uuid}").into_bytes();
    let bytes = harness
        .storage()
        .get(realm_id, &old_key)
        .expect("read client")
        .expect("client record");
    let rewritten = String::from_utf8(bytes)
        .expect("client record is JSON")
        .replace(&old_uuid, &uuid.to_string());
    harness
        .storage()
        .put(
            realm_id,
            format!("oauth:client:{uuid}").as_bytes(),
            rewritten.as_bytes(),
        )
        .expect("write client under the agent's uuid");
    let stored = harness
        .identity()
        .get_client(realm_id, &ClientId::new(uuid))
        .expect("get client")
        .expect("client stored under the agent's uuid");
    assert_eq!(stored.client_id().as_uuid(), &uuid);
}

#[tokio::test]
async fn token_exchange_refuses_a_suspended_agent_actor() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = make_realm(identity, "exchange-suspended");
    harness.declare_scopes(&realm, &["mcp:tools:invoke"]);
    let owner = make_user(identity, &realm);
    let agent = make_agent(identity, &realm, &owner);
    let subject = make_user(identity, &realm);
    register_exchange_client_at(&harness, &realm, *agent.as_uuid());

    let make_req = || Rfc8693Request {
        client_id: ClientId::new(*agent.as_uuid()),
        subject_token: make_subject_token(identity, &realm, &subject, "mcp:tools:invoke"),
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    identity
        .rfc8693_token_exchange(&realm, &make_req())
        .expect("an active agent actor must be able to exchange");

    identity
        .suspend_agent(&realm, &agent, None)
        .expect("suspend agent");

    let err = identity
        .rfc8693_token_exchange(&realm, &make_req())
        .expect_err("a suspended agent must not perform token exchange");
    assert!(
        matches!(err, IdentityError::TokenExchangeRejected { .. }),
        "expected TokenExchangeRejected for a suspended actor, got {err:?}"
    );

    identity
        .reactivate_agent(&realm, &agent, None)
        .expect("reactivate agent");
    identity
        .rfc8693_token_exchange(&realm, &make_req())
        .expect("a reactivated agent must be able to exchange again");
}

#[tokio::test]
async fn protected_resource_scope_vocabulary_enforces_mcp_format() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = make_realm(identity, "mcp-scope-format");

    identity
        .register_protected_resource(
            &realm,
            &RegisterProtectedResourceRequest {
                resource_uri: "https://api.example.com".to_string(),
                display_name: "Plain API".to_string(),
                scopes: vec!["openid".to_string(), "profile".to_string()],
                required_claims: vec![],
                introspection_client_id: None,
            },
        )
        .expect("plain OAuth scopes must still register");

    for bad in [
        "mcp:tools",
        "mcp:tools:invoke:extra",
        "mcp::invoke",
        "mcp:tools:invoke me",
    ] {
        let err = identity
            .register_protected_resource(
                &realm,
                &RegisterProtectedResourceRequest {
                    resource_uri: format!("https://mcp-{}.example.com", uuid::Uuid::new_v4()),
                    display_name: "MCP Server".to_string(),
                    scopes: vec![bad.to_string()],
                    required_claims: vec![],
                    introspection_client_id: None,
                },
            )
            .err();
        assert!(
            matches!(err, Some(IdentityError::InvalidInput { .. })),
            "`{bad}` violates openspec/specs/mcp-authorization/spec.md and must be refused; got {err:?}"
        );
    }

    let resource = identity
        .register_protected_resource(
            &realm,
            &RegisterProtectedResourceRequest {
                resource_uri: "https://mcp-good.example.com".to_string(),
                display_name: "MCP Server".to_string(),
                scopes: vec!["mcp:tools:invoke".to_string()],
                required_claims: vec![],
                introspection_client_id: None,
            },
        )
        .expect("well-formed MCP scope registers");

    let err = identity
        .update_protected_resource(
            &realm,
            &resource.id,
            &UpdateProtectedResourceRequest {
                scopes: Some(vec!["mcp:tools".to_string()]),
                ..Default::default()
            },
        )
        .err();
    assert!(
        matches!(err, Some(IdentityError::InvalidInput { .. })),
        "update must enforce §2.6 too; got {err:?}"
    );
}
