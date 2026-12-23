use hearth_test_support::common;

use hearth::core::{AgentId, RealmId, UserId};
use hearth::identity::{
    Agent, AgentCredentialKind, AgentOwner, AgentStatus, CreateAgentApiKeyRequest,
    CreateAgentRequest, CreateRealmRequest, CreateUserRequest, IdentityEngine, IdentityError,
    ListAgentsQuery, UpdateAgentRequest,
};

fn make_realm(identity: &dyn IdentityEngine) -> RealmId {
    identity
        .create_realm(&CreateRealmRequest {
            name: format!("agent-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_user(identity: &dyn IdentityEngine, realm_id: &RealmId) -> UserId {
    let email = format!("agent-owner-{}@example.com", uuid::Uuid::new_v4());
    identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email,
                display_name: "Agent Owner".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn create_agent(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    owner_id: &UserId,
    name: &str,
) -> Agent {
    identity
        .create_agent(
            realm_id,
            &CreateAgentRequest {
                display_name: name.to_string(),
                description: Some(format!("Test agent: {name}")),
                owner: AgentOwner::User(owner_id.clone()),
                capabilities: vec!["urn:hearth:capability:email:send".to_string()],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent")
}

#[test]
fn agent_id_display_is_the_bare_uuid() {
    let id = AgentId::generate();
    assert_eq!(format!("{id}"), id.as_uuid().to_string());
    let legacy: AgentId = format!("agt_{}", id.as_uuid())
        .parse()
        .expect("parse the agt_ form");
    assert_eq!(legacy, id);
}

#[test]
fn agent_id_parse_round_trip() {
    let id = AgentId::generate();
    let s = format!("{id}");
    let parsed: AgentId = s.parse().expect("parse AgentId");
    assert_eq!(id, parsed);
}

#[test]
fn agent_id_serde_round_trip() {
    let id = AgentId::generate();
    let json = serde_json::to_string(&id).expect("serialize");
    let deserialized: AgentId = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(id, deserialized);
}

#[tokio::test]
async fn agent_create_and_get() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent = create_agent(identity, &realm_id, &user_id, "My Test Agent");

    assert_eq!(format!("{}", agent.id()), agent.id().as_uuid().to_string());
    assert_eq!(agent.display_name(), "My Test Agent");
    assert_eq!(agent.description(), "Test agent: My Test Agent");
    assert_eq!(agent.status(), AgentStatus::Active);
    assert_eq!(agent.max_delegation_depth(), 1);
    assert_eq!(
        agent.capabilities(),
        &["urn:hearth:capability:email:send".to_string()]
    );

    let fetched = identity
        .get_agent(&realm_id, agent.id())
        .expect("get agent")
        .expect("agent should exist");
    assert_eq!(fetched.id(), agent.id());
    assert_eq!(fetched.display_name(), "My Test Agent");
}

#[tokio::test]
async fn agent_update_metadata() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent = create_agent(identity, &realm_id, &user_id, "Original Name");

    let updated = identity
        .update_agent(
            &realm_id,
            agent.id(),
            &UpdateAgentRequest {
                display_name: Some("Updated Name".to_string()),
                description: Some("Updated description".to_string()),
                capabilities: None,
                max_delegation_depth: Some(3),
                endpoint_url: None,
            },
            None,
        )
        .expect("update agent");

    assert_eq!(updated.display_name(), "Updated Name");
    assert_eq!(updated.description(), "Updated description");
    assert_eq!(updated.max_delegation_depth(), 3);
    assert_eq!(updated.status(), AgentStatus::Active);
}

#[tokio::test]
async fn agent_list_by_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let a1 = create_agent(identity, &realm_id, &user_id, "Agent Alpha");
    let a2 = create_agent(identity, &realm_id, &user_id, "Agent Beta");

    let page = identity
        .list_agents(&realm_id, &ListAgentsQuery::default(), None, 10)
        .expect("list agents");
    assert_eq!(page.items.len(), 2);
    let ids: Vec<_> = page.items.iter().map(|a| a.id().clone()).collect();
    assert!(ids.contains(a1.id()));
    assert!(ids.contains(a2.id()));
}

#[tokio::test]
async fn agent_list_refuses_an_empty_page() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    create_agent(identity, &realm_id, &user_id, "Agent Alpha");

    let page = identity.list_agents(&realm_id, &ListAgentsQuery::default(), None, 0);
    assert!(
        matches!(page, Err(IdentityError::InvalidInput { .. })),
        "{page:?}"
    );
}

#[tokio::test]
async fn agent_list_filtered_by_owner() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_a = make_user(identity, &realm_id);
    let user_b = make_user(identity, &realm_id);

    let _agent_a = create_agent(identity, &realm_id, &user_a, "A's Agent");
    let _agent_b = create_agent(identity, &realm_id, &user_b, "B's Agent");

    let page = identity
        .list_agents(
            &realm_id,
            &ListAgentsQuery {
                owner_id: Some(AgentOwner::User(user_a.clone())),
                ..Default::default()
            },
            None,
            10,
        )
        .expect("list agents filtered");
    assert_eq!(page.items.len(), 1, "should only see user_a's agent");
    assert_eq!(page.items[0].display_name(), "A's Agent");
}

#[tokio::test]
async fn agent_delete() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent = create_agent(identity, &realm_id, &user_id, "Deletable Agent");
    let agent_id = agent.id().clone();

    identity
        .delete_agent(&realm_id, &agent_id, None)
        .expect("delete agent");

    let result = identity
        .get_agent(&realm_id, &agent_id)
        .expect("get after delete");
    assert!(result.is_none(), "deleted agent should not be found");
}

#[tokio::test]
async fn agent_suspend_and_reactivate() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent = create_agent(identity, &realm_id, &user_id, "Lifecycle Agent");
    assert_eq!(agent.status(), AgentStatus::Active);

    let suspended = identity
        .suspend_agent(&realm_id, agent.id(), None)
        .expect("suspend agent");
    assert_eq!(suspended.status(), AgentStatus::Suspended);

    let reactivated = identity
        .reactivate_agent(&realm_id, agent.id(), None)
        .expect("reactivate agent");
    assert_eq!(reactivated.status(), AgentStatus::Active);
}

#[tokio::test]
async fn agent_revoke_is_terminal() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent = create_agent(identity, &realm_id, &user_id, "Terminal Agent");

    let revoked = identity
        .revoke_agent(&realm_id, agent.id(), None)
        .expect("revoke agent");
    assert_eq!(revoked.status(), AgentStatus::Revoked);

    let err = identity
        .reactivate_agent(&realm_id, agent.id(), None)
        .expect_err("should not reactivate revoked agent");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked, got {err:?}"
    );

    let err2 = identity
        .suspend_agent(&realm_id, agent.id(), None)
        .expect_err("should not suspend revoked agent");
    assert!(
        matches!(err2, IdentityError::AgentRevoked),
        "expected AgentRevoked, got {err2:?}"
    );
}

#[tokio::test]
async fn agent_not_found_returns_none() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);

    let result = identity
        .get_agent(&realm_id, &AgentId::generate())
        .expect("get nonexistent");
    assert!(result.is_none());
}

#[tokio::test]
async fn agents_are_realm_isolated() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_a = make_realm(identity);
    let realm_b = make_realm(identity);
    let user_a = make_user(identity, &realm_a);
    let user_b = make_user(identity, &realm_b);

    let agent_a = create_agent(identity, &realm_a, &user_a, "Realm A Agent");

    let page_b = identity
        .list_agents(&realm_b, &ListAgentsQuery::default(), None, 10)
        .expect("list realm_b");
    assert!(
        page_b.items.is_empty(),
        "no agents should appear in realm_b"
    );

    let result = identity
        .get_agent(&realm_b, agent_a.id())
        .expect("get cross-realm");
    assert!(result.is_none(), "cross-realm get should return None");

    let _ = user_b;
}

#[tokio::test]
async fn agent_cascade_delete_on_realm_deletion() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent = create_agent(identity, &realm_id, &user_id, "Cascade Agent");
    let agent_id = agent.id().clone();

    assert!(
        identity
            .get_agent(&realm_id, &agent_id)
            .expect("get before delete")
            .is_some(),
        "agent must exist before realm deletion"
    );

    harness.archive_realm(&realm_id);
    identity.delete_realm(&realm_id).expect("delete realm");

    assert!(
        identity
            .get_agent(&realm_id, &agent_id)
            .expect("get after delete must not error")
            .is_none(),
        "agent key must be swept by the realm-deletion cascade (no orphans)"
    );
}

#[tokio::test]
async fn agent_max_delegation_depth_must_be_1_to_10() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let err = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Bad Depth Agent".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![],
                max_delegation_depth: 0,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("depth=0 should be invalid");
    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for depth=0, got {err:?}"
    );

    let err2 = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Bad Depth Agent".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![],
                max_delegation_depth: 4,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("depth=4 should be invalid");
    assert!(
        matches!(err2, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for depth=4, got {err2:?}"
    );
}

#[tokio::test]
async fn agent_display_name_length_validated() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let err = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: String::new(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("empty name should be invalid");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));

    let long_name = "x".repeat(257);
    let err2 = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: long_name,
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("name >256 chars should be invalid");
    assert!(matches!(err2, IdentityError::InvalidInput { .. }));
}

#[tokio::test]
async fn create_agent_rejects_nonexistent_user_owner() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);

    let ghost_user = UserId::new(uuid::Uuid::new_v4());
    let err = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Ghost Owner Agent".to_string(),
                description: None,
                owner: AgentOwner::User(ghost_user),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("nonexistent owner should be rejected");
    assert!(
        matches!(err, IdentityError::UserNotFound),
        "expected UserNotFound, got {err:?}"
    );
}

#[tokio::test]
async fn create_agent_respects_max_agents_quota() {
    use hearth::identity::{RealmConfig, RealmQuotaConfig, UpdateRealmRequest};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    identity
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    quotas: Some(RealmQuotaConfig {
                        max_agents: Some(1),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm quota");

    let _a1 = create_agent(identity, &realm_id, &user_id, "Agent One");

    let err = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Agent Two".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("should exceed max_agents quota");
    assert!(
        matches!(
            err,
            IdentityError::QuotaExceeded {
                resource: "agents",
                ..
            }
        ),
        "expected QuotaExceeded(agents), got {err:?}"
    );
}

#[tokio::test]
async fn agent_api_key_create_show_once() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Key Holder");

    let resp = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest {
                label: "primary".to_string(),
            },
            None,
        )
        .expect("create API key");

    let key_hex = resp.plaintext_key.expose_once();
    assert_eq!(
        key_hex.len(),
        64,
        "API key must be 64 hex chars (256-bit entropy)"
    );
    assert!(
        key_hex.chars().all(|c| c.is_ascii_hexdigit()),
        "API key must be hex"
    );

    let cred = &resp.credential;
    assert_eq!(cred.kind(), AgentCredentialKind::ApiKey);
    assert_ne!(
        cred.credential_hash(),
        key_hex,
        "hash must differ from plaintext"
    );
    assert!(!cred.is_revoked());

    let expected_hash = {
        use sha2::{Digest, Sha256};
        let bytes = hex::decode(key_hex).expect("decode hex");
        hex::encode(Sha256::digest(&bytes))
    };
    assert_eq!(
        cred.credential_hash(),
        expected_hash,
        "stored hash must be SHA-256 of plaintext"
    );
}

#[tokio::test]
async fn agent_api_key_list_and_revoke() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Multi-Key Agent");

    let r1 = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "k1".into() },
            None,
        )
        .expect("key1");
    let r2 = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "k2".into() },
            None,
        )
        .expect("key2");

    let creds = identity
        .list_agent_credentials(&realm_id, agent.id())
        .expect("list");
    assert_eq!(creds.len(), 2, "two credentials expected");
    assert!(creds.iter().all(|c| !c.is_revoked()));

    identity
        .revoke_agent_credential(&realm_id, agent.id(), r1.credential.id(), None)
        .expect("revoke");

    let creds_after = identity
        .list_agent_credentials(&realm_id, agent.id())
        .expect("list after revoke");
    let revoked: Vec<_> = creds_after.iter().filter(|c| c.is_revoked()).collect();
    let active: Vec<_> = creds_after.iter().filter(|c| !c.is_revoked()).collect();
    assert_eq!(revoked.len(), 1, "one revoked");
    assert_eq!(active.len(), 1, "one active");
    assert_eq!(active[0].id(), r2.credential.id());
}

#[tokio::test]
async fn agent_api_key_verify_correct_key() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Verify Agent");

    let resp = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "v".into() },
            None,
        )
        .expect("create key");
    let key_hex = resp.plaintext_key.expose_once().to_string();

    let verified = identity
        .verify_agent_api_key(&realm_id, agent.id(), &key_hex)
        .expect("verify");
    assert!(verified, "correct key must verify");
}

#[tokio::test]
async fn agent_api_key_verify_wrong_key_fails() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Verify Reject Agent");

    identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "k".into() },
            None,
        )
        .expect("create key");

    let bad_key = "0".repeat(64);
    let verified = identity
        .verify_agent_api_key(&realm_id, agent.id(), &bad_key)
        .expect("verify call");
    assert!(!verified, "wrong key must not verify");
}

#[tokio::test]
async fn agent_api_key_revoked_key_does_not_verify() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Revoke Verify Agent");

    let resp = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "r".into() },
            None,
        )
        .expect("create key");
    let key_hex = resp.plaintext_key.expose_once().to_string();
    let cred_id = resp.credential.id().clone();

    identity
        .revoke_agent_credential(&realm_id, agent.id(), &cred_id, None)
        .expect("revoke");

    let verified = identity
        .verify_agent_api_key(&realm_id, agent.id(), &key_hex)
        .expect("verify call");
    assert!(!verified, "revoked key must not verify");
}

#[tokio::test]
async fn agent_api_key_of_revoked_agent_does_not_verify() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Revoked Agent Key");

    let resp = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "a".into() },
            None,
        )
        .expect("create key");
    let key_hex = resp.plaintext_key.expose_once().to_string();

    identity
        .revoke_agent(&realm_id, agent.id(), None)
        .expect("revoke agent");

    let result = identity.verify_agent_api_key(&realm_id, agent.id(), &key_hex);
    assert!(
        matches!(result, Err(IdentityError::AgentRevoked)),
        "a revoked agent's key must not verify"
    );
}

#[tokio::test]
async fn agent_api_key_of_suspended_agent_does_not_verify() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Suspended Agent Key");

    let resp = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest { label: "s".into() },
            None,
        )
        .expect("create key");
    let key_hex = resp.plaintext_key.expose_once().to_string();

    identity
        .suspend_agent(&realm_id, agent.id(), None)
        .expect("suspend agent");

    let result = identity.verify_agent_api_key(&realm_id, agent.id(), &key_hex);
    assert!(
        matches!(result, Err(IdentityError::AgentRevoked)),
        "a suspended agent's key must not verify"
    );
}

#[tokio::test]
async fn delete_agent_purges_credentials() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Doomed Agent");
    let agent_id = agent.id().clone();

    identity
        .create_agent_api_key(
            &realm_id,
            &agent_id,
            &CreateAgentApiKeyRequest { label: "k1".into() },
            None,
        )
        .expect("k1");
    identity
        .create_agent_api_key(
            &realm_id,
            &agent_id,
            &CreateAgentApiKeyRequest { label: "k2".into() },
            None,
        )
        .expect("k2");

    identity
        .delete_agent(&realm_id, &agent_id, None)
        .expect("delete agent");

    let fetched = identity.get_agent(&realm_id, &agent_id).expect("get");
    assert!(fetched.is_none(), "agent must be deleted");

    let creds = identity
        .list_agent_credentials(&realm_id, &agent_id)
        .expect("list");
    assert!(
        creds.is_empty(),
        "credentials must be purged on agent delete"
    );
}

#[tokio::test]
async fn delete_user_cascades_owned_agents() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let agent1 = create_agent(identity, &realm_id, &user_id, "Orphan Agent 1");
    let agent2 = create_agent(identity, &realm_id, &user_id, "Orphan Agent 2");
    let a1_id = agent1.id().clone();
    let a2_id = agent2.id().clone();

    identity
        .delete_user(&realm_id, &user_id)
        .expect("delete user");

    assert!(
        identity
            .get_agent(&realm_id, &a1_id)
            .expect("get a1")
            .is_none(),
        "a1 must be gone"
    );
    assert!(
        identity
            .get_agent(&realm_id, &a2_id)
            .expect("get a2")
            .is_none(),
        "a2 must be gone"
    );
}

#[tokio::test]
async fn agent_capability_count_bounded_on_create() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let caps: Vec<String> = (0..51).map(|i| format!("urn:hearth:cap:{i}")).collect();
    let err = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Cap Overflow".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: caps,
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("51 capabilities should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for >50 capabilities, got {err:?}"
    );

    let caps_ok: Vec<String> = (0..50).map(|i| format!("urn:hearth:cap:{i}")).collect();
    identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Cap Max OK".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: caps_ok,
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("exactly 50 capabilities should be accepted");
}

#[tokio::test]
async fn agent_capability_string_length_bounded_on_create() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);

    let long_cap = "x".repeat(257);
    let err = identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Long Cap".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![long_cap],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect_err("capability >256 chars should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput for capability >256 chars, got {err:?}"
    );

    let cap_ok = "u".repeat(256);
    identity
        .create_agent(
            &realm_id,
            &CreateAgentRequest {
                display_name: "Cap 256 OK".to_string(),
                description: None,
                owner: AgentOwner::User(user_id.clone()),
                capabilities: vec![cap_ok],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("capability of exactly 256 chars should be accepted");
}

#[tokio::test]
async fn agent_capability_bounds_enforced_on_update() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Update Bounds Agent");

    let too_many: Vec<String> = (0..51).map(|i| format!("urn:hearth:cap:{i}")).collect();
    let err = identity
        .update_agent(
            &realm_id,
            agent.id(),
            &UpdateAgentRequest {
                capabilities: Some(too_many),
                ..Default::default()
            },
            None,
        )
        .expect_err("51 capabilities on update should be rejected");
    assert!(
        matches!(err, IdentityError::InvalidInput { .. }),
        "expected InvalidInput on update >50 caps, got {err:?}"
    );

    let long_cap = "y".repeat(257);
    let err2 = identity
        .update_agent(
            &realm_id,
            agent.id(),
            &UpdateAgentRequest {
                capabilities: Some(vec![long_cap]),
                ..Default::default()
            },
            None,
        )
        .expect_err("capability >256 chars on update should be rejected");
    assert!(
        matches!(err2, IdentityError::InvalidInput { .. }),
        "expected InvalidInput on update cap >256 chars, got {err2:?}"
    );
}

#[tokio::test]
async fn agent_credential_quota_enforced() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);
    let user_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &user_id, "Quota Agent");

    for i in 0..25u32 {
        identity
            .create_agent_api_key(
                &realm_id,
                agent.id(),
                &CreateAgentApiKeyRequest {
                    label: format!("key-{i}"),
                },
                None,
            )
            .unwrap_or_else(|e| panic!("key {i} should succeed: {e:?}"));
    }

    match identity.create_agent_api_key(
        &realm_id,
        agent.id(),
        &CreateAgentApiKeyRequest {
            label: "key-overflow".to_string(),
        },
        None,
    ) {
        Err(IdentityError::QuotaExceeded {
            resource: "agent_credentials",
            ..
        }) => {}
        Err(e) => panic!("expected QuotaExceeded(agent_credentials), got {e:?}"),
        Ok(_) => panic!("26th credential should have been rejected by quota"),
    }
}

#[tokio::test]
async fn agent_endpoints_require_auth() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    let h = common::TestHarness::server_with_agent_auth()
        .await
        .expect("server harness");
    let base = h.base_url().expect("base_url");
    let client = reqwest::Client::new();

    let realm_hdr = uuid::Uuid::nil().to_string();
    let fake_agent_id = "agt_00000000000000000000000000000000";
    let fake_cred_id = "agcr_00000000000000000000000000000000";

    let agent_get = format!("/v1/agents/{fake_agent_id}");
    let agent_patch = format!("/v1/agents/{fake_agent_id}");
    let agent_delete = format!("/v1/agents/{fake_agent_id}");
    let cred_keys = format!("/v1/agents/{fake_agent_id}/credentials/keys");
    let cred_list = format!("/v1/agents/{fake_agent_id}/credentials");
    let cred_revoke = format!("/v1/agents/{fake_agent_id}/credentials/{fake_cred_id}");
    let agent_suspend = format!("/v1/agents/{fake_agent_id}/suspend");
    let agent_reactivate = format!("/v1/agents/{fake_agent_id}/reactivate");
    let agent_revoke = format!("/v1/agents/{fake_agent_id}/revoke");

    let endpoints: Vec<(&str, reqwest::Method, Option<serde_json::Value>)> = vec![
        (
            "/.well-known/agent.json?agent_id=agt_00000000000000000000000000000000",
            reqwest::Method::GET,
            None,
        ),
        ("/v1/agents", reqwest::Method::GET, None),
        (
            "/v1/agents",
            reqwest::Method::POST,
            Some(serde_json::json!({
                "display_name": "x", "owner_type": "user", "owner_id": uuid::Uuid::nil().to_string()
            })),
        ),
        (&agent_get, reqwest::Method::GET, None),
        (
            &agent_patch,
            reqwest::Method::PATCH,
            Some(serde_json::json!({})),
        ),
        (&agent_delete, reqwest::Method::DELETE, None),
        (
            &cred_keys,
            reqwest::Method::POST,
            Some(serde_json::json!({"label": "x"})),
        ),
        (&cred_list, reqwest::Method::GET, None),
        (&cred_revoke, reqwest::Method::DELETE, None),
        (&agent_suspend, reqwest::Method::POST, None),
        (&agent_reactivate, reqwest::Method::POST, None),
        (&agent_revoke, reqwest::Method::POST, None),
    ];

    for (path, method, body) in &endpoints {
        let url = format!("{base}{path}");
        let mut req = client
            .request(method.clone(), &url)
            .header("X-Realm-ID", &realm_hdr);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .unwrap_or_else(|e| panic!("request to {url} failed: {e}"));
        let status = resp.status().as_u16();
        assert_eq!(
            status, 401,
            "expected 401 Unauthorized for unauthenticated {method} {url}, got {status}"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn agent_endpoint_cross_realm_bola() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    let h = common::TestHarness::server_with_agent_auth()
        .await
        .expect("server harness");
    let base = h.base_url().expect("base_url");
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap");
    assert!(resp.status().is_success(), "bootstrap must succeed");
    let body: serde_json::Value = resp.json().await.expect("bootstrap JSON");
    let system_token = body["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let realm_b = h
        .identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: format!("realm-b-bola-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm B");
    let realm_b_id = realm_b.id().as_uuid().to_string();

    let status = client
        .get(format!("{base}/v1/agents"))
        .header("Authorization", format!("Bearer {system_token}"))
        .header("X-Realm-ID", &realm_b_id)
        .send()
        .await
        .expect("cross-realm request")
        .status()
        .as_u16();
    assert!(
        status == 401 || status == 403,
        "cross-realm BOLA: system token must not grant access to realm B (got {status})"
    );
}

#[tokio::test]
async fn m1_non_agent_token_claim_set_unchanged() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm_id = make_realm(identity);

    let user_id = make_user(identity, &realm_id);
    let response = common::user_token_pair(identity, &realm_id, &user_id);

    let token = response.access_token();
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 parts");

    use base64::Engine;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("base64 decode payload");
    let claims: serde_json::Value = serde_json::from_slice(&payload).expect("JSON payload");

    assert!(claims.get("sub").is_some(), "sub claim required");
    assert!(claims.get("iss").is_some(), "iss claim required");
    assert!(claims.get("exp").is_some(), "exp claim required");
    assert!(claims.get("iat").is_some(), "iat claim required");

    assert!(
        claims.get("agt").is_none(),
        "agt claim must not appear in user tokens"
    );
    assert!(
        claims.get("agent_id").is_none(),
        "agent_id claim must not appear in user tokens"
    );
}

#[tokio::test]
async fn agent_credential_audit_actor_attributed() {
    use hearth::audit::{AuditAction, AuditQuery};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let audit = harness.audit();
    let realm_id = make_realm(identity);
    let caller_id = make_user(identity, &realm_id);
    let agent = create_agent(identity, &realm_id, &caller_id, "Audit-Test Agent");

    let resp = identity
        .create_agent_api_key(
            &realm_id,
            agent.id(),
            &CreateAgentApiKeyRequest {
                label: "audit-test-key".to_string(),
            },
            Some(&caller_id),
        )
        .expect("create API key");
    let cred_id = resp.credential.id().clone();

    let events = audit
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("audit query");
    let create_event = events
        .iter()
        .find(|e| e.action == AuditAction::AgentCredentialCreated)
        .expect("AgentCredentialCreated event must be present");
    assert_eq!(
        create_event.actor,
        caller_id.as_uuid().to_string(),
        "credential-created actor must be the caller's user UUID"
    );
    assert_eq!(create_event.resource_type, "agent_credential");
    assert_eq!(
        create_event.resource_id,
        cred_id.as_uuid().to_string(),
        "credential-created resource_id must match the new credential"
    );

    identity
        .revoke_agent_credential(&realm_id, agent.id(), &cred_id, Some(&caller_id))
        .expect("revoke credential");

    let events_after = audit
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("audit query after revoke");
    let revoke_event = events_after
        .iter()
        .find(|e| e.action == AuditAction::AgentCredentialRevoked)
        .expect("AgentCredentialRevoked event must be present");
    assert_eq!(
        revoke_event.actor,
        caller_id.as_uuid().to_string(),
        "credential-revoked actor must be the caller's user UUID"
    );
    assert_eq!(revoke_event.resource_type, "agent_credential");
    assert_eq!(
        revoke_event.resource_id,
        cred_id.as_uuid().to_string(),
        "credential-revoked resource_id must match the revoked credential"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn agent_rest_crud_positive_http() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    let h = common::TestHarness::server_with_agent_auth()
        .await
        .expect("server harness");
    let base = h.base_url().expect("base_url");
    let client = reqwest::Client::new();

    let boot: serde_json::Value = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap")
        .json()
        .await
        .expect("bootstrap json");
    let realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();
    let owner_id = boot["user_id"].as_str().expect("user_id").to_string();
    let token = boot["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let auth = |req: reqwest::RequestBuilder| {
        req.header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", &realm_id)
    };

    let create_resp = auth(client.post(format!("{base}/v1/agents")))
        .json(&serde_json::json!({
            "display_name": "Rest CRUD Agent",
            "description": "created via HTTP",
            "owner_type": "user",
            "owner_id": owner_id,
            "capabilities": ["urn:hearth:capability:email:send"],
            "max_delegation_depth": 2,
        }))
        .send()
        .await
        .expect("create request");
    assert_eq!(
        create_resp.status().as_u16(),
        201,
        "POST /v1/agents must return 201 Created"
    );
    let created: serde_json::Value = create_resp.json().await.expect("create json");
    let agent_id = created["id"].as_str().expect("agent id").to_string();
    assert!(
        uuid::Uuid::parse_str(&agent_id).is_ok_and(|u| u.to_string() == agent_id),
        "the agent id is a bare UUID: {agent_id}"
    );
    assert_eq!(created["display_name"], "Rest CRUD Agent");
    assert_eq!(created["status"], "active");
    assert_eq!(created["owner"]["type"], "user");
    assert_eq!(created["owner"]["id"], owner_id);
    assert_eq!(created["max_delegation_depth"], 2);

    let got = auth(client.get(format!("{base}/v1/agents/{agent_id}")))
        .send()
        .await
        .expect("get request");
    assert_eq!(
        got.status().as_u16(),
        200,
        "GET /v1/agents/{{id}} must return 200"
    );
    let got_body: serde_json::Value = got.json().await.expect("get json");
    assert_eq!(got_body["id"], agent_id);
    assert_eq!(got_body["display_name"], "Rest CRUD Agent");

    let list = auth(client.get(format!("{base}/v1/agents")))
        .send()
        .await
        .expect("list request");
    assert_eq!(
        list.status().as_u16(),
        200,
        "GET /v1/agents must return 200"
    );
    let list_body: serde_json::Value = list.json().await.expect("list json");
    let items = list_body["items"].as_array().expect("items array");
    assert!(
        items.iter().any(|a| a["id"] == serde_json::json!(agent_id)),
        "listed agents must include the newly created agent"
    );

    let patched = auth(client.patch(format!("{base}/v1/agents/{agent_id}")))
        .json(&serde_json::json!({ "display_name": "Renamed Agent" }))
        .send()
        .await
        .expect("patch request");
    assert_eq!(patched.status().as_u16(), 200, "PATCH must return 200");
    let patched_body: serde_json::Value = patched.json().await.expect("patch json");
    assert_eq!(
        patched_body["display_name"], "Renamed Agent",
        "PATCH must update the display_name"
    );

    let key_resp = auth(client.post(format!("{base}/v1/agents/{agent_id}/credentials/keys")))
        .json(&serde_json::json!({ "label": "ci-key" }))
        .send()
        .await
        .expect("create key request");
    assert_eq!(
        key_resp.status().as_u16(),
        201,
        "POST credentials/keys must return 201"
    );
    let key_body: serde_json::Value = key_resp.json().await.expect("key json");
    assert!(
        key_body["key"].as_str().is_some_and(|k| !k.is_empty()),
        "issued API key must include a non-empty show-once secret"
    );
    let cred_id = key_body["credential"]["id"]
        .as_str()
        .expect("credential id")
        .to_string();
    assert_eq!(key_body["credential"]["kind"], "api_key");

    let creds = auth(client.get(format!("{base}/v1/agents/{agent_id}/credentials")))
        .send()
        .await
        .expect("list creds request");
    assert_eq!(
        creds.status().as_u16(),
        200,
        "GET credentials must return 200"
    );
    let creds_body: serde_json::Value = creds.json().await.expect("creds json");
    let cred_items = creds_body["items"]
        .as_array()
        .or_else(|| creds_body.as_array())
        .expect("credential list");
    assert!(
        cred_items
            .iter()
            .any(|c| c["id"] == serde_json::json!(cred_id)),
        "credential list must include the issued key"
    );

    let card = auth(client.get(format!("{base}/.well-known/agent.json?agent_id={agent_id}")))
        .send()
        .await
        .expect("agent card request");
    assert_eq!(
        card.status().as_u16(),
        200,
        "authenticated Agent Card must return 200"
    );
    let card_body: serde_json::Value = card.json().await.expect("card json");
    assert_eq!(
        card_body["name"], "Renamed Agent",
        "card reflects current name"
    );
    assert!(
        card_body["capabilities"]
            .as_array()
            .is_some_and(|c| !c.is_empty()),
        "agent card must advertise capabilities"
    );

    let deleted = auth(client.delete(format!("{base}/v1/agents/{agent_id}")))
        .send()
        .await
        .expect("delete request");
    assert_eq!(
        deleted.status().as_u16(),
        204,
        "DELETE must return 204 No Content"
    );

    let after = auth(client.get(format!("{base}/v1/agents/{agent_id}")))
        .send()
        .await
        .expect("get-after-delete request");
    assert_eq!(
        after.status().as_u16(),
        404,
        "GET after DELETE must return 404 Not Found"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn agent_rest_list_supports_filters_and_cursor() {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    let h = common::TestHarness::server_with_agent_auth()
        .await
        .expect("server harness");
    let base = h.base_url().expect("base_url").to_string();
    let client = reqwest::Client::new();

    let boot: serde_json::Value = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap")
        .json()
        .await
        .expect("bootstrap json");
    let realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();
    let owner_id = boot["user_id"].as_str().expect("user_id").to_string();
    let token = boot["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let auth = |req: reqwest::RequestBuilder| {
        req.header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", &realm_id)
    };

    for (name, caps) in [
        ("List Filter A", vec!["urn:hearth:capability:email:send"]),
        ("List Filter B", vec!["urn:hearth:capability:files:read"]),
    ] {
        let resp = auth(client.post(format!("{base}/v1/agents")))
            .json(&serde_json::json!({
                "display_name": name,
                "owner_type": "user",
                "owner_id": owner_id,
                "capabilities": caps,
                "max_delegation_depth": 1,
            }))
            .send()
            .await
            .expect("create request");
        assert_eq!(resp.status().as_u16(), 201, "create {name}");
    }

    let list_items = |query: String| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        let realm_id = realm_id.clone();
        async move {
            let resp = client
                .get(format!("{base}/v1/agents{query}"))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_id)
                .send()
                .await
                .expect("list request");
            assert_eq!(resp.status().as_u16(), 200, "GET /v1/agents{query}");
            resp.json::<serde_json::Value>().await.expect("list json")
        }
    };

    let filtered = list_items("?capability=urn:hearth:capability:files:read".to_string()).await;
    let names: Vec<String> = filtered["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|a| a["display_name"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(
        names.contains(&"List Filter B".to_string()),
        "capability filter must keep the matching agent, got {names:?}"
    );
    assert!(
        !names.contains(&"List Filter A".to_string()),
        "capability filter must drop non-matching agents, got {names:?}"
    );

    let active = list_items("?status=active".to_string()).await;
    assert!(
        !active["items"].as_array().expect("items").is_empty(),
        "status=active must return the live agents"
    );
    let revoked = list_items("?status=revoked".to_string()).await;
    assert!(
        revoked["items"].as_array().expect("items").is_empty(),
        "status=revoked must return nothing when no agent is revoked"
    );

    let other_owner = uuid::Uuid::new_v4();
    let none = list_items(format!("?owner_type=user&owner_id={other_owner}")).await;
    assert!(
        none["items"].as_array().expect("items").is_empty(),
        "filtering by an owner with no agents must return an empty page"
    );
    let mine = list_items(format!("?owner_type=user&owner_id={owner_id}")).await;
    assert!(
        mine["items"].as_array().expect("items").len() >= 2,
        "filtering by the real owner must return that owner's agents"
    );

    let page1 = list_items("?limit=1".to_string()).await;
    assert_eq!(
        page1["items"].as_array().expect("items").len(),
        1,
        "limit=1 must return exactly one item"
    );
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("a second page must be reachable via next_cursor")
        .to_string();
    let page2 = list_items(format!("?limit=1&cursor={cursor}")).await;
    let first_id = page1["items"][0]["id"].as_str().unwrap_or_default();
    let second_id = page2["items"][0]["id"].as_str().unwrap_or_default();
    assert_ne!(
        first_id, second_id,
        "the cursor must advance past the first page"
    );
}

#[cfg(feature = "dev-endpoints")]
async fn agent_lifecycle_fixture() -> (common::TestHarness, String, String, String, String) {
    std::env::set_var(
        "HEARTH_MASTER_KEY",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    );
    let h = common::TestHarness::server_with_agent_auth()
        .await
        .expect("server harness");
    let base = h.base_url().expect("base_url").to_string();
    let client = reqwest::Client::new();

    let boot: serde_json::Value = client
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap")
        .json()
        .await
        .expect("bootstrap json");
    let realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();
    let owner_id = boot["user_id"].as_str().expect("user_id").to_string();
    let token = boot["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let created: serde_json::Value = client
        .post(format!("{base}/v1/agents"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "display_name": "Lifecycle Agent",
            "owner_type": "user",
            "owner_id": owner_id,
            "capabilities": [],
            "max_delegation_depth": 2,
        }))
        .send()
        .await
        .expect("create agent")
        .json()
        .await
        .expect("create json");
    let agent_id = created["id"].as_str().expect("agent id").to_string();

    (h, base, realm_id, token, agent_id)
}

#[cfg(feature = "dev-endpoints")]
async fn lifecycle_post(
    base: &str,
    realm_id: &str,
    token: &str,
    agent_id: &str,
    action: &str,
) -> (u16, serde_json::Value) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/agents/{agent_id}/{action}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", realm_id)
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST /v1/agents/{agent_id}/{action} failed: {e}"));
    let status = resp.status().as_u16();
    let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
    (status, body)
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn agent_suspend_reactivate_round_trip_http() {
    let (h, base, realm_id, token, agent_id) = agent_lifecycle_fixture().await;
    let client = reqwest::Client::new();
    let get_status = |aid: String| {
        let (client, base, realm_id, token) = (
            client.clone(),
            base.clone(),
            realm_id.clone(),
            token.clone(),
        );
        async move {
            let body: serde_json::Value = client
                .get(format!("{base}/v1/agents/{aid}"))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_id)
                .send()
                .await
                .expect("get agent")
                .json()
                .await
                .expect("get json");
            body["status"].as_str().unwrap_or_default().to_string()
        }
    };

    let (status, body) = lifecycle_post(&base, &realm_id, &token, &agent_id, "suspend").await;
    assert_eq!(status, 200, "POST suspend must return 200, body {body}");
    assert_eq!(
        body["status"], "suspended",
        "suspend must report the new state"
    );
    assert_eq!(get_status(agent_id.clone()).await, "suspended");

    let (status, body) = lifecycle_post(&base, &realm_id, &token, &agent_id, "reactivate").await;
    assert_eq!(status, 200, "POST reactivate must return 200, body {body}");
    assert_eq!(
        body["status"], "active",
        "reactivate must report the new state"
    );
    assert_eq!(get_status(agent_id.clone()).await, "active");

    drop(h);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn agent_revoke_http_kills_a_live_aat() {
    let (h, base, realm_id, token, agent_id) = agent_lifecycle_fixture().await;
    let realm = RealmId::new(realm_id.parse::<uuid::Uuid>().expect("realm uuid"));
    let aid = agent_id.parse::<AgentId>().expect("agent id");

    let aat = h
        .identity()
        .issue_aat(
            &realm,
            &hearth::identity::IssueAatRequest {
                agent_id: aid,
                tools: vec![hearth::identity::AatToolPermission {
                    tool: "send_email".to_string(),
                    actions: vec!["invoke".to_string()],
                    constraints: hearth::identity::AatConstraints::Unconstrained,
                }],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(3600),
            },
        )
        .expect("issue AAT while the agent is active");

    h.identity()
        .validate_aat(&realm, &aat.aat, None)
        .expect("a freshly issued AAT must validate before revocation");

    let (status, body) = lifecycle_post(&base, &realm_id, &token, &agent_id, "revoke").await;
    assert_eq!(status, 200, "POST revoke must return 200, body {body}");
    assert_eq!(
        body["status"], "revoked",
        "revoke must report the new state"
    );

    match h.identity().validate_aat(&realm, &aat.aat, None) {
        Err(IdentityError::AgentRevoked) => {}
        Err(e) => panic!("expected AgentRevoked after HTTP revoke, got {e:?}"),
        Ok(_) => panic!("an AAT held by a revoked agent must stop validating"),
    }

    let (status, _) = lifecycle_post(&base, &realm_id, &token, &agent_id, "reactivate").await;
    assert_eq!(
        status, 403,
        "revocation is terminal — reactivate must be refused"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn agent_lifecycle_routes_reject_another_realms_agent() {
    let (h, base, realm_id, token, own_agent_id) = agent_lifecycle_fixture().await;

    let (status, _) = lifecycle_post(&base, &realm_id, &token, &own_agent_id, "suspend").await;
    assert_eq!(
        status, 200,
        "control: suspending the caller's own agent must succeed"
    );

    let realm_b = make_realm(h.identity());
    let owner_b = make_user(h.identity(), &realm_b);
    let agent_b = h
        .identity()
        .create_agent(
            &realm_b,
            &CreateAgentRequest {
                display_name: "Other Realm Agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner_b),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("create realm B agent");
    let agent_b_id = agent_b.id().to_string();

    for action in ["suspend", "reactivate", "revoke"] {
        let (status, _) = lifecycle_post(&base, &realm_id, &token, &agent_b_id, action).await;
        assert_eq!(
            status, 404,
            "{action} on another realm's agent must be 404, not a cross-realm mutation"
        );
    }

    assert_eq!(
        h.identity()
            .get_agent(&realm_b, agent_b.id())
            .expect("get realm B agent")
            .expect("realm B agent still present")
            .status(),
        AgentStatus::Active,
        "the realm B agent must be untouched"
    );
}
