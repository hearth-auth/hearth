use hearth_test_support::common;

use common::TestHarness;
use hearth::core::RealmId;
use hearth::identity::{
    AatToolPermission, AgentOwner, CreateAgentRequest, CreateRealmRequest, CreateUserRequest,
    DeriveAatRequest, IdentityError, IssueAatRequest,
};

fn make_realm(h: &TestHarness) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("aat-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_agent(h: &TestHarness, realm_id: &RealmId) -> hearth::core::AgentId {
    let owner = h
        .identity()
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("aat-owner-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "AAT Owner".to_string(),
                ..Default::default()
            },
        )
        .expect("create owner");
    h.identity()
        .create_agent(
            realm_id,
            &CreateAgentRequest {
                display_name: "aat-test-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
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

fn tool(name: &str, actions: &[&str]) -> AatToolPermission {
    AatToolPermission {
        tool: name.to_string(),
        actions: actions.iter().copied().map(str::to_string).collect(),
        constraints: hearth::identity::AatConstraints::Unconstrained,
    }
}

fn tool_with_constraints(
    name: &str,
    actions: &[&str],
    constraints: serde_json::Value,
) -> AatToolPermission {
    AatToolPermission {
        tool: name.to_string(),
        actions: actions.iter().copied().map(str::to_string).collect(),
        constraints: serde_json::from_value(constraints).expect("constraints"),
    }
}

#[tokio::test]
async fn issue_root_aat_returns_signed_jwt() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id: agent_id.clone(),
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let parts: Vec<&str> = resp.aat.split('.').collect();
    assert_eq!(parts.len(), 3, "root AAT must be a valid JWT (3 segments)");
    assert_eq!(resp.expires_in_secs, 300);
}

#[tokio::test]
async fn derive_aat_with_subset_scope_succeeds() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![
                    tool("send_email", &["invoke", "list"]),
                    tool("delete_file", &["invoke"]),
                ],
                scope: vec!["email:send".to_string(), "files:write".to_string()],
                aud: None,
                expires_in_secs: Some(600),
            },
        )
        .expect("issue root AAT");

    let child = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat.clone(),
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect("derive child AAT");

    let parts: Vec<&str> = child.aat.split('.').collect();
    assert_eq!(parts.len(), 3, "child AAT must be a valid JWT");
    assert!(
        child.expires_in_secs <= 60,
        "child TTL must not exceed requested"
    );
}

#[tokio::test]
async fn derive_aat_with_wider_scope_returns_escalation_error() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string(), "files:delete".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("scope escalation must be rejected");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation, got {err:?}"
    );
}

#[tokio::test]
async fn crafted_aat_with_escalated_tool_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![
                    tool("send_email", &["invoke"]),
                    tool("delete_database", &["invoke"]),
                ],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("tool escalation must be rejected");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation, got {err:?}"
    );
}

#[tokio::test]
async fn crafted_aat_with_looser_numeric_constraint_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool_with_constraints(
                    "search",
                    &["invoke"],
                    serde_json::json!({"max_results": 10}),
                )],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool_with_constraints(
                    "search",
                    &["invoke"],
                    serde_json::json!({"max_results": 1000}),
                )],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("numeric constraint escalation must be rejected");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation, got {err:?}"
    );
}

#[tokio::test]
async fn validate_aat_succeeds_for_valid_token() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let claims = h
        .identity()
        .validate_aat(&realm_id, &resp.aat, None)
        .expect("validate_aat must succeed for a freshly issued token");

    assert!(!claims.jti.is_empty(), "jti must be present");
    assert!(
        claims.scope.contains(&"email:send".to_string()),
        "scope must carry email:send"
    );
    assert_eq!(
        claims.aat_chain.len(),
        1,
        "root AAT chain has exactly one entry"
    );
}

#[tokio::test]
async fn revocation_invalidates_child_aats() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("search", &["invoke"])],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(3600),
            },
        )
        .expect("issue root AAT");

    let root_claims = h
        .identity()
        .validate_aat(&realm_id, &root.aat, None)
        .expect("root validates before revocation");

    let child = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat.clone(),
                tools: vec![tool("search", &["invoke"])],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect("derive child");

    h.identity()
        .revoke_aat(&realm_id, &root_claims.jti)
        .expect("revoke root");

    let root_err = h
        .identity()
        .validate_aat(&realm_id, &root.aat, None)
        .expect_err("root must be invalid after revocation");
    assert!(
        matches!(root_err, IdentityError::AatRevoked),
        "expected AatRevoked for root, got {root_err:?}"
    );

    let child_err = h
        .identity()
        .validate_aat(&realm_id, &child.aat, None)
        .expect_err("child must be invalid after parent revocation");
    assert!(
        matches!(child_err, IdentityError::AatRevoked),
        "expected AatRevoked for child, got {child_err:?}"
    );
}

#[tokio::test]
async fn string_constraint_rejected_at_issuance() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let err = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool_with_constraints(
                    "fs",
                    &["invoke"],
                    serde_json::Value::String("basic".to_string()),
                )],
                scope: vec!["fs:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect_err("string constraint must be rejected at issuance");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation for string constraint at issuance, got {err:?}"
    );
}

#[tokio::test]
async fn array_constraint_rejected_at_issuance() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let err = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool_with_constraints(
                    "fs",
                    &["invoke"],
                    serde_json::json!(["read", "write"]),
                )],
                scope: vec!["fs:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect_err("array constraint must be rejected at issuance");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation for array constraint at issuance, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_string_child_constraint_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("fs", &["invoke"])],
                scope: vec!["fs:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT with null constraints");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool_with_constraints(
                    "fs",
                    &["invoke"],
                    serde_json::Value::String("admin".to_string()),
                )],
                scope: vec!["fs:read".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("string child constraint must be rejected");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation for string child constraint, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_same_string_child_constraint_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("fs", &["invoke"])],
                scope: vec!["fs:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT with null constraints");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool_with_constraints(
                    "fs",
                    &["invoke"],
                    serde_json::Value::String("basic".to_string()),
                )],
                scope: vec!["fs:read".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("same string child constraint must be rejected");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation for same-string child constraint, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_widened_string_object_constraint_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool_with_constraints(
                    "http",
                    &["invoke"],
                    serde_json::json!({"allowed_domain": "safe.example.com"}),
                )],
                scope: vec!["http:invoke".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT with object string constraint");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool_with_constraints(
                    "http",
                    &["invoke"],
                    serde_json::json!({"allowed_domain": "attacker.example.com"}),
                )],
                scope: vec!["http:invoke".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("widened string constraint in object must be rejected");

    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation for widened string object constraint, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_equal_string_object_constraint_allowed() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool_with_constraints(
                    "http",
                    &["invoke"],
                    serde_json::json!({"allowed_domain": "safe.example.com"}),
                )],
                scope: vec!["http:invoke".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT with object string constraint");

    h.identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool_with_constraints(
                    "http",
                    &["invoke"],
                    serde_json::json!({"allowed_domain": "safe.example.com"}),
                )],
                scope: vec!["http:invoke".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect("derive AAT with same string constraint must succeed");
}

async fn derive_under_two_key_parent(
    child_constraints: serde_json::Value,
) -> Result<hearth::identity::AatResponse, IdentityError> {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool_with_constraints(
                    "search_files",
                    &["invoke"],
                    serde_json::json!({"max_results": 100, "folder": "inbox"}),
                )],
                scope: vec!["files:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT with two constraints");

    h.identity().derive_aat(
        &realm_id,
        &DeriveAatRequest {
            parent_aat: root.aat,
            tools: vec![tool_with_constraints(
                "search_files",
                &["invoke"],
                child_constraints,
            )],
            scope: vec!["files:read".to_string()],
            aud: None,
            expires_in_secs: Some(60),
        },
    )
}

#[tokio::test]
async fn derive_aat_child_without_parent_constraints_rejected() {
    let err = derive_under_two_key_parent(serde_json::Value::Null)
        .await
        .expect_err("child without the parent's constraints must be refused");
    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_child_missing_one_parent_constraint_rejected() {
    let err = derive_under_two_key_parent(serde_json::json!({"max_results": 50}))
        .await
        .expect_err("child missing a parent constraint key must be refused");
    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_child_empty_constraint_object_rejected() {
    let err = derive_under_two_key_parent(serde_json::json!({}))
        .await
        .expect_err("child with an empty constraint object must be refused");
    assert!(
        matches!(err, IdentityError::AatScopeEscalation),
        "expected AatScopeEscalation, got {err:?}"
    );
}

#[tokio::test]
async fn derive_aat_child_keeping_every_parent_constraint_allowed() {
    let child = derive_under_two_key_parent(serde_json::json!({
        "max_results": 50,
        "folder": "inbox"
    }))
    .await
    .expect("child keeping every parent constraint must be allowed");
    assert_eq!(child.aat.split('.').count(), 3, "child AAT must be a JWT");
}

#[tokio::test]
async fn crafted_aat_tampered_scope_payload_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("search", &["invoke"])],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let parts: Vec<&str> = resp.aat.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 segments");

    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = b64.decode(parts[1]).expect("decode payload");
    let mut claims: serde_json::Value = serde_json::from_slice(&raw).expect("parse claims JSON");

    claims["scope"]
        .as_array_mut()
        .expect("scope is array")
        .push(serde_json::Value::String("admin:write".to_string()));

    let tampered = b64.encode(serde_json::to_vec(&claims).expect("re-serialize"));
    let forged = format!("{}.{}.{}", parts[0], tampered, parts[2]);

    let err = h
        .identity()
        .validate_aat(&realm_id, &forged, None)
        .expect_err("tampered-payload AAT must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for tampered payload, got {err:?}"
    );
}

#[tokio::test]
async fn crafted_aat_forged_chain_depth_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![],
                scope: vec!["x:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let parts: Vec<&str> = resp.aat.split('.').collect();
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = b64.decode(parts[1]).expect("decode payload");
    let mut claims: serde_json::Value = serde_json::from_slice(&raw).expect("parse claims JSON");

    let chain = claims["aat_chain"]
        .as_array_mut()
        .expect("aat_chain is array");
    for i in 0..4usize {
        chain.push(serde_json::Value::String(format!("fake-jti-{i}")));
    }
    let tampered = b64.encode(serde_json::to_vec(&claims).expect("re-serialize"));
    let forged = format!("{}.{}.{}", parts[0], tampered, parts[2]);

    let err = h
        .identity()
        .validate_aat(&realm_id, &forged, None)
        .expect_err("forged chain must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for forged chain, got {err:?}"
    );
}

#[tokio::test]
async fn crafted_aat_cross_signed_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let aat_a = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id: agent_id.clone(),
                tools: vec![tool("search", &["invoke"])],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue AAT A");

    let aat_b = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("admin", &["invoke"])],
                scope: vec!["admin:write".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue AAT B");

    let parts_a: Vec<&str> = aat_a.aat.split('.').collect();
    let parts_b: Vec<&str> = aat_b.aat.split('.').collect();

    let forged = format!("{}.{}.{}", parts_b[0], parts_b[1], parts_a[2]);

    let err = h
        .identity()
        .validate_aat(&realm_id, &forged, None)
        .expect_err("cross-signed AAT must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for cross-signed AAT, got {err:?}"
    );
}

mod proptests {
    use super::*;
    use proptest::prelude::*;

    fn make_harness_sync() -> TestHarness {
        tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(TestHarness::in_process())
            .expect("harness init")
    }

    fn scope_list() -> impl Strategy<Value = Vec<String>> {
        proptest::collection::vec("[a-z]{2,6}:[a-z]{2,8}", 1..=8usize)
            .prop_map(|mut v| {
                v.sort();
                v.dedup();
                v
            })
            .prop_filter("non-empty after dedup", |v| !v.is_empty())
    }

    proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]

        #[test]
        fn aat_attenuation_scope_only_narrows(
            parent_scopes in scope_list(),
            extra_scope in "[a-z]{2,6}:extra[0-9]",
        ) {
            prop_assume!(!parent_scopes.contains(&extra_scope));

            let h = make_harness_sync();
            let realm_id = make_realm(&h);
            let agent_id = make_agent(&h, &realm_id);

            let root = h
                .identity()
                .issue_aat(
                    &realm_id,
                    &IssueAatRequest {
                        agent_id,
                        tools: vec![],
                        scope: parent_scopes.clone(),
                        aud: None,
                        expires_in_secs: Some(3600),
                    },
                )
                .expect("issue root AAT");

            let equal_result = h.identity().derive_aat(
                &realm_id,
                &DeriveAatRequest {
                    parent_aat: root.aat.clone(),
                    tools: vec![],
                    scope: parent_scopes.clone(),
                    aud: None,
                    expires_in_secs: Some(60),
                },
            );
            prop_assert!(
                equal_result.is_ok(),
                "derive with equal scope must succeed; err={equal_result:?}"
            );

            let mut escalated = parent_scopes.clone();
            escalated.push(extra_scope.clone());

            let esc_result = h.identity().derive_aat(
                &realm_id,
                &DeriveAatRequest {
                    parent_aat: root.aat.clone(),
                    tools: vec![],
                    scope: escalated,
                    aud: None,
                    expires_in_secs: Some(60),
                },
            );
            prop_assert!(
                matches!(esc_result, Err(IdentityError::AatScopeEscalation)),
                "derive with extra scope must return AatScopeEscalation; scope={extra_scope}, got={esc_result:?}"
            );
        }
    }
}

#[tokio::test]
async fn crafted_aat_jti_reuse_derive_from_revoked_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let root = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let claims = h
        .identity()
        .validate_aat(&realm_id, &root.aat, None)
        .expect("validate root AAT to extract JTI");
    let jti = claims.jti.clone();

    h.identity()
        .revoke_aat(&realm_id, &jti)
        .expect("revoke root AAT");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: root.aat,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: None,
                expires_in_secs: Some(60),
            },
        )
        .expect_err("derive from revoked parent must be rejected");

    assert!(
        matches!(err, IdentityError::AatRevoked),
        "expected AatRevoked when parent JTI is revoked, got {err:?}"
    );
}

#[tokio::test]
async fn crafted_aat_forged_act_chain_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("search", &["invoke"])],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let parts: Vec<&str> = resp.aat.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 segments");
    let payload_json =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[1])
            .expect("decode payload");
    let mut claims: serde_json::Value =
        serde_json::from_slice(&payload_json).expect("parse claims JSON");

    if let Some(chain) = claims.get_mut("aat_chain").and_then(|v| v.as_array_mut()) {
        chain.insert(0, serde_json::json!("fake-ancestor-jti-00000000"));
    }

    let forged_payload = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        serde_json::to_vec(&claims).expect("re-serialize"),
    );

    let forged = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);

    let err = h
        .identity()
        .validate_aat(&realm_id, &forged, None)
        .expect_err("forged act-chain AAT must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for tampered aat_chain, got {err:?}"
    );
}

#[tokio::test]
async fn forged_aat_signature_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("search", &["invoke"])],
                scope: vec!["search:read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue root AAT");

    let mut parts: Vec<&str> = resp.aat.split('.').collect();
    let mut sig = parts[2].to_string();
    let last = sig.pop().unwrap_or('A');
    sig.push(if last == 'A' { 'B' } else { 'A' });
    parts[2] = &sig;
    let forged = parts.join(".");

    let err = h
        .identity()
        .validate_aat(&realm_id, &forged, None)
        .expect_err("forged AAT must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken for forged AAT, got {err:?}"
    );
}

#[tokio::test]
async fn aat_audience_mismatch_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![tool("send_email", &["invoke"])],
                scope: vec!["email:send".to_string()],
                aud: Some("service-A".to_string()),
                expires_in_secs: Some(300),
            },
        )
        .expect("issue AAT for service-A");

    let err = h
        .identity()
        .validate_aat(&realm_id, &resp.aat, Some("service-B"))
        .expect_err("AAT for service-A must be rejected by service-B");

    assert!(
        matches!(err, IdentityError::AatAudienceMismatch),
        "expected AatAudienceMismatch, got {err:?}"
    );

    h.identity()
        .validate_aat(&realm_id, &resp.aat, Some("service-A"))
        .expect("AAT must be accepted by its intended audience");
}

#[tokio::test]
async fn aat_no_audience_rejects_expected_audience() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id,
                tools: vec![],
                scope: vec![],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect("issue unconstrained AAT");

    let err = h
        .identity()
        .validate_aat(&realm_id, &resp.aat, Some("service-A"))
        .expect_err("unconstrained AAT must not satisfy expected_aud check");

    assert!(
        matches!(err, IdentityError::AatAudienceMismatch),
        "expected AatAudienceMismatch for audience-less token, got {err:?}"
    );

    h.identity()
        .validate_aat(&realm_id, &resp.aat, None)
        .expect("unconstrained AAT must still validate without expected_aud");
}

#[tokio::test]
async fn aat_rejected_after_owning_agent_revoked() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id: agent_id.clone(),
                tools: vec![],
                scope: vec!["read".to_string()],
                aud: None,
                expires_in_secs: Some(3600),
            },
        )
        .expect("issue AAT while the agent is active");

    h.identity()
        .validate_aat(&realm_id, &resp.aat, None)
        .expect("AAT must validate while its agent is active");

    h.identity()
        .revoke_agent(&realm_id, &agent_id, None)
        .expect("revoke agent");

    let err = h
        .identity()
        .validate_aat(&realm_id, &resp.aat, None)
        .expect_err("AAT must not validate once its agent is revoked");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked after agent revocation, got {err:?}"
    );
}

#[tokio::test]
async fn aat_derive_rejected_after_owning_agent_revoked() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let parent = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id: agent_id.clone(),
                tools: vec![],
                scope: vec!["read".to_string(), "write".to_string()],
                aud: None,
                expires_in_secs: Some(3600),
            },
        )
        .expect("issue parent AAT");

    h.identity()
        .revoke_agent(&realm_id, &agent_id, None)
        .expect("revoke agent");

    let err = h
        .identity()
        .derive_aat(
            &realm_id,
            &DeriveAatRequest {
                parent_aat: parent.aat,
                tools: vec![],
                scope: vec!["read".to_string()],
                aud: None,
                expires_in_secs: Some(300),
            },
        )
        .expect_err("a revoked agent must not derive fresh AATs");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked on derive after revocation, got {err:?}"
    );
}

#[tokio::test]
async fn aat_rejected_after_owning_agent_suspended() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let resp = h
        .identity()
        .issue_aat(
            &realm_id,
            &IssueAatRequest {
                agent_id: agent_id.clone(),
                tools: vec![],
                scope: vec!["read".to_string()],
                aud: None,
                expires_in_secs: Some(3600),
            },
        )
        .expect("issue AAT while the agent is active");

    h.identity()
        .suspend_agent(&realm_id, &agent_id, None)
        .expect("suspend agent");

    let err = h
        .identity()
        .validate_aat(&realm_id, &resp.aat, None)
        .expect_err("AAT must not validate while its agent is suspended");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked for a suspended agent, got {err:?}"
    );

    h.identity()
        .reactivate_agent(&realm_id, &agent_id, None)
        .expect("reactivate agent");
    let old = h.identity().validate_aat(&realm_id, &resp.aat, None);
    assert!(
        matches!(old, Err(IdentityError::AatRevoked)),
        "an AAT from before the suspension must stay refused, got {old:?}"
    );
}
