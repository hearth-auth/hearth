use hearth_test_support::common;

use std::sync::Arc;

use common::TestHarness;
use hearth::core::AgentId;
use hearth::identity::{
    AgentOwner, ApprovalRequestStatus, CreateAgentRequest, CreateApprovalRequestInput,
    CreateRealmRequest, CreateUserRequest, IdentityError,
};

fn make_realm(h: &TestHarness) -> hearth::core::RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("appr-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_agent(h: &TestHarness, realm_id: &hearth::core::RealmId) -> AgentId {
    let owner = h
        .identity()
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("agent-owner-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Agent Owner".to_string(),
                ..Default::default()
            },
        )
        .expect("create owner user");

    h.identity()
        .create_agent(
            realm_id,
            &CreateAgentRequest {
                display_name: "test-agent".to_string(),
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

#[tokio::test]
async fn create_approval_request_returns_pending() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "delete_file".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({"reason": "user requested file deletion"}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };

    let result = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create_approval_request should succeed");

    assert_eq!(result.status, ApprovalRequestStatus::Pending);
    assert_eq!(result.tool, "delete_file");
    assert_eq!(result.action, "invoke");
    assert_ne!(result.request_id, "");
}

#[tokio::test]
async fn get_approval_request_returns_created_request() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "send_email".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: Some(3600),
    };

    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    let fetched = h
        .identity()
        .get_approval_request(&realm_id, &created.request_id)
        .expect("get");

    assert_eq!(fetched.request_id, created.request_id);
    assert_eq!(fetched.status, ApprovalRequestStatus::Pending);
}

#[tokio::test]
async fn approve_request_issues_capability_token() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "delete_file".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");

    let response = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect("approve");

    assert_eq!(response.status, ApprovalRequestStatus::Approved);
    let cap = response
        .capability_token
        .expect("capability token should be present");
    assert_ne!(cap.token, "");
    assert!(cap.expires_in_secs <= 300);
    assert!(cap.expires_in_secs > 0);
}

#[tokio::test]
async fn capability_token_ttl_capped_at_1h() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "dangerous_op".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");

    let response = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, Some(7200))
        .expect("approve with long TTL");

    let cap = response.capability_token.expect("capability token");
    assert!(
        cap.expires_in_secs <= 3600,
        "capability TTL must be capped at 1h (3600s), got {}",
        cap.expires_in_secs
    );
}

#[tokio::test]
async fn deny_request_transitions_to_denied() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "delete_file".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");

    let response = h
        .identity()
        .deny_approval_request(
            &realm_id,
            &created.request_id,
            Some("policy violation".to_string()),
        )
        .expect("deny");

    assert_eq!(response.status, ApprovalRequestStatus::Denied);
    assert!(response.capability_token.is_none());
}

#[tokio::test]
async fn cannot_approve_already_approved_request() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "send_email".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    h.identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect("first approve");

    let result = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None);
    assert!(
        matches!(result, Err(IdentityError::ApprovalRequestNotPending { .. })),
        "re-approving must return ApprovalRequestNotPending"
    );
}

#[tokio::test]
async fn cannot_deny_already_denied_request() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "send_email".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    h.identity()
        .deny_approval_request(&realm_id, &created.request_id, None)
        .expect("first deny");

    let result = h
        .identity()
        .deny_approval_request(&realm_id, &created.request_id, None);
    assert!(
        matches!(result, Err(IdentityError::ApprovalRequestNotPending { .. })),
        "re-denying must return ApprovalRequestNotPending"
    );
}

#[tokio::test]
async fn cannot_approve_denied_request() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "delete_file".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    h.identity()
        .deny_approval_request(&realm_id, &created.request_id, None)
        .expect("deny");

    let result = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None);
    assert!(
        matches!(result, Err(IdentityError::ApprovalRequestNotPending { .. })),
        "approving a denied request must return ApprovalRequestNotPending"
    );
}

#[tokio::test]
async fn get_nonexistent_request_returns_error() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);

    let result = h
        .identity()
        .get_approval_request(&realm_id, "nonexistent-request-id");
    assert!(
        matches!(result, Err(IdentityError::ApprovalRequestNotFound)),
        "non-existent approval request must return ApprovalRequestNotFound"
    );
}

#[tokio::test]
async fn list_approval_requests_returns_pending() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    for tool in ["send_email", "delete_file", "search_db"] {
        let req = CreateApprovalRequestInput {
            agent_id: agent_id.clone(),
            tool: tool.to_string(),
            action: "invoke".to_string(),
            context: serde_json::json!({}),
            delegation_chain: vec![],
            expires_in_secs: None,
        };
        h.identity()
            .create_approval_request(&realm_id, &req)
            .expect("create");
    }

    let list = h
        .identity()
        .list_approval_requests(&realm_id, Some(ApprovalRequestStatus::Pending), None, 10)
        .expect("list");

    assert_eq!(list.items.len(), 3);
    assert!(list
        .items
        .iter()
        .all(|r| r.status == ApprovalRequestStatus::Pending));
}

#[tokio::test]
async fn missing_capability_token_returns_tool_approval_required() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "delete_file".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    h.identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");

    let result = h.identity().validate_capability_token(
        &realm_id,
        "not-a-real-token",
        "delete_file",
        "invoke",
        "test-caller",
    );
    assert!(
        matches!(
            result,
            Err(IdentityError::ToolApprovalRequired { ref tool }) if tool == "delete_file"
        ),
        "missing/invalid token must return ToolApprovalRequired, got: {result:?}"
    );
}

#[tokio::test]
async fn capability_token_single_use_enforcement() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let agent_sub = agent_id.as_uuid().to_string();

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "send_email".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    let response = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect("approve");
    let cap = response.capability_token.expect("capability token present");

    let first = h.identity().validate_capability_token(
        &realm_id,
        &cap.token,
        "send_email",
        "invoke",
        &agent_sub,
    );
    assert!(
        first.is_ok(),
        "first use of valid capability token must succeed, got: {first:?}"
    );

    let second = h.identity().validate_capability_token(
        &realm_id,
        &cap.token,
        "send_email",
        "invoke",
        &agent_sub,
    );
    assert!(
        matches!(
            second,
            Err(IdentityError::ToolApprovalRequired { ref tool }) if tool == "send_email"
        ),
        "replayed capability token must return ToolApprovalRequired, got: {second:?}"
    );
}

#[tokio::test]
async fn failed_caller_binding_does_not_consume_capability_jti() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let agent_sub = agent_id.as_uuid().to_string();

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "send_email".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    let response = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect("approve");
    let cap = response.capability_token.expect("capability token present");

    let wrong_caller = uuid::Uuid::new_v4().to_string();
    let griefing_attempt = h.identity().validate_capability_token(
        &realm_id,
        &cap.token,
        "send_email",
        "invoke",
        &wrong_caller,
    );
    assert!(
        matches!(
            griefing_attempt,
            Err(IdentityError::ToolApprovalRequired { ref tool }) if tool == "send_email"
        ),
        "wrong caller must be rejected by caller binding, got: {griefing_attempt:?}"
    );

    let legitimate = h.identity().validate_capability_token(
        &realm_id,
        &cap.token,
        "send_email",
        "invoke",
        &agent_sub,
    );
    assert!(
        legitimate.is_ok(),
        "legitimate caller's use must succeed after a failed caller-binding attempt \
         (JTI must not be spent on failure), got: {legitimate:?}"
    );
}

#[tokio::test]
async fn concurrent_approve_issues_exactly_one_token() {
    let h = Arc::new(TestHarness::in_process().await.expect("harness init"));
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "concurrent_op".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    let request_id = created.request_id.clone();

    let handles: Vec<_> = (0..10)
        .map(|_| {
            let identity = h.identity_arc();
            let realm_id = realm_id.clone();
            let request_id = request_id.clone();
            tokio::task::spawn_blocking(move || {
                identity.approve_approval_request(&realm_id, &request_id, None)
            })
        })
        .collect();

    let mut successes = 0u32;
    let mut not_pending = 0u32;
    for handle in handles {
        match handle.await.expect("task did not panic") {
            Ok(_) => successes += 1,
            Err(IdentityError::ApprovalRequestNotPending { .. }) => not_pending += 1,
            Err(e) => panic!("unexpected error from concurrent approve: {e:?}"),
        }
    }

    assert_eq!(successes, 1, "exactly one concurrent approve must succeed");
    assert_eq!(
        not_pending, 9,
        "the remaining 9 must return ApprovalRequestNotPending"
    );
}

#[tokio::test]
async fn capability_token_tool_mismatch_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let agent_sub = agent_id.as_uuid().to_string();

    let req = CreateApprovalRequestInput {
        agent_id,
        tool: "send_email".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({}),
        delegation_chain: vec![],
        expires_in_secs: None,
    };
    let created = h
        .identity()
        .create_approval_request(&realm_id, &req)
        .expect("create");
    let response = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect("approve");
    let cap = response.capability_token.expect("capability token");

    let result = h.identity().validate_capability_token(
        &realm_id,
        &cap.token,
        "delete_file",
        "invoke",
        &agent_sub,
    );
    assert!(
        matches!(result, Err(IdentityError::ToolApprovalRequired { .. })),
        "token for send_email must not authorize delete_file: {result:?}"
    );
}

#[tokio::test]
async fn approve_rejected_when_agent_revoked_after_request() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let created = h
        .identity()
        .create_approval_request(
            &realm_id,
            &CreateApprovalRequestInput {
                agent_id: agent_id.clone(),
                tool: "delete_file".to_string(),
                action: "invoke".to_string(),
                context: serde_json::Value::Null,
                delegation_chain: vec![],
                expires_in_secs: Some(600),
            },
        )
        .expect("create approval request");

    h.identity()
        .revoke_agent(&realm_id, &agent_id, None)
        .expect("revoke agent");

    let err = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect_err("approving a revoked agent's request must fail");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked, got {err:?}"
    );

    let after = h
        .identity()
        .get_approval_request(&realm_id, &created.request_id)
        .expect("reload request");
    assert_eq!(
        after.status,
        ApprovalRequestStatus::Pending,
        "a refused approval must leave the request Pending"
    );
}

#[tokio::test]
async fn approve_rejected_when_agent_suspended() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let created = h
        .identity()
        .create_approval_request(
            &realm_id,
            &CreateApprovalRequestInput {
                agent_id: agent_id.clone(),
                tool: "send_email".to_string(),
                action: "invoke".to_string(),
                context: serde_json::Value::Null,
                delegation_chain: vec![],
                expires_in_secs: Some(600),
            },
        )
        .expect("create approval request");

    h.identity()
        .suspend_agent(&realm_id, &agent_id, None)
        .expect("suspend agent");

    let err = h
        .identity()
        .approve_approval_request(&realm_id, &created.request_id, None)
        .expect_err("approving a suspended agent's request must fail");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked for suspended agent, got {err:?}"
    );
}

#[tokio::test]
async fn create_approval_request_rejected_for_revoked_agent() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    h.identity()
        .revoke_agent(&realm_id, &agent_id, None)
        .expect("revoke agent");

    let err = h
        .identity()
        .create_approval_request(
            &realm_id,
            &CreateApprovalRequestInput {
                agent_id,
                tool: "delete_file".to_string(),
                action: "invoke".to_string(),
                context: serde_json::Value::Null,
                delegation_chain: vec![],
                expires_in_secs: Some(600),
            },
        )
        .expect_err("a revoked agent must not queue approval requests");
    assert!(
        matches!(err, IdentityError::AgentRevoked),
        "expected AgentRevoked, got {err:?}"
    );
}

#[tokio::test]
async fn create_approval_request_rejected_for_unknown_agent() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);

    let err = h
        .identity()
        .create_approval_request(
            &realm_id,
            &CreateApprovalRequestInput {
                agent_id: AgentId::generate(),
                tool: "delete_file".to_string(),
                action: "invoke".to_string(),
                context: serde_json::Value::Null,
                delegation_chain: vec![],
                expires_in_secs: Some(600),
            },
        )
        .expect_err("an unknown agent must not queue approval requests");
    assert!(
        matches!(err, IdentityError::AgentNotFound),
        "expected AgentNotFound, got {err:?}"
    );
}

#[tokio::test]
async fn a_revoked_agents_capability_token_stops_working() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let agent_sub = agent_id.as_uuid().to_string();

    let mut tokens = Vec::new();
    for _ in 0..2 {
        let created = h
            .identity()
            .create_approval_request(
                &realm_id,
                &CreateApprovalRequestInput {
                    agent_id: agent_id.clone(),
                    tool: "send_email".to_string(),
                    action: "invoke".to_string(),
                    context: serde_json::json!({}),
                    delegation_chain: vec![],
                    expires_in_secs: None,
                },
            )
            .expect("create approval request");
        let response = h
            .identity()
            .approve_approval_request(&realm_id, &created.request_id, None)
            .expect("approve");
        tokens.push(response.capability_token.expect("capability token").token);
    }

    assert!(
        h.identity()
            .validate_capability_token(&realm_id, &tokens[0], "send_email", "invoke", &agent_sub)
            .is_ok(),
        "precondition: an active agent's capability token must be honoured"
    );

    h.identity()
        .revoke_agent(&realm_id, &agent_id, None)
        .expect("revoke agent");

    let after = h.identity().validate_capability_token(
        &realm_id,
        &tokens[1],
        "send_email",
        "invoke",
        &agent_sub,
    );
    assert!(
        matches!(after, Err(IdentityError::ToolApprovalRequired { ref tool }) if tool == "send_email"),
        "a revoked agent's unspent capability token must be refused; got: {after:?}"
    );
}
