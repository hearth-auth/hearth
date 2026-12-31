use super::*;

use crate::core::AgentId;
use crate::identity::clock_guard::ClockGuard;
use crate::identity::realm_rounds::sweep_all_approvals;
use crate::identity::{
    AgentOwner, ApprovalDecider, ApprovalRequest, ApprovalRequestStatus, CreateAgentRequest,
    CreateApprovalRequestInput, RegisterProtectedResourceRequest,
};

struct Asked {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
    realm: RealmId,
    user: UserId,
    agent: AgentId,
}

impl Asked {
    fn new() -> Self {
        let (dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = deployer(&engine, &realm);
        let request = CreateAgentRequest {
            display_name: "agent".to_string(),
            description: None,
            owner: AgentOwner::User(user.clone()),
            capabilities: vec![],
            max_delegation_depth: 1,
            endpoint_url: None,
        };
        let agent = engine
            .create_agent(&realm, &request, None)
            .expect("agent")
            .id()
            .clone();
        Self {
            _dir: dir,
            engine,
            clock,
            realm,
            user,
            agent,
        }
    }

    fn claims(&self) -> TokenClaims {
        let now = self.clock.now().as_micros() / 1_000_000;
        delegated_claims(&self.realm, &self.user, &self.agent, now)
    }

    fn ask(&self, context: Option<String>) -> Result<ApprovalRequest, IdentityError> {
        let input = CreateApprovalRequestInput {
            call: deploy_call(),
            context,
            expires_in_secs: None,
        };
        self.engine
            .create_approval_request(&self.realm, &self.claims(), &input)
    }

    fn asked(&self) -> String {
        self.ask(None).expect("approval request").request_id
    }

    fn approve(&self, id: &str) -> Result<ApprovalRequest, IdentityError> {
        let user = ApprovalDecider::User(self.user.clone());
        self.engine
            .approve_approval_request(&self.realm, id, &user, Some(3600))
    }

    fn capability(&self, id: &str) -> String {
        self.engine
            .get_approval_request_of_agent(&self.realm, &self.agent, id)
            .expect("approval request")
            .1
            .expect("a capability token")
            .token
    }
}

#[test]
fn the_context_of_a_request_has_at_most_2_kib() {
    let asked = Asked::new();
    assert_eq!(
        asked
            .ask(Some("x".repeat(2048)))
            .expect("2 KiB")
            .context
            .map(|c| c.len()),
        Some(2048)
    );
    let refused = asked.ask(Some("x".repeat(2049)));
    assert!(
        matches!(refused, Err(IdentityError::InvalidInput { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_decision_after_the_end_says_that_the_request_expired() {
    let asked = Asked::new();
    let id = asked.asked();
    asked.clock.advance(3601 * 1_000_000);
    let late = asked.approve(&id);
    assert!(
        matches!(late, Err(IdentityError::ApprovalRequestExpired)),
        "{late:?}"
    );
}

#[test]
fn an_approval_after_a_suspension_opens_the_tool() {
    let asked = Asked::new();
    asked
        .engine
        .suspend_agent(&asked.realm, &asked.agent, None)
        .expect("suspend");
    asked
        .engine
        .reactivate_agent(&asked.realm, &asked.agent, None)
        .expect("reactivate");
    asked.clock.advance(120 * 1_000_000);
    let id = asked.asked();
    asked.approve(&id).expect("approve");
    let token = asked.capability(&id);
    let by = asked
        .engine
        .authorize_approved_call(&asked.realm, &asked.claims(), &token, &deploy_call())
        .expect("the call");
    assert_eq!(by, crate::identity::ToolCaller::Agent(asked.agent));
}

#[test]
fn a_capability_token_counts_only_while_its_request_is_approved() {
    let asked = Asked::new();
    let id = asked.asked();
    asked.approve(&id).expect("approve");
    let token = asked.capability(&id);
    let approval = || {
        asked
            .engine
            .approval_of_capability_token(&asked.realm, &token)
            .expect("lookup")
            .map(|record| record.request_id)
    };
    assert_eq!(approval(), Some(id.clone()));

    let mut record = asked
        .engine
        .get_approval_request(&asked.realm, &id)
        .expect("record");
    record.status = ApprovalRequestStatus::Denied;
    let row = serde_json::to_vec(&record).expect("row");
    asked
        .engine
        .storage
        .put(&asked.realm, &keys::encode_approval_request_id(&id), &row)
        .expect("write the row");
    assert_eq!(approval(), None);
}

#[test]
fn the_last_page_of_requests_has_no_cursor() {
    let asked = Asked::new();
    let mut ids = [asked.asked(), asked.asked(), asked.asked()];
    ids.sort();
    let page = |cursor: Option<&str>, limit| {
        let page = asked
            .engine
            .list_approval_requests(&asked.realm, None, None, cursor, limit)
            .expect("list");
        let of_page: Vec<String> = page.items.into_iter().map(|r| r.request_id).collect();
        (of_page, page.next_cursor)
    };
    assert_eq!(page(None, 2), (ids[..2].to_vec(), Some(ids[1].clone())));
    assert_eq!(page(Some(&ids[1]), 2), (ids[2..].to_vec(), None));
    assert_eq!(page(None, 3), (ids.to_vec(), None));
}

#[test]
fn the_cleanup_removes_index_rows_of_requests_that_do_not_wait() {
    let asked = Asked::new();
    let (waiting, ended) = (asked.asked(), asked.asked());
    let storage = &asked.engine.storage;
    let mut record = asked
        .engine
        .get_approval_request(&asked.realm, &ended)
        .expect("record");
    record.status = ApprovalRequestStatus::Denied;
    let row = serde_json::to_vec(&record).expect("row");
    storage
        .put(
            &asked.realm,
            &keys::encode_approval_request_id(&ended),
            &row,
        )
        .expect("end one request");
    storage
        .put(
            &asked.realm,
            &keys::encode_approval_request_pending("gone"),
            b"",
        )
        .expect("a row without a request");
    let mut outbox = keys::approval_webhook_outbox_scan_prefix();
    outbox.extend_from_slice(waiting.as_bytes());
    storage
        .put(&asked.realm, &outbox, b"{}")
        .expect("an old row of the outbox");

    let sweep = || {
        asked
            .engine
            .sweep_approval_requests(&asked.realm)
            .expect("sweep")
    };
    assert_eq!(sweep(), 3);
    assert_eq!(sweep(), 0);
    let has = |key: &[u8]| storage.get(&asked.realm, key).expect("get").is_some();
    assert!(has(&keys::encode_approval_request_pending(&waiting)));
    assert!(!has(&keys::encode_approval_request_pending(&ended)));
    assert!(!has(&outbox));
}

#[test]
fn a_waiting_request_is_listed_again_after_a_clock_ahead_is_corrected() {
    const DAY: i64 = 86_400 * 1_000_000;
    let (_dir, engine, clock, audit) = setup_engine_with_audit();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);
    let user = deployer(&engine, &realm);
    let request = CreateAgentRequest {
        display_name: "agent".to_string(),
        description: None,
        owner: AgentOwner::User(user.clone()),
        capabilities: vec![],
        max_delegation_depth: 1,
        endpoint_url: None,
    };
    let agent = engine.create_agent(&realm, &request, None).expect("agent");
    let now = clock.now().as_micros() / 1_000_000;
    let claims = delegated_claims(&realm, &user, agent.id(), now);
    let input = CreateApprovalRequestInput {
        call: deploy_call(),
        context: None,
        expires_in_secs: None,
    };
    let asked = engine.create_approval_request(&realm, &claims, &input);
    let id = asked.expect("approval request").request_id;
    let guard = ClockGuard::new(
        Arc::clone(&engine.storage),
        Arc::clone(&engine) as Arc<dyn IdentityEngine>,
        audit as Arc<dyn AuditEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    assert!(guard.may_delete_by_age());

    clock.advance(100 * DAY);
    sweep_all_approvals(engine.as_ref(), &guard);
    clock.advance(-100 * DAY);

    let waiting = Some(ApprovalRequestStatus::Pending);
    let listed = engine.list_approval_requests(&realm, Some(&user), waiting, None, 10);
    let listed: Vec<_> = listed
        .expect("list")
        .items
        .into_iter()
        .map(|request| request.request_id)
        .collect();
    assert_eq!(listed, [id]);
}

#[test]
fn a_protected_resource_answers_with_the_address_it_was_registered_with() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let request = RegisterProtectedResourceRequest {
        resource_uri: "https://tools.example.com/mcp".to_string(),
        display_name: "Tools".to_string(),
        scopes: Vec::new(),
        required_claims: Vec::new(),
        introspection_client_id: None,
    };
    engine
        .register_protected_resource(&realm, &request)
        .expect("resource");
    assert_eq!(
        engine
            .canonical_protected_resource(&realm, "https://tools.example.com/mcp")
            .expect("canonical"),
        "https://tools.example.com/mcp"
    );
}
