use super::*;

use crate::core::AgentId;
use crate::identity::{AgentOwner, ApprovalRequestStatus, CreateAgentRequest};

fn agent_of(engine: &EmbeddedIdentityEngine, realm: &RealmId, owner: &UserId) -> AgentId {
    engine
        .create_agent(
            realm,
            &CreateAgentRequest {
                display_name: "agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent")
        .id()
        .clone()
}

fn listed(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    status: Option<ApprovalRequestStatus>,
) -> Vec<(String, ApprovalRequestStatus)> {
    let mut items: Vec<_> = engine
        .list_approval_requests(realm, None, status, None, 100)
        .expect("list")
        .items
        .into_iter()
        .map(|r| (r.request_id, r.status))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
}

#[test]
fn an_expired_request_reads_expired_in_get_and_list() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let owner = create_test_user(&engine, &realm);
    let agent = agent_of(&engine, &realm, owner.id());
    let expiring = ask_for_approval(&engine, &realm, &agent, Some(60));
    let lasting = ask_for_approval(&engine, &realm, &agent, Some(3600));

    clock.advance(61 * 1_000_000);

    let status = |id: &str| engine.get_approval_request(&realm, id).expect("get").status;
    assert_eq!(status(&expiring), ApprovalRequestStatus::Expired);
    assert_eq!(status(&lasting), ApprovalRequestStatus::Pending);

    assert_eq!(
        listed(&engine, &realm, Some(ApprovalRequestStatus::Expired)),
        vec![(expiring.clone(), ApprovalRequestStatus::Expired)],
        "?status=expired lists the expired request"
    );
    assert_eq!(
        listed(&engine, &realm, Some(ApprovalRequestStatus::Pending)),
        vec![(lasting.clone(), ApprovalRequestStatus::Pending)],
        "?status=pending no longer lists the expired request"
    );
    let mut all = vec![
        (expiring, ApprovalRequestStatus::Expired),
        (lasting, ApprovalRequestStatus::Pending),
    ];
    all.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(listed(&engine, &realm, None), all, "an unfiltered list");
}

#[test]
fn an_approval_from_before_a_suspension_authorizes_no_call() {
    for suspended in [false, true] {
        let (_dir, engine, clock) = setup_engine();
        clock.advance(1_000_000_000);
        let realm = create_test_realm(&engine);
        let user = deployer(&engine, &realm);
        let agent = agent_of(&engine, &realm, &user);
        let now = || clock.now().as_micros() / 1_000_000;
        let input = crate::identity::CreateApprovalRequestInput {
            call: deploy_call(),
            context: None,
            expires_in_secs: None,
        };
        let before = delegated_claims(&realm, &user, &agent, now());
        let id = engine
            .create_approval_request(&realm, &before, &input)
            .unwrap()
            .request_id;
        engine
            .approve_approval_request(&realm, &id, &some_agent_admin(), Some(3600))
            .unwrap();
        let (_, token) = engine
            .get_approval_request_of_agent(&realm, &agent, &id)
            .unwrap();
        if suspended {
            engine.suspend_agent(&realm, &agent, None).unwrap();
            engine.reactivate_agent(&realm, &agent, None).unwrap();
        }
        clock.advance(120 * 1_000_000);
        let after = delegated_claims(&realm, &user, &agent, now());
        let called =
            engine.authorize_approved_call(&realm, &after, &token.unwrap().token, &deploy_call());
        assert_eq!(called.is_ok(), !suspended, "{called:?}");
    }
}

#[test]
fn an_approval_opens_the_tool_until_its_last_second_only() {
    for (seconds_later, usable) in [(299, true), (300, false), (301, false)] {
        let (_dir, engine, clock) = setup_engine();
        clock.advance(1_000_000_000);
        let realm = create_test_realm(&engine);
        let user = deployer(&engine, &realm);
        let agent = agent_of(&engine, &realm, &user);
        let delegated = || {
            let now = clock.now().as_micros() / 1_000_000;
            delegated_claims(&realm, &user, &agent, now)
        };
        let input = crate::identity::CreateApprovalRequestInput {
            call: deploy_call(),
            context: None,
            expires_in_secs: None,
        };
        let id = engine
            .create_approval_request(&realm, &delegated(), &input)
            .unwrap()
            .request_id;
        engine
            .approve_approval_request(&realm, &id, &some_agent_admin(), Some(300))
            .unwrap();
        let capability = || {
            engine
                .get_approval_request_of_agent(&realm, &agent, &id)
                .unwrap()
                .1
        };
        let token = capability().expect("a capability token").token;

        clock.advance(seconds_later * 1_000_000);
        assert_eq!(capability().is_some(), usable, "after {seconds_later} s");
        let called = engine.authorize_approved_call(&realm, &delegated(), &token, &deploy_call());
        match called {
            Ok(by) => assert!(
                usable && by == crate::identity::ToolCaller::Agent(agent.clone()),
                "after {seconds_later} s"
            ),
            Err(IdentityError::ToolApprovalRequired { .. }) => {
                assert!(!usable, "after {seconds_later} s");
            }
            Err(other) => panic!("after {seconds_later} s: {other:?}"),
        }
    }
}
