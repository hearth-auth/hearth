use super::*;
use crate::core::AgentId;
use crate::identity::types::{ApprovalRequestStatus, CreateApprovalRequestInput, ListAgentsQuery};
use crate::identity::{AgentOwner, AgentStatus, CreateAgentRequest};

const PAGE: usize = 5;
const CROWD: usize = 3 * PAGE;

struct Realm {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
    id: RealmId,
    owner: AgentOwner,
}

fn realm() -> Realm {
    let (dir, engine, clock) = setup_engine();
    let id = create_test_realm(&engine);
    let owner = AgentOwner::User(create_test_user(&engine, &id).id().clone());
    Realm {
        _dir: dir,
        engine,
        clock,
        id,
        owner,
    }
}

impl Realm {
    fn agent(&self, capability: Option<&str>) -> AgentId {
        self.engine
            .create_agent(
                &self.id,
                &CreateAgentRequest {
                    display_name: "worker".to_string(),
                    description: None,
                    owner: self.owner.clone(),
                    capabilities: capability.map(str::to_string).into_iter().collect(),
                    max_delegation_depth: 1,
                    endpoint_url: None,
                },
                None,
            )
            .unwrap()
            .id()
            .clone()
    }

    fn ask(&self, agent: &AgentId, expires_in_secs: i64) -> String {
        self.engine
            .create_approval_request(
                &self.id,
                &CreateApprovalRequestInput {
                    agent_id: agent.clone(),
                    tool: "mail".to_string(),
                    action: "send".to_string(),
                    context: serde_json::json!({}),
                    delegation_chain: vec![],
                    expires_in_secs: Some(expires_in_secs),
                },
            )
            .unwrap()
            .request_id
    }

    fn requests(&self, status: &ApprovalRequestStatus) -> Vec<String> {
        let mut found = vec![];
        let mut cursor = None;
        loop {
            let page = self
                .engine
                .list_approval_requests(&self.id, Some(status.clone()), cursor.as_deref(), PAGE)
                .unwrap();
            assert!(page.items.len() <= PAGE);
            found.extend(page.items.into_iter().map(|r| r.request_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                return found;
            }
        }
    }

    fn agents(&self, query: &ListAgentsQuery) -> Vec<AgentId> {
        let mut found = vec![];
        let mut cursor = None;
        loop {
            let page = self
                .engine
                .list_agents(&self.id, query, cursor.as_deref(), PAGE)
                .unwrap();
            assert!(page.items.len() <= PAGE);
            found.extend(page.items.iter().map(|a| a.id().clone()));
            cursor = page.next_cursor;
            if cursor.is_none() {
                return found;
            }
        }
    }
}

#[test]
fn a_waiting_request_is_listed_behind_a_page_of_expired_ones() {
    let r = realm();
    let agent = r.agent(None);
    let mut expired: Vec<String> = (0..CROWD).map(|_| r.ask(&agent, 1)).collect();
    expired.sort();
    r.clock.advance(2_000_000);
    let waiting = loop {
        let id = r.ask(&agent, 3_600);
        if id > expired[PAGE] {
            break id;
        }
    };
    let listed = r.requests(&ApprovalRequestStatus::Pending);
    assert!(listed.contains(&waiting), "{waiting} not in {listed:?}");
}

#[test]
fn a_denied_request_is_listed_wherever_it_sorts() {
    let r = realm();
    let agent = r.agent(None);
    for _ in 0..CROWD {
        r.ask(&agent, 3_600);
    }
    let mut ids = r.requests(&ApprovalRequestStatus::Pending);
    assert_eq!(ids.len(), CROWD, "every waiting request is listed once");
    ids.sort();
    let last = ids.pop().unwrap();
    r.engine.deny_approval_request(&r.id, &last, None).unwrap();
    assert_eq!(r.requests(&ApprovalRequestStatus::Denied), [last]);
}

#[test]
fn a_list_goes_on_when_the_request_of_its_cursor_is_decided() {
    let r = realm();
    let agent = r.agent(None);
    for _ in 0..CROWD {
        r.ask(&agent, 3_600);
    }
    let list = |cursor: Option<&str>| {
        r.engine
            .list_approval_requests(&r.id, Some(ApprovalRequestStatus::Pending), cursor, PAGE)
            .unwrap()
    };
    let first = list(None);
    let cursor = first.next_cursor.unwrap();
    r.engine
        .deny_approval_request(&r.id, &cursor, None)
        .unwrap();
    let second = list(Some(&cursor));
    assert!(second.items.iter().all(|r| r.request_id > cursor));
}

#[test]
fn a_filtered_agent_list_reaches_every_match() {
    let r = realm();
    let mut agents: Vec<AgentId> = (0..CROWD).map(|_| r.agent(None)).collect();
    agents.sort_by_key(|a| *a.as_uuid());
    let last = agents.pop().unwrap();
    r.engine.suspend_agent(&r.id, &last, None).unwrap();
    for owner_id in [None, Some(r.owner.clone())] {
        let query = ListAgentsQuery {
            owner_id,
            status: Some(AgentStatus::Suspended),
            ..ListAgentsQuery::default()
        };
        assert_eq!(r.agents(&query), std::slice::from_ref(&last));
    }
    let skilled = loop {
        let id = r.agent(Some("search"));
        if id.as_uuid() > agents[PAGE].as_uuid() {
            break id;
        }
    };
    let listed = r.agents(&ListAgentsQuery {
        capability: Some("search".to_string()),
        ..ListAgentsQuery::default()
    });
    assert!(listed.contains(&skilled));
    assert_eq!(
        r.agents(&ListAgentsQuery::default()).len(),
        agents.len() + 1 + listed.len()
    );
}
