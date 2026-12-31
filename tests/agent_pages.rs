use std::sync::Arc;

use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{AgentId, ClientId, Clock, FakeClock, RealmId, SystemClock, UserId};
use hearth::identity::{
    AgentOwner, AgentStatus, CreateAgentRequest, CreateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth_test_support::pages::{operator, signed_in, Page, Pages};
use hearth_test_support::{approvals, common};
use reqwest::StatusCode;

const TOOL: &str = "tool.mail.invoke_with_approval";

struct Fixture {
    h: common::TestHarness,
    clock: Arc<FakeClock>,
    pages: Pages,
    realm: RealmId,
    base: String,
    user: UserId,
    email: String,
    operator: UserId,
    admin: String,
}

async fn fixture(identity: bool, approval: bool) -> Fixture {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let h = common::TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .unwrap();
    let name = format!("agents-{}", uuid::Uuid::new_v4());
    let request = CreateRealmRequest {
        name: name.clone(),
        config: None,
    };
    let realm = h.identity().create_realm(&request).unwrap().id().clone();
    let user = approvals::user_with(h.identity(), h.rbac(), &realm, TOOL);
    let stored = h.identity().get_user(&realm, &user).unwrap().unwrap();
    let (operator, admin) = operator(&h);
    Fixture {
        pages: Pages::new(&h, identity, approval),
        realm,
        base: format!("/ui/admin/realms/{name}"),
        user,
        email: stored.email().to_string(),
        operator,
        admin,
        h,
        clock,
    }
}

impl Fixture {
    fn agent(&self, name: &str) -> AgentId {
        let request = CreateAgentRequest {
            display_name: name.into(),
            description: None,
            owner: AgentOwner::User(self.user.clone()),
            capabilities: vec![],
            max_delegation_depth: 1,
            endpoint_url: None,
        };
        let made = self.h.identity().create_agent(&self.realm, &request, None);
        made.unwrap().id().clone()
    }

    fn status(&self, id: &AgentId) -> AgentStatus {
        let agent = self.h.identity().get_agent(&self.realm, id);
        agent.unwrap().unwrap().status()
    }

    async fn console(&self, path: &str) -> Page {
        self.pages
            .get(&self.admin, &format!("{}{path}", self.base))
            .await
    }

    async fn press(&self, path: &str, form: &str) -> Page {
        self.pages
            .post(&self.admin, &format!("{}{path}", self.base), form)
            .await
    }

    async fn account(&self, path: &str) -> Page {
        let cookie = signed_in(&self.h, &self.realm, &self.user);
        self.pages.get(&cookie, path).await
    }

    fn use_secret(&self, id: &AgentId, secret: &str) {
        let request = hearth::identity::ClientCredentialsRequest {
            client_id: ClientId::new(*id.as_uuid()),
            client_secret: Some(secret.to_string()),
            scope: None,
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        };
        self.h
            .identity()
            .client_credentials_token(&self.realm, &request)
            .expect("the shown secret works");
    }
}

fn shown_secret(html: &str) -> Option<&str> {
    let (_, after) = html.split_once("data-testid=\"agent-secret\"")?;
    let (_, code) = after.split_once("<code")?;
    let (_, code) = code.split_once('>')?;
    code.split('<').next()
}

#[tokio::test]
async fn a_switched_off_part_has_no_page_and_no_link() {
    let paths = ["/ui/account/approvals", "/ui/account/approvals/x"];
    for (identity, approval) in [(false, false), (true, false), (false, true), (true, true)] {
        let f = fixture(identity, approval).await;
        let wanted = |on: bool| {
            if on {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        };
        let account = f.account("/ui/account").await;
        assert_eq!(account.status, StatusCode::OK);
        let links = |text: &str| account.html.contains(text);
        assert_eq!(links("href=\"/ui/consent/delegations\""), identity);
        assert_eq!(links("href=\"/ui/account/approvals\""), approval);
        assert_eq!(links("Agent Delegations"), identity || approval);
        assert_eq!(f.account(paths[0]).await.status, wanted(approval));
        assert_eq!(f.account(paths[1]).await.status, StatusCode::NOT_FOUND);
        assert_eq!(f.console("/approvals").await.status, wanted(approval));
        assert_eq!(f.console("/agents").await.status, wanted(identity));
        assert_eq!(f.console("/agents/new").await.status, wanted(identity));
        let delegations = f.account("/ui/consent/delegations").await;
        assert_eq!(delegations.status, StatusCode::OK);
        let nav = f.pages.get(&f.admin, "/ui/admin/api/nav/realms").await;
        let nav: serde_json::Value = serde_json::from_str(&nav.html).unwrap();
        assert_eq!(
            (&nav["agents"], &nav["approvals"]),
            (&identity.into(), &approval.into())
        );
    }
}

#[tokio::test]
async fn an_operator_creates_an_agent_and_sees_its_secret_once() {
    let f = fixture(true, true).await;
    let form = format!(
        "display_name=Mail+helper&description=Sorts+mail&owner={}&scopes=openid&\
         max_delegation_depth=2&endpoint_url=https%3A%2F%2Fagent.example.com%2Fa2a",
        f.email.replace('@', "%40")
    );
    let made = f.press("/agents/new", &form).await;
    assert_eq!(made.status, StatusCode::SEE_OTHER, "{}", made.html);
    let id = made.location().rsplit('/').next().unwrap().to_string();
    let agent = AgentId::new(id.parse().unwrap());

    let first = f.console(&format!("/agents/{id}")).await;
    let secret = shown_secret(&first.html).expect("the secret").to_string();
    for text in [
        "Mail helper",
        "Sorts mail",
        f.email.as_str(),
        id.as_str(),
        "openid",
        "Client secret",
        "https://agent.example.com/a2a",
    ] {
        assert!(first.html.contains(text), "{text}");
    }
    f.use_secret(&agent, &secret);
    let second = f.console(&format!("/agents/{id}")).await;
    assert_eq!(shown_secret(&second.html), None);
    assert!(!second.html.contains(&secret));

    let list = f.console("/agents").await.html;
    for text in ["Mail helper", f.email.as_str(), "Active"] {
        assert!(list.contains(text), "{text}");
    }

    let app = f.console(&format!("/applications/{id}")).await.html;
    let page = format!("{}/agents/{id}\"", f.base);
    assert!(app.contains(&page) && !app.contains("/v1/agents"));
    assert!(f.console("/applications").await.html.contains(&page));

    let mut query = AuditQuery::for_realm(f.realm.clone());
    query.action = Some(AuditAction::AgentCreated);
    let events = f.h.audit().query(&query).unwrap();
    let actors: Vec<_> = events.into_iter().map(|event| event.actor).collect();
    assert_eq!(actors, [f.operator.as_uuid().to_string()]);
}

#[tokio::test]
async fn a_refused_agent_form_keeps_what_was_typed() {
    let f = fixture(true, true).await;
    let good = f.email.replace('@', "%40");
    for (owner, scopes, depth, problem) in [
        ("nobody%40example.com", "", "1", "No user of this realm"),
        ("no-such-org", "", "1", "no organization has this slug"),
        (&good, "not:a:scope", "1", "not:a:scope"),
        (&good, "", "many", "whole number"),
        (&good, "", "99", "max_delegation_depth"),
    ] {
        let form = format!(
            "display_name=Kept+name&owner={owner}&scopes={scopes}&max_delegation_depth={depth}"
        );
        let page = f.press("/agents/new", &form).await;
        assert_eq!(page.status, StatusCode::OK, "{problem}");
        assert!(page.html.contains(problem), "{problem}: {}", page.html);
        assert!(page.html.contains("value=\"Kept name\""), "{problem}");
    }
    assert!(f.console("/agents").await.html.contains("no-agents"));
}

#[tokio::test]
async fn an_operator_suspends_reactivates_revokes_and_deletes_an_agent() {
    let f = fixture(true, true).await;
    let id = f.agent("Mail helper");
    let path = format!("/agents/{}", id.as_uuid());
    let unsigned = f.pages.get("", &format!("{}{path}", f.base)).await;
    assert_ne!(unsigned.status, StatusCode::OK);

    let answer = f.press(&format!("{path}/suspend"), "").await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(f.status(&id), AgentStatus::Suspended);
    let suspended = f.console("/agents?status=suspended").await.html;
    assert!(suspended.contains("Mail helper"));
    let active = f.console("/agents?status=active").await.html;
    assert!(!active.contains("Mail helper"));

    f.press(&format!("{path}/reactivate"), "").await;
    assert_eq!(f.status(&id), AgentStatus::Active);

    f.press(&format!("{path}/secret"), "").await;
    let page = f.console(&path).await.html;
    let secret = shown_secret(&page).expect("a new secret").to_string();
    f.clock.advance(62_000_000);
    f.use_secret(&id, &secret);

    f.press(&format!("{path}/revoke"), "").await;
    assert_eq!(f.status(&id), AgentStatus::Revoked);
    let page = f.console(&path).await.html;
    assert!(page.contains("Revoked") && !page.contains("/reactivate\""));

    let gone = f.press(&format!("{path}/delete"), "").await;
    assert_eq!(gone.location(), format!("{}/agents", f.base));
    assert_eq!(f.console(&path).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_agent_change_needs_the_form_token() {
    let f = fixture(true, true).await;
    let id = f.agent("Mail helper");
    let path = format!("{}/agents/{}/delete", f.base, id.as_uuid());
    let cookie = f.admin.replace("page-csrf", "another");
    let refused = f.pages.post(&cookie, &path, "").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(f.status(&id), AgentStatus::Active);
}

#[tokio::test]
async fn the_list_says_why_an_agent_is_not_served_and_has_pages() {
    let f = fixture(true, true).await;
    for n in 0..27 {
        f.agent(&format!("Agent {n:02}"));
    }
    let rows = |html: &str| html.matches("<bdi>Agent ").count();
    let first = f.console("/agents").await.html;
    assert_eq!(rows(&first), 25);
    let (_, next) = first.split_once("cursor=").unwrap();
    let cursor = next.split('"').next().unwrap();
    let second = f.console(&format!("/agents?cursor={cursor}")).await.html;
    assert_eq!(rows(&second), 2);
    assert!(second.contains("First page") && !second.contains("Next page"));
    let bad = f.console("/agents?cursor=%21").await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    let done = f.h.identity().update_user(&f.realm, &f.user, &disable);
    done.unwrap();
    let list = f.console("/agents").await.html;
    assert!(list.contains("Not served: the owner is disabled"));
}

#[tokio::test]
async fn the_approval_pages_name_the_agent_and_the_user() {
    let f = fixture(true, true).await;
    let id = f.agent("Mail helper");
    let claims = approvals::delegated_claims(&f.realm, &f.user, &id, TOOL);
    let input = hearth::identity::CreateApprovalRequestInput {
        call: approvals::call("mail"),
        context: None,
        expires_in_secs: None,
    };
    let request =
        f.h.identity()
            .create_approval_request(&f.realm, &claims, &input)
            .unwrap()
            .request_id;
    let link = format!("href=\"{}/agents/{}\"", f.base, id.as_uuid());
    for path in ["/approvals".to_string(), format!("/approvals/{request}")] {
        let html = f.console(&path).await.html;
        for text in ["Mail helper", f.email.as_str(), link.as_str()] {
            assert!(html.contains(text), "{path}: {text}");
        }
    }
    let own = f.account(&format!("/ui/account/approvals/{request}")).await;
    assert!(own.html.contains("Mail helper") && !own.html.contains("/ui/admin/realms/"));
}
