use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::{
    ApprovalDecider, ApprovalRequestStatus, ClientTrustLevel, ConsentGrant, ConsentKey,
    ConsentSurface, RegisterClientRequest, SessionContext, TokenIssuanceContext,
};
use hearth::protocol::http::AppState;
use hearth::rbac::ScopeSpec;
use hearth_test_support::{approvals, common};
use serde_json::{json, Value};
use tower::ServiceExt as _;

const PERMISSION: &str = "tool.mail.invoke_with_approval";

#[derive(Default)]
struct Outbox {
    mails: Mutex<Vec<EmailMessage>>,
    arrived: tokio::sync::Notify,
}

impl EmailSender for Outbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.mails.lock().expect("outbox").push(message.clone());
        self.arrived.notify_one();
        Ok(())
    }
}

struct Fixture {
    h: common::TestHarness,
    clock: Arc<FakeClock>,
    app: axum::Router,
    outbox: Arc<Outbox>,
    realm: RealmId,
}

struct Person {
    id: UserId,
    token: String,
}

async fn fixture() -> Fixture {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_750_000_000_000_000,
    )));
    let h = common::TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let h = h.await.expect("harness");
    let outbox = Arc::new(Outbox::default());
    let email = EmailService::new(
        Arc::clone(&outbox) as Arc<dyn EmailSender>,
        "Acme".into(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_agent_identity(true)
        .with_agent_approval(true)
        .with_public_base_url("https://login.example.com")
        .with_email(Some(Arc::new(email.expect("email"))));
    let realm = h.create_realm();
    let scope = ScopeSpec {
        name: "mail:use".into(),
        permissions: Some(vec![PERMISSION.into()]),
    };
    h.rbac().reconcile_scopes(&realm, &[scope]).expect("scope");
    Fixture {
        app: hearth::protocol::http::router(Arc::new(state)),
        h,
        clock,
        outbox,
        realm,
    }
}

impl Fixture {
    fn person(&self) -> Person {
        let (id, rbac) = (self.h.identity(), self.h.rbac());
        let user = approvals::user_with(id, rbac, &self.realm, PERMISSION);
        let app = RegisterClientRequest {
            client_name: "Outside app".into(),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            grant_types: vec!["authorization_code".into()],
            trust_level: ClientTrustLevel::ThirdParty,
            declared_scopes: vec!["mail:use".into()],
            ..RegisterClientRequest::default()
        };
        let app = id.register_client(&self.realm, &app).expect("app");
        let consent = ConsentGrant {
            key: ConsentKey {
                user_id: user.clone(),
                client_id: app.client_id().clone(),
                org_id: None,
                resource: None,
            },
            scopes: vec!["mail:use".into()],
            via: ConsentSurface::Web,
        };
        id.grant_consent(&self.realm, &consent).expect("consent");
        let session = id.create_session(&self.realm, &user, &SessionContext::default());
        let context = TokenIssuanceContext {
            client_id: Some(app.client_id().clone()),
            granted_scopes: ["mail:use".to_string()].into_iter().collect(),
            ..TokenIssuanceContext::default()
        };
        let session = session.expect("session");
        let tokens = id.issue_tokens_with_context(&self.realm, &user, session.id(), &context);
        Person {
            token: tokens.expect("tokens").access_token().to_string(),
            id: user,
        }
    }

    async fn ask(&self, person: &Person, expires_in_secs: i64) -> String {
        let body = json!({"tool": "mail", "expires_in_secs": expires_in_secs});
        let request = Request::post("/v1/approval-requests")
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .header("Authorization", format!("Bearer {}", person.token))
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("answer");
        let status = answer.status();
        let bytes = to_bytes(answer.into_body(), 1 << 20).await.expect("body");
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["request_id"].as_str().expect("id").to_string()
    }

    fn address(&self, person: &Person) -> String {
        let user = self.h.identity().get_user(&self.realm, &person.id);
        user.expect("read").expect("user").email().to_string()
    }

    async fn mails(&self, count: usize) -> Vec<EmailMessage> {
        let all = async {
            loop {
                let mails = self.outbox.mails.lock().expect("outbox").clone();
                if mails.len() >= count {
                    return mails;
                }
                self.outbox.arrived.notified().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), all)
            .await
            .expect("the mail arrives")
    }
}

#[tokio::test]
async fn a_user_gets_a_mail_when_an_agent_waits_for_them() {
    let f = fixture().await;
    let person = f.person();
    f.ask(&person, 600).await;

    let mails = f.mails(1).await;
    assert_eq!(mails[0].to, f.address(&person));
    assert_eq!(mails[0].subject, "An agent waits for your approval at Acme");
    let realm = f.h.identity().get_realm(&f.realm).expect("read");
    let page = format!(
        "https://login.example.com/ui/realms/{}/login?return_to=/ui/account/approvals",
        realm.expect("realm").name()
    );
    for body in [&mails[0].text_body, &mails[0].html_body] {
        assert!(body.contains(&page), "{body}");
        assert!(
            !body.contains("Outside app"),
            "a name chosen by an app: {body}"
        );
    }
}

#[tokio::test]
async fn an_agent_cannot_flood_a_user_with_mails() {
    let f = fixture().await;
    let (busy, other) = (f.person(), f.person());
    for _ in 0..5 {
        f.ask(&busy, 1).await;
        f.clock.advance(2_000_000);
    }
    f.ask(&other, 600).await;
    let mails = f.mails(2).await;
    let to = |person: &Person| {
        let address = f.address(person);
        mails.iter().filter(|m| m.to == address).count()
    };
    assert_eq!((to(&busy), to(&other)), (1, 1));

    f.clock.advance(300 * 1_000_000);
    f.ask(&busy, 600).await;
    assert_eq!(f.mails(3).await[2].to, f.address(&busy));
}

#[tokio::test]
async fn the_list_of_a_user_holds_every_request_of_that_user_before_and_after_a_sweep() {
    let f = fixture().await;
    let (ada, bob) = (f.person(), f.person());
    let denied = f.ask(&ada, 600).await;
    let waiting = f.ask(&ada, 600).await;
    f.ask(&bob, 600).await;
    let id = f.h.identity();
    let decider = ApprovalDecider::User(ada.id.clone());
    id.deny_approval_request(&f.realm, &denied, &decider, None)
        .expect("deny");

    let listed = |status| {
        let page = id.list_approval_requests(&f.realm, Some(&ada.id), status, None, 10);
        let mut ids: Vec<String> = page
            .expect("list")
            .items
            .iter()
            .map(|r| r.request_id.clone())
            .collect();
        ids.sort();
        ids
    };
    let mut both = vec![denied.clone(), waiting.clone()];
    both.sort();
    for swept in [false, true, true] {
        assert_eq!(listed(None), both, "swept: {swept}");
        let pending = Some(ApprovalRequestStatus::Pending);
        assert_eq!(listed(pending), std::slice::from_ref(&waiting));
        id.sweep_expired(&f.realm).expect("sweep");
    }
    let later = f.ask(&ada, 600).await;
    assert!(listed(None).contains(&later));

    f.clock.advance(91 * 86_400 * 1_000_000);
    id.sweep_expired(&f.realm).expect("sweep");
    assert_eq!(
        listed(None),
        [] as [&str; 0],
        "ended requests go after 90 days"
    );
}

#[tokio::test]
async fn requests_at_the_same_moment_give_one_mail() {
    let f = fixture().await;
    for round in 0..50 {
        let person = f.person();
        let start = std::sync::Barrier::new(8);
        let claim = || {
            start.wait();
            let claimed = f.h.identity().claim_approval_notice(&f.realm, &person.id);
            usize::from(claimed.expect("claim"))
        };
        let mails: usize = std::thread::scope(|threads| {
            let claims: Vec<_> = (0..8).map(|_| threads.spawn(claim)).collect();
            claims.into_iter().map(|c| c.join().expect("claim")).sum()
        });
        assert_eq!(mails, 1, "round {round}");
    }
}
