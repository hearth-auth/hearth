use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use hearth::core::{AgentId, RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AgentOwner, ApprovalDecider, ApprovalRequestStatus, CreateAgentRequest,
    CreateApprovalRequestInput, SessionContext, ToolCall,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::{approvals, common};
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [42; 32];
const TOOL: &str = "tool.mail.invoke_with_approval";

struct Fixture {
    h: common::TestHarness,
    pages: axum::Router,
    realm: RealmId,
    agent: AgentId,
    user: UserId,
    other: UserId,
}

fn pages(h: &common::TestHarness) -> axum::Router {
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".into(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .unwrap();
    let data = tempfile::tempdir().unwrap().keep();
    let onboarding = OnboardingService::new(h.identity_arc(), h.rbac_arc(), Arc::new(email), data);
    web::router(
        WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(COOKIE_SECRET),
            None,
            h.clock_arc(),
        )
        .with_dev_mode(true)
        .with_agent_approval(true),
    )
}

async fn fixture() -> Fixture {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let user = approvals::user_with(h.identity(), h.rbac(), &realm, TOOL);
    let other = approvals::user_with(h.identity(), h.rbac(), &realm, TOOL);
    let agent = h
        .identity()
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "Mail helper".into(),
                description: None,
                owner: AgentOwner::User(user.clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .unwrap()
        .id()
        .clone();
    Fixture {
        pages: pages(&h),
        h,
        realm,
        agent,
        user,
        other,
    }
}

impl Fixture {
    fn asked(&self, parameters: &str) -> String {
        let claims = approvals::delegated_claims(&self.realm, &self.user, &self.agent, TOOL);
        let input = CreateApprovalRequestInput {
            call: ToolCall {
                tool: "mail".into(),
                action: "invoke".into(),
                parameters: serde_json::from_str(parameters).unwrap(),
            },
            context: Some("<b>please</b>".into()),
            expires_in_secs: None,
        };
        let id = self.h.identity();
        id.create_approval_request(&self.realm, &claims, &input)
            .unwrap()
            .request_id
    }

    fn status(&self, request: &str) -> ApprovalRequestStatus {
        let id = self.h.identity();
        id.get_approval_request(&self.realm, request)
            .unwrap()
            .status
    }

    async fn page(
        &self,
        user: &UserId,
        method: Method,
        path: &str,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        self.at(user, method, &format!("/ui/account/approvals{path}"), body)
            .await
    }

    async fn at(
        &self,
        user: &UserId,
        method: Method,
        uri: &str,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        use hmac::{Hmac, Mac};
        let id = self.h.identity();
        let session = id
            .create_session(&self.realm, user, &SessionContext::default())
            .unwrap();
        let (sid, rid) = (session.id().as_uuid(), self.realm.as_uuid());
        let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&COOKIE_SECRET).unwrap();
        mac.update(&[sid.as_bytes().as_slice(), rid.as_bytes()].join(&b'|'));
        let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(
                header::COOKIE,
                format!("hearth_ui_session={sid}.{rid}.{tag}; hearth_ui_csrf=c"),
            )
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.pages.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }
}

#[tokio::test]
async fn the_page_shows_what_the_approval_covers() {
    let f = fixture().await;
    let hidden = "a@example.com\u{202e}moc";
    let long = "x".repeat(400);
    let parameters = serde_json::json!({"to": hidden, "body": long, "html": "<script>1</script>"});
    let request = f.asked(&parameters.to_string());
    let (status, headers, shown) = f
        .page(&f.user, Method::GET, &format!("/{request}"), "")
        .await;
    assert_eq!(status, StatusCode::OK);
    for part in [r"a@example.com\u{202e}moc", long.as_str(), "Cut here"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    for part in ["<script>1", "<b>please", "\u{202e}"] {
        assert!(!shown.contains(part), "{part}: {shown}");
    }
    assert_eq!(headers["x-frame-options"], "DENY");
    let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    let (_, _, list) = f.page(&f.user, Method::GET, "", "").await;
    assert!(list.contains(&request), "{list}");
    for page in [&shown, &list] {
        assert_eq!(page.matches("UTC UTC").count(), 0, "{page}");
    }
}

#[tokio::test]
async fn only_the_user_decides_and_only_from_the_page() {
    let f = fixture().await;
    let request = f.asked(r#"{"to":"a@example.com"}"#);
    let (status, _, _) = f
        .page(&f.other, Method::GET, &format!("/{request}"), "")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, _, list) = f.page(&f.other, Method::GET, "", "").await;
    assert!(!list.contains(&request), "{list}");
    for decision in ["approve", "deny"] {
        let path = format!("/{request}/{decision}");
        let (status, _, _) = f.page(&f.other, Method::POST, &path, "_csrf=c").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{decision}");
        for forged in ["", "_csrf=other"] {
            let (status, _, _) = f.page(&f.user, Method::POST, &path, forged).await;
            assert!(status.is_client_error(), "{decision} {forged}: {status}");
        }
        assert_eq!(f.status(&request), ApprovalRequestStatus::Pending);
    }
    for (decision, expected) in [
        ("approve", ApprovalRequestStatus::Approved),
        ("deny", ApprovalRequestStatus::Denied),
    ] {
        let request = f.asked(r#"{"to":"a@example.com"}"#);
        let path = format!("/{request}/{decision}");
        let (status, headers, _) = f.page(&f.user, Method::POST, &path, "_csrf=c").await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{decision}");
        assert_eq!(f.status(&request), expected);
        let (status, headers_again, _) = f.page(&f.user, Method::POST, &path, "_csrf=c").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_ne!(headers[header::LOCATION], headers_again[header::LOCATION]);
        let (_, _, shown) = f
            .page(&f.user, Method::GET, &format!("/{request}"), "")
            .await;
        assert!(!shown.contains("Approve this call once"), "{shown}");
    }
}

#[tokio::test]
async fn the_account_page_says_how_many_agents_wait() {
    let f = fixture().await;
    let (_, _, none) = f.at(&f.user, Method::GET, "/ui/account", "").await;
    assert!(none.contains("Review approvals</a>"), "{none}");
    assert!(!none.contains("waiting for you"), "{none}");

    f.asked(r#"{"to":"a@example.com"}"#);
    let (_, _, one) = f.at(&f.user, Method::GET, "/ui/account", "").await;
    assert!(one.contains("1 request is waiting for you"), "{one}");

    let second = f.asked(r#"{"to":"b@example.com"}"#);
    let (_, _, two) = f.at(&f.user, Method::GET, "/ui/account", "").await;
    assert!(two.contains("2 requests are waiting for you"), "{two}");
    let (_, _, other) = f.at(&f.other, Method::GET, "/ui/account", "").await;
    assert!(!other.contains("waiting for you"), "{other}");

    f.h.identity()
        .deny_approval_request(
            &f.realm,
            &second,
            &ApprovalDecider::User(f.user.clone()),
            None,
        )
        .unwrap();
    let (_, _, left) = f.at(&f.user, Method::GET, "/ui/account", "").await;
    assert!(left.contains("1 request is waiting for you"), "{left}");
}
