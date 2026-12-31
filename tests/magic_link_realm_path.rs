use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::RealmId;
use hearth::identity::{
    CidrPolicy, CreateRealmRequest, EmailBranding, EmailError, EmailMessage, EmailSender,
    EmailService, RealmConfig, RealmStatus, RegistrationPolicy, UpdateRealmRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth_test_support::common::TestHarness;
use tower::ServiceExt;

#[derive(Default)]
struct Mailbox(Mutex<Vec<String>>);

impl EmailSender for Mailbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0
            .lock()
            .expect("mailbox")
            .push(message.text_body.clone());
        Ok(())
    }
}

fn realm(h: &TestHarness, name: &str, config: RealmConfig) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: Some(config),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn closed_to_this_caller() -> RealmConfig {
    RealmConfig {
        cidr_policy: Some(CidrPolicy {
            allow: Vec::new(),
            deny: vec!["127.0.0.0/8".to_string()],
        }),
        ..RealmConfig::default()
    }
}

async fn ask(h: &TestHarness, realm: &str) -> (StatusCode, String) {
    ask_with_mail(h, realm, None).await
}

async fn ask_with_mail(
    h: &TestHarness,
    realm: &str,
    email: Option<Arc<EmailService>>,
) -> (StatusCode, String) {
    let state = AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_email(email);
    let app = router(Arc::new(state));
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/{realm}/auth/magic-link"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"email":"someone@example.com"}"#))
        .expect("request");
    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn the_realm_can_be_named_by_its_id() {
    let h = TestHarness::in_process().await.expect("harness");
    let id = realm(&h, "shop", RealmConfig::default());

    assert_eq!(ask(&h, "shop").await.0, StatusCode::ACCEPTED);
    let by_id = ask(&h, &id.as_uuid().to_string()).await;
    assert_eq!(by_id.0, StatusCode::ACCEPTED, "{}", by_id.1);
}

#[tokio::test]
async fn a_realm_whose_name_is_an_id_wins_over_the_realm_with_that_id() {
    let h = TestHarness::in_process().await.expect("harness");
    let closed = realm(&h, "closed", closed_to_this_caller());
    let segment = closed.as_uuid().to_string();
    assert_eq!(ask(&h, "closed").await.0, StatusCode::FORBIDDEN);
    assert_eq!(ask(&h, &segment).await.0, StatusCode::FORBIDDEN);

    realm(&h, &segment, RealmConfig::default());
    assert_eq!(ask(&h, &segment).await.0, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn an_id_reaches_no_realm_that_a_name_does_not() {
    let h = TestHarness::in_process().await.expect("harness");
    let unknown = ask(&h, "no-such-realm").await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    for segment in [
        uuid::Uuid::nil().to_string(),
        uuid::Uuid::new_v4().to_string(),
        "system".to_string(),
    ] {
        assert_eq!(ask(&h, &segment).await, unknown, "{segment}");
    }

    for status in [RealmStatus::Suspended, RealmStatus::Archived] {
        let name = format!("off-{}", uuid::Uuid::new_v4().simple());
        let id = realm(&h, &name, RealmConfig::default());
        h.identity()
            .update_realm(
                &id,
                &UpdateRealmRequest {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .expect("change status");
        assert_eq!(
            ask(&h, &id.as_uuid().to_string()).await,
            ask(&h, &name).await,
            "{status:?}"
        );
    }
}

#[tokio::test]
async fn the_mailed_link_names_the_realm_also_when_the_request_had_its_id() {
    let h = TestHarness::in_process().await.expect("harness");
    let open = RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..RealmConfig::default()
    };
    let id = realm(&h, "shop", open);
    let mailbox = Arc::new(Mailbox::default());
    let service = EmailService::new(
        Arc::clone(&mailbox) as Arc<dyn EmailSender>,
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");

    let segment = id.as_uuid().to_string();
    let (status, _) = ask_with_mail(&h, &segment, Some(Arc::new(service))).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mail = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(mail) = mailbox.0.lock().expect("mailbox").first().cloned() {
                return mail;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a mail arrives");
    assert!(mail.contains("/ui/realms/shop/magic-link?token="), "{mail}");
}

#[tokio::test]
async fn the_mail_names_the_lifetime_of_the_link() {
    for (ttl, words) in [
        (Some(30), "expires in 30 seconds and"),
        (None, "expires in 15 minutes and"),
        (Some(7_200), "expires in 2 hours and"),
    ] {
        let h = TestHarness::in_process().await.expect("harness");
        let config = RealmConfig {
            registration_policy: Some(RegistrationPolicy::Open),
            magic_link_ttl_micros: ttl.map(|seconds: i64| seconds * 1_000_000),
            ..RealmConfig::default()
        };
        realm(&h, "shop", config);
        let (sent, mut arrives) = tokio::sync::mpsc::unbounded_channel();
        let service = EmailService::new(
            Arc::new(Forward(sent)),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        );
        let service = Arc::new(service.expect("email service"));
        ask_with_mail(&h, "shop", Some(service)).await;
        let mail = tokio::time::timeout(std::time::Duration::from_secs(10), arrives.recv());
        let mail = mail.await.expect("in time").expect("a mail");
        assert!(mail.contains(words), "{mail}");
    }
}

struct Forward(tokio::sync::mpsc::UnboundedSender<String>);

impl EmailSender for Forward {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0.send(message.text_body.clone()).expect("test waits");
        Ok(())
    }
}
