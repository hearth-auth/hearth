use std::sync::{Arc, Mutex};
use std::time::Duration;

use hearth::config::Config;
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::Browser;
use hearth_test_support::common::TestHarness;
use hearth_test_support::poll;

const PUBLIC: &str = "https://auth.example.com";
const EMAIL: &str = "known@links.test";

struct Recorder(Arc<Mutex<Vec<EmailMessage>>>);

impl EmailSender for Recorder {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0.lock().expect("inbox").push(message.clone());
        Ok(())
    }
}

async fn reset_mail_body(config: Config) -> String {
    let h = TestHarness::in_process().await.expect("harness");
    let inbox = Arc::new(Mutex::new(Vec::new()));
    let email = Arc::new(
        EmailService::new(
            Arc::new(Recorder(Arc::clone(&inbox))),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "links".to_string(),
            config: None,
        })
        .expect("create realm");
    h.rbac().seed_realm(realm.id()).expect("seed realm");
    let user = h
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: EMAIL.to_string(),
                display_name: "Known".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    h.identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("links-correct-horse-staple".to_string()),
        )
        .expect("set password");
    h.identity()
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate user");

    let data = tempfile::tempdir().expect("tempdir");
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::clone(&email),
        data.path().to_path_buf(),
    ));
    let app = web::router(
        WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            onboarding,
            CookieSecret::from_bytes([35u8; 32]),
            Some(email),
            h.clock_arc(),
        )
        .with_config(Arc::new(config))
        .with_dev_mode(true),
    );

    let mut browser = Browser::new(app);
    browser.set_header("host", "other.example");
    browser.set_header("x-forwarded-proto", "http");
    let resp = browser
        .post_form(
            "/ui/realms/links/forgot-password",
            &[("email".to_string(), EMAIL.to_string())],
        )
        .await;
    assert!(
        resp.status().is_redirection(),
        "setup: forgot-password must redirect, got {}",
        resp.status()
    );
    poll::eventually(Duration::from_secs(5), async || {
        let sent = inbox.lock().expect("inbox");
        sent.first()
            .map(|mail| mail.text_body.clone())
            .ok_or("no reset mail was sent")
    })
    .await
}

fn config_with_issuer() -> Config {
    let mut config = Config::dev();
    config.server.bind_address = "0.0.0.0".to_string();
    config.oidc.issuer = Some(PUBLIC.to_string());
    config
}

fn assert_public_link(body: &str) {
    assert!(
        body.contains(&format!("{PUBLIC}/ui/realms/links/reset-password?token=")),
        "the mailed reset link must use the configured public origin {PUBLIC}, got: {body}"
    );
}

#[tokio::test]
async fn a_mailed_link_uses_the_issuer_when_base_url_is_unset() {
    let config = config_with_issuer();
    assert!(config.onboarding.base_url.is_none());
    assert_public_link(&reset_mail_body(config).await);
}

#[tokio::test]
async fn a_mailed_link_uses_base_url_when_it_is_set() {
    let mut config = config_with_issuer();
    config.oidc.issuer = Some("https://issuer.example.com".to_string());
    config.onboarding.base_url = Some(format!("{PUBLIC}/"));
    assert_public_link(&reset_mail_body(config).await);
}
