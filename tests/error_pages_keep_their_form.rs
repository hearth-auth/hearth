use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use hearth::core::{Clock as _, SystemClock};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, KdfGateConfig, RealmConfig,
    RegistrationPolicy, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::auth::SESSION_COOKIE;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;

const EMAIL: &str = "erin@example.com";
const PASSWORD: &str = "correct-horse-battery-staple";
const LOGIN: &str = "/ui/realms/forms/login";
const REGISTER: &str = "/ui/realms/forms/register";
const OTP: &str = "/ui/mfa-otp-challenge";

#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<String>>>);

impl EmailSender for Outbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0
            .lock()
            .expect("outbox")
            .push(message.text_body.clone());
        Ok(())
    }
}

impl Outbox {
    fn code(&self) -> String {
        let mails = self.0.lock().expect("outbox");
        let mail = mails.last().expect("setup: a code was mailed");
        let code = mail
            .split("verification code is: ")
            .nth(1)
            .expect("setup: code in mail");
        code.chars().take_while(char::is_ascii_digit).collect()
    }
}

fn mailer(outbox: &Outbox) -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::new(outbox.clone()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

struct Rig {
    browser: Browser,
    outbox: Outbox,
    harness: TestHarness,
    _dir: tempfile::TempDir,
}

async fn rig(config: RealmConfig, email_otp: bool) -> Rig {
    let harness = TestHarness::in_process().await.expect("harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "forms".to_string(),
            config: Some(config),
        })
        .expect("create realm");
    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: EMAIL.to_string(),
                display_name: "Erin".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    harness
        .identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");
    harness
        .identity()
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                email_otp_enabled: Some(email_otp),
                ..Default::default()
            },
        )
        .expect("activate user");

    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = Outbox::default();
    let onboarding = Arc::new(OnboardingService::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        mailer(&outbox),
        dir.path().to_path_buf(),
    ));
    let state = WebState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        onboarding,
        CookieSecret::from_bytes([7u8; 32]),
        Some(mailer(&outbox)),
        harness.clock_arc(),
    );
    Rig {
        browser: Browser::new(web::router(state)),
        outbox,
        harness,
        _dir: dir,
    }
}

async fn submit(
    browser: &mut Browser,
    page: &str,
    action: &str,
    typed: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut fields = hidden_fields(page, action);
    fields.extend(
        typed
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
    );
    let resp = browser.post_form(action, &fields).await;
    let status = resp.status();
    match location(&resp) {
        Some(next) => (status, next),
        None => (status, body_text(resp).await),
    }
}

async fn open(browser: &mut Browser, page: &str) -> String {
    let resp = browser.get(page).await;
    assert_eq!(resp.status(), StatusCode::OK, "{page}");
    body_text(resp).await
}

const GOOD: [(&str, &str); 2] = [("email", EMAIL), ("password", PASSWORD)];
const BAD: [(&str, &str); 2] = [("email", EMAIL), ("password", "not-the-password")];

#[tokio::test(flavor = "multi_thread")]
async fn the_right_password_signs_in_on_the_page_after_a_wrong_one() {
    let mut rig = rig(RealmConfig::default(), false).await;
    let page = open(&mut rig.browser, LOGIN).await;
    let (status, page) = submit(&mut rig.browser, &page, LOGIN, &BAD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, page) = submit(&mut rig.browser, &page, LOGIN, &GOOD).await;
    assert!(rig.browser.has_cookie(SESSION_COOKIE), "{status}: {page}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_right_email_code_signs_in_on_the_page_after_a_wrong_one() {
    let config = RealmConfig {
        mfa_methods: Some(vec!["totp".to_string(), "email_otp".to_string()]),
        ..RealmConfig::default()
    };
    let mut rig = rig(config, true).await;
    let page = open(&mut rig.browser, LOGIN).await;
    submit(&mut rig.browser, &page, LOGIN, &GOOD).await;
    let page = open(&mut rig.browser, OTP).await;
    let code = rig.outbox.code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let (status, page) = submit(&mut rig.browser, &page, OTP, &[("code", wrong)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, page) = submit(&mut rig.browser, &page, OTP, &[("code", &code)]).await;
    assert!(rig.browser.has_cookie(SESSION_COOKIE), "{status}: {page}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_right_code_finishes_a_required_totp_set_up_after_a_wrong_one() {
    const PAGE: &str = "/ui/mfa-enroll-required";
    const LINK: &str = "/ui/realms/forms/magic-link";
    const ACTIVATE: &str = "/ui/mfa-enroll-required/activate";
    let config = RealmConfig {
        mfa_required: Some(true).into(),
        ..RealmConfig::default()
    };
    let mut rig = rig(config, false).await;
    let identity = rig.harness.identity();
    let realm = identity.get_realm_by_name("forms").expect("lookup");
    let link = identity.request_magic_link(realm.expect("realm").id(), EMAIL);
    let link = format!("{LINK}?token={}", link.expect("link").token());
    rig.browser.get(&link).await;
    let page = open(&mut rig.browser, LINK).await;
    let (_, next) = submit(&mut rig.browser, &page, LINK, &[]).await;
    assert_eq!(next, PAGE);
    let page = open(&mut rig.browser, PAGE).await;
    let secret = page
        .split_once("secret=")
        .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_alphanumeric()).next())
        .expect("secret on the page")
        .to_string();
    let code = totp_code(&secret);
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let (status, page) = submit(&mut rig.browser, &page, ACTIVATE, &[("code", wrong)]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(page.contains(&format!("href=\"{PAGE}\"")), "{page}");
    let (status, page) = submit(&mut rig.browser, &page, ACTIVATE, &[("code", &code)]).await;
    assert!(rig.browser.has_cookie(SESSION_COOKIE), "{status}: {page}");
}

fn totp_code(secret_base32: &str) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("base32 secret");
    let now = u64::try_from(SystemClock.now().as_secs()).expect("clock");
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(now / 30).to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let n = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", n % 1_000_000)
}

fn open_registration() -> RealmConfig {
    RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..RealmConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrected_registration_goes_through() {
    let mut rig = rig(open_registration(), false).await;
    let page = open(&mut rig.browser, REGISTER).await;
    let typed = |confirm| {
        [
            ("email", "new@example.com"),
            ("display_name", "New User"),
            ("password", PASSWORD),
            ("password_confirm", confirm),
        ]
    };
    let (status, page) = submit(&mut rig.browser, &page, REGISTER, &typed("other")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, next) = submit(&mut rig.browser, &page, REGISTER, &typed(PASSWORD)).await;
    assert_eq!(next, "/ui/realms/forms/register/sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_page_of_an_expired_magic_link_signs_in() {
    let mut rig = rig(RealmConfig::default(), false).await;
    let resp = rig.browser.get("/ui/realms/forms/magic-link").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let page = body_text(resp).await;
    let (status, page) = submit(&mut rig.browser, &page, LOGIN, &GOOD).await;
    assert!(rig.browser.has_cookie(SESSION_COOKIE), "{status}: {page}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_overloaded_server_sends_the_browser_back_to_the_page_it_came_from() {
    assert!(hearth::identity::init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(20),
        retry_after: Duration::from_secs(1),
        ..KdfGateConfig::default()
    }));
    let mut rig = rig(open_registration(), false).await;
    let (held, holding) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = tokio::spawn(hearth::identity::gate().run(move || {
        held.send(()).expect("test waits");
        released.recv().expect("test releases");
    }));
    holding.await.expect("the only permit is taken");

    let start = "/ui/realms/forms/login?return_to=%2Fui%2Faccount";
    let page = open(&mut rig.browser, start).await;
    let (status, shed) = submit(&mut rig.browser, &page, LOGIN, &GOOD).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!shed.contains("<form"), "{shed}");
    let back = retry_link(&shed);
    assert_eq!(back, start);

    let page = open(&mut rig.browser, REGISTER).await;
    let typed = [
        ("email", "new@example.com"),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let (status, shed) = submit(&mut rig.browser, &page, REGISTER, &typed).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(retry_link(&shed), REGISTER);

    release.send(()).expect("holder waits");
    holder.await.expect("join").expect("holder ran");
    let page = open(&mut rig.browser, &back).await;
    let (_, next) = submit(&mut rig.browser, &page, LOGIN, &GOOD).await;
    assert_eq!(next, "/ui/account");
}

fn retry_link(page: &str) -> String {
    let (before, _) = page
        .split_once("data-testid=\"kdf-shed-retry-link\"")
        .unwrap_or_else(|| panic!("no retry link: {page}"));
    let (_, href) = before.rsplit_once("href=\"").expect("href");
    href.split('"').next().expect("closed").to_string()
}
