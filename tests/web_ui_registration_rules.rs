use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use hearth::core::{RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AttributeDefinition, AttributeDefinitions, AttributeType, CleartextPassword,
    CreateRealmRequest, CreateUserRequest, KdfGateConfig, RealmConfig, RegistrationPolicy,
    UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::web::auth::SESSION_COOKIE;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;
use hearth_test_support::connector::{register_connector, ISSUER};

const EMAIL: &str = "erin@example.com";
const PASSWORD: &str = "correct-horse-battery-staple";
const LOGIN: &str = "/ui/realms/acme/login";
const REGISTER: &str = "/ui/realms/acme/register";
const VERIFY: &str = "/ui/realms/acme/verify-email";
const MAGIC_LINK: &str = "/ui/realms/acme/magic-link";
const FORGOT: &str = "/ui/realms/acme/forgot-password";

#[derive(Default)]
struct Outbox {
    mails: Mutex<Vec<EmailMessage>>,
    refuses: AtomicBool,
    tried: tokio::sync::Notify,
}

impl EmailSender for Outbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        let refused = self.refuses.load(Ordering::SeqCst);
        if !refused {
            self.mails.lock().expect("outbox").push(message.clone());
        }
        self.tried.notify_one();
        if refused {
            return Err(EmailError::Transport {
                reason: "the mail server is away".to_string(),
            });
        }
        Ok(())
    }
}

struct Rig {
    app: axum::Router,
    harness: TestHarness,
    realm: RealmId,
    outbox: Arc<Outbox>,
    _dir: tempfile::TempDir,
}

fn mailer(outbox: &Arc<Outbox>) -> Arc<EmailService> {
    let service = EmailService::new(
        Arc::clone(outbox) as Arc<dyn EmailSender>,
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    Arc::new(service.expect("email service"))
}

fn create_realm(harness: &TestHarness, name: &str, config: RealmConfig) -> RealmId {
    let request = CreateRealmRequest {
        name: name.to_string(),
        config: Some(config),
    };
    let realm = harness.identity().create_realm(&request);
    realm.expect("realm").id().clone()
}

async fn rig(config: RealmConfig) -> Rig {
    rig_with(config, |state, _| state).await
}

async fn rig_with(
    config: RealmConfig,
    settings: impl FnOnce(WebState, &TestHarness) -> WebState,
) -> Rig {
    let harness = TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness, "acme", config);
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = Arc::new(Outbox::default());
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
        app: web::router(settings(state, &harness)),
        harness,
        realm,
        outbox,
        _dir: dir,
    }
}

fn open_registration() -> RealmConfig {
    RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..RealmConfig::default()
    }
}

fn only(method: &str) -> RealmConfig {
    RealmConfig {
        allowed_auth_methods: Some(vec![method.to_string()]),
        ..open_registration()
    }
}

fn with_a_required_attribute(ask_user: bool) -> RealmConfig {
    RealmConfig {
        attribute_definitions: Some(AttributeDefinitions {
            users: vec![AttributeDefinition {
                key: "employee_id".to_string(),
                label: None,
                type_: AttributeType::String,
                required: true,
                ask_user,
                description: None,
                enum_values: Vec::new(),
            }],
            ..Default::default()
        }),
        ..open_registration()
    }
}

impl Rig {
    fn browser(&self) -> Browser {
        Browser::new(self.app.clone())
    }

    fn user(&self, email: &str) -> Option<User> {
        self.harness
            .identity()
            .get_user_by_email(&self.realm, email)
            .expect("lookup")
    }

    fn create_user(&self, realm: &RealmId, status: UserStatus) -> UserId {
        let request = CreateUserRequest {
            email: EMAIL.to_string(),
            display_name: "Erin".to_string(),
            ..Default::default()
        };
        let password = CleartextPassword::from_string(PASSWORD.to_string());
        let user = self
            .harness
            .identity()
            .create_user_with_password(realm, &request, &password, status);
        user.expect("user").id().clone()
    }

    fn user_without_a_method(&self) -> UserId {
        let request = CreateUserRequest {
            email: EMAIL.to_string(),
            display_name: "Erin".to_string(),
            ..Default::default()
        };
        let user = self.harness.identity().create_user(&self.realm, &request);
        user.expect("user").id().clone()
    }

    fn set_status(&self, user: &UserId, status: UserStatus) {
        let request = UpdateUserRequest {
            status: Some(status),
            ..Default::default()
        };
        let identity = self.harness.identity();
        let changed = identity.update_user(&self.realm, user, &request);
        assert_eq!(changed.expect("status").status(), status);
    }

    async fn mail_within(&self, patience: Duration) -> Option<EmailMessage> {
        let arrives = async {
            loop {
                let tried = self.outbox.tried.notified();
                if let Some(mail) = self.outbox.mails.lock().expect("outbox").pop() {
                    return mail;
                }
                tried.await;
            }
        };
        tokio::time::timeout(patience, arrives).await.ok()
    }

    async fn mail(&self) -> EmailMessage {
        let mail = self.mail_within(Duration::from_secs(10)).await;
        mail.expect("the mail arrives")
    }
}

fn token_of(mail: &EmailMessage) -> String {
    let (_, rest) = mail.text_body.split_once("token=").expect("a link");
    let token = rest.split_whitespace().next().expect("a token");
    token.to_string()
}

async fn page(browser: &mut Browser, path: &str) -> String {
    let resp = browser.get(path).await;
    assert_eq!(resp.status(), StatusCode::OK, "{path}");
    body_text(resp).await
}

async fn submit(
    browser: &mut Browser,
    html: &str,
    action: &str,
    typed: &[(&str, &str)],
) -> (StatusCode, String, String) {
    let mut fields = hidden_fields(html, action);
    let typed = typed.iter().map(|(k, v)| (*k, *v));
    fields.extend(typed.map(|(k, v)| (k.to_string(), v.to_string())));
    let resp = browser.post_form(action, &fields).await;
    let (status, next) = (resp.status(), location(&resp).unwrap_or_default());
    (status, next, body_text(resp).await)
}

async fn open_link(browser: &mut Browser, path: &str, token: &str) -> String {
    let resp = browser.get(&format!("{path}?token={token}")).await;
    assert_eq!(location(&resp).as_deref(), Some(path));
    page(browser, path).await
}

const PERSON: [(&str, &str); 3] = [
    ("email", EMAIL),
    ("first_name", "Erin"),
    ("last_name", "Example"),
];

async fn register_without_a_password(rig: &Rig, browser: &mut Browser) -> (String, String) {
    let form = page(browser, REGISTER).await;
    assert!(!form.contains("type=\"password\""), "{form}");
    let (status, next, html) = submit(browser, &form, REGISTER, &PERSON).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{html}");
    assert_eq!(next, "/ui/realms/acme/register/sent");
    let token = token_of(&rig.mail().await);
    let html = open_link(browser, VERIFY, &token).await;
    assert!(!html.contains("type=\"password\""), "{html}");
    let (_, next, html) = submit(browser, &html, VERIFY, &[]).await;
    let user = rig.user(EMAIL).expect("the account");
    assert_eq!(user.status(), UserStatus::Active, "{html}");
    let kept = rig
        .harness
        .identity()
        .sign_in_methods(&rig.realm, user.id())
        .expect("sign-in methods");
    assert!(!kept.contains(&"password"), "{kept:?}");
    (next, html)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_with_mail_links_only_registers_without_a_password() {
    let rig = rig(only("magic_link")).await;
    let mut browser = rig.browser();
    let (next, html) = register_without_a_password(&rig, &mut browser).await;
    assert!(next.is_empty(), "{next}");
    assert!(html.contains(LOGIN), "{html}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_with_passkeys_only_asks_for_one_right_after_the_verification_link() {
    let rig = rig(only("passkey")).await;
    let mut browser = rig.browser();
    let (next, html) = register_without_a_password(&rig, &mut browser).await;
    assert_eq!(next, "/required-action/enroll-mfa", "{html}");
    assert!(!browser.has_cookie(SESSION_COOKIE), "no passkey yet");
    let set_up = page(&mut browser, &next).await;
    assert!(set_up.contains("passkey"), "{set_up}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_who_left_the_passkey_page_gets_a_new_link() {
    let rig = rig(only("passkey")).await;
    register_without_a_password(&rig, &mut rig.browser()).await;

    let mut browser = rig.browser();
    let form = page(&mut browser, REGISTER).await;
    let (_, next, html) = submit(&mut browser, &form, REGISTER, &PERSON).await;
    assert_eq!(next, "/ui/realms/acme/register/sent", "{html}");
    let token = token_of(&rig.mail().await);
    let html = open_link(&mut browser, VERIFY, &token).await;
    let (_, next, html) = submit(&mut browser, &html, VERIFY, &[]).await;
    assert_eq!(next, "/required-action/enroll-mfa", "{html}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_alone_does_not_open_the_account_of_a_provider_user() {
    let methods = ["passkey", "federation"].map(str::to_string).to_vec();
    let rig = rig(RealmConfig {
        allowed_auth_methods: Some(methods),
        ..open_registration()
    })
    .await;
    let identity = rig.harness.identity();
    let user = rig.user_without_a_method();
    let connector = register_connector(identity, &rig.realm);
    identity
        .link_external_identity(&rig.realm, &user, &connector, ISSUER, "erin")
        .expect("link");
    let token = identity
        .issue_email_verification_token(&rig.realm, &user)
        .expect("token");

    let mut browser = rig.browser();
    let html = open_link(&mut browser, VERIFY, &token).await;
    let (_, next, html) = submit(&mut browser, &html, VERIFY, &[]).await;
    let verified = rig.user(EMAIL).expect("the account");
    assert_eq!(verified.status(), UserStatus::Active, "{html}");
    assert!(next.is_empty(), "{next}");
    assert!(html.contains(LOGIN), "{html}");
    assert!(!browser.has_cookie(SESSION_COOKIE));
}

#[tokio::test(flavor = "multi_thread")]
async fn registering_again_mails_no_link_to_a_linked_or_disabled_account() {
    for (linked, status) in [(true, UserStatus::Active), (false, UserStatus::Disabled)] {
        let rig = rig(only("passkey")).await;
        let user = rig.user_without_a_method();
        rig.set_status(&user, UserStatus::Active);
        if linked {
            let identity = rig.harness.identity();
            let connector = register_connector(identity, &rig.realm);
            identity
                .link_external_identity(&rig.realm, &user, &connector, ISSUER, "erin")
                .expect("link");
        }
        rig.set_status(&user, status);
        let mut browser = rig.browser();
        let form = page(&mut browser, REGISTER).await;
        let (_, next, html) = submit(&mut browser, &form, REGISTER, &PERSON).await;
        assert_eq!(next, "/ui/realms/acme/register/sent", "{html}");
        let mail = rig.mail().await;
        assert!(!mail.text_body.contains("token="), "{}", mail.text_body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_sent_to_a_realm_without_passwords_is_not_kept() {
    let rig = rig(only("magic_link")).await;
    let mut browser = rig.browser();
    let form = page(&mut browser, REGISTER).await;
    let mut typed = PERSON.to_vec();
    typed.extend([("password", PASSWORD), ("password_confirm", PASSWORD)]);
    let (status, _, html) = submit(&mut browser, &form, REGISTER, &typed).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{html}");
    let user = rig.user(EMAIL).expect("the account");
    let kept = rig
        .harness
        .identity()
        .sign_in_methods(&rig.realm, user.id())
        .expect("sign-in methods");
    assert!(!kept.contains(&"password"), "{kept:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_with_a_required_attribute_offers_no_registration() {
    let rig = rig(with_a_required_attribute(false)).await;
    let mut browser = rig.browser();
    let login = page(&mut browser, LOGIN).await;
    assert!(!login.contains(REGISTER), "{login}");
    let register = page(&mut browser, REGISTER).await;
    assert!(!register.contains("<form"), "{register}");
    assert!(
        register.contains("needs information that this page cannot ask for"),
        "{register}"
    );

    let link = rig
        .harness
        .identity()
        .request_magic_link(&rig.realm, "newcomer@example.com")
        .expect("link");
    let html = open_link(&mut browser, MAGIC_LINK, link.token()).await;
    let (status, _, refused) = submit(&mut browser, &html, MAGIC_LINK, &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        refused.contains("needs information that this page cannot ask for"),
        "{refused}"
    );
    assert!(!refused.contains("expired"), "{refused}");
    assert!(rig.user("newcomer@example.com").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_required_attribute_that_the_person_is_asked_for_keeps_registration_open() {
    let rig = rig(with_a_required_attribute(true)).await;
    let mut browser = rig.browser();
    let login = page(&mut browser, LOGIN).await;
    assert!(login.contains(REGISTER), "{login}");
    let register = page(&mut browser, REGISTER).await;
    assert!(register.contains("<form"), "{register}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mail_that_was_not_sent_is_sent_at_the_next_sign_in() {
    let rig = rig(open_registration()).await;
    rig.create_user(&rig.realm, UserStatus::PendingVerification);
    let mut browser = rig.browser();
    let typed = [("email", EMAIL), ("password", PASSWORD)];

    rig.outbox.refuses.store(true, Ordering::SeqCst);
    let html = page(&mut browser, LOGIN).await;
    submit(&mut browser, &html, LOGIN, &typed).await;
    tokio::time::timeout(Duration::from_secs(10), rig.outbox.tried.notified())
        .await
        .expect("a mail was tried");
    rig.outbox.refuses.store(false, Ordering::SeqCst);

    let mut mail = None;
    for _ in 0..4 {
        let html = page(&mut browser, LOGIN).await;
        submit(&mut browser, &html, LOGIN, &typed).await;
        mail = rig.mail_within(Duration::from_millis(500)).await;
        if mail.is_some() {
            break;
        }
    }
    let mail = mail.expect("the next sign-in sends the mail");
    assert!(mail.text_body.contains("/verify-email?token="));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reset_mail_and_its_page_name_the_configured_lifetime() {
    for (seconds, words) in [
        (30, "30 seconds"),
        (60, "1 minute"),
        (900, "15 minutes"),
        (7_200, "2 hours"),
        (259_200, "3 days"),
    ] {
        let rig = rig(RealmConfig {
            password_reset_token_ttl_micros: Some(seconds * 1_000_000),
            ..RealmConfig::default()
        })
        .await;
        rig.create_user(&rig.realm, UserStatus::Active);
        let mut browser = rig.browser();
        let html = page(&mut browser, FORGOT).await;
        let (_, next, _) = submit(&mut browser, &html, FORGOT, &[("email", EMAIL)]).await;
        let sent = page(&mut browser, &next).await;
        let expected = format!("link expires in {words}.");
        assert!(sent.contains(&expected), "{sent}");
        let mail = rig.mail().await;
        assert!(mail.text_body.contains(&expected), "{}", mail.text_body);
        assert!(mail.html_body.contains(&expected), "{}", mail.html_body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_overload_page_of_the_verification_link_leads_back_to_its_form() {
    assert!(hearth::identity::init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(20),
        retry_after: Duration::from_secs(1),
    }));
    let rig = rig(open_registration()).await;
    let mut browser = rig.browser();
    let form = page(&mut browser, REGISTER).await;
    let mut typed = PERSON.to_vec();
    typed.extend([("password", PASSWORD), ("password_confirm", PASSWORD)]);
    submit(&mut browser, &form, REGISTER, &typed).await;
    let token = token_of(&rig.mail().await);

    let (held, holding) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = tokio::spawn(hearth::identity::gate().run(move || {
        held.send(()).expect("test waits");
        released.recv().expect("test releases");
    }));
    holding.await.expect("the only permit is taken");

    let mut elsewhere = rig.browser();
    let html = open_link(&mut elsewhere, VERIFY, &token).await;
    let typed = [("password", PASSWORD)];
    let (status, _, shed) = submit(&mut elsewhere, &html, VERIFY, &typed).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(shed.contains("kdf-shed-retry-link"), "{shed}");
    assert!(shed.contains(&format!("href=\"{VERIFY}\"")), "{shed}");

    release.send(()).expect("holder waits");
    holder.await.expect("join").expect("holder ran");
    let html = page(&mut elsewhere, VERIFY).await;
    let (status, _, done) = submit(&mut elsewhere, &html, VERIFY, &typed).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    let user = rig.user(EMAIL).expect("the account");
    assert_eq!(user.status(), UserStatus::Active);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_in_page_has_the_colours_of_the_realm_of_its_session() {
    let mut other = None;
    let config = RealmConfig {
        mfa_required: Some(false).into(),
        ..RealmConfig::default()
    };
    let rig = rig_with(config.clone(), |state, harness| {
        let acme = harness.identity().get_realm_by_name("acme");
        let acme = acme.expect("lookup").expect("acme").id().clone();
        let bravo = create_realm(harness, "bravo", config);
        let theme = |id: &RealmId| (id.as_uuid().to_string(), ":root {}".to_string());
        let themes = HashMap::from([theme(&acme), theme(&bravo)]);
        other = Some(bravo);
        state.with_realm_themes(themes)
    })
    .await;
    let bravo = other.expect("bravo");
    rig.create_user(&rig.realm, UserStatus::Active);
    rig.create_user(&bravo, UserStatus::Active);

    let typed = [("email", EMAIL), ("password", PASSWORD)];
    let mut browsers = Vec::new();
    for (name, id) in [("acme", &rig.realm), ("bravo", &bravo)] {
        let login = format!("/ui/realms/{name}/login");
        let mut browser = rig.browser();
        let html = page(&mut browser, &login).await;
        submit(&mut browser, &html, &login, &typed).await;
        assert!(browser.has_cookie(SESSION_COOKIE), "{name}");
        browsers.push((browser, id));
    }
    for (browser, id) in &mut browsers {
        let html = page(browser, "/ui/account").await;
        let theme = format!("/ui/static/realm-theme/{}", id.as_uuid());
        assert!(html.contains(&theme), "{html}");
    }

    let nobody = body_text(rig.browser().get("/ui/no-such-page").await).await;
    assert!(!nobody.contains("realm-theme"), "{nobody}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_of_outside_providers_only_offers_no_registration() {
    let rig = rig(only("federation")).await;
    let mut browser = rig.browser();
    let login = page(&mut browser, LOGIN).await;
    assert!(!login.contains(REGISTER), "{login}");
    let register = page(&mut browser, REGISTER).await;
    assert!(!register.contains("<form"), "{register}");
    assert!(register.contains("outside provider"), "{register}");
}
