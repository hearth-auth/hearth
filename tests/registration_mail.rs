use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::hibp::{HibpError, HibpTransport};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    gate, init_gate, init_user_create_gate, user_create_gate, CleartextPassword,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, KdfGateConfig,
    KdfPermit, OrganizationRole, RealmConfig, RegistrationPolicy, RequiredAction,
    UpdateRealmRequest, UpdateUserRequest, User, UserCreateGateConfig, UserCreatePermit,
    UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const OWNER: &str = "owner@example.com";
const NO_PASSWORD: &str = "No password is set for this account.";
const REGISTERED: &str = "chosen-at-registration-1";
const NEW: &str = "chosen-on-the-page-2";
const PAGE: &str = "/ui/realms/acme/verify-email";
const LEAKED: &str = "a-leaked-password-1";
const LEAKED_SHA1: (&str, &str) = ("018B0", "299E9B477BFA04F97C47B4687F7FFE2A9ED");
const LEAK_MESSAGE: &str = "This password appears in a known data leak. Choose a different one.";

#[derive(Default)]
struct Lookup {
    fills_the_server: AtomicBool,
    starts_a_flood: AtomicBool,
    flood: Mutex<Option<KdfPermit>>,
    place: Mutex<Option<UserCreatePermit>>,
}

impl HibpTransport for Lookup {
    fn get_range(
        &self,
        prefix: &str,
        _api_key: Option<&str>,
        _timeout: Duration,
    ) -> Result<String, HibpError> {
        if self.fills_the_server.load(Ordering::SeqCst) {
            let place = user_create_gate().try_admit().expect("a free place");
            *self.place.lock().expect("place") = Some(place);
        }
        if self.starts_a_flood.load(Ordering::SeqCst) {
            let admit = tokio::runtime::Handle::current().block_on(gate().admit());
            *self.flood.lock().expect("flood") = Some(admit.expect("a free permit"));
        }
        Ok(if prefix == LEAKED_SHA1.0 {
            format!("{}:9", LEAKED_SHA1.1)
        } else {
            String::new()
        })
    }
}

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

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm: RealmId,
    outbox: Arc<Outbox>,
    lookup: Arc<Lookup>,
    _dir: tempfile::TempDir,
}

#[derive(Default)]
struct Browser(BTreeMap<String, String>);

struct Answer {
    status: StatusCode,
    location: String,
    retry_after: String,
    cookies: Vec<String>,
    body: String,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let lookup = Arc::new(Lookup::default());
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
            config,
            Arc::clone(&audit),
        )
        .expect("identity")
        .with_hibp_transport(Arc::clone(&lookup) as Arc<dyn HibpTransport>),
    ) as Arc<dyn IdentityEngine>;
    let rbac =
        Arc::new(EmbeddedRbacEngine::new(storage, Arc::clone(&clock))) as Arc<dyn RbacEngine>;
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let outbox = Arc::new(Outbox::default());
    let email = Arc::new(
        EmailService::new(
            Arc::clone(&outbox) as Arc<dyn EmailSender>,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::clone(&email),
        dir.path().to_path_buf(),
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        audit,
        onboarding,
        CookieSecret::from_bytes([23u8; 32]),
        Some(email),
        clock,
    )
    .with_dev_mode(true);
    Rig {
        app: web::router(state),
        identity,
        realm,
        outbox,
        lookup,
        _dir: dir,
    }
}

impl Browser {
    async fn send(&mut self, rig: &Rig, method: &str, uri: &str, form: &[(&str, &str)]) -> Answer {
        let jar: Vec<String> = self.0.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, jar.join("; "))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("request");
        let answer = read(rig.app.clone().oneshot(request).await.expect("answer")).await;
        for line in &answer.cookies {
            let pair = line.split(';').next().unwrap_or_default();
            let (name, value) = pair.split_once('=').expect("cookie pair");
            if line.contains("Max-Age=0") {
                self.0.remove(name);
            } else {
                self.0.insert(name.to_string(), value.to_string());
            }
        }
        answer
    }

    async fn register(&mut self, rig: &Rig, email: &str) -> Answer {
        self.send(rig, "GET", "/ui/realms/acme/register", &[]).await;
        let csrf = self.0.get("hearth_ui_csrf").cloned().unwrap_or_default();
        let form = [
            ("email", email),
            ("first_name", "Ada"),
            ("last_name", "Example"),
            ("password", REGISTERED),
            ("password_confirm", REGISTERED),
            ("_csrf", csrf.as_str()),
        ];
        self.send(rig, "POST", "/ui/realms/acme/register", &form)
            .await
    }

    async fn open(&mut self, rig: &Rig, token: &str) -> Answer {
        let first = self
            .send(rig, "GET", &format!("{PAGE}?token={token}"), &[])
            .await;
        assert_eq!(first.status, StatusCode::SEE_OTHER);
        self.send(rig, "GET", PAGE, &[]).await
    }

    async fn confirm(&mut self, rig: &Rig, page: &Answer, fields: &[(&str, &str)]) -> Answer {
        let binding = hidden(&page.body, "link_binding");
        let csrf = hidden(&page.body, "_csrf");
        let mut form = vec![("link_binding", binding.as_str()), ("_csrf", csrf.as_str())];
        form.extend_from_slice(fields);
        self.send(rig, "POST", PAGE, &form).await
    }
}

async fn read(resp: Response) -> Answer {
    let headers = resp.headers();
    let text_of = |name| {
        let value = headers.get(name).and_then(|v| v.to_str().ok());
        value.unwrap_or_default().to_string()
    };
    let location = text_of(header::LOCATION);
    let retry_after = text_of(header::RETRY_AFTER);
    let cookies = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("cookie").to_string())
        .collect();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    Answer {
        status,
        location,
        retry_after,
        cookies,
        body: String::from_utf8_lossy(&bytes).to_string(),
    }
}

fn hidden(html: &str, name: &str) -> String {
    html.split_once(&format!("name=\"{name}\" value=\""))
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value.to_string())
        .unwrap_or_default()
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

impl Rig {
    async fn mails(&self, count: usize) -> Vec<EmailMessage> {
        loop {
            let arrives = self.outbox.arrived.notified();
            let mails = self.outbox.mails.lock().expect("outbox").clone();
            if mails.len() >= count {
                return mails;
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), arrives)
                .await
                .expect("the mail arrives");
        }
    }

    async fn token_of_mail(&self, n: usize) -> String {
        self.mails(n).await[n - 1]
            .text_body
            .split_once("token=")
            .and_then(|(_, tail)| tail.split_whitespace().next())
            .expect("a link")
            .to_string()
    }

    fn user(&self) -> User {
        self.identity
            .get_user_by_email(&self.realm, OWNER)
            .expect("look the user up")
            .expect("the user")
    }

    fn opens(&self, text: &str) -> bool {
        matches!(
            self.identity
                .verify_password(&self.realm, self.user().id(), &password(text)),
            Ok(true)
        )
    }

    async fn registered(&self) -> (Browser, String) {
        let mut browser = Browser::default();
        let answer = browser.register(self, OWNER).await;
        assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
        (browser, self.token_of_mail(1).await)
    }
}

#[tokio::test]
async fn the_mail_opened_in_the_browser_that_registered_needs_one_click() {
    let rig = rig();
    let (mut browser, token) = rig.registered().await;

    let page = browser.open(&rig, &token).await;
    assert!(!page.body.contains("type=\"password\""), "{}", page.body);
    let done = browser.confirm(&rig, &page, &[]).await;

    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(rig.user().status(), UserStatus::Active);
    assert!(rig.opens(REGISTERED));
}

#[tokio::test]
async fn the_mail_opened_elsewhere_asks_for_the_password_of_the_registration() {
    let rig = rig();
    let (_, token) = rig.registered().await;
    let mut elsewhere = Browser::default();

    let page = elsewhere.open(&rig, &token).await;
    assert!(page.body.contains("name=\"password\""), "{}", page.body);
    assert!(page.body.contains("name=\"new_password\""), "{}", page.body);

    for wrong in [&[][..], &[("password", "not the password 3")][..]] {
        let refused = elsewhere.confirm(&rig, &page, wrong).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{wrong:?}");
        assert!(refused.body.contains("name=\"password\""), "{wrong:?}");
        assert_eq!(rig.user().status(), UserStatus::PendingVerification);
    }

    let done = elsewhere
        .confirm(&rig, &page, &[("password", REGISTERED)])
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(rig.user().status(), UserStatus::Active);
    assert!(rig.user().email_verified());
    assert!(rig.opens(REGISTERED));
}

#[tokio::test]
async fn whoever_opens_the_mail_elsewhere_can_choose_a_new_password() {
    let rig = rig();
    let (_, token) = rig.registered().await;
    let mut elsewhere = Browser::default();
    let page = elsewhere.open(&rig, &token).await;

    let differs = [("new_password", NEW), ("new_password_confirm", REGISTERED)];
    let refused = elsewhere.confirm(&rig, &page, &differs).await;
    assert!(refused.body.contains("Passwords do not match."));
    let short = [("new_password", "short"), ("new_password_confirm", "short")];
    let refused = elsewhere.confirm(&rig, &page, &short).await;
    assert!(refused.body.contains("at least 12 characters"));
    assert_eq!(rig.user().status(), UserStatus::PendingVerification);

    let chosen = [("new_password", NEW), ("new_password_confirm", NEW)];
    let done = elsewhere.confirm(&rig, &page, &chosen).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(rig.user().status(), UserStatus::Active);
    assert!(rig.opens(NEW));
    assert!(!rig.opens(REGISTERED));

    let mut again = Browser::default();
    let page = again.open(&rig, &token).await;
    let replay = again
        .confirm(
            &rig,
            &page,
            &[
                ("new_password", REGISTERED),
                ("new_password_confirm", REGISTERED),
            ],
        )
        .await;
    assert_eq!(replay.status, StatusCode::GONE);
    assert!(rig.opens(NEW));
}

fn rig_with_one_permit() -> Rig {
    assert!(init_gate(KdfGateConfig {
        max_in_flight: 1,
        ..KdfGateConfig::default()
    }));
    rig()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registration_that_a_full_server_refuses_is_not_counted() {
    let rig = rig_with_one_permit();
    let register = async || Browser::default().register(&rig, OWNER).await.status;

    rig.lookup.starts_a_flood.store(true, Ordering::SeqCst);
    assert_eq!(register().await, StatusCode::SERVICE_UNAVAILABLE);
    rig.lookup.starts_a_flood.store(false, Ordering::SeqCst);
    rig.lookup.flood.lock().expect("flood").take();

    for n in 1..=3 {
        assert_eq!(register().await, StatusCode::SEE_OTHER, "registration {n}");
    }
    assert_eq!(
        register().await,
        StatusCode::TOO_MANY_REQUESTS,
        "the limit is 3"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_on_a_full_server_leaves_the_mailed_link_valid() {
    let rig = rig_with_one_permit();
    let (_, token) = rig.registered().await;
    let mut elsewhere = Browser::default();
    let page = elsewhere.open(&rig, &token).await;
    let chosen = [("new_password", NEW), ("new_password_confirm", NEW)];

    rig.lookup.starts_a_flood.store(true, Ordering::SeqCst);
    let shed = elsewhere.confirm(&rig, &page, &chosen).await;
    assert_eq!(shed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(shed.retry_after, "1");
    assert_eq!(rig.user().status(), UserStatus::PendingVerification);

    rig.lookup.starts_a_flood.store(false, Ordering::SeqCst);
    rig.lookup.flood.lock().expect("flood").take();
    let page = elsewhere.send(&rig, "GET", PAGE, &[]).await;
    let done = elsewhere.confirm(&rig, &page, &chosen).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(rig.opens(NEW));
}

#[tokio::test]
async fn wrong_passwords_on_the_page_count_like_a_sign_in() {
    let rig = rig();
    let (_, token) = rig.registered().await;
    let mut elsewhere = Browser::default();
    let page = elsewhere.open(&rig, &token).await;
    let attempts = IdentityConfig::default().rate_limit.max_failed_attempts;
    for _ in 0..attempts {
        let wrong = [("password", "not the password 3")];
        elsewhere.confirm(&rig, &page, &wrong).await;
    }
    assert!(rig
        .identity
        .login_lockout_remaining(&rig.realm, rig.user().id())
        .is_some());

    let right = [("password", REGISTERED)];
    let refused = elsewhere.confirm(&rig, &page, &right).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(rig.user().status(), UserStatus::PendingVerification);
}

#[tokio::test]
async fn a_registration_answers_the_same_for_a_free_a_waiting_a_taken_and_a_deleted_address() {
    let rig = rig();
    let add = |email: &str| {
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: "Somebody".to_string(),
            ..CreateUserRequest::default()
        };
        rig.identity
            .create_user(&rig.realm, &request)
            .expect("user")
            .id()
            .clone()
    };
    add("taken@example.com");
    let gone = add("gone@example.com");
    rig.identity
        .delete_user(&rig.realm, &gone)
        .expect("delete the user");

    let mut answers = Vec::new();
    let addresses = [
        "free@example.com",
        "free@example.com",
        "taken@example.com",
        "gone@example.com",
    ];
    for email in addresses {
        let answer = Browser::default().register(&rig, email).await;
        let cookies: Vec<(String, String)> = answer
            .cookies
            .iter()
            .map(|line| {
                let (pair, attributes) = line.split_once(';').expect("cookie attributes");
                let (name, _) = pair.split_once('=').expect("cookie pair");
                (name.to_string(), attributes.to_string())
            })
            .collect();
        answers.push((answer.status, answer.location, answer.body, cookies));
    }
    assert_eq!(answers[0].0, StatusCode::SEE_OTHER);
    assert_eq!(answers[0].3.len(), 1, "{:?}", answers[0].3);
    for (answer, email) in answers.iter().zip(addresses).skip(1) {
        assert_eq!(answer, &answers[0], "{email}");
    }
    Browser::default().register(&rig, "last@example.com").await;
    let mails = rig.mails(4).await;
    let mut to: Vec<&str> = mails.iter().map(|mail| mail.to.as_str()).collect();
    to.sort_unstable();
    let expected = [
        "free@example.com",
        "free@example.com",
        "last@example.com",
        "taken@example.com",
    ];
    assert_eq!(to, expected, "a deleted address gets no mail");
}

async fn use_link(
    rig: &Rig,
    browser: &mut Browser,
    page: &str,
    token: &str,
    fields: &[(&str, &str)],
) -> Answer {
    let link = format!("{page}?token={token}");
    let first = browser.send(rig, "GET", &link, &[]).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    let html = browser.send(rig, "GET", page, &[]).await.body;
    let binding = hidden(&html, "link_binding");
    let csrf = hidden(&html, "_csrf");
    let mut form = vec![("link_binding", binding.as_str()), ("_csrf", csrf.as_str())];
    form.extend_from_slice(fields);
    browser.send(rig, "POST", page, &form).await
}

fn signs_in(answer: &Answer) -> bool {
    answer
        .cookies
        .iter()
        .any(|line| line.starts_with("hearth_ui_session=") && !line.contains("Max-Age=0"))
}

#[tokio::test]
async fn a_magic_link_opens_an_account_whose_first_mail_was_lost() {
    let rig = rig();
    rig.registered().await;
    let mailed = rig.identity.request_magic_link(&rig.realm, OWNER);
    let mailed = mailed.expect("magic link");

    let page = "/ui/realms/acme/magic-link";
    let mut browser = Browser::default();
    let answer = use_link(&rig, &mut browser, page, mailed.token(), &[]).await;

    assert!(signs_in(&answer), "{} {}", answer.status, answer.body);
    assert_eq!(rig.user().status(), UserStatus::Active);
    assert!(rig.user().email_verified());
    assert!(!rig.opens(REGISTERED));

    let account = browser.send(&rig, "GET", "/ui/account", &[]).await.body;
    assert!(account.contains(NO_PASSWORD), "{account}");
    assert!(!account.contains("Current password"), "{account}");
    let set_page = "/ui/realms/acme/forgot-password";
    assert!(
        account.contains(&format!("href=\"{set_page}\"")),
        "{account}"
    );

    let asked = browser.send(&rig, "GET", set_page, &[]).await;
    assert_eq!(asked.status, StatusCode::OK);
    let mailed = rig.identity.request_password_reset(&rig.realm, OWNER);
    let mailed = mailed.expect("reset").expect("a link");
    let page = "/ui/realms/acme/reset-password";
    let chosen = [("password", NEW), ("password_confirm", NEW)];
    use_link(&rig, &mut browser, page, &mailed, &chosen).await;
    assert!(rig.opens(NEW));

    let mut browser = Browser::default();
    let signed_in = sign_in(&rig, &mut browser, NEW).await;
    assert!(signs_in(&signed_in), "{}", signed_in.body);
    let account = browser.send(&rig, "GET", "/ui/account", &[]).await.body;
    assert!(!account.contains(NO_PASSWORD), "{account}");
    assert!(account.contains("Current password"), "{account}");
}

#[tokio::test]
async fn a_realm_without_passwords_does_not_offer_to_set_one() {
    let rig = rig();
    let config = RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        allowed_auth_methods: Some(vec!["magic_link".to_string()]),
        ..RealmConfig::default()
    };
    let request = UpdateRealmRequest {
        config: Some(config),
        ..UpdateRealmRequest::default()
    };
    let changed = rig.identity.update_realm(&rig.realm, &request);
    changed.expect("only magic links");
    let mailed = rig.identity.request_magic_link(&rig.realm, OWNER);
    let mailed = mailed.expect("magic link");

    let mut browser = Browser::default();
    let page = "/ui/realms/acme/magic-link";
    let answer = use_link(&rig, &mut browser, page, mailed.token(), &[]).await;
    assert!(signs_in(&answer), "{} {}", answer.status, answer.body);
    let account = browser.send(&rig, "GET", "/ui/account", &[]).await;
    assert_eq!(account.status, StatusCode::OK);
    assert!(!account.body.contains(NO_PASSWORD), "{}", account.body);
}

async fn sign_in(rig: &Rig, browser: &mut Browser, password: &str) -> Answer {
    let login = "/ui/realms/acme/login";
    let html = browser.send(rig, "GET", login, &[]).await.body;
    let csrf = hidden(&html, "_csrf");
    let form = [
        ("email", OWNER),
        ("password", password),
        ("_csrf", csrf.as_str()),
    ];
    browser.send(rig, "POST", login, &form).await
}

#[tokio::test]
async fn a_password_reset_opens_an_account_whose_first_mail_was_lost() {
    let rig = rig();
    rig.registered().await;
    let mailed = rig.identity.request_password_reset(&rig.realm, OWNER);
    let mailed = mailed.expect("reset").expect("a link");

    let page = "/ui/realms/acme/reset-password";
    let chosen = [("password", NEW), ("password_confirm", NEW)];
    use_link(&rig, &mut Browser::default(), page, &mailed, &chosen).await;

    let answer = sign_in(&rig, &mut Browser::default(), NEW).await;
    assert!(signs_in(&answer), "{} {}", answer.status, answer.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_server_refuses_an_invited_person_and_leaves_the_link_valid() {
    init_user_create_gate(UserCreateGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(50),
        retry_after: Duration::from_secs(1),
    });
    let rig = rig();
    let request = CreateUserRequest {
        email: "inviter@example.com".to_string(),
        display_name: "Inviter".to_string(),
        ..Default::default()
    };
    let inviter = rig.identity.create_user(&rig.realm, &request);
    let request = CreateOrganizationRequest {
        name: "Harbour".to_string(),
        slug: "harbour".to_string(),
        ..Default::default()
    };
    let org = rig.identity.create_organization(&rig.realm, &request);
    let request = CreateInvitationRequest {
        org_id: org.expect("organization").id().clone(),
        email: OWNER.to_string(),
        role: OrganizationRole::Member,
        invited_by: inviter.expect("inviter").id().clone(),
    };
    let sent = rig.identity.create_invitation(&rig.realm, &request);
    let token = sent.expect("invitation").1;
    let page = "/ui/realms/acme/accept-invitation";
    let account = [
        ("first_name", "Ada"),
        ("last_name", "Example"),
        ("password", NEW),
        ("password_confirm", NEW),
    ];

    rig.lookup.fills_the_server.store(true, Ordering::SeqCst);
    let refused = use_link(&rig, &mut Browser::default(), page, &token, &account).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    let created = rig.identity.get_user_by_email(&rig.realm, OWNER);
    assert!(created.expect("lookup").is_none());

    rig.lookup.fills_the_server.store(false, Ordering::SeqCst);
    rig.lookup.place.lock().expect("place").take();
    let joined = use_link(&rig, &mut Browser::default(), page, &token, &account).await;
    assert!(joined.body.contains("joined Harbour"), "{}", joined.body);
    assert!(rig.opens(NEW));
}

#[tokio::test]
async fn a_registration_from_the_sign_in_page_of_an_app_leads_back_to_the_app() {
    const APP: &str = "/ui/realms/acme/oauth/authorize?client_id=app1&state=a%26b";
    let rig = rig();
    let mut browser = Browser::default();
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", APP)
        .finish();

    let form = format!("/ui/realms/acme/register?{query}");
    let form = browser.send(&rig, "GET", &form, &[]).await;
    let back = format!("href=\"/ui/realms/acme/login?{query}\"");
    assert!(form.body.contains(&back), "{}", form.body);
    let csrf = hidden(&form.body, "_csrf");
    let fields = [
        ("email", OWNER),
        ("first_name", "Ada"),
        ("last_name", "Example"),
        ("password", REGISTERED),
        ("password_confirm", REGISTERED),
        ("_csrf", csrf.as_str()),
    ];
    let sent = browser
        .send(&rig, "POST", "/ui/realms/acme/register", &fields)
        .await;
    assert_eq!(sent.status, StatusCode::SEE_OTHER, "{}", sent.body);
    let token = rig.token_of_mail(1).await;
    let page = browser.open(&rig, &token).await;
    let done = browser.confirm(&rig, &page, &[]).await;
    assert_eq!(done.status, StatusCode::OK);
    assert!(done.body.contains(&back), "{}", done.body);

    let login = format!("/ui/realms/acme/login?{query}");
    let login = browser.send(&rig, "GET", &login, &[]).await;
    let (csrf, return_to) = (
        hidden(&login.body, "_csrf"),
        hidden(&login.body, "return_to"),
    );
    let return_to = return_to.replace("&#38;", "&").replace("&amp;", "&");
    let fields = [
        ("email", OWNER),
        ("password", REGISTERED),
        ("_csrf", csrf.as_str()),
        ("return_to", return_to.as_str()),
    ];
    let signed_in = browser
        .send(&rig, "POST", "/ui/realms/acme/login", &fields)
        .await;
    let target = format!("content=\"0;url={}\"", APP.replace('&', "&amp;"));
    assert!(signed_in.body.contains(&target), "{}", signed_in.body);
}

#[tokio::test]
async fn a_registration_page_does_not_remember_an_address_outside_the_server() {
    let rig = rig();
    let mut browser = Browser::default();
    let page = "/ui/realms/acme/register?return_to=https%3A%2F%2Fevil.example%2F";
    let form = browser.send(&rig, "GET", page, &[]).await;
    assert_eq!(form.status, StatusCode::OK);
    assert!(!form.body.contains("evil.example"), "{}", form.body);
    assert!(
        !form.cookies.iter().any(|line| line.contains("evil")),
        "{:?}",
        form.cookies
    );
}

#[tokio::test]
async fn a_later_registration_without_an_app_does_not_lead_to_the_earlier_app() {
    let rig = rig();
    let mut browser = Browser::default();
    let old = "/ui/realms/acme/register?return_to=%2Fui%2Fconsents";
    let form = browser.send(&rig, "GET", old, &[]).await;
    assert!(form.cookies.iter().any(|line| line.contains("consents")));

    browser.register(&rig, OWNER).await;
    let token = rig.token_of_mail(1).await;
    let page = browser.open(&rig, &token).await;
    let done = browser.confirm(&rig, &page, &[]).await;
    assert_eq!(done.status, StatusCode::OK);
    assert!(!done.body.contains("consents"), "{}", done.body);
}

#[tokio::test]
async fn the_link_that_reloads_an_expired_registration_form_keeps_the_way_back() {
    let rig = rig();
    let mut browser = Browser::default();
    let page = "/ui/realms/acme/register?return_to=%2Fui%2Fconsents";
    browser.send(&rig, "GET", page, &[]).await;
    let form = [
        ("email", OWNER),
        ("password", REGISTERED),
        ("password_confirm", REGISTERED),
        ("_csrf", "expired"),
    ];
    let refused = browser
        .send(&rig, "POST", "/ui/realms/acme/register", &form)
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    let link = format!("href=\"{page}\"");
    assert!(refused.body.contains(&link), "{}", refused.body);
}

#[tokio::test]
async fn every_page_that_sets_a_password_says_that_it_is_leaked() {
    const REGISTER: &str = "/ui/realms/acme/register";
    const RESET: &str = "/ui/realms/acme/reset-password";
    const UPDATE: &str = "/required-action/UPDATE_PASSWORD";
    let rig = rig();
    let mut browser = Browser::default();
    let form = browser.send(&rig, "GET", REGISTER, &[]).await;
    let csrf = hidden(&form.body, "_csrf");
    let fields = [
        ("email", OWNER),
        ("first_name", "Ada"),
        ("last_name", "Example"),
        ("password", LEAKED),
        ("password_confirm", LEAKED),
        ("_csrf", csrf.as_str()),
    ];
    let page = browser.send(&rig, "POST", REGISTER, &fields).await;
    assert!(page.body.contains(LEAK_MESSAGE), "{}", page.body);

    let user = rig
        .identity
        .create_user(
            &rig.realm,
            &CreateUserRequest {
                email: OWNER.to_string(),
                display_name: "Ada".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    rig.identity
        .set_password(&rig.realm, &user, &password(REGISTERED))
        .expect("password");
    let activate = |actions| {
        rig.identity
            .update_user(
                &rig.realm,
                &user,
                &UpdateUserRequest {
                    status: Some(UserStatus::Active),
                    add_required_actions: actions,
                    ..UpdateUserRequest::default()
                },
            )
            .expect("activate");
    };
    activate(Vec::new());
    let token = rig
        .identity
        .request_password_reset(&rig.realm, OWNER)
        .expect("reset")
        .expect("token");
    let fields = [("password", LEAKED), ("password_confirm", LEAKED)];
    let page = use_link(&rig, &mut Browser::default(), RESET, &token, &fields).await;
    assert!(page.body.contains(LEAK_MESSAGE), "{}", page.body);

    let mut browser = Browser::default();
    let signed_in = sign_in(&rig, &mut browser, REGISTERED).await;
    assert!(signs_in(&signed_in), "{}", signed_in.body);
    let account = browser.send(&rig, "GET", "/ui/account", &[]).await;
    let csrf = hidden(&account.body, "_csrf");
    let fields = [
        ("current_password", REGISTERED),
        ("new_password", LEAKED),
        ("confirm_password", LEAKED),
        ("_csrf", csrf.as_str()),
    ];
    let page = browser
        .send(&rig, "POST", "/ui/account/password", &fields)
        .await;
    assert!(page.body.contains(LEAK_MESSAGE), "{}", page.body);

    activate(vec![RequiredAction::UpdatePassword]);
    let mut browser = Browser::default();
    sign_in(&rig, &mut browser, REGISTERED).await;
    let form = browser.send(&rig, "GET", UPDATE, &[]).await;
    let csrf = hidden(&form.body, "_csrf");
    let fields = [
        ("current_password", REGISTERED),
        ("new_password", LEAKED),
        ("confirm_password", LEAKED),
        ("_csrf", csrf.as_str()),
    ];
    let page = browser.send(&rig, "POST", UPDATE, &fields).await;
    assert!(page.body.contains(LEAK_MESSAGE), "{}", page.body);
}
