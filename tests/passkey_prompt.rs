use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, PasskeyPrompt, RealmConfig,
    RegisterClientRequest, RequiredAction, UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine, StorageError,
};
use hearth_test_support::webauthn_helper::TestAuthenticator;
use tower::ServiceExt as _;

const EMAIL: &str = "ada@prompt.test";
const PASSWORD: &str = "correct-horse-battery-staple-97";
const NEW_PASSWORD: &str = "another-horse-battery-staple-98";
const REDIRECT: &str = "https://app.example.com/callback";
const REALM: &str = "prompt";
const ORIGIN: &str = "http://localhost";
const SECOND: i64 = 1_000_000;
const DAY: i64 = 86_400 * SECOND;

#[derive(Default)]
struct Browser {
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn header(&self) -> String {
        let pairs = self.cookies.iter().map(|(k, v)| format!("{k}={v}"));
        pairs.collect::<Vec<_>>().join("; ")
    }

    fn keep(&mut self, headers: &HeaderMap) {
        for cookie in headers.get_all(header::SET_COOKIE) {
            let cookie = cookie.to_str().expect("ascii cookie");
            let (pair, attributes) = cookie.split_once(';').unwrap_or((cookie, ""));
            let (name, value) = pair.split_once('=').expect("name=value");
            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_string(), value.to_string());
            }
        }
    }

    fn csrf(&self) -> String {
        self.cookies
            .get("hearth_ui_csrf")
            .cloned()
            .unwrap_or_default()
    }
}

struct Page {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Page {
    async fn of(resp: Response) -> Self {
        let (parts, body) = resp.into_parts();
        let bytes = to_bytes(body, 4 << 20).await.expect("body");
        Self {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    fn next(&self) -> String {
        let value = |name| self.headers.get(name).and_then(|v| v.to_str().ok());
        value(header::LOCATION)
            .or_else(|| value(header::REFRESH).and_then(|v| v.strip_prefix("0;url=")))
            .unwrap_or_default()
            .to_string()
    }

    fn ticket(&self) -> String {
        let (_, rest) = self
            .body
            .split_once("data-ticket=\"")
            .unwrap_or_else(|| panic!("no ticket in: {}", self.body));
        rest.split('"').next().expect("closing quote").to_string()
    }
}

struct TicketRowFails {
    inner: EmbeddedStorageEngine,
    broken: Arc<AtomicBool>,
}

impl StorageEngine for TicketRowFails {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let is_ticket = String::from_utf8_lossy(key).contains("passkey-ticket:");
        if is_ticket && self.broken.load(Ordering::SeqCst) {
            return Err(StorageError::Io(std::io::Error::other("injected fault")));
        }
        self.inner.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm, start, end)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    clock: Arc<FakeClock>,
    realm: RealmId,
    user: UserId,
    ticket_row_fails: Arc<AtomicBool>,
    audit: Arc<dyn AuditEngine>,
}

impl Rig {
    fn new(prompt: PasskeyPrompt) -> Self {
        Self::with(RealmConfig {
            passkey_prompt: Some(prompt),
            ..RealmConfig::default()
        })
    }

    fn with(config: RealmConfig) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let ticket_row_fails = Arc::new(AtomicBool::new(false));
        let storage: Arc<dyn StorageEngine> = Arc::new(TicketRowFails {
            inner: EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
            broken: Arc::clone(&ticket_row_fails),
        });
        let fake = Arc::new(FakeClock::new(SystemClock.now()));
        let clock = Arc::clone(&fake) as Arc<dyn Clock>;
        let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        );
        let identity: Arc<dyn IdentityEngine> = Arc::new(engine.expect("engine"));
        let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let realm = identity
            .create_realm(&CreateRealmRequest {
                name: REALM.to_string(),
                config: Some(config),
            })
            .expect("realm")
            .id()
            .clone();
        let user = identity
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: EMAIL.to_string(),
                    display_name: "Ada".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("user")
            .id()
            .clone();
        let password = CleartextPassword::from_string(PASSWORD.to_string());
        identity
            .set_password(&realm, &user, &password)
            .expect("password");
        let active = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..UpdateUserRequest::default()
        };
        identity
            .update_user(&realm, &user, &active)
            .expect("activate");

        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        );
        let onboarding = Arc::new(OnboardingService::new(
            Arc::clone(&identity),
            Arc::clone(&rbac),
            Arc::new(email.expect("email")),
            dir.path().to_path_buf(),
        ));
        let state = WebState::new(
            Arc::clone(&identity),
            rbac,
            Arc::clone(&audit),
            onboarding,
            CookieSecret::from_bytes([29u8; 32]),
            None,
            clock,
        )
        .with_dev_mode(true);
        Self {
            _dir: dir,
            app: web::router(state),
            identity,
            clock: fake,
            realm,
            user,
            ticket_row_fails,
            audit,
        }
    }

    async fn send(&self, browser: &mut Browser, request: Request<Body>) -> Page {
        let resp = self.app.clone().oneshot(request).await.expect("oneshot");
        browser.keep(resp.headers());
        Page::of(resp).await
    }

    async fn get(&self, browser: &mut Browser, uri: &str) -> Page {
        let request = Request::builder()
            .uri(uri)
            .header(header::COOKIE, browser.header())
            .body(Body::empty())
            .expect("GET");
        self.send(browser, request).await
    }

    async fn post(&self, browser: &mut Browser, uri: &str, fields: &[(&str, &str)]) -> Page {
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::COOKIE, browser.header())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .expect("POST");
        self.send(browser, request).await
    }

    async fn post_json(
        &self,
        browser: &mut Browser,
        uri: &str,
        ticket: Option<&str>,
        body: serde_json::Value,
    ) -> Page {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::COOKIE, browser.header())
            .header("x-csrf-token", browser.csrf())
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(ticket) = ticket {
            request = request.header("x-passkey-ticket", ticket);
        }
        let request = request.body(Body::from(body.to_string())).expect("POST");
        self.send(browser, request).await
    }

    async fn sign_in(&self, return_to: &str) -> (Browser, Page) {
        let mut browser = Browser::default();
        let fields = [
            ("email", EMAIL),
            ("password", PASSWORD),
            ("return_to", return_to),
        ];
        let uri = format!("/ui/realms/{REALM}/login");
        let page = self.post(&mut browser, &uri, &fields).await;
        (browser, page)
    }

    async fn sign_in_by_mail_link(&self, email: &str) -> (Browser, Page) {
        let mut browser = Browser::default();
        let link = self
            .identity
            .request_magic_link(&self.realm, email)
            .expect("link");
        let uri = format!("/ui/realms/{REALM}/magic-link");
        let opened = format!("{uri}?token={}", link.token());
        let next = self.get(&mut browser, &opened).await.next();
        let page = self.get(&mut browser, &next).await;
        let field = |name: &str| {
            let start = format!("name=\"{name}\" value=\"");
            let (_, rest) = page.body.split_once(&start).expect("hidden field");
            rest.split('"').next().expect("closing quote").to_string()
        };
        let (csrf, binding) = (field("_csrf"), field("link_binding"));
        let fields = [("_csrf", csrf.as_str()), ("link_binding", binding.as_str())];
        let signed_in = self.post(&mut browser, &uri, &fields).await;
        assert!(browser.cookies.contains_key("hearth_ui_session"));
        (browser, signed_in)
    }

    fn add_user(&self, email: &str) -> UserId {
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: "Bea".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        };
        let user = self.identity.create_user(&self.realm, &request);
        let user = user.expect("user").id().clone();
        let active = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..UpdateUserRequest::default()
        };
        self.identity
            .update_user(&self.realm, &user, &active)
            .expect("activate");
        user
    }

    async fn prompted(&self) -> (Browser, Page) {
        let (mut browser, signed_in) = self.sign_in("/ui/account").await;
        assert_prompt(&signed_in, "/ui/account");
        let page = self.get(&mut browser, &signed_in.next()).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        (browser, page)
    }

    async fn choose(&self, browser: &mut Browser, outcome: &str, return_to: &str) -> Page {
        let csrf = browser.csrf();
        let fields = [
            ("_csrf", csrf.as_str()),
            ("return_to", return_to),
            ("outcome", outcome),
        ];
        self.post(browser, "/ui/passkey-prompt", &fields).await
    }

    async fn begin(&self, browser: &mut Browser, ticket: Option<&str>) -> Page {
        let uri = "/ui/account/passkeys/register-begin";
        self.post_json(browser, uri, ticket, serde_json::json!({}))
            .await
    }

    async fn enrol(&self, browser: &mut Browser, ticket: &str) {
        let begun = self.begin(browser, Some(ticket)).await;
        assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
        let options: serde_json::Value = serde_json::from_str(&begun.body).expect("options");
        let challenge = URL_SAFE_NO_PAD
            .decode(options["challenge"].as_str().expect("challenge"))
            .expect("base64url");
        let (client_data, attestation) = TestAuthenticator::new("localhost")
            .build_verified_registration_response(&challenge, ORIGIN);
        let body = serde_json::json!({
            "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
            "attestation_object": URL_SAFE_NO_PAD.encode(attestation),
        });
        let uri = "/ui/account/passkeys/register-complete";
        let done = self.post_json(browser, uri, None, body).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    }

    fn passkeys(&self) -> Vec<Vec<u8>> {
        let held = self
            .identity
            .list_webauthn_credentials(&self.realm, &self.user)
            .expect("passkeys");
        held.iter().map(|p| p.credential_id().to_vec()).collect()
    }

    fn authorize_uri(&self, mfa_required: Option<bool>) -> String {
        let client = self
            .identity
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "App".to_string(),
                    redirect_uris: vec![REDIRECT.to_string()],
                    grant_types: vec!["authorization_code".to_string()],
                    trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                    mfa_required,
                    ..RegisterClientRequest::default()
                },
            )
            .expect("client");
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id().as_uuid().to_string())
            .append_pair("redirect_uri", REDIRECT)
            .append_pair("scope", "openid")
            .append_pair("state", "s1")
            .append_pair(
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .append_pair("code_challenge_method", "S256")
            .finish();
        format!("/ui/realms/{REALM}/oauth/authorize?{query}")
    }
}

fn assert_prompt(page: &Page, return_to: &str) {
    let next = page.next();
    let (path, query) = next.split_once('?').unwrap_or((&next, ""));
    assert_eq!(path, "/ui/passkey-prompt", "{next:?}");
    let kept = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "return_to")
        .map(|(_, value)| value.into_owned());
    assert_eq!(kept.as_deref(), Some(return_to));
}

fn assert_step_up_required(page: &Page) {
    assert_eq!(page.status, StatusCode::FORBIDDEN, "{}", page.body);
    assert!(page.body.contains("step_up_required"), "{}", page.body);
}

fn counted(outcome: &str) -> f64 {
    hearth::metrics::metrics()
        .passkey_prompt_total
        .with_label_values(&[outcome])
        .get()
}

fn assert_counted(shown: f64, enrolled: f64, dismissed: f64, unsupported: f64) {
    let now = ["shown", "enrolled", "dismissed", "unsupported"].map(counted);
    assert_eq!(now, [shown, enrolled, dismissed, unsupported]);
}

#[tokio::test]
async fn a_password_user_leaves_the_prompt_with_one_click_and_then_gets_the_code() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let app = rig.authorize_uri(None);
    let (mut browser, signed_in) = rig.sign_in(&app).await;
    assert_prompt(&signed_in, &app);
    let before = counted("dismissed");

    let page = rig.get(&mut browser, &signed_in.next()).await;
    assert_eq!(page.status, StatusCode::OK);
    for text in [
        "Create a passkey",
        "Not now",
        r#"name="outcome" value="dismissed""#,
    ] {
        assert!(page.body.contains(text), "{text}: {}", page.body);
    }
    let left = rig.choose(&mut browser, "dismissed", &app).await;
    assert_eq!(left.next(), app);
    assert!((counted("dismissed") - before - 1.0).abs() < f64::EPSILON);

    let answer = rig.get(&mut browser, &app).await.next();
    assert!(answer.starts_with(REDIRECT), "{answer}");
    assert!(answer.contains("code="), "{answer}");
}

#[tokio::test]
async fn a_request_that_allows_no_page_never_gets_the_prompt() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let app = rig.authorize_uri(None);
    let (mut browser, signed_in) = rig.sign_in(&app).await;
    assert_prompt(&signed_in, &app);
    let silent = format!("{app}&prompt=none");
    let answer = rig.get(&mut browser, &silent).await.next();
    assert!(answer.starts_with(REDIRECT), "{answer}");
}

#[tokio::test]
async fn every_login_asks_again_at_the_next_sign_in() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, _) = rig.prompted().await;
    rig.choose(&mut browser, "dismissed", "/ui/account").await;
    let (_, again) = rig.sign_in("/ui/account").await;
    assert_prompt(&again, "/ui/account");
}

#[tokio::test]
async fn an_interval_waits_after_not_now_and_not_after_continue() {
    let rig = Rig::new(PasskeyPrompt::Interval { days: 7 });
    let (mut browser, _) = rig.prompted().await;
    rig.choose(&mut browser, "unsupported", "/ui/account").await;

    let (mut browser, _) = rig.prompted().await;
    let left = rig.choose(&mut browser, "dismissed", "/ui/account").await;
    assert_eq!(left.next(), "/ui/account");

    rig.clock.advance(6 * DAY);
    let (_, on_another_device) = rig.sign_in("/ui/account").await;
    assert_eq!(on_another_device.next(), "/ui/account");

    rig.clock.advance(DAY);
    let (_, later) = rig.sign_in("/ui/account").await;
    assert_prompt(&later, "/ui/account");
}

#[tokio::test]
async fn a_realm_with_the_prompt_off_goes_straight_on() {
    let rig = Rig::new(PasskeyPrompt::Off);
    let (_, signed_in) = rig.sign_in("/ui/account").await;
    assert_eq!(signed_in.next(), "/ui/account");
}

#[tokio::test]
async fn a_required_action_runs_before_the_prompt() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let owed = UpdateUserRequest {
        add_required_actions: vec![RequiredAction::UpdatePassword],
        ..UpdateUserRequest::default()
    };
    rig.identity
        .update_user(&rig.realm, &rig.user, &owed)
        .expect("owed action");
    let (mut browser, signed_in) = rig.sign_in("/ui/account").await;
    assert_eq!(signed_in.next(), "/required-action/UPDATE_PASSWORD");

    let ra_token = browser.cookies["hearth_ra_session"].clone();
    let csrf =
        web::required_action::ra_form_token_for(&CookieSecret::from_bytes([29u8; 32]), &ra_token);
    let fields = [
        ("_csrf", csrf.as_str()),
        ("current_password", PASSWORD),
        ("new_password", NEW_PASSWORD),
        ("confirm_password", NEW_PASSWORD),
    ];
    let uri = "/required-action/UPDATE_PASSWORD";
    let changed = rig.post(&mut browser, uri, &fields).await;
    assert_prompt(&changed, "/ui/account");
}

#[tokio::test]
async fn an_app_that_asks_for_a_second_factor_comes_first() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let app = rig.authorize_uri(Some(true));
    let (mut browser, signed_in) = rig.sign_in(&app).await;
    assert_eq!(signed_in.next(), app);
    let next = rig.get(&mut browser, &app).await.next();
    assert_eq!(next, "/required-action/enroll-mfa");
}

#[tokio::test]
async fn the_ticket_enrols_one_passkey_and_the_sign_in_goes_on() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    let ticket = page.ticket();
    rig.enrol(&mut browser, &ticket).await;
    assert_eq!(rig.passkeys().len(), 1);
    let left = rig.choose(&mut browser, "enrolled", "/ui/account").await;
    assert_eq!(left.next(), "/ui/account");
    assert_counted(1.0, 1.0, 0.0, 0.0);
}

#[tokio::test]
async fn a_used_ticket_is_no_proof() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    let ticket = page.ticket();
    let first = rig.begin(&mut browser, Some(&ticket)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_step_up_required(&rig.begin(&mut browser, Some(&ticket)).await);
}

#[tokio::test]
async fn a_cancelled_try_shows_the_page_again_with_a_new_ticket() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    let first = page.ticket();
    rig.begin(&mut browser, Some(&first)).await;
    let uri = "/ui/passkey-prompt?return_to=%2Fui%2Faccount&failed=1";
    let again = rig.get(&mut browser, uri).await;
    assert!(again.body.contains("Not now"), "{}", again.body);
    assert!(
        again.body.contains("No passkey was created"),
        "{}",
        again.body
    );
    let second = again.ticket();
    assert_ne!(first, second);
    rig.enrol(&mut browser, &second).await;
    assert!((counted("shown") - 1.0).abs() < f64::EPSILON);
}

#[tokio::test]
async fn a_ticket_ends_300_seconds_after_the_sign_in() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    rig.clock.advance(301 * SECOND);
    let ticket = page.ticket();
    assert_step_up_required(&rig.begin(&mut browser, Some(&ticket)).await);

    let (mut browser, page) = rig.prompted().await;
    rig.clock.advance(299 * SECOND);
    let ticket = page.ticket();
    let begun = rig.begin(&mut browser, Some(&ticket)).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
}

#[tokio::test]
async fn a_ticket_of_another_session_is_no_proof() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (_, page) = rig.prompted().await;
    let (mut other, _) = rig.prompted().await;
    let ticket = page.ticket();
    assert_step_up_required(&rig.begin(&mut other, Some(&ticket)).await);
    let (nonce, _) = ticket.split_once('.').expect("nonce.mac");
    let forged = format!("{nonce}.AAAA");
    assert_step_up_required(&rig.begin(&mut other, Some(&forged)).await);
}

#[tokio::test]
async fn a_ticket_does_not_remove_a_passkey() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    let uri = "/ui/passkey-prompt?return_to=%2Fui%2Faccount";
    let unused = rig.get(&mut browser, uri).await.ticket();
    rig.enrol(&mut browser, &page.ticket()).await;
    let id = URL_SAFE_NO_PAD.encode(&rig.passkeys()[0]);
    let form = format!("_csrf={}", browser.csrf());
    let request = Request::builder()
        .method("POST")
        .uri(format!("/ui/account/passkeys/{id}/delete"))
        .header(header::COOKIE, browser.header())
        .header("x-passkey-ticket", &unused)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .expect("POST");
    let refused = rig.send(&mut browser, request).await;
    assert_step_up_required(&refused);
    assert_eq!(rig.passkeys().len(), 1);
}

#[tokio::test]
async fn the_ticket_is_in_the_page_and_in_no_cookie() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (browser, page) = rig.prompted().await;
    let ticket = page.ticket();
    assert!(ticket.len() > 43 * 2, "{ticket}");
    assert!(page.headers.get(header::SET_COOKIE).is_none());
    assert!(!browser.header().contains(&ticket));
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn a_session_that_is_not_owed_the_prompt_gets_no_ticket() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, _) = rig.prompted().await;
    rig.choose(&mut browser, "dismissed", "/ui/account").await;
    let uri = "/ui/passkey-prompt?return_to=%2Fui%2Faccount";
    let page = rig.get(&mut browser, uri).await;
    assert_eq!(page.next(), "/ui/account");
    assert!(!page.body.contains("data-ticket"), "{}", page.body);
}

#[tokio::test]
async fn the_prompt_never_leaves_for_another_site() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, _) = rig.prompted().await;
    let away = "https://evil.example/";
    let left = rig.choose(&mut browser, "dismissed", away).await;
    assert_eq!(left.next(), "/ui");
}

#[tokio::test]
async fn leaving_the_prompt_needs_the_form_token() {
    let rig = Rig::new(PasskeyPrompt::Interval { days: 7 });
    let (mut browser, _) = rig.prompted().await;
    let fields = [("_csrf", "wrong"), ("outcome", "dismissed")];
    let refused = rig.post(&mut browser, "/ui/passkey-prompt", &fields).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let (_, again) = rig.sign_in("/ui/account").await;
    assert_prompt(&again, "/ui/account");
}

#[tokio::test]
async fn a_change_of_the_realm_setting_counts_at_the_next_sign_in() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    rig.prompted().await;
    let off = UpdateRealmRequest {
        config: Some(RealmConfig {
            passkey_prompt: Some(PasskeyPrompt::Off),
            ..RealmConfig::default()
        }),
        ..UpdateRealmRequest::default()
    };
    rig.identity.update_realm(&rig.realm, &off).expect("update");
    let (_, signed_in) = rig.sign_in("/ui/account").await;
    assert_eq!(signed_in.next(), "/ui/account");
}

#[tokio::test]
async fn a_mail_link_offers_no_passkey_to_an_account_with_a_password() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (_, signed_in) = rig.sign_in_by_mail_link(EMAIL).await;
    let next = signed_in.next();
    assert!(
        !next.is_empty() && !next.contains("passkey-prompt"),
        "{next}"
    );
}

#[tokio::test]
async fn a_mail_link_offers_a_passkey_to_an_account_without_a_password() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    rig.add_user("bea@prompt.test");
    let (mut browser, signed_in) = rig.sign_in_by_mail_link("bea@prompt.test").await;
    let next = signed_in.next();
    assert!(next.starts_with("/ui/passkey-prompt"), "{next}");
    let ticket = rig.get(&mut browser, &next).await.ticket();
    let begun = rig.begin(&mut browser, Some(&ticket)).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
}

#[tokio::test]
async fn a_ticket_that_cannot_be_marked_as_used_is_no_proof() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    rig.ticket_row_fails.store(true, Ordering::SeqCst);
    let refused = rig.begin(&mut browser, Some(&page.ticket())).await;
    assert_step_up_required(&refused);
}

#[tokio::test]
async fn the_prompt_keeps_every_cookie_of_the_sign_in() {
    const DEVICE: &str = "__Host-hearth_device_";
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let names = |browser: &Browser| -> Vec<String> {
        let names = browser.cookies.keys().map(String::as_str);
        names
            .map(|name| {
                if name.starts_with(DEVICE) {
                    DEVICE
                } else {
                    name
                }
            })
            .map(str::to_string)
            .collect()
    };
    let (prompted, _) = rig.sign_in("/ui/account").await;
    let off = Rig::new(PasskeyPrompt::Off);
    let (straight_on, _) = off.sign_in("/ui/account").await;
    let mut wanted = names(&straight_on);
    for name in [
        DEVICE,
        "hearth_ui_session",
        "hearth_ui_csrf",
        "hearth_ui_last_realm",
    ] {
        assert!(wanted.iter().any(|n| n == name), "{name}: {wanted:?}");
    }
    wanted.push("hearth_ui_passkey_prompt".to_string());
    wanted.sort();
    assert_eq!(names(&prompted), wanted);
}

#[tokio::test]
async fn the_mark_of_one_sign_in_opens_no_page_in_another() {
    const MARK: &str = "hearth_ui_passkey_prompt";
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (first, signed_in) = rig.sign_in("/ui/account").await;
    let (mut second, _) = rig.sign_in("/ui/account").await;
    let mark = first.cookies.get(MARK).expect("mark").clone();
    assert_ne!(second.cookies.get(MARK), Some(&mark));
    second.cookies.insert(MARK.to_string(), mark);
    let page = rig.get(&mut second, &signed_in.next()).await;
    assert_eq!(page.next(), "/ui/account");
}

#[tokio::test]
async fn the_page_names_the_account() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (_, page) = rig.prompted().await;
    assert!(page.body.contains(EMAIL), "{}", page.body);
}

#[tokio::test]
async fn the_audit_log_names_the_ticket_as_the_proof() {
    let rig = Rig::new(PasskeyPrompt::EveryLogin);
    let (mut browser, page) = rig.prompted().await;
    rig.begin(&mut browser, Some(&page.ticket())).await;
    let query = hearth::audit::AuditQuery::for_realm(rig.realm.clone());
    let events = rig.audit.query(&query).expect("audit");
    let named = events.iter().any(|event| {
        let metadata = serde_json::to_string(&event.metadata).expect("json");
        metadata.contains("passkey_register_start") && metadata.contains("sign_in_ticket")
    });
    assert!(named, "{events:?}");
}
