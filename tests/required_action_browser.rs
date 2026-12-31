use hearth_test_support::browser;
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::webauthn_helper;
use std::collections::BTreeMap;

use std::sync::{Arc, Mutex};

use axum::http::{header, StatusCode};
use browser::{body_text, hidden_fields, location, Browser};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, ClientTrustLevel, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OAuthClient, RealmConfig,
    RegisterClientRequest, RegistrationPolicy, RequiredAction, SessionContext, UpdateUserRequest,
    UserStatus, VerificationOrigin,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, RetryClass, StorageConfig};

const COOKIE_SECRET: [u8; 32] = [31u8; 32];
const PASSWORD: &str = "browser-jar-password-1";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CALLBACK: &str = "https://app.example.com/cb";

#[derive(Default)]
struct Outbox {
    mail: Mutex<Vec<String>>,
}

struct CapturingMail(Arc<Outbox>);
impl EmailSender for CapturingMail {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0
            .mail
            .lock()
            .unwrap()
            .push(format!("{}\n{}", message.text_body, message.html_body));
        Ok(())
    }
}

impl Outbox {
    async fn wait_for(&self, needle: &str) {
        let arrived = async {
            while !self.mail.lock().unwrap().iter().any(|m| m.contains(needle)) {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), arrived)
            .await
            .unwrap_or_else(|_| panic!("no mail says {needle:?}"));
    }

    async fn wait_for_count(&self, count: usize) {
        let arrived = async {
            while self.mail.lock().unwrap().len() < count {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), arrived)
            .await
            .unwrap_or_else(|_| panic!("{count} mails never arrived"));
        assert_eq!(self.mail.lock().unwrap().len(), count);
    }

    fn last_mail(&self) -> String {
        self.mail
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("an email was sent")
    }
}

fn six_digit_code(text: &str) -> String {
    let bytes = text.as_bytes();
    (0..bytes.len().saturating_sub(5))
        .find(|&i| {
            bytes[i..i + 6].iter().all(u8::is_ascii_digit)
                && (i == 0 || !bytes[i - 1].is_ascii_digit())
                && bytes.get(i + 6).is_none_or(|b| !b.is_ascii_digit())
        })
        .map(|i| text[i..i + 6].to_string())
        .expect("a six-digit code in the message")
}

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    client: OAuthClient,
    outbox: Arc<Outbox>,
    audit: Arc<dyn AuditEngine>,
    realm_name: String,
    storage: Arc<HookedStorage>,
}

fn build_rig(mfa_methods: &[&str]) -> Rig {
    build_rig_with(mfa_methods, false)
}

fn build_rig_with(mfa_methods: &[&str], webauthn_required: bool) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();
    let storage = Arc::new(HookedStorage::new(Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    )));
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
    ));
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as _,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit) as _,
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;
    let realm_name = format!("ra-jar-{}", uuid::Uuid::new_v4().simple());
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: Some(RealmConfig {
                mfa_methods: (!mfa_methods.is_empty())
                    .then(|| mfa_methods.iter().map(|m| (*m).to_string()).collect()),
                webauthn_required: webauthn_required.then_some(true),
                registration_policy: Some(RegistrationPolicy::Open),
                ..Default::default()
            }),
        })
        .expect("create realm");
    let client = identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Browser Jar App".to_string(),
                redirect_uris: vec![CALLBACK.to_string()],
                require_consent: false,
                grant_types: vec!["authorization_code".to_string()],
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");
    let outbox = Arc::new(Outbox::default());
    let email = Arc::new(
        EmailService::new(
            Arc::new(CapturingMail(Arc::clone(&outbox))),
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
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(email),
        Arc::clone(&clock),
    )
    .with_dev_mode(false);
    Rig {
        app: web::router(state),
        identity,
        realm_id: realm.id().clone(),
        client,
        outbox,
        audit,
        realm_name,
        storage,
    }
}

fn signed_in_browser(rig: &Rig, email: &str, actions: Vec<RequiredAction>) -> (Browser, UserId) {
    signed_in_browser_with(rig, email, actions, hearth::identity::MfaProof::Proved)
}

fn signed_in_browser_with(
    rig: &Rig,
    email: &str,
    actions: Vec<RequiredAction>,
    mfa_proof: hearth::identity::MfaProof,
) -> (Browser, UserId) {
    let user = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Jar User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    rig.identity
        .set_password(
            &rig.realm_id,
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");
    rig.identity
        .update_user(
            &rig.realm_id,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                add_required_actions: actions,
                ..Default::default()
            },
        )
        .expect("activate");
    let session = rig
        .identity
        .create_session(
            &rig.realm_id,
            user.id(),
            &SessionContext {
                mfa_proof,
                ..SessionContext::default()
            },
        )
        .expect("session");
    let issued = web::auth::session_cookies(
        &CookieSecret::from_bytes(COOKIE_SECRET),
        &rig.realm_id,
        session.id(),
        false,
    );
    let mut browser = Browser::new(rig.app.clone());
    browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
    browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
    (browser, user.id().clone())
}

fn authorize_uri(rig: &Rig) -> String {
    format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &response_type=code&scope=openid&state=s&code_challenge={PKCE_CHALLENGE}\
         &code_challenge_method=S256",
        rig.client.client_id().as_uuid()
    )
}

async fn start_flow(rig: &Rig, browser: &mut Browser) -> String {
    let resp = browser.get(&authorize_uri(rig)).await;
    assert!(
        resp.status().is_redirection(),
        "authorize: {}",
        resp.status()
    );
    let next = location(&resp).expect("Location");
    assert!(
        next.starts_with("/required-action/"),
        "unexpected redirect: {next}"
    );
    next
}

async fn open(browser: &mut Browser, page: &str) -> String {
    let resp = browser.get(page).await;
    assert_eq!(resp.status(), StatusCode::OK, "GET {page}");
    body_text(resp).await
}

async fn open_first_set_up(rig: &Rig, browser: &mut Browser) -> String {
    let confirmed = browser
        .confirm_mailed_code("/required-action/enroll-mfa/mailed-code", || {
            rig.outbox.last_mail()
        })
        .await;
    assert_eq!(location(&confirmed).as_deref(), Some(PASSKEY_PAGE));
    open(browser, PASSKEY_PAGE).await
}

async fn submit(
    browser: &mut Browser,
    html: &str,
    action: &str,
    typed: &[(&str, &str)],
) -> axum::response::Response {
    let mut fields = hidden_fields(html, action);
    fields.extend(
        typed
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
    );
    browser.post_form(action, &fields).await
}

async fn submit_forged(
    browser: &mut Browser,
    html: &str,
    action: &str,
    typed: &[(&str, &str)],
) -> axum::response::Response {
    let mut fields = hidden_fields(html, action);
    fields.retain(|(k, _)| k != "_csrf");
    fields.extend(
        typed
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
    );
    browser.post_form(action, &fields).await
}

fn continue_target(resp: &axum::response::Response) -> String {
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a form POST ends on the continue page"
    );
    assert!(
        resp.headers().get(header::LOCATION).is_none(),
        "the continue page carries no Location"
    );
    location(resp).expect("Refresh: 0;url=")
}

fn assert_flow_finished(resp: &axum::response::Response) {
    assert_leaves_flow(&continue_target(resp));
}

fn assert_redirected_out_of_flow(resp: &axum::response::Response) {
    assert!(
        resp.status().is_redirection(),
        "the action must complete, got {}",
        resp.status()
    );
    assert_leaves_flow(&location(resp).expect("Location"));
}

fn assert_leaves_flow(next: &str) {
    assert!(
        next.starts_with(CALLBACK) || next.starts_with("/ui/"),
        "completing the last action leaves the required-action flow, got {next}"
    );
}

fn assert_refused(resp: &axum::response::Response) {
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a POST without the page's token must be refused"
    );
}

#[tokio::test]
async fn update_password_completes_in_a_real_browser() {
    let rig = build_rig(&[]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-pw@example.com",
        vec![RequiredAction::UpdatePassword],
    );
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/UPDATE_PASSWORD");
    let html = open(&mut browser, &page).await;
    let new = "jar-new-password-2";
    let resp = submit(
        &mut browser,
        &html,
        &page,
        &[
            ("current_password", PASSWORD),
            ("new_password", new),
            ("confirm_password", new),
        ],
    )
    .await;
    assert_flow_finished(&resp);
    rig.outbox.wait_for("The password was changed for").await;
    assert!(rig
        .identity
        .verify_password(
            &rig.realm_id,
            &user,
            &CleartextPassword::from_string(new.to_string())
        )
        .expect("verify"));
}

#[tokio::test]
async fn update_password_refuses_a_forged_post() {
    let rig = build_rig(&[]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-pw-csrf@example.com",
        vec![RequiredAction::UpdatePassword],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let resp = submit_forged(
        &mut browser,
        &html,
        &page,
        &[
            ("current_password", PASSWORD),
            ("new_password", "attacker-password-9"),
            ("confirm_password", "attacker-password-9"),
        ],
    )
    .await;
    assert_refused(&resp);
    assert!(rig
        .identity
        .verify_password(
            &rig.realm_id,
            &user,
            &CleartextPassword::from_string(PASSWORD.to_string())
        )
        .expect("verify"));
}

#[tokio::test]
async fn email_otp_enrolment_completes_in_a_real_browser() {
    let rig = build_rig(&["email_otp"]);
    let (mut browser, _user) = signed_in_browser(
        &rig,
        "jar-emailotp@example.com",
        vec![RequiredAction::EnrollEmailOtp],
    );
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/ENROLL_EMAIL_OTP");
    let html = open(&mut browser, &page).await;
    let send = "/required-action/ENROLL_EMAIL_OTP/send";
    let resp = submit(&mut browser, &html, send, &[]).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the send step renders the code form"
    );
    let html = body_text(resp).await;
    let code = six_digit_code(&rig.outbox.last_mail());
    let resp = submit(
        &mut browser,
        &html,
        "/required-action/ENROLL_EMAIL_OTP/verify",
        &[("code", &code)],
    )
    .await;
    assert_flow_finished(&resp);
}

#[tokio::test]
async fn email_otp_enrolment_refuses_forged_posts() {
    let rig = build_rig(&["email_otp"]);
    let (mut browser, _user) = signed_in_browser(
        &rig,
        "jar-emailotp-csrf@example.com",
        vec![RequiredAction::EnrollEmailOtp],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let send = "/required-action/ENROLL_EMAIL_OTP/send";
    assert_refused(&submit_forged(&mut browser, &html, send, &[]).await);
    let mail_count = rig.outbox.mail.lock().unwrap().len();
    assert_eq!(mail_count, 0, "a forged send must not send an email");

    let resp = submit(&mut browser, &html, send, &[]).await;
    let html = body_text(resp).await;
    let code = six_digit_code(&rig.outbox.last_mail());
    let forged = submit_forged(
        &mut browser,
        &html,
        "/required-action/ENROLL_EMAIL_OTP/verify",
        &[("code", &code)],
    )
    .await;
    assert_refused(&forged);
}

fn totp_now(secret_base32: &str) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.trim_end_matches('=').as_bytes())
        .expect("base32 secret");
    let step = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default() / 30;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let offset = usize::from(hash[hash.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

#[tokio::test]
async fn totp_enrolment_completes_in_a_real_browser() {
    let rig = build_rig(&["totp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-totp@example.com",
        vec![RequiredAction::EnrollMfa],
    );
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/enroll-mfa");
    let html = open(&mut browser, &page).await;
    let secret = rig
        .identity
        .load_pending_totp_secret(&rig.realm_id, &user, None)
        .expect("load secret")
        .expect("a pending enrolment");
    let resp = submit(&mut browser, &html, &page, &[("code", &totp_now(&secret))]).await;
    assert_flow_finished(&resp);
}

#[tokio::test]
async fn totp_enrolment_refuses_a_forged_post() {
    let rig = build_rig(&["totp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-totp-csrf@example.com",
        vec![RequiredAction::EnrollMfa],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let secret = rig
        .identity
        .load_pending_totp_secret(&rig.realm_id, &user, None)
        .expect("load secret")
        .expect("a pending enrolment");
    let forged = submit_forged(&mut browser, &html, &page, &[("code", &totp_now(&secret))]).await;
    assert_refused(&forged);
}

#[tokio::test]
async fn email_verification_completes_in_a_real_browser() {
    let rig = build_rig(&[]);
    let (mut browser, _user) = signed_in_browser(
        &rig,
        "jar-verify@example.com",
        vec![RequiredAction::VerifyEmail],
    );
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/VERIFY_EMAIL");
    open(&mut browser, &page).await;
    rig.outbox.wait_for_count(1).await;
    let mail = rig.outbox.last_mail();
    let link = link_in(&mail, "/required-action/VERIFY_EMAIL/confirm?token=");
    let hop = browser.get(&link).await;
    assert_eq!(hop.status(), StatusCode::SEE_OTHER);
    let confirm = location(&hop).expect("Location");
    let html = open(&mut browser, &confirm).await;
    let resp = submit(&mut browser, &html, CONFIRM, &[]).await;
    assert_flow_finished(&resp);
}

const VERIFY_PAGE: &str = "/required-action/VERIFY_EMAIL";
const CONFIRM: &str = "/required-action/VERIFY_EMAIL/confirm";

#[tokio::test]
async fn the_verification_page_mails_once_and_again_only_on_the_button() {
    let rig = build_rig(&[]);
    let (mut browser, _user) = signed_in_browser(
        &rig,
        "jar-again@example.com",
        vec![RequiredAction::VerifyEmail],
    );
    start_flow(&rig, &mut browser).await;
    open(&mut browser, VERIFY_PAGE).await;
    open(&mut browser, VERIFY_PAGE).await;
    let html = open(&mut browser, VERIFY_PAGE).await;
    rig.outbox.wait_for_count(1).await;

    assert_refused(&submit_forged(&mut browser, &html, VERIFY_PAGE, &[]).await);
    for sent in [2, 3] {
        let again = submit(&mut browser, &html, VERIFY_PAGE, &[]).await;
        assert!(body_text(again).await.contains("We sent a new link"));
        rig.outbox.wait_for_count(sent).await;
    }
    let limited = submit(&mut browser, &html, VERIFY_PAGE, &[]).await;
    assert!(body_text(limited).await.contains("try again in an hour"));
    rig.outbox.wait_for_count(3).await;
}

fn link_in(mail: &str, path: &str) -> String {
    let start = mail
        .find(path)
        .unwrap_or_else(|| panic!("no {path} in {mail}"));
    mail[start..]
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '<')
        .collect()
}

async fn register(rig: &Rig, email: &str) -> String {
    let mut browser = Browser::new(rig.app.clone());
    let action = format!("/ui/realms/{}/register", rig.realm_name);
    let html = open(&mut browser, &action).await;
    let typed = [
        ("email", email),
        ("display_name", "Jar User"),
        ("first_name", "Jar"),
        ("last_name", "User"),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let answer = submit(&mut browser, &html, &action, &typed).await;
    location(&answer).expect("the registration goes to the next page")
}

async fn sign_in(rig: &Rig, email: &str, password: &str) -> StatusCode {
    let mut browser = Browser::new(rig.app.clone());
    let action = format!("/ui/realms/{}/login", rig.realm_name);
    let html = open(&mut browser, &action).await;
    let typed = [("email", email), ("password", password)];
    submit(&mut browser, &html, &action, &typed).await.status()
}

#[tokio::test]
async fn a_waiting_user_gets_a_working_link_by_registering_again_or_signing_in() {
    let rig = build_rig(&[]);
    let next = register(&rig, "waiting@example.com").await;
    rig.outbox.wait_for_count(1).await;

    assert_eq!(register(&rig, "waiting@example.com").await, next);
    rig.outbox.wait_for_count(2).await;
    let from_registration = rig.outbox.last_mail();

    let wrong = sign_in(&rig, "waiting@example.com", "not-the-password-1").await;
    assert_eq!(wrong, StatusCode::UNAUTHORIZED);
    for _ in 0..2 {
        let waiting = sign_in(&rig, "waiting@example.com", PASSWORD).await;
        assert_eq!(waiting, StatusCode::FORBIDDEN);
    }
    rig.outbox.wait_for_count(3).await;
    let from_sign_in = rig.outbox.last_mail();

    let token_in = |mail: &str| {
        let link = link_in(mail, "/verify-email?token=");
        link.split_once('=').expect("token").1.to_string()
    };
    let (first, second) = (token_in(&from_registration), token_in(&from_sign_in));
    assert_ne!(first, second);
    let user = rig.identity.verify_email_token_from(
        &rig.realm_id,
        &first,
        VerificationOrigin::SameBrowser,
    );
    let user = user.expect("the link of the second registration works");
    let user = rig.identity.get_user(&rig.realm_id, &user).expect("read");
    assert_eq!(user.expect("user").status(), UserStatus::Active);
}

#[tokio::test]
async fn registering_the_address_of_an_active_account_mails_its_owner_the_sign_in_page() {
    let rig = build_rig(&[]);
    signed_in_browser(&rig, "taken@example.com", vec![]);
    let new = register(&rig, "new@example.com").await;
    rig.outbox.wait_for_count(1).await;

    assert_eq!(register(&rig, "taken@example.com").await, new, "same page");
    rig.outbox.wait_for_count(2).await;
    let mail = rig.outbox.last_mail();
    assert!(mail.contains("You already have"), "{mail}");
    assert!(!mail.contains("token="), "{mail}");
    link_in(&mail, &format!("/ui/realms/{}/login", rig.realm_name));
}

#[tokio::test]
async fn an_action_cannot_be_skipped_by_posting_to_its_page() {
    for (methods, email, action, path) in [
        (
            &[][..],
            "jar-skip-verify@example.com",
            RequiredAction::VerifyEmail,
            "/required-action/VERIFY_EMAIL",
        ),
        (
            &["email_otp"][..],
            "jar-skip-emailotp@example.com",
            RequiredAction::EnrollEmailOtp,
            "/required-action/ENROLL_EMAIL_OTP",
        ),
    ] {
        let rig = build_rig(methods);
        let (mut browser, _user) = signed_in_browser(&rig, email, vec![action]);
        let page = start_flow(&rig, &mut browser).await;
        assert_eq!(page, path);
        let html = open(&mut browser, &page).await;
        let token = html
            .split("name=\"_csrf\" value=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_default()
            .to_string();
        let resp = browser
            .post_form(path, &[("_csrf".to_string(), token)])
            .await;
        let skipped = location(&resp).is_some_and(|l| l.starts_with(CALLBACK));
        assert!(
            !skipped,
            "POST {path} completed {action:?} without doing it"
        );
    }
}

fn enrol_totp(rig: &Rig, user: &UserId) {
    let enrolment = rig
        .identity
        .enroll_totp(&rig.realm_id, user)
        .expect("start TOTP enrolment");
    rig.identity
        .verify_totp_enrollment(&rig.realm_id, user, &totp_now(&enrolment.secret_base32))
        .expect("confirm TOTP enrolment");
}

fn pending_on_account(rig: &Rig, user: &UserId) -> Vec<RequiredAction> {
    rig.identity
        .get_user(&rig.realm_id, user)
        .expect("lookup")
        .expect("user")
        .required_actions()
        .to_vec()
}

fn auto_cleared_events(rig: &Rig) -> Vec<hearth::audit::AuditEvent> {
    events_of(rig, hearth::audit::AuditAction::RequiredActionAutoCleared)
}

fn events_of(rig: &Rig, action: hearth::audit::AuditAction) -> Vec<hearth::audit::AuditEvent> {
    rig.audit
        .query(&hearth::audit::AuditQuery {
            action: Some(action),
            ..hearth::audit::AuditQuery::for_realm(rig.realm_id.clone())
        })
        .expect("audit query")
}

async fn get_without_self_redirect(browser: &mut Browser, page: &str) -> axum::response::Response {
    let resp = browser.get(page).await;
    assert_ne!(
        location(&resp).as_deref(),
        Some(page),
        "{page} redirected to itself"
    );
    resp
}

#[tokio::test]
async fn a_totp_holder_with_a_pending_enrol_mfa_continues_the_login() {
    let rig = build_rig(&["totp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "sat-totp@example.com",
        vec![RequiredAction::EnrollMfa],
    );
    enrol_totp(&rig, &user);
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/enroll-mfa");

    let resp = get_without_self_redirect(&mut browser, &page).await;
    assert_redirected_out_of_flow(&resp);
    assert!(
        !pending_on_account(&rig, &user).contains(&RequiredAction::EnrollMfa),
        "the satisfied action is cleared from the account"
    );
    assert_eq!(
        auto_cleared_events(&rig).len(),
        1,
        "and recorded as completed"
    );
}

#[tokio::test]
async fn a_satisfied_enrol_mfa_hands_over_to_the_next_pending_action() {
    let rig = build_rig(&["totp", "email_otp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "sat-totp-next@example.com",
        vec![RequiredAction::EnrollMfa, RequiredAction::EnrollEmailOtp],
    );
    enrol_totp(&rig, &user);
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/enroll-mfa");

    let resp = get_without_self_redirect(&mut browser, &page).await;
    assert!(resp.status().is_redirection(), "got {}", resp.status());
    let next = "/required-action/ENROLL_EMAIL_OTP";
    assert_eq!(location(&resp).as_deref(), Some(next));

    let html = open(&mut browser, next).await;
    let resp = submit(
        &mut browser,
        &html,
        "/required-action/ENROLL_EMAIL_OTP/send",
        &[],
    )
    .await;
    let html = body_text(resp).await;
    let code = six_digit_code(&rig.outbox.last_mail());
    let done = submit(
        &mut browser,
        &html,
        "/required-action/ENROLL_EMAIL_OTP/verify",
        &[("code", &code)],
    )
    .await;
    assert_flow_finished(&done);
    assert!(!pending_on_account(&rig, &user).contains(&RequiredAction::EnrollMfa));
}

#[tokio::test]
async fn completing_enrol_mfa_clears_it_from_the_account() {
    let rig = build_rig(&["totp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "sat-totp-clear@example.com",
        vec![RequiredAction::EnrollMfa],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let secret = rig
        .identity
        .load_pending_totp_secret(&rig.realm_id, &user, None)
        .expect("load secret")
        .expect("a pending enrolment");
    let resp = submit(&mut browser, &html, &page, &[("code", &totp_now(&secret))]).await;
    assert_flow_finished(&resp);
    assert!(
        !pending_on_account(&rig, &user).contains(&RequiredAction::EnrollMfa),
        "an enrolled user must not be sent back to enrolment on the next login"
    );
}

#[tokio::test]
async fn an_email_otp_holder_with_a_pending_email_otp_enrolment_continues_the_login() {
    let rig = build_rig(&["email_otp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "sat-emailotp@example.com",
        vec![RequiredAction::EnrollEmailOtp],
    );
    rig.identity
        .update_user(
            &rig.realm_id,
            &user,
            &UpdateUserRequest {
                email_otp_enabled: Some(true),
                ..Default::default()
            },
        )
        .expect("email OTP enabled");
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/ENROLL_EMAIL_OTP");

    let resp = get_without_self_redirect(&mut browser, &page).await;
    assert_redirected_out_of_flow(&resp);
    assert!(!pending_on_account(&rig, &user).contains(&RequiredAction::EnrollEmailOtp));
    assert_eq!(auto_cleared_events(&rig).len(), 1);
    let mail_count = rig.outbox.mail.lock().unwrap().len();
    assert_eq!(
        mail_count, 0,
        "no enrolment code is sent to an enrolled user"
    );
}

#[tokio::test]
async fn a_verified_email_with_a_pending_verification_continues_the_login() {
    let rig = build_rig(&[]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "sat-verify@example.com",
        vec![RequiredAction::VerifyEmail],
    );
    let token = rig
        .identity
        .issue_email_verification_token(&rig.realm_id, &user)
        .expect("token");
    rig.identity
        .verify_email_token(&rig.realm_id, &token)
        .expect("verify");
    rig.identity
        .update_user(
            &rig.realm_id,
            &user,
            &UpdateUserRequest {
                add_required_actions: vec![RequiredAction::VerifyEmail],
                ..Default::default()
            },
        )
        .expect("re-add the action");
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/VERIFY_EMAIL");

    let resp = get_without_self_redirect(&mut browser, &page).await;
    assert_redirected_out_of_flow(&resp);
    assert!(!pending_on_account(&rig, &user).contains(&RequiredAction::VerifyEmail));
}

const ORIGIN: &str = "http://localhost";
const RP_ID: &str = "localhost";
const PASSKEY_PAGE: &str = "/required-action/enroll-mfa";
const PASSKEY_BEGIN: &str = "/required-action/enroll-mfa/passkey/begin";
const PASSKEY_COMPLETE: &str = "/required-action/enroll-mfa/passkey/complete";

fn password_only_user(rig: &Rig, email: &str) -> UserId {
    let user = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Passkey User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    rig.identity
        .set_password(
            &rig.realm_id,
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");
    rig.identity
        .update_user(
            &rig.realm_id,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    user.id().clone()
}

async fn log_in(rig: &Rig, email: &str) -> (Browser, String) {
    let mut browser = Browser::new(rig.app.clone());
    let login = format!("/ui/realms/{}/login", rig.realm_name);
    let html = open(&mut browser, &login).await;
    let resp = submit(
        &mut browser,
        &html,
        &login,
        &[("email", email), ("password", PASSWORD)],
    )
    .await;
    let next = continue_target(&resp);
    (browser, next)
}

fn page_csrf(html: &str) -> String {
    html.split("<meta name=\"csrf\" content=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the page carries a CSRF token for its script")
        .to_string()
}

fn b64(bytes: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(bytes)
}

async fn begin_registration(browser: &mut Browser, csrf: &str) -> Vec<u8> {
    let resp = browser
        .post_json(
            PASSKEY_BEGIN,
            &serde_json::json!({}),
            &[("x-csrf-token", csrf)],
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK, "begin");
    let opts: serde_json::Value =
        serde_json::from_str(&body_text(resp).await).expect("options JSON");
    assert_eq!(opts["rp"]["id"], RP_ID, "the RP ID is pinned: {opts}");
    assert_eq!(
        opts["authenticatorSelection"]["userVerification"], "required",
        "a login-time passkey must prove user verification: {opts}"
    );
    let algorithms: Vec<_> = opts["pubKeyCredParams"]
        .as_array()
        .expect("algorithms")
        .iter()
        .map(|offer| offer["alg"].as_i64())
        .collect();
    assert_eq!(algorithms, [Some(-7), Some(-8)], "{opts}");
    data_encoding::BASE64URL_NOPAD
        .decode(opts["challenge"].as_str().expect("challenge").as_bytes())
        .expect("b64 challenge")
}

async fn complete_registration(
    browser: &mut Browser,
    csrf: &str,
    response: &(Vec<u8>, Vec<u8>),
) -> axum::response::Response {
    browser
        .post_json(
            PASSKEY_COMPLETE,
            &serde_json::json!({
                "client_data_json": b64(&response.0),
                "attestation_object": b64(&response.1),
            }),
            &[("x-csrf-token", csrf)],
        )
        .await
}

fn passkeys(rig: &Rig, user: &UserId) -> usize {
    rig.identity
        .list_webauthn_credentials(&rig.realm_id, user)
        .expect("list passkeys")
        .len()
}

fn session_proof(rig: &Rig, browser: &Browser) -> hearth::identity::MfaProof {
    let cookie = browser
        .cookie("hearth_ui_session")
        .expect("a session cookie");
    let session_id = cookie.split('.').next().expect("session id");
    let session_id = hearth::core::SessionId::new(session_id.parse().expect("uuid"));
    rig.identity
        .get_session(&rig.realm_id, &session_id)
        .expect("lookup")
        .expect("session")
        .mfa_proof()
}

#[tokio::test]
async fn a_password_only_user_enrols_a_passkey_during_login() {
    let rig = build_rig_with(&["webauthn"], true);
    let user = password_only_user(&rig, "pk-enrol@example.com");
    let (mut browser, next) = log_in(&rig, "pk-enrol@example.com").await;
    assert_eq!(next, PASSKEY_PAGE, "the login detours to passkey enrolment");

    let html = open_first_set_up(&rig, &mut browser).await;
    assert!(
        html.contains("data-ra-passkey"),
        "the page runs the registration"
    );
    let csrf = page_csrf(&html);
    let challenge = begin_registration(&mut browser, &csrf).await;
    let authenticator = webauthn_helper::TestAuthenticator::new(RP_ID);
    let registration = authenticator.build_verified_registration_response(&challenge, ORIGIN);
    let resp = complete_registration(&mut browser, &csrf, &registration).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_str(&body_text(resp).await).expect("completion JSON");
    assert_eq!(
        body["next"], "/ui",
        "the login lands on its destination: {body}"
    );

    assert_eq!(passkeys(&rig, &user), 1, "the passkey is registered");
    assert!(!pending_on_account(&rig, &user).contains(&RequiredAction::EnrollMfa));
    assert!(
        !browser.has_cookie("hearth_ra_session"),
        "the RA session is over"
    );
    assert_eq!(
        session_proof(&rig, &browser),
        hearth::identity::MfaProof::ProvedWebAuthn,
        "the session proved a user-verified passkey"
    );
}

#[tokio::test]
async fn a_totp_holder_in_a_passkey_realm_enrols_a_passkey_too() {
    let rig = build_rig_with(&["totp", "webauthn"], true);
    let (mut browser, user) = signed_in_browser_with(
        &rig,
        "pk-totp@example.com",
        vec![],
        hearth::identity::MfaProof::ProvedWebAuthn,
    );
    enrol_totp(&rig, &user);
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, PASSKEY_PAGE);
    let resp = get_without_self_redirect(&mut browser, &page).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "TOTP does not satisfy the realm"
    );
    let html = body_text(resp).await;
    let csrf = page_csrf(&html);
    let challenge = begin_registration(&mut browser, &csrf).await;
    let registration = webauthn_helper::TestAuthenticator::new(RP_ID)
        .build_verified_registration_response(&challenge, ORIGIN);
    let resp = complete_registration(&mut browser, &csrf, &registration).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_str(&body_text(resp).await).expect("completion JSON");
    assert!(
        body["next"]
            .as_str()
            .is_some_and(|n| n.starts_with(CALLBACK)),
        "the authorization resumes: {body}"
    );
    assert_eq!(passkeys(&rig, &user), 1);
    rig.outbox.wait_for("A passkey was added").await;
}

#[tokio::test]
async fn passkey_registration_refuses_requests_without_the_page_token() {
    let rig = build_rig_with(&["webauthn"], true);
    let user = password_only_user(&rig, "pk-csrf@example.com");
    let (mut browser, _) = log_in(&rig, "pk-csrf@example.com").await;
    let html = open_first_set_up(&rig, &mut browser).await;
    let csrf = page_csrf(&html);

    let forged = browser
        .post_json(PASSKEY_BEGIN, &serde_json::json!({}), &[])
        .await;
    assert_eq!(
        forged.status(),
        StatusCode::FORBIDDEN,
        "begin without the token"
    );

    let challenge = begin_registration(&mut browser, &csrf).await;
    let registration = webauthn_helper::TestAuthenticator::new(RP_ID)
        .build_verified_registration_response(&challenge, ORIGIN);
    let forged = browser
        .post_json(
            PASSKEY_COMPLETE,
            &serde_json::json!({
                "client_data_json": b64(&registration.0),
                "attestation_object": b64(&registration.1),
            }),
            &[("x-csrf-token", "forged")],
        )
        .await;
    assert_eq!(
        forged.status(),
        StatusCode::FORBIDDEN,
        "complete with a forged token"
    );
    assert_eq!(passkeys(&rig, &user), 0, "nothing was registered");
}

#[tokio::test]
async fn passkey_registration_options_request_the_extensions_the_policy_requires() {
    for (prf, large_blob) in [(false, false), (true, true)] {
        let rig = build_rig_with(&["webauthn"], true);
        if prf || large_blob {
            let realm = rig
                .identity
                .get_realm(&rig.realm_id)
                .expect("get realm")
                .expect("realm exists");
            let mut config = realm.config().clone();
            config.webauthn_attestation = Some(hearth::identity::WebAuthnAttestationPolicy {
                allow_none: true,
                aaguid_allowlist: vec![],
                require_prf: prf,
                require_large_blob: large_blob,
            });
            rig.identity
                .update_realm(
                    &rig.realm_id,
                    &hearth::identity::UpdateRealmRequest {
                        config: Some(config),
                        ..Default::default()
                    },
                )
                .expect("update realm");
        }
        let email = format!("pk-ext-{prf}@example.com");
        password_only_user(&rig, &email);
        let (mut browser, _) = log_in(&rig, &email).await;
        let html = open_first_set_up(&rig, &mut browser).await;
        let csrf = page_csrf(&html);
        let resp = browser
            .post_json(
                PASSKEY_BEGIN,
                &serde_json::json!({}),
                &[("x-csrf-token", csrf.as_str())],
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "begin");
        let opts: serde_json::Value =
            serde_json::from_str(&body_text(resp).await).expect("options JSON");
        if prf || large_blob {
            assert_eq!(
                opts["extensions"],
                serde_json::json!({ "prf": {}, "largeBlob": { "support": "required" } }),
                "the options request both required extensions: {opts}"
            );
        } else {
            assert!(
                opts.get("extensions").is_none(),
                "no extension is requested without a policy: {opts}"
            );
        }
    }
}

#[tokio::test]
async fn a_passkey_that_does_not_prove_user_verification_is_refused() {
    let rig = build_rig_with(&["webauthn"], true);
    let user = password_only_user(&rig, "pk-uv@example.com");
    let (mut browser, _) = log_in(&rig, "pk-uv@example.com").await;
    let html = open_first_set_up(&rig, &mut browser).await;
    let csrf = page_csrf(&html);
    let challenge = begin_registration(&mut browser, &csrf).await;
    let touch_only = webauthn_helper::TestAuthenticator::new(RP_ID)
        .build_registration_response(&challenge, ORIGIN);
    let resp = complete_registration(&mut browser, &csrf, &touch_only).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(passkeys(&rig, &user), 0);
    assert!(
        browser.has_cookie("hearth_ra_session"),
        "the enrolment is still pending"
    );
}

#[tokio::test]
async fn a_registration_challenge_is_single_use() {
    let rig = build_rig_with(&["webauthn"], true);
    let user = password_only_user(&rig, "pk-replay@example.com");
    let (mut browser, _) = log_in(&rig, "pk-replay@example.com").await;
    let html = open_first_set_up(&rig, &mut browser).await;
    let csrf = page_csrf(&html);
    let challenge = begin_registration(&mut browser, &csrf).await;
    let authenticator = webauthn_helper::TestAuthenticator::new(RP_ID);

    let first = complete_registration(
        &mut browser,
        &csrf,
        &authenticator.build_registration_response(&challenge, ORIGIN),
    )
    .await;
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);
    let replay = complete_registration(
        &mut browser,
        &csrf,
        &authenticator.build_verified_registration_response(&challenge, ORIGIN),
    )
    .await;
    assert_eq!(
        replay.status(),
        StatusCode::BAD_REQUEST,
        "a spent challenge"
    );
    assert_eq!(passkeys(&rig, &user), 0);

    let challenge = begin_registration(&mut browser, &csrf).await;
    let ok = complete_registration(
        &mut browser,
        &csrf,
        &authenticator.build_verified_registration_response(&challenge, ORIGIN),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(passkeys(&rig, &user), 1);
}

#[tokio::test]
async fn a_challenge_from_another_required_action_session_is_refused() {
    let rig = build_rig_with(&["webauthn"], true);
    let victim = password_only_user(&rig, "pk-victim@example.com");
    let _attacker = password_only_user(&rig, "pk-attacker@example.com");
    let (mut victim_browser, _) = log_in(&rig, "pk-victim@example.com").await;
    let (mut attacker_browser, _) = log_in(&rig, "pk-attacker@example.com").await;

    let victim_html = open_first_set_up(&rig, &mut victim_browser).await;
    let victim_csrf = page_csrf(&victim_html);
    let attacker_html = open_first_set_up(&rig, &mut attacker_browser).await;
    let attacker_csrf = page_csrf(&attacker_html);

    let challenge = begin_registration(&mut attacker_browser, &attacker_csrf).await;
    let registration = webauthn_helper::TestAuthenticator::new(RP_ID)
        .build_verified_registration_response(&challenge, ORIGIN);
    let resp = complete_registration(&mut victim_browser, &victim_csrf, &registration).await;
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "bound to the RA session"
    );
    assert_eq!(passkeys(&rig, &victim), 0);
}

#[tokio::test]
async fn a_passkey_realm_that_does_not_offer_passkeys_says_so() {
    let rig = build_rig_with(&["totp"], true);
    let (mut browser, user) = signed_in_browser_with(
        &rig,
        "pk-misconfigured@example.com",
        vec![],
        hearth::identity::MfaProof::ProvedWebAuthn,
    );
    enrol_totp(&rig, &user);
    let page = start_flow(&rig, &mut browser).await;
    let resp = get_without_self_redirect(&mut browser, &page).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let html = body_text(resp).await;
    assert!(
        html.contains("passkey"),
        "the page names what is required: {html}"
    );
    assert_eq!(
        auto_cleared_events(&rig),
        [] as [hearth::audit::AuditEvent; 0]
    );
}

fn jar_session_proof(rig: &Rig, browser: &Browser) -> hearth::identity::MfaProof {
    let cookie = browser
        .cookie("hearth_ui_session")
        .expect("a session cookie");
    let session_id = cookie.split('.').next().expect("session id");
    rig.identity
        .get_session(
            &rig.realm_id,
            &hearth::core::SessionId::new(session_id.parse().expect("uuid")),
        )
        .expect("lookup")
        .expect("session")
        .mfa_proof()
}

fn user_with_actions(rig: &Rig, email: &str, actions: Vec<RequiredAction>) {
    let (_unused_browser, user) =
        signed_in_browser_with(rig, email, actions, hearth::identity::MfaProof::None);
    rig.identity
        .revoke_all_user_sessions(&rig.realm_id, &user, None)
        .expect("sign the setup session out");
}

async fn enrol_email_otp(rig: &Rig, browser: &mut Browser, page: &str) -> axum::response::Response {
    assert_eq!(page, "/required-action/ENROLL_EMAIL_OTP");
    let html = open(browser, page).await;
    let resp = submit(
        browser,
        &html,
        "/required-action/ENROLL_EMAIL_OTP/send",
        &[],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "the send step");
    let html = body_text(resp).await;
    let code = six_digit_code(&rig.outbox.last_mail());
    submit(
        browser,
        &html,
        "/required-action/ENROLL_EMAIL_OTP/verify",
        &[("code", &code)],
    )
    .await
}

#[tokio::test]
async fn an_email_otp_enrolled_after_a_magic_link_signs_in_and_is_not_a_second_factor() {
    let rig = build_rig(&["email_otp"]);
    let email = "jar-magic-emailotp@example.com";
    user_with_actions(&rig, email, vec![RequiredAction::EnrollEmailOtp]);
    let minted = rig
        .identity
        .request_magic_link(&rig.realm_id, email)
        .expect("mint magic link");

    let mut browser = Browser::new(rig.app.clone());
    let redeem = format!("/ui/realms/{}/magic-link", rig.realm_name);
    browser.accept_set_cookie(
        &format!("hearth_link_token={}; Path=/ui", minted.token()),
        &redeem,
    );
    let binding =
        web::link_token::link_binding(&CookieSecret::from_bytes(COOKIE_SECRET), minted.token());
    browser.accept_set_cookie("hearth_ui_csrf=magic-csrf; Path=/ui", &redeem);
    let resp = browser
        .post_form(
            &redeem,
            &[
                ("link_binding".to_string(), binding),
                ("_csrf".to_string(), "magic-csrf".to_string()),
            ],
        )
        .await;
    let page = location(&resp).expect("the link redirects");
    let resp = enrol_email_otp(&rig, &mut browser, &page).await;

    assert_eq!(location(&resp).as_deref(), Some("/ui"));
    assert_eq!(
        jar_session_proof(&rig, &browser),
        hearth::identity::MfaProof::None,
        "a magic link plus an email OTP from the same inbox is one factor"
    );
}

#[tokio::test]
async fn an_email_otp_enrolled_after_a_password_login_proves_the_inbox() {
    let rig = build_rig(&["email_otp"]);
    let email = "jar-password-emailotp@example.com";
    user_with_actions(&rig, email, vec![RequiredAction::EnrollEmailOtp]);

    let mut browser = Browser::new(rig.app.clone());
    let login = format!("/ui/realms/{}/login", rig.realm_name);
    let html = open(&mut browser, &login).await;
    let mut fields = hidden_fields(&html, &login);
    fields.push(("email".to_string(), email.to_string()));
    fields.push(("password".to_string(), PASSWORD.to_string()));
    let resp = browser.post_form(&login, &fields).await;
    let page = location(&resp).expect("the login redirects");
    let resp = enrol_email_otp(&rig, &mut browser, &page).await;
    assert_eq!(
        location(&resp).as_deref(),
        Some("/ui"),
        "the flow ends in a session"
    );

    assert_eq!(
        jar_session_proof(&rig, &browser),
        hearth::identity::MfaProof::EmailOtp
    );
    rig.outbox.wait_for("E-mail codes were turned on").await;
}

async fn change_password(browser: &mut Browser, page: &str) -> axum::response::Response {
    let html = open(browser, page).await;
    let new = "jar-new-password-2";
    submit(
        browser,
        &html,
        page,
        &[
            ("current_password", PASSWORD),
            ("new_password", new),
            ("confirm_password", new),
        ],
    )
    .await
}

#[tokio::test]
async fn a_new_password_and_a_first_totp_in_one_flow_end_at_the_app() {
    let rig = build_rig(&["totp"]);
    let (mut browser, user) = signed_in_browser_with(
        &rig,
        "jar-pw-totp@example.com",
        vec![RequiredAction::UpdatePassword, RequiredAction::EnrollMfa],
        hearth::identity::MfaProof::None,
    );
    let mut page = start_flow(&rig, &mut browser).await;
    let mut resp = None;
    for _ in 0..2 {
        let done = if page == "/required-action/UPDATE_PASSWORD" {
            change_password(&mut browser, &page).await
        } else {
            let html = open_first_set_up(&rig, &mut browser).await;
            let secret = rig
                .identity
                .load_pending_totp_secret(&rig.realm_id, &user, None)
                .expect("load secret")
                .expect("a pending enrolment");
            submit(&mut browser, &html, &page, &[("code", &totp_now(&secret))]).await
        };
        page = location(&done).unwrap_or_default();
        resp = Some(done);
    }
    assert_flow_finished(&resp.expect("both steps answered"));
}

#[tokio::test]
async fn a_new_password_after_totp_was_added_elsewhere_does_not_end_in_an_error() {
    let rig = build_rig(&["totp"]);
    let (mut browser, user) = signed_in_browser_with(
        &rig,
        "jar-pw-added@example.com",
        vec![RequiredAction::UpdatePassword],
        hearth::identity::MfaProof::None,
    );
    enrol_totp(&rig, &user);
    let mut next = browser.get(&authorize_uri(&rig)).await;
    assert!(next.status().is_redirection(), "{}", next.status());
    if location(&next).as_deref() == Some("/required-action/UPDATE_PASSWORD") {
        next = change_password(&mut browser, "/required-action/UPDATE_PASSWORD").await;
    }
    assert!(
        !next.status().is_server_error(),
        "the user did what was asked and got {}",
        next.status()
    );
}

#[tokio::test]
async fn a_step_that_the_flow_does_not_ask_for_cannot_be_done_in_it() {
    let rig = build_rig(&[]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-other-step@example.com",
        vec![RequiredAction::VerifyEmail],
    );
    let page = start_flow(&rig, &mut browser).await;
    assert_eq!(page, "/required-action/VERIFY_EMAIL");
    let session = browser
        .cookie("hearth_ra_session")
        .expect("required-action cookie");
    let token =
        web::required_action::ra_form_token_for(&CookieSecret::from_bytes(COOKIE_SECRET), &session);
    for other in [
        "/required-action/enroll-mfa",
        "/required-action/ENROLL_EMAIL_OTP",
        "/required-action/UPDATE_PASSWORD",
    ] {
        let resp = browser.get(other).await;
        assert_eq!(
            location(&resp).as_deref(),
            Some(page.as_str()),
            "GET {other}: {}",
            resp.status()
        );
    }
    let started = rig
        .identity
        .load_pending_totp_secret(&rig.realm_id, &user, None)
        .expect("load secret");
    assert!(started.is_none(), "no TOTP set-up may start in this flow");

    let csrf = ("_csrf".to_string(), token);
    let new = ("new_password".to_string(), "jar-new-password-2".to_string());
    let again = ("confirm_password".to_string(), new.1.clone());
    let current = ("current_password".to_string(), PASSWORD.to_string());
    for (other, fields) in [
        (
            "/required-action/UPDATE_PASSWORD",
            vec![csrf.clone(), current, new, again],
        ),
        ("/required-action/ENROLL_EMAIL_OTP/send", vec![csrf]),
    ] {
        let resp = browser.post_form(other, &fields).await;
        assert_eq!(
            location(&resp).as_deref(),
            Some(page.as_str()),
            "POST {other}: {}",
            resp.status()
        );
    }
    assert!(rig
        .identity
        .verify_password(
            &rig.realm_id,
            &user,
            &CleartextPassword::from_string(PASSWORD.to_string())
        )
        .expect("the old password stays"));
}

#[tokio::test]
async fn wrong_email_codes_at_set_up_count_as_failed_second_factors() {
    const SEND: &str = "/required-action/ENROLL_EMAIL_OTP/send";
    const VERIFY: &str = "/required-action/ENROLL_EMAIL_OTP/verify";
    let rig = build_rig(&["email_otp"]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-otp-budget@example.com",
        vec![RequiredAction::EnrollEmailOtp],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let mut form = String::new();
    let mut code = String::new();
    for _ in 0..2 {
        form = body_text(submit(&mut browser, &html, SEND, &[]).await).await;
        code = six_digit_code(&rig.outbox.last_mail());
        let wrong = if code == "000000" { "111111" } else { "000000" };
        for _ in 0..3 {
            submit(&mut browser, &form, VERIFY, &[("code", wrong)]).await;
        }
    }
    let resp = submit(&mut browser, &form, VERIFY, &[("code", &code)]).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let account = rig
        .identity
        .get_user(&rig.realm_id, &user)
        .expect("lookup")
        .expect("user");
    assert!(!account.email_otp_enabled());
}

#[tokio::test]
async fn the_address_is_only_verified_in_a_flow_that_asks_for_it() {
    const PAGE: &str = "/required-action/VERIFY_EMAIL";
    let rig = build_rig(&[]);
    let (mut browser, _) = signed_in_browser(
        &rig,
        "jar-verify-step@example.com",
        vec![RequiredAction::UpdatePassword],
    );
    let own = start_flow(&rig, &mut browser).await;

    let resp = browser.get(PAGE).await;
    assert_eq!(location(&resp).as_deref(), Some(own.as_str()));
    let confirm = format!("{PAGE}/confirm");
    let resp = browser.get(&confirm).await;
    assert_eq!(location(&resp).as_deref(), Some(own.as_str()));
    let resp = browser.post_form(&confirm, &[]).await;
    assert_eq!(location(&resp).as_deref(), Some(own.as_str()));
    assert!(
        rig.outbox.mail.lock().unwrap().is_empty(),
        "no mail is sent for a step that is not asked for"
    );
}

const USER_RECORDS: &str = "usr:id:";

fn stop_user_writes(rig: &Rig) {
    rig.storage
        .cut_off_writes_of(USER_RECORDS, RetryClass::Unavailable);
}

fn stop_user_writes_after_the_next_write_of(rig: &Rig, prefix: &str) {
    let storage = Arc::clone(&rig.storage);
    rig.storage.after_next_write(prefix, move || {
        storage.cut_off_writes_of(USER_RECORDS, RetryClass::Unavailable);
    });
}

fn assert_still_pending_without_an_event(rig: &Rig, user: &UserId, action: RequiredAction) {
    rig.storage.assert_hook_ran();
    assert_eq!(
        pending_on_account(rig, user),
        [action],
        "it was not cleared"
    );
    for event in [
        hearth::audit::AuditAction::RequiredActionCompleted,
        hearth::audit::AuditAction::RequiredActionAutoCleared,
    ] {
        let events = events_of(rig, event);
        assert_eq!(events.len(), 0, "{action:?}: {events:?}");
    }
}

#[tokio::test]
async fn a_satisfied_action_that_could_not_be_cleared_has_no_event() {
    let rig = build_rig(&["totp"]);
    let action = RequiredAction::EnrollMfa;
    let (mut browser, user) = signed_in_browser(&rig, "kept-totp@example.com", vec![action]);
    enrol_totp(&rig, &user);
    let page = start_flow(&rig, &mut browser).await;
    stop_user_writes(&rig);
    get_without_self_redirect(&mut browser, &page).await;
    assert_still_pending_without_an_event(&rig, &user, action);
}

#[tokio::test]
async fn a_verified_address_whose_action_could_not_be_cleared_has_no_event() {
    let rig = build_rig(&[]);
    let action = RequiredAction::VerifyEmail;
    let (mut browser, user) = signed_in_browser(&rig, "kept-verified@example.com", vec![action]);
    let token = rig
        .identity
        .issue_email_verification_token(&rig.realm_id, &user)
        .expect("token");
    rig.identity
        .verify_email_token(&rig.realm_id, &token)
        .expect("verify");
    let add_again = UpdateUserRequest {
        add_required_actions: vec![action],
        ..Default::default()
    };
    rig.identity
        .update_user(&rig.realm_id, &user, &add_again)
        .expect("re-add the action");
    let page = start_flow(&rig, &mut browser).await;
    stop_user_writes(&rig);
    get_without_self_redirect(&mut browser, &page).await;
    assert_still_pending_without_an_event(&rig, &user, action);
}

#[tokio::test]
async fn a_new_password_whose_action_could_not_be_cleared_has_no_event_but_a_mail() {
    let rig = build_rig(&[]);
    let action = RequiredAction::UpdatePassword;
    let (mut browser, user) = signed_in_browser(&rig, "kept-password@example.com", vec![action]);
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    stop_user_writes_after_the_next_write_of(&rig, "cred:user:");
    let new = "jar-new-password-3";
    let typed = [
        ("current_password", PASSWORD),
        ("new_password", new),
        ("confirm_password", new),
    ];
    submit(&mut browser, &html, &page, &typed).await;
    rig.outbox.wait_for("The password was changed for").await;
    assert_still_pending_without_an_event(&rig, &user, action);
}

#[tokio::test]
async fn an_enrolled_factor_whose_action_could_not_be_cleared_has_no_event() {
    let rig = build_rig(&["totp"]);
    let action = RequiredAction::EnrollMfa;
    let (mut browser, user) = signed_in_browser(&rig, "kept-enrol@example.com", vec![action]);
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let secret = rig
        .identity
        .load_pending_totp_secret(&rig.realm_id, &user, None)
        .expect("load secret")
        .expect("a pending enrolment");
    stop_user_writes_after_the_next_write_of(&rig, "mfa:totp:");
    submit(&mut browser, &html, &page, &[("code", &totp_now(&secret))]).await;
    assert_eq!(
        rig.identity.mfa_enabled(&rig.realm_id, &user).ok(),
        Some(true)
    );
    assert_still_pending_without_an_event(&rig, &user, action);
}

#[tokio::test]
async fn a_new_passkey_whose_action_could_not_be_cleared_has_no_event() {
    let rig = build_rig_with(&["webauthn"], true);
    let action = RequiredAction::EnrollMfa;
    let (mut browser, user) = signed_in_browser_with(
        &rig,
        "kept-passkey@example.com",
        vec![action],
        hearth::identity::MfaProof::ProvedWebAuthn,
    );
    let page = start_flow(&rig, &mut browser).await;
    let csrf = page_csrf(&open(&mut browser, &page).await);
    let challenge = begin_registration(&mut browser, &csrf).await;
    let registration = webauthn_helper::TestAuthenticator::new(RP_ID)
        .build_verified_registration_response(&challenge, ORIGIN);
    stop_user_writes_after_the_next_write_of(&rig, "webauthn:cred:");
    complete_registration(&mut browser, &csrf, &registration).await;
    assert_eq!(passkeys(&rig, &user), 1, "the passkey is registered");
    assert_still_pending_without_an_event(&rig, &user, action);
}

#[tokio::test]
async fn a_clicked_link_whose_action_could_not_be_cleared_has_no_event() {
    let rig = build_rig(&[]);
    let action = RequiredAction::VerifyEmail;
    let (mut browser, user) = signed_in_browser(&rig, "kept-link@example.com", vec![action]);
    let page = start_flow(&rig, &mut browser).await;
    open(&mut browser, &page).await;
    rig.outbox.wait_for_count(1).await;
    let link = link_in(
        &rig.outbox.last_mail(),
        "/required-action/VERIFY_EMAIL/confirm?token=",
    );
    let confirm = location(&browser.get(&link).await).expect("Location");
    let html = open(&mut browser, &confirm).await;
    stop_user_writes_after_the_next_write_of(&rig, USER_RECORDS);
    submit(&mut browser, &html, CONFIRM, &[]).await;
    let stored = rig.identity.get_user(&rig.realm_id, &user).expect("lookup");
    assert!(stored.expect("user").email_verified());
    assert_still_pending_without_an_event(&rig, &user, action);
}

fn change_config(rig: &Rig, change: impl FnOnce(&mut RealmConfig)) {
    let realm = rig.identity.get_realm(&rig.realm_id).expect("read");
    let mut config = realm.expect("realm").config().clone();
    change(&mut config);
    let update = hearth::identity::UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    rig.identity
        .update_realm(&rig.realm_id, &update)
        .expect("update realm");
}

#[tokio::test]
async fn a_demanded_new_password_must_differ_from_the_current_one() {
    let rig = build_rig(&[]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-same@example.com",
        vec![RequiredAction::UpdatePassword],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let same = [
        ("current_password", PASSWORD),
        ("new_password", PASSWORD),
        ("confirm_password", PASSWORD),
    ];
    let refused = submit(&mut browser, &html, &page, &same).await;
    let text = body_text(refused).await;
    assert!(text.contains("different from your current one"), "{text}");
    assert_eq!(
        pending_on_account(&rig, &user),
        [RequiredAction::UpdatePassword]
    );
    assert_flow_finished(&change_password(&mut browser, &page).await);
}

#[tokio::test]
async fn a_password_from_a_reset_link_must_differ_from_the_current_one() {
    let rig = build_rig(&[]);
    let (_, user) = signed_in_browser(&rig, "jar-reset@example.com", vec![]);
    let link = || {
        rig.identity
            .request_password_reset(&rig.realm_id, "jar-reset@example.com")
            .expect("request")
            .expect("a link")
    };
    let choose = |password: &str| {
        let password = CleartextPassword::from_string(password.to_string());
        rig.identity
            .reset_password_with_token(&rig.realm_id, &link(), &password)
            .map(drop)
    };
    let same = choose(PASSWORD);
    assert!(
        matches!(same, Err(hearth::identity::IdentityError::PasswordReused)),
        "{same:?}"
    );
    choose("another-password-9").expect("a new password");
    let new = CleartextPassword::from_string("another-password-9".to_string());
    assert!(rig
        .identity
        .verify_password(&rig.realm_id, &user, &new)
        .expect("verify"));
}

#[tokio::test]
async fn a_verification_link_works_in_another_browser() {
    let rig = build_rig(&[]);
    let (mut browser, user) = signed_in_browser(
        &rig,
        "jar-elsewhere@example.com",
        vec![RequiredAction::VerifyEmail],
    );
    start_flow(&rig, &mut browser).await;
    open(&mut browser, VERIFY_PAGE).await;
    rig.outbox.wait_for_count(1).await;
    let mail = rig.outbox.last_mail().replace("&amp;", "&");
    let link = link_in(&mail, "/required-action/VERIFY_EMAIL/confirm?token=");

    let mut phone = Browser::new(rig.app.clone());
    let mut next = link;
    let html = loop {
        let answer = phone.get(&next).await;
        if let Some(onward) = location(&answer) {
            next = onward;
        } else {
            assert_eq!(answer.status(), StatusCode::OK, "{next}");
            break body_text(answer).await;
        }
    };
    let verified = submit(&mut phone, &html, &next, &[]).await;
    assert_eq!(verified.status(), StatusCode::OK);
    assert!(!phone.has_cookie("hearth_ui_session"), "nobody signed in");
    assert!(!phone.has_cookie("hearth_link_token"), "the link is spent");
    let stored = rig.identity.get_user(&rig.realm_id, &user).expect("read");
    assert!(stored.expect("user").email_verified());

    let onward = browser.get(VERIFY_PAGE).await;
    assert_redirected_out_of_flow(&onward);
}

#[tokio::test]
async fn a_page_of_another_browser_says_where_to_open_it() {
    let rig = build_rig(&["email_otp"]);
    let mut other = Browser::new(rig.app.clone());
    for page in [
        VERIFY_PAGE,
        "/required-action/VERIFY_EMAIL/confirm",
        "/required-action/UPDATE_PASSWORD",
        "/required-action/ENROLL_EMAIL_OTP",
        "/required-action/enroll-mfa",
    ] {
        if page.ends_with("/confirm") {
            other.accept_set_cookie("hearth_link_token=old; Path=/", page);
        }
        let answer = other.get(page).await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{page}");
        let text = body_text(answer).await;
        assert!(text.contains("browser where you signed in"), "{page}");
    }
}

#[tokio::test]
async fn an_expired_or_ended_step_leads_back_to_the_realm() {
    let rig = build_rig_with(&["webauthn"], true);
    let login = format!("/ui/realms/{}/login", rig.realm_name);
    let user = password_only_user(&rig, "late@example.com");
    let expired = rig
        .identity
        .generate_browser_ra_token(
            &rig.realm_id,
            &user,
            vec![RequiredAction::EnrollMfa],
            None,
            hearth::identity::MfaProof::None,
            false,
            hearth::identity::SignInMethod::Password,
            uuid::Uuid::nil(),
            false,
            None,
            None,
            Timestamp::from_micros(1_000_000),
        )
        .expect("an expired step");
    let (ended, _) = log_in(&rig, "late@example.com").await;
    rig.identity
        .set_password(
            &rig.realm_id,
            &user,
            &CleartextPassword::from_string("a-new-password-of-the-owner-1".to_string()),
        )
        .expect("a new password ends the step");
    let ended = ended.cookie("hearth_ra_session").expect("a waiting step");

    for token in [expired, ended] {
        let mut browser = Browser::new(rig.app.clone());
        browser.accept_set_cookie(
            &format!("hearth_ra_session={token}; Path=/required-action"),
            PASSKEY_PAGE,
        );
        for page in [
            VERIFY_PAGE,
            "/required-action/UPDATE_PASSWORD",
            "/required-action/COMPLETE_PROFILE",
            "/required-action/ENROLL_EMAIL_OTP",
            PASSKEY_PAGE,
            "/required-action/enroll-mfa/old-code",
            "/required-action/enroll-mfa/old-passkey",
            "/required-action/enroll-mfa/mailed-code",
        ] {
            let back = browser.get(page).await;
            assert_eq!(location(&back).as_deref(), Some(login.as_str()), "{page}");
        }
        let csrf = web::required_action::ra_form_token_for(
            &CookieSecret::from_bytes(COOKIE_SECRET),
            &token,
        );
        for form in [
            VERIFY_PAGE,
            "/required-action/ENROLL_EMAIL_OTP/send",
            PASSKEY_PAGE,
            "/required-action/enroll-mfa/mailed-code/send",
        ] {
            let fields = [
                ("_csrf".to_string(), csrf.clone()),
                ("code".to_string(), "000000".to_string()),
            ];
            let back = browser.post_form(form, &fields).await;
            assert_eq!(location(&back).as_deref(), Some(login.as_str()), "{form}");
        }
        let script = browser
            .post_json(
                PASSKEY_BEGIN,
                &serde_json::json!({}),
                &[("x-csrf-token", &csrf)],
            )
            .await;
        assert_eq!(script.status(), StatusCode::FORBIDDEN);
        assert!(body_text(script).await.contains("Reload"));
    }
}

#[tokio::test]
async fn an_email_code_that_is_spent_says_so() {
    const VERIFY: &str = "/required-action/ENROLL_EMAIL_OTP/verify";
    let rig = build_rig(&["email_otp"]);
    change_config(&rig, |config| config.email_otp_max_attempts = Some(2));
    let (mut browser, _) = signed_in_browser(
        &rig,
        "jar-spent@example.com",
        vec![RequiredAction::EnrollEmailOtp],
    );
    let page = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &page).await;
    let send = "/required-action/ENROLL_EMAIL_OTP/send";
    let html = body_text(submit(&mut browser, &html, send, &[]).await).await;
    let code = six_digit_code(&rig.outbox.last_mail());
    let wrong = if code == "000000" { "000001" } else { "000000" };
    for (typed, spent) in [(wrong, false), (wrong, true), (code.as_str(), true)] {
        let answer = submit(&mut browser, &html, VERIFY, &[("code", typed)]).await;
        let text = body_text(answer).await;
        assert_eq!(text.contains("used up"), spent, "{typed}: {text}");
        assert_eq!(text.contains("not correct"), !spent, "{typed}");
        assert!(text.contains("Send a new code"));
    }
}

#[tokio::test]
async fn no_verification_mail_is_sent_for_a_step_that_is_not_asked_for() {
    let rig = build_rig(&["email_otp"]);
    let (mut browser, _) = signed_in_browser(
        &rig,
        "jar-no-mail@example.com",
        vec![RequiredAction::EnrollEmailOtp],
    );
    let own = start_flow(&rig, &mut browser).await;
    let html = open(&mut browser, &own).await;
    let token = [("_csrf".to_string(), page_csrf(&html))];
    let answer = browser.post_form(VERIFY_PAGE, &token).await;
    assert_eq!(location(&answer).as_deref(), Some(own.as_str()));
    assert!(rig.outbox.mail.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_realm_that_forbids_none_asks_for_an_attestation_during_the_sign_in() {
    let rig = build_rig_with(&["webauthn"], true);
    change_config(&rig, |config| {
        config.webauthn_attestation = Some(hearth::identity::WebAuthnAttestationPolicy {
            allow_none: false,
            aaguid_allowlist: vec![],
            require_prf: false,
            require_large_blob: false,
        });
    });
    password_only_user(&rig, "pk-direct@example.com");
    let (mut browser, _) = log_in(&rig, "pk-direct@example.com").await;
    let html = open_first_set_up(&rig, &mut browser).await;
    let csrf = page_csrf(&html);
    let token = [("x-csrf-token", csrf.as_str())];
    let answer = browser
        .post_json(PASSKEY_BEGIN, &serde_json::json!({}), &token)
        .await;
    let options: serde_json::Value =
        serde_json::from_str(&body_text(answer).await).expect("options");
    assert_eq!(options["attestation"], "direct", "{options}");
}
