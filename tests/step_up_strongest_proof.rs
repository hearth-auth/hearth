use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{Clock as _, FakeClock, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, ClientExtensionResults, CreateRealmRequest, CreateUserRequest, MfaProof,
    RealmConfig, RegistrationOptions, SessionContext, SignInMethod, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::{router as http_router, AppState};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::{user_token_pair, TestHarness};
use hearth_test_support::webauthn_helper::TestAuthenticator;
use serde_json::json;
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [33u8; 32];
const RP_ID: &str = "example.com";
const ORIGIN: &str = "http://example.com";
const PASSWORD: &str = "strongest-horse-staple-1";
const REGISTER: &str = "/ui/account/passkeys/register-begin";
const STEP_UP: &str = "/ui/account/passkeys/step-up-begin";
const ACTIVATE: &str = "/ui/account/totp/activate";
const TOTP_PAGE: &str = "/ui/account/totp";
const SIGN_IN_AGAIN: &str = "Sign in again";
const TWO_HOURS: i64 = 2 * 60 * 60;

#[derive(Default)]
struct Mailbox(Mutex<Vec<String>>);

impl EmailSender for Mailbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        let mail = format!("{}\n{}", message.to, message.text_body);
        self.0.lock().expect("mailbox").push(mail);
        Ok(())
    }
}

struct Rig {
    mail: Arc<Mailbox>,
    email: Arc<EmailService>,
    h: TestHarness,
    clock: Arc<FakeClock>,
    app: axum::Router,
    realm: RealmId,
    user: UserId,
}

async fn rig() -> Rig {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let h = TestHarness::in_process_with_clock(Arc::clone(&clock) as _)
        .await
        .expect("harness");
    let identity = h.identity_arc();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: format!("strong-{}", uuid::Uuid::new_v4().simple()),
            config: Some(RealmConfig {
                mfa_required: Some(false).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "user@example.com".to_string(),
                display_name: "Step Up User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();
    identity
        .update_user(
            &realm,
            &user,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let mail = Arc::new(Mailbox::default());
    let email = Arc::new(
        EmailService::new(
            Arc::clone(&mail) as _,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::clone(&email),
        tempfile::tempdir().expect("tempdir").keep(),
    ));
    let app = web::router(WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(Arc::clone(&email)),
        h.clock_arc(),
    ));
    Rig {
        mail,
        email,
        h,
        clock,
        app,
        realm,
        user,
    }
}

impl Rig {
    async fn mail_says(&self, needle: &str) {
        let is_notice = |m: &String| m.starts_with("user@example.com") && m.contains(needle);
        let arrived = async {
            while !self.mail.0.lock().expect("mailbox").iter().any(is_notice) {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), arrived)
            .await
            .unwrap_or_else(|_| panic!("no mail says {needle:?}"));
    }

    fn wait(&self, secs: i64) {
        self.clock.advance(secs * 1_000_000);
    }

    fn totp_code(&self, secret_base32: &str, steps_ahead: u64) -> String {
        let secret = data_encoding::BASE32_NOPAD
            .decode(secret_base32.trim_end_matches('=').as_bytes())
            .expect("base32 secret");
        let now = u64::try_from(self.clock.now().as_secs()).expect("clock");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
        let tag = ring::hmac::sign(&key, &(now / 30 + steps_ahead).to_be_bytes());
        let hash = tag.as_ref();
        let at = usize::from(hash[hash.len() - 1] & 0x0f);
        let n = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
        format!("{:06}", n % 1_000_000)
    }

    fn set_password(&self) {
        self.h
            .identity()
            .set_password(
                &self.realm,
                &self.user,
                &CleartextPassword::from_string(PASSWORD.to_string()),
            )
            .expect("set password");
    }

    fn enrol_totp(&self) -> String {
        let identity = self.h.identity();
        let enrolment = identity
            .enroll_totp(&self.realm, &self.user)
            .expect("enrol totp");
        let code = self.totp_code(&enrolment.secret_base32, 0);
        identity
            .verify_totp_enrollment(&self.realm, &self.user, &code)
            .expect("confirm totp");
        enrolment.secret_base32
    }

    fn enrol_passkey(&self) -> TestAuthenticator {
        let identity = self.h.identity();
        let options = RegistrationOptions {
            rp_id: RP_ID.to_string(),
            discoverable: true,
        };
        let challenge = identity
            .start_webauthn_registration(&self.realm, &self.user, &options)
            .expect("start registration");
        let key = TestAuthenticator::new(RP_ID);
        let (client_data, attestation) = key.build_registration_response(&challenge, ORIGIN);
        identity
            .complete_webauthn_registration(
                &self.realm,
                &self.user,
                &client_data,
                &attestation,
                ORIGIN,
                true,
                &ClientExtensionResults::default(),
            )
            .expect("complete registration");
        key
    }

    fn sign_in(&self, sign_in: SignInMethod, mfa_proof: MfaProof) -> Browser {
        let session = self
            .h
            .identity()
            .create_session(
                &self.realm,
                &self.user,
                &SessionContext {
                    mfa_proof,
                    sign_in,
                    ..SessionContext::default()
                },
            )
            .expect("setup: session");
        let issued = web::auth::issue_auth_cookies(
            &CookieSecret::from_bytes(COOKIE_SECRET),
            &self.realm,
            session.id(),
            false,
        );
        let mut browser = Browser::new(self.app.clone());
        browser.set_header("host", RP_ID);
        browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
        browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
        browser
    }

    fn totp_on(&self) -> bool {
        self.h
            .identity()
            .mfa_enabled(&self.realm, &self.user)
            .expect("mfa state")
    }
}

async fn post(browser: &mut Browser, uri: &str, body: serde_json::Value) -> (StatusCode, String) {
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
    let resp = browser
        .post_json(uri, &body, &[("x-csrf-token", csrf.as_str())])
        .await;
    (resp.status(), body_text(resp).await)
}

async fn assertion(
    browser: &mut Browser,
    key: &TestAuthenticator,
    count: u32,
    user_verified: bool,
) -> serde_json::Value {
    let (status, options) = post(browser, STEP_UP, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let options: serde_json::Value = serde_json::from_str(&options).expect("options JSON");
    assert_eq!(options["userVerification"], "required");
    let challenge = URL_SAFE_NO_PAD
        .decode(options["challenge"].as_str().expect("challenge"))
        .expect("b64 challenge");
    let (client_data, auth_data, signature, _) = if user_verified {
        key.build_verified_authentication_response(&challenge, ORIGIN, count, None)
    } else {
        key.build_authentication_response(&challenge, ORIGIN, count, None)
    };
    json!({
        "credential_id": URL_SAFE_NO_PAD.encode(&key.credential_id),
        "client_data_json": URL_SAFE_NO_PAD.encode(&client_data),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(&signature),
    })
}

struct TotpSetUp {
    page: String,
    code: String,
}

async fn open_totp(rig: &Rig, browser: &mut Browser) -> TotpSetUp {
    let page = body_text(browser.get(TOTP_PAGE).await).await;
    let marker = "hearth-secret\">";
    let start = page.find(marker).expect("TOTP secret") + marker.len();
    let secret = page[start..].split('<').next().expect("secret").trim();
    let code = rig.totp_code(secret, 0);
    TotpSetUp { page, code }
}

async fn activate(browser: &mut Browser, set_up: &TotpSetUp, proof: &[(&str, &str)]) -> StatusCode {
    let mut fields = hidden_fields(&set_up.page, ACTIVATE);
    fields.retain(|(k, _)| proof.iter().all(|(p, _)| p != k));
    fields.push(("code".to_string(), set_up.code.clone()));
    fields.extend(proof.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let resp = browser.post_form(ACTIVATE, &fields).await;
    if resp.status() == StatusCode::SEE_OTHER {
        assert_eq!(location(&resp).as_deref(), Some("/ui/account"));
    }
    resp.status()
}

#[tokio::test]
async fn an_old_session_of_a_user_without_a_credential_must_sign_in_again() {
    let rig = rig().await;
    let mut browser = rig.sign_in(SignInMethod::Federated, MfaProof::None);
    rig.wait(TWO_HOURS);

    let (status, body) = post(&mut browser, REGISTER, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains(SIGN_IN_AGAIN), "{body}");

    let set_up = open_totp(&rig, &mut browser).await;
    assert!(set_up.page.contains(SIGN_IN_AGAIN), "the page says why");
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
    let fields = [("_csrf", csrf.as_str()), ("code", set_up.code.as_str())]
        .map(|(k, v)| (k.to_string(), v.to_string()));
    browser.post_form(ACTIVATE, &fields).await;
    assert!(!rig.totp_on());

    let account = body_text(browser.get("/ui/account").await).await;
    assert!(account.contains(SIGN_IN_AGAIN), "{account}");
    assert!(!account.contains("passkey-step-up-secret"));
}

#[tokio::test]
async fn a_user_without_a_credential_can_add_one_right_after_sign_in() {
    let rig = rig().await;
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);

    let account = body_text(browser.get("/ui/account").await).await;
    assert!(
        !account.contains("passkey-step-up-secret") && !account.contains(SIGN_IN_AGAIN),
        "the page asks for nothing the user does not have"
    );
    let (status, body) = post(&mut browser, REGISTER, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let set_up = open_totp(&rig, &mut browser).await;
    assert!(!set_up.page.contains("activate_password"));
    assert_eq!(
        activate(&mut browser, &set_up, &[]).await,
        StatusCode::SEE_OTHER
    );
    assert!(rig.totp_on());
}

#[tokio::test]
async fn a_password_does_not_stand_in_for_a_second_factor() {
    let rig = rig().await;
    rig.set_password();
    let secret = rig.enrol_totp();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::Proved);
    rig.wait(TWO_HOURS);

    let (status, body) = post(&mut browser, REGISTER, json!({ "password": PASSWORD })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let code = rig.totp_code(&secret, 0);
    let (status, body) = post(&mut browser, REGISTER, json!({ "totp_code": code })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_passkey_must_verify_the_user_to_change_sign_in_methods() {
    let rig = rig().await;
    rig.set_password();
    let key = rig.enrol_passkey();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::ProvedWebAuthn);
    rig.wait(TWO_HOURS);

    let (status, _) = post(&mut browser, REGISTER, json!({ "password": PASSWORD })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let tap = assertion(&mut browser, &key, 1, false).await;
    let (status, _) = post(&mut browser, REGISTER, json!({ "assertion": tap })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let verified = assertion(&mut browser, &key, 2, true).await;
    let (status, body) = post(&mut browser, REGISTER, json!({ "assertion": verified })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_passkey_holder_activates_totp_with_the_passkey() {
    let rig = rig().await;
    rig.set_password();
    let key = rig.enrol_passkey();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::ProvedWebAuthn);
    rig.wait(TWO_HOURS);

    let set_up = open_totp(&rig, &mut browser).await;
    assert!(!set_up.page.contains("activate_password"));
    activate(&mut browser, &set_up, &[("password", PASSWORD)]).await;
    assert!(!rig.totp_on(), "the password is not enough");

    let proof = assertion(&mut browser, &key, 1, true).await.to_string();
    let set_up = open_totp(&rig, &mut browser).await;
    let status = activate(&mut browser, &set_up, &[("step_up_assertion", &proof)]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(rig.totp_on());
}

#[tokio::test]
async fn a_key_that_cannot_verify_the_user_works_right_after_sign_in() {
    let rig = rig().await;
    rig.enrol_passkey();
    let mut browser = rig.sign_in(SignInMethod::Passkey, MfaProof::PasskeyPossession);
    let (status, body) = post(&mut browser, REGISTER, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    rig.wait(TWO_HOURS);
    let (status, _) = post(&mut browser, REGISTER, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_recent_password_sign_in_does_not_replace_the_second_factor() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    rig.enrol_passkey();
    let (status, _) = post(&mut browser, REGISTER, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_old_access_token_of_a_user_without_a_credential_must_sign_in_again() {
    let rig = rig().await;
    let api = http_router(Arc::new(AppState::new(
        rig.h.identity_arc(),
        rig.h.rbac_arc(),
        rig.h.audit_arc(),
        rig.h.clock_arc(),
    )));
    let pair = user_token_pair(rig.h.identity(), &rig.realm, &rig.user);
    let begin = || {
        Request::post("/webauthn/register/begin")
            .header("x-realm-id", rig.realm.as_uuid().to_string())
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", pair.access_token()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .expect("request")
    };
    let resp = api.clone().oneshot(begin()).await.expect("begin");
    assert_eq!(resp.status(), StatusCode::OK);

    rig.wait(10 * 60);
    let resp = api.oneshot(begin()).await.expect("begin");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    let body = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains(SIGN_IN_AGAIN), "{body}");
}

fn registration(begin: &str, origin: &str, rp_id: &str) -> serde_json::Value {
    let options: serde_json::Value = serde_json::from_str(begin).expect("options JSON");
    let challenge = URL_SAFE_NO_PAD
        .decode(options["challenge"].as_str().expect("challenge"))
        .expect("b64 challenge");
    let (client_data, attestation) =
        TestAuthenticator::new(rp_id).build_registration_response(&challenge, origin);
    json!({
        "client_data_json": URL_SAFE_NO_PAD.encode(&client_data),
        "attestation_object": URL_SAFE_NO_PAD.encode(&attestation),
    })
}

#[tokio::test]
async fn a_new_method_on_the_account_page_mails_the_user() {
    let rig = rig().await;
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
    let set_up = open_totp(&rig, &mut browser).await;
    activate(&mut browser, &set_up, &[]).await;
    rig.mail_says("An authenticator app was added").await;

    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::Proved);
    let (_, begin) = post(&mut browser, REGISTER, json!({})).await;
    let complete = "/ui/account/passkeys/register-complete";
    let (status, body) = post(&mut browser, complete, registration(&begin, ORIGIN, RP_ID)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    rig.mail_says("A passkey was added").await;
}

#[tokio::test]
async fn a_passkey_added_through_the_api_mails_the_user() {
    let rig = rig().await;
    let api = http_router(Arc::new(
        AppState::new(
            rig.h.identity_arc(),
            rig.h.rbac_arc(),
            rig.h.audit_arc(),
            rig.h.clock_arc(),
        )
        .with_email(Some(Arc::clone(&rig.email))),
    ));
    let pair = user_token_pair(rig.h.identity(), &rig.realm, &rig.user);
    let call = |path: &str, body: String| {
        let request = Request::post(path)
            .header("x-realm-id", rig.realm.as_uuid().to_string())
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", pair.access_token()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");
        api.clone().oneshot(request)
    };
    let resp = call("/webauthn/register/begin", "{}".to_string())
        .await
        .expect("begin");
    let begin = body_text(resp).await;
    let mut body = registration(&begin, "https://hearth.local", "hearth.local");
    body["origin"] = "https://hearth.local".into();
    let body = body.to_string();
    let resp = call("/webauthn/register/complete", body)
        .await
        .expect("complete");
    let status = resp.status();
    assert_eq!(status, StatusCode::OK, "{}", body_text(resp).await);
    rig.mail_says("A passkey was added").await;
}
