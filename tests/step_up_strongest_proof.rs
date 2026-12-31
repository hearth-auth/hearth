use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{
    ClientId, Clock as _, FakeClock, IdpId, RealmId, SessionId, SystemClock, UserId,
};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::federation::{
    compute_confirm_ticket_mac, ConfirmLinkTicket, ExternalIdentity, FederationSecret, IdpConfig,
    IdpKind,
};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AuthorizationRequest, CleartextPassword, ClientExtensionResults, ClientTrustLevel,
    CodeChallengeMethod, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    DeviceAuthorizationRequest, IdentityConfig, IdentityError, MfaProof, OidcTokenResponse,
    PushedAuthorizationRequest, RealmConfig, RegisterClientRequest, RegistrationOptions,
    RequiredAction, SessionContext, SignInMethod, TokenExchangeRequest, UpdateRealmRequest,
    UpdateUserRequest, UserStatus,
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

const ENROL_MFA: &str = "/required-action/enroll-mfa";
const CALLBACK: &str = "https://app.example.com/cb";
const NEW_PASSWORD: &str = "another-horse-staple-22";
const RECOVERY_CODES: &str = "/ui/account/totp/recovery-codes.txt";
const LINKED: &str = "/ui/account/linked-accounts";
const EMAIL: &str = "/ui/account/email";
const NEW_ADDRESS: &str = "new@example.com";
const ASKED: &str = "Somebody asked to change the email address of";

#[derive(Default)]
struct Mailbox(Mutex<Vec<String>>, std::sync::atomic::AtomicBool);

impl EmailSender for Mailbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(EmailError::Transport {
                reason: "the mail server is down".to_string(),
            });
        }
        let mail = format!("{}\n{}\n{}", message.to, message.subject, message.text_body);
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
    rig_with(|_| {}).await
}

async fn rig_with(configure: impl FnOnce(&mut IdentityConfig)) -> Rig {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let h = TestHarness::in_process_with_identity(configure, Arc::clone(&clock) as _)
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
        let key =
            aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
        let tag = aws_lc_rs::hmac::sign(&key, &(now / 30 + steps_ahead).to_be_bytes());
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
        let context = SessionContext {
            mfa_proof,
            sign_in,
            ..SessionContext::default()
        };
        self.browser_of(&self.user, &context)
    }

    fn sign_in_as(&self, user: &UserId, signed_in: bool) -> Browser {
        if signed_in {
            return self.browser_of(user, &SessionContext::default());
        }
        let mut browser = Browser::new(self.app.clone());
        browser.set_header("host", RP_ID);
        browser
    }

    fn browser_of(&self, user: &UserId, context: &SessionContext) -> Browser {
        let session = self.h.identity().create_session(&self.realm, user, context);
        let session = session.expect("setup: session");
        let issued = web::auth::session_cookies(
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

async fn confirm_address(rig: &Rig, browser: &mut Browser, page: &str) -> Option<String> {
    let last = || rig.mail.0.lock().expect("mailbox").last().cloned();
    let confirmed = browser
        .confirm_mailed_code(page, || last().expect("a mail"))
        .await;
    location(&confirmed)
}

async fn confirm_address_in_account(rig: &Rig, browser: &mut Browser) {
    let next = confirm_address(rig, browser, "/ui/account/mailed-code").await;
    assert_eq!(next.as_deref(), Some("/ui/account"));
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
        assert_eq!(
            location(&resp).as_deref(),
            Some("/ui/account?factor_added=1")
        );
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
    let proved = SessionContext {
        mfa_proof: MfaProof::EmailOtp,
        ..SessionContext::default()
    };
    let identity = rig.h.identity();
    let session = identity.create_session(&rig.realm, &rig.user, &proved);
    let pair = identity
        .issue_tokens(&rig.realm, &rig.user, session.expect("session").id())
        .expect("tokens");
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

impl Rig {
    fn offer(&self, methods: &[&str]) {
        let methods = methods.iter().map(|m| (*m).to_string()).collect();
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        mfa_required: Some(false).into(),
                        mfa_methods: Some(methods),
                        ..RealmConfig::default()
                    }),
                    ..Default::default()
                },
            )
            .expect("update realm");
    }

    fn app_with_mfa(&self, grant: &str) -> ClientId {
        self.app(grant, Some(true))
    }

    fn app(&self, grant: &str, mfa_required: Option<bool>) -> ClientId {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "App".to_string(),
                    redirect_uris: vec![CALLBACK.to_string()],
                    grant_types: vec![grant.to_string()],
                    trust_level: ClientTrustLevel::FirstParty,
                    mfa_required,
                    ..Default::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    async fn authorize(&self, browser: &mut Browser, query: &str) -> String {
        let realm = self
            .h
            .identity()
            .get_realm(&self.realm)
            .expect("realm lookup")
            .expect("realm");
        let uri = format!("/ui/realms/{}/oauth/authorize?{query}", realm.name());
        let resp = browser.get(&uri).await;
        let status = resp.status();
        location(&resp).unwrap_or_else(|| panic!("authorize did not redirect: {status}"))
    }

    async fn approve_device(&self, browser: &mut Browser, client: &ClientId) -> String {
        let user_code = self
            .h
            .identity()
            .device_authorize(
                &self.realm,
                &DeviceAuthorizationRequest {
                    client_id: client.clone(),
                    scope: Some("openid".to_string()),
                    resource: None,
                },
            )
            .expect("start device flow")
            .user_code;
        let fields = [("user_code", user_code.as_str()), ("decision", "approve")];
        let resp = submit(browser, "/ui/device", "csrf_token", &fields).await;
        location(&resp).unwrap_or_default()
    }

    fn passkeys(&self) -> usize {
        self.h
            .identity()
            .list_webauthn_credentials(&self.realm, &self.user)
            .expect("list passkeys")
            .len()
    }

    fn link_provider(&self) -> IdpId {
        let idp = IdpId::new(uuid::Uuid::new_v4());
        let identity = self.h.identity();
        identity
            .register_idp(&provider(&self.realm, &idp))
            .expect("register provider");
        identity
            .link_external_identity(
                &self.realm,
                &self.user,
                &idp,
                &provider(&self.realm, &idp).issuer,
                "outside-user",
            )
            .expect("link");
        idp
    }

    fn links(&self) -> usize {
        self.h
            .identity()
            .list_external_identities_for_user(&self.realm, &self.user)
            .expect("list links")
            .len()
    }

    fn password_is(&self, password: &str) -> bool {
        self.h
            .identity()
            .verify_password(
                &self.realm,
                &self.user,
                &CleartextPassword::from_string(password.to_string()),
            )
            .expect("verify password")
    }
}

fn provider(realm: &RealmId, idp: &IdpId) -> IdpConfig {
    IdpConfig {
        id: idp.clone(),
        realm_id: realm.clone(),
        name: "outside".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Outside".to_string(),
        issuer: "https://idp.example".to_string(),
        authorization_endpoint: "https://idp.example/auth".to_string(),
        token_endpoint: "https://idp.example/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: Some("https://idp.example/jwks".to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "c".to_string(),
        client_secret: FederationSecret::new("s".to_string()),
        claim_mappings: std::collections::BTreeMap::new(),
        leeway_seconds: IdpConfig::default_leeway_seconds(),
        want_assertions_signed: false,
        trust_asserted_email: false,
        allow_new_users: false,
        apple: None,
        created_at: SystemClock.now(),
        updated_at: SystemClock.now(),
        portal_sign_in: false,
        sign_authn_requests: false,
        disabled: false,
    }
}

fn plain_query(client: &ClientId) -> String {
    format!(
        "response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &scope=openid&state=s1&nonce=n1&code_challenge={}&code_challenge_method=S256",
        client.as_uuid(),
        "A".repeat(43)
    )
}

async fn submit(
    browser: &mut Browser,
    uri: &str,
    csrf_field: &str,
    fields: &[(&str, &str)],
) -> axum::response::Response {
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
    let mut form = vec![(csrf_field.to_string(), csrf)];
    form.extend(fields.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    browser.post_form(uri, &form).await
}

async fn change_password(browser: &mut Browser, proof: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("current_password", PASSWORD),
        ("new_password", NEW_PASSWORD),
        ("confirm_password", NEW_PASSWORD),
    ];
    fields.extend_from_slice(proof);
    let answer = submit(browser, "/ui/account/password", "_csrf", &fields).await;
    let Some(sign_in) = location(&answer) else {
        return body_text(answer).await;
    };
    let account = browser.get("/ui/account").await;
    assert_eq!(account.status(), StatusCode::SEE_OTHER, "still signed in");
    body_text(browser.get(&sign_in).await).await
}

async fn remove_passkey(browser: &mut Browser, id: &[u8], proof: &[(&str, &str)]) -> StatusCode {
    let uri = format!("/ui/account/passkeys/{}/delete", URL_SAFE_NO_PAD.encode(id));
    submit(browser, &uri, "_csrf", proof).await.status()
}

async fn unlink(browser: &mut Browser, idp: &IdpId, proof: &[(&str, &str)]) -> String {
    let uri = format!("{LINKED}/{}/unlink", idp.as_uuid());
    body_text(submit(browser, &uri, "_csrf", proof).await).await
}

#[tokio::test]
async fn an_app_or_device_that_needs_mfa_starts_set_up_only_after_a_fresh_sign_in() {
    for (who, sign_in, proof) in [
        ("password", SignInMethod::Password, MfaProof::None),
        ("email code", SignInMethod::Password, MfaProof::EmailOtp),
        ("nothing", SignInMethod::Inbox, MfaProof::None),
        (
            "passkey tap",
            SignInMethod::Passkey,
            MfaProof::PasskeyPossession,
        ),
        (
            "passkey tap beside withdrawn TOTP",
            SignInMethod::Passkey,
            MfaProof::PasskeyPossession,
        ),
        ("withdrawn TOTP", SignInMethod::Password, MfaProof::None),
        ("withdrawn passkey", SignInMethod::Password, MfaProof::None),
    ] {
        let rig = rig().await;
        if sign_in == SignInMethod::Password {
            rig.set_password();
        }
        let [mut old, mut at_app, mut at_device] = [(); 3].map(|()| rig.sign_in(sign_in, proof));
        match who {
            "passkey tap" => drop(rig.enrol_passkey()),
            "passkey tap beside withdrawn TOTP" => {
                rig.enrol_passkey();
                rig.enrol_totp();
                rig.offer(&["webauthn"]);
            }
            "withdrawn TOTP" => {
                rig.enrol_totp();
                rig.offer(&["webauthn"]);
            }
            "withdrawn passkey" => {
                rig.enrol_passkey();
                rig.offer(&["totp"]);
            }
            _ => {}
        }
        let app = rig.app_with_mfa("authorization_code");
        let device = rig.app_with_mfa("urn:ietf:params:oauth:grant-type:device_code");
        let to = rig.authorize(&mut at_app, &plain_query(&app)).await;
        assert_eq!(to, ENROL_MFA, "{who}: app");
        let to = rig.approve_device(&mut at_device, &device).await;
        assert_eq!(to, ENROL_MFA, "{who}: device");

        rig.wait(TWO_HOURS);
        let to = rig.authorize(&mut old, &plain_query(&app)).await;
        assert!(to.contains("/login?return_to="), "{who}: app: {to}");
        assert!(to.contains("oauth%2Fauthorize"), "{who}: comes back: {to}");
        let to = rig.approve_device(&mut old, &device).await;
        assert!(
            to.contains("/login?return_to=%2Fui%2Fdevice"),
            "{who}: device: {to}"
        );
        assert_ne!(old.get(ENROL_MFA).await.status(), StatusCode::OK, "{who}");
    }
}

#[tokio::test]
async fn an_action_that_an_administrator_asked_for_needs_a_fresh_sign_in_too() {
    for action in [
        RequiredAction::EnrollMfa,
        RequiredAction::EnrollEmailOtp,
        RequiredAction::UpdatePassword,
    ] {
        let rig = rig().await;
        let app = rig.app_with_mfa("authorization_code");
        let mut old = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
        rig.h
            .identity()
            .update_user(
                &rig.realm,
                &rig.user,
                &UpdateUserRequest {
                    add_required_actions: vec![action],
                    ..Default::default()
                },
            )
            .expect("ask for the action");
        rig.wait(TWO_HOURS);
        let to = rig.authorize(&mut old, &plain_query(&app)).await;
        assert!(to.contains("/login?return_to="), "{action:?}: {to}");
    }
}

#[tokio::test]
async fn a_started_totp_set_up_belongs_to_the_session_that_started_it() {
    let rig = rig().await;
    rig.set_password();
    let mut other = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let mut owner = rig.sign_in(SignInMethod::Password, MfaProof::None);
    confirm_address_in_account(&rig, &mut other).await;
    confirm_address_in_account(&rig, &mut owner).await;
    let set_up = open_totp(&rig, &mut owner).await;
    let codes = other.get(RECOVERY_CODES).await;
    assert_eq!(codes.status(), StatusCode::NOT_FOUND);
    let secret = set_up
        .page
        .split("hearth-secret\">")
        .nth(1)
        .expect("secret");
    let secret = secret.split('<').next().expect("secret");
    let fields = [("code", "000000"), ("password", PASSWORD)];
    let answer = submit(&mut other, ACTIVATE, "_csrf", &fields).await;
    assert_eq!(location(&answer).as_deref(), Some(TOTP_PAGE));
    assert!(!body_text(answer).await.contains(secret));

    let codes = owner.get(RECOVERY_CODES).await;
    assert_eq!(codes.status(), StatusCode::OK);
    assert_eq!(body_text(codes).await.lines().count(), 8);
    let status = activate(&mut owner, &set_up, &[("password", PASSWORD)]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(rig.totp_on());
}

#[tokio::test]
async fn a_withdrawn_totp_is_still_the_proof_for_a_new_passkey() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let secret = rig.enrol_totp();
    rig.offer(&["webauthn"]);
    let (status, body) = post(&mut browser, REGISTER, json!({"password": PASSWORD})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let account = body_text(browser.get("/ui/account").await).await;
    assert!(account.contains("6-digit code"), "{account}");
    let code = rig.totp_code(&secret, 1);
    let (status, body) = post(&mut browser, REGISTER, json!({"totp_code": code})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_withdrawn_passkey_is_still_the_proof_for_totp() {
    let rig = rig().await;
    rig.set_password();
    let key = rig.enrol_passkey();
    rig.offer(&["totp"]);
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let set_up = open_totp(&rig, &mut browser).await;
    activate(&mut browser, &set_up, &[("password", PASSWORD)]).await;
    assert!(!rig.totp_on(), "the password alone is not enough");

    rig.wait(TWO_HOURS);
    let set_up = open_totp(&rig, &mut browser).await;
    let tap = assertion(&mut browser, &key, 1, false).await.to_string();
    activate(&mut browser, &set_up, &[("step_up_assertion", &tap)]).await;
    assert!(!rig.totp_on(), "an old session needs a PIN or biometric");

    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let set_up = open_totp(&rig, &mut browser).await;
    let (_, options) = post(&mut browser, STEP_UP, json!({})).await;
    assert!(
        options.contains("\"preferred\""),
        "a key without a PIN can answer: {options}"
    );
    let tap = assertion(&mut browser, &key, 2, false).await.to_string();
    activate(&mut browser, &set_up, &[("step_up_assertion", &tap)]).await;
    assert!(rig.totp_on(), "a password sign-in and the key are enough");
}

#[tokio::test]
async fn unlinking_a_provider_needs_the_strongest_proof_and_mails_the_user() {
    let rig = rig().await;
    rig.set_password();
    let idp = rig.link_provider();
    let mut browser = rig.sign_in(SignInMethod::Federated, MfaProof::None);
    let page = body_text(browser.get(LINKED).await).await;
    assert!(page.contains("name=\"password\""), "{page}");
    unlink(&mut browser, &idp, &[]).await;
    assert_eq!(rig.links(), 1, "being signed in is not enough");
    let page = unlink(&mut browser, &idp, &[("password", "wrong-wrong-wrong-1")]).await;
    assert!(page.contains("password is not correct"), "{page}");
    assert_eq!(rig.links(), 1);
    unlink(&mut browser, &idp, &[("password", PASSWORD)]).await;
    assert_eq!(rig.links(), 0);
    rig.mail_says("An outside sign-in was removed").await;
}

#[tokio::test]
async fn unlinking_from_an_old_session_without_a_credential_asks_for_a_sign_in() {
    let rig = rig().await;
    let idp = rig.link_provider();
    let mut browser = rig.sign_in(SignInMethod::Federated, MfaProof::None);
    rig.wait(TWO_HOURS);
    let page = body_text(browser.get(LINKED).await).await;
    assert!(page.contains(SIGN_IN_AGAIN), "{page}");
    let page = unlink(&mut browser, &idp, &[]).await;
    assert!(page.contains(SIGN_IN_AGAIN), "{page}");
    assert_eq!(rig.links(), 1);
}

#[tokio::test]
async fn a_passkey_started_before_a_cut_off_is_not_added_after_it() {
    let rig = rig().await;
    let identity = rig.h.identity();
    let options = RegistrationOptions {
        rp_id: RP_ID.to_string(),
        discoverable: true,
    };
    let challenge = identity
        .start_webauthn_registration(&rig.realm, &rig.user, &options)
        .expect("start registration");
    identity
        .revoke_all_user_sessions(&rig.realm, &rig.user, None)
        .expect("end all sessions");

    let key = TestAuthenticator::new(RP_ID);
    let (client_data, attestation) = key.build_registration_response(&challenge, ORIGIN);
    let added = identity.complete_webauthn_registration(
        &rig.realm,
        &rig.user,
        &client_data,
        &attestation,
        ORIGIN,
        true,
        &ClientExtensionResults::default(),
    );

    assert!(
        matches!(added, Err(IdentityError::WebAuthnRegistrationFailed { .. })),
        "{added:?}"
    );
    let held = identity.list_webauthn_credentials(&rig.realm, &rig.user);
    assert!(held.expect("read").is_empty());
    rig.enrol_passkey();
}

async fn ask_for(browser: &mut Browser, address: &str, proof: &str) -> (StatusCode, String) {
    let fields = [("new_email", address), ("password", proof)];
    let answer = submit(browser, EMAIL, "_csrf", &fields).await;
    (answer.status(), body_text(answer).await)
}

impl Rig {
    async fn mail_to(&self, address: &str) -> String {
        let found = async {
            loop {
                let mails = self.mail.0.lock().expect("mailbox").clone();
                if let Some(mail) = mails.into_iter().find(|m| m.starts_with(address)) {
                    return mail;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), found)
            .await
            .unwrap_or_else(|_| panic!("no mail to {address}"))
    }

    fn allow_domain(&self, domain: &str) {
        let identity = self.h.identity();
        let realm = identity.get_realm(&self.realm).expect("read");
        let mut config = realm.expect("realm").config().clone();
        config.registration_policy = Some(hearth::identity::RegistrationPolicy::DomainRestricted(
            vec![domain.to_string()],
        ));
        let request = UpdateRealmRequest {
            config: Some(config),
            ..Default::default()
        };
        let updated = identity.update_realm(&self.realm, &request);
        updated.expect("set the policy");
    }

    fn address(&self) -> (String, bool) {
        let user = self.h.identity().get_user(&self.realm, &self.user);
        let user = user.expect("read").expect("user");
        (user.email().to_owned(), user.email_verified())
    }

    async fn change_link_page(&self, browser: &mut Browser) -> String {
        let mail = self.mail_to(NEW_ADDRESS).await;
        let at = mail.find("/ui/realms/").expect("a link");
        let link = mail[at..].split_whitespace().next().expect("the link");
        location(&browser.get(link).await).expect("the token leaves the address bar")
    }

    async fn open_change_link(&self, browser: &mut Browser) -> axum::response::Response {
        let to = self.change_link_page(browser).await;
        let page = browser.get(&to).await;
        if page.status() != StatusCode::OK {
            return page;
        }
        let page = body_text(page).await;
        browser.post_form(&to, &hidden_fields(&page, &to)).await
    }
}

#[tokio::test]
async fn a_user_changes_the_address_after_a_fresh_proof_and_through_the_new_mailbox() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    assert!(body_text(browser.get("/ui/account").await)
        .await
        .contains(EMAIL));
    let page = body_text(browser.get(EMAIL).await).await;
    assert!(page.contains("name=\"new_email\""), "{page}");
    assert!(page.contains("name=\"password\""), "{page}");
    for proof in ["", "wrong-wrong-wrong-1"] {
        let (status, page) = ask_for(&mut browser, NEW_ADDRESS, proof).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{page}");
    }
    for (address, why) in [
        ("no-address", "must contain"),
        ("User@Example.com", "already the address"),
    ] {
        let (status, page) = ask_for(&mut browser, address, PASSWORD).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address}");
        assert!(page.contains(why), "{page}");
    }
    assert!(rig.mail.0.lock().expect("mailbox").is_empty());

    let (status, page) = ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    rig.mail_says(ASKED).await;
    let asked = rig.mail_to("user@example.com").await;
    assert!(!asked.contains("account changed"), "{asked}");
    assert_eq!(rig.address(), ("user@example.com".to_owned(), false));

    let mut elsewhere = Browser::new(rig.app.clone());
    elsewhere.set_header("host", RP_ID);
    let link = rig.change_link_page(&mut elsewhere).await;
    let login = location(&elsewhere.get(&link).await).expect("asks for a sign-in");
    assert!(
        login.contains("/login?notice=email_link&return_to="),
        "{login}"
    );
    let page = body_text(elsewhere.get(&login).await).await;
    assert!(page.contains("Sign in to the account"), "{page}");
    assert!(!page.contains("user@example.com"), "{page}");
    assert_eq!(rig.sign_in_at(&mut elsewhere, &login).await, link);
    let page = body_text(elsewhere.get(&link).await).await;
    assert!(page.contains("user@example.com"), "{page}");
    assert!(page.contains(NEW_ADDRESS), "{page}");
    let done = rig.open_change_link(&mut elsewhere).await;
    let to = location(&done).expect("on to the sign-in");
    assert!(to.ends_with("/login?notice=email_changed"), "{to}");
    let page = body_text(elsewhere.get(&to).await).await;
    assert!(page.contains("Your email address is changed."), "{page}");
    assert_eq!(rig.address(), (NEW_ADDRESS.to_owned(), true));
    rig.mail_says("The email address was changed for").await;
    let account = browser.get("/ui/account").await;
    assert_ne!(account.status(), StatusCode::OK, "signed out everywhere");

    let again = rig.open_change_link(&mut elsewhere).await;
    assert_eq!(again.status(), StatusCode::GONE);
}

#[tokio::test]
async fn a_link_changes_nothing_in_the_browser_of_somebody_else() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    let link = rig.change_link_page(&mut browser).await;
    let fields = hidden_fields(&body_text(browser.get(&link).await).await, &link);
    let binding = &fields.iter().find(|(name, _)| name == "link_binding");
    let binding = binding.expect("the binding").1.clone();

    let stranger = CreateUserRequest {
        email: "stranger@example.com".to_string(),
        display_name: "Stranger".to_string(),
        ..Default::default()
    };
    let stranger = rig.h.identity().create_user(&rig.realm, &stranger);
    let stranger = stranger.expect("the stranger").id().clone();
    for signed_in in [false, true] {
        let mut elsewhere = rig.sign_in_as(&stranger, signed_in);
        rig.change_link_page(&mut elsewhere).await;
        let page = elsewhere.get(&link).await;
        let login = location(&page).expect("asks for a sign-in");
        assert!(login.contains("/login?notice=email_link"), "{login}");
        elsewhere.get(&login).await;
        let csrf = elsewhere.cookie("hearth_ui_csrf").expect("csrf cookie");
        let fields = [
            ("link_binding".to_string(), binding.clone()),
            ("_csrf".to_string(), csrf),
        ];
        let sent = elsewhere.post_form(&link, &fields).await;
        let to = location(&sent).expect("asks for a sign-in");
        assert!(to.contains("/login?notice=email_link"), "{to}");
        assert_eq!(rig.address().0, "user@example.com");
    }

    let done = rig.open_change_link(&mut browser).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(rig.address().0, NEW_ADDRESS);
}

#[tokio::test]
async fn a_user_changes_only_to_a_domain_that_the_realm_allows() {
    let rig = rig().await;
    rig.set_password();
    rig.allow_domain("corp.example");
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    let (status, page) = ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{page}");
    assert!(page.contains("this domain"), "{page}");

    rig.allow_domain("example.com");
    let (status, page) = ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let link = rig.change_link_page(&mut browser).await;
    let fields = hidden_fields(&body_text(browser.get(&link).await).await, &link);
    rig.allow_domain("corp.example");
    let refused = browser.post_form(&link, &fields).await;
    assert_eq!(refused.status(), StatusCode::GONE);
    assert_eq!(rig.address().0, "user@example.com");
}

#[tokio::test]
async fn the_link_goes_to_the_address_that_the_account_gets() {
    for (typed, stored) in [
        ("NEW@Example.com", NEW_ADDRESS),
        ("mi\u{212A}e@example.com", "mike@example.com"),
    ] {
        let rig = rig().await;
        rig.set_password();
        let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
        let (status, page) = ask_for(&mut browser, typed, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let mail = rig.mail_to(stored).await;
        assert!(mail.contains("change-email?token="), "{mail}");
    }
}

async fn end_the_access_while_the_password_is_checked(
    rig: &Rig,
    request: impl std::future::Future<Output = (StatusCode, String)>,
) -> (StatusCode, String) {
    let (identity, realm, user) = (rig.h.identity_arc(), rig.realm.clone(), rig.user.clone());
    let cut_off = tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        while hearth::identity::gate().available_permits() > 0 {
            assert!(started.elapsed().as_secs() < 10, "no password was checked");
            std::thread::yield_now();
        }
        identity.revoke_all_user_sessions(&realm, &user, None)
    });
    let answer = request.await;
    let ended = cut_off.await.unwrap_or_else(|e| panic!("{e}: {answer:?}"));
    ended.expect("end all sessions");
    answer
}

fn adds_a_passkey(rig: &Rig, begin: &str, origin: &str, rp_id: &str) -> bool {
    let sent = registration(begin, origin, rp_id);
    let part = |name: &str| {
        let part = sent[name].as_str().expect("a part of the answer");
        URL_SAFE_NO_PAD.decode(part).expect("b64")
    };
    rig.h
        .identity()
        .complete_webauthn_registration(
            &rig.realm,
            &rig.user,
            &part("client_data_json"),
            &part("attestation_object"),
            origin,
            true,
            &ClientExtensionResults::default(),
        )
        .is_ok()
}

#[tokio::test]
async fn nothing_that_was_started_survives_an_access_that_ends_during_the_proof() {
    hearth::identity::init_gate(hearth::identity::KdfGateConfig {
        max_in_flight: 1,
        ..Default::default()
    });
    let slow_hash = CredentialConfig::default();
    let rig = rig_with(|config| config.credential = slow_hash).await;
    rig.set_password();

    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    let ask = ask_for(&mut browser, NEW_ADDRESS, PASSWORD);
    end_the_access_while_the_password_is_checked(&rig, ask).await;
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    rig.mail_says(ASKED).await;
    let mailed = rig.mail.0.lock().expect("mailbox").clone();
    if mailed.iter().any(|mail| mail.starts_with(NEW_ADDRESS)) {
        rig.open_change_link(&mut browser).await;
    }
    assert_eq!(rig.address().0, "user@example.com");

    let begin = post(&mut browser, REGISTER, json!({ "password": PASSWORD }));
    let (status, begin) = end_the_access_while_the_password_is_checked(&rig, begin).await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    assert!(!adds_a_passkey(&rig, &begin, ORIGIN, RP_ID), "account page");

    let pair = user_token_pair(rig.h.identity(), &rig.realm, &rig.user);
    let api = http_router(Arc::new(AppState::new(
        rig.h.identity_arc(),
        rig.h.rbac_arc(),
        rig.h.audit_arc(),
        rig.h.clock_arc(),
    )));
    let request = Request::post("/webauthn/register/begin")
        .header("x-realm-id", rig.realm.as_uuid().to_string())
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", pair.access_token()),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "password": PASSWORD }).to_string()))
        .expect("request");
    let begin = async {
        let answer = api.oneshot(request).await.expect("begin");
        (answer.status(), body_text(answer).await)
    };
    let (status, begin) = end_the_access_while_the_password_is_checked(&rig, begin).await;
    assert_eq!(status, StatusCode::OK, "{begin}");
    let (origin, rp_id) = ("https://hearth.local", "hearth.local");
    assert!(!adds_a_passkey(&rig, &begin, origin, rp_id), "API");
}

#[tokio::test]
async fn a_taken_address_gets_the_same_answer_as_a_free_one() {
    let mut answers = Vec::new();
    for taken in [false, true] {
        let rig = rig().await;
        rig.set_password();
        if taken {
            let other = CreateUserRequest {
                email: NEW_ADDRESS.to_string(),
                display_name: "Other".to_string(),
                ..Default::default()
            };
            let made = rig.h.identity().create_user(&rig.realm, &other);
            made.expect("the other account");
        }
        let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
        let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
        let (status, page) = ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
        answers.push((status, page.replace(&csrf, "")));
        rig.mail_says(ASKED).await;
        if !taken {
            rig.mail_to(NEW_ADDRESS).await;
            continue;
        }
        let mails = rig.mail.0.lock().expect("mailbox").clone();
        assert_eq!(mails.len(), 1, "{mails:?}");
    }
    assert_eq!(answers[0].0, StatusCode::OK);
    assert_eq!(answers[0], answers[1]);
}

#[tokio::test]
async fn a_user_mails_only_a_few_links_an_hour() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    for address in ["a@example.com", "b@example.com", "c@example.com"] {
        let (status, page) = ask_for(&mut browser, address, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{page}");
    }
    let (status, page) = ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{page}");
    assert!(page.contains("Try again in an hour"), "{page}");
    rig.wait(60 * 60);
    let (status, page) = ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{page}");
}

#[tokio::test]
async fn a_user_whose_address_a_directory_manages_cannot_change_it() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    ask_for(&mut browser, NEW_ADDRESS, PASSWORD).await;
    rig.mail_to(NEW_ADDRESS).await;
    rig.h
        .identity()
        .set_scim_external_id(&rig.realm, &rig.user, "directory-1")
        .expect("managed");

    let page = body_text(browser.get(EMAIL).await).await;
    assert!(page.contains("Your organization manages"), "{page}");
    assert!(!page.contains("name=\"new_email\""), "{page}");
    let (status, page) = ask_for(&mut browser, "third@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("Your organization manages"), "{page}");
    let link = rig.open_change_link(&mut browser).await;
    assert_eq!(link.status(), StatusCode::GONE);
    assert_eq!(rig.address().0, "user@example.com");
}

#[tokio::test]
async fn an_old_session_without_a_credential_signs_in_again_to_change_the_address() {
    let rig = rig().await;
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
    rig.wait(TWO_HOURS);
    let page = body_text(browser.get(EMAIL).await).await;
    assert!(page.contains(SIGN_IN_AGAIN), "{page}");
    assert!(page.contains("return_to=%2Fui%2Faccount%2Femail"), "{page}");
    let (status, page) = ask_for(&mut browser, NEW_ADDRESS, "").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{page}");
}

#[tokio::test]
async fn a_password_change_asks_for_the_second_factor_and_mails_the_user() {
    let rig = rig().await;
    rig.set_password();
    let secret = rig.enrol_totp();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::Proved);
    rig.wait(TWO_HOURS);
    let page = change_password(&mut browser, &[]).await;
    assert!(page.contains("TOTP code"), "{page}");
    assert!(rig.password_is(PASSWORD));
    let code = rig.totp_code(&secret, 0);
    let page = change_password(&mut browser, &[("totp_code", &code)]).await;
    assert!(page.contains("Password changed."), "{page}");
    assert!(rig.password_is(NEW_PASSWORD));
    rig.mail_says("The password was changed").await;
}

#[tokio::test]
async fn a_password_change_takes_a_passkey_and_a_user_without_one_needs_only_the_password() {
    let rig = rig().await;
    rig.set_password();
    let key = rig.enrol_passkey();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::ProvedWebAuthn);
    rig.wait(TWO_HOURS);
    let page = body_text(browser.get("/ui/account").await).await;
    assert!(page.contains("name=\"step_up_assertion\""), "{page}");
    change_password(&mut browser, &[]).await;
    assert!(rig.password_is(PASSWORD));
    let proof = assertion(&mut browser, &key, 1, true).await.to_string();
    change_password(&mut browser, &[("step_up_assertion", &proof)]).await;
    assert!(rig.password_is(NEW_PASSWORD));

    let rig = self::rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    rig.wait(TWO_HOURS);
    let page = body_text(browser.get("/ui/account").await).await;
    assert!(!page.contains("name=\"step_up_assertion\""), "{page}");
    change_password(&mut browser, &[]).await;
    assert!(rig.password_is(NEW_PASSWORD));
}

#[tokio::test]
async fn the_last_way_to_sign_in_stays() {
    let rig = rig().await;
    let key = rig.enrol_passkey();
    let mut browser = rig.sign_in(SignInMethod::Passkey, MfaProof::PasskeyPossession);
    let status = remove_passkey(&mut browser, &key.credential_id, &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rig.passkeys(), 1);

    let idp = rig.link_provider();
    let page = body_text(browser.get("/ui/account").await).await;
    assert!(page.contains("signs you out on all devices"), "{page}");
    let status = remove_passkey(&mut browser, &key.credential_id, &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(rig.passkeys(), 0);

    let mut browser = rig.sign_in(SignInMethod::Federated, MfaProof::None);
    let page = body_text(browser.get("/ui/account").await).await;
    assert!(!page.contains("signs you out on all devices"), "{page}");
    let page = unlink(&mut browser, &idp, &[]).await;
    assert!(page.contains("Add another way to sign in first"), "{page}");
    assert_eq!(rig.links(), 1);
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    unlink(&mut browser, &idp, &[("password", PASSWORD)]).await;
    assert_eq!(rig.links(), 0);
}

#[tokio::test]
async fn a_way_that_the_realm_does_not_allow_does_not_count() {
    let rig = rig().await;
    rig.set_password();
    let key = rig.enrol_passkey();
    rig.h
        .identity()
        .update_realm(
            &rig.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    allowed_auth_methods: Some(vec!["passkey".to_string()]),
                    ..RealmConfig::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm");
    let refused = rig
        .h
        .identity()
        .remove_own_passkey(&rig.realm, &rig.user, &key.credential_id);
    assert!(matches!(refused, Err(IdentityError::LastSignInMethod)));
    assert_eq!(rig.passkeys(), 1);
}

#[tokio::test]
async fn two_removals_at_once_leave_one_way_to_sign_in() {
    for _ in 0..20 {
        let rig = rig().await;
        let keys = [rig.enrol_passkey(), rig.enrol_passkey()];
        let start = std::sync::Barrier::new(2);
        let removed = std::thread::scope(|scope| {
            let handles = keys.each_ref().map(|key| {
                scope.spawn(|| {
                    start.wait();
                    rig.h
                        .identity()
                        .remove_own_passkey(&rig.realm, &rig.user, &key.credential_id)
                })
            });
            handles.map(|h| h.join().expect("thread"))
        });
        assert_eq!(rig.passkeys(), 1, "{removed:?}");
    }
}

#[tokio::test]
async fn a_wrong_password_names_only_the_password() {
    let rig = rig().await;
    rig.set_password();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::EmailOtp);
    for body in [json!({"password": "wrong-wrong-wrong-1"}), json!({})] {
        let (status, text) = post(&mut browser, REGISTER, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
        assert!(text.contains("password"), "{text}");
        assert!(
            !text.contains("TOTP") && !text.contains("passkey"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_mail_server_that_fails_does_not_undo_the_change_and_is_audited() {
    let rig = rig().await;
    rig.set_password();
    rig.mail.1.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let page = change_password(&mut browser, &[]).await;
    assert!(page.contains("Password changed."), "{page}");
    assert!(rig.password_is(NEW_PASSWORD));
    let audited = async {
        loop {
            let found = rig
                .h
                .audit()
                .query(&AuditQuery {
                    action: Some(AuditAction::SignInNoticeFailed),
                    ..AuditQuery::for_realm(rig.realm.clone())
                })
                .expect("audit query");
            if !found.is_empty() {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), audited)
        .await
        .expect("the failed notice is in the audit log");
}

#[tokio::test]
async fn a_method_removed_after_the_sign_in_proved_it_proves_nothing_more() {
    let rig = rig().await;
    rig.set_password();
    let key = rig.enrol_passkey();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::ProvedWebAuthn);
    let proof = assertion(&mut browser, &key, 1, true).await;
    rig.h
        .identity()
        .revoke_webauthn_credential(&rig.realm, &rig.user, &key.credential_id)
        .expect("an administrator removes the passkey");
    let (status, _) = post(&mut browser, REGISTER, json!({"assertion": proof})).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "the session ended too");
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::ProvedWebAuthn);
    let (status, body) = post(&mut browser, REGISTER, json!({"assertion": proof})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = post(&mut browser, REGISTER, json!({})).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the password is next: {body}"
    );
    let (status, body) = post(&mut browser, REGISTER, json!({"password": PASSWORD})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn signing_in_again_leads_back_to_the_app_and_its_set_up() {
    let rig = rig().await;
    rig.set_password();
    let app = rig.app_with_mfa("authorization_code");
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    rig.wait(TWO_HOURS);
    let login = rig.authorize(&mut browser, &plain_query(&app)).await;
    let back = rig.sign_in_at(&mut browser, &login).await;
    assert!(back.contains("/oauth/authorize?"), "{back}");
    let resp = browser.get(&back).await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
}

const VERIFIER: &str = "a-code-verifier-of-at-least-forty-three-characters";

impl Rig {
    fn plain_app(&self) -> ClientId {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "App".to_string(),
                    redirect_uris: vec![CALLBACK.to_string()],
                    grant_types: vec![
                        "authorization_code".to_string(),
                        "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                    ],
                    trust_level: ClientTrustLevel::FirstParty,
                    ..Default::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    fn redeem(&self, app: &ClientId, code: &str) -> OidcTokenResponse {
        self.h
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: app.clone(),
                    code: code.to_string(),
                    redirect_uri: CALLBACK.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange the code")
    }

    async fn token_by_code(&self, browser: &mut Browser, app: &ClientId) -> OidcTokenResponse {
        let query = plain_query(app).replace(&"A".repeat(43), &challenge());
        let back = self.authorize(browser, &query).await;
        let code = back
            .split_once("code=")
            .and_then(|(_, rest)| rest.split('&').next())
            .unwrap_or_else(|| panic!("no code: {back}"));
        self.redeem(app, code)
    }

    async fn token_by_device(&self, browser: &mut Browser, app: &ClientId) -> OidcTokenResponse {
        let id = self.h.identity();
        let request = DeviceAuthorizationRequest {
            client_id: app.clone(),
            scope: Some("openid".to_string()),
            resource: None,
        };
        let started = id.device_authorize(&self.realm, &request).expect("start");
        let user_code = started.user_code.as_str();
        let fields = [("user_code", user_code), ("decision", "approve")];
        let resp = submit(browser, "/ui/device", "csrf_token", &fields).await;
        assert_eq!(
            location(&resp).as_deref(),
            Some("/ui/device?flash=approved")
        );
        id.poll_device_token(&self.realm, &started.device_code, app, None, None)
            .expect("device token")
    }

    fn token_by_bearer(&self, app: &ClientId, first: &OidcTokenResponse) -> OidcTokenResponse {
        let id = self.h.identity();
        let claims = id
            .validate_token(&self.realm, first.access_token())
            .expect("the first token");
        let request = AuthorizationRequest {
            dpop_jkt: None,
            client_id: app.clone(),
            redirect_uri: CALLBACK.to_string(),
            scope: "openid".to_string(),
            state: "s2".to_string(),
            resource: None,
            organization: None,
            response_type: "code".to_string(),
            user_id: self.user.clone(),
            code_challenge: Some(challenge()),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("n2".to_string()),
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };
        let answer = id
            .authorize_non_interactive(&self.realm, &request, &claims)
            .expect("authorize with a token");
        self.redeem(app, answer.code())
    }

    async fn changes_passkeys_without_proof(&self, token: &OidcTokenResponse) -> StatusCode {
        let api = http_router(Arc::new(AppState::new(
            self.h.identity_arc(),
            self.h.rbac_arc(),
            self.h.audit_arc(),
            self.h.clock_arc(),
        )));
        let request = Request::post("/webauthn/register/begin")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", token.access_token()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .expect("request");
        api.oneshot(request).await.expect("begin").status()
    }
}

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        VERIFIER.as_bytes(),
    ))
}

#[tokio::test]
async fn an_app_or_device_token_is_as_old_as_the_sign_in_it_comes_from() {
    for holder in ["nothing", "TOTP", "passkey"] {
        for (age, expected) in [(0, StatusCode::OK), (TWO_HOURS, StatusCode::FORBIDDEN)] {
            let rig = rig().await;
            let (method, proof) = match holder {
                "TOTP" => {
                    rig.enrol_totp();
                    (SignInMethod::Password, MfaProof::Proved)
                }
                "passkey" => {
                    rig.enrol_passkey();
                    (SignInMethod::Passkey, MfaProof::ProvedWebAuthn)
                }
                _ => (SignInMethod::Inbox, MfaProof::None),
            };
            let app = rig.plain_app();
            let mut browser = rig.sign_in(method, proof);
            rig.wait(age);
            let by_code = rig.token_by_code(&mut browser, &app).await;
            let by_device = rig.token_by_device(&mut browser, &app).await;
            let by_bearer = rig.token_by_bearer(&app, &by_code);
            for (way, token) in [
                ("code", by_code),
                ("device", by_device),
                ("bearer", by_bearer),
            ] {
                let status = rig.changes_passkeys_without_proof(&token).await;
                assert_eq!(status, expected, "{holder}, {way}, sign-in {age} s ago");
            }
        }
    }
}

#[tokio::test]
async fn a_sign_in_time_in_the_future_is_not_recent() {
    for (step, expected) in [(-30, StatusCode::OK), (-TWO_HOURS, StatusCode::FORBIDDEN)] {
        let rig = rig().await;
        let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
        rig.wait(step);
        let (status, body) = post(&mut browser, REGISTER, json!({})).await;
        assert_eq!(status, expected, "clock stepped {step} s: {body}");
    }
}

#[tokio::test]
async fn a_signed_request_from_an_old_session_comes_back_without_the_spent_object() {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    let rig = rig().await;
    rig.set_password();
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).expect("generate");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair");
    let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    let jwks =
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "k", "x": x}]});
    let id = rig.h.identity();
    let request = RegisterClientRequest {
        client_name: "Signing app".to_string(),
        redirect_uris: vec![CALLBACK.to_string()],
        grant_types: vec!["authorization_code".to_string()],
        trust_level: ClientTrustLevel::FirstParty,
        mfa_required: Some(true),
        jwks: Some(jwks.to_string()),
        ..Default::default()
    };
    let client = id.register_client(&rig.realm, &request).expect("client");
    let client = client.client_id().as_uuid().to_string();
    let realm = id.get_realm(&rig.realm).expect("lookup").expect("realm");
    let mut old = rig.sign_in(SignInMethod::Password, MfaProof::None);
    rig.wait(TWO_HOURS);
    let now = rig.clock.now().as_micros() / 1_000_000;
    let claims = json!({
        "iss": client, "client_id": client, "iat": now, "exp": now + 300, "jti": "once",
        "aud": format!("https://hearth.local/realms/{}", realm.name()),
        "response_type": "code", "redirect_uri": CALLBACK, "scope": "openid", "state": "s1",
        "code_challenge": "A".repeat(43), "code_challenge_method": "S256",
    });
    let part = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let input = format!(
        "{}.{}",
        part(&json!({"alg": "EdDSA", "kid": "k"})),
        part(&claims)
    );
    let signature = URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()));
    let query = format!("client_id={client}&request={input}.{signature}");

    let to = rig.authorize(&mut old, &query).await;
    let (_, back) = to.split_once("/login?return_to=").expect("sign-in page");
    assert!(back.contains("redirect_uri"), "{to}");
    assert!(!back.contains("request%3D"), "{to}");
}

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const API: &str = "https://api.example.com";

impl Rig {
    async fn sign_in_at(&self, browser: &mut Browser, login: &str) -> String {
        let page = body_text(browser.get(login).await).await;
        let action = login.split('?').next().expect("path");
        let mut fields = hidden_fields(&page, action);
        fields.push(("email".to_string(), "user@example.com".to_string()));
        fields.push(("password".to_string(), PASSWORD.to_string()));
        location(&browser.post_form(action, &fields).await).expect("the sign-in goes on")
    }

    async fn set_up_totp(&self, browser: &mut Browser) -> String {
        let next = confirm_address(self, browser, "/required-action/enroll-mfa/mailed-code").await;
        assert_eq!(next.as_deref(), Some(ENROL_MFA));
        let page = body_text(browser.get(ENROL_MFA).await).await;
        let secret = page
            .split_once("break-all\">")
            .and_then(|(_, rest)| rest.split('<').next())
            .expect("TOTP secret");
        let mut fields = hidden_fields(&page, ENROL_MFA);
        fields.push(("code".to_string(), self.totp_code(secret.trim(), 0)));
        location(&browser.post_form(ENROL_MFA, &fields).await).expect("the flow goes on")
    }
}

fn claims(token: &str) -> serde_json::Value {
    let body = token.split('.').nth(1).expect("claims");
    let body = URL_SAFE_NO_PAD.decode(body).expect("base64url");
    serde_json::from_slice(&body).expect("JSON")
}

#[tokio::test]
async fn a_pushed_request_keeps_its_dpop_key_through_a_new_sign_in_and_a_set_up() {
    let without = redeem_pushed_after_set_up(None).await;
    assert!(
        matches!(without, Err(IdentityError::InvalidGrant { .. })),
        "{:?}",
        without.err()
    );
    let tokens = redeem_pushed_after_set_up(Some(challenge()))
        .await
        .expect("tokens for the key");
    let access = claims(tokens.access_token());
    assert_eq!(access["cnf"]["jkt"], challenge(), "{access}");
}

async fn redeem_pushed_after_set_up(
    dpop_jkt: Option<String>,
) -> Result<OidcTokenResponse, IdentityError> {
    let rig = rig().await;
    rig.set_password();
    let app = rig.app_with_mfa("authorization_code");
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    rig.wait(TWO_HOURS);
    let pushed = rig
        .h
        .identity()
        .push_authorization_request(
            &rig.realm,
            &PushedAuthorizationRequest {
                client_id: app.clone(),
                redirect_uri: CALLBACK.to_string(),
                scope: "openid".to_string(),
                state: "s1".to_string(),
                resource: None,
                organization: None,
                response_type: "code".to_string(),
                code_challenge: Some(challenge()),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                request: None,
                response_mode: None,
                prompt: None,
                max_age: None,
                id_token_hint: None,
                login_hint: None,
                dpop_jkt: Some(challenge()),
            },
        )
        .expect("push");
    let query: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &app.as_uuid().to_string())
        .append_pair("request_uri", &pushed.request_uri)
        .finish();
    let login = rig.authorize(&mut browser, &query).await;
    assert!(login.contains("/login?return_to="), "{login}");
    assert!(!login.contains("request_uri"), "{login}");
    let back = rig.sign_in_at(&mut browser, &login).await;
    assert_eq!(
        location(&browser.get(&back).await).as_deref(),
        Some(ENROL_MFA)
    );
    let callback = rig.set_up_totp(&mut browser).await;
    assert!(callback.starts_with(CALLBACK), "{callback}");
    let code = callback
        .split_once("code=")
        .and_then(|(_, rest)| rest.split('&').next())
        .expect("a code");
    rig.h.identity().exchange_authorization_code(
        &rig.realm,
        &TokenExchangeRequest {
            client_id: app,
            code: code.to_string(),
            redirect_uri: CALLBACK.to_string(),
            code_verifier: Some(VERIFIER.to_string()),
            dpop_jkt,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    )
}

#[tokio::test]
async fn an_app_approved_from_a_session_without_a_sign_in_time_has_none() {
    let rig = rig().await;
    let id = rig.h.identity();
    let app = rig.app(DEVICE_GRANT, None);
    let request = DeviceAuthorizationRequest {
        client_id: app.clone(),
        scope: Some("openid".to_string()),
        resource: None,
    };
    let mut approver = None;
    for _ in 0..2 {
        let started = id.device_authorize(&rig.realm, &request).expect("start");
        match &approver {
            None => id.approve_device(&rig.realm, &started.user_code, &rig.user),
            Some(session) => {
                id.approve_device_from_session(&rig.realm, &started.user_code, session, None)
            }
        }
        .expect("approve");
        let tokens = id
            .poll_device_token(&rig.realm, &started.device_code, &app, None, None)
            .expect("device token");
        let claims = claims(tokens.id_token());
        assert_eq!(claims.get("auth_time"), None, "{claims}");
        let sid = claims["sid"].as_str().expect("sid");
        let session = SessionId::new(sid.trim_start_matches("session_").parse().expect("UUID"));
        let opened = id.get_session(&rig.realm, &session).expect("read");
        assert_eq!(opened.expect("live").signed_in_at(), None);
        approver = Some(session);
    }
}

#[tokio::test]
async fn a_device_keeps_its_resource_when_the_user_first_sets_up_a_factor() {
    let rig = rig().await;
    rig.set_password();
    let id = rig.h.identity();
    id.register_protected_resource(
        &rig.realm,
        &hearth::identity::RegisterProtectedResourceRequest {
            resource_uri: API.to_string(),
            display_name: "API".to_string(),
            scopes: vec![],
            required_claims: vec![],
            introspection_client_id: None,
        },
    )
    .expect("resource");
    let app = rig.app_with_mfa(DEVICE_GRANT);
    let started = id
        .device_authorize(
            &rig.realm,
            &DeviceAuthorizationRequest {
                client_id: app.clone(),
                scope: Some("openid".to_string()),
                resource: Some(API.to_string()),
            },
        )
        .expect("start");
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let signed_in_at = rig.clock.now().as_micros() / 1_000_000;
    let fields = [
        ("user_code", started.user_code.as_str()),
        ("decision", "approve"),
    ];
    let to = submit(&mut browser, "/ui/device", "csrf_token", &fields).await;
    assert_eq!(location(&to).as_deref(), Some(ENROL_MFA));
    assert_eq!(rig.set_up_totp(&mut browser).await, "/ui/device");
    let to = submit(&mut browser, "/ui/device", "csrf_token", &fields).await;
    assert_eq!(location(&to).as_deref(), Some("/ui/device?flash=approved"));
    let tokens = id
        .poll_device_token(&rig.realm, &started.device_code, &app, None, None)
        .expect("device token");
    let access = claims(tokens.access_token());
    assert_eq!(access["aud"], API, "{access}");
    for method in ["pwd", "otp", "mfa"] {
        let amr = access["amr"].as_array().expect("amr");
        assert!(amr.contains(&json!(method)), "{method}: {access}");
    }
    assert_eq!(claims(tokens.id_token())["auth_time"], signed_in_at);
}

struct Offer {
    page: String,
    ticket: String,
    cookie: String,
}

const AFTER_LINK: &str = "/ui/account/linked-accounts";

impl Rig {
    fn offer_link(&self) -> Offer {
        let identity = self.h.identity();
        let idp = IdpId::new(uuid::Uuid::new_v4());
        let connector = provider(&self.realm, &idp);
        identity.register_idp(&connector).expect("register");
        let outside = ExternalIdentity {
            idp_id: idp,
            issuer: connector.issuer.clone(),
            external_sub: "outside-user".to_string(),
            email: "user@example.com".to_string(),
            email_verified: true,
            display_name: "Outside User".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            picture_url: None,
            session_until: None,
            authenticated_at: None,
        };
        let ticket = ConfirmLinkTicket::issue(
            self.realm.clone(),
            self.user.clone(),
            outside,
            AFTER_LINK.to_string(),
            self.clock.now(),
        );
        identity.put_confirm_link_ticket(&ticket).expect("ticket");
        let mac = compute_confirm_ticket_mac(&COOKIE_SECRET, &self.user, &ticket.ticket);
        let realm = identity
            .get_realm(&self.realm)
            .expect("read")
            .expect("realm");
        Offer {
            page: format!("/ui/realms/{}/federation/confirm-link", realm.name()),
            cookie: format!("hearth_ui_fed_confirm={}.{mac}; Path=/ui", ticket.ticket),
            ticket: ticket.ticket,
        }
    }

    fn nobody(&self) -> Browser {
        let mut browser = Browser::new(self.app.clone());
        browser.set_header("host", RP_ID);
        browser
    }
}

impl Offer {
    async fn open(&self, browser: &mut Browser) -> String {
        browser.accept_set_cookie(&self.cookie, "/ui/login");
        let resp = browser.get(&self.page).await;
        assert_eq!(resp.status(), StatusCode::OK, "the offer is still there");
        body_text(resp).await
    }

    async fn confirm(
        &self,
        browser: &mut Browser,
        proof: &[(&str, &str)],
    ) -> axum::response::Response {
        let mut fields = vec![("ticket", self.ticket.as_str())];
        fields.extend_from_slice(proof);
        submit(browser, &self.page, "_csrf", &fields).await
    }
}

#[tokio::test]
async fn the_password_alone_links_no_provider_to_an_account_with_a_second_factor() {
    for factor in ["totp", "withdrawn totp", "passkey"] {
        let rig = rig().await;
        rig.set_password();
        match factor {
            "totp" => drop(rig.enrol_totp()),
            "withdrawn totp" => {
                rig.enrol_totp();
                rig.offer(&["webauthn"]);
            }
            _ => drop(rig.enrol_passkey()),
        }
        let offer = rig.offer_link();
        let mut browser = rig.nobody();
        let page = offer.open(&mut browser).await;
        assert!(!page.contains("type=\"password\""), "{factor}: {page}");
        assert!(page.contains("confirm-by-sign-in"), "{factor}: {page}");
        let resp = offer.confirm(&mut browser, &[("password", PASSWORD)]).await;
        assert_eq!(location(&resp).as_deref(), Some(offer.page.as_str()));
        assert_eq!(rig.links(), 0, "{factor}");
        offer.open(&mut browser).await;
    }
}

#[tokio::test]
async fn a_sign_in_that_proved_the_second_factor_links_the_provider() {
    let rig = rig().await;
    rig.set_password();
    rig.enrol_totp();
    let offer = rig.offer_link();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::Proved);
    let page = offer.open(&mut browser).await;
    assert!(!page.contains("name=\"totp_code\""), "{page}");
    let resp = offer.confirm(&mut browser, &[]).await;
    assert_eq!(location(&resp).as_deref(), Some(AFTER_LINK));
    assert_eq!(rig.links(), 1);
}

#[tokio::test]
async fn a_sign_in_that_did_not_prove_the_second_factor_is_asked_for_it() {
    for sign_in in [SignInMethod::Password, SignInMethod::Passkey] {
        let rig = rig().await;
        rig.set_password();
        let offer = rig.offer_link();
        let mut browser = if sign_in == SignInMethod::Passkey {
            let browser = rig.sign_in(sign_in, MfaProof::PasskeyPossession);
            rig.enrol_passkey();
            browser
        } else {
            rig.sign_in(sign_in, MfaProof::None)
        };
        let secret = rig.enrol_totp();
        rig.offer(&["webauthn"]);
        let page = offer.open(&mut browser).await;
        assert!(page.contains("name=\"totp_code\""), "{page}");
        assert!(!page.contains("type=\"password\""), "{page}");
        for wrong in [
            vec![],
            vec![("password", PASSWORD)],
            vec![("totp_code", "000000")],
        ] {
            let resp = offer.confirm(&mut browser, &wrong).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{wrong:?}");
            let page = body_text(resp).await;
            assert!(page.contains("role=\"alert\""), "{wrong:?}: {page}");
            assert_eq!(rig.links(), 0, "{wrong:?}");
        }
        let code = rig.totp_code(&secret, 1);
        let resp = offer.confirm(&mut browser, &[("totp_code", &code)]).await;
        assert_eq!(location(&resp).as_deref(), Some(AFTER_LINK));
        assert_eq!(rig.links(), 1);
    }
}

#[tokio::test]
async fn a_passkey_confirms_the_link_of_a_provider() {
    let rig = rig().await;
    rig.set_password();
    let offer = rig.offer_link();
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
    let key = rig.enrol_passkey();
    let page = offer.open(&mut browser).await;
    assert!(page.contains("name=\"step_up_assertion\""), "{page}");
    let tap = assertion(&mut browser, &key, 1, false).await.to_string();
    let resp = offer
        .confirm(&mut browser, &[("step_up_assertion", &tap)])
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(rig.links(), 0);
    let proof = assertion(&mut browser, &key, 2, true).await.to_string();
    let resp = offer
        .confirm(&mut browser, &[("step_up_assertion", &proof)])
        .await;
    assert_eq!(location(&resp).as_deref(), Some(AFTER_LINK));
    assert_eq!(rig.links(), 1);
}

#[tokio::test]
async fn a_mailed_sign_in_does_not_stand_in_for_the_password() {
    let rig = rig().await;
    rig.set_password();
    let offer = rig.offer_link();
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
    let page = offer.open(&mut browser).await;
    assert!(page.contains("type=\"password\""), "{page}");
    let resp = offer.confirm(&mut browser, &[]).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(rig.links(), 0);
    let resp = offer.confirm(&mut browser, &[("password", PASSWORD)]).await;
    assert_eq!(location(&resp).as_deref(), Some(AFTER_LINK));
    assert_eq!(rig.links(), 1);
}

#[tokio::test]
async fn a_link_confirmed_too_long_after_the_sign_in_asks_for_a_new_one() {
    let rig = rig().await;
    let offer = rig.offer_link();
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
    rig.wait(6 * 60);
    let page = offer.open(&mut browser).await;
    assert!(page.contains("confirm-by-sign-in"), "{page}");
    offer.confirm(&mut browser, &[]).await;
    assert_eq!(rig.links(), 0);
    let mut browser = rig.sign_in(SignInMethod::Inbox, MfaProof::None);
    offer.open(&mut browser).await;
    let resp = offer.confirm(&mut browser, &[]).await;
    assert_eq!(location(&resp).as_deref(), Some(AFTER_LINK));
    assert_eq!(rig.links(), 1);
}

#[tokio::test]
async fn too_many_wrong_codes_lock_the_link_page_too() {
    let rig = rig().await;
    rig.set_password();
    let offer = rig.offer_link();
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let secret = rig.enrol_totp();
    offer.open(&mut browser).await;
    let mut last = StatusCode::OK;
    for _ in 0..10 {
        let resp = offer
            .confirm(&mut browser, &[("totp_code", "000000")])
            .await;
        last = resp.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let code = rig.totp_code(&secret, 1);
    let resp = offer.confirm(&mut browser, &[("totp_code", &code)]).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(rig.links(), 0);
}

#[tokio::test]
async fn setting_up_a_factor_for_a_device_leaves_no_old_sign_in_behind() {
    let rig = rig().await;
    rig.set_password();
    let id = rig.h.identity();
    let app = rig.app_with_mfa(DEVICE_GRANT);
    let without_rule = rig.app(DEVICE_GRANT, None);
    let request = |app: &ClientId| DeviceAuthorizationRequest {
        client_id: app.clone(),
        scope: Some("openid".to_string()),
        resource: None,
    };
    let held = |browser: &Browser| {
        let cookie = browser.cookie("hearth_ui_session").expect("signed in");
        web::auth::parse_session_cookie(&CookieSecret::from_bytes(COOKIE_SECRET), &cookie)
            .expect("a session")
            .0
    };
    let live = |session: &hearth::core::SessionId| {
        id.get_session(&rig.realm, session).expect("read").is_some()
    };
    let mut browser = rig.sign_in(SignInMethod::Password, MfaProof::None);
    let old = held(&browser);
    let first = id
        .device_authorize(&rig.realm, &request(&without_rule))
        .expect("start");
    id.approve_device_from_session(&rig.realm, &first.user_code, &old, None)
        .expect("an app opened from the sign-in");
    let tokens = id
        .poll_device_token(&rig.realm, &first.device_code, &without_rule, None, None)
        .expect("tokens");
    let sid = claims(tokens.id_token())["sid"]
        .as_str()
        .expect("sid")
        .to_owned();
    let opened =
        hearth::core::SessionId::new(sid.trim_start_matches("session_").parse().expect("UUID"));

    let second = id
        .device_authorize(&rig.realm, &request(&app))
        .expect("start");
    let fields = [
        ("user_code", second.user_code.as_str()),
        ("decision", "approve"),
    ];
    let to = submit(&mut browser, "/ui/device", "csrf_token", &fields).await;
    assert_eq!(location(&to).as_deref(), Some(ENROL_MFA));
    rig.set_up_totp(&mut browser).await;
    let new = held(&browser);
    assert_ne!(new, old);
    assert!(
        !live(&old),
        "the new sign-in takes the place of the old one"
    );
    id.sign_out(&rig.realm, &new).expect("sign out");
    assert!(
        !live(&new) && !live(&opened),
        "signing out ends the app too"
    );
}
