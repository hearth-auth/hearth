use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{ClientId, IdpId, RealmId, SessionId, UserId};
use hearth::identity::email::{
    EmailBranding, EmailError, EmailMessage, EmailSender, EmailService, LoggingEmailSender,
};
use hearth::identity::federation::placeholder_address;
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, ClientTrustLevel, CreateRealmRequest, CreateUserRequest, MfaProof,
    PasskeyPrompt, RealmConfig, RegisterClientRequest, RequiredAction, SessionContext,
    SignInMethod, TokenExchangeRequest, TokenIssuanceContext, UpdateRealmRequest,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;
use hearth_test_support::webauthn_helper::TestAuthenticator;

const COOKIE_SECRET: [u8; 32] = [77u8; 32];
const RP_ID: &str = "example.com";
const ORIGIN: &str = "http://example.com";
const EMAIL: &str = "ana@example.com";
const PASSWORD: &str = "a first password for ana 1";
const SESSION: &str = "hearth_ui_session";

const SET_UP: &str = "/required-action/enroll-mfa";
const SET_UP_CODE: &str = "/required-action/enroll-mfa/mailed-code";
const EMAIL_FACTOR: &str = "/required-action/ENROLL_EMAIL_OTP";
const ACCOUNT_EMAIL: &str = "/ui/account/email";
const ACCOUNT_CODE: &str = "/ui/account/mailed-code";
const ACCOUNT_TOTP: &str = "/ui/account/totp";
const REGISTER_PASSKEY: &str = "/ui/account/passkeys/register-begin";

#[derive(Default)]
struct Mailbox(Mutex<Vec<String>>);

impl EmailSender for Mailbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        let text = format!("{}\n{}", message.to, message.text_body);
        self.0.lock().expect("mailbox").push(text);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mail {
    Delivered,
    Logged,
    Off,
}

struct Rig {
    h: TestHarness,
    app: axum::Router,
    api: axum::Router,
    mailbox: Arc<Mailbox>,
    realm: RealmId,
    user: UserId,
}

fn realm_config(methods: &[&str], mfa_required: bool) -> RealmConfig {
    RealmConfig {
        mfa_required: Some(mfa_required).into(),
        mfa_methods: (!methods.is_empty())
            .then(|| methods.iter().map(|m| (*m).to_string()).collect()),
        ..RealmConfig::default()
    }
}

fn service(sender: Arc<dyn EmailSender>) -> Arc<EmailService> {
    let branding = EmailBranding::default();
    let product = "Hearth".to_string();
    Arc::new(
        EmailService::new(sender, product, None, branding, String::new(), None).expect("service"),
    )
}

async fn rig_for(address: &str, mail: Mail, methods: &[&str], mfa_required: bool) -> Rig {
    let h = TestHarness::in_process().await.expect("harness");
    let identity = h.identity_arc();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(realm_config(methods, mfa_required)),
        })
        .expect("realm")
        .id()
        .clone();
    let request = CreateUserRequest {
        email: address.to_string(),
        display_name: "Ana".to_string(),
        ..Default::default()
    };
    let user = identity.create_user(&realm, &request).expect("user");
    let user = user.id().clone();
    let active = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..Default::default()
    };
    identity
        .update_user(&realm, &user, &active)
        .expect("activate");
    let password = CleartextPassword::from_string(PASSWORD.to_string());
    identity
        .set_password(&realm, &user, &password)
        .expect("password");

    let mailbox = Arc::new(Mailbox::default());
    let email = match mail {
        Mail::Delivered => Some(service(Arc::clone(&mailbox) as _)),
        Mail::Logged => Some(service(Arc::new(LoggingEmailSender::new()))),
        Mail::Off => None,
    };
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        service(Arc::clone(&mailbox) as _),
        tempfile::tempdir().expect("tempdir").keep(),
    ));
    let app = web::router(WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        email.clone(),
        h.clock_arc(),
    ));
    let api = AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_email(email);
    Rig {
        app,
        api: hearth::protocol::http::router(Arc::new(api)),
        mailbox,
        realm,
        user,
        h,
    }
}

async fn rig(mail: Mail, methods: &[&str], mfa_required: bool) -> Rig {
    rig_for(EMAIL, mail, methods, mfa_required).await
}

fn totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.trim().as_bytes())
        .expect("secret");
    let algorithm = aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY;
    let key = aws_lc_rs::hmac::Key::new(algorithm, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let word: [u8; 4] = hash[at..at + 4].try_into().expect("four bytes");
    let code = (u32::from_be_bytes(word) & 0x7fff_ffff) % 1_000_000;
    format!("{code:06}")
}

fn after<'a>(page: &'a str, marker: &str, end: char) -> &'a str {
    let (_, rest) = page
        .split_once(marker)
        .unwrap_or_else(|| panic!("{marker:?} is not on the page: {page}"));
    rest.split(end).next().expect("text")
}

fn shows_a_secret(page: &str) -> bool {
    page.contains("Or enter the secret manually")
}

impl Rig {
    fn browser(&self) -> Browser {
        let mut browser = Browser::new(self.app.clone());
        browser.set_header("host", RP_ID);
        browser
    }

    fn update_user(&self, request: &UpdateUserRequest) {
        self.h
            .identity()
            .update_user(&self.realm, &self.user, request)
            .expect("update user");
    }

    fn require(&self, actions: &[RequiredAction]) {
        self.update_user(&UpdateUserRequest {
            add_required_actions: actions.to_vec(),
            ..Default::default()
        });
    }

    fn holds_a_factor(&self) -> bool {
        let identity = self.h.identity();
        let passkeys = identity.list_webauthn_credentials(&self.realm, &self.user);
        identity
            .mfa_enabled(&self.realm, &self.user)
            .expect("lookup")
            || !passkeys.expect("passkeys").is_empty()
    }

    fn mails(&self) -> Vec<String> {
        self.mailbox.0.lock().expect("mailbox").clone()
    }

    async fn next_mail(&self) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(mail) = self.mails().pop() {
                    return mail;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a mail arrives")
    }

    fn mailed_codes(&self) -> Vec<String> {
        let code = |mail: &String| {
            mail.split(|c: char| !c.is_ascii_alphanumeric())
                .find(|word| word.len() == 6 && word.bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
        };
        self.mails().iter().filter_map(code).collect()
    }

    async fn sign_in(&self) -> (Browser, Response) {
        let login = "/ui/realms/acme/login";
        let mut browser = self.browser();
        let page = body_text(browser.get(login).await).await;
        let mut fields = hidden_fields(&page, login);
        fields.push(("email".to_string(), EMAIL.to_string()));
        fields.push(("password".to_string(), PASSWORD.to_string()));
        let response = browser.post_form(login, &fields).await;
        (browser, response)
    }

    fn session(&self, sign_in: SignInMethod, mfa_proof: MfaProof) -> SessionId {
        let context = SessionContext {
            mfa_proof,
            sign_in,
            ..SessionContext::default()
        };
        let identity = self.h.identity();
        let session = identity.create_session(&self.realm, &self.user, &context);
        session.expect("session").id().clone()
    }

    fn signed_in(&self, sign_in: SignInMethod, mfa_proof: MfaProof) -> (Browser, SessionId) {
        let session = self.session(sign_in, mfa_proof);
        let secret = CookieSecret::from_bytes(COOKIE_SECRET);
        let issued = web::auth::session_cookies(&secret, &self.realm, &session, false);
        let mut browser = self.browser();
        browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
        browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
        (browser, session)
    }

    async fn open_app(&self, browser: &mut Browser) -> Option<String> {
        self.open_client(browser, Some(true)).await.0
    }

    async fn open_client(
        &self,
        browser: &mut Browser,
        mfa_required: Option<bool>,
    ) -> (Option<String>, ClientId) {
        let request = RegisterClientRequest {
            client_name: "App".to_string(),
            redirect_uris: vec!["https://app.example.com/cb".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            trust_level: ClientTrustLevel::FirstParty,
            mfa_required,
            ..Default::default()
        };
        let client = self.h.identity().register_client(&self.realm, &request);
        let client: ClientId = client.expect("client").client_id().clone();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[b'v'; 43]);
        let url = format!(
            "/ui/realms/acme/oauth/authorize?response_type=code&client_id={}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid&state=s1&nonce=n1\
             &code_challenge={}&code_challenge_method=S256",
            client.as_uuid(),
            URL_SAFE_NO_PAD.encode(digest),
        );
        (location(&browser.get(&url).await), client)
    }

    async fn token_of_app(&self, browser: &mut Browser) -> String {
        let (back, client_id) = self.open_client(browser, None).await;
        let back = back.expect("the app gets an answer");
        let code = after(&back, "code=", '&').to_string();
        let request = TokenExchangeRequest {
            client_id,
            code,
            redirect_uri: "https://app.example.com/cb".to_string(),
            code_verifier: Some("v".repeat(43)),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        };
        let identity = self.h.identity();
        let tokens = identity.exchange_authorization_code(&self.realm, &request);
        tokens.expect("tokens").access_token().to_string()
    }

    async fn ask(&self, browser: &mut Browser, page: &str) -> String {
        let asked = browser.get(page).await;
        assert_eq!(asked.status(), StatusCode::OK, "{page}");
        let action = format!("{page}/send");
        let fields = hidden_fields(&body_text(asked).await, &action);
        let sent = browser.post_form(&action, &fields).await;
        assert_eq!(sent.status(), StatusCode::OK, "{action}");
        body_text(sent).await
    }

    async fn answer(&self, browser: &mut Browser, page: &str, form: &str, code: &str) -> Response {
        let action = format!("{page}/verify");
        let mut fields = hidden_fields(form, &action);
        fields.push(("code".to_string(), code.to_string()));
        browser.post_form(&action, &fields).await
    }

    async fn confirm_address(&self, browser: &mut Browser, page: &str) -> Option<String> {
        let form = self.ask(browser, page).await;
        let code = self.mailed_codes().pop().expect("a mailed code");
        location(&self.answer(browser, page, &form, &code).await)
    }

    async fn finish_totp(&self, browser: &mut Browser) -> Response {
        let page = body_text(browser.get(SET_UP).await).await;
        let secret = after(&page, "break-all\">", '<').to_string();
        let mut fields = hidden_fields(&page, SET_UP);
        let now = self.h.clock_arc().now().as_unix_secs();
        fields.push(("code".to_string(), totp_code(&secret, now)));
        browser.post_form(SET_UP, &fields).await
    }

    async fn begin_passkey(&self, browser: &mut Browser, token_page: &str) -> Response {
        let page = body_text(browser.get(token_page).await).await;
        let token = after(&page, "name=\"csrf\" content=\"", '"').to_string();
        let headers = [("x-csrf-token", token.as_str())];
        let begin = format!("{SET_UP}/passkey/begin");
        browser
            .post_json(&begin, &serde_json::json!({}), &headers)
            .await
    }

    async fn verify_address_at_sign_in(&self) -> (Browser, Response) {
        self.require(&[RequiredAction::VerifyEmail]);
        let (mut browser, response) = self.sign_in().await;
        let verify = "/required-action/VERIFY_EMAIL";
        assert_eq!(location(&response).as_deref(), Some(verify));
        assert_eq!(browser.get(verify).await.status(), StatusCode::OK);
        let mail = self.next_mail().await;
        let link = &mail[mail.find(verify).expect("a link")..];
        let link = link.split_whitespace().next().expect("link").to_string();
        let mut opened = browser.get(&link).await;
        if let Some(to) = location(&opened) {
            opened = browser.get(&to).await;
        }
        let confirm = format!("{verify}/confirm");
        let fields = hidden_fields(&body_text(opened).await, &confirm);
        let confirmed = browser.post_form(&confirm, &fields).await;
        (browser, confirmed)
    }

    fn token(&self, session: &SessionId) -> String {
        let context = TokenIssuanceContext {
            granted_scopes: std::iter::once("openid".to_string()).collect(),
            ..TokenIssuanceContext::default()
        };
        let identity = self.h.identity();
        identity
            .issue_tokens_with_context(&self.realm, &self.user, session, &context)
            .expect("tokens")
            .access_token()
            .to_string()
    }

    async fn begin_over_api(&self, session: &SessionId) -> (StatusCode, String) {
        self.begin_with(&self.token(session)).await
    }

    async fn begin_with(&self, token: &str) -> (StatusCode, String) {
        let mut client = Browser::new(self.api.clone());
        let bearer = format!("Bearer {token}");
        let realm = self.realm.as_uuid().to_string();
        let headers = [
            ("authorization", bearer.as_str()),
            ("x-realm-id", realm.as_str()),
        ];
        let body = serde_json::json!({ "password": PASSWORD });
        let answer = client
            .post_json("/webauthn/register/begin", &body, &headers)
            .await;
        (answer.status(), body_text(answer).await)
    }
}

#[tokio::test]
async fn a_password_alone_leads_to_the_mailed_code_before_the_set_up() {
    let rig = rig(Mail::Delivered, &[], true).await;
    let (mut browser, response) = rig.sign_in().await;
    assert_eq!(location(&response).as_deref(), Some(SET_UP));
    assert_eq!(
        location(&browser.get(SET_UP).await).as_deref(),
        Some(SET_UP_CODE)
    );
    assert_eq!(rig.mails(), Vec::<String>::new(), "a page sends no mail");

    let form = rig.ask(&mut browser, SET_UP_CODE).await;
    assert!(!shows_a_secret(&form));
    assert_eq!(rig.mails().len(), 1);
    assert!(rig.mails()[0].starts_with(EMAIL));
    let code = rig.mailed_codes().pop().expect("a code");
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let refused = rig.answer(&mut browser, SET_UP_CODE, &form, wrong).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        location(&browser.get(SET_UP).await).as_deref(),
        Some(SET_UP_CODE)
    );

    let form = body_text(refused).await;
    let accepted = rig.answer(&mut browser, SET_UP_CODE, &form, &code).await;
    assert_eq!(location(&accepted).as_deref(), Some(SET_UP));
    assert!(!browser.has_cookie(SESSION), "no session before the factor");
    let done = rig.finish_totp(&mut browser).await;
    assert_eq!(location(&done).as_deref(), Some("/ui"));
    assert!(browser.has_cookie(SESSION));
    assert!(rig.holds_a_factor());
}

#[tokio::test]
async fn no_request_skips_the_mailed_code() {
    let rig = rig(Mail::Delivered, &[], true).await;
    let (mut browser, _) = rig.sign_in().await;
    let identity = rig.h.identity();
    let started = identity.enroll_totp(&rig.realm, &rig.user).expect("start");
    let now = rig.h.clock_arc().now().as_unix_secs();
    let code = totp_code(&started.secret_base32, now);

    let page = body_text(browser.get(SET_UP_CODE).await).await;
    let mut fields = hidden_fields(&page, &format!("{SET_UP_CODE}/send"));
    fields.push(("code".to_string(), code));
    let posted = browser.post_form(SET_UP, &fields).await;
    assert_eq!(location(&posted).as_deref(), Some(SET_UP));
    let begun = rig.begin_passkey(&mut browser, SET_UP_CODE).await;
    assert_eq!(begun.status(), StatusCode::CONFLICT);
    let old_page = body_text(browser.get("/ui/mfa-enroll-required").await).await;
    assert!(!shows_a_secret(&old_page));
    assert!(!rig.holds_a_factor());
}

#[tokio::test]
async fn a_first_passkey_waits_for_the_mailed_code() {
    let rig = rig(Mail::Delivered, &["webauthn"], true).await;
    let (mut browser, response) = rig.sign_in().await;
    assert_eq!(location(&response).as_deref(), Some(SET_UP));
    let begun = rig.begin_passkey(&mut browser, SET_UP_CODE).await;
    assert_eq!(begun.status(), StatusCode::CONFLICT);

    let next = rig.confirm_address(&mut browser, SET_UP_CODE).await;
    assert_eq!(next.as_deref(), Some(SET_UP));
    let begun = rig.begin_passkey(&mut browser, SET_UP).await;
    assert_eq!(begun.status(), StatusCode::OK);
    let options: serde_json::Value =
        serde_json::from_str(&body_text(begun).await).expect("options");
    let challenge = URL_SAFE_NO_PAD
        .decode(options["challenge"].as_str().expect("challenge"))
        .expect("base64");
    let (client_data, attestation) =
        TestAuthenticator::new(RP_ID).build_verified_registration_response(&challenge, ORIGIN);
    let page = body_text(browser.get(SET_UP).await).await;
    let token = after(&page, "name=\"csrf\" content=\"", '"').to_string();
    let body = serde_json::json!({
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
        "attestation_object": URL_SAFE_NO_PAD.encode(attestation),
    });
    let headers = [("x-csrf-token", token.as_str())];
    let complete = format!("{SET_UP}/passkey/complete");
    let done = browser.post_json(&complete, &body, &headers).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert!(rig.holds_a_factor());
}

#[tokio::test]
async fn an_app_that_requires_a_factor_asks_for_the_mailed_code_first() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::None);
    assert_eq!(rig.open_app(&mut browser).await.as_deref(), Some(SET_UP));
    assert_eq!(
        location(&browser.get(SET_UP).await).as_deref(),
        Some(SET_UP_CODE)
    );
    let next = rig.confirm_address(&mut browser, SET_UP_CODE).await;
    assert_eq!(next.as_deref(), Some(SET_UP));
    let done = location(&rig.finish_totp(&mut browser).await).expect("the app gets an answer");
    assert!(
        done.starts_with("https://app.example.com/cb?code="),
        "{done}"
    );
}

#[tokio::test]
async fn whoever_proved_more_than_a_password_is_not_asked() {
    for (sign_in, proof) in [
        (SignInMethod::Inbox, MfaProof::None),
        (SignInMethod::Federated, MfaProof::None),
        (SignInMethod::Password, MfaProof::EmailOtp),
    ] {
        let rig = rig(Mail::Delivered, &[], false).await;
        let (mut browser, session) = rig.signed_in(sign_in, proof);
        let account = body_text(browser.get(ACCOUNT_TOTP).await).await;
        assert!(shows_a_secret(&account), "{sign_in:?} {proof:?}");
        let (status, body) = rig.begin_over_api(&session).await;
        assert_eq!(status, StatusCode::OK, "{sign_in:?} {proof:?}: {body}");
        rig.open_app(&mut browser).await;
        let page = body_text(browser.get(SET_UP).await).await;
        assert!(shows_a_secret(&page), "{sign_in:?} {proof:?}");
    }
}

#[tokio::test]
async fn nobody_is_asked_for_a_code_that_cannot_arrive() {
    let made_up = placeholder_address(&IdpId::generate());
    for (address, mail) in [
        (EMAIL, Mail::Off),
        (EMAIL, Mail::Logged),
        (made_up.as_str(), Mail::Delivered),
    ] {
        let rig = rig_for(address, mail, &[], false).await;
        let (mut browser, session) = rig.signed_in(SignInMethod::Password, MfaProof::None);
        let account = body_text(browser.get(ACCOUNT_TOTP).await).await;
        assert!(shows_a_secret(&account), "{address} {mail:?}");
        let (status, body) = rig.begin_over_api(&session).await;
        assert_eq!(status, StatusCode::OK, "{address} {mail:?}: {body}");
        rig.open_app(&mut browser).await;
        let page = body_text(browser.get(SET_UP).await).await;
        assert!(shows_a_secret(&page), "{address} {mail:?}");
    }
}

#[tokio::test]
async fn a_server_that_only_logs_mail_sets_up_the_factor_at_once() {
    let rig = rig(Mail::Logged, &[], true).await;
    let (mut browser, response) = rig.sign_in().await;
    let page = location(&response).expect("a page");
    assert!(shows_a_secret(&body_text(browser.get(&page).await).await));
}

#[tokio::test]
async fn one_mailed_code_is_enough_when_email_codes_are_set_up_too() {
    let rig = rig(Mail::Delivered, &["totp", "email_otp"], true).await;
    let (mut browser, _) = rig.sign_in().await;
    assert_eq!(
        location(&browser.get(SET_UP).await).as_deref(),
        Some(EMAIL_FACTOR)
    );
    let next = rig.confirm_address(&mut browser, EMAIL_FACTOR).await;
    assert_eq!(next.as_deref(), Some(SET_UP));
    let done = rig.finish_totp(&mut browser).await;
    assert_eq!(location(&done).as_deref(), Some("/ui"));
    assert_eq!(rig.mailed_codes().len(), 1);
}

#[tokio::test]
async fn a_code_for_the_address_switches_on_no_email_codes() {
    let rig = rig(Mail::Delivered, &["totp"], true).await;
    rig.require(&[RequiredAction::EnrollMfa, RequiredAction::EnrollEmailOtp]);
    let (mut browser, _) = rig.sign_in().await;
    let form = rig.ask(&mut browser, SET_UP_CODE).await;
    let code = rig.mailed_codes().pop().expect("a mailed code");

    let mut fields = hidden_fields(&form, &format!("{SET_UP_CODE}/verify"));
    fields.push(("code".to_string(), code.clone()));
    let elsewhere = format!("{EMAIL_FACTOR}/verify");
    let refused = browser.post_form(&elsewhere, &fields).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let user = rig.h.identity().get_user(&rig.realm, &rig.user);
    assert!(!user.expect("lookup").expect("user").email_otp_enabled());

    let accepted = rig.answer(&mut browser, SET_UP_CODE, &form, &code).await;
    assert_eq!(location(&accepted).as_deref(), Some(SET_UP));
}

#[tokio::test]
async fn the_verification_link_opened_in_the_same_sign_in_counts() {
    let rig = rig(Mail::Delivered, &[], true).await;
    let (mut browser, confirmed) = rig.verify_address_at_sign_in().await;
    assert_eq!(location(&confirmed).as_deref(), Some(SET_UP));
    let page = body_text(browser.get(SET_UP).await).await;
    assert!(shows_a_secret(&page));
}

#[tokio::test]
async fn the_verification_link_counts_for_the_account_page_too() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let (mut browser, _) = rig.verify_address_at_sign_in().await;
    let page = body_text(browser.get(ACCOUNT_TOTP).await).await;
    assert!(shows_a_secret(&page));
}

#[tokio::test]
async fn an_address_verified_elsewhere_does_not_replace_the_code() {
    let rig = rig(Mail::Delivered, &[], true).await;
    rig.require(&[RequiredAction::VerifyEmail]);
    let (mut browser, _) = rig.sign_in().await;
    let page = "/required-action/VERIFY_EMAIL";
    assert_eq!(browser.get(page).await.status(), StatusCode::OK);
    let mail = rig.next_mail().await;
    let token = after(&mail, "token=", '&');
    rig.h
        .identity()
        .verify_email_token(&rig.realm, token)
        .expect("verified in another browser");
    let next = browser.get(page).await;
    assert_eq!(location(&next).as_deref(), Some(SET_UP));
    assert_eq!(
        location(&browser.get(SET_UP).await).as_deref(),
        Some(SET_UP_CODE)
    );
}

#[tokio::test]
async fn wrong_mailed_codes_lock_the_step() {
    let rig = rig(Mail::Delivered, &[], true).await;
    let (mut browser, _) = rig.sign_in().await;
    let form = rig.ask(&mut browser, SET_UP_CODE).await;
    let code = rig.mailed_codes().pop().expect("a code");
    let mut last = StatusCode::OK;
    for _ in 0..12 {
        let answer = rig.answer(&mut browser, SET_UP_CODE, &form, "12345x").await;
        last = answer.status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let locked = rig.answer(&mut browser, SET_UP_CODE, &form, &code).await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_account_pages_ask_once_in_a_session() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let (mut browser, session) = rig.signed_in(SignInMethod::Password, MfaProof::None);
    let before = rig.h.identity().get_session(&rig.realm, &session);
    let before = before.expect("lookup").expect("session");
    let page = format!("{ACCOUNT_CODE}?next=totp");
    assert_eq!(
        location(&browser.get(ACCOUNT_TOTP).await).as_deref(),
        Some(page.as_str())
    );
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf");
    let headers = [("x-csrf-token", csrf.as_str())];
    let proof = serde_json::json!({ "password": PASSWORD });
    let refused = browser.post_json(REGISTER_PASSKEY, &proof, &headers).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let index = body_text(browser.get("/ui/account").await).await;
    assert!(index.contains(&format!("href=\"{ACCOUNT_CODE}\"")));

    let form = rig.ask_in_account(&mut browser).await;
    let code = rig.mailed_codes().pop().expect("a code");
    let action = format!("{ACCOUNT_CODE}/verify?next=totp");
    let mut fields = hidden_fields(&form, &action);
    fields.push(("code".to_string(), "00000x".to_string()));
    let wrong = browser.post_form(&action, &fields).await;
    assert_eq!(wrong.status(), StatusCode::UNPROCESSABLE_ENTITY);
    fields.pop();
    fields.push(("code".to_string(), code));
    let confirmed = browser.post_form(&action, &fields).await;
    assert_eq!(location(&confirmed).as_deref(), Some(ACCOUNT_TOTP));

    let set_up = body_text(browser.get(ACCOUNT_TOTP).await).await;
    assert!(shows_a_secret(&set_up));
    let begun = browser.post_json(REGISTER_PASSKEY, &proof, &headers).await;
    assert_eq!(begun.status(), StatusCode::OK);
    let after = rig.h.identity().get_session(&rig.realm, &session);
    let after = after.expect("lookup").expect("the same session goes on");
    assert_eq!(after.signed_in_at(), before.signed_in_at());
    assert_eq!(after.created_at(), before.created_at());
    assert_eq!(after.mfa_proof(), MfaProof::EmailOtp);
}

#[tokio::test]
async fn a_new_address_waits_for_a_code_mailed_to_the_old_one() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::None);
    let page = format!("{ACCOUNT_CODE}?next=email");
    let asked = browser.get(ACCOUNT_EMAIL).await;
    assert_eq!(location(&asked).as_deref(), Some(page.as_str()));
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf");
    let change = [
        ("_csrf", csrf.as_str()),
        ("new_email", "new@example.com"),
        ("password", PASSWORD),
    ]
    .map(|(name, value)| (name.to_string(), value.to_string()));
    let refused = browser.post_form(ACCOUNT_EMAIL, &change).await;
    assert_eq!(location(&refused).as_deref(), Some(page.as_str()));
    assert_eq!(rig.mails(), Vec::<String>::new());

    let send = format!("{ACCOUNT_CODE}/send?next=email");
    let form = body_text(browser.get(&page).await).await;
    assert!(form.contains("before its address changes"));
    let form = browser.post_form(&send, &hidden_fields(&form, &send)).await;
    let verify = format!("{ACCOUNT_CODE}/verify?next=email");
    let mut fields = hidden_fields(&body_text(form).await, &verify);
    fields.push(("code".into(), rig.mailed_codes().pop().expect("a code")));
    let confirmed = browser.post_form(&verify, &fields).await;
    assert_eq!(location(&confirmed).as_deref(), Some(ACCOUNT_EMAIL));
    let changed = browser.post_form(ACCOUNT_EMAIL, &change).await;
    assert_eq!(changed.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_passkey_offer_leads_to_the_mailed_code_and_back() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let offers = UpdateRealmRequest {
        config: Some(RealmConfig {
            passkey_prompt: Some(PasskeyPrompt::EveryLogin),
            ..realm_config(&[], false)
        }),
        ..Default::default()
    };
    let updated = rig.h.identity().update_realm(&rig.realm, &offers);
    updated.expect("a realm that offers passkeys");
    let (mut browser, signed_in) = rig.sign_in().await;
    let offer = location(&signed_in).expect("the offer of a passkey");
    assert!(offer.starts_with("/ui/passkey-prompt?"), "{offer}");
    let page = body_text(browser.get(&offer).await).await;
    assert!(page.contains("first sends a code to your email address"));
    let first = after(&page, "data-code-url=\"", '"').to_string();
    let plain = |page: &str| page.replace("&#38;", "&").replace("&amp;", "&");
    let code_page = plain(&first);
    assert!(
        code_page.starts_with(&format!("{ACCOUNT_CODE}?next=passkey&return_to=")),
        "{code_page}"
    );

    let query = code_page.trim_start_matches(ACCOUNT_CODE);
    let page = body_text(browser.get(&code_page).await).await;
    let send = format!("{ACCOUNT_CODE}/send{query}");
    let form = browser
        .post_form(&send, &hidden_fields(&plain(&page), &send))
        .await;
    let verify = format!("{ACCOUNT_CODE}/verify{query}");
    let mut fields = hidden_fields(&plain(&body_text(form).await), &verify);
    fields.push(("code".into(), rig.mailed_codes().pop().expect("a code")));
    let confirmed = browser.post_form(&verify, &fields).await;
    let back = location(&confirmed).expect("back to the offer");
    assert!(back.starts_with("/ui/passkey-prompt?"), "{back}");

    let page = body_text(browser.get(&back).await).await;
    assert!(!page.contains("data-code-url"));
    let ticket = after(&page, "data-ticket=\"", '"').to_string();
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf");
    let headers = [
        ("x-csrf-token", csrf.as_str()),
        ("x-passkey-ticket", ticket.as_str()),
    ];
    let nothing = serde_json::json!({});
    let begun = browser
        .post_json(REGISTER_PASSKEY, &nothing, &headers)
        .await;
    assert_eq!(begun.status(), StatusCode::OK);
}

impl Rig {
    async fn ask_in_account(&self, browser: &mut Browser) -> String {
        let page = body_text(browser.get(&format!("{ACCOUNT_CODE}?next=totp")).await).await;
        let action = format!("{ACCOUNT_CODE}/send?next=totp");
        let fields = hidden_fields(&page, &action);
        let sent = browser.post_form(&action, &fields).await;
        assert_eq!(sent.status(), StatusCode::OK);
        body_text(sent).await
    }
}

#[tokio::test]
async fn a_totp_started_before_the_code_cannot_be_finished_on_the_account_page() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let (mut browser, session) = rig.signed_in(SignInMethod::Password, MfaProof::None);
    let identity = rig.h.identity();
    let started = identity
        .enroll_totp_in_session(&rig.realm, &rig.user, Some(&session))
        .expect("start");
    let now = rig.h.clock_arc().now().as_unix_secs();
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf");
    let fields = [
        ("_csrf", csrf),
        ("password", PASSWORD.to_string()),
        ("code", totp_code(&started.secret_base32, now)),
    ]
    .map(|(name, value)| (name.to_string(), value));
    let posted = browser
        .post_form("/ui/account/totp/activate", &fields)
        .await;
    assert_eq!(location(&posted).as_deref(), Some(ACCOUNT_TOTP));
    assert!(!rig.holds_a_factor());
}

#[tokio::test]
async fn the_passkey_api_waits_for_the_mailed_code_of_the_session() {
    let rig = rig(Mail::Delivered, &[], false).await;
    for unproved in [SignInMethod::Password, SignInMethod::Unknown] {
        let session = rig.session(unproved, MfaProof::None);
        let (status, body) = rig.begin_over_api(&session).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{unproved:?}");
        assert!(body.contains("step_up_required"), "{body}");
        assert!(body.contains("/ui/account/mailed-code"), "{body}");
    }
}

#[tokio::test]
async fn the_token_of_an_app_follows_the_sign_in_of_its_browser() {
    let rig = rig(Mail::Delivered, &[], false).await;
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::None);
    let token = rig.token_of_app(&mut browser).await;
    let (status, body) = rig.begin_with(&token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let next = rig.confirm_address(&mut browser, ACCOUNT_CODE).await;
    assert_eq!(next.as_deref(), Some("/ui/account"));
    let (status, body) = rig.begin_with(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (mut by_mail, _) = rig.signed_in(SignInMethod::Inbox, MfaProof::None);
    let token = rig.token_of_app(&mut by_mail).await;
    let (status, body) = rig.begin_with(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
