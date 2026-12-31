use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{ClientId, Clock, FakeClock, RealmId, SessionId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, ClientExtensionResults, ClientTrustLevel, CreateRealmRequest,
    CreateUserRequest, DeviceAuthorizationRequest, MfaProof, RealmConfig, RegisterClientRequest,
    RegistrationOptions, RequiredAction, SessionContext, SignInMethod, TokenExchangeRequest,
    UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;
use hearth_test_support::webauthn_helper::TestAuthenticator;
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [21u8; 32];
const RP_ID: &str = "example.com";
const ORIGIN: &str = "http://example.com";
const EMAIL: &str = "user@example.com";
const PASSWORD: &str = "combination-horse-staple-1";
const CALLBACK: &str = "https://app.example.com/cb";
const VERIFIER: &str = "Ra7mQ2vW5yT1kJ7pX0cN4bF9hL3sD6gA8eU2iO5qR1t";
const SESSION: &str = "hearth_ui_session";

const ENROL_MFA: &str = "/required-action/enroll-mfa";
const ENROL_EMAIL: &str = "/required-action/ENROLL_EMAIL_OTP";
const TOTP_STEP: &str = "/ui/mfa-challenge";
const EMAIL_STEP: &str = "/ui/mfa-otp-challenge";
const PASSKEY_STEP: &str = "/ui/mfa-passkey-challenge";
const OLD_CODE: &str = "/required-action/enroll-mfa/old-code";
const OLD_PASSKEY: &str = "/required-action/enroll-mfa/old-passkey";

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

struct Rig {
    h: TestHarness,
    app: axum::Router,
    mail: Arc<Mailbox>,
    realm: RealmId,
    realm_name: String,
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

async fn rig(methods: &[&str], mfa_required: bool) -> Rig {
    rig_with_clock(methods, mfa_required, Arc::new(SystemClock)).await
}

async fn rig_with_clock(methods: &[&str], mfa_required: bool, clock: Arc<dyn Clock>) -> Rig {
    let h = TestHarness::in_process_with_clock(clock)
        .await
        .expect("harness");
    let identity = h.identity_arc();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: format!("combo-{}", uuid::Uuid::new_v4().simple()),
            config: Some(realm_config(methods, mfa_required)),
        })
        .expect("create realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: EMAIL.to_string(),
                display_name: "Combination User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();
    identity
        .update_user(
            realm.id(),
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
        Some(email),
        h.clock_arc(),
    ));
    Rig {
        app,
        mail,
        realm: realm.id().clone(),
        realm_name: realm.name().to_string(),
        user,
        h,
    }
}

fn totp_code(secret_base32: &str, steps_ahead: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.trim_end_matches('=').as_bytes())
        .expect("base32 secret");
    let now = u64::try_from(SystemClock.now().as_secs()).expect("clock");
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(now / 30 + steps_ahead).to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let n = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", n % 1_000_000)
}

struct Totp {
    secret: String,
    recovery_codes: Vec<String>,
}

fn page_token(page: &str) -> String {
    let (_, rest) = page
        .split_once("name=\"csrf\" content=\"")
        .unwrap_or_else(|| panic!("no page token: {page}"));
    rest.split('"').next().expect("token").to_string()
}

fn param(url: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(url.split_once('?')?.1.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

impl Rig {
    fn browser(&self) -> Browser {
        let mut browser = Browser::new(self.app.clone());
        browser.set_header("host", RP_ID);
        browser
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

    fn enable_email_codes(&self) {
        self.update_user(&UpdateUserRequest {
            email_otp_enabled: Some(true),
            ..Default::default()
        });
    }

    fn update_user(&self, request: &UpdateUserRequest) {
        self.h
            .identity()
            .update_user(&self.realm, &self.user, request)
            .expect("update user");
    }

    fn set_realm(&self, methods: &[&str], mfa_required: bool) {
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(realm_config(methods, mfa_required)),
                    ..Default::default()
                },
            )
            .expect("update realm");
    }

    fn enrol_totp(&self) -> Totp {
        let identity = self.h.identity();
        let enrolment = identity
            .enroll_totp(&self.realm, &self.user)
            .expect("enrol totp");
        identity
            .verify_totp_enrollment(
                &self.realm,
                &self.user,
                &totp_code(&enrolment.secret_base32, 0),
            )
            .expect("confirm totp");
        Totp {
            secret: enrolment.secret_base32,
            recovery_codes: enrolment.recovery_codes.as_slice().to_vec(),
        }
    }

    fn enrol_passkey(&self, user_verified: bool) -> TestAuthenticator {
        let identity = self.h.identity();
        let challenge = identity
            .start_webauthn_registration(
                &self.realm,
                &self.user,
                &RegistrationOptions {
                    rp_id: RP_ID.to_string(),
                    discoverable: true,
                },
            )
            .expect("start registration");
        let key = TestAuthenticator::new(RP_ID);
        let (client_data, attestation) = if user_verified {
            key.build_verified_registration_response(&challenge, ORIGIN)
        } else {
            key.build_registration_response(&challenge, ORIGIN)
        };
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

    async fn password_step(&self) -> (Browser, Response) {
        let mut browser = self.browser();
        let login = format!("/ui/realms/{}/login", self.realm_name);
        let page = body_text(browser.get(&login).await).await;
        let mut fields = hidden_fields(&page, &login);
        fields.push(("email".to_string(), EMAIL.to_string()));
        fields.push(("password".to_string(), PASSWORD.to_string()));
        let resp = browser.post_form(&login, &fields).await;
        (browser, resp)
    }

    async fn follow_magic_link(&self) -> (Browser, Response) {
        let minted = self
            .h
            .identity()
            .request_magic_link(&self.realm, EMAIL)
            .expect("mint magic link");
        let mut browser = self.browser();
        let redeem = format!("/ui/realms/{}/magic-link", self.realm_name);
        let cookie = format!("hearth_link_token={}; Path=/ui", minted.token());
        browser.accept_set_cookie(&cookie, &redeem);
        browser.accept_set_cookie("hearth_ui_csrf=magic-csrf; Path=/ui", &redeem);
        let binding =
            web::link_token::link_binding(&CookieSecret::from_bytes(COOKIE_SECRET), minted.token());
        let fields = [("link_binding", binding.as_str()), ("_csrf", "magic-csrf")]
            .map(|(k, v)| (k.to_string(), v.to_string()));
        let resp = browser.post_form(&redeem, &fields).await;
        (browser, resp)
    }

    fn signed_in(&self, sign_in: SignInMethod, mfa_proof: MfaProof) -> (Browser, SessionId) {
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
        let issued = web::auth::session_cookies(
            &CookieSecret::from_bytes(COOKIE_SECRET),
            &self.realm,
            session.id(),
            false,
        );
        let mut browser = self.browser();
        browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
        browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
        (browser, session.id().clone())
    }

    fn live(&self, session: &SessionId) -> bool {
        matches!(
            self.h.identity().get_session(&self.realm, session),
            Ok(Some(_))
        )
    }

    fn client(&self, grant: &str, mfa_required: bool) -> ClientId {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "App".to_string(),
                    redirect_uris: vec![CALLBACK.to_string()],
                    grant_types: vec![grant.to_string()],
                    trust_level: ClientTrustLevel::FirstParty,
                    mfa_required: mfa_required.then_some(true),
                    ..Default::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    async fn authorize(&self, browser: &mut Browser, client: &ClientId) -> String {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes());
        let resp = browser
            .get(&format!(
                "/ui/realms/{}/oauth/authorize?response_type=code&client_id={}\
                 &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid&state=s1\
                 &nonce={}&code_challenge={}&code_challenge_method=S256",
                self.realm_name,
                client.as_uuid(),
                uuid::Uuid::new_v4().simple(),
                URL_SAFE_NO_PAD.encode(digest),
            ))
            .await;
        let status = resp.status();
        location(&resp).unwrap_or_else(|| panic!("authorize did not redirect: {status}"))
    }

    fn amr(&self, client: &ClientId, callback: &str) -> Vec<String> {
        let tokens = self
            .h
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client.clone(),
                    code: param(callback, "code")
                        .unwrap_or_else(|| panic!("no code in {callback}")),
                    redirect_uri: CALLBACK.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange");
        let payload = tokens.id_token().split('.').nth(1).expect("payload");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
                .expect("JSON");
        serde_json::from_value(claims["amr"].clone()).expect("amr")
    }

    fn start_device(&self, client: &ClientId) -> String {
        self.h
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
            .user_code
    }

    async fn approve_device(&self, browser: &mut Browser, user_code: &str) -> String {
        let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
        let fields = [
            ("user_code", user_code),
            ("decision", "approve"),
            ("csrf_token", csrf.as_str()),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let resp = browser.post_form("/ui/device", &fields).await;
        location(&resp).unwrap_or_default()
    }

    async fn confirm_address(&self, browser: &mut Browser) {
        let last = || self.mail.0.lock().expect("mailbox").last().cloned();
        let confirmed = browser
            .confirm_mailed_code("/required-action/enroll-mfa/mailed-code", || {
                last().expect("a mail")
            })
            .await;
        assert_eq!(location(&confirmed).as_deref(), Some(ENROL_MFA));
    }

    async fn enrol_totp_in_flow(&self, browser: &mut Browser) -> Response {
        self.enrol_totp_with_code_of(browser, 0).await
    }

    async fn enrol_totp_with_code_of(&self, browser: &mut Browser, steps_ahead: u64) -> Response {
        let page = body_text(browser.get(ENROL_MFA).await).await;
        let marker = "break-all\">";
        let start = page
            .find(marker)
            .unwrap_or_else(|| panic!("no TOTP secret: {page}"))
            + marker.len();
        let secret = page[start..].split('<').next().expect("secret").trim();
        let mut fields = hidden_fields(&page, ENROL_MFA);
        fields.push(("code".to_string(), totp_code(secret, steps_ahead)));
        browser.post_form(ENROL_MFA, &fields).await
    }

    async fn mail_says(&self, needle: &str) {
        let arrived = async {
            while !self
                .mail
                .0
                .lock()
                .expect("mailbox")
                .iter()
                .any(|m| m.contains(needle))
            {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), arrived)
            .await
            .unwrap_or_else(|_| panic!("no mail says {needle:?}"));
    }

    async fn set_up_page_leads_to(&self, browser: &mut Browser) -> Option<String> {
        location(&browser.get(ENROL_MFA).await)
    }

    async fn answer_old_code(&self, browser: &mut Browser, code: &str) -> Response {
        let page = body_text(browser.get(OLD_CODE).await).await;
        let mut fields = hidden_fields(&page, OLD_CODE);
        fields.push(("code".to_string(), code.to_string()));
        browser.post_form(OLD_CODE, &fields).await
    }

    async fn answer_passkey(
        &self,
        browser: &mut Browser,
        step: &str,
        key: &TestAuthenticator,
    ) -> (StatusCode, String) {
        let page = body_text(browser.get(step).await).await;
        let token = page_token(&page);
        let headers = [("x-csrf-token", token.as_str())];
        let begun = browser
            .post_json(&format!("{step}/begin"), &serde_json::json!({}), &headers)
            .await;
        let begun = body_text(begun).await;
        let options: serde_json::Value = serde_json::from_str(&begun).expect("options");
        let challenge = URL_SAFE_NO_PAD
            .decode(options["challenge"].as_str().expect("challenge"))
            .expect("base64");
        let (client_data, auth_data, signature, _) =
            key.build_verified_authentication_response(&challenge, ORIGIN, 1, None);
        let answer = serde_json::json!({
            "credential_id": options["allowCredentials"][0]["id"],
            "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
            "authenticator_data": URL_SAFE_NO_PAD.encode(auth_data),
            "signature": URL_SAFE_NO_PAD.encode(signature),
        });
        let resp = browser
            .post_json(&format!("{step}/complete"), &answer, &headers)
            .await;
        (resp.status(), body_text(resp).await)
    }

    async fn answer_code(&self, browser: &mut Browser, code: &str) -> Response {
        let page = body_text(browser.get(TOTP_STEP).await).await;
        let mut fields = hidden_fields(&page, TOTP_STEP);
        fields.push(("code".to_string(), code.to_string()));
        browser.post_form(TOTP_STEP, &fields).await
    }
}

#[tokio::test]
async fn a_passkey_is_asked_for_before_an_email_code() {
    let rig = rig(&["webauthn", "email_otp"], false).await;
    rig.set_password();
    rig.enable_email_codes();
    let (_, resp) = rig.password_step().await;
    assert_eq!(
        location(&resp).as_deref(),
        Some(EMAIL_STEP),
        "with no passkey the email code is asked for"
    );
    rig.enrol_passkey(true);
    let (_, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(PASSKEY_STEP));
}

#[tokio::test]
async fn a_passkey_tap_and_an_email_code_open_a_session() {
    let rig = rig(&["webauthn", "email_otp"], false).await;
    rig.enable_email_codes();
    rig.enrol_passkey(true);
    let open = |sign_in, mfa_proof| {
        rig.h.identity().create_session(
            &rig.realm,
            &rig.user,
            &SessionContext {
                mfa_proof,
                sign_in,
                ..SessionContext::default()
            },
        )
    };
    assert!(
        open(SignInMethod::Password, MfaProof::EmailOtp).is_err(),
        "a password with an email code still owes the passkey"
    );
    open(SignInMethod::Passkey, MfaProof::EmailOtp).expect("the passkey opened this sign-in");
}

#[tokio::test]
async fn a_magic_link_user_is_never_asked_for_an_email_code() {
    for enabled in [false, true] {
        let rig = rig(&["totp", "email_otp"], false).await;
        if enabled {
            rig.enable_email_codes();
        }
        for attempt in 1..=2 {
            let (browser, resp) = rig.follow_magic_link().await;
            assert!(
                browser.has_cookie(SESSION),
                "email codes on: {enabled}, link {attempt}: got {:?} {}",
                location(&resp),
                resp.status()
            );
        }
    }
}

#[tokio::test]
async fn a_withdrawn_totp_does_not_stand_before_an_allowed_passkey() {
    let rig = rig(&[], false).await;
    rig.set_password();
    rig.enrol_totp();
    rig.enrol_passkey(true);
    let (_, resp) = rig.password_step().await;
    assert_eq!(resp.status(), StatusCode::OK, "TOTP is asked for in place");
    rig.set_realm(&["webauthn"], false);
    let (_, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(PASSKEY_STEP));
}

#[tokio::test]
async fn a_withdrawn_totp_code_opens_only_the_set_up_of_an_allowed_method() {
    for mfa_required in [false, true] {
        for use_recovery_code in [false, true] {
            let rig = rig(&[], false).await;
            rig.set_password();
            let totp = rig.enrol_totp();
            rig.set_realm(&["webauthn"], mfa_required);

            let (mut browser, resp) = rig.password_step().await;
            assert_eq!(location(&resp).as_deref(), Some(TOTP_STEP));
            let refused = rig.answer_code(&mut browser, "000000").await;
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

            let code = if use_recovery_code {
                totp.recovery_codes[0].clone()
            } else {
                totp_code(&totp.secret, 1)
            };
            let resp = rig.answer_code(&mut browser, &code).await;
            assert_eq!(
                location(&resp).as_deref(),
                Some(ENROL_MFA),
                "required {mfa_required}, recovery {use_recovery_code}: {}",
                resp.status()
            );
            assert!(!browser.has_cookie(SESSION), "the old code signs nobody in");
            let page = body_text(browser.get(ENROL_MFA).await).await;
            assert!(page.contains("data-ra-passkey"), "a passkey is offered");
        }
    }
}

#[tokio::test]
async fn a_withdrawn_totp_code_can_lead_to_email_codes() {
    let rig = rig(&[], false).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    rig.set_realm(&["email_otp"], false);
    let (mut browser, _) = rig.password_step().await;
    let resp = rig
        .answer_code(&mut browser, &totp_code(&totp.secret, 1))
        .await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_EMAIL));
}

#[tokio::test]
async fn a_realm_that_offers_only_passkeys_lets_a_user_set_one_up() {
    let rig = rig(&["webauthn"], true).await;
    rig.set_password();
    let (mut browser, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    rig.confirm_address(&mut browser).await;
    let page = browser.get(ENROL_MFA).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(body_text(page).await.contains("data-ra-passkey"));
}

#[tokio::test]
async fn a_pending_email_code_action_ends_where_the_realm_does_not_offer_it() {
    let rig = rig(&["totp"], false).await;
    rig.set_password();
    rig.update_user(&UpdateUserRequest {
        add_required_actions: vec![RequiredAction::EnrollEmailOtp],
        ..Default::default()
    });
    let (mut browser, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_EMAIL));
    browser.get(ENROL_EMAIL).await;
    assert!(browser.has_cookie(SESSION), "the sign-in goes on");
    let user = rig
        .h
        .identity()
        .get_user(&rig.realm, &rig.user)
        .expect("get user")
        .expect("user");
    assert!(user.required_actions().is_empty(), "the action is cleared");
}

#[tokio::test]
async fn a_withdrawn_passkey_does_not_count_as_a_second_factor() {
    for (client_requires, realm_requires) in [(true, false), (false, true)] {
        let rig = rig(&[], false).await;
        rig.enrol_passkey(true);
        rig.set_realm(&["totp"], false);
        let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::None);
        rig.set_realm(&["totp"], realm_requires);
        let client = rig.client("authorization_code", client_requires);
        assert_eq!(rig.authorize(&mut browser, &client).await, ENROL_MFA);
        assert_eq!(
            rig.set_up_page_leads_to(&mut browser).await.as_deref(),
            Some(OLD_PASSKEY),
            "the withdrawn passkey is asked for before set-up"
        );
    }
}

#[tokio::test]
async fn a_withdrawn_passkey_opens_the_set_up_of_an_allowed_method_once() {
    let rig = rig(&[], false).await;
    rig.set_password();
    let key = rig.enrol_passkey(true);
    rig.set_realm(&["totp"], true);

    let (mut browser, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    assert_eq!(
        rig.set_up_page_leads_to(&mut browser).await.as_deref(),
        Some(OLD_PASSKEY)
    );
    let page = body_text(browser.get(OLD_PASSKEY).await).await;
    assert!(page.contains("one last time"), "{page}");
    assert!(page.contains("your administrator can reset"), "{page}");

    let stranger = TestAuthenticator::new(RP_ID);
    let (status, text) = rig
        .answer_passkey(&mut browser, OLD_PASSKEY, &stranger)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{text}");
    assert_eq!(
        rig.set_up_page_leads_to(&mut browser).await.as_deref(),
        Some(OLD_PASSKEY)
    );

    let (status, text) = rig.answer_passkey(&mut browser, OLD_PASSKEY, &key).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains(ENROL_MFA), "{text}");
    assert!(!browser.has_cookie(SESSION), "the passkey signs nobody in");
    let resp = rig.enrol_totp_in_flow(&mut browser).await;
    assert_eq!(location(&resp).as_deref(), Some("/ui"));
    assert!(browser.has_cookie(SESSION));

    let (_, resp) = rig.password_step().await;
    assert_eq!(resp.status(), StatusCode::OK, "the new code is asked for");
}

#[tokio::test]
async fn an_mfa_app_asks_for_a_withdrawn_totp_before_set_up() {
    for from_inbox in [true, false] {
        let rig = rig(&[], false).await;
        rig.enable_email_codes();
        let totp = rig.enrol_totp();
        rig.set_realm(&["webauthn", "email_otp"], false);
        let mut browser = if from_inbox {
            rig.follow_magic_link().await.0
        } else {
            rig.signed_in(SignInMethod::Password, MfaProof::EmailOtp).0
        };
        assert!(browser.has_cookie(SESSION));
        let client = rig.client("authorization_code", true);
        assert_eq!(rig.authorize(&mut browser, &client).await, ENROL_MFA);
        assert_eq!(
            rig.set_up_page_leads_to(&mut browser).await.as_deref(),
            Some(OLD_CODE)
        );
        let token = page_token(&body_text(browser.get(OLD_CODE).await).await);
        let begun = browser
            .post_json(
                &format!("{ENROL_MFA}/passkey/begin"),
                &serde_json::json!({}),
                &[("x-csrf-token", token.as_str())],
            )
            .await;
        assert_eq!(begun.status(), StatusCode::CONFLICT, "no set-up yet");
        let refused = rig.answer_old_code(&mut browser, "000000").await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let code = if from_inbox {
            totp_code(&totp.secret, 1)
        } else {
            totp.recovery_codes[0].clone()
        };
        let resp = rig.answer_old_code(&mut browser, &code).await;
        assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
        let page = body_text(browser.get(ENROL_MFA).await).await;
        assert!(page.contains("data-ra-passkey"), "a passkey is offered");
    }
}

#[tokio::test]
async fn approving_a_device_asks_for_a_withdrawn_factor_before_set_up() {
    let rig = rig(&[], false).await;
    rig.enrol_totp();
    rig.enable_email_codes();
    rig.set_realm(&["webauthn", "email_otp"], false);
    let client = rig.client("urn:ietf:params:oauth:grant-type:device_code", true);
    let user_code = rig.start_device(&client);
    let (mut browser, _) = rig.signed_in(SignInMethod::Inbox, MfaProof::None);
    assert_eq!(
        rig.approve_device(&mut browser, &user_code).await,
        ENROL_MFA
    );
    assert_eq!(
        rig.set_up_page_leads_to(&mut browser).await.as_deref(),
        Some(OLD_CODE)
    );
}

#[tokio::test]
async fn an_administrator_asking_for_set_up_does_not_skip_a_withdrawn_factor() {
    let rig = rig(&[], false).await;
    rig.set_password();
    rig.enrol_passkey(true);
    rig.set_realm(&["totp"], false);
    rig.update_user(&UpdateUserRequest {
        add_required_actions: vec![RequiredAction::EnrollMfa],
        ..Default::default()
    });
    let (mut browser, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    assert_eq!(
        rig.set_up_page_leads_to(&mut browser).await.as_deref(),
        Some(OLD_PASSKEY)
    );
    let page = body_text(browser.get(OLD_PASSKEY).await).await;
    let token = page_token(&page);
    let fields = [("code", "123456"), ("_csrf", token.as_str())]
        .map(|(k, v)| (k.to_string(), v.to_string()));
    let resp = browser.post_form(ENROL_MFA, &fields).await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
}

#[tokio::test]
async fn a_passkey_made_mandatory_during_the_code_step_is_asked_for_next() {
    let rig = rig(&[], false).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let key = rig.enrol_passkey(true);
    let (mut browser, _) = rig.password_step().await;
    rig.h
        .identity()
        .update_realm(
            &rig.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    webauthn_required: Some(true),
                    ..realm_config(&[], true)
                }),
                ..Default::default()
            },
        )
        .expect("update realm");
    let resp = rig
        .answer_code(&mut browser, &totp_code(&totp.secret, 1))
        .await;
    assert_eq!(location(&resp).as_deref(), Some(PASSKEY_STEP));
    let (status, text) = rig.answer_passkey(&mut browser, PASSKEY_STEP, &key).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(browser.has_cookie(SESSION));
}

#[tokio::test]
async fn an_app_that_requires_mfa_offers_set_up_to_a_user_who_has_none() {
    for (sign_in, proof) in [
        (SignInMethod::Password, MfaProof::None),
        (SignInMethod::Password, MfaProof::EmailOtp),
        (SignInMethod::Inbox, MfaProof::None),
        (SignInMethod::Passkey, MfaProof::PasskeyPossession),
    ] {
        let rig = rig(&[], false).await;
        if proof == MfaProof::EmailOtp {
            rig.enable_email_codes();
        }
        if sign_in == SignInMethod::Passkey {
            rig.enrol_passkey(false);
        }
        let (mut browser, session) = rig.signed_in(sign_in, proof);
        let client = rig.client("authorization_code", true);
        let to = rig.authorize(&mut browser, &client).await;
        assert_eq!(to, ENROL_MFA, "{sign_in:?} {proof:?}");
        assert!(rig.live(&session), "{sign_in:?} {proof:?}: still signed in");
        if sign_in == SignInMethod::Password && proof == MfaProof::None {
            rig.confirm_address(&mut browser).await;
        }

        let resp = rig.enrol_totp_in_flow(&mut browser).await;
        let callback = location(&resp).expect("the flow goes on");
        let amr = rig.amr(&client, &callback);
        assert!(
            ["otp", "mfa"].iter().all(|v| amr.iter().any(|a| a == v)),
            "{sign_in:?} {proof:?}: the new factor is in amr: {amr:?}"
        );
        assert!(!rig.live(&session), "the old session is replaced");
        rig.mail_says("An authenticator app was added").await;
        let again = rig.authorize(&mut browser, &client).await;
        assert!(
            param(&again, "code").is_some(),
            "{sign_in:?} {proof:?}: the new session keeps the proof: {again}"
        );
    }
}

#[tokio::test]
async fn a_tap_only_passkey_user_with_a_password_signs_in_again() {
    let rig = rig(&[], false).await;
    rig.set_password();
    rig.enrol_passkey(false);
    let (mut browser, _) = rig.signed_in(SignInMethod::Passkey, MfaProof::PasskeyPossession);
    let client = rig.client("authorization_code", true);
    let to = rig.authorize(&mut browser, &client).await;
    assert_eq!(param(&to, "error").as_deref(), Some("login_required"));
    let (_, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(PASSKEY_STEP));
}

#[tokio::test]
async fn approving_a_device_for_an_mfa_app_offers_set_up() {
    for proof in [MfaProof::None, MfaProof::EmailOtp] {
        let rig = rig(&[], false).await;
        if proof == MfaProof::EmailOtp {
            rig.enable_email_codes();
        }
        let client = rig.client("urn:ietf:params:oauth:grant-type:device_code", true);
        let user_code = rig.start_device(&client);
        let (mut browser, _) = rig.signed_in(SignInMethod::Password, proof);
        let to = rig.approve_device(&mut browser, &user_code).await;
        assert_eq!(to, ENROL_MFA, "{proof:?}");
        if proof == MfaProof::None {
            rig.confirm_address(&mut browser).await;
        }
        let resp = rig.enrol_totp_in_flow(&mut browser).await;
        assert_eq!(location(&resp).as_deref(), Some("/ui/device"), "{proof:?}");
        let to = rig.approve_device(&mut browser, &user_code).await;
        assert_eq!(to, "/ui/device?flash=approved", "{proof:?}");
    }
}

#[tokio::test]
async fn email_codes_still_work_when_they_are_all_the_user_has() {
    let rig = rig(&["totp", "email_otp"], false).await;
    rig.set_password();
    rig.enable_email_codes();
    let (mut browser, _) = rig.password_step().await;
    let page = body_text(browser.get(EMAIL_STEP).await).await;
    let mut fields = hidden_fields(&page, EMAIL_STEP);
    let mail = rig.mail.0.lock().expect("mailbox").pop().expect("an email");
    let (_, rest) = mail.rsplit_once(": ").expect("code in the mail");
    fields.push(("code".to_string(), rest.trim().chars().take(6).collect()));
    browser.post_form(EMAIL_STEP, &fields).await;
    assert!(browser.has_cookie(SESSION));
}

async fn signs_in_with_a_code_of_age(lifetime: Option<u64>, resend: bool, age: i64) -> bool {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let rig = rig_with_clock(&["totp", "email_otp"], false, Arc::clone(&clock) as _).await;
    let config = RealmConfig {
        email_otp_expiry_seconds: lifetime,
        ..realm_config(&["totp", "email_otp"], false)
    };
    rig.h
        .identity()
        .update_realm(
            &rig.realm,
            &UpdateRealmRequest {
                config: Some(config),
                ..Default::default()
            },
        )
        .expect("update realm");
    rig.set_password();
    rig.enable_email_codes();
    let (mut browser, _) = rig.password_step().await;
    let mut page = body_text(browser.get(EMAIL_STEP).await).await;
    if resend {
        clock.advance(240 * 1_000_000);
        page = body_text(browser.get(&format!("{EMAIL_STEP}?resend=1")).await).await;
    }
    let mut fields = hidden_fields(&page, EMAIL_STEP);
    let mail = rig.mail.0.lock().expect("mailbox").pop().expect("an email");
    let (_, rest) = mail.rsplit_once(": ").expect("code in the mail");
    fields.push(("code".to_string(), rest.trim().chars().take(6).collect()));
    clock.advance(age * 1_000_000);
    browser.post_form(EMAIL_STEP, &fields).await;
    browser.has_cookie(SESSION)
}

#[tokio::test]
async fn a_mailed_code_works_for_as_long_as_the_mail_says() {
    for (lifetime, resend, age, works) in [
        (None, false, 590, true),
        (None, false, 610, false),
        (None, true, 590, true),
        (Some(1_800), false, 1_790, true),
        (Some(60), false, 70, false),
    ] {
        assert_eq!(
            signs_in_with_a_code_of_age(lifetime, resend, age).await,
            works,
            "lifetime {lifetime:?}, sent again: {resend}, typed after {age} s"
        );
    }
}

#[tokio::test]
async fn a_withdrawn_totp_with_nothing_to_replace_it_gets_an_explanation() {
    let rig = rig(&[], false).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    rig.set_realm(&["email_otp"], true);
    let (mut browser, resp) = rig.password_step().await;
    assert_eq!(location(&resp).as_deref(), Some(TOTP_STEP));
    let page = browser.get(TOTP_STEP).await;
    assert_eq!(page.status(), StatusCode::CONFLICT);
    assert!(body_text(page).await.contains("Ask your administrator"));
    let csrf = browser.cookie("hearth_ui_csrf").unwrap_or_default();
    let fields =
        [("code", totp_code(&totp.secret, 1)), ("_csrf", csrf)].map(|(k, v)| (k.to_string(), v));
    browser.post_form(TOTP_STEP, &fields).await;
    assert!(!browser.has_cookie(SESSION));
}

#[tokio::test]
async fn setting_up_totp_at_sign_in_mails_the_user() {
    const ACTIVATE: &str = "/ui/mfa-enroll-required/activate";
    let rig = rig(&["totp"], true).await;
    let (mut browser, resp) = rig.follow_magic_link().await;
    let page = location(&resp).expect("the set-up page");
    assert_eq!(page, "/ui/mfa-enroll-required");
    let html = body_text(browser.get(&page).await).await;
    let marker = "break-all\">";
    let start = html.find(marker).expect("TOTP secret") + marker.len();
    let secret = html[start..].split('<').next().expect("secret").trim();
    let mut fields = hidden_fields(&html, ACTIVATE);
    fields.push(("code".to_string(), totp_code(secret, 0)));
    browser.post_form(ACTIVATE, &fields).await;
    assert!(browser.has_cookie(SESSION));
    rig.mail_says("An authenticator app was added").await;
}

#[tokio::test]
async fn the_set_up_form_does_not_take_a_code_before_the_old_factor_was_proved() {
    let rig = rig(&["webauthn"], true).await;
    rig.set_password();
    let key = rig.enrol_passkey(true);
    rig.set_realm(&["totp"], true);
    let (mut browser, _) = rig.password_step().await;
    let page = body_text(browser.get(OLD_PASSKEY).await).await;
    let csrf = page_token(&page);
    let set_up = rig
        .h
        .identity()
        .enroll_totp(&rig.realm, &rig.user)
        .expect("a set-up that somebody started");
    let code = totp_code(&set_up.secret_base32, 0);
    let fields = [("_csrf", csrf), ("code", code)].map(|(k, v)| (k.to_string(), v));
    let resp = browser.post_form(ENROL_MFA, &fields).await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    let on = rig.h.identity().mfa_enabled(&rig.realm, &rig.user);
    assert!(!on.expect("mfa state"), "the old passkey comes first");
    let (status, text) = rig.answer_passkey(&mut browser, OLD_PASSKEY, &key).await;
    assert_eq!(status, StatusCode::OK, "{text}");
}

async fn remove_totp(browser: &mut Browser, code: String) -> Response {
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
    let fields = [
        ("_csrf".to_string(), csrf),
        ("current_totp_code".to_string(), code),
    ];
    browser.post_form("/ui/account/totp/disable", &fields).await
}

#[tokio::test]
async fn a_totp_that_the_realm_withdrew_can_be_removed() {
    let rig = rig(&["totp"], false).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    rig.set_realm(&["webauthn"], false);
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    let has_totp = || {
        rig.h
            .identity()
            .mfa_enabled(&rig.realm, &rig.user)
            .expect("mfa state")
    };

    remove_totp(&mut browser, "000000".to_string()).await;
    assert!(has_totp(), "a wrong code must not remove it");
    let resp = remove_totp(&mut browser, totp_code(&totp.secret, 1)).await;
    let sign_in = location(&resp).expect("the sign-in page");
    let page = body_text(browser.get(&sign_in).await).await;
    assert!(page.contains("The authenticator app is removed."), "{page}");
    let account = browser.get("/ui/account").await;
    assert_eq!(account.status(), StatusCode::SEE_OTHER, "still signed in");
    assert!(!has_totp());
}

#[tokio::test]
async fn removing_totp_or_a_passkey_mails_the_user() {
    let rig = rig(&["totp", "webauthn"], false).await;
    rig.set_password();
    rig.enrol_passkey(true);
    let (mut browser, _) = rig.signed_in(SignInMethod::Passkey, MfaProof::ProvedWebAuthn);
    let key = rig
        .h
        .identity()
        .list_webauthn_credentials(&rig.realm, &rig.user)
        .expect("passkeys")
        .remove(0);
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
    let uri = format!("/ui/account/passkeys/{}/delete", key.credential_id_b64url());
    browser
        .post_form(&uri, &[("_csrf".to_string(), csrf)])
        .await;
    rig.mail_says("A passkey was removed from").await;

    let totp = rig.enrol_totp();
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    remove_totp(&mut browser, totp_code(&totp.secret, 1)).await;
    rig.mail_says("An authenticator app was removed from").await;
}

fn takes_app_code(rig: &Rig, code: &str) -> bool {
    let identity = rig.h.identity();
    identity.verify_totp(&rig.realm, &rig.user, code).is_ok()
}

fn takes_recovery_code(rig: &Rig, code: &str) -> bool {
    let identity = rig.h.identity();
    identity
        .verify_recovery_code(&rig.realm, &rig.user, code)
        .is_ok()
}

#[tokio::test]
async fn a_recovery_code_replaces_a_lost_required_totp() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, here) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    let (_, elsewhere) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);

    let resp = remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    assert!(!rig.live(&here), "this browser can only do the set-up");
    rig.mail_says("A recovery code was used to start replacing the authenticator app of")
        .await;
    let proofs = rig
        .h
        .audit()
        .query(&hearth::audit::AuditQuery::for_realm(rig.realm.clone()))
        .expect("audit")
        .iter()
        .filter_map(|e| e.metadata.as_ref())
        .filter(|m| format!("{m:?}").contains("recovery_code"))
        .count();
    assert_eq!(proofs, 1, "the audit event names the recovery code");

    let done = rig.enrol_totp_with_code_of(&mut browser, 1).await;
    assert_eq!(location(&done).as_deref(), Some("/ui/account"));
    rig.mail_says("The authenticator app was replaced for")
        .await;
    assert_eq!(
        browser.get("/ui/account").await.status(),
        StatusCode::OK,
        "the browser that did the set-up is signed in"
    );
    assert!(!rig.live(&elsewhere), "every older session is over");
    assert!(!takes_recovery_code(&rig, &totp.recovery_codes[1]));
}

#[tokio::test]
async fn leaving_the_replacement_half_way_changes_nothing() {
    for by_recovery_code in [true, false] {
        let rig = rig(&["totp"], true).await;
        rig.set_password();
        let totp = rig.enrol_totp();
        let client = rig.client("authorization_code", false);
        let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
        let (_, elsewhere) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
        let code = if by_recovery_code {
            totp.recovery_codes[0].clone()
        } else {
            totp_code(&totp.secret, 1)
        };
        let resp = remove_totp(&mut browser, code).await;
        assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
        let new = rig
            .h
            .identity()
            .pending_totp_replacement(&rig.realm, &rig.user)
            .expect("read")
            .expect("a replacement waits");
        rig.h
            .identity()
            .verify_totp_enrollment(&rig.realm, &rig.user, &totp_code(&new.secret_base32, 0))
            .expect_err("only the flow that proved the old factor confirms it");

        let account = browser.get("/ui/account").await;
        let to = location(&account).unwrap_or_default();
        assert!(to.contains("/login"), "{} {to}", account.status());
        let app = rig.authorize(&mut browser, &client).await;
        assert!(!app.contains("code="), "{app}");

        assert!(rig.live(&elsewhere), "other sessions go on");
        let (mut again, resp) = rig.password_step().await;
        assert!(again.cookie(SESSION).is_none(), "the password alone");
        let asked = body_text(resp).await;
        assert!(asked.contains("/ui/mfa-challenge"), "{asked}");
        let forced = again.get("/ui/mfa-enroll-required").await;
        let page = body_text(forced).await;
        assert!(!page.contains("break-all"), "the password alone: {page}");
        if by_recovery_code {
            assert!(takes_app_code(&rig, &totp_code(&totp.secret, 1)));
        }
        assert!(takes_recovery_code(&rig, &totp.recovery_codes[1]));
    }
}

#[tokio::test]
async fn a_second_replacement_ends_the_first_one() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let new_secret = || {
        rig.h
            .identity()
            .pending_totp_replacement(&rig.realm, &rig.user)
            .expect("read")
            .expect("a replacement waits")
            .secret_base32
    };
    let (mut first, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    let (mut second, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    remove_totp(&mut first, totp.recovery_codes[0].clone()).await;
    let page = body_text(first.get(ENROL_MFA).await).await;
    let mut fields = hidden_fields(&page, ENROL_MFA);
    fields.push(("code".to_string(), totp_code(&new_secret(), 0)));
    remove_totp(&mut second, totp.recovery_codes[1].clone()).await;

    let late = first.post_form(ENROL_MFA, &fields).await;
    assert_ne!(location(&late).as_deref(), Some("/ui/account"));
    assert_ne!(first.get("/ui/account").await.status(), StatusCode::OK);
    assert!(
        takes_recovery_code(&rig, &totp.recovery_codes[2]),
        "the old app still stands"
    );

    let done = rig.enrol_totp_with_code_of(&mut second, 1).await;
    assert_eq!(location(&done).as_deref(), Some("/ui/account"));
    let again = first.post_form(ENROL_MFA, &fields).await;
    assert_ne!(location(&again).as_deref(), Some("/ui/account"));
    assert_ne!(first.get("/ui/account").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_waiting_replacement_does_not_hide_the_passkey_set_up() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    rig.set_realm(&["webauthn"], true);

    let (mut browser, _) = rig.password_step().await;
    let resp = rig.answer_code(&mut browser, &totp.recovery_codes[1]).await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    let page = body_text(browser.get(ENROL_MFA).await).await;
    assert!(page.contains("data-ra-passkey"), "{page}");
    assert!(!page.contains("break-all"), "no app is offered: {page}");
}

#[tokio::test]
async fn a_replacement_goes_on_in_its_browser_when_the_realm_offers_apps_again() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    let before = body_text(browser.get(ENROL_MFA).await).await;
    rig.set_realm(&["webauthn"], true);
    let withdrawn = body_text(browser.get(ENROL_MFA).await).await;
    assert!(!withdrawn.contains("break-all"), "{withdrawn}");

    rig.set_realm(&["totp"], true);
    let again = body_text(browser.get(ENROL_MFA).await).await;
    let secret = |page: &str| {
        let at = page.find("break-all\">").expect("secret");
        page[at..].split('<').next().map(str::to_string)
    };
    assert_eq!(secret(&before), secret(&again));
    let done = rig.enrol_totp_with_code_of(&mut browser, 1).await;
    assert_eq!(location(&done).as_deref(), Some("/ui/account"));
    assert!(!takes_recovery_code(&rig, &totp.recovery_codes[1]));
}

#[tokio::test]
async fn only_the_flow_that_started_a_replacement_shows_the_new_app() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    let own = body_text(browser.get(ENROL_MFA).await).await;
    assert!(own.contains("break-all"), "control: {own}");
    rig.update_user(&UpdateUserRequest {
        add_required_actions: vec![RequiredAction::EnrollMfa],
        ..Default::default()
    });

    let (mut other, _) = rig.password_step().await;
    let resp = rig.answer_code(&mut other, &totp.recovery_codes[1]).await;
    assert_eq!(location(&resp).as_deref(), Some(ENROL_MFA));
    let page = body_text(other.get(ENROL_MFA).await).await;
    assert!(!page.contains("break-all"), "{page}");
}

#[tokio::test]
async fn a_wrong_code_at_the_replacement_keeps_the_page_and_the_old_app() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    let page = body_text(browser.get(ENROL_MFA).await).await;
    let mut fields = hidden_fields(&page, ENROL_MFA);
    fields.push(("code".to_string(), totp_code(&totp.secret, 0)));

    let refused = browser.post_form(ENROL_MFA, &fields).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let text = body_text(refused).await;
    assert!(text.contains("Wait for the next code"), "{text}");
    let secret = |page: &str| {
        let at = page.find("break-all\">").expect("secret");
        page[at..].split('<').next().map(str::to_string)
    };
    assert_eq!(secret(&page), secret(&text), "the same set-up goes on");
    assert!(takes_app_code(&rig, &totp_code(&totp.secret, 1)));
}

#[tokio::test]
async fn a_required_totp_stays_where_only_another_factor_can_follow() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    rig.set_realm(&["webauthn"], true);
    let (mut browser, session) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);

    let resp = remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    let text = body_text(resp).await;
    assert!(text.contains("Add another second factor first"), "{text}");
    assert!(rig.live(&session));
    rig.set_realm(&["totp"], true);
    assert!(
        takes_recovery_code(&rig, &totp.recovery_codes[0]),
        "the refusal uses no code up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_recovery_code_used_twice_at_the_same_moment_works_once() {
    let rig = rig(&["totp"], true).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    for code in &totp.recovery_codes {
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let mut tries = Vec::new();
        for _ in 0..2 {
            let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
            let (code, start) = (code.clone(), Arc::clone(&start));
            tries.push(tokio::spawn(async move {
                start.wait().await;
                location(&remove_totp(&mut browser, code).await)
            }));
        }
        let mut accepted = 0;
        for attempt in tries {
            if attempt.await.expect("request").as_deref() == Some(ENROL_MFA) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 1, "exactly one use of a code succeeds");
    }
}

#[tokio::test]
async fn a_recovery_code_removes_a_totp_that_is_not_required() {
    let rig = rig(&["totp"], false).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, here) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    let (_, elsewhere) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);

    let resp = remove_totp(&mut browser, totp.recovery_codes[0].clone()).await;
    let sign_in = location(&resp).expect("the sign-in page");
    assert!(sign_in.ends_with("?notice=totp_removed"), "{sign_in}");
    let on = rig.h.identity().mfa_enabled(&rig.realm, &rig.user);
    assert!(!on.expect("mfa state"));
    assert!(!rig.live(&here) && !rig.live(&elsewhere));
    rig.mail_says("A recovery code was used to remove an authenticator app from")
        .await;
}

#[tokio::test]
async fn a_recovery_code_gives_new_codes_that_replace_all_old_ones() {
    let rig = rig(&["totp"], false).await;
    rig.set_password();
    let totp = rig.enrol_totp();
    let (mut browser, _) = rig.signed_in(SignInMethod::Password, MfaProof::Proved);
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
    let fields = [
        ("_csrf".to_string(), csrf),
        (
            "current_totp_code".to_string(),
            totp.recovery_codes[0].clone(),
        ),
    ];
    let resp = browser
        .post_form("/ui/account/totp/regenerate-codes", &fields)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    rig.mail_says("A recovery code was used to make new recovery codes for")
        .await;
    for old in &totp.recovery_codes[..2] {
        rig.h
            .identity()
            .verify_recovery_code(&rig.realm, &rig.user, old)
            .expect_err("an old code is refused");
    }
}

fn console_admin(rig: &Rig) -> Browser {
    let system = RealmId::new(uuid::Uuid::nil());
    let (identity, rbac) = (rig.h.identity(), rig.h.rbac_arc());
    rbac.seed_realm(&system).expect("seed the system realm");
    let admin = identity
        .create_admin_user(&CreateUserRequest {
            email: "root@example.com".to_string(),
            display_name: "Root".to_string(),
            ..Default::default()
        })
        .expect("admin");
    identity
        .update_user(
            &system,
            admin.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let role = rbac
        .get_role_by_name(&system, "realm.admin")
        .expect("role lookup")
        .expect("seeded role");
    rbac.assign_role(
        &system,
        &AssignRoleRequest {
            subject: Subject::User(admin.id().clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign");
    let context = SessionContext {
        mfa_proof: MfaProof::Proved,
        ..SessionContext::default()
    };
    let session = identity
        .create_session(&system, admin.id(), &context)
        .expect("session");
    let secret = CookieSecret::from_bytes(COOKIE_SECRET);
    let issued = web::auth::session_cookies(&secret, &system, session.id(), false);
    let mut browser = rig.browser();
    browser.accept_set_cookie(&issued.session_cookie, "/ui/login");
    browser.accept_set_cookie(&issued.csrf_cookie, "/ui/login");
    browser
}

#[tokio::test]
async fn a_factor_removed_in_the_console_mails_the_user() {
    let rig = rig(&["totp", "webauthn"], false).await;
    rig.enrol_passkey(true);
    rig.enrol_totp();
    let mut admin = console_admin(&rig);
    let csrf = admin.cookie("hearth_ui_csrf").expect("csrf cookie");
    let csrf = [("_csrf".to_string(), csrf)];
    let user = format!(
        "/ui/admin/realms/{}/users/{}",
        rig.realm_name,
        rig.user.as_uuid()
    );
    let key = rig
        .h
        .identity()
        .list_webauthn_credentials(&rig.realm, &rig.user)
        .expect("passkeys")
        .remove(0);

    let uri = format!("{user}/webauthn/{}/revoke", key.credential_id_b64url());
    admin.post_form(&uri, &csrf).await;
    rig.mail_says("A passkey was removed from").await;
    admin.post_form(&format!("{user}/disable-mfa"), &csrf).await;
    rig.mail_says("An authenticator app was removed from").await;
}

#[tokio::test]
async fn an_administrator_turns_email_codes_off_for_one_user() {
    let rig = rig(&["totp", "email_otp"], false).await;
    rig.set_password();
    let user = format!(
        "/ui/admin/realms/{}/users/{}",
        rig.realm_name,
        rig.user.as_uuid()
    );
    let turn_off = format!("{user}/turn-off-email-codes");
    let mut admin = console_admin(&rig);
    let csrf = admin.cookie("hearth_ui_csrf").expect("csrf cookie");
    let csrf = [("_csrf".to_string(), csrf)];

    let (mut waiting, asked) = rig.password_step().await;
    assert_eq!(location(&asked).as_deref(), Some(ENROL_EMAIL), "before");
    for set_up in [false, true] {
        if set_up {
            let request = Request::builder()
                .method("PATCH")
                .uri(format!("{user}/required-actions"))
                .header(header::COOKIE, admin.cookie_header(&user).expect("cookies"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-csrf-token", &csrf[0].1)
                .body(Body::from(r#"{"add":["ENROLL_EMAIL_OTP"],"remove":[]}"#));
            let assigned = rig.app.clone().oneshot(request.expect("request")).await;
            assert_eq!(assigned.expect("response").status(), StatusCode::OK);
            let (mut browser, asked) = rig.password_step().await;
            assert_eq!(location(&asked).as_deref(), Some(ENROL_EMAIL), "assigned");
            let last = || rig.mail.0.lock().expect("mailbox").last().cloned();
            browser
                .confirm_mailed_code(ENROL_EMAIL, || last().expect("a mail"))
                .await;
            assert!(browser.has_cookie(SESSION), "set up again");
        }
        let page = body_text(admin.get(&user).await).await;
        assert!(page.contains(&turn_off), "set up: {set_up}");
        admin.post_form(&turn_off, &csrf).await;
        let page = body_text(admin.get(&user).await).await;
        assert!(!page.contains(&turn_off), "set up: {set_up}");
        assert!(page.contains("turned off by an administrator"));
        let (browser, _) = rig.password_step().await;
        assert!(browser.has_cookie(SESSION), "set up: {set_up}");
    }
    waiting.get(ENROL_EMAIL).await;
    assert!(waiting.has_cookie(SESSION), "a sign-in that waited goes on");
    rig.mail_says("E-mail codes were turned off for").await;

    let events = rig
        .h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::MfaDisabled),
            ..AuditQuery::for_realm(rig.realm.clone())
        })
        .expect("events");
    assert_eq!(events.len(), 2);
    for event in events {
        assert_ne!(event.actor, rig.user.as_uuid().to_string());
        assert_eq!(event.resource_id, rig.user.as_uuid().to_string());
        let metadata = event.metadata.expect("metadata").to_string();
        assert!(metadata.contains("email_code"), "{metadata}");
    }

    rig.update_user(&UpdateUserRequest {
        add_required_actions: vec![RequiredAction::EnrollEmailOtp],
        ..Default::default()
    });
    rig.enable_email_codes();
    let (mut browser, _) = rig.password_step().await;
    browser.get(ENROL_EMAIL).await;
    assert!(
        browser.has_cookie(SESSION),
        "only an administrator turns them on"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_email_codes_at_the_same_moment_are_judged_five_times() {
    let rig = rig(&["email_otp"], false).await;
    rig.set_password();
    rig.enable_email_codes();
    let (mut browser, _) = rig.password_step().await;
    let page = body_text(browser.get(EMAIL_STEP).await).await;
    let mut fields = hidden_fields(&page, EMAIL_STEP);
    fields.push(("code".to_string(), "000000".to_string()));

    let start = Arc::new(tokio::sync::Barrier::new(30));
    let mut tries = Vec::new();
    for _ in 0..30 {
        let (mut browser, fields) = (browser.clone(), fields.clone());
        let start = Arc::clone(&start);
        tries.push(tokio::spawn(async move {
            start.wait().await;
            browser.post_form(EMAIL_STEP, &fields).await.status()
        }));
    }
    let mut judged = 0;
    for attempt in tries {
        if attempt.await.expect("request") != StatusCode::TOO_MANY_REQUESTS {
            judged += 1;
        }
    }
    assert!(judged <= 5, "{judged} guesses were judged");
}
