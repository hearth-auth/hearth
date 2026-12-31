use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{Clock, IdpId, RealmId, SystemClock, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::federation::saml::{
    build_response_xml, sign_element, ResponseBuilder, SamlNameIdFormat, SamlStateBag,
};
use hearth::identity::federation::{
    compute_federation_state_mac, FederationSecret, IdpConfig, IdpKind,
};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::{
    AttributeDefinition, AttributeDefinitions, AttributeType, CleartextPassword, ClientTrustLevel,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    OrganizationRole, RealmConfig, RegisterClientRequest, RegistrationPolicy, RequiredAction,
    UpdateUserRequest, User, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;

const PASSWORD: &str = "a long and quiet harbour 7";
const EMAIL: &str = "ada@example.com";
const PAGE: &str = "/required-action/COMPLETE_PROFILE";
const LOGIN: &str = "/ui/realms/acme/login";
const REGISTER: &str = "/ui/realms/acme/register";
const UPDATE_PASSWORD: &str = "/required-action/UPDATE_PASSWORD";
const VERIFY: &str = "/ui/realms/acme/verify-email";
const SECOND_FACTOR: &str = "/ui/mfa-challenge";
const INVITATION: &str = "/ui/realms/acme/accept-invitation";
const CALLBACK: &str = "https://app.example.com/cb";
const COMPANY: &str = "https://idp.example";
const COOKIE_SECRET: [u8; 32] = [44u8; 32];
const ASKED: [RequiredAction; 1] = [RequiredAction::CompleteProfile];

struct Rig {
    h: TestHarness,
    app: axum::Router,
    realm: RealmId,
}

fn attribute(key: &str, type_: AttributeType) -> AttributeDefinition {
    AttributeDefinition {
        key: key.to_string(),
        label: None,
        type_,
        required: true,
        ask_user: true,
        description: None,
        enum_values: Vec::new(),
    }
}

fn asked_attributes() -> Vec<AttributeDefinition> {
    let phone = AttributeDefinition {
        label: Some("Phone number".to_string()),
        description: Some("We call it when a delivery is late.".to_string()),
        ..attribute("phone", AttributeType::String)
    };
    let plan = AttributeDefinition {
        enum_values: vec!["free".to_string(), "pro".to_string()],
        ..attribute("plan", AttributeType::Enum)
    };
    let clearance = AttributeDefinition {
        required: false,
        ask_user: false,
        ..attribute("clearance", AttributeType::String)
    };
    vec![
        phone,
        plan,
        AttributeDefinition {
            label: Some("Number of desks".to_string()),
            ..attribute("desks", AttributeType::Number)
        },
        attribute("remote", AttributeType::Boolean),
        clearance,
    ]
}

const ANSWERS: [(&str, &str); 4] = [
    ("attr.phone", "+1 555 0100"),
    ("attr.plan", "pro"),
    ("attr.desks", "2"),
    ("attr.remote", "true"),
];

impl Rig {
    async fn new() -> Self {
        let h = TestHarness::in_process().await.expect("harness");
        let config = RealmConfig {
            registration_policy: Some(RegistrationPolicy::Open),
            attribute_definitions: Some(AttributeDefinitions {
                users: asked_attributes(),
                ..Default::default()
            }),
            ..RealmConfig::default()
        };
        let realm = h.identity().create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(config),
        });
        let realm = realm.expect("realm").id().clone();
        let app = web_app(&h);
        Self { h, app, realm }
    }

    fn user(&self) -> User {
        let found = self.h.identity().get_user_by_email(&self.realm, EMAIL);
        found.expect("lookup").expect("the account exists")
    }

    fn activate(&self, user_id: &UserId) {
        let request = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..Default::default()
        };
        let updated = self
            .h
            .identity()
            .update_user(&self.realm, user_id, &request);
        updated.expect("activate");
    }

    fn new_user(&self) -> UserId {
        let identity = self.h.identity();
        let request = CreateUserRequest {
            email: EMAIL.to_string(),
            display_name: "Ada".to_string(),
            ..Default::default()
        };
        let user = identity.create_user(&self.realm, &request).expect("user");
        let password = CleartextPassword::from_string(PASSWORD.to_string());
        identity
            .set_password(&self.realm, user.id(), &password)
            .expect("password");
        self.activate(user.id());
        user.id().clone()
    }

    async fn type_the_password(&self) -> (Browser, Response) {
        let mut browser = Browser::new(self.app.clone());
        let html = body_text(browser.get(LOGIN).await).await;
        let typed = [("email", EMAIL), ("password", PASSWORD)];
        let resp = submit(&mut browser, &html, LOGIN, &typed).await;
        (browser, resp)
    }

    async fn sign_in(&self) -> (Browser, String) {
        let (browser, resp) = self.type_the_password().await;
        (browser, location(&resp).expect("the sign-in goes on"))
    }

    async fn at_the_page(&self) -> (Browser, String) {
        let (mut browser, next) = self.sign_in().await;
        assert_eq!(next, PAGE);
        let resp = browser.get(PAGE).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let html = body_text(resp).await;
        (browser, html)
    }

    fn assert_untouched(&self) {
        let user = self.user();
        assert!(user.attributes().is_empty(), "{:?}", user.attributes());
        assert_eq!(user.required_actions(), ASKED);
    }
}

fn web_app(h: &TestHarness) -> axum::Router {
    let data_dir = tempfile::tempdir().expect("tempdir").keep();
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let email = Arc::new(email.expect("email service"));
    let onboarding = Arc::new(OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::clone(&email),
        data_dir,
    ));
    let state = WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(email),
        h.clock_arc(),
    );
    web::router(state.with_dev_mode(true))
}

async fn submit(
    browser: &mut Browser,
    html: &str,
    action: &str,
    typed: &[(&str, &str)],
) -> Response {
    let mut fields = hidden_fields(html, action);
    fields.extend(
        typed
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
    );
    browser.post_form(action, &fields).await
}

fn replaced(key: &'static str, value: &'static str) -> Vec<(&'static str, &'static str)> {
    let answers = ANSWERS.iter().copied();
    answers
        .map(|(k, v)| if k == key { (k, value) } else { (k, v) })
        .collect()
}

fn stored(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| {
            let key = k.strip_prefix("attr.").unwrap_or(k);
            (key.to_string(), (*v).to_string())
        })
        .collect()
}

#[tokio::test]
async fn a_person_signs_up_and_fills_in_what_the_realm_needs() {
    let rig = Rig::new().await;
    let mut browser = Browser::new(rig.app.clone());
    let html = body_text(browser.get(REGISTER).await).await;
    let typed = [
        ("first_name", "Ada"),
        ("last_name", "Harbour"),
        ("email", EMAIL),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let resp = submit(&mut browser, &html, REGISTER, &typed).await;
    let status = resp.status();
    let answer = body_text(resp).await;
    assert!(!status.is_client_error(), "{status}: {answer}");
    let user = rig.user();
    assert_eq!(user.required_actions(), ASKED);
    let identity = rig.h.identity();
    let mailed = identity
        .issue_email_verification_token(&rig.realm, user.id())
        .expect("verification token");
    let mut phone = Browser::new(rig.app.clone());
    phone.get(&format!("{VERIFY}?token={mailed}")).await;
    let html = body_text(phone.get(VERIFY).await).await;
    submit(&mut phone, &html, VERIFY, &[("password", PASSWORD)]).await;
    assert_eq!(rig.user().status(), UserStatus::Active);
    assert_eq!(rig.user().required_actions(), ASKED);

    let (mut browser, html) = rig.at_the_page().await;
    assert!(html.contains("Phone number"), "{html}");
    assert!(
        html.contains("We call it when a delivery is late."),
        "{html}"
    );
    assert!(!html.contains("clearance"), "{html}");

    let resp = submit(&mut browser, &html, PAGE, &ANSWERS).await;
    let next = location(&resp).expect("the sign-in goes on");
    assert!(next.starts_with("/ui"), "{next}");
    let user = rig.user();
    assert_eq!(*user.attributes(), stored(&ANSWERS));
    assert_eq!(user.required_actions(), []);
    assert_eq!(browser.get("/ui/account").await.status(), StatusCode::OK);

    let query = AuditQuery::for_realm(rig.realm.clone());
    let events = rig.h.audit().query(&query);
    let events = events.expect("audit");
    let done = events
        .iter()
        .find(|e| e.action == AuditAction::RequiredActionCompleted)
        .expect("the finished action is recorded");
    assert_eq!(done.actor, user.id().as_uuid().to_string());
    assert!(format!("{done:?}").contains("COMPLETE_PROFILE"));
    assert!(!format!("{events:?}").contains("555 0100"));

    let (_, next) = rig.sign_in().await;
    assert!(next.starts_with("/ui"), "asked once only: {next}");
}

#[tokio::test]
async fn an_app_gets_its_code_only_after_the_page() {
    let rig = Rig::new().await;
    rig.new_user();
    let request = RegisterClientRequest {
        client_name: "Shop".to_string(),
        redirect_uris: vec![CALLBACK.to_string()],
        require_consent: false,
        grant_types: vec!["authorization_code".to_string()],
        trust_level: ClientTrustLevel::FirstParty,
        ..Default::default()
    };
    let client = rig.h.identity().register_client(&rig.realm, &request);
    let client = client.expect("client");
    let authorize = format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &response_type=code&scope=openid&state=s&code_challenge_method=S256\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        client.client_id().as_uuid()
    );

    let (mut browser, html) = rig.at_the_page().await;
    let early = location(&browser.get(&authorize).await).unwrap_or_default();
    assert!(!early.starts_with(CALLBACK), "{early}");

    submit(&mut browser, &html, PAGE, &ANSWERS).await;
    let resp = browser.get(&authorize).await;
    let next = location(&resp).expect("Location");
    assert!(next.starts_with(CALLBACK), "{next}");
    assert!(next.contains("code="), "{next}");
}

#[tokio::test]
async fn an_answer_that_does_not_fit_shows_the_page_again_with_what_was_typed() {
    let rig = Rig::new().await;
    rig.new_user();
    let (mut browser, html) = rig.at_the_page().await;
    assert!(!html.contains("aria-invalid"), "{html}");
    for (key, value, label) in [
        ("attr.phone", "  ", "Phone number"),
        ("attr.plan", "gold", "plan"),
        ("attr.desks", "two", "Number of desks"),
        ("attr.remote", "", "remote"),
    ] {
        let resp = submit(&mut browser, &html, PAGE, &replaced(key, value)).await;
        let again = body_text(resp).await;
        assert!(again.contains("role=\"alert\""), "{again}");
        assert_eq!(again.matches("aria-invalid=\"true\"").count(), 1);
        let marked = again
            .split(['<', '>'])
            .find(|tag| tag.contains("aria-invalid"))
            .expect("the field is marked");
        assert!(marked.contains(&format!("name=\"{key}\"")), "{marked}");
        let note = marked
            .split("aria-describedby=\"")
            .nth(1)
            .and_then(|rest| rest.split(['"', ' ']).next())
            .expect("the field names its message");
        let message = again
            .split(&format!("id=\"{note}\""))
            .nth(1)
            .and_then(|rest| rest.split("</p>").next())
            .expect("the message is on the page");
        assert!(message.contains(label), "{key}: {message}");
        if key != "attr.phone" {
            assert!(again.contains("+1 555 0100"), "{again}");
        }
        rig.assert_untouched();
    }
    let resp = submit(&mut browser, &html, PAGE, &ANSWERS).await;
    assert!(location(&resp).is_some(), "the same page still works");
    assert_eq!(*rig.user().attributes(), stored(&ANSWERS));
}

#[tokio::test]
async fn the_page_waits_for_the_earlier_actions() {
    let rig = Rig::new().await;
    let user_id = rig.new_user();
    let earlier = UpdateUserRequest {
        add_required_actions: vec![RequiredAction::UpdatePassword],
        ..Default::default()
    };
    let identity = rig.h.identity();
    identity
        .update_user(&rig.realm, &user_id, &earlier)
        .expect("assign");
    let (mut browser, next) = rig.sign_in().await;
    assert_eq!(next, UPDATE_PASSWORD);
    let html = body_text(browser.get(UPDATE_PASSWORD).await).await;
    let early = location(&browser.get(PAGE).await);
    assert_eq!(early.as_deref(), Some(UPDATE_PASSWORD));
    let mut fields = hidden_fields(&html, UPDATE_PASSWORD);
    fields.extend(ANSWERS.map(|(k, v)| (k.to_string(), v.to_string())));
    let early = location(&browser.post_form(PAGE, &fields).await);
    assert_eq!(early.as_deref(), Some(UPDATE_PASSWORD));
    assert!(rig.user().attributes().is_empty());
}

#[tokio::test]
async fn a_second_submission_is_not_recorded_again() {
    let rig = Rig::new().await;
    rig.new_user();
    let (mut browser, html) = rig.at_the_page().await;
    let mut second_click = browser.clone();
    submit(&mut browser, &html, PAGE, &ANSWERS).await;
    submit(&mut second_click, &html, PAGE, &ANSWERS).await;
    let query = AuditQuery {
        action: Some(AuditAction::RequiredActionCompleted),
        ..AuditQuery::for_realm(rig.realm.clone())
    };
    let events = rig.h.audit().query(&query).expect("audit");
    assert_eq!(events.len(), 1, "{events:?}");
}

#[tokio::test]
async fn a_forged_form_and_an_extra_field_change_nothing() {
    let rig = Rig::new().await;
    rig.new_user();
    let (mut browser, html) = rig.at_the_page().await;
    let forged: Vec<_> = ANSWERS
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let refused = browser.post_form(PAGE, &forged).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    rig.assert_untouched();

    let mut stranger = Browser::new(rig.app.clone());
    let refused = submit(&mut stranger, &html, PAGE, &ANSWERS).await;
    assert!(refused.status().is_client_error(), "{}", refused.status());
    rig.assert_untouched();

    let mut answers = ANSWERS.to_vec();
    answers.extend([("attr.clearance", "top"), ("clearance", "top")]);
    let resp = submit(&mut browser, &html, PAGE, &answers).await;
    assert!(location(&resp).is_some(), "the sign-in goes on");
    assert_eq!(*rig.user().attributes(), stored(&ANSWERS));
}

#[tokio::test]
async fn a_page_with_nothing_left_to_ask_continues_the_sign_in() {
    let rig = Rig::new().await;
    let user_id = rig.new_user();
    let filled = UpdateUserRequest {
        attributes: Some(stored(&ANSWERS)),
        ..Default::default()
    };
    let identity = rig.h.identity();
    let assigned = UpdateUserRequest {
        add_required_actions: ASKED.to_vec(),
        ..Default::default()
    };
    for request in [&filled, &assigned] {
        identity
            .update_user(&rig.realm, &user_id, request)
            .expect("update");
    }
    assert_eq!(rig.user().required_actions(), ASKED);

    let (mut browser, next) = rig.sign_in().await;
    assert_eq!(next, PAGE);
    let next = location(&browser.get(PAGE).await).expect("the sign-in goes on");
    assert!(next.starts_with("/ui"), "{next}");
    assert_eq!(rig.user().required_actions(), []);
}

#[tokio::test]
async fn the_second_factor_comes_before_the_page() {
    let rig = Rig::new().await;
    let user_id = rig.new_user();
    let identity = rig.h.identity();
    let enrolment = identity
        .enroll_totp(&rig.realm, &user_id)
        .expect("enrol totp");
    let code = totp_code(&enrolment.secret_base32, 0);
    identity
        .verify_totp_enrollment(&rig.realm, &user_id, &code)
        .expect("confirm totp");

    let (mut browser, resp) = rig.type_the_password().await;
    let html = body_text(resp).await;
    let early = browser.get(PAGE).await;
    assert_eq!(early.status(), StatusCode::BAD_REQUEST);
    let code = totp_code(&enrolment.secret_base32, 1);
    let typed = [("code", code.as_str())];
    let resp = submit(&mut browser, &html, SECOND_FACTOR, &typed).await;
    assert_eq!(location(&resp).as_deref(), Some(PAGE));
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

#[tokio::test]
async fn an_invited_person_joins_and_is_asked_at_the_first_sign_in() {
    let rig = Rig::new().await;
    let identity = rig.h.identity();
    let request = CreateOrganizationRequest {
        name: "Harbour".to_string(),
        slug: "harbour".to_string(),
        ..Default::default()
    };
    let org = identity
        .create_organization(&rig.realm, &request)
        .expect("organization");
    let inviter = CreateUserRequest {
        email: "inviter@example.com".to_string(),
        display_name: "Inviter".to_string(),
        ..Default::default()
    };
    let inviter = identity.create_user(&rig.realm, &inviter).expect("inviter");
    let request = CreateInvitationRequest {
        org_id: org.id().clone(),
        email: EMAIL.to_string(),
        role: OrganizationRole::Member,
        invited_by: inviter.id().clone(),
    };
    let (_, token) = identity
        .create_invitation(&rig.realm, &request)
        .expect("invitation");

    let mut browser = Browser::new(rig.app.clone());
    browser.get(&format!("{INVITATION}?token={token}")).await;
    let html = body_text(browser.get(INVITATION).await).await;
    let typed = [
        ("first_name", "Ada"),
        ("last_name", "Harbour"),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let joined = body_text(submit(&mut browser, &html, INVITATION, &typed).await).await;
    assert!(joined.contains("joined Harbour"), "{joined}");
    rig.assert_untouched();

    let (mut browser, html) = rig.at_the_page().await;
    submit(&mut browser, &html, PAGE, &ANSWERS).await;
    assert_eq!(*rig.user().attributes(), stored(&ANSWERS));
}

fn company_account(rig: &Rig, key: &RsaSigningKey) -> IdpId {
    let id = IdpId::generate();
    let der = base64::engine::general_purpose::STANDARD.encode(key.cert_der());
    let pem = format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n");
    let company = IdpConfig {
        id: id.clone(),
        realm_id: rig.realm.clone(),
        name: "company".to_string(),
        kind: IdpKind::Saml,
        display_name: "Company".to_string(),
        issuer: COMPANY.to_string(),
        authorization_endpoint: format!("{COMPANY}/sso"),
        token_endpoint: String::new(),
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: Vec::new(),
        client_id: String::new(),
        client_secret: FederationSecret::new(pem),
        claim_mappings: BTreeMap::from([("email".to_string(), "NameID".to_string())]),
        leeway_seconds: IdpConfig::default_leeway_seconds(),
        sign_authn_requests: false,
        portal_sign_in: false,
        want_assertions_signed: false,
        trust_asserted_email: true,
        disabled: false,
        allow_new_users: true,
        apple: None,
        created_at: Timestamp::from_micros(0),
        updated_at: Timestamp::from_micros(0),
    };
    let registered = rig.h.identity().register_idp(&company);
    registered.expect("company account");
    id
}

fn signed_answer(key: &RsaSigningKey, now: Timestamp) -> String {
    let sp = "http://localhost:8420/ui/realms/acme";
    let xml = build_response_xml(&ResponseBuilder {
        response_id: "_answer",
        in_response_to: Some("_request"),
        issue_instant: now,
        destination: &format!("{sp}/federation/saml/acs"),
        issuer: COMPANY,
        audience: sp,
        assertion_id: "_assertion",
        subject_name_id: EMAIL,
        subject_name_id_format: SamlNameIdFormat::EmailAddress.as_uri(),
        session_index: "session",
        not_before: Timestamp::from_micros(now.as_micros() - 60_000_000),
        not_on_or_after: Timestamp::from_micros(now.as_micros() + 600_000_000),
        attributes: &BTreeMap::new(),
    });
    let signed = sign_element(xml.as_bytes(), "_answer", key).expect("sign");
    base64::engine::general_purpose::STANDARD.encode(signed)
}

#[tokio::test]
async fn a_person_who_is_new_from_a_company_account_is_asked() {
    let rig = Rig::new().await;
    let now = SystemClock.now();
    let key = RsaSigningKey::generate("company", 365, now).expect("key");
    let started = rig.h.identity().put_saml_state(&SamlStateBag {
        token: "relay".to_string(),
        request_id: "_request".to_string(),
        realm_id: rig.realm.clone(),
        idp_id: company_account(&rig, &key),
        return_to: Some("/ui/account".to_string()),
        created_at: now,
        fresh: None,
        replaces: None,
    });
    started.expect("sign-in started");
    let mut browser = Browser::new(rig.app.clone());
    let bind = compute_federation_state_mac(&COOKIE_SECRET, "relay");
    browser.accept_set_cookie(&format!("hearth_fed_bind={bind}; Path=/"), "/");

    let answer = [
        ("SAMLResponse".to_string(), signed_answer(&key, now)),
        ("RelayState".to_string(), "relay".to_string()),
    ];
    let resp = browser
        .post_form("/ui/realms/acme/federation/saml/acs", &answer)
        .await;
    assert_eq!(location(&resp).as_deref(), Some(PAGE));
    assert!(!browser.has_cookie("hearth_ui_session"));
    rig.assert_untouched();

    let html = body_text(browser.get(PAGE).await).await;
    submit(&mut browser, &html, PAGE, &ANSWERS).await;
    assert_eq!(rig.user().attributes(), &stored(&ANSWERS));
    assert!(browser.has_cookie("hearth_ui_session"));
}
