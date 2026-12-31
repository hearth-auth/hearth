use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{RealmId, UserId};
use hearth::identity::email::EmailBranding;
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, ClientExtensionResults, ClientTrustLevel, CreateInvitationRequest,
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, EmailError, EmailMessage,
    EmailSender, EmailService, OrganizationRole, RealmConfig, RealmQuotaConfig,
    RegisterClientRequest, RegistrationOptions, RegistrationPolicy, SessionContext,
    UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;
use hearth_test_support::webauthn_helper::TestAuthenticator;

const ANA: &str = "ana@example.com";
const PASSWORD: &str = "a long and quiet harbour 7";
const LOGIN: &str = "/ui/realms/acme/login";
const ASK_LINK: &str = "/ui/realms/acme/login/magic-link";
const APP: &str = "/ui/realms/acme/oauth/authorize?client_id=shop&state=kept";
const ORIGIN: &str = "http://localhost";

#[derive(Default)]
struct Mailbox(Mutex<Vec<String>>);

impl EmailSender for Mailbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        let text = format!("{}\n{}", message.to, message.text_body);
        self.0.lock().expect("mailbox").push(text);
        Ok(())
    }
}

struct Rig {
    h: TestHarness,
    realm: RealmId,
    mailbox: Arc<Mailbox>,
    app: axum::Router,
    api: axum::Router,
}

fn ways(methods: &[&str]) -> RealmConfig {
    RealmConfig {
        allowed_auth_methods: Some(methods.iter().map(|m| (*m).to_string()).collect()),
        ..RealmConfig::default()
    }
}

impl Rig {
    async fn new(config: RealmConfig) -> Self {
        let h = TestHarness::in_process().await.expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: "acme".to_string(),
                config: Some(config),
            })
            .expect("realm")
            .id()
            .clone();
        let mailbox = Arc::new(Mailbox::default());
        let mail = Arc::new(
            EmailService::new(
                Arc::clone(&mailbox) as Arc<dyn EmailSender>,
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
            Arc::clone(&mail),
            tempfile::tempdir().expect("tempdir").keep(),
        ));
        let state = WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            onboarding,
            CookieSecret::from_bytes([61u8; 32]),
            Some(Arc::clone(&mail)),
            h.clock_arc(),
        );
        let api = AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_email(Some(mail));
        Self {
            realm,
            mailbox,
            app: web::router(state),
            api: hearth::protocol::http::router(Arc::new(api)),
            h,
        }
    }

    async fn with_user(config: RealmConfig) -> (Self, UserId) {
        let rig = Self::new(config).await;
        let user = rig.user(ANA);
        (rig, user)
    }

    fn user(&self, email: &str) -> UserId {
        let identity = self.h.identity();
        let user = identity
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: email.to_string(),
                    display_name: "Ana".to_string(),
                    ..Default::default()
                },
            )
            .expect("user");
        let activate = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..Default::default()
        };
        identity
            .update_user(&self.realm, user.id(), &activate)
            .expect("activate");
        user.id().clone()
    }

    fn set_password(&self, user: &UserId) {
        let password = CleartextPassword::from_string(PASSWORD.to_string());
        self.h
            .identity()
            .set_password(&self.realm, user, &password)
            .expect("password");
    }

    fn configure(&self, config: RealmConfig) {
        let request = UpdateRealmRequest {
            config: Some(config),
            ..Default::default()
        };
        self.h
            .identity()
            .update_realm(&self.realm, &request)
            .expect("configure");
    }

    fn add_passkey(&self, user: &UserId) -> TestAuthenticator {
        let authenticator = TestAuthenticator::new("localhost");
        let options = RegistrationOptions {
            rp_id: "localhost".to_string(),
            discoverable: true,
        };
        let identity = self.h.identity();
        let challenge = identity
            .start_webauthn_registration(&self.realm, user, &options)
            .expect("challenge");
        let (client_data, attestation) =
            authenticator.build_verified_registration_response(&challenge, ORIGIN);
        identity
            .complete_webauthn_registration(
                &self.realm,
                user,
                &client_data,
                &attestation,
                ORIGIN,
                true,
                &ClientExtensionResults::default(),
            )
            .expect("passkey");
        authenticator
    }

    fn add_totp(&self, user: &UserId) {
        let identity = self.h.identity();
        let set_up = identity.enroll_totp(&self.realm, user).expect("totp");
        let now = self.h.clock_arc().now().as_unix_secs();
        let code = totp_code(&set_up.secret_base32, now);
        identity
            .verify_totp_enrollment(&self.realm, user, &code)
            .expect("totp confirmed");
    }

    fn browser(&self) -> Browser {
        Browser::new(self.app.clone())
    }

    fn mails(&self) -> Vec<String> {
        self.mailbox.0.lock().expect("mailbox").clone()
    }

    async fn mailed_link(&self) -> String {
        let mail = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(mail) = self.mails().pop() {
                    return mail;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a mail arrives");
        let start = mail.find("/ui/realms/acme/").expect("a link");
        let link = &mail[start..];
        let end = link.find(char::is_whitespace).unwrap_or(link.len());
        link[..end].to_string()
    }

    async fn sign_in(&self, browser: &mut Browser, password: &str) -> axum::response::Response {
        let mut fields = open_form(browser, LOGIN, LOGIN).await;
        fields.push(("email".to_string(), ANA.to_string()));
        fields.push(("password".to_string(), password.to_string()));
        browser.post_form(LOGIN, &fields).await
    }

    fn invite(&self, email: &str) -> String {
        let identity = self.h.identity();
        let org = identity
            .create_organization(
                &self.realm,
                &CreateOrganizationRequest {
                    name: "Harbour".to_string(),
                    slug: "harbour".to_string(),
                    ..Default::default()
                },
            )
            .expect("organization");
        let invited_by = self.user("inviter@example.com");
        let request = CreateInvitationRequest {
            org_id: org.id().clone(),
            email: email.to_string(),
            role: OrganizationRole::Member,
            invited_by,
        };
        let created = identity.create_invitation(&self.realm, &request);
        format!(
            "/ui/realms/acme/accept-invitation?token={}",
            created.expect("invitation").1
        )
    }
}

fn totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("secret");
    let algorithm = aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY;
    let key = aws_lc_rs::hmac::Key::new(algorithm, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let offset = usize::from(hash[hash.len() - 1] & 0x0f);
    let word: [u8; 4] = hash[offset..offset + 4].try_into().expect("four bytes");
    format!(
        "{:06}",
        (u32::from_be_bytes(word) & 0x7fff_ffff) % 1_000_000
    )
}

async fn open_form(browser: &mut Browser, page: &str, action: &str) -> Vec<(String, String)> {
    let html = body_text(browser.get(page).await).await;
    hidden_fields(&html, action)
}

async fn follow(browser: &mut Browser, link: &str) -> axum::response::Response {
    let page = link.split('?').next().expect("path").to_string();
    browser.get(link).await;
    let fields = open_form(browser, &page, &page).await;
    browser.post_form(&page, &fields).await
}

async fn ask_for_link(
    browser: &mut Browser,
    email: &str,
    return_to: Option<&str>,
) -> axum::response::Response {
    let page = body_text(browser.get(LOGIN).await).await;
    let csrf = page.split("name=\"_csrf\" value=\"").nth(1);
    let csrf = csrf.and_then(|rest| rest.split('"').next()).unwrap_or("");
    let mut fields = vec![
        ("_csrf".to_string(), csrf.to_string()),
        ("email".to_string(), email.to_string()),
    ];
    if let Some(to) = return_to {
        fields.push(("return_to".to_string(), to.to_string()));
    }
    browser.post_form(ASK_LINK, &fields).await
}

fn shows(html: &str, marker: &str) -> bool {
    html.contains(marker)
}

const PASSWORD_FIELD: &str = "name=\"password\"";
const FORGOT: &str = "/forgot-password\"";
const LINK_BUTTON: &str = "Email me a sign-in link";
const PASSKEY_BUTTON: &str = "id=\"passkey-btn\"";
const PASSKEY_AUTOFILL: &str = "autocomplete=\"email webauthn\"";
const PASSKEY_SCRIPT: &str = "data-begin-url=";

fn assert_ways(html: &str, password: bool, link: bool, passkey: bool, case: &str) {
    assert_eq!(shows(html, PASSWORD_FIELD), password, "password: {case}");
    assert_eq!(shows(html, FORGOT), password, "forgot: {case}");
    assert_eq!(shows(html, LINK_BUTTON), link, "link: {case}");
    assert_eq!(shows(html, PASSKEY_BUTTON), passkey, "passkey: {case}");
    assert_eq!(shows(html, PASSKEY_SCRIPT), passkey, "script: {case}");
    let autofill = passkey && (password || link);
    assert_eq!(shows(html, PASSKEY_AUTOFILL), autofill, "autofill: {case}");
}

#[tokio::test]
async fn every_sign_in_page_shows_exactly_what_the_realm_allows() {
    let cases: [(Option<&[&str]>, bool, bool, bool); 6] = [
        (None, true, true, true),
        (Some(&["password"]), true, false, false),
        (Some(&["password", "magic_link"]), true, true, false),
        (Some(&["magic_link"]), false, true, false),
        (Some(&["passkey"]), false, false, true),
        (Some(&["federation"]), false, false, false),
    ];
    for (methods, password, link, passkey) in cases {
        let config = methods.map_or_else(RealmConfig::default, ways);
        let rig = Rig::new(config).await;
        let mut browser = rig.browser();
        let case = format!("{methods:?}");
        let opened = body_text(browser.get(LOGIN).await).await;
        assert_ways(&opened, password, link, passkey, &case);

        let typed = [
            ("email".to_string(), ANA.to_string()),
            ("password".to_string(), "wrong".to_string()),
        ];
        let expired = body_text(browser.post_form(LOGIN, &typed).await).await;
        assert_ways(&expired, password, link, passkey, &format!("{case} CSRF"));
        let dead = body_text(browser.get("/ui/realms/acme/magic-link").await).await;
        assert_ways(&dead, password, link, passkey, &format!("{case} dead link"));
        assert_eq!(dead.contains("Request a new"), link, "{case}");
        if password {
            let refused = body_text(rig.sign_in(&mut browser, "wrong").await).await;
            assert_ways(&refused, password, link, passkey, &format!("{case} wrong"));
        }
    }
}

#[tokio::test]
async fn the_administrators_sign_in_offers_no_mailed_link() {
    let rig = Rig::new(RealmConfig::default()).await;
    let page = body_text(rig.browser().get("/ui/admin/login").await).await;
    assert!(!shows(&page, LINK_BUTTON), "{page}");
}

#[tokio::test]
async fn a_mailed_link_brings_the_person_back_to_the_application() {
    let (rig, _) = Rig::with_user(ways(&["magic_link"])).await;
    let mut browser = rig.browser();
    let known = ask_for_link(&mut browser, ANA, Some(APP)).await;
    assert_eq!(known.status(), StatusCode::OK);
    let known = body_text(known).await;
    assert!(known.contains("If this address has an account"), "{known}");

    let link = rig.mailed_link().await;
    let mut unknown_browser = rig.browser();
    let unknown = ask_for_link(&mut unknown_browser, "nobody@example.com", Some(APP)).await;
    assert_eq!(body_text(unknown).await, known, "the answer tells nothing");

    assert!(!link.contains("client_id"), "{link}");
    let mut other_device = rig.browser();
    let done = follow(&mut other_device, &link).await;
    assert_eq!(location(&done).as_deref(), Some(APP));
    assert!(other_device.has_cookie("hearth_ui_session"));
    assert_eq!(rig.mails().len(), 1, "no mail to an unknown address");
}

#[tokio::test]
async fn a_mailed_link_never_leads_outside_or_to_a_prefilled_page() {
    let cases = [
        ("https://evil.example/", "/ui"),
        ("//evil.example/", "/ui"),
        ("/ui/device?user_code=ABCD-EFGH", "/ui/device"),
        ("/ui/account?x=1", "/ui/account"),
    ];
    for (asked, reached) in cases {
        let (rig, _) = Rig::with_user(ways(&["magic_link"])).await;
        ask_for_link(&mut rig.browser(), ANA, Some(asked)).await;
        let done = follow(&mut rig.browser(), &rig.mailed_link().await).await;
        assert_eq!(location(&done).as_deref(), Some(reached), "{asked}");
    }
}

#[tokio::test]
async fn a_link_is_mailed_only_for_a_form_of_this_page() {
    let (rig, _) = Rig::with_user(ways(&["magic_link"])).await;
    let typed = [("email".to_string(), ANA.to_string())];
    let refused = rig.browser().post_form(ASK_LINK, &typed).await;
    assert!(refused.status().is_client_error(), "{}", refused.status());

    rig.configure(ways(&["passkey"]));
    let mut browser = rig.browser();
    browser.accept_set_cookie("hearth_ui_csrf=known; Path=/ui", "/ui");
    let fields = [
        ("_csrf".to_string(), "known".to_string()),
        ("email".to_string(), ANA.to_string()),
    ];
    let refused = browser.post_form(ASK_LINK, &fields).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(rig.mails(), Vec::<String>::new());
}

#[tokio::test]
async fn a_link_is_asked_for_from_this_server_only() {
    let own = "http://localhost:8420";
    for (origin, site, taken) in [
        ("https://evil.example", "cross-site", false),
        ("null", "cross-site", false),
        ("null", "same-origin", true),
        (own, "same-origin", true),
    ] {
        let (rig, _) = Rig::with_user(ways(&["magic_link"])).await;
        let mut browser = rig.browser();
        browser.set_header("host", "localhost:8420");
        browser.set_header("origin", origin);
        browser.set_header("sec-fetch-site", site);
        let answer = ask_for_link(&mut browser, ANA, None).await;
        let case = format!("{origin} {site}: {}", answer.status());
        assert_eq!(answer.status().is_success(), taken, "{case}");
        if taken {
            rig.mailed_link().await;
        } else {
            assert_eq!(rig.mails(), Vec::<String>::new(), "{case}");
        }
    }
}

#[tokio::test]
async fn one_address_cannot_ask_for_links_without_end() {
    let rig = Rig::new(ways(&["magic_link"])).await;
    let mut browser = rig.browser();
    for n in 0..500 {
        let answer = ask_for_link(&mut browser, &format!("p{n}@example.com"), None).await;
        if answer.status() == StatusCode::TOO_MANY_REQUESTS {
            assert!(n > 0, "the first request is taken");
            return;
        }
    }
    panic!("500 requests from one address were taken");
}

#[tokio::test]
async fn a_link_to_a_new_address_follows_the_registration_rule() {
    let only_corp = RegistrationPolicy::DomainRestricted(vec!["corp.example".to_string()]);
    for (policy, stranger, mailed) in [
        (RegistrationPolicy::InviteOnly, "new@corp.example", false),
        (only_corp.clone(), "new@other.example", false),
        (only_corp, "new@corp.example", true),
    ] {
        let rig = Rig::new(RealmConfig {
            registration_policy: Some(policy),
            ..ways(&["magic_link"])
        })
        .await;
        rig.user(ANA);
        let mut browser = rig.browser();
        let first = ask_for_link(&mut browser, stranger, None).await;
        let first = location(&first);
        let second = ask_for_link(&mut browser, ANA, None).await;
        assert_eq!(first, location(&second), "the same answer");
        let expected = 1 + usize::from(mailed);
        let arrive = async {
            while rig.mails().len() < expected {
                tokio::task::yield_now().await;
            }
        };
        let arrived = tokio::time::timeout(std::time::Duration::from_secs(10), arrive).await;
        arrived.expect("the mails arrive");
        assert_eq!(rig.mails().len(), expected, "{stranger}");
    }
}

#[tokio::test]
async fn a_first_sign_in_link_buys_no_tokens() {
    let (rig, user) = Rig::with_user(ways(&["magic_link"])).await;
    let first_link = || {
        let mail = rig.h.identity().request_password_email(&rig.realm, &user);
        mail.expect("mail").token.clone()
    };
    let realm = rig.realm.as_uuid().to_string();
    let app = RegisterClientRequest {
        client_name: "Shop".to_string(),
        redirect_uris: vec!["https://shop.example/callback".to_string()],
        trust_level: ClientTrustLevel::FirstParty,
        ..Default::default()
    };
    let app = rig.h.identity().register_client(&rig.realm, &app);
    let app = app.expect("client").client_id().as_uuid().to_string();
    let grant = async |token: &str| {
        let body = serde_json::json!({
            "grant_type": "urn:hearth:grant-type:magic-link",
            "client_id": app,
            "token": token,
        });
        let mut client = Browser::new(rig.api.clone());
        let realm = [("x-realm-id", realm.as_str())];
        client.post_json("/token", &body, &realm).await.status()
    };
    assert_eq!(grant(&first_link()).await, StatusCode::OK);

    rig.configure(ways(&["passkey"]));
    let token = first_link();
    assert_eq!(grant(&token).await, StatusCode::BAD_REQUEST);
    let link = format!("/ui/realms/acme/magic-link?token={token}");
    let done = follow(&mut rig.browser(), &link).await;
    assert_eq!(
        location(&done).as_deref(),
        Some("/required-action/enroll-mfa"),
        "the link still works on the page"
    );
}

#[tokio::test]
async fn an_application_gets_its_user_back_from_a_link_it_asked_for() {
    let (rig, _) = Rig::with_user(ways(&["magic_link"])).await;
    let ask = async |return_to: &str| {
        let body = serde_json::json!({ "email": ANA, "return_to": return_to });
        let mut client = Browser::new(rig.api.clone());
        let answer = client.post_json("/v1/acme/auth/magic-link", &body, &[]);
        answer.await.status()
    };
    for outside in [
        "https://evil.example/authorize?client_id=shop",
        "/realms/other/authorize?client_id=shop",
        "/ui/device?user_code=ABCD",
    ] {
        assert_eq!(ask(outside).await, StatusCode::BAD_REQUEST, "{outside}");
    }
    assert_eq!(rig.mails(), Vec::<String>::new());

    let own = "http://localhost:8420/realms/acme/authorize?client_id=shop&state=kept";
    assert_eq!(ask(own).await, StatusCode::ACCEPTED);
    let done = follow(&mut rig.browser(), &rig.mailed_link().await).await;
    assert_eq!(location(&done).as_deref(), Some(APP));
}

#[tokio::test]
async fn a_link_mailed_before_its_method_was_switched_off_opens_nothing() {
    let (rig, user) = Rig::with_user(ways(&["password", "magic_link"])).await;
    rig.set_password(&user);
    let identity = rig.h.identity();
    let sign_in = identity
        .request_magic_link(&rig.realm, ANA)
        .expect("magic link");
    let reset = identity
        .request_password_reset(&rig.realm, ANA)
        .expect("reset")
        .expect("token");

    rig.configure(ways(&["password"]));
    let link = format!("/ui/realms/acme/magic-link?token={}", sign_in.token());
    let mut browser = rig.browser();
    let refused = follow(&mut browser, &link).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert!(!browser.has_cookie("hearth_ui_session"));

    rig.configure(ways(&["magic_link"]));
    let mut browser = rig.browser();
    browser
        .get(&format!("/ui/realms/acme/reset-password?token={reset}"))
        .await;
    let page = browser.get("/ui/realms/acme/reset-password").await;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(!shows(&body_text(page).await, PASSWORD_FIELD));
    let password = CleartextPassword::from_string("another quiet harbour 8".to_string());
    let repeated = identity.reset_password_with_token(&rig.realm, &reset, &password);
    assert!(
        matches!(
            repeated,
            Err(hearth::identity::IdentityError::PasswordResetTokenInvalid)
        ),
        "{repeated:?}"
    );
}

#[tokio::test]
async fn a_realm_without_passwords_answers_the_forgot_password_pages_clearly() {
    for methods in [&["passkey"][..], &["magic_link"][..]] {
        let (rig, _) = Rig::with_user(ways(methods)).await;
        let page = "/ui/realms/acme/forgot-password";
        let opened = rig.browser().get(page).await;
        assert_eq!(opened.status(), StatusCode::FORBIDDEN);
        let html = body_text(opened).await;
        assert!(html.contains("Passwords are not used here"), "{html}");
        assert!(!html.contains("<form"), "{html}");
        let typed = [("email".to_string(), ANA.to_string())];
        let sent = rig.browser().post_form(page, &typed).await;
        assert_eq!(sent.status(), StatusCode::FORBIDDEN);
        assert_eq!(rig.mails(), Vec::<String>::new());
    }
}

async fn register_passkey(browser: &mut Browser, with: &str) -> (TestAuthenticator, String) {
    let page = format!("/required-action/enroll-mfa{with}");
    let html = body_text(browser.get(&page).await).await;
    assert!(html.contains("ra-passkey-btn"), "{html}");
    let token = html.split("name=\"csrf\" content=\"").nth(1);
    let token = token.and_then(|t| t.split('"').next()).expect("page token");
    let headers = [("x-csrf-token", token)];
    let base = "/required-action/enroll-mfa/passkey";
    let begun = browser
        .post_json(&format!("{base}/begin"), &serde_json::json!({}), &headers)
        .await;
    assert_eq!(begun.status(), StatusCode::OK);
    let options: serde_json::Value =
        serde_json::from_str(&body_text(begun).await).expect("options");
    let challenge = options["challenge"].as_str().expect("challenge");
    let challenge = URL_SAFE_NO_PAD.decode(challenge).expect("base64");
    let authenticator = TestAuthenticator::new("localhost");
    let (client_data, attestation) =
        authenticator.build_verified_registration_response(&challenge, ORIGIN);
    let body = serde_json::json!({
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
        "attestation_object": URL_SAFE_NO_PAD.encode(attestation),
    });
    let done = browser
        .post_json(&format!("{base}/complete"), &body, &headers)
        .await;
    assert_eq!(done.status(), StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_str(&body_text(done).await).expect("answer");
    let next = answer["next"].as_str().expect("next").to_string();
    let key = options["authenticatorSelection"]["residentKey"].clone();
    (
        authenticator,
        format!("{next} {}", key.as_str().unwrap_or("")),
    )
}

#[tokio::test]
async fn an_invited_person_enters_a_passkey_realm_by_setting_up_a_passkey() {
    let rig = Rig::new(ways(&["passkey"])).await;
    let link = rig.invite("new@example.com");
    let page = "/ui/realms/acme/accept-invitation";
    let mut browser = rig.browser();
    browser.get(&link).await;
    let html = body_text(browser.get(page).await).await;
    assert!(!shows(&html, PASSWORD_FIELD), "{html}");
    let mut fields = hidden_fields(&html, page);
    fields.push(("first_name".to_string(), "New".to_string()));
    fields.push(("last_name".to_string(), "Person".to_string()));
    let joined = browser.post_form(page, &fields).await;
    assert_eq!(
        location(&joined).as_deref(),
        Some("/required-action/enroll-mfa")
    );
    assert!(!browser.has_cookie("hearth_ui_session"), "no passkey yet");
    let (_, end) = register_passkey(&mut browser, "").await;
    assert_eq!(end, "/ui required");
    assert!(browser.has_cookie("hearth_ui_session"));
}

#[tokio::test]
async fn an_invitation_code_on_the_registration_page_leads_to_the_passkey() {
    let rig = Rig::new(RealmConfig {
        registration_policy: Some(RegistrationPolicy::InviteOnly),
        ..ways(&["passkey"])
    })
    .await;
    let link = rig.invite("new@example.com");
    let (_, code) = link.split_once("token=").expect("a token");
    let page = "/ui/realms/acme/register";
    let mut browser = rig.browser();
    let mut fields = open_form(&mut browser, page, page).await;
    for (name, value) in [
        ("email", "new@example.com"),
        ("first_name", "New"),
        ("last_name", "Person"),
        ("invitation_token", code),
    ] {
        fields.push((name.to_string(), value.to_string()));
    }
    let joined = browser.post_form(page, &fields).await;
    assert_eq!(
        location(&joined).as_deref(),
        Some("/required-action/enroll-mfa")
    );
    register_passkey(&mut browser, "").await;
    assert!(browser.has_cookie("hearth_ui_session"));
}

#[tokio::test]
async fn an_invited_person_enters_a_realm_of_mailed_links_at_once() {
    let rig = Rig::new(ways(&["magic_link"])).await;
    let link = rig.invite("new@example.com");
    let page = "/ui/realms/acme/accept-invitation";
    let mut browser = rig.browser();
    browser.get(&link).await;
    let html = body_text(browser.get(page).await).await;
    assert!(!shows(&html, PASSWORD_FIELD), "{html}");
    let mut fields = hidden_fields(&html, page);
    fields.push(("first_name".to_string(), "New".to_string()));
    fields.push(("last_name".to_string(), "Person".to_string()));
    let joined = browser.post_form(page, &fields).await;
    assert_eq!(location(&joined).as_deref(), Some("/ui"));
    assert!(browser.has_cookie("hearth_ui_session"));
}

#[tokio::test]
async fn the_administrators_mail_opens_a_passkey_realm() {
    let (rig, user) = Rig::with_user(ways(&["passkey"])).await;
    let mail = rig
        .h
        .identity()
        .request_password_email(&rig.realm, &user)
        .expect("the administrator can send the mail");
    let link = format!("/ui/realms/acme/magic-link?token={}", mail.token);
    let mut browser = rig.browser();
    let done = follow(&mut browser, &link).await;
    assert_eq!(
        location(&done).as_deref(),
        Some("/required-action/enroll-mfa")
    );
    register_passkey(&mut browser, "").await;
    assert!(browser.has_cookie("hearth_ui_session"));

    let again = follow(&mut rig.browser(), &link).await;
    assert_eq!(again.status(), StatusCode::BAD_REQUEST, "it works once");
}

#[tokio::test]
async fn a_person_with_an_app_and_a_passkey_chooses_the_second_step() {
    let (rig, user) = Rig::with_user(RealmConfig::default()).await;
    rig.set_password(&user);
    rig.add_totp(&user);
    let mut browser = rig.browser();
    let page = body_text(rig.sign_in(&mut browser, PASSWORD).await).await;
    assert!(
        !page.contains("/ui/mfa-passkey-challenge"),
        "no passkey yet"
    );

    let authenticator = rig.add_passkey(&user);
    let mut browser = rig.browser();
    let page = body_text(rig.sign_in(&mut browser, PASSWORD).await).await;
    assert!(page.contains("Use a passkey instead"), "{page}");
    let page = body_text(browser.get("/ui/mfa-challenge").await).await;
    assert!(page.contains("Use a passkey instead"), "{page}");
    let fields = [("code".to_string(), "000000".to_string())];
    let page = body_text(browser.post_form("/ui/mfa-challenge", &fields).await).await;
    assert!(page.contains("mfa-challenge"), "{page}");

    let page = body_text(browser.get("/ui/mfa-passkey-challenge").await).await;
    assert!(page.contains("Use an authenticator code instead"), "{page}");
    let csrf = browser.cookie("hearth_ui_csrf").expect("csrf");
    let headers = [("x-csrf-token", csrf.as_str())];
    let begun = browser
        .post_json(
            "/ui/mfa-passkey-challenge/begin",
            &serde_json::json!({}),
            &headers,
        )
        .await;
    assert_eq!(begun.status(), StatusCode::OK);
    let options: serde_json::Value =
        serde_json::from_str(&body_text(begun).await).expect("options");
    let challenge = options["challenge"].as_str().expect("challenge");
    let challenge = URL_SAFE_NO_PAD.decode(challenge).expect("base64");
    let (client_data, auth_data, signature, _) =
        authenticator.build_verified_authentication_response(&challenge, ORIGIN, 1, None);
    let body = serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(&authenticator.credential_id),
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
        "authenticator_data": URL_SAFE_NO_PAD.encode(auth_data),
        "signature": URL_SAFE_NO_PAD.encode(signature),
    });
    let done = browser
        .post_json("/ui/mfa-passkey-challenge/complete", &body, &headers)
        .await;
    assert_eq!(done.status(), StatusCode::OK);
    assert!(browser.has_cookie("hearth_ui_session"));
}

#[tokio::test]
async fn a_first_set_up_offers_an_app_and_a_passkey() {
    let config = RealmConfig {
        mfa_required: Some(true).into(),
        ..RealmConfig::default()
    };
    let (rig, user) = Rig::with_user(config.clone()).await;
    rig.set_password(&user);
    let mut browser = rig.browser();
    let next = rig.sign_in(&mut browser, PASSWORD).await;
    let set_up = "/ui/mfa-enroll-required";
    assert_eq!(location(&next).as_deref(), Some(set_up));
    let page = body_text(browser.get(set_up).await).await;
    assert!(page.contains("Set up a passkey instead"), "{page}");

    let with_passkey = browser.get(&format!("{set_up}?with=passkey")).await;
    assert_eq!(
        location(&with_passkey).as_deref(),
        Some("/required-action/enroll-mfa?with=passkey")
    );
    let app = body_text(browser.get("/required-action/enroll-mfa").await).await;
    assert!(app.contains("Set up a passkey instead"), "{app}");
    register_passkey(&mut browser, "?with=passkey").await;
    assert!(browser.has_cookie("hearth_ui_session"));

    let only_app = RealmConfig {
        mfa_methods: Some(vec!["totp".to_string()]),
        ..config
    };
    let (rig, user) = Rig::with_user(only_app).await;
    rig.set_password(&user);
    let mut browser = rig.browser();
    rig.sign_in(&mut browser, PASSWORD).await;
    let page = browser.get(&format!("{set_up}?with=passkey")).await;
    let page = body_text(page).await;
    assert!(page.contains("Scan this QR code"), "{page}");
    assert!(!page.contains("Set up a passkey instead"), "{page}");
}

#[tokio::test]
async fn a_full_realm_says_so_only_after_the_right_password() {
    let config = RealmConfig {
        quotas: Some(RealmQuotaConfig {
            max_sessions: Some(1),
            ..RealmQuotaConfig::default()
        }),
        ..RealmConfig::default()
    };
    let (rig, user) = Rig::with_user(config).await;
    rig.set_password(&user);
    let other = rig.user("other@example.com");
    rig.h
        .identity()
        .create_session(&rig.realm, &other, &SessionContext::default())
        .expect("the only place");

    let limit = "This service has reached its limit of sessions.";
    let wrong = rig.sign_in(&mut rig.browser(), "wrong").await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert!(!body_text(wrong).await.contains(limit));
    let full = rig.sign_in(&mut rig.browser(), PASSWORD).await;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    let page = body_text(full).await;
    assert!(page.contains(limit), "{page}");

    let link = rig
        .h
        .identity()
        .request_magic_link(&rig.realm, ANA)
        .expect("link");
    let link = format!("/ui/realms/acme/magic-link?token={}", link.token());
    let full = follow(&mut rig.browser(), &link).await;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    let page = body_text(full).await;
    assert!(page.contains(limit), "{page}");
    assert!(page.contains(LOGIN), "the way back keeps the realm: {page}");
}

#[tokio::test]
async fn a_used_reset_link_says_so_before_the_form() {
    let (rig, user) = Rig::with_user(RealmConfig::default()).await;
    rig.set_password(&user);
    let identity = rig.h.identity();
    let token = identity
        .request_password_reset(&rig.realm, ANA)
        .expect("reset")
        .expect("token");
    let page = "/ui/realms/acme/reset-password";
    let link = format!("{page}?token={token}");
    let mut browser = rig.browser();
    browser.get(&link).await;
    let html = body_text(browser.get(page).await).await;
    assert!(shows(&html, PASSWORD_FIELD), "{html}");

    let password = CleartextPassword::from_string("another quiet harbour 8".to_string());
    identity
        .reset_password_with_token(&rig.realm, &token, &password)
        .expect("first use");
    let mut browser = rig.browser();
    browser.get(&link).await;
    let reopened = browser.get(page).await;
    assert_eq!(reopened.status(), StatusCode::BAD_REQUEST);
    let html = body_text(reopened).await;
    assert!(html.contains("used already"), "{html}");
    assert!(!shows(&html, PASSWORD_FIELD), "{html}");
    assert!(html.contains("/ui/realms/acme/forgot-password"), "{html}");
}

#[tokio::test]
async fn an_expired_second_step_leads_back_to_the_realm() {
    let (rig, user) = Rig::with_user(RealmConfig::default()).await;
    rig.set_password(&user);
    rig.add_totp(&user);
    let mut browser = rig.browser();
    rig.sign_in(&mut browser, PASSWORD).await;
    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..Default::default()
    };
    rig.h
        .identity()
        .update_user(&rig.realm, &user, &disable)
        .expect("the pending sign-in ends");
    for page in [
        "/ui/mfa-challenge",
        "/ui/mfa-recovery",
        "/ui/mfa-otp-challenge",
        "/ui/mfa-passkey-challenge",
        "/ui/mfa-enroll-required",
    ] {
        let back = browser.get(page).await;
        assert_eq!(location(&back).as_deref(), Some(LOGIN), "{page}");
    }
    let code = [("code".to_string(), "000000".to_string())];
    let closed = body_text(browser.post_form("/ui/mfa-challenge", &code).await).await;
    assert!(closed.contains(LOGIN), "{closed}");
}

#[tokio::test]
async fn an_application_can_fill_in_the_address() {
    let rig = Rig::new(RealmConfig::default()).await;
    let page = format!("{LOGIN}?login_hint=ana%40example.com");
    let html = body_text(rig.browser().get(&page).await).await;
    assert!(html.contains("value=\"ana@example.com\""), "{html}");
    let asked = format!("{APP}&login_hint=ana%40example.com");
    let asked: String = form_urlencoded::byte_serialize(asked.as_bytes()).collect();
    let page = format!("{LOGIN}?return_to={asked}");
    let html = body_text(rig.browser().get(&page).await).await;
    assert!(html.contains("value=\"ana@example.com\""), "{html}");
    let page = format!("{LOGIN}?login_hint=%22%3E%3Cscript%3E");
    let html = body_text(rig.browser().get(&page).await).await;
    assert!(!html.contains("\"><script>"), "{html}");
    let page = format!("{LOGIN}?login_hint={}", "a".repeat(300));
    let html = body_text(rig.browser().get(&page).await).await;
    assert!(!html.contains(&"a".repeat(300)));
}

#[tokio::test]
async fn an_open_realm_signs_up_by_mailed_link_as_before() {
    let config = RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..ways(&["magic_link"])
    };
    let rig = Rig::new(config).await;
    ask_for_link(&mut rig.browser(), "new@example.com", None).await;
    let mut browser = rig.browser();
    let done = follow(&mut browser, &rig.mailed_link().await).await;
    assert_eq!(location(&done).as_deref(), Some("/ui"));
}

#[tokio::test]
async fn the_right_password_of_an_unverified_account_is_one_refused_sign_in() {
    let (rig, user) = Rig::with_user(RealmConfig::default()).await;
    rig.set_password(&user);
    let waiting = UpdateUserRequest {
        status: Some(UserStatus::PendingVerification),
        ..Default::default()
    };
    rig.h
        .identity()
        .update_user(&rig.realm, &user, &waiting)
        .expect("the address waits for its proof");
    let answer = rig.sign_in(&mut rig.browser(), PASSWORD).await;
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);

    let mut query = hearth::audit::AuditQuery::for_realm(rig.realm.clone());
    query.action = Some(hearth::audit::AuditAction::LoginFailed);
    let events = rig.h.audit_arc().query(&query).expect("audit log");
    assert_eq!(events.len(), 1, "got: {events:?}");
    assert_eq!(events[0].resource_id, user.as_uuid().to_string());
    let details = events[0].metadata.as_ref().expect("details");
    assert_eq!(details["method"], "password");
    assert_eq!(details["reason"], "account_unverified");
    assert!(details["ip"].is_string(), "got: {details:?}");
}

#[tokio::test]
async fn too_many_registrations_answer_429() {
    const PAGE: &str = "/ui/realms/acme/register";
    let config = RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..ways(&["magic_link"])
    };
    let rig = Rig::new(config).await;
    let register = async |email: String| {
        let mut browser = rig.browser();
        let mut fields = open_form(&mut browser, PAGE, PAGE).await;
        fields.push(("email".to_string(), email));
        fields.push(("first_name".to_string(), "Ana".to_string()));
        fields.push(("last_name".to_string(), "Owner".to_string()));
        browser.post_form(PAGE, &fields).await
    };
    for n in 0..10 {
        let accepted = register(format!("new-{n}@example.com")).await;
        assert!(!accepted.status().is_client_error(), "{n}: {accepted:?}");
    }
    let refused = register("eleventh@example.com".to_string()).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    let page = body_text(refused).await;
    assert!(page.contains("Too many registration attempts"), "{page}");
}

#[tokio::test]
async fn a_strangers_password_does_not_outlive_an_accepted_invitation() {
    let open = RealmConfig {
        registration_policy: Some(RegistrationPolicy::Open),
        ..RealmConfig::default()
    };
    let rig = Rig::new(open).await;
    rig.h
        .identity()
        .register_user(
            &rig.realm,
            &hearth::identity::RegisterUserRequest {
                email: ANA.to_string(),
                display_name: String::new(),
                first_name: "Some".to_string(),
                last_name: "Stranger".to_string(),
                password: CleartextPassword::from_string(PASSWORD.to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect("the stranger registers and never opens the mail");
    rig.configure(ways(&["magic_link"]));

    let link = rig.invite(ANA);
    let page = "/ui/realms/acme/accept-invitation";
    let mut browser = rig.browser();
    browser.get(&link).await;
    let html = body_text(browser.get(page).await).await;
    assert!(!shows(&html, PASSWORD_FIELD), "{html}");
    let mut fields = hidden_fields(&html, page);
    fields.push(("first_name".to_string(), "Ana".to_string()));
    fields.push(("last_name".to_string(), "Owner".to_string()));
    let joined = browser.post_form(page, &fields).await;
    assert!(browser.has_cookie("hearth_ui_session"), "{joined:?}");

    rig.configure(RealmConfig::default());
    let mut stranger = rig.browser();
    let answer = rig.sign_in(&mut stranger, PASSWORD).await;
    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !stranger.has_cookie("hearth_ui_session"),
        "the stranger is signed in to the account of the invited person"
    );
}

#[tokio::test]
async fn a_failed_verification_mail_is_sent_again() {
    use hearth::core::{Clock, FakeClock, Timestamp};
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let h = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: ANA.to_string(),
                display_name: "Ana".to_string(),
                ..Default::default()
            },
        )
        .expect("user");
    let ask = || {
        h.identity()
            .request_verification_link(&realm, user.id(), false)
            .expect("answer")
            .is_some()
    };
    assert!(ask(), "first mail, delivered");
    clock.advance(61 * 60 * 1_000_000);
    assert!(ask(), "second mail");
    h.identity().verification_mail_not_sent(&realm, ANA);
    clock.advance(60 * 1_000_000);
    assert!(
        ask(),
        "the mail that was not sent is sent at the next sign-in"
    );
}
