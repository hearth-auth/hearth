use hearth_test_support::browser;
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::webauthn_helper::TestAuthenticator;

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use browser::{body_text, hidden_fields, location, Browser};
use hearth::audit::{AuditAction, AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SessionId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, ClientTrustLevel, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, RegisterClientRequest,
    SessionContext, TokenExchangeRequest, UpdateUserRequest, UserStatus, WebAuthnAttestationPolicy,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, RetryClass, StorageConfig};

const COOKIE_SECRET: [u8; 32] = [23; 32];
const PASSWORD: &str = "the-account-pages-1";
const EMAIL: &str = "ann@example.com";
const PRODUCT: &str = "Acme & Söhne";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CALLBACK: &str = "https://notes.example.com/cb";

struct Rig {
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    storage: Arc<HookedStorage>,
    realm: RealmId,
    user: UserId,
    session: SessionId,
    browser: Browser,
}

fn rig(config: RealmConfig) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir").keep();
    let storage = Arc::new(HookedStorage::new(Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.clone())).expect("storage"),
    )));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&audit),
    );
    let identity: Arc<dyn IdentityEngine> = Arc::new(engine.expect("identity engine"));
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
    ));
    let request = CreateRealmRequest {
        name: "acme".to_string(),
        config: Some(config),
    };
    let realm = identity.create_realm(&request).expect("realm").id().clone();
    let request = CreateUserRequest {
        email: EMAIL.to_string(),
        display_name: "Ann".to_string(),
        ..CreateUserRequest::default()
    };
    let user = identity.create_user(&realm, &request).expect("user");
    let user = user.id().clone();
    identity
        .set_password(&realm, &user, &password(PASSWORD))
        .expect("password");
    let active = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    identity.update_user(&realm, &user, &active).expect("user");
    let session = identity
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session")
        .id()
        .clone();
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let onboarding = OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::new(email.expect("email service")),
        dir,
    );
    let secret = CookieSecret::from_bytes(COOKIE_SECRET);
    let cookies = web::auth::session_cookies(&secret, &realm, &session, false);
    let names = HashMap::from([(realm.as_uuid().to_string(), PRODUCT.to_string())]);
    let mut browser = Browser::new(web::router(
        WebState::new(
            Arc::clone(&identity),
            rbac,
            Arc::clone(&audit),
            Arc::new(onboarding),
            secret,
            None,
            clock,
        )
        .with_realm_product_names(names),
    ));
    browser.accept_set_cookie(&cookies.session_cookie, "/ui/login");
    browser.accept_set_cookie(&cookies.csrf_cookie, "/ui/login");
    Rig {
        identity,
        audit,
        storage,
        realm,
        user,
        session,
        browser,
    }
}

fn password(value: &str) -> CleartextPassword {
    CleartextPassword::from_string(value.to_string())
}

fn only(methods: &[&str]) -> RealmConfig {
    RealmConfig {
        mfa_methods: Some(methods.iter().map(|m| (*m).to_string()).collect()),
        ..RealmConfig::default()
    }
}

impl Rig {
    async fn page(&mut self, path: &str) -> String {
        let answer = self.browser.get(path).await;
        assert_eq!(answer.status(), StatusCode::OK, "{path}");
        body_text(answer).await
    }

    async fn post(
        &mut self,
        page: &str,
        action: &str,
        typed: &[(&str, &str)],
    ) -> axum::response::Response {
        let html = self.page(page).await;
        let mut fields = hidden_fields(&html, action);
        let typed = typed.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        fields.extend(typed);
        self.browser.post_form(action, &fields).await
    }

    async fn begin_passkey(&mut self) -> (StatusCode, serde_json::Value) {
        let csrf = self.browser.cookie("hearth_ui_csrf").expect("csrf");
        let answer = self
            .browser
            .post_json(
                "/ui/account/passkeys/register-begin",
                &serde_json::json!({ "password": PASSWORD }),
                &[("x-csrf-token", &csrf)],
            )
            .await;
        let status = answer.status();
        let body = body_text(answer).await;
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body)),
        )
    }

    fn hold_a_passkey(&self) {
        let origin = "https://example.com";
        let key = TestAuthenticator::new("example.com");
        let options = hearth::identity::RegistrationOptions {
            rp_id: "example.com".to_string(),
            discoverable: true,
        };
        let challenge = self
            .identity
            .start_webauthn_registration(&self.realm, &self.user, &options)
            .expect("begin");
        let (client_data, attestation) =
            key.build_verified_registration_response(&challenge, origin);
        self.identity
            .complete_webauthn_registration(
                &self.realm,
                &self.user,
                &client_data,
                &attestation,
                origin,
                true,
                &hearth::identity::ClientExtensionResults::default(),
            )
            .expect("passkey");
    }

    fn hold_an_authenticator_app(&self) -> Vec<String> {
        let set_up = self
            .identity
            .enroll_totp(&self.realm, &self.user)
            .expect("enrol");
        self.identity
            .verify_totp_enrollment(&self.realm, &self.user, &totp_now(&set_up.secret_base32))
            .expect("confirm");
        set_up.recovery_codes.as_slice().to_vec()
    }

    fn events(&self, action: AuditAction) -> usize {
        let query = AuditQuery {
            action: Some(action),
            ..AuditQuery::for_realm(self.realm.clone())
        };
        self.audit.query(&query).expect("audit").len()
    }

    async fn sign_in_to(&mut self, app: &str) {
        let request = RegisterClientRequest {
            client_name: app.to_string(),
            redirect_uris: vec![CALLBACK.to_string()],
            grant_types: vec!["authorization_code".to_string()],
            trust_level: ClientTrustLevel::FirstParty,
            ..RegisterClientRequest::default()
        };
        let client = self
            .identity
            .register_client(&self.realm, &request)
            .expect("app")
            .client_id()
            .clone();
        let address = format!(
            "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fnotes.example.com%2Fcb\
             &response_type=code&scope=openid&state=s&code_challenge={PKCE_CHALLENGE}\
             &code_challenge_method=S256",
            client.as_uuid()
        );
        let next = location(&self.browser.get(&address).await).expect("callback");
        let code = next.split("code=").nth(1).expect("a code");
        let code = code.split('&').next().expect("code").to_string();
        self.identity
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client,
                    code,
                    redirect_uri: CALLBACK.to_string(),
                    code_verifier: Some(PKCE_VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("tokens");
    }
}

fn totp_now(secret_base32: &str) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("base32 secret");
    let step = u64::try_from(SystemClock.now().as_secs()).expect("time") / 30;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let offset = usize::from(hash[hash.len() - 1] & 0x0f);
    let bytes: [u8; 4] = hash[offset..offset + 4].try_into().expect("four bytes");
    let number = u32::from_be_bytes(bytes) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

#[tokio::test]
async fn a_realm_without_passkeys_offers_none_and_refuses_one() {
    let mut rig = rig(only(&["totp"]));
    assert!(!rig
        .page("/ui/account")
        .await
        .contains("passkey-register-btn"));
    let (status, body) = rig.begin_passkey().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error_code"], "HEARTH_MFA_METHOD_NOT_ALLOWED");
    assert!(body["error_description"].is_string(), "{body}");
}

#[tokio::test]
async fn a_passkey_that_the_realm_no_longer_allows_can_still_be_deleted() {
    let mut rig = rig(RealmConfig::default());
    rig.hold_a_passkey();
    let config = only(&["totp"]);
    let update = hearth::identity::UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    rig.identity
        .update_realm(&rig.realm, &update)
        .expect("realm");
    let page = rig.page("/ui/account").await;
    assert!(page.contains("data-passkey-delete"));
    assert!(!page.contains("passkey-register-btn"));
}

#[tokio::test]
async fn a_realm_that_forbids_none_asks_the_browser_for_an_attestation() {
    for (allow_none, wanted) in [(true, "none"), (false, "direct")] {
        let mut rig = rig(RealmConfig {
            webauthn_attestation: Some(WebAuthnAttestationPolicy {
                allow_none,
                aaguid_allowlist: vec![],
                require_prf: false,
                require_large_blob: false,
            }),
            ..RealmConfig::default()
        });
        assert!(rig
            .page("/ui/account")
            .await
            .contains("passkey-register-btn"));
        let (status, body) = rig.begin_passkey().await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["attestation"], wanted, "allow_none: {allow_none}");
    }
}

#[tokio::test]
async fn a_person_without_admin_rights_lands_on_the_account_page() {
    let mut rig = rig(RealmConfig::default());
    let answer = rig.browser.get("/ui").await;
    assert_eq!(location(&answer).as_deref(), Some("/ui/account"));
    let page = rig.page("/ui/account").await;
    for link in ["/ui/account/applications", "/ui/account/linked-accounts"] {
        assert!(page.contains(&format!("href=\"{link}\"")), "no {link}");
        rig.page(link).await;
    }
    assert!(!page.contains(">Dashboard<"), "a link to the console");
}

#[tokio::test]
async fn the_list_of_connected_apps_has_one_address() {
    let mut rig = rig(RealmConfig::default());
    let old = rig.browser.get("/ui/account/consents").await;
    assert_eq!(location(&old).as_deref(), Some("/ui/account/applications"));
    assert!(rig
        .page("/ui/account/applications")
        .await
        .contains("Connected apps"));
}

#[tokio::test]
async fn the_authenticator_app_shows_the_name_of_the_product() {
    let mut rig = rig(RealmConfig::default());
    let start = "otpauth://totp/Acme%20%26%20S%C3%B6hne:ann@example.com?secret=";
    let issuer = "issuer=Acme%20%26%20S%C3%B6hne&";
    let page = |html: String| html.replace("&amp;", "&").replace("&#38;", "&");
    let first = page(rig.page("/ui/account/totp").await);
    let wrong = [("password", PASSWORD), ("code", "000000")];
    let answer = rig
        .post("/ui/account/totp", "/ui/account/totp/activate", &wrong)
        .await;
    let again = page(body_text(answer).await);
    for (place, html) in [("first page", first), ("after a wrong code", again)] {
        assert!(html.contains(start), "{place}");
        assert!(html.contains(issuer), "{place}");
    }
}

#[tokio::test]
async fn a_recovery_code_works_however_it_is_typed() {
    let rig = rig(RealmConfig::default());
    let codes = rig.hold_an_authenticator_app();
    let typed = [
        codes[0].to_lowercase(),
        format!("{} {}", &codes[1][..8], &codes[1][8..]),
        format!(" {}-{}\n", &codes[2][..4], &codes[2][4..]),
    ];
    for code in &typed {
        rig.identity
            .verify_recovery_code(&rig.realm, &rig.user, code)
            .unwrap_or_else(|e| panic!("{code:?}: {e}"));
    }
    for used in &typed {
        assert!(rig
            .identity
            .verify_recovery_code(&rig.realm, &rig.user, used)
            .is_err_and(|e| matches!(e, hearth::identity::IdentityError::InvalidMfaCode)));
    }
}

#[tokio::test]
async fn the_sign_in_of_an_app_names_the_app() {
    let mut rig = rig(RealmConfig::default());
    rig.sign_in_to("Acme Notes").await;
    let request = SessionContext {
        device_label: Some("Another laptop".to_string()),
        ..SessionContext::default()
    };
    rig.identity
        .create_session(&rig.realm, &rig.user, &request)
        .expect("another sign-in");
    let page = rig.page("/ui/account/sessions").await;
    let app = page.find("Acme Notes").expect("the name of the app");
    let browser = page
        .find(&rig.session.as_uuid().to_string())
        .expect("this browser");
    let other = page.find("Another laptop").expect("the other sign-in");
    assert_eq!(page.matches("Unknown device").count(), 1, "the browser");
    assert!(app > browser, "the app stands below its browser");
    assert!(
        other < browser || other > app,
        "nothing stands between them"
    );
}

#[tokio::test]
async fn a_passkey_counts_as_a_second_step_on_the_account_page() {
    let mut rig = rig(RealmConfig::default());
    assert!(rig.page("/ui/account").await.contains("MFA is not enabled"));
    rig.hold_a_passkey();
    let page = rig.page("/ui/account").await;
    assert!(!page.contains("MFA is not enabled"));
    assert!(page.contains("passkey protects"), "{page}");
}

#[tokio::test]
async fn a_long_address_wraps() {
    let mut rig = rig(RealmConfig::default());
    for path in ["/ui/account", "/ui/account/email"] {
        let page = rig.page(path).await;
        let shown = format!(">{EMAIL}<");
        let main = page.split_once("<main").expect("the page").1;
        let (before, _) = main.split_once(&shown).expect("the address");
        let tag = &before[before.rfind('<').expect("a tag")..];
        assert!(tag.contains("break-all"), "{path}: {tag}");
    }
}

#[tokio::test]
async fn a_refused_password_change_is_not_recorded_as_a_change() {
    let mut rig = rig(RealmConfig::default());
    let before = rig.events(AuditAction::CredentialChanged);
    let set = rig.events(AuditAction::CredentialSet);
    let refused = [
        ("current_password", "not-the-password"),
        ("new_password", "another-password-2"),
        ("confirm_password", "another-password-2"),
    ];
    let short = [
        ("current_password", PASSWORD),
        ("new_password", "short"),
        ("confirm_password", "short"),
    ];
    for typed in [refused, short] {
        let answer = rig
            .post("/ui/account", "/ui/account/password", &typed)
            .await;
        assert!(body_text(answer).await.contains("password-change-error"));
    }
    assert_eq!(rig.events(AuditAction::CredentialChanged), before);
    assert_eq!(rig.events(AuditAction::CredentialSet), set);
}

#[tokio::test]
async fn a_sign_out_that_failed_says_so_and_can_be_repeated() {
    let mut rig = rig(RealmConfig::default());
    let html = rig.page("/ui/account").await;
    let fields = hidden_fields(&html, "/ui/logout");
    let signed_in = |rig: &Rig| {
        let session = rig.identity.get_session(&rig.realm, &rig.session);
        session.expect("read").is_some()
    };

    rig.storage.refuse_writes(0..1000);
    let failed = rig.browser.post_form("/ui/logout", &fields).await;
    assert!(rig.storage.end_outage());
    assert!(failed.status().is_server_error(), "{}", failed.status());
    assert!(rig.browser.has_cookie("hearth_ui_session"));
    assert!(signed_in(&rig));

    let again = rig.browser.post_form("/ui/logout", &fields).await;
    let next = location(&again).expect("the sign-in page");
    assert!(next.contains("/login"), "{next}");
    assert!(!rig.browser.has_cookie("hearth_ui_session"));
    assert!(!signed_in(&rig));
}

#[tokio::test]
async fn an_app_whose_removal_was_done_is_not_reported_as_kept() {
    let mut rig = rig(RealmConfig::default());
    let codes = rig.hold_an_authenticator_app();
    let html = rig.page("/ui/account/totp").await;
    let mut fields = hidden_fields(&html, "/ui/account/totp/disable");
    fields.push(("current_totp_code".to_string(), codes[0].clone()));
    let storage = Arc::clone(&rig.storage);
    rig.storage.after_next_write("mfa:totp:", move || {
        let last = Arc::clone(&storage);
        storage.after_next_write("mfa:totp:", move || {
            last.cut_off_writes_of("audit:", RetryClass::Unavailable);
        });
    });
    let answer = rig
        .browser
        .post_form("/ui/account/totp/disable", &fields)
        .await;
    rig.storage.assert_hook_ran();
    assert!(!rig
        .identity
        .mfa_enabled(&rig.realm, &rig.user)
        .expect("read"));
    let next = location(&answer).expect("the sign-in page");
    assert!(next.contains("notice=totp_removed"), "{next}");
}

const SIGN_OUT_OTHERS: &str = "/ui/account/sessions/revoke-others";

async fn turn_the_app_on(rig: &mut Rig) -> String {
    let html = rig.page("/ui/account/totp").await;
    let start = html.find("secret=").expect("secret") + "secret=".len();
    let secret: String = html[start..]
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let mut fields = hidden_fields(&html, "/ui/account/totp/activate");
    fields.push(("password".to_string(), PASSWORD.to_string()));
    fields.push(("code".to_string(), totp_now(&secret)));
    let answer = rig
        .browser
        .post_form("/ui/account/totp/activate", &fields)
        .await;
    location(&answer).expect("the app is on")
}

#[tokio::test]
async fn a_new_second_factor_offers_to_sign_out_the_other_devices() {
    let mut rig = rig(RealmConfig::default());
    let other = rig
        .identity
        .create_session(&rig.realm, &rig.user, &SessionContext::default())
        .expect("another device")
        .id()
        .clone();
    assert!(!rig.page("/ui/account").await.contains(SIGN_OUT_OTHERS));

    let next = turn_the_app_on(&mut rig).await;
    let live = |rig: &Rig, id: &SessionId| {
        let found = rig.identity.get_session(&rig.realm, id).expect("lookup");
        found.is_some()
    };
    assert!(live(&rig, &other), "nobody is signed out without a yes");
    rig.post(&next, SIGN_OUT_OTHERS, &[]).await;
    assert!(!live(&rig, &other), "the other device");
    assert!(live(&rig, &rig.session), "this device");
}

#[tokio::test]
async fn a_new_second_factor_offers_nothing_when_no_other_device_is_signed_in() {
    let mut rig = rig(RealmConfig::default());
    let next = turn_the_app_on(&mut rig).await;
    assert!(!rig.page(&next).await.contains(SIGN_OUT_OTHERS));
}

#[tokio::test]
async fn a_password_change_refuses_the_current_password() {
    let mut rig = rig(RealmConfig::default());
    let change = [
        ("current_password", PASSWORD),
        ("new_password", PASSWORD),
        ("confirm_password", PASSWORD),
    ];
    let answer = rig
        .post("/ui/account", "/ui/account/password", &change)
        .await;
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(body_text(answer)
        .await
        .contains("different from your current one"));
    let session = rig.identity.get_session(&rig.realm, &rig.session);
    assert!(session.expect("lookup").is_some(), "nothing was changed");
}

#[tokio::test]
async fn a_password_change_is_recorded_once_and_names_the_user() {
    let mut rig = rig(RealmConfig::default());
    let set = rig.events(AuditAction::CredentialSet);
    let change = [
        ("current_password", PASSWORD),
        ("new_password", "another-password-2"),
        ("confirm_password", "another-password-2"),
    ];
    rig.post("/ui/account", "/ui/account/password", &change)
        .await;
    assert_eq!(rig.events(AuditAction::CredentialSet), set);
    let query = AuditQuery {
        action: Some(AuditAction::CredentialChanged),
        ..AuditQuery::for_realm(rig.realm.clone())
    };
    let changed = rig.audit.query(&query).expect("audit");
    let actors: Vec<_> = changed.iter().map(|event| event.actor.clone()).collect();
    assert_eq!(actors, [rig.user.as_uuid().to_string()]);
}
