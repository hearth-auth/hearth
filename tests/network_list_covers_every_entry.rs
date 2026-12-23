use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{ClientId, RealmId, SessionId, TrustedProxies, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CidrPolicy, CleartextPassword, ClientTrustLevel, CreateRealmRequest, CreateUserRequest,
    DeviceAuthorizationRequest, IdentityError, OidcTokenResponse, RealmConfig,
    RegisterClientRequest, RequiredAction, SessionContext, TokenExchangeRequest,
    UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::{router as http_router, AppState};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth_test_support::browser::{body_text, hidden_fields, location, Browser};
use hearth_test_support::common::TestHarness;
use tower::ServiceExt as _;

const REALM: &str = "office";
const EMAIL: &str = "user@example.com";
const OLD_PASSWORD: &str = "network-list-horse-staple";
const NEW_PASSWORD: &str = "network-list-other-staple";
const PROXY: &str = "127.0.0.1";
const OFFICE: &str = "198.51.100.7";
const CAFE: &str = "203.0.113.9";
const UNREADABLE: &str = "unknown";
const BRANCH: &str = "198.51.100.200";
const REFUSED: [&str; 3] = [CAFE, UNREADABLE, ""];
const CALLBACK: &str = "https://app.example.com/cb";
const VERIFIER: &str = "network-list-verifier-network-list-verifier";
const FORWARDED: &str = "x-forwarded-for";
const TOTP_SET_UP: &str = "/ui/mfa-enroll-required";
const TOTP_ACTIVATE: &str = "/ui/mfa-enroll-required/activate";
const SESSION: &str = "hearth_ui_session";

struct Rig {
    h: TestHarness,
    realm: RealmId,
    user: UserId,
    web: axum::Router,
    api: axum::Router,
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

fn proxies() -> TrustedProxies {
    TrustedProxies::parse([PROXY]).expect("trusted proxies")
}

async fn rig(mfa_required: bool) -> Rig {
    let h = TestHarness::in_process().await.expect("harness");
    let ids = h.identity();
    let realm = ids
        .create_realm(&CreateRealmRequest {
            name: REALM.to_string(),
            config: Some(RealmConfig {
                mfa_required: Some(mfa_required).into(),
                cidr_policy: Some(CidrPolicy {
                    allow: vec!["198.51.100.0/24".to_string(), PROXY.to_string()],
                    deny: Vec::new(),
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = ids
        .create_user(
            &realm,
            &CreateUserRequest {
                email: EMAIL.to_string(),
                display_name: "Office User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();
    ids.set_password(&realm, &user, &password(OLD_PASSWORD))
        .expect("set password");
    ids.update_user(
        &realm,
        &user,
        &UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..Default::default()
        },
    )
    .expect("activate");
    let email = Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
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
        email,
        tempfile::tempdir().expect("tempdir").keep(),
    ));
    let web = web::router(
        WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            onboarding,
            CookieSecret::from_bytes([61u8; 32]),
            None,
            h.clock_arc(),
        )
        .with_trusted_proxies(proxies()),
    );
    let api = http_router(Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_trusted_proxies(proxies()),
    ));
    Rig {
        h,
        realm,
        user,
        web,
        api,
    }
}

fn authorize_url(client: &ClientId, extra: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, VERIFIER.as_bytes());
    format!(
        "/oauth/authorize?response_type=code&client_id={}&scope=openid&state=s1\
         &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&nonce={}\
         &code_challenge={}&code_challenge_method=S256{extra}",
        client.as_uuid(),
        uuid::Uuid::new_v4().simple(),
        data_encoding::BASE64URL_NOPAD.encode(digest.as_ref()),
    )
}

impl Rig {
    fn set_list(&self, allow: &[&str]) {
        let policy = CidrPolicy {
            allow: allow.iter().map(ToString::to_string).collect(),
            deny: Vec::new(),
        };
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        cidr_policy: Some(policy),
                        ..RealmConfig::default()
                    }),
                    ..Default::default()
                },
            )
            .expect("update the list");
    }

    fn client(&self, grant: &str) -> ClientId {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "Office App".to_string(),
                    redirect_uris: vec![CALLBACK.to_string()],
                    grant_types: vec![grant.to_string(), "refresh_token".to_string()],
                    trust_level: ClientTrustLevel::FirstParty,
                    ..Default::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    async fn signed_in(&self, address: &str) -> Browser {
        let mut browser = self.browser(address);
        self.open_magic_link(&mut browser).await;
        assert!(browser.has_cookie(SESSION));
        browser
    }

    fn session_is_live(&self, browser: &Browser) -> bool {
        let cookie = browser.cookie(SESSION).expect("session cookie");
        let id = cookie.split('.').next().expect("session id");
        let id = SessionId::new(uuid::Uuid::parse_str(id).expect("uuid"));
        self.h
            .identity()
            .get_session(&self.realm, &id)
            .expect("read session")
            .is_some()
    }

    async fn code(&self, browser: &mut Browser, client: &ClientId) -> String {
        let url = format!("/ui/realms/{REALM}{}", authorize_url(client, ""));
        let callback = location(&browser.get(&url).await).expect("redirect to the app");
        callback
            .split(['?', '&'])
            .find_map(|part| part.strip_prefix("code="))
            .unwrap_or_else(|| panic!("no code in {callback}"))
            .to_string()
    }

    async fn code_tokens(&self, browser: &mut Browser, client: &ClientId) -> OidcTokenResponse {
        let code = self.code(browser, client).await;
        self.h
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client.clone(),
                    code,
                    redirect_uri: CALLBACK.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange")
    }

    async fn device_tokens(&self, browser: &mut Browser, client: &ClientId) -> OidcTokenResponse {
        let ids = self.h.identity();
        let started = ids
            .device_authorize(
                &self.realm,
                &DeviceAuthorizationRequest {
                    client_id: client.clone(),
                    scope: Some("openid".to_string()),
                    resource: None,
                },
            )
            .expect("start device flow");
        let csrf = browser.cookie("hearth_ui_csrf").expect("csrf cookie");
        let fields = [
            ("user_code", started.user_code.as_str()),
            ("decision", "approve"),
            ("csrf_token", csrf.as_str()),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()));
        browser.post_form("/ui/device", &fields).await;
        ids.poll_device_token(&self.realm, &started.device_code, client, None, None)
            .expect("device tokens")
    }

    fn refusals(&self) -> Vec<serde_json::Value> {
        let mut query = AuditQuery::for_realm(self.realm.clone());
        query.action = Some(AuditAction::LoginFailed);
        self.h
            .audit()
            .query(&query)
            .expect("audit query")
            .iter()
            .filter_map(|event| event.metadata.as_ref())
            .map(|metadata| serde_json::to_value(metadata).expect("JSON"))
            .filter(|metadata| metadata["reason"] == "network_policy")
            .collect()
    }

    fn refused_addresses(&self) -> Vec<String> {
        self.refusals()
            .iter()
            .map(|metadata| metadata["ip"].as_str().unwrap_or("none").to_string())
            .collect()
    }

    fn browser(&self, address: &str) -> Browser {
        let mut browser = Browser::new(self.web.clone());
        browser.set_header(FORWARDED, address);
        browser
    }

    fn password_is(&self, text: &str) -> bool {
        self.h
            .identity()
            .verify_password(&self.realm, &self.user, &password(text))
            .expect("verify password")
    }

    fn mfa_enabled(&self) -> bool {
        self.h
            .identity()
            .mfa_enabled(&self.realm, &self.user)
            .expect("mfa state")
    }

    async fn open_mailed_link(&self, browser: &mut Browser, page: &str, token: &str) -> String {
        browser.get(&format!("{page}?token={token}")).await;
        body_text(browser.get(page).await).await
    }

    async fn open_magic_link(&self, browser: &mut Browser) -> Option<String> {
        let page = format!("/ui/realms/{REALM}/magic-link");
        let link = self
            .h
            .identity()
            .request_magic_link(&self.realm, EMAIL)
            .expect("magic link");
        let html = self.open_mailed_link(browser, &page, link.token()).await;
        location(&browser.post_form(&page, &hidden_fields(&html, &page)).await)
    }

    async fn api_status(&self, address: &str, path: &str, body: serde_json::Value) -> StatusCode {
        self.api_answer(address, path, body).await.status()
    }

    async fn api_answer(&self, address: &str, path: &str, body: serde_json::Value) -> Response {
        let request = Request::post(path)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("content-type", "application/json")
            .header(FORWARDED, address)
            .body(Body::from(body.to_string()))
            .expect("request");
        self.api.clone().oneshot(request).await.expect("response")
    }
}

fn totp_code(secret_base32: &str, unix_secs: i64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("base32 secret");
    let step = u64::try_from(unix_secs / 30).expect("time");
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = ring::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let n = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", n % 1_000_000)
}

#[tokio::test]
async fn every_sign_in_and_recovery_page_checks_the_address() {
    let rig = rig(false).await;
    for page in [
        "login",
        "forgot-password",
        "forgot-password/sent",
        "reset-password",
        "magic-link",
        "register",
        "register/sent",
        "verify-email",
        "accept-invitation",
        "login/passkey-begin",
    ] {
        for prefix in ["/ui".to_string(), format!("/ui/realms/{REALM}")] {
            let page = format!("{prefix}/{page}");
            for address in REFUSED {
                let status = rig.browser(address).get(&page).await.status();
                assert_eq!(status, StatusCode::FORBIDDEN, "{address} {page}");
            }
            let status = rig.browser(OFFICE).get(&page).await.status();
            assert_ne!(status, StatusCode::FORBIDDEN, "the office opens {page}");
        }
    }
}

#[tokio::test]
async fn a_password_reset_from_outside_changes_nothing() {
    let rig = rig(false).await;
    let page = format!("/ui/realms/{REALM}/reset-password");
    let token = rig
        .h
        .identity()
        .request_password_reset(&rig.realm, EMAIL)
        .expect("request reset")
        .expect("reset token");
    let mut browser = rig.browser(OFFICE);
    let html = rig.open_mailed_link(&mut browser, &page, &token).await;
    let mut fields = hidden_fields(&html, &page);
    fields.push(("password".to_string(), NEW_PASSWORD.to_string()));
    fields.push(("password_confirm".to_string(), NEW_PASSWORD.to_string()));

    for address in REFUSED {
        browser.set_header(FORWARDED, address);
        let refused = browser.post_form(&page, &fields).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{address}");
        assert!(rig.password_is(OLD_PASSWORD), "{address}: password kept");
    }
    browser.set_header(FORWARDED, OFFICE);
    browser.post_form(&page, &fields).await;
    assert!(rig.password_is(NEW_PASSWORD), "the link still works inside");
}

#[tokio::test]
async fn totp_set_up_from_outside_changes_nothing() {
    let rig = rig(true).await;
    let mut browser = rig.browser(OFFICE);
    let to = rig.open_magic_link(&mut browser).await;
    assert_eq!(to.as_deref(), Some(TOTP_SET_UP));
    let html = body_text(browser.get(TOTP_SET_UP).await).await;
    let marker = "break-all\">";
    let start = html.find(marker).expect("TOTP secret") + marker.len();
    let secret = html[start..].split('<').next().expect("secret").trim();
    let mut fields = hidden_fields(&html, TOTP_ACTIVATE);
    let code = totp_code(secret, rig.h.clock_arc().now().as_secs());
    fields.push(("code".to_string(), code));

    for address in REFUSED {
        browser.set_header(FORWARDED, address);
        let page = browser.get(TOTP_SET_UP).await;
        assert_eq!(page.status(), StatusCode::FORBIDDEN, "{address}");
        let refused = browser.post_form(TOTP_ACTIVATE, &fields).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{address}");
        assert!(!rig.mfa_enabled(), "{address}: nothing is set up");
    }
    browser.set_header(FORWARDED, OFFICE);
    browser.post_form(TOTP_ACTIVATE, &fields).await;
    assert!(rig.mfa_enabled(), "the same set-up ends inside");
    assert!(browser.has_cookie(SESSION));
}

#[tokio::test]
async fn a_pending_action_page_checks_the_address() {
    const PAGE: &str = "/required-action/UPDATE_PASSWORD";
    let rig = rig(false).await;
    rig.h
        .identity()
        .update_user(
            &rig.realm,
            &rig.user,
            &UpdateUserRequest {
                add_required_actions: vec![RequiredAction::UpdatePassword],
                ..Default::default()
            },
        )
        .expect("add the action");
    let mut browser = rig.browser(OFFICE);
    let to = rig.open_magic_link(&mut browser).await;
    assert_eq!(to.as_deref(), Some(PAGE));
    assert_eq!(browser.get(PAGE).await.status(), StatusCode::OK);
    for address in REFUSED {
        browser.set_header(FORWARDED, address);
        let refused = browser.get(PAGE).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{address}");
        let refused = browser.post_form(PAGE, &[]).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{address}");
    }
}

#[tokio::test]
async fn the_sign_in_api_checks_the_address() {
    let rig = rig(false).await;
    let magic = format!("/v1/{REALM}/auth/magic-link");
    for (path, body) in [
        ("/webauthn/auth/begin", serde_json::json!({})),
        (
            "/webauthn/auth/complete",
            serde_json::json!({
                "credential_id": "AA", "client_data_json": "AA",
                "authenticator_data": "AA", "signature": "AA", "origin": "http://x",
            }),
        ),
        (magic.as_str(), serde_json::json!({"email": EMAIL})),
    ] {
        for address in REFUSED {
            let status = rig.api_status(address, path, body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{address} {path}");
        }
        let status = rig.api_status(OFFICE, path, body).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "the office reaches {path}");
        assert_ne!(status, StatusCode::NOT_FOUND, "{path} exists");
    }
}

#[tokio::test]
async fn a_sign_in_without_an_address_gets_no_session() {
    let rig = rig(false).await;
    let open = |ip: Option<&str>| {
        rig.h.identity().create_session(
            &rig.realm,
            &rig.user,
            &SessionContext {
                ip_address: ip.map(str::to_string),
                ..SessionContext::default()
            },
        )
    };
    for address in [None, Some(UNREADABLE), Some(CAFE)] {
        assert!(
            matches!(
                open(address),
                Err(hearth::identity::IdentityError::Unauthorized)
            ),
            "{address:?}"
        );
    }
    open(Some(OFFICE)).expect("the office signs in");
}

#[tokio::test]
async fn a_live_session_ends_at_its_next_use_from_a_refused_address() {
    for page in ["account", "device", "oauth/consent", "scoped", "bare"] {
        let rig = rig(false).await;
        let client = rig.client("authorization_code");
        let page = match page {
            "scoped" => format!("/ui/realms/{REALM}{}", authorize_url(&client, "")),
            "bare" => format!("/ui{}", authorize_url(&client, "")),
            page => format!("/ui/{page}"),
        };
        for address in REFUSED {
            let mut browser = rig.signed_in(OFFICE).await;
            browser.set_header(FORWARDED, address);
            let refused = browser.get(&page).await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{address} {page}");
            let html = body_text(refused).await;
            assert!(
                html.contains(&format!("href=\"/ui/realms/{REALM}/login\"")),
                "the page leads back to the sign-in: {html}"
            );
            assert!(!rig.session_is_live(&browser), "{address} {page}: ended");
        }
    }
}

#[tokio::test]
async fn a_silent_request_from_a_refused_address_answers_login_required() {
    let rig = rig(false).await;
    let client = rig.client("authorization_code");
    for prefix in ["/ui".to_string(), format!("/ui/realms/{REALM}")] {
        let mut browser = rig.signed_in(OFFICE).await;
        browser.set_header(FORWARDED, CAFE);
        let url = format!("{prefix}{}", authorize_url(&client, "&prompt=none"));
        let to = location(&browser.get(&url).await).expect("answer to the app");
        assert!(to.starts_with(CALLBACK), "{to}");
        assert!(to.contains("error=login_required"), "{to}");
        assert!(!rig.session_is_live(&browser));
    }

    let mut browser = rig.signed_in(OFFICE).await;
    browser.set_header(FORWARDED, CAFE);
    rig.h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "second".to_string(),
            config: None,
        })
        .expect("a second realm");
    let url = format!("/ui{}", authorize_url(&client, "&prompt=none"));
    let to = location(&browser.get(&url).await).expect("the session names the realm");
    assert!(to.contains("error=login_required"), "{to}");
}

#[tokio::test]
async fn a_realm_without_a_list_still_limits_an_unreadable_address() {
    let rig = rig(false).await;
    rig.set_list(&[]);
    let page = format!("/ui/realms/{REALM}/login");
    let mut browser = rig.browser(UNREADABLE);
    let html = body_text(browser.get(&page).await).await;
    let mut fields = hidden_fields(&html, &page);
    fields.push(("password".to_string(), "wrong".to_string()));
    let limited = || {
        rig.h
            .identity()
            .check_ip_login_rate_limit(&rig.realm, PROXY)
    };
    for n in 0..10 {
        limited().expect("the proxy's address is still under the limit");
        let mut attempt = fields.clone();
        attempt.push(("email".to_string(), format!("nobody-{n}@example.com")));
        browser.post_form(&page, &attempt).await;
    }
    assert!(matches!(limited(), Err(IdentityError::RateLimited)));
}

#[tokio::test]
async fn a_stricter_list_ends_an_app_session_at_its_next_refresh() {
    let rig = rig(false).await;
    let app = rig.client("authorization_code");
    let tv = rig.client("urn:ietf:params:oauth:grant-type:device_code");
    let mut browser = rig.signed_in(OFFICE).await;
    browser.set_header(FORWARDED, BRANCH);
    let ids = rig.h.identity();

    let refresh = |token: &str| {
        ids.refresh_tokens(&rig.realm, token, None, None)
            .map(|pair| pair.refresh_token().to_string())
    };
    let mut tokens = Vec::new();
    for issued in [
        rig.code_tokens(&mut browser, &app).await,
        rig.device_tokens(&mut browser, &tv).await,
    ] {
        tokens.push(refresh(issued.refresh_token()).expect("the branch is on the list"));
    }
    rig.set_list(&[BRANCH]);
    for token in &mut tokens {
        *token = refresh(token).expect("the address of the approval counts, not of the sign-in");
    }
    rig.set_list(&[OFFICE]);
    for token in &tokens {
        assert!(matches!(
            refresh(token),
            Err(IdentityError::InvalidGrant { .. })
        ));
    }
    rig.set_list(&[]);
    for token in &tokens {
        assert!(
            matches!(refresh(token), Err(IdentityError::TokenRevoked)),
            "the session has ended for good: {:?}",
            refresh(token)
        );
    }
    assert_eq!(rig.refused_addresses(), [BRANCH, BRANCH]);
    rig.set_list(&[OFFICE]);
    for token in &tokens {
        assert!(matches!(refresh(token), Err(IdentityError::TokenRevoked)));
    }
    let refused = rig.refusals();
    assert_eq!(refused.len(), 2, "an ended session adds no further event");
    for metadata in &refused {
        assert!(metadata["session"].is_string(), "{metadata}");
    }
}

#[tokio::test]
async fn a_refusal_is_in_the_audit_log_with_its_address() {
    let rig = rig(false).await;
    let page = format!("/ui/realms/{REALM}/login");
    rig.browser(CAFE).get(&page).await;
    rig.browser(OFFICE).get(&page).await;
    assert_eq!(rig.refused_addresses(), [CAFE]);
    let mut browser = rig.signed_in(OFFICE).await;
    browser.set_header(FORWARDED, UNREADABLE);
    browser.get("/ui/account").await;
    let mut refused = rig.refused_addresses();
    refused.sort();
    assert_eq!(refused, [CAFE, "none"]);
}

#[tokio::test]
async fn provider_sign_in_checks_the_address_before_anything_else() {
    let rig = rig(false).await;
    let realm = format!("/ui/realms/{REALM}/federation");
    let mut pages = vec![format!("{realm}/callback/x?state=a&code=b")];
    for prefix in ["/ui/federation", realm.as_str()] {
        pages.push(format!("{prefix}/begin?idp=x"));
        pages.push(format!("{prefix}/confirm-link"));
    }
    for page in pages {
        for address in REFUSED {
            let status = rig.browser(address).get(&page).await.status();
            assert_eq!(status, StatusCode::FORBIDDEN, "{address} {page}");
        }
        let status = rig.browser(OFFICE).get(&page).await.status();
        assert_ne!(status, StatusCode::FORBIDDEN, "the office opens {page}");
    }
    let saml = format!("/ui/realms/{REALM}/federation/saml");
    for address in REFUSED {
        let mut browser = rig.browser(address);
        let begin = browser.get(&format!("{saml}/begin?idp=x")).await;
        assert_eq!(begin.status(), StatusCode::FORBIDDEN, "{address}");
        let answer = [("SAMLResponse", "AA"), ("RelayState", "x")]
            .map(|(name, value)| (name.to_string(), value.to_string()));
        let acs = browser.post_form(&format!("{saml}/acs"), &answer).await;
        assert_eq!(acs.status(), StatusCode::FORBIDDEN, "{address}");
        let metadata = browser.get(&format!("{saml}/metadata")).await;
        assert_ne!(
            metadata.status(),
            StatusCode::FORBIDDEN,
            "the provider's server reads this"
        );
    }
}

#[tokio::test]
async fn the_list_checks_the_browser_and_never_the_apps_server() {
    let rig = rig(false).await;
    let client = rig.client("authorization_code");
    let mut browser = rig.signed_in(OFFICE).await;
    let code = rig.code(&mut browser, &client).await;
    let id = client.as_uuid().to_string();
    let answer = rig
        .api_answer(
            CAFE,
            "/token",
            serde_json::json!({
                "grant_type": "authorization_code", "client_id": id, "code": code,
                "redirect_uri": CALLBACK, "code_verifier": VERIFIER,
            }),
        )
        .await;
    assert_eq!(
        answer.status(),
        StatusCode::OK,
        "the server is off the list"
    );
    let refresh_token = |body: &str| {
        let body: serde_json::Value = serde_json::from_str(body).expect("JSON");
        body["refresh_token"].as_str().expect("token").to_string()
    };
    let refresh = |address: &'static str, token: String| {
        rig.api_answer(
            address,
            "/token",
            serde_json::json!({
                "grant_type": "refresh_token", "client_id": id, "refresh_token": token,
            }),
        )
    };
    let token = refresh_token(&body_text(answer).await);
    let answer = refresh(CAFE, token).await;
    assert_eq!(
        answer.status(),
        StatusCode::OK,
        "nor does a refresh check it"
    );
    let token = refresh_token(&body_text(answer).await);
    rig.set_list(&[CAFE]);
    let answer = refresh(CAFE, token).await;
    assert_eq!(
        answer.status(),
        StatusCode::BAD_REQUEST,
        "a server on the list does not help a browser that is not"
    );
}

#[tokio::test]
async fn an_app_session_without_an_address_ends_where_a_list_is_set() {
    let rig = rig(false).await;
    let ids = rig.h.identity();
    rig.set_list(&[]);
    let session = ids
        .create_session(&rig.realm, &rig.user, &SessionContext::default())
        .expect("a session from before the address was kept");
    let client = rig.client("urn:ietf:params:oauth:grant-type:device_code");
    let started = ids
        .device_authorize(
            &rig.realm,
            &DeviceAuthorizationRequest {
                client_id: client.clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .expect("start device flow");
    ids.approve_device_from_session(
        &rig.realm,
        &started.user_code,
        &rig.user,
        hearth::identity::SignedIn::from(&session),
        None,
    )
    .expect("approve");
    let tokens = ids
        .poll_device_token(&rig.realm, &started.device_code, &client, None, None)
        .expect("tokens");
    let tokens = ids
        .refresh_tokens(&rig.realm, tokens.refresh_token(), None, None)
        .expect("no list, no check");
    rig.set_list(&[OFFICE]);
    assert!(matches!(
        ids.refresh_tokens(&rig.realm, tokens.refresh_token(), None, None),
        Err(IdentityError::InvalidGrant { .. })
    ));
}

#[tokio::test]
async fn a_pushed_request_from_a_refused_address_gets_the_same_answers() {
    for (prompt, prefix) in [
        (None, "/ui".to_string()),
        (None, format!("/ui/realms/{REALM}")),
        (Some("none"), "/ui".to_string()),
        (Some("none"), format!("/ui/realms/{REALM}")),
    ] {
        let rig = rig(false).await;
        let client = rig.client("authorization_code");
        let mut browser = rig.signed_in(OFFICE).await;
        browser.set_header(FORWARDED, CAFE);
        let pushed = rig
            .h
            .identity()
            .push_authorization_request(
                &rig.realm,
                &hearth::identity::PushedAuthorizationRequest {
                    client_id: client.clone(),
                    redirect_uri: CALLBACK.to_string(),
                    scope: "openid".to_string(),
                    state: "s1".to_string(),
                    resource: None,
                    organization: None,
                    response_type: "code".to_string(),
                    code_challenge: Some("A".repeat(43)),
                    code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                    nonce: None,
                    request: None,
                    response_mode: None,
                    prompt: prompt.map(str::to_string),
                    max_age: None,
                    id_token_hint: None,
                    dpop_jkt: None,
                },
            )
            .expect("push");
        let query: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &client.as_uuid().to_string())
            .append_pair("request_uri", &pushed.request_uri)
            .finish();
        let answer = browser
            .get(&format!("{prefix}/oauth/authorize?{query}"))
            .await;
        if prompt.is_some() {
            let to = location(&answer).expect("answer to the app");
            assert!(to.starts_with(CALLBACK), "{to}");
            assert!(to.contains("error=login_required"), "{to}");
        } else {
            assert_eq!(answer.status(), StatusCode::FORBIDDEN, "{prefix}");
        }
        assert!(!rig.session_is_live(&browser), "{prefix}: ended");
    }
}
