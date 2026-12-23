use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::core::{RealmId, TrustedProxies, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CidrPolicy, CleartextPassword, CreateRealmRequest, CreateUserRequest, RealmConfig,
    RequiredAction, SessionContext, UpdateUserRequest, UserStatus,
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
const REFUSED: [&str; 2] = [CAFE, UNREADABLE];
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

impl Rig {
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
        let request = Request::post(path)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("content-type", "application/json")
            .header(FORWARDED, address)
            .body(Body::from(body.to_string()))
            .expect("request");
        self.api
            .clone()
            .oneshot(request)
            .await
            .expect("response")
            .status()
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
                required_actions: Some(vec![RequiredAction::UpdatePassword]),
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
