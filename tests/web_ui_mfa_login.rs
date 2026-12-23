use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

fn null_email_service() -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

const COOKIE_SECRET_BYTES: [u8; 32] = [42u8; 32];

fn password() -> String {
    ["correct-horse", "battery", "staple"].join("-")
}

struct TestRig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    user_id: UserId,
}

fn build_rig() -> TestRig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("open storage"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "alice@acme.test".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let password = CleartextPassword::from_string(password());
    identity
        .set_password(realm.id(), user.id(), &password)
        .expect("set password");
    identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate user");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        authz.clone() as Arc<dyn hearth::rbac::RbacEngine>,
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        authz as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET_BYTES),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    let app = web::router(state);

    TestRig {
        app,
        identity,
        realm_id: realm.id().clone(),
        user_id: user.id().clone(),
    }
}

fn enroll_mfa(rig: &TestRig) -> String {
    let enrollment = rig
        .identity
        .enroll_totp(&rig.realm_id, &rig.user_id)
        .expect("enroll_totp");
    let secret_b32 = enrollment.secret_base32.clone();

    let code = compute_totp_code(&secret_b32, current_unix_secs());
    rig.identity
        .verify_totp_enrollment(&rig.realm_id, &rig.user_id, &code)
        .expect("verify_totp_enrollment");
    secret_b32
}

fn compute_totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let step = unix_secs / 30;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret_bytes);
    let msg = step.to_be_bytes();
    let tag = ring::hmac::sign(&key, &msg);
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    let otp = binary % 1_000_000;
    format!("{otp:06}")
}

fn current_unix_secs() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()
}

async fn post_login(
    app: axum::Router,
    email: &str,
    password: &str,
    return_to: Option<&str>,
) -> axum::response::Response {
    let mut body = format!("email={email}&password={password}");
    if let Some(r) = return_to {
        use std::fmt::Write;
        let _ = write!(body, "&return_to={r}");
    }
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/ui/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("build request"),
    )
    .await
    .expect("oneshot")
}

async fn post_login_scoped(
    app: axum::Router,
    realm: &str,
    email: &str,
    password: &str,
) -> axum::response::Response {
    let body = format!("email={email}&password={password}");
    app.oneshot(
        Request::builder()
            .method("POST")
            .uri(format!("/ui/realms/{realm}/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("build request"),
    )
    .await
    .expect("oneshot")
}

fn set_cookies(response: &axum::response::Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect()
}

fn continue_target(response: &axum::response::Response) -> Option<&str> {
    response
        .headers()
        .get(header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(";url="))
        .map(|(_, url)| url)
}

fn find_cookie_value<'a>(cookies: &'a [String], name: &str) -> Option<&'a str> {
    let prefix = format!("{name}=");
    for c in cookies {
        if let Some(rest) = c.strip_prefix(&prefix) {
            return Some(rest.split(';').next().unwrap_or(""));
        }
    }
    None
}

#[tokio::test]
async fn login_without_mfa_creates_session_immediately() {
    let rig = build_rig();
    let response = post_login(rig.app, "alice@acme.test", &password(), None).await;

    assert_eq!(response.status(), StatusCode::OK);
    let location = continue_target(&response).expect("continue page Refresh target");
    assert_eq!(location, "/ui");

    let cookies = set_cookies(&response);
    assert!(
        cookies.iter().any(|c| c.starts_with("hearth_ui_session=")),
        "session cookie must be set: {cookies:?}"
    );
    assert!(
        !cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_mfa_pending=")),
        "MFA pending cookie must NOT be set: {cookies:?}"
    );
}

#[tokio::test]
async fn login_with_mfa_shows_totp_inline() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let response = post_login(rig.app, "alice@acme.test", &password(), None).await;

    assert_eq!(response.status(), StatusCode::OK);

    let cookies = set_cookies(&response);
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_mfa_pending=")),
        "MFA pending cookie must be set: {cookies:?}"
    );
    assert!(
        !cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && !c.contains("Max-Age=0")),
        "session cookie must NOT be set: {cookies:?}"
    );
}

#[tokio::test]
async fn mfa_challenge_get_without_pending_redirects() {
    let rig = build_rig();

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/mfa-challenge")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/ui/login")
    );
}

#[tokio::test]
async fn mfa_challenge_get_with_valid_pending_renders_form() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/mfa-challenge")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}"),
                )
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("Two-factor"),
        "challenge page should contain 'Two-factor': got {body}"
    );
}

#[tokio::test]
async fn mfa_challenge_post_valid_totp_creates_session() {
    let rig = build_rig();
    let secret = enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let code = compute_totp_code(&secret, current_unix_secs() + 30);

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}"),
                )
                .body(Body::from(format!("code={code}")))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(continue_target(&response), Some("/ui"));

    let resp_cookies = set_cookies(&response);
    assert!(
        resp_cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && !c.contains("Max-Age=0")),
        "session cookie must be set: {resp_cookies:?}"
    );
    assert!(
        resp_cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_mfa_pending=") && c.contains("Max-Age=0")),
        "pending cookie must be cleared: {resp_cookies:?}"
    );
}

#[tokio::test]
async fn mfa_challenge_post_invalid_totp_shows_error() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}"),
                )
                .body(Body::from("code=000000"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("Invalid code"),
        "error message should contain 'Invalid code': got {body}"
    );
}

#[tokio::test]
async fn mfa_challenge_post_expired_cookie_shows_expired() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let now = current_unix_secs();
    let expired = now.saturating_sub(10);
    let return_to_b64 = "";
    let mac = {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut m = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
        m.update(rig.user_id.as_uuid().as_bytes());
        m.update(b"|");
        m.update(rig.realm_id.as_uuid().as_bytes());
        m.update(b"|");
        m.update(expired.to_string().as_bytes());
        m.update(b"|");
        m.update(return_to_b64.as_bytes());
        data_encoding::BASE64URL_NOPAD.encode(&m.finalize().into_bytes())
    };
    let expired_cookie = format!(
        "{}.{}.{expired}.{return_to_b64}.{mac}",
        rig.user_id.as_uuid(),
        rig.realm_id.as_uuid(),
    );

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={expired_cookie}"),
                )
                .body(Body::from("code=123456"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("expired"),
        "error message should contain 'expired': got {body}"
    );
}

#[tokio::test]
async fn mfa_challenge_post_recovery_code_creates_session() {
    let rig = build_rig();

    let enrollment = rig
        .identity
        .enroll_totp(&rig.realm_id, &rig.user_id)
        .expect("enroll_totp");
    let recovery_codes: Vec<String> = enrollment.recovery_codes.as_slice().to_vec();
    let secret_b32 = enrollment.secret_base32.clone();

    let code = compute_totp_code(&secret_b32, current_unix_secs());
    rig.identity
        .verify_totp_enrollment(&rig.realm_id, &rig.user_id, &code)
        .expect("verify_totp_enrollment");

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let recovery = &recovery_codes[0];
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}"),
                )
                .body(Body::from(format!("code={recovery}")))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(continue_target(&response), Some("/ui"));

    let resp_cookies = set_cookies(&response);
    assert!(
        resp_cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && !c.contains("Max-Age=0")),
        "session cookie must be set: {resp_cookies:?}"
    );
}

async fn get_with_cookies(app: axum::Router, uri: &str, cookies: &str) -> (StatusCode, String) {
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::COOKIE, cookies)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8(body.to_vec()).expect("utf-8"))
}

fn code_input(html: &str) -> &str {
    let at = html.find(r#"name="code""#).expect("a code field");
    let start = html[..at].rfind("<input").expect("input tag");
    let end = at + html[at..].find('>').expect("end of input tag");
    &html[start..end]
}

#[tokio::test]
async fn the_recovery_code_link_opens_a_page_that_takes_a_recovery_code() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending = find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie");
    let cookie_header = format!("hearth_ui_mfa_pending={pending}; hearth_ui_csrf=real_token");

    let (status, html) =
        get_with_cookies(rig.app.clone(), "/ui/mfa-challenge", &cookie_header).await;
    assert_eq!(status, StatusCode::OK);
    let before_label = &html[..html
        .find("Use a recovery code instead")
        .expect("recovery link")];
    let href = &before_label[before_label.rfind("href=\"").expect("href") + 6..];
    let href = &href[..href.find('"').expect("end of href")];

    let (status, html) = get_with_cookies(rig.app.clone(), href, &cookie_header).await;
    assert_eq!(status, StatusCode::OK, "the recovery link leads to {href}");
    let input = code_input(&html);
    assert!(
        !input.contains("pattern=") && !input.contains("maxlength="),
        "the browser must let a 16-character recovery code through: {input}"
    );
    assert!(html.contains(r#"action="/ui/mfa-challenge""#));
    assert!(html.contains(r#"name="_csrf" value="real_token""#));
}

#[tokio::test]
async fn a_wrong_recovery_code_shows_the_recovery_page_again_ready_for_another_try() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending = find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending}; hearth_ui_csrf=real_token"),
                )
                .body(Body::from("code=WRONGWRONGWRONGW&_csrf=real_token"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let html = std::str::from_utf8(&body).expect("utf-8");
    assert!(html.contains("Invalid code. Please try again."));
    assert!(!code_input(html).contains("maxlength="));
    assert!(html.contains(r#"name="_csrf" value="real_token""#));
}

#[tokio::test]
async fn the_recovery_page_needs_a_pending_sign_in() {
    let rig = build_rig();
    let response = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/mfa-recovery")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/ui/login")
    );
}

#[tokio::test]
async fn mfa_challenge_preserves_return_to() {
    let rig = build_rig();
    let secret = enroll_mfa(&rig);

    let login_resp = post_login(
        rig.app.clone(),
        "alice@acme.test",
        &password(),
        Some("/ui/admin/realms/acme/users"),
    )
    .await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let code = compute_totp_code(&secret, current_unix_secs() + 30);
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}"),
                )
                .body(Body::from(format!("code={code}")))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let location = continue_target(&response).expect("continue page Refresh target");
    assert_eq!(
        location, "/ui/admin/realms/acme/users",
        "MFA success should redirect to original return_to"
    );
}

#[tokio::test]
async fn mfa_challenge_post_tampered_cookie_rejected() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let mut parts: Vec<&str> = pending_value.splitn(5, '.').collect();
    assert_eq!(parts.len(), 5, "cookie should have 5 parts");
    let mac = parts[4].to_string();
    let tampered_mac = if let Some(rest) = mac.strip_prefix('A') {
        format!("B{rest}")
    } else if let Some(rest) = mac.strip_prefix('B') {
        format!("A{rest}")
    } else {
        format!("A{}", &mac[1..])
    };
    parts[4] = &tampered_mac;
    let tampered = parts.join(".");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ui_mfa_pending={tampered}"))
                .body(Body::from("code=123456"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("expired") || body.contains("sign in again"),
        "tampered cookie should be treated as expired: got {body}"
    );
}

#[tokio::test]
async fn mfa_challenge_post_rejected_with_mismatched_csrf() {
    let rig = build_rig();
    let secret = enroll_mfa(&rig);

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let login_cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&login_cookies, "hearth_ui_mfa_pending").expect("pending cookie");

    let code = compute_totp_code(&secret, current_unix_secs() + 30);

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}; hearth_ui_csrf=real_token"),
                )
                .body(Body::from(format!("code={code}&_csrf=wrong_token")))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "mismatched CSRF token must be rejected with 422"
    );
}

#[tokio::test]
async fn scoped_login_inline_totp_form_targets_global_mfa_challenge_route() {
    let rig = build_rig();
    enroll_mfa(&rig);

    let response = post_login_scoped(rig.app.clone(), "acme", "alice@acme.test", &password()).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "scoped login with MFA should render the inline TOTP page (200)"
    );

    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");

    assert!(
        body.contains(r#"action="/ui/mfa-challenge""#),
        "inline TOTP form must post to /ui/mfa-challenge: body did not contain it"
    );
    assert!(
        !body.contains("/ui/realms/acme/mfa-challenge"),
        "inline TOTP form must NOT target the unregistered scoped mfa-challenge route"
    );
    assert!(
        !body.contains("/ui/realms/acme/mfa-recovery"),
        "recovery link must NOT target the unregistered scoped mfa-recovery route"
    );
}

#[tokio::test]
async fn mfa_challenge_post_with_pending_required_action_blocks_session() {
    use hearth::identity::RequiredAction;

    let rig = build_rig();
    let secret = enroll_mfa(&rig);

    rig.identity
        .update_user(
            &rig.realm_id,
            &rig.user_id,
            &UpdateUserRequest {
                required_actions: Some(vec![RequiredAction::UpdatePassword]),
                ..Default::default()
            },
        )
        .expect("set required action");

    let login_resp = post_login(rig.app.clone(), "alice@acme.test", &password(), None).await;
    let cookies = set_cookies(&login_resp);
    let pending_value =
        find_cookie_value(&cookies, "hearth_ui_mfa_pending").expect("pending cookie must be set");

    let code = compute_totp_code(&secret, current_unix_secs() + 30);

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending={pending_value}"),
                )
                .body(Body::from(format!("code={code}")))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let location = continue_target(&response).expect("continue page Refresh target");
    assert!(
        location.starts_with("/required-action/"),
        "must redirect into required-action flow, got: {location}"
    );

    let resp_cookies = set_cookies(&response);
    assert!(
        !resp_cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && !c.contains("Max-Age=0")),
        "session cookie must NOT be set while a required action is pending: {resp_cookies:?}"
    );
}
