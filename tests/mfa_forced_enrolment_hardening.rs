use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, Response, StatusCode};
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, RequiredAction,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::auth::{CSRF_COOKIE, MFA_PENDING_COOKIE};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt as _;

const COOKIE_SECRET_BYTES: [u8; 32] = [7u8; 32];

fn password() -> String {
    ["correct-horse", "battery", "staple"].join("-")
}

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    user_id: UserId,
}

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

fn build_rig() -> Rig {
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
            name: format!("forced-enrol-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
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
    identity
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string(password()),
        )
        .expect("set password");
    identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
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
    );
    let app = web::router(state);

    Rig {
        app,
        identity,
        realm_id: realm.id().clone(),
        user_id: user.id().clone(),
    }
}

fn set_cookie_values(resp: &Response<Body>, name: &str) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .and_then(|v| v.split(';').next())
        .and_then(|kv| kv.split_once('='))
        .map(|(_, val)| val.to_string())
}

fn nonce_from_pending(cookie_value: &str) -> String {
    cookie_value
        .split('.')
        .nth(4)
        .expect("pending cookie carries a nonce field")
        .to_string()
}

fn compute_totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let key = aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &secret_bytes,
    );
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

fn now_secs() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()
}

async fn login_csrf(rig: &Rig) -> (String, String) {
    let page = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/login")
                .body(Body::empty())
                .expect("build login GET"),
        )
        .await
        .expect("login page");
    let cookie = page
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("hearth_ui_csrf="))
        .map(|v| v.split(';').next().unwrap_or("").to_string())
        .expect("the login page must issue a CSRF cookie");
    let html = String::from_utf8_lossy(
        &axum::body::to_bytes(page.into_body(), 1 << 20)
            .await
            .expect("login page body"),
    )
    .into_owned();
    let marker = r#"name="_csrf" value=""#;
    let start = html
        .find(marker)
        .map(|i| i + marker.len())
        .expect("the login form must carry a hidden _csrf field");
    let end = start + html[start..].find('"').expect("unterminated _csrf");
    (cookie, html[start..end].to_string())
}

fn continue_target(resp: &Response<Body>) -> Option<String> {
    resp.headers()
        .get(header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(";url="))
        .map(|(_, url)| url.to_string())
}

async fn post_login(rig: &Rig) -> Response<Body> {
    let (csrf_cookie, csrf_field) = login_csrf(rig).await;
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, csrf_cookie)
                .body(Body::from(format!(
                    "email=alice@acme.test&password={}&_csrf={csrf_field}",
                    password()
                )))
                .expect("build login request"),
        )
        .await
        .expect("login")
}

async fn login_to_forced_enrolment(rig: &Rig) -> String {
    login_to(rig, "/ui/mfa-enroll-required")
        .await
        .expect("login issues a pending cookie")
}

async fn login_to(rig: &Rig, page: &str) -> Option<String> {
    let resp = post_login(rig).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "login must end on the continue page"
    );
    assert_eq!(
        continue_target(&resp).as_deref(),
        Some(page),
        "the first page after the password"
    );
    set_cookie_values(&resp, MFA_PENDING_COOKIE)
}

async fn open_enrolment_page(rig: &Rig, pending: &str) -> (String, String) {
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/mfa-enroll-required")
                .header(header::COOKIE, format!("{MFA_PENDING_COOKIE}={pending}"))
                .body(Body::empty())
                .expect("build enrol page request"),
        )
        .await
        .expect("enrol page");
    assert_eq!(resp.status(), StatusCode::OK, "enrolment page must render");
    let csrf = set_cookie_values(&resp, CSRF_COOKIE)
        .expect("the enrolment page must mint a CSRF cookie for its own form");
    let body = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    let html = String::from_utf8_lossy(&body).to_string();
    assert!(
        html.contains(r#"name="_csrf""#),
        "the activation form must carry the CSRF token the POST now demands"
    );
    let secret = secret_for_user(rig);
    (csrf, secret)
}

fn secret_for_user(rig: &Rig) -> String {
    rig.identity
        .enroll_totp(&rig.realm_id, &rig.user_id)
        .expect("enroll_totp")
        .secret_base32
        .clone()
}

async fn post_activate(rig: &Rig, pending: &str, csrf: Option<&str>, code: &str) -> Response<Body> {
    let mut cookies = format!("{MFA_PENDING_COOKIE}={pending}");
    let mut body = format!("code={code}");
    if let Some(token) = csrf {
        use std::fmt::Write as _;
        let _ = write!(cookies, "; {CSRF_COOKIE}={token}");
        let _ = write!(body, "&_csrf={token}");
    }
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-enroll-required/activate")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookies)
                .body(Body::from(body))
                .expect("build activate request"),
        )
        .await
        .expect("activate")
}

#[tokio::test]
async fn an_unverified_address_is_verified_before_a_second_factor_is_set_up() {
    let rig = build_rig();
    let change = |request: UpdateUserRequest| {
        rig.identity
            .update_user(&rig.realm_id, &rig.user_id, &request)
            .expect("update user");
    };
    change(UpdateUserRequest {
        add_required_actions: vec![RequiredAction::VerifyEmail],
        ..Default::default()
    });
    let pending = login_to(&rig, "/required-action/VERIFY_EMAIL").await;
    assert_eq!(
        pending, None,
        "nothing that opens the set-up page is issued"
    );

    change(UpdateUserRequest {
        remove_required_actions: vec![RequiredAction::VerifyEmail],
        ..Default::default()
    });
    login_to_forced_enrolment(&rig).await;
}

#[tokio::test]
async fn activation_with_csrf_and_a_valid_code_creates_a_session() {
    let rig = build_rig();
    let pending = login_to_forced_enrolment(&rig).await;
    let (csrf, secret) = open_enrolment_page(&rig, &pending).await;

    let resp = post_activate(
        &rig,
        &pending,
        Some(&csrf),
        &compute_totp_code(&secret, now_secs()),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a valid activation must complete the login on the continue page"
    );
    assert!(
        continue_target(&resp).is_some(),
        "a valid activation must continue the browser past the login"
    );
    assert!(
        set_cookie_values(&resp, hearth::protocol::web::auth::SESSION_COOKIE).is_some(),
        "a completed forced enrolment must issue a session cookie"
    );
}

#[tokio::test]
async fn activation_without_a_csrf_token_is_refused() {
    let rig = build_rig();
    let pending = login_to_forced_enrolment(&rig).await;
    let (_csrf, secret) = open_enrolment_page(&rig, &pending).await;

    let resp = post_activate(
        &rig,
        &pending,
        None,
        &compute_totp_code(&secret, now_secs()),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a cross-site activation POST must be refused"
    );
    assert!(
        set_cookie_values(&resp, hearth::protocol::web::auth::SESSION_COOKIE).is_none(),
        "a CSRF-less activation must not issue a session"
    );
}

#[tokio::test]
async fn activation_with_a_mismatched_csrf_token_is_refused() {
    let rig = build_rig();
    let pending = login_to_forced_enrolment(&rig).await;
    let (csrf, secret) = open_enrolment_page(&rig, &pending).await;
    let code = compute_totp_code(&secret, now_secs());

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-enroll-required/activate")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("{MFA_PENDING_COOKIE}={pending}; {CSRF_COOKIE}={csrf}"),
                )
                .body(Body::from(format!("code={code}&_csrf=not-the-token")))
                .expect("build activate request"),
        )
        .await
        .expect("activate");
    assert_eq!(
        resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "a mismatched CSRF token must be refused"
    );
}

#[tokio::test]
async fn activation_refuses_a_pending_cookie_whose_nonce_was_already_spent() {
    let rig = build_rig();
    let pending = login_to_forced_enrolment(&rig).await;
    let (csrf, secret) = open_enrolment_page(&rig, &pending).await;

    rig.identity
        .burn_mfa_nonce(
            &rig.realm_id,
            &nonce_from_pending(&pending),
            now_secs().saturating_add(600),
        )
        .expect("burn nonce");

    let resp = post_activate(
        &rig,
        &pending,
        Some(&csrf),
        &compute_totp_code(&secret, now_secs()),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "a replayed pending cookie must not complete a second activation"
    );
    assert!(
        set_cookie_values(&resp, hearth::protocol::web::auth::SESSION_COOKIE).is_none(),
        "a spent nonce must not issue a session"
    );
}

#[tokio::test]
async fn activation_throttles_repeated_wrong_codes() {
    let rig = build_rig();
    let pending = login_to_forced_enrolment(&rig).await;
    let (csrf, _secret) = open_enrolment_page(&rig, &pending).await;

    let mut saw_rate_limit = false;
    for attempt in 0..8 {
        let resp = post_activate(&rig, &pending, Some(&csrf), "000000").await;
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_rate_limit = true;
            assert!(
                attempt >= 5,
                "the budget must allow the documented five attempts before locking out"
            );
            break;
        }
        assert_eq!(
            resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "a wrong code before lockout must render the form again"
        );
    }
    assert!(
        saw_rate_limit,
        "forced-enrolment activation must throttle, not accept unlimited guesses"
    );
}
