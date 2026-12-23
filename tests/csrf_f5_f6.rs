use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use hearth::audit::EmbeddedAuditEngine;
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, RealmConfig, RegistrationPolicy, SessionContext,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::auth::{issue_auth_cookies, CookieSecret, CSRF_COOKIE};
use hearth::protocol::web::{self, WebState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
use tower::ServiceExt;

const TEST_EMAIL: &str = "csrf-test@hearth.test";
const TEST_PASSWORD: &str = "H3arthTestPw!";
const FIXED_CSRF: &str = "fixed-csrf-token-for-test";

fn null_email() -> Arc<EmailService> {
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

fn make_prod_state() -> WebState {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity"),
    ) as Arc<dyn hearth::identity::IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::rbac::RbacEngine>;

    identity
        .create_realm(&CreateRealmRequest {
            name: "default".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("seed realm");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email(),
        data_dir,
    ));

    WebState::new(
        identity,
        authz,
        audit,
        onboarding,
        CookieSecret::random(),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(false)
}

async fn seed_user(state: &WebState) {
    let realm = state
        .identity
        .get_realm_by_name("default")
        .await
        .expect("get realm")
        .expect("realm exists");

    let user = state
        .identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: TEST_EMAIL.to_string(),
                display_name: "Test".to_string(),
                first_name: "Test".to_string(),
                last_name: "User".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .await
        .expect("create user");

    state
        .identity
        .set_password(
            realm.id(),
            user.id(),
            CleartextPassword::from_string(TEST_PASSWORD.to_string()),
        )
        .await
        .expect("set password");

    state
        .identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .expect("activate user");
}

async fn make_session_cookie_header(state: &WebState) -> String {
    let realm = state
        .identity
        .get_realm_by_name("default")
        .await
        .expect("get realm")
        .expect("realm exists");

    let user = state
        .identity
        .get_user_by_email(realm.id(), TEST_EMAIL)
        .expect("lookup user")
        .expect("user exists");

    let session = state
        .identity
        .start_session(
            realm.id(),
            user.id(),
            state
                .identity
                .access_generation(realm.id(), user.id())
                .expect("access generation"),
            &SessionContext {
                limit_address: None,
                ip_address: None,
                user_agent_raw: None,
                device_label: None,
                mfa_proof: hearth::identity::MfaProof::None,
                sign_in: hearth::identity::SignInMethod::Unknown,
                ..SessionContext::default()
            },
        )
        .await
        .expect("create session");

    let cookies = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), false);
    let session_pair = cookies.session_cookie.split(';').next().unwrap_or("");
    format!("{session_pair}; {CSRF_COOKIE}={FIXED_CSRF}")
}

fn continue_target(resp: &axum::response::Response) -> Option<&str> {
    resp.headers()
        .get(header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("0;url="))
}

fn assert_continue_page(resp: &axum::response::Response, what: &str) {
    assert_eq!(resp.status(), StatusCode::OK, "{what}: status");
    assert!(
        continue_target(resp).is_some_and(|t| !t.is_empty()),
        "{what}: must answer the continue page (Refresh: 0;url=…), got headers {:?}",
        resp.headers().keys().collect::<Vec<_>>()
    );
    assert!(
        resp.headers().get(header::LOCATION).is_none(),
        "{what}: the continue page must not carry a Location header"
    );
}

#[tokio::test]
async fn f5_device_approve_without_csrf_token_rejected() {
    let state = make_prod_state();
    seed_user(&state).await;
    let cookie_header = make_session_cookie_header(&state).await;
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/device")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie_header)
                .body(Body::from("user_code=ABCD1234"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "missing csrf_token must return 403"
    );
}

#[tokio::test]
async fn f5_device_approve_mismatched_csrf_token_rejected() {
    let state = make_prod_state();
    seed_user(&state).await;
    let cookie_header = make_session_cookie_header(&state).await;
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/device")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie_header)
                .body(Body::from("user_code=ABCD1234&csrf_token=wrong-token"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "wrong csrf_token must return 403"
    );
}

#[tokio::test]
async fn f5_device_approve_valid_csrf_token_passes_gate() {
    let state = make_prod_state();
    seed_user(&state).await;
    let cookie_header = make_session_cookie_header(&state).await;
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/device")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie_header)
                .body(Body::from(format!(
                    "user_code=ABCD1234&csrf_token={FIXED_CSRF}"
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_ne!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "valid csrf_token must not 403"
    );
    assert!(
        resp.status().is_redirection(),
        "valid CSRF with invalid code must redirect, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn f6_login_no_csrf_cookie_prod_rejected() {
    let state = make_prod_state();
    seed_user(&state).await;
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("host", "localhost")
                .body(Body::from(format!(
                    "email={TEST_EMAIL}&password={TEST_PASSWORD}"
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert!(
        continue_target(&resp).is_none(),
        "login without CSRF cookie in prod must NOT succeed"
    );
    assert_eq!(
        resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "must return 422"
    );
}

#[tokio::test]
async fn f6_login_with_csrf_token_prod_accepted() {
    let state = make_prod_state();
    seed_user(&state).await;
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("host", "localhost")
                .header(header::COOKIE, format!("{CSRF_COOKIE}={FIXED_CSRF}"))
                .body(Body::from(format!(
                    "email={TEST_EMAIL}&password={TEST_PASSWORD}&_csrf={FIXED_CSRF}"
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&resp, "valid CSRF+credentials in prod must succeed");
}

#[tokio::test]
async fn f6_login_no_csrf_cookie_dev_allowed() {
    let state = make_prod_state().with_dev_mode(true);
    seed_user(&state).await;
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("host", "localhost")
                .body(Body::from(format!(
                    "email={TEST_EMAIL}&password={TEST_PASSWORD}"
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&resp, "dev mode must bypass CSRF check");
}

#[tokio::test]
async fn f6_register_no_csrf_cookie_prod_rejected() {
    let state = make_prod_state();
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/register")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("email=new%40example.com&password=SecurePass99!&password_confirm=SecurePass99!&first_name=New&last_name=User"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_ne!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "register without CSRF in prod must NOT redirect"
    );
    assert!(
        resp.status().is_client_error(),
        "must return 4xx, got {}",
        resp.status()
    );
}

#[tokio::test]
async fn f6_register_with_csrf_token_prod_passes_gate() {
    let state = make_prod_state();
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/register")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("{CSRF_COOKIE}={FIXED_CSRF}"))
                .body(Body::from(format!(
                    "email=new%40example.com&password=SecurePass99!&password_confirm=SecurePass99!&first_name=New&last_name=User&_csrf={FIXED_CSRF}"
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_ne!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "valid CSRF must not 403"
    );
    assert_ne!(
        resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "valid CSRF must not 422"
    );
}

#[tokio::test]
async fn f6_mfa_challenge_mismatched_csrf_rejected() {
    let state = make_prod_state();
    let app = web::router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(
                    header::COOKIE,
                    format!("hearth_ui_mfa_pending=fake; {CSRF_COOKIE}=real_csrf"),
                )
                .body(Body::from("code=123456&_csrf=wrong_csrf"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_ne!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "MFA challenge with invalid pending cookie must not succeed"
    );
    assert!(
        continue_target(&resp).is_none(),
        "MFA challenge with invalid pending cookie must not answer the continue page"
    );
}

#[test]
fn web_state_new_dev_mode_defaults_to_false() {
    use hearth::storage::StorageEngine;
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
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
        .expect("identity"),
    ) as Arc<dyn hearth::identity::IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::rbac::RbacEngine>;
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email(),
        data_dir,
    ));

    let state = WebState::new(
        identity,
        authz,
        audit,
        onboarding,
        CookieSecret::random(),
        None,
        Arc::clone(&clock),
    );

    assert!(
        !state.dev_mode,
        "WebState::new(, Arc::clone(&clock)) must default to dev_mode = false (fail-closed); \
         tests needing CSRF bypass must call .with_dev_mode(true) explicitly"
    );
}
