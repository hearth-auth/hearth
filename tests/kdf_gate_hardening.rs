use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityEngine, KdfGateConfig, RealmConfig, RegistrationPolicy,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [7u8; 32];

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

fn build_rig(dev_mode: bool) -> axum::Router {
    rig_with_a_reset_link(dev_mode).0
}

fn rig_with_a_reset_link(dev_mode: bool) -> (axum::Router, String) {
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
    )) as Arc<dyn RbacEngine>;

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "solo".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ana@example.test".to_string(),
                display_name: "Ana".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    let link = identity
        .request_password_email(realm.id(), user.id())
        .expect("reset link")
        .token;

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        audit,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(dev_mode);
    (web::router(state), link)
}

async fn post_form(app: &axum::Router, path: &str, body: &str) -> (StatusCode, HeaderMap) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .expect("build POST request"),
        )
        .await
        .expect("send request");
    (resp.status(), resp.headers().clone())
}

async fn saturate_shared_gate() -> (tokio::task::JoinHandle<()>, std::sync::mpsc::Sender<()>) {
    let installed = hearth::identity::init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(40),
        retry_after: Duration::from_secs(2),
        ..KdfGateConfig::default()
    });
    assert!(
        installed,
        "init_gate must win the OnceLock — no earlier gate() call in this process"
    );

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = tokio::spawn(async move {
        let _ = hearth::identity::gate()
            .run(move || {
                let _ = tx.send(());
                let _ = released.recv();
            })
            .await;
    });
    rx.await.expect("holder acquired the only permit");
    (holder, release)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_csrf_login_rejected_before_consuming_a_kdf_permit() {
    let app = build_rig(false);
    let (holder, release) = saturate_shared_gate().await;

    let body = "email=victim@example.test&password=correcthorsebattery&_csrf=forged-token";
    let (status, headers) = post_form(&app, "/ui/login", body).await;

    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "bad-CSRF login must be rejected with 422 by the pre-gate check, NOT shed with 503 by the \
         saturated gate — the reject must not depend on (or consume) admission capacity"
    );
    assert!(
        !headers.contains_key(axum::http::header::RETRY_AFTER),
        "a pre-gate CSRF reject must not carry the gate's Retry-After shed header"
    );

    drop(release);
    holder.await.expect("holder task joins");
    let (status_free, _) = post_form(&app, "/ui/login", body).await;
    assert_eq!(
        status_free,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the CSRF reject is gate-independent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_login_survives_a_saturated_shared_realm_gate() {
    let app = build_rig(true);
    let (holder, release) = saturate_shared_gate().await;

    let realm_body = "email=nobody@example.test&password=correcthorsebattery";
    let (realm_status, realm_headers) = post_form(&app, "/ui/login", realm_body).await;
    assert_eq!(
        realm_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "realm login must be shed by the saturated shared gate"
    );
    assert!(
        realm_headers.contains_key(axum::http::header::RETRY_AFTER),
        "shed realm login must carry Retry-After"
    );

    let admin_body = "email=admin@hearth.test&password=correcthorsebattery";
    let (admin_status, _) = post_form(&app, "/ui/admin/login", admin_body).await;
    assert_ne!(
        admin_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "admin login must NOT be shed by a saturated tenant-realm gate — it uses the reserved \
         admin pool (HEA-1892 / F2)"
    );

    drop(release);
    holder.await.expect("holder task joins");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_csrf_register_rejected_before_consuming_a_kdf_permit() {
    let app = build_rig(false);
    let (holder, release) = saturate_shared_gate().await;

    let body =
        "email=victim@example.test&password=secret123456&password_confirm=secret123456&_csrf=forged-token";
    let (status, headers) = post_form(&app, "/ui/register", body).await;

    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "bad-CSRF register must be rejected with 422 by the pre-gate check, NOT shed with 503 by \
         the saturated gate — the reject must not consume admission capacity"
    );
    assert!(
        !headers.contains_key(axum::http::header::RETRY_AFTER),
        "a pre-gate CSRF reject must not carry the gate's Retry-After shed header"
    );

    drop(release);
    holder.await.expect("holder task joins");
    let (status_free, _) = post_form(&app, "/ui/register", body).await;
    assert_eq!(
        status_free,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the CSRF reject is gate-independent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_mismatch_reset_rejected_before_consuming_a_kdf_permit() {
    let (app, link) = rig_with_a_reset_link(true);
    let (holder, release) = saturate_shared_gate().await;

    let binding = web::link_token::link_binding(&CookieSecret::from_bytes(COOKIE_SECRET), &link);
    let body = format!("link_binding={binding}&password=newpassword1&password_confirm=different");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/reset-password")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", format!("hearth_link_token={link}"))
                .body(Body::from(body))
                .expect("build POST request"),
        )
        .await
        .expect("send request");
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    let html = String::from_utf8_lossy(&bytes);

    assert_ne!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "password-mismatch reset must be rejected pre-gate, not shed as 503 by the saturated gate"
    );
    assert!(
        html.contains("Passwords do not match"),
        "the reject must be the mismatch check itself, not an earlier refusal: {html}"
    );
    assert!(
        !headers.contains_key(axum::http::header::RETRY_AFTER),
        "a pre-gate password-mismatch reject must not carry Retry-After"
    );

    drop(release);
    holder.await.expect("holder task joins");
}
