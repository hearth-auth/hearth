use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    KdfGateConfig, RealmConfig, RegistrationPolicy,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [9u8; 32];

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

fn build_rig() -> axum::Router {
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

    identity
        .create_realm(&CreateRealmRequest {
            name: "solo".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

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
    .with_dev_mode(true);
    web::router(state)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_and_reset_are_shed_when_kdf_gate_is_saturated() {
    let installed = hearth::identity::init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(40),
        retry_after: Duration::from_secs(2),
    });
    assert!(
        installed,
        "init_gate must win the OnceLock — no earlier gate() call in this process"
    );

    let app = build_rig();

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

    let reg_body =
        "email=flood@example.test&password=correcthorsebattery&password_confirm=correcthorsebattery";
    let (reg_status, reg_headers) = post_form(&app, "/ui/register", reg_body).await;
    assert_eq!(
        reg_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "registration must be shed by the saturated KDF gate, not run ungated"
    );
    assert!(
        reg_headers.contains_key(axum::http::header::RETRY_AFTER),
        "shed registration must carry a Retry-After header"
    );

    let binding =
        web::link_token::link_binding(&CookieSecret::from_bytes(COOKIE_SECRET), "whatever-token");
    let reset_body = format!(
        "link_binding={binding}&password=correcthorsebattery&password_confirm=correcthorsebattery"
    );
    let reset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/reset-password")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", "hearth_link_token=whatever-token")
                .body(Body::from(reset_body))
                .expect("build POST request"),
        )
        .await
        .expect("send request");
    let reset_status = reset_resp.status();
    assert_eq!(
        reset_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "reset-confirm must be shed by the saturated KDF gate"
    );

    drop(release);
    holder.await.expect("holder task joins");
    let (reg_status_free, _) = post_form(&app, "/ui/register", reg_body).await;
    assert_ne!(
        reg_status_free,
        StatusCode::SERVICE_UNAVAILABLE,
        "with a free permit the registration path must not 503 — the shed came from the gate, \
         not an unrelated failure"
    );
}
