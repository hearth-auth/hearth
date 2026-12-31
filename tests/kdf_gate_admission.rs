use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::hibp::{HibpError, HibpTransport};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityEngine, KdfGateConfig, RealmConfig, RegistrationPolicy,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tokio::sync::watch;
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

struct SlowLookup {
    waiting: watch::Sender<u32>,
    open: watch::Sender<bool>,
}

impl HibpTransport for SlowLookup {
    fn get_range(&self, _: &str, _: Option<&str>, _: Duration) -> Result<String, HibpError> {
        self.waiting.send_modify(|waiting| *waiting += 1);
        let mut open = self.open.subscribe();
        let _ = tokio::runtime::Handle::current().block_on(async {
            tokio::time::timeout(Duration::from_secs(20), open.wait_for(|open| *open))
                .await
                .is_ok()
        });
        Ok(String::new())
    }
}

fn build_rig(lookup: Option<Arc<dyn HibpTransport>>) -> (axum::Router, Arc<dyn IdentityEngine>) {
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
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&audit),
    )
    .expect("identity engine");
    let identity: Arc<dyn IdentityEngine> = match lookup {
        Some(lookup) => Arc::new(engine.with_hibp_transport(lookup)),
        None => Arc::new(engine),
    };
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
    (web::router(state), identity)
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
        ..KdfGateConfig::default()
    });
    assert!(
        installed,
        "init_gate must win the OnceLock — no earlier gate() call in this process"
    );

    let (app, _identity) = build_rig(None);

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_answers_503_while_the_same_account_waits_for_a_breach_lookup() {
    let lookup = Arc::new(SlowLookup {
        waiting: watch::Sender::new(0),
        open: watch::Sender::new(false),
    });
    let (app, identity) = build_rig(Some(Arc::clone(&lookup) as Arc<dyn HibpTransport>));
    let realm = identity
        .get_realm_by_name("solo")
        .expect("read the realm")
        .expect("the realm");
    let user = CreateUserRequest {
        email: "ada@example.test".to_string(),
        display_name: "Ada".to_string(),
        ..CreateUserRequest::default()
    };
    identity.create_user(realm.id(), &user).expect("user");
    let token = identity
        .request_password_reset(realm.id(), &user.email)
        .expect("reset")
        .expect("a token");
    let binding = web::link_token::link_binding(&CookieSecret::from_bytes(COOKIE_SECRET), &token);
    let passwords = "password=correcthorsebattery&password_confirm=correcthorsebattery";
    let pages = [
        (
            "/ui/register",
            format!("email=new@example.test&display_name=New&{passwords}"),
            String::new(),
        ),
        (
            "/ui/reset-password",
            format!("link_binding={binding}&{passwords}"),
            format!("hearth_link_token={token}"),
        ),
    ];
    let mut first_requests = Vec::new();
    for (n, (path, body, cookie)) in (1..).zip(&pages) {
        let post = || {
            let request = Request::builder()
                .method("POST")
                .uri(*path)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(body.clone()))
                .expect("build POST request");
            app.clone().oneshot(request)
        };
        first_requests.push(tokio::spawn(post()));
        let mut waiting = lookup.waiting.subscribe();
        tokio::time::timeout(Duration::from_secs(10), waiting.wait_for(|w| *w == n))
            .await
            .expect("the first request reaches the lookup")
            .expect("the sender lives");

        let shed = post().await.expect("send request");

        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert!(
            shed.headers().contains_key(axum::http::header::RETRY_AFTER),
            "{path}"
        );
    }
    lookup.open.send_replace(true);
    for first in first_requests {
        let done = first.await.expect("join").expect("send request");
        assert_ne!(done.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
