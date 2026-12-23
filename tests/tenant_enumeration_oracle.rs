use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{Clock, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [11u8; 32];

const REAL_REALM: &str = "acme-corp";
const FAKE_REALM: &str = "zyxw-corp";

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

fn build_app() -> axum::Router {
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

    for name in [REAL_REALM, "other-corp"] {
        identity
            .create_realm(&CreateRealmRequest {
                name: name.to_string(),
                config: None,
            })
            .expect("create realm");
    }

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        authz,
        audit,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        Arc::clone(&clock),
    );
    web::router(state)
}

struct Observed {
    status: StatusCode,
    body: Vec<u8>,
    header_names: Vec<String>,
}

async fn observe(app: &axum::Router, method: &str, path: &str, form: Option<&str>) -> Observed {
    let mut builder = Request::builder().method(method).uri(path);
    if form.is_some() {
        builder = builder.header("content-type", "application/x-www-form-urlencoded");
    }
    let body = form.map_or_else(Body::empty, |f| Body::from(f.to_string()));
    let resp = app
        .clone()
        .oneshot(builder.body(body).expect("build request"))
        .await
        .expect("send request");
    let status = resp.status();
    let mut header_names: Vec<String> = resp
        .headers()
        .keys()
        .map(|k| k.as_str().to_string())
        .collect();
    header_names.sort_unstable();
    header_names.dedup();
    let bytes = to_bytes(resp.into_body(), 4 << 20).await.expect("body");
    Observed {
        status,
        body: bytes.to_vec(),
        header_names,
    }
}

const PRE_AUTH_SHAPES: &[(&str, &str, Option<&str>)] = &[
    ("GET", "/login", None),
    ("POST", "/login", Some("email=a%40b.test&password=hunter2")),
    ("GET", "/login/passkey-begin", None),
    ("POST", "/login/passkey-complete", Some("credential=%7B%7D")),
    ("GET", "/register", None),
    (
        "POST",
        "/register",
        Some("email=a%40b.test&password=hunter2hunter2"),
    ),
    ("GET", "/register/sent", None),
    ("GET", "/forgot-password", None),
    ("POST", "/forgot-password", Some("email=a%40b.test")),
    ("GET", "/forgot-password/sent", None),
    ("GET", "/reset-password?token=nope", None),
    (
        "POST",
        "/reset-password",
        Some("link_binding=nope&password=hunter2hunter2"),
    ),
    ("GET", "/magic-link?token=nope", None),
    ("GET", "/verify-email?token=nope", None),
    ("GET", "/accept-invitation?token=nope", None),
    ("GET", "/federation/begin?idp=nope", None),
    (
        "GET",
        "/federation/callback/nope?state=nope&code=nope",
        None,
    ),
    ("GET", "/federation/saml/metadata?idp=nope", None),
    ("GET", "/federation/saml/begin?idp=nope", None),
    ("POST", "/federation/saml/acs", Some("SAMLResponse=nope")),
    ("GET", "/oauth/authorize?client_id=nope", None),
];

async fn distinguishing_shapes() -> Vec<String> {
    let app = build_app();
    let mut leaks = Vec::new();
    for &(method, suffix, form) in PRE_AUTH_SHAPES {
        let real = observe(
            &app,
            method,
            &format!("/ui/realms/{REAL_REALM}{suffix}"),
            form,
        )
        .await;
        let fake = observe(
            &app,
            method,
            &format!("/ui/realms/{FAKE_REALM}{suffix}"),
            form,
        )
        .await;

        if real.status != fake.status {
            leaks.push(format!(
                "{method} {suffix}: status {} vs {}",
                real.status, fake.status
            ));
        } else if real.body != fake.body {
            leaks.push(format!(
                "{method} {suffix}: body {} vs {} bytes",
                real.body.len(),
                fake.body.len()
            ));
        } else if real.header_names != fake.header_names {
            leaks.push(format!(
                "{method} {suffix}: header names {:?} vs {:?}",
                real.header_names, fake.header_names
            ));
        }
    }
    leaks
}

#[ignore = "openspec:production-readiness-remediation#21.11: byte-identity across pre-auth \
            realm shapes is not implemented yet; this test is the acceptance criterion for it"]
#[tokio::test]
async fn real_and_fabricated_realms_are_indistinguishable_pre_auth() {
    let leaks = distinguishing_shapes().await;
    assert!(
        leaks.is_empty(),
        "{} of {} pre-auth shapes distinguish a real realm from a fabricated one:\n  {}",
        leaks.len(),
        PRE_AUTH_SHAPES.len(),
        leaks.join("\n  ")
    );
}

#[tokio::test]
async fn malformed_realm_name_matches_the_unknown_realm_answer() {
    let app = build_app();
    let unknown = observe(&app, "GET", &format!("/ui/realms/{FAKE_REALM}/login"), None).await;
    let overlong = "a".repeat(129);
    let malformed = observe(&app, "GET", &format!("/ui/realms/{overlong}/login"), None).await;
    assert_eq!(
        unknown.status, malformed.status,
        "an over-long realm name must not be answered differently from an unknown one"
    );
}
