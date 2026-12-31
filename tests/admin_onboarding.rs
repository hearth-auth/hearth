use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::{Clock, PageRequest, RealmId, SessionId, SystemClock};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::browser::body_text;
use tower::ServiceExt;

const COOKIE_SECRET_BYTES: [u8; 32] = [77u8; 32];
const CSRF: &str = "test-csrf-onboarding";

#[derive(Default)]
struct Outbox(Mutex<Vec<EmailMessage>>);

impl EmailSender for Outbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0.lock().expect("outbox").push(message.clone());
        Ok(())
    }
}

fn email_service(outbox: &Arc<Outbox>) -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::clone(outbox) as Arc<dyn EmailSender>,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    admin_session_id: SessionId,
    outbox: Arc<Outbox>,
}

#[allow(clippy::too_many_lines)]
fn build_rig(pre_create_realm: bool) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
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
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let system_realm_id = RealmId::new(uuid::Uuid::nil());
    let admin = identity
        .create_admin_user(&CreateUserRequest {
            email: "admin@test.local".to_string(),
            display_name: "Admin".to_string(),
            ..Default::default()
        })
        .expect("create admin");
    identity
        .set_password(
            &system_realm_id,
            admin.id(),
            &CleartextPassword::from_string("hunter2!-pass".to_string()),
        )
        .expect("set password");
    identity
        .update_user(
            &system_realm_id,
            admin.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate admin");

    rbac.seed_realm(&system_realm_id)
        .expect("seed system realm");
    let admin_role = rbac
        .get_role_by_name(&system_realm_id, "realm.admin")
        .expect("lookup role")
        .expect("role exists");
    rbac.assign_role(
        &system_realm_id,
        &hearth::rbac::AssignRoleRequest {
            subject: hearth::rbac::Subject::User(admin.id().clone()),
            role_id: admin_role.id,
            scope: hearth::rbac::Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign role");

    let admin_session = identity
        .create_session(
            &system_realm_id,
            admin.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");

    if pre_create_realm {
        identity
            .create_realm(&CreateRealmRequest {
                name: "existing-realm".to_string(),
                config: None,
            })
            .expect("pre-create realm");
    }

    let outbox = Arc::new(Outbox::default());
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        email_service(&outbox),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        audit,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET_BYTES),
        Some(email_service(&outbox)),
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    let app = web::router(state);

    Rig {
        app,
        identity,
        admin_session_id: admin_session.id().clone(),
        outbox,
    }
}

impl Rig {
    async fn page(&self, path: &str) -> (StatusCode, String) {
        let request = Request::get(path)
            .header(header::COOKIE, admin_cookie(&self.admin_session_id))
            .body(Body::empty())
            .expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("answer");
        (answer.status(), body_text(answer).await)
    }

    async fn invite(&self, fields: &str) -> axum::response::Response {
        let request = Request::post("/ui/admin/onboarding/invite")
            .header(header::COOKIE, admin_cookie(&self.admin_session_id))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(csrf_body(fields)))
            .expect("request");
        self.app.clone().oneshot(request).await.expect("answer")
    }
}

fn admin_cookie(session_id: &SessionId) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let system_realm = RealmId::new(uuid::Uuid::nil());
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
    mac.update(session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(system_realm.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        session_id.as_uuid(),
        system_realm.as_uuid(),
        tag,
        CSRF,
    )
}

fn csrf_body(extra: &str) -> String {
    format!("_csrf={CSRF}&{extra}")
}

#[tokio::test]
async fn wizard_renders_on_first_run() {
    let rig = build_rig(false);
    let cookie = admin_cookie(&rig.admin_session_id);

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/onboarding")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1 << 20).await.expect("test");
    let html = std::str::from_utf8(&body).expect("test");
    assert!(
        html.contains("Declare your first realm"),
        "wizard step 1 heading"
    );
}

#[tokio::test]
async fn wizard_skips_when_realm_exists() {
    let rig = build_rig(true);
    let cookie = admin_cookie(&rig.admin_session_id);

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/onboarding")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers().get("location").expect("test"), "/ui");
}

#[tokio::test]
async fn the_wizard_does_not_create_a_realm() {
    let rig = build_rig(false);
    let cookie = admin_cookie(&rig.admin_session_id);

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/onboarding/realm")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(csrf_body(
                    "display_name=Acme&realm_name=acme&theme=ember",
                )))
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let realms = rig
        .identity
        .list_realms(&PageRequest::new(0, 10))
        .expect("list realms");
    assert_eq!(realms.items.len(), 0, "a realm comes from hearth.yaml only");
}

#[tokio::test]
async fn step2_says_when_the_realm_is_not_there_yet() {
    let rig = build_rig(false);
    let cookie = admin_cookie(&rig.admin_session_id);

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .uri("/ui/admin/onboarding/app?realm=acme")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn step2_app_get_renders() {
    let rig = build_rig(true);
    let cookie = admin_cookie(&rig.admin_session_id);

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/onboarding/app?realm=existing-realm")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::OK);
    let html = std::str::from_utf8(&to_bytes(resp.into_body(), 1 << 20).await.expect("test"))
        .expect("test")
        .to_string();
    assert!(html.contains("Register an application"), "step 2 heading");
}

#[tokio::test]
async fn step2_creates_app_and_redirects() {
    let rig = build_rig(true);
    let cookie = admin_cookie(&rig.admin_session_id);

    let step2_body = csrf_body(
        "realm=existing-realm&app_name=My+App&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&grant_authorization_code=1",
    );
    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/onboarding/app")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(step2_body))
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get("location")
        .expect("test")
        .to_str()
        .expect("test");
    assert!(
        loc.starts_with("/ui/admin/onboarding/invite"),
        "redirects to step 3: {loc}"
    );
}

#[tokio::test]
async fn step3_invite_get_renders() {
    let rig = build_rig(true);
    let cookie = admin_cookie(&rig.admin_session_id);

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/onboarding/invite?realm=existing-realm")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::OK);
    let html = std::str::from_utf8(&to_bytes(resp.into_body(), 1 << 20).await.expect("test"))
        .expect("test")
        .to_string();
    assert!(html.contains("Invite a team member"), "step 3 heading");
}

#[tokio::test]
async fn step3_creates_user_and_redirects() {
    let rig = build_rig(true);
    let cookie = admin_cookie(&rig.admin_session_id);

    let step3_body = csrf_body("realm=existing-realm&email=newuser%40example.com&role=admin");
    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/onboarding/invite")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(step3_body))
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get("location")
        .expect("test")
        .to_str()
        .expect("test");
    assert!(
        loc.starts_with("/ui/admin/onboarding/email"),
        "redirects to step 4: {loc}"
    );
    assert!(loc.contains("invited="), "invited param present: {loc}");
}

#[tokio::test]
async fn test_email_returns_htmx_fragment() {
    let rig = build_rig(false);
    let cookie = admin_cookie(&rig.admin_session_id);

    let body = csrf_body("recipient=test%40example.com");
    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/onboarding/email/test")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("test"),
        )
        .await
        .expect("test");

    assert_eq!(resp.status(), StatusCode::OK);
    let html = std::str::from_utf8(&to_bytes(resp.into_body(), 1 << 20).await.expect("test"))
        .expect("test")
        .to_string();
    assert!(
        html.contains("email-test-result"),
        "HTMX fragment contains result div: {html}"
    );
}

#[tokio::test]
async fn the_last_page_shows_links_that_work() {
    let rig = build_rig(true);
    let (status, html) = rig
        .page("/ui/admin/onboarding/complete?realm=existing-realm&app=My+App&client_id=abc123&invited=user%40example.com")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("You're all set"), "completion heading");
    assert!(html.contains("/realms/existing-realm/.well-known/openid-configuration"));
    assert!(html.contains("/realms/existing-realm/token"));
    let realm = rig
        .identity
        .get_realm_by_name("existing-realm")
        .expect("read")
        .expect("realm");
    assert!(html.contains(&format!("X-Realm-ID: {}", realm.id().as_uuid())));
    for part in html.split("href=\"").skip(1) {
        let address = &part[..part.find('"').expect("end of the address")];
        if address.starts_with("/ui") {
            let (status, _) = rig.page(address).await;
            assert!(
                status.is_success() || status.is_redirection(),
                "{address}: {status}"
            );
        }
    }
}

#[tokio::test]
async fn every_step_keeps_the_realm() {
    let rig = build_rig(true);
    for (step, next) in [
        ("app", "invite"),
        ("invite", "email"),
        ("email", "complete"),
    ] {
        let (_, html) = rig
            .page(&format!("/ui/admin/onboarding/{step}?realm=existing-realm"))
            .await;
        let link = html
            .split("href=\"")
            .find(|part| part.starts_with(&format!("/ui/admin/onboarding/{next}")))
            .unwrap_or_else(|| panic!("no link from {step} to {next}"));
        assert!(
            link[..link.find('"').expect("end")].contains("realm=existing-realm"),
            "{step}"
        );
        let (status, _) = rig.page(&format!("/ui/admin/onboarding/{step}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{step} without a realm");
    }
}

#[tokio::test]
async fn an_invited_colleague_gets_a_mail_to_set_a_first_password() {
    let rig = build_rig(true);
    let answer = rig
        .invite("realm=existing-realm&email=newuser%40example.com&role=admin")
        .await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    let sent = rig.outbox.0.lock().expect("outbox").clone();
    let [mail] = &sent[..] else {
        panic!("one mail, got {}", sent.len());
    };
    let text = format!("{} {}", mail.subject, mail.text_body);
    assert!(mail.subject.contains("Welcome"), "{text}");
    assert!(!text.contains("30 minutes"), "{text}");
}

#[derive(Clone, Default)]
struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl CaptureWriter {
    fn contents(&self) -> String {
        let bytes = self.0.lock().expect("capture mutex").clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl std::io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("capture mutex").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureWriter {
    type Writer = Self;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn step3_invite_does_not_log_the_reset_token() {
    let capture = CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _log_guard = tracing::subscriber::set_default(subscriber);

    let rig = build_rig(true);
    let answer = rig
        .invite("realm=existing-realm&email=newadmin%40example.com&role=admin")
        .await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);

    let sent = rig.outbox.0.lock().expect("outbox").clone();
    let text = &sent.first().expect("a mail").text_body;
    let (_, token) = text.split_once("token=").expect("a link with a token");
    let token: String = token
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "-_".contains(*c))
        .collect();
    assert!(token.len() > 20, "{text}");
    let logged = capture.contents();
    assert!(!logged.is_empty(), "the log is captured");
    assert!(!logged.contains(&token), "the token is in the log");
}
