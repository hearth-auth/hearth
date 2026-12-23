use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, RequiredAction,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [13u8; 32];

fn with_ra_csrf(ra_token: &str, body: impl std::fmt::Display) -> String {
    let token = hearth::protocol::web::required_action::ra_form_token_for(
        &hearth::protocol::web::CookieSecret::from_bytes(COOKIE_SECRET),
        ra_token,
    );
    format!("{body}&_csrf={token}")
}
const PASSWORD: &str = "correct-horse-battery-staple-97";
const NEW_PASSWORD: &str = "new-password-after-required-action-99";

#[derive(Default)]
struct CapturingEmailSender {
    sent: Mutex<Vec<EmailMessage>>,
}

impl CapturingEmailSender {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn sent_count(&self) -> usize {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl EmailSender for CapturingEmailSender {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(message.clone());
        Ok(())
    }
}

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_name: String,
    realm_id: RealmId,
    email_sender: Arc<CapturingEmailSender>,
}

fn build_rig(default_actions: Vec<RequiredAction>) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
    ));
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as _,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit) as _,
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::rbac::RbacEngine>;

    let realm_name = format!("ra-browser-{}", uuid::Uuid::new_v4());
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: Some(RealmConfig {
                default_required_actions: default_actions,
                ..Default::default()
            }),
        })
        .expect("create realm");

    let email_sender = CapturingEmailSender::new();
    let email_svc = Arc::new(
        EmailService::new(
            Arc::clone(&email_sender) as _,
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::clone(&email_svc),
        data_dir,
    ));

    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        Arc::clone(&audit) as _,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(email_svc),
        Arc::clone(&clock),
    )
    .with_dev_mode(true);

    Rig {
        app: web::router(state),
        identity,
        realm_name,
        realm_id: realm.id().clone(),
        email_sender,
    }
}

fn create_user(rig: &Rig, email: &str) {
    let user = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Test User".to_string(),
                first_name: "T".to_string(),
                last_name: "U".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    rig.identity
        .set_password(
            &rig.realm_id,
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");

    rig.identity
        .update_user(
            &rig.realm_id,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate user");
}

async fn post_login(rig: &Rig, email: &str, return_to: Option<&str>) -> axum::response::Response {
    let mut body = format!(
        "email={}&password={}",
        url_encode(email),
        url_encode(PASSWORD),
    );
    if let Some(r) = return_to {
        use std::fmt::Write;
        let _ = write!(body, "&return_to={}", url_encode(r));
    }
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/realms/{}/login", rig.realm_name))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("build request"),
        )
        .await
        .expect("oneshot")
}

fn set_cookies(resp: &axum::response::Response) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect()
}

fn location_of(resp: &axum::response::Response) -> Option<String> {
    let value = |name| resp.headers().get(name).and_then(|v| v.to_str().ok());
    value(header::LOCATION).map(str::to_string).or_else(|| {
        value(header::REFRESH)
            .and_then(|v| v.split_once(";url="))
            .map(|(_, url)| url.to_string())
    })
}

fn assert_continue_page(resp: &axum::response::Response) {
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the continue page, got {}",
        resp.status()
    );
    assert!(
        resp.headers().get(header::LOCATION).is_none(),
        "the continue page carries no Location"
    );
    let refresh = resp
        .headers()
        .get(header::REFRESH)
        .and_then(|v| v.to_str().ok());
    assert!(
        refresh.is_some_and(|r| r.starts_with("0;url=")),
        "expected `Refresh: 0;url=…`, got {refresh:?}"
    );
}

fn find_cookie(cookies: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    cookies.iter().find(|c| c.starts_with(&prefix)).map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim_start_matches(&prefix)
            .to_string()
    })
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body bytes");
    String::from_utf8_lossy(&bytes).into_owned()
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

#[tokio::test]
async fn login_with_update_password_pending_redirects_to_interstitial() {
    let rig = build_rig(vec![RequiredAction::UpdatePassword]);
    create_user(&rig, "upw@ra-browser.test");

    let resp = post_login(&rig, "upw@ra-browser.test", None).await;

    assert_continue_page(&resp);
    assert_eq!(
        location_of(&resp).as_deref(),
        Some("/required-action/UPDATE_PASSWORD"),
        "must redirect to UPDATE_PASSWORD interstitial"
    );

    let cookies = set_cookies(&resp);

    assert!(
        find_cookie(&cookies, "hearth_ra_session").is_some(),
        "RA session cookie must be set: {cookies:?}"
    );

    assert!(
        find_cookie(&cookies, "hearth_ui_session").is_none(),
        "session cookie must NOT be set before required action completes: {cookies:?}"
    );
}

#[tokio::test]
async fn update_password_completion_issues_session_and_redirects_to_ui() {
    let rig = build_rig(vec![RequiredAction::UpdatePassword]);
    create_user(&rig, "upw-complete@ra-browser.test");

    let login_resp = post_login(&rig, "upw-complete@ra-browser.test", None).await;
    assert_continue_page(&login_resp);
    let ra_cookie_val = find_cookie(&set_cookies(&login_resp), "hearth_ra_session")
        .expect("RA session cookie must be set after login intercept");

    let body = format!(
        "current_password={}&new_password={}&confirm_password={}",
        url_encode(PASSWORD),
        url_encode(NEW_PASSWORD),
        url_encode(NEW_PASSWORD),
    );
    let complete_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_cookie_val}"))
                .body(Body::from(with_ra_csrf(&ra_cookie_val, body)))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&complete_resp);

    let completion_cookies = set_cookies(&complete_resp);

    assert!(
        find_cookie(&completion_cookies, "hearth_ui_session").is_some(),
        "session cookie must be set after completing UPDATE_PASSWORD: {completion_cookies:?}"
    );

    assert!(
        find_cookie(&completion_cookies, "hearth_ui_csrf").is_some(),
        "CSRF cookie must be set: {completion_cookies:?}"
    );

    let ra_cleared = completion_cookies
        .iter()
        .any(|c| c.starts_with("hearth_ra_session=") && c.contains("Max-Age=0"));
    assert!(
        ra_cleared,
        "RA cookie must be cleared: {completion_cookies:?}"
    );

    assert_eq!(
        location_of(&complete_resp).as_deref(),
        Some("/ui"),
        "must redirect to /ui after completing required action"
    );
}

#[tokio::test]
async fn required_action_login_revokes_the_prior_session() {
    use hearth::identity::SessionContext;
    use hearth::protocol::web::auth::{issue_auth_cookies, SESSION_COOKIE};

    let rig = build_rig(vec![RequiredAction::UpdatePassword]);
    create_user(&rig, "upw-rotate@ra-browser.test");
    let other = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "prior-holder@ra-browser.test".to_string(),
                display_name: "Prior Holder".to_string(),
                first_name: "P".to_string(),
                last_name: "H".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create other user");
    let prior = rig
        .identity
        .create_session(&rig.realm_id, other.id(), &SessionContext::default())
        .expect("prior session");
    let prior_cookie = issue_auth_cookies(
        &CookieSecret::from_bytes(COOKIE_SECRET),
        &rig.realm_id,
        prior.id(),
        false,
    )
    .session_cookie;
    let prior_pair = prior_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    let login_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/realms/{}/login", rig.realm_name))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, prior_pair.clone())
                .body(Body::from(format!(
                    "email={}&password={}",
                    url_encode("upw-rotate@ra-browser.test"),
                    url_encode(PASSWORD),
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        location_of(&login_resp).as_deref(),
        Some("/required-action/UPDATE_PASSWORD"),
        "control: the login is intercepted by the required action"
    );
    let ra_cookie_val = find_cookie(&set_cookies(&login_resp), "hearth_ra_session")
        .expect("RA session cookie must be set after login intercept");

    let body = format!(
        "current_password={}&new_password={}&confirm_password={}",
        url_encode(PASSWORD),
        url_encode(NEW_PASSWORD),
        url_encode(NEW_PASSWORD),
    );
    let complete_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_cookie_val}"))
                .body(Body::from(with_ra_csrf(&ra_cookie_val, body)))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_continue_page(&complete_resp);
    let new_session = find_cookie(&set_cookies(&complete_resp), SESSION_COOKIE)
        .expect("the completed flow sets a session cookie");
    assert_ne!(
        format!("{SESSION_COOKIE}={new_session}"),
        prior_pair,
        "the new session must have a new ID"
    );

    assert!(
        rig.identity
            .get_session(&rig.realm_id, prior.id())
            .expect("look up prior session")
            .is_none(),
        "the session the browser held before the login must be revoked"
    );
}

#[tokio::test]
async fn update_password_completion_with_return_to_redirects_to_original_dest() {
    let rig = build_rig(vec![RequiredAction::UpdatePassword]);
    create_user(&rig, "upw-returnto@ra-browser.test");

    let login_resp = post_login(&rig, "upw-returnto@ra-browser.test", Some("/ui/account")).await;
    assert_continue_page(&login_resp);
    let ra_cookie_val = find_cookie(&set_cookies(&login_resp), "hearth_ra_session")
        .expect("RA session cookie must be set");

    let body = format!(
        "current_password={}&new_password={}&confirm_password={}",
        url_encode(PASSWORD),
        url_encode(NEW_PASSWORD),
        url_encode(NEW_PASSWORD),
    );
    let complete_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_cookie_val}"))
                .body(Body::from(with_ra_csrf(&ra_cookie_val, body)))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&complete_resp);

    assert_eq!(
        location_of(&complete_resp).as_deref(),
        Some("/ui/account"),
        "must redirect to return_to after completing required action"
    );

    assert!(
        find_cookie(&set_cookies(&complete_resp), "hearth_ui_session").is_some(),
        "session cookie must be set"
    );
}

#[tokio::test]
async fn login_with_verify_email_pending_redirects_to_interstitial() {
    let rig = build_rig(vec![RequiredAction::VerifyEmail]);
    create_user(&rig, "ve@ra-browser.test");

    let resp = post_login(&rig, "ve@ra-browser.test", None).await;

    assert_continue_page(&resp);
    assert_eq!(
        location_of(&resp).as_deref(),
        Some("/required-action/VERIFY_EMAIL"),
        "must redirect to VERIFY_EMAIL interstitial"
    );

    let cookies = set_cookies(&resp);
    assert!(
        find_cookie(&cookies, "hearth_ra_session").is_some(),
        "RA session cookie must be set: {cookies:?}"
    );
    assert!(
        find_cookie(&cookies, "hearth_ui_session").is_none(),
        "session cookie must NOT be set before VERIFY_EMAIL completes: {cookies:?}"
    );
}

#[tokio::test]
async fn verify_email_resend_with_ra_cookie_dispatches_transport_call() {
    let rig = build_rig(vec![RequiredAction::VerifyEmail]);
    create_user(&rig, "ve-resend@ra-browser.test");

    let login_resp = post_login(&rig, "ve-resend@ra-browser.test", None).await;
    assert_continue_page(&login_resp);
    let ra_cookie_val = find_cookie(&set_cookies(&login_resp), "hearth_ra_session")
        .expect("RA session cookie must be set");

    let sent_before = rig.email_sender.sent_count();
    let resend_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/required-action/VERIFY_EMAIL")
                .header(header::COOKIE, format!("hearth_ra_session={ra_cookie_val}"))
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resend_resp.status(),
        StatusCode::OK,
        "resend page must return 200 (not 400 'no active session'): {}",
        resend_resp.status()
    );

    let body = body_text(resend_resp).await;
    assert!(
        body.contains("check your email")
            || body.contains("Check your email")
            || body.contains("verification"),
        "resend page must show email-sent confirmation: snippet = {body:.200}"
    );

    let arrived = async {
        while rig.email_sender.sent_count() == sent_before {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), arrived)
        .await
        .expect("the page must dispatch a transport call");
}

#[tokio::test]
async fn login_with_no_required_actions_issues_session_immediately() {
    let rig = build_rig(vec![]);
    create_user(&rig, "clean@ra-browser.test");

    let resp = post_login(&rig, "clean@ra-browser.test", None).await;

    assert_continue_page(&resp);
    assert_eq!(location_of(&resp).as_deref(), Some("/ui"));

    let cookies = set_cookies(&resp);
    assert!(
        find_cookie(&cookies, "hearth_ui_session").is_some(),
        "session cookie must be set for clean user: {cookies:?}"
    );
    assert!(
        find_cookie(&cookies, "hearth_ra_session").is_none_or(|value| value.is_empty()),
        "a clean user gets no RA token, at most the removal of an old one: {cookies:?}"
    );
}
