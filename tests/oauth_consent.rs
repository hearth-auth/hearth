use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditAction, AuditEngine, AuditQuery};
use hearth::core::{Clock, RealmId, SessionId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OAuthClient, RegisterClientRequest,
    SessionContext, UpdateClientRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET_BYTES: [u8; 32] = [42u8; 32];
const PASSWORD: &str = "correct-horse-battery-staple";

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

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    rbac: Arc<dyn RbacEngine>,
    realm_id: RealmId,
    alice_id: UserId,
    alice_session: SessionId,
    bob_id: UserId,
    bob_session: SessionId,
    untrusted_client: OAuthClient,
    trusted_client: OAuthClient,
}

#[allow(clippy::too_many_lines)]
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
    )) as Arc<dyn AuditEngine>;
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
            name: "acme".to_string(),
            config: None,
        })
        .expect("create realm");

    let alice = seed_active_user(&*identity, realm.id(), "alice@acme.test", "Alice");
    let bob = seed_active_user(&*identity, realm.id(), "bob@acme.test", "Bob");

    let alice_session = identity
        .create_session(realm.id(), &alice, &SessionContext::default())
        .expect("alice session")
        .id()
        .clone();
    let bob_session = identity
        .create_session(realm.id(), &bob, &SessionContext::default())
        .expect("bob session")
        .id()
        .clone();

    let untrusted_client = identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Third Party App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: Some("https://app.example.com/logo.png".to_string()),
                ..Default::default()
            },
        )
        .expect("register untrusted");

    let trusted_client = identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "First Party SSO".to_string(),
                redirect_uris: vec!["https://sso.internal/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                trust_level: hearth::identity::oidc::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register trusted");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET_BYTES),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    let app = web::router(state);

    Rig {
        app,
        identity,
        audit,
        rbac: authz,
        realm_id: realm.id().clone(),
        alice_id: alice,
        alice_session,
        bob_id: bob,
        bob_session,
        untrusted_client,
        trusted_client,
    }
}

fn seed_active_user(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    email: &str,
    display_name: &str,
) -> UserId {
    let user = identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: display_name.to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    identity
        .set_password(
            realm_id,
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");
    identity
        .update_user(
            realm_id,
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
        .expect("activate");
    user.id().clone()
}

fn auth_cookie(realm_id: &RealmId, session_id: &SessionId, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
    mac.update(session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        session_id.as_uuid(),
        realm_id.as_uuid(),
        tag,
        csrf,
    )
}

fn with_ticket_cookie(base: &str, user_id: &UserId, ticket: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
    mac.update(user_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(ticket.as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!("{base}; hearth_ui_oauth_ticket={ticket}.{tag}")
}

async fn body_utf8(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

fn ticket_from_response(resp: &axum::response::Response) -> Option<String> {
    for v in resp.headers().get_all(header::SET_COOKIE) {
        let s = v.to_str().ok()?;
        if let Some(rest) = s.strip_prefix("hearth_ui_oauth_ticket=") {
            let value = rest.split(';').next()?;
            let ticket = value.split('.').next()?;
            return Some(ticket.to_string());
        }
    }
    None
}

fn location_header(resp: &axum::response::Response) -> Option<String> {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn continue_target(resp: &axum::response::Response) -> Option<String> {
    resp.headers()
        .get(header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(";url="))
        .map(|(_, url)| url.to_string())
}

fn pkce_challenge(verifier: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref())
}
const TEST_PKCE_VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

fn authorize_url(
    client_id: &hearth::identity::OAuthClient,
    scope: &str,
    extra: &[(&str, &str)],
) -> String {
    let redir = &client_id.redirect_uris()[0];
    let challenge = pkce_challenge(TEST_PKCE_VERIFIER);
    let base = format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state=xyz&code_challenge={}&code_challenge_method=S256",
        client_id.client_id().as_uuid(),
        urlencode(redir),
        urlencode(scope),
        urlencode(&challenge),
    );
    extra
        .iter()
        .fold(base, |acc, (k, v)| format!("{acc}&{k}={}", urlencode(v)))
}

fn urlencode(s: &str) -> String {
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
async fn first_time_flow_shows_consent_then_issues_code() {
    let rig = build_rig();
    let csrf = "csrf-1";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile email", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    assert_eq!(location_header(&resp).as_deref(), Some("/ui/oauth/consent"));
    let ticket = ticket_from_response(&resp).expect("ticket cookie");

    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_utf8(resp).await;
    assert!(body.contains("Third Party App"), "client name missing");
    assert!(body.contains("profile"), "scope missing");
    assert!(body.contains("email"), "scope missing");

    let form = format!("_csrf={csrf}&ticket={ticket}&decision=approve&scope=profile&scope=email");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a consent POST ends on the continue page"
    );
    let loc = continue_target(&resp).expect("continue page Refresh target");
    assert!(
        loc.starts_with("https://app.example.com/cb?"),
        "expected client redirect, got {loc}"
    );
    assert!(loc.contains("code="), "missing authorization code in {loc}");
    assert!(loc.contains("state=xyz"), "state not echoed: {loc}");

    let rec = rig
        .identity
        .get_consent(
            &rig.realm_id,
            &hearth::identity::ConsentKey {
                user_id: rig.alice_id.clone(),
                client_id: rig.untrusted_client.client_id().clone(),
                org_id: None,
                resource: None,
            },
        )
        .expect("get")
        .expect("persisted");
    assert_eq!(rec.granted_scopes, vec!["email", "profile"]);
}

#[tokio::test]
async fn partial_approval_stores_only_approved_scopes() {
    let rig = build_rig();
    let csrf = "csrf-part";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile email", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf={csrf}&ticket={ticket}&decision=approve&scope=profile");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a consent POST ends on the continue page"
    );
    let loc = continue_target(&resp).expect("continue page Refresh target");
    assert!(loc.contains("code="), "expected code in {loc}");

    let rec = rig
        .identity
        .get_consent(
            &rig.realm_id,
            &hearth::identity::ConsentKey {
                user_id: rig.alice_id.clone(),
                client_id: rig.untrusted_client.client_id().clone(),
                org_id: None,
                resource: None,
            },
        )
        .expect("get")
        .expect("persisted");
    assert_eq!(rec.granted_scopes, vec!["profile"]);
}

#[tokio::test]
async fn returning_user_with_sufficient_consent_bypasses_prompt() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string(), "email".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant");

    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    let loc = location_header(&resp).expect("location");
    assert!(
        loc.starts_with("https://app.example.com/cb?"),
        "expected direct client redirect (bypass), got {loc}"
    );
    assert!(loc.contains("code="), "missing code in bypass: {loc}");
}

#[tokio::test]
async fn returning_user_with_new_scope_reprompts() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant");

    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile email", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    assert_eq!(location_header(&resp).as_deref(), Some("/ui/oauth/consent"));
}

#[tokio::test]
async fn deny_redirects_with_access_denied_error() {
    assert_refused("deny").await;
}

#[tokio::test]
async fn approving_no_scope_at_all_is_a_refusal() {
    assert_refused("approve").await;
}

async fn assert_refused(decision: &str) {
    let rig = build_rig();
    let csrf = "csrf-deny";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf={csrf}&ticket={ticket}&decision={decision}");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a consent POST ends on the continue page"
    );
    let loc = continue_target(&resp).expect("continue page Refresh target");
    assert!(
        loc.contains("error=access_denied"),
        "RFC 6749 §4.1.2.1 requires access_denied, got {loc}"
    );
    assert!(loc.contains("state=xyz"), "state missing from error: {loc}");

    let rec = rig
        .identity
        .get_consent(
            &rig.realm_id,
            &hearth::identity::ConsentKey {
                user_id: rig.alice_id.clone(),
                client_id: rig.untrusted_client.client_id().clone(),
                org_id: None,
                resource: None,
            },
        )
        .expect("get");
    assert!(rec.is_none());
}

#[tokio::test]
async fn trusted_client_bypasses_consent_even_with_no_record() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.trusted_client, "profile email", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    let loc = location_header(&resp).expect("location");
    assert!(
        loc.starts_with("https://sso.internal/cb?"),
        "expected direct redirect to trusted redirect_uri, got {loc}"
    );
    assert!(loc.contains("code="), "missing code for trusted client");
}

#[tokio::test]
async fn unauthenticated_user_is_redirected_to_login() {
    let rig = build_rig();
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    let loc = location_header(&resp).expect("location");
    assert!(
        loc.starts_with("/ui/realms/acme/login"),
        "expected login redirect, got {loc}"
    );
    assert!(loc.contains("return_to="), "missing return_to in {loc}");
}

#[tokio::test]
async fn invalid_redirect_uri_rejects_without_issuing_code() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let bad_url = format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fevil.com%2Fcb&response_type=code&scope=profile&state=x",
        rig.untrusted_client.client_id().as_uuid()
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(bad_url)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unknown_client_rejected() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let bogus = uuid::Uuid::new_v4();
    let url = format!(
        "/ui/oauth/authorize?client_id={bogus}&redirect_uri=https%3A%2F%2Fx%2Fy&response_type=code&scope=p&state=s"
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(url)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_app_that_is_switched_off_answers_like_an_unknown_app() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let ask = async |extra: &[(&str, &str)]| {
        let mut answers = Vec::new();
        for client in [&rig.trusted_client, &rig.untrusted_client] {
            let request = Request::builder()
                .uri(authorize_url(client, "profile email", extra))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req");
            let answer = rig.app.clone().oneshot(request).await.expect("oneshot");
            let status = answer.status();
            answers.push((status, body_utf8(answer).await.contains("unknown client")));
        }
        answers
    };
    assert!(ask(&[]).await.iter().all(|(_, unknown)| !unknown));

    for client in [&rig.trusted_client, &rig.untrusted_client] {
        let off = UpdateClientRequest {
            status: Some(hearth::identity::oidc::ApplicationStatus::Archived),
            ..Default::default()
        };
        rig.identity
            .update_client(&rig.realm_id, client.client_id(), &off)
            .expect("switch the app off");
    }

    let refused = [(StatusCode::BAD_REQUEST, true); 2];
    assert_eq!(ask(&[]).await, refused);
    assert_eq!(ask(&[("prompt", "none")]).await, refused);
}

#[tokio::test]
async fn prompt_none_with_no_consent_returns_consent_required() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(
                    &rig.untrusted_client,
                    "profile",
                    &[("prompt", "none")],
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    let loc = location_header(&resp).expect("location");
    assert!(
        loc.contains("error=consent_required"),
        "OIDC Core §3.1.2.1 requires consent_required on prompt=none, got {loc}"
    );
}

#[tokio::test]
async fn prompt_consent_forces_reprompt_even_with_existing_record() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant");

    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(
                    &rig.untrusted_client,
                    "profile",
                    &[("prompt", "consent")],
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    assert_eq!(location_header(&resp).as_deref(), Some("/ui/oauth/consent"));
}

#[tokio::test]
async fn csrf_protection_on_consent_post() {
    let rig = build_rig();
    let csrf = "csrf-good";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf=wrong&ticket={ticket}&decision=approve&scope=profile");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let rec = rig
        .identity
        .get_consent(
            &rig.realm_id,
            &hearth::identity::ConsentKey {
                user_id: rig.alice_id.clone(),
                client_id: rig.untrusted_client.client_id().clone(),
                org_id: None,
                resource: None,
            },
        )
        .expect("get");
    assert!(rec.is_none());
}

#[tokio::test]
async fn tampered_scope_in_post_body_is_rejected() {
    let rig = build_rig();
    let csrf = "csrf-tamper";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf={csrf}&ticket={ticket}&decision=approve&scope=admin");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn cross_user_ticket_replay_is_rejected() {
    let rig = build_rig();
    let csrf_a = "csrf-a";
    let alice_cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf_a);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");

    let csrf_b = "csrf-b";
    let bob_cookie = auth_cookie(&rig.realm_id, &rig.bob_session, csrf_b);
    let bob_cookie_with_ticket = with_ticket_cookie(&bob_cookie, &rig.bob_id, &ticket);
    let form = format!("_csrf={csrf_b}&ticket={ticket}&decision=approve&scope=profile");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &bob_cookie_with_ticket)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let rec = rig
        .identity
        .get_consent(
            &rig.realm_id,
            &hearth::identity::ConsentKey {
                user_id: rig.alice_id.clone(),
                client_id: rig.untrusted_client.client_id().clone(),
                org_id: None,
                resource: None,
            },
        )
        .expect("get");
    assert!(rec.is_none());
}

#[tokio::test]
async fn ticket_is_single_use_after_approve() {
    let rig = build_rig();
    let csrf = "csrf-su";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf={csrf}&ticket={ticket}&decision=approve&scope=profile");
    let ok = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form.clone()))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        ok.status(),
        StatusCode::OK,
        "the approval ends on the continue page"
    );
    assert!(
        continue_target(&ok).is_some(),
        "the approval continues to the client"
    );

    let replay = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn consent_granted_emits_audit_event() {
    let rig = build_rig();
    let csrf = "csrf-audit";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile email", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf={csrf}&ticket={ticket}&decision=approve&scope=profile&scope=email");
    let _ = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    let events = rig
        .audit
        .query(&AuditQuery {
            realm_id: rig.realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(AuditAction::ConsentGranted),
            limit: Some(10),
            agent_id: None,
            tool: None,
        })
        .expect("query");
    assert_eq!(events.len(), 1, "expected exactly 1 ConsentGranted event");
    let ev = &events[0];
    assert_eq!(
        ev.actor,
        rig.alice_id.as_uuid().to_string(),
        "actor must be the consenting user"
    );
    assert_eq!(ev.action, AuditAction::ConsentGranted);
    assert_eq!(ev.resource_type, "consent", "resource_type must be consent");
}

#[tokio::test]
async fn consent_denied_emits_audit_even_when_no_record_exists() {
    let rig = build_rig();
    let csrf = "csrf-denied";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);

    let form = format!("_csrf={csrf}&ticket={ticket}&decision=deny");
    let _ = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    let events = rig
        .audit
        .query(&AuditQuery {
            realm_id: rig.realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(AuditAction::ConsentDenied),
            limit: Some(10),
            agent_id: None,
            tool: None,
        })
        .expect("query");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, rig.alice_id.as_uuid().to_string());
}

#[tokio::test]
async fn list_consents_returns_only_current_user_consents() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant alice");
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.bob_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["email".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant bob");

    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/account/applications")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_utf8(resp).await;
    assert!(body.contains("Third Party App"), "client name missing");
    assert!(body.contains("profile"), "alice's scope missing");
    let client_id_s = rig.untrusted_client.client_id().as_uuid().to_string();
    let occurrences = body
        .matches(&format!("data-consent-client=\"{client_id_s}\""))
        .count();
    assert_eq!(occurrences, 1, "expected exactly one consent row");
}

#[tokio::test]
async fn self_revoke_consent_removes_record_and_reprompts_next_authorize() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant");

    let csrf = "csrf-revoke";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let client_id_s = rig.untrusted_client.client_id().as_uuid().to_string();
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/account/applications/{client_id_s}/revoke"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());
    assert_eq!(
        location_header(&resp).as_deref(),
        Some("/ui/account/applications")
    );

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(location_header(&resp).as_deref(), Some("/ui/oauth/consent"));
}

#[tokio::test]
async fn self_revoke_consent_emits_audit_event() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant");
    let csrf = "x";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let client_id_s = rig.untrusted_client.client_id().as_uuid().to_string();
    let _ = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/account/applications/{client_id_s}/revoke"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    let events = rig
        .audit
        .query(&AuditQuery {
            realm_id: rig.realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(AuditAction::ClientConsentRevoked),
            limit: Some(10),
            agent_id: None,
            tool: None,
        })
        .expect("query");
    assert_eq!(
        events.len(),
        1,
        "expected exactly 1 ClientConsentRevoked event (one row)"
    );
    let ev = &events[0];
    assert_eq!(
        ev.actor,
        rig.alice_id.as_uuid().to_string(),
        "actor must be the user who revoked their own consent"
    );
    assert_eq!(ev.action, AuditAction::ClientConsentRevoked);
    assert_eq!(ev.resource_type, "consent", "resource_type must be consent");
}

#[tokio::test]
async fn self_revoke_nonexistent_consent_returns_404() {
    let rig = build_rig();
    let csrf = "x";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let client_id_s = rig.untrusted_client.client_id().as_uuid().to_string();
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/account/applications/{client_id_s}/revoke"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn self_revoke_all_consents() {
    let rig = build_rig();
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.untrusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant");
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.alice_id.clone(),
                    client_id: rig.trusted_client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["email".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant 2");
    let csrf = "x";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/account/applications/revoke-all")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());

    let entries = rig
        .identity
        .list_consents_by_user(&rig.realm_id, &rig.alice_id)
        .expect("list");
    assert!(entries.is_empty(), "expected all consents gone");
}

struct AdminRig {
    app: axum::Router,
    audit: Arc<dyn AuditEngine>,
    identity: Arc<dyn IdentityEngine>,
    target_realm_id: RealmId,
    target_realm_name: String,
    admin_session: SessionId,
    admin_user: UserId,
    non_admin_session: SessionId,
    target_user: UserId,
    client: OAuthClient,
}

#[allow(clippy::too_many_lines)]
fn build_admin_rig() -> AdminRig {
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
    )) as Arc<dyn AuditEngine>;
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
    ) as Arc<dyn IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let target_realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("create realm");
    let target_user = seed_active_user(&*identity, target_realm.id(), "target@acme.test", "Target");
    let client = identity
        .register_client(
            target_realm.id(),
            &RegisterClientRequest {
                client_name: "Monitored App".to_string(),
                redirect_uris: vec!["https://x/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    identity
        .grant_consent(
            target_realm.id(),
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: target_user.clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["profile".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");

    let admin_realm_id = hearth::core::RealmId::new(uuid::Uuid::nil());
    let admin_user = identity
        .create_admin_user(&CreateUserRequest {
            email: "admin@hearth.local".to_string(),
            display_name: "Admin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin user");
    identity
        .set_password(
            &admin_realm_id,
            admin_user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("pw");
    identity
        .update_user(
            &admin_realm_id,
            admin_user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate");
    let admin_session = identity
        .create_session(&admin_realm_id, admin_user.id(), &SessionContext::default())
        .expect("admin session")
        .id()
        .clone();
    authz.seed_realm(&admin_realm_id).expect("seed");
    let admin_role = authz
        .get_role_by_name(&admin_realm_id, "realm.admin")
        .expect("lookup")
        .expect("seed role");
    authz
        .assign_role(
            &admin_realm_id,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(admin_user.id().clone()),
                role_id: admin_role.id.clone(),
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin role");

    let non_admin = seed_active_user(&*identity, target_realm.id(), "bob@acme.test", "Bob");
    let non_admin_session = identity
        .create_session(target_realm.id(), &non_admin, &SessionContext::default())
        .expect("non-admin session")
        .id()
        .clone();

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        authz,
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET_BYTES),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    let app = web::router(state);

    AdminRig {
        app,
        audit,
        identity,
        target_realm_id: target_realm.id().clone(),
        target_realm_name: target_realm.name().to_string(),
        admin_session,
        admin_user: admin_user.id().clone(),
        non_admin_session,
        target_user,
        client,
    }
}

fn admin_auth_cookie(session_id: &SessionId, csrf: &str) -> String {
    auth_cookie(
        &hearth::core::RealmId::new(uuid::Uuid::nil()),
        session_id,
        csrf,
    )
}

#[tokio::test]
async fn admin_can_list_any_users_consents_in_target_realm() {
    let rig = build_admin_rig();
    let cookie = admin_auth_cookie(&rig.admin_session, "x");
    let url = format!(
        "/ui/admin/realms/{}/users/{}/consents",
        rig.target_realm_name,
        rig.target_user.as_uuid(),
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(url)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_utf8(resp).await;
    assert!(
        body.contains("Monitored App"),
        "client name missing from admin view"
    );
    assert!(
        body.contains("target@acme.test"),
        "target user email missing"
    );
    assert!(body.contains("profile"), "scope missing");
    assert!(body.contains("Your name and basic profile"));
}

#[tokio::test]
async fn admin_revoke_on_behalf_emits_audit_event() {
    let rig = build_admin_rig();
    let csrf = "x";
    let cookie = admin_auth_cookie(&rig.admin_session, csrf);
    let url = format!(
        "/ui/admin/realms/{}/users/{}/consents/{}/revoke",
        rig.target_realm_name,
        rig.target_user.as_uuid(),
        rig.client.client_id().as_uuid(),
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(url)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(resp.status().is_redirection());

    let rec = rig
        .identity
        .get_consent(
            &rig.target_realm_id,
            &hearth::identity::ConsentKey {
                user_id: rig.target_user.clone(),
                client_id: rig.client.client_id().clone(),
                org_id: None,
                resource: None,
            },
        )
        .expect("get");
    assert!(rec.is_none(), "consent must be deleted after admin revoke");

    let events = rig
        .audit
        .query(&AuditQuery {
            realm_id: rig.target_realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(AuditAction::ClientConsentRevoked),
            limit: Some(10),
            agent_id: None,
            tool: None,
        })
        .expect("query");
    assert_eq!(
        events.len(),
        1,
        "expected exactly 1 ClientConsentRevoked event (one row)"
    );
    let ev = &events[0];
    assert_eq!(
        ev.actor,
        rig.admin_user.as_uuid().to_string(),
        "actor must be the admin who revoked it"
    );
    assert_eq!(ev.action, AuditAction::ClientConsentRevoked);
    assert_eq!(ev.resource_type, "consent", "resource_type must be consent");
}

#[tokio::test]
async fn non_admin_cannot_access_admin_consent_page() {
    let rig = build_admin_rig();
    let cookie = auth_cookie(&rig.target_realm_id, &rig.non_admin_session, "x");
    let url = format!(
        "/ui/admin/realms/{}/users/{}/consents",
        rig.target_realm_name,
        rig.target_user.as_uuid(),
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(url)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn toggling_require_consent_on_a_third_party_client_controls_the_prompt() {
    let rig = build_rig();
    let set_require_consent = |require: bool| {
        rig.identity
            .update_client(
                &rig.realm_id,
                rig.untrusted_client.client_id(),
                &UpdateClientRequest {
                    require_consent: Some(require),
                    ..Default::default()
                },
            )
            .expect("update");
    };
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    let authorize = || async {
        let resp = rig
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        location_header(&resp).expect("location")
    };

    set_require_consent(false);
    assert!(
        authorize().await.contains("code="),
        "with require_consent=false the code is issued without a prompt"
    );
    set_require_consent(true);
    assert_eq!(
        authorize().await,
        "/ui/oauth/consent",
        "now that require_consent=true, prompt should appear"
    );

    rig.identity
        .update_client(
            &rig.realm_id,
            rig.trusted_client.client_id(),
            &UpdateClientRequest {
                require_consent: Some(true),
                ..Default::default()
            },
        )
        .expect("update");
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.trusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert!(
        location_header(&resp).expect("location").contains("code="),
        "a first-party client never shows the consent screen"
    );
}

fn response_param(location: &str, name: &str) -> Option<String> {
    let params = location.split_once(['?', '#']).map(|(_, p)| p)?;
    params.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| {
            let bytes = v.as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).expect("utf8");
                    out.push(u8::from_str_radix(hex, 16).expect("hex"));
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).expect("utf8")
        })
    })
}

fn realm_issuer(rig: &Rig) -> String {
    let doc = rig
        .identity
        .realm_oidc_discovery(&rig.realm_id)
        .expect("realm discovery");
    assert!(
        doc.authorization_response_iss_parameter_supported,
        "the realm advertises RFC 9207 support"
    );
    doc.issuer
}

#[tokio::test]
async fn access_denied_error_redirect_carries_iss() {
    let rig = build_rig();
    let csrf = "csrf-deny-iss";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", &[]))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let ticket = ticket_from_response(&resp).expect("ticket");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "_csrf={csrf}&ticket={ticket}&decision=deny"
                )))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let loc = continue_target(&resp).expect("continue page Refresh target");
    assert_eq!(
        response_param(&loc, "error").as_deref(),
        Some("access_denied"),
        "{loc}"
    );
    assert_eq!(
        response_param(&loc, "iss"),
        Some(realm_issuer(&rig)),
        "RFC 9207: the error redirect must carry the realm issuer: {loc}"
    );
}

#[tokio::test]
async fn prompt_none_error_redirect_carries_iss_in_query_and_fragment() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "x");
    for (extra, sep) in [
        (&[("prompt", "none")][..], '?'),
        (
            &[("prompt", "none"), ("response_mode", "fragment")][..],
            '#',
        ),
    ] {
        let resp = rig
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(authorize_url(&rig.untrusted_client, "profile", extra))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        let loc = location_header(&resp).expect("location");
        let params = loc.split_once(sep).map(|(_, p)| p).unwrap_or_default();
        assert!(
            params.contains("error=consent_required"),
            "error in the {sep} part: {loc}"
        );
        assert!(params.contains("iss="), "iss in the {sep} part: {loc}");
        assert_eq!(
            response_param(&loc, "iss"),
            Some(realm_issuer(&rig)),
            "{loc}"
        );
    }
}

fn create_org(rig: &Rig, slug: &str) -> hearth::core::OrganizationId {
    rig.identity
        .create_organization(
            &rig.realm_id,
            &hearth::identity::CreateOrganizationRequest {
                name: slug.to_string(),
                slug: slug.to_string(),
                description: None,
                config: None,
                attributes: BTreeMap::new(),
            },
        )
        .expect("organization")
        .id()
        .clone()
}

fn query_param(location: &str, name: &str) -> Option<String> {
    let query = location.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

async fn authorize_get(
    rig: &Rig,
    cookie: &str,
    extra: &[(&str, &str)],
) -> axum::response::Response {
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_url(&rig.untrusted_client, "profile", extra))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot")
}

#[tokio::test]
async fn an_organization_the_user_cannot_use_is_refused_as_access_denied() {
    let rig = build_rig();
    create_org(&rig, "globex");
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, "csrf-org");

    let not_a_member = authorize_get(&rig, &cookie, &[("organization", "globex")]).await;
    let unknown = authorize_get(&rig, &cookie, &[("organization", "no-such-org")]).await;
    let mut answers = Vec::new();
    for resp in [not_a_member, unknown] {
        assert!(resp.status().is_redirection());
        let loc = location_header(&resp).expect("location");
        assert!(
            loc.starts_with("https://app.example.com/cb?"),
            "the refusal goes back to the client: {loc}"
        );
        answers.push((
            query_param(&loc, "error"),
            query_param(&loc, "error_description"),
        ));
    }
    assert_eq!(answers[0].0.as_deref(), Some("access_denied"));
    assert_eq!(
        answers[0], answers[1],
        "a non-member and an unknown organization get the same answer"
    );
}

#[tokio::test]
async fn consent_given_in_an_organization_is_bound_to_it() {
    let rig = build_rig();
    let acme = create_org(&rig, "acme");
    rig.identity
        .add_member(
            &rig.realm_id,
            &acme,
            &rig.alice_id,
            hearth::identity::OrganizationRole::Member,
        )
        .expect("membership");
    let csrf = "csrf-acme";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);

    let resp = authorize_get(&rig, &cookie, &[("organization", "acme")]).await;
    assert_eq!(location_header(&resp).as_deref(), Some("/ui/oauth/consent"));
    let ticket = ticket_from_response(&resp).expect("ticket cookie");
    let cookie2 = with_ticket_cookie(&cookie, &rig.alice_id, &ticket);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(header::COOKIE, &cookie2)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "_csrf={csrf}&ticket={ticket}&decision=approve&scope=profile"
                )))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    let loc = continue_target(&resp).expect("continue page Refresh target");
    assert!(loc.contains("code="), "approval issues a code: {loc}");

    let key = |org_id| hearth::identity::ConsentKey {
        user_id: rig.alice_id.clone(),
        client_id: rig.untrusted_client.client_id().clone(),
        org_id,
        resource: None,
    };
    let row = rig
        .identity
        .get_consent(&rig.realm_id, &key(Some(acme.clone())))
        .expect("get")
        .expect("the row is stored for the organization");
    assert_eq!(row.granted_by, rig.alice_id);
    assert_eq!(row.granted_via, hearth::identity::ConsentSurface::Web);
    assert!(rig
        .identity
        .get_consent(&rig.realm_id, &key(None))
        .expect("get")
        .is_none());

    let again = authorize_get(
        &rig,
        &cookie,
        &[("organization", acme.as_uuid().to_string().as_str())],
    )
    .await;
    assert!(
        location_header(&again).expect("location").contains("code="),
        "consent in acme covers acme"
    );
    let realm = authorize_get(&rig, &cookie, &[]).await;
    assert_eq!(
        location_header(&realm).as_deref(),
        Some("/ui/oauth/consent"),
        "consent in acme does not cover realm context"
    );
}

async fn decide(
    rig: &Rig,
    cookie: &str,
    csrf: &str,
    ticket: &str,
    decision: &str,
) -> axum::response::Response {
    let form = format!("_csrf={csrf}&ticket={ticket}&decision={decision}");
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/oauth/consent")
                .header(
                    header::COOKIE,
                    with_ticket_cookie(cookie, &rig.alice_id, ticket),
                )
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("req"),
        )
        .await
        .expect("oneshot")
}

#[tokio::test]
async fn a_request_refused_at_the_last_step_goes_back_to_the_app() {
    let rig = build_rig();
    let csrf = "csrf-nonce";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let open = authorize_get(&rig, &cookie, &[("nonce", "n1")]).await;
    let ticket = ticket_from_response(&open).expect("ticket");
    let first = decide(&rig, &cookie, csrf, &ticket, "approve&scope=profile").await;
    let first = continue_target(&first).expect("first answer");
    assert!(first.contains("code="), "{first}");

    let wrong = authorize_get(&rig, &cookie, &[("dpop_jkt", "short")]).await;
    let wrong = location_header(&wrong).expect("an answer for the app, not an error page");
    assert!(wrong.starts_with("https://app.example.com/cb?"), "{wrong}");
    assert_eq!(
        query_param(&wrong, "error").as_deref(),
        Some("invalid_request")
    );
    let why = query_param(&wrong, "error_description").expect("a description");
    assert!(why.starts_with("dpop_jkt%20must%20be"), "{why}");
    assert_eq!(query_param(&wrong, "state").as_deref(), Some("xyz"));
}

#[tokio::test]
async fn approving_no_scope_is_a_refusal_and_stores_nothing() {
    let rig = build_rig();
    let csrf = "csrf-none";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let open = authorize_get(&rig, &cookie, &[]).await;
    let ticket = ticket_from_response(&open).expect("ticket");
    let answer = decide(&rig, &cookie, csrf, &ticket, "approve").await;
    let to = continue_target(&answer).expect("an answer for the app");
    assert!(to.contains("error=access_denied"), "{to}");
    let consents = rig
        .identity
        .list_consents_by_user(&rig.realm_id, &rig.alice_id)
        .expect("consents");
    assert_eq!(consents.len(), 0, "nothing was approved");
}

#[tokio::test]
async fn a_decision_never_goes_to_an_address_the_app_no_longer_has() {
    for decision in ["deny", "approve&scope=profile"] {
        let rig = build_rig();
        let csrf = "csrf-gone";
        let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
        let open = authorize_get(&rig, &cookie, &[]).await;
        let ticket = ticket_from_response(&open).expect("ticket");
        rig.identity
            .update_client(
                &rig.realm_id,
                rig.untrusted_client.client_id(),
                &hearth::identity::UpdateClientRequest {
                    redirect_uris: Some(vec!["https://app.example.com/new".to_string()]),
                    ..Default::default()
                },
            )
            .expect("replace the address");
        let answer = decide(&rig, &cookie, csrf, &ticket, decision).await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{decision}");
        assert_eq!(location_header(&answer), None, "{decision}");
        assert_eq!(continue_target(&answer), None, "{decision}");
    }
}

#[tokio::test]
async fn an_app_that_names_a_permission_gets_no_other_after_the_consent_page() {
    let rig = build_rig();
    let role = rig
        .rbac
        .create_role(
            &rig.realm_id,
            &hearth::rbac::CreateRoleRequest {
                name: "reader".into(),
                permissions: ["docs.view", "docs.erase"]
                    .map(|p| hearth::rbac::Permission::new(p).expect("permission"))
                    .into(),
                ..Default::default()
            },
        )
        .expect("role");
    rig.rbac
        .assign_role(
            &rig.realm_id,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(rig.alice_id.clone()),
                role_id: role.id,
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assignment");
    rig.rbac
        .create_role(
            &rig.realm_id,
            &hearth::rbac::CreateRoleRequest {
                name: "unassigned".into(),
                permissions: vec![hearth::rbac::Permission::new("docs.admin").expect("permission")],
                ..Default::default()
            },
        )
        .expect("role");
    let csrf = "csrf-narrow";
    let cookie = auth_cookie(&rig.realm_id, &rig.alice_session, csrf);
    let everything = vec!["docs.erase".to_string(), "docs.view".to_string()];

    for (asked, ticked, expected) in [
        ("openid docs.view", "&scope=openid", vec![]),
        (
            "openid docs.view",
            "&scope=openid&scope=docs.view",
            vec!["docs.view".to_string()],
        ),
        ("openid docs.admin", "&scope=openid", vec![]),
        ("openid profile", "&scope=openid", everything),
    ] {
        let page = rig
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(authorize_url(
                        &rig.trusted_client,
                        asked,
                        &[("prompt", "consent")],
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        let ticket = ticket_from_response(&page).expect("the consent page");
        let decision = format!("approve{ticked}");
        let resp = decide(&rig, &cookie, csrf, &ticket, &decision).await;
        let location = continue_target(&resp).expect("back to the app");
        let code = query_param(&location, "code").expect("code");
        let tokens = rig
            .identity
            .exchange_authorization_code(
                &rig.realm_id,
                &hearth::identity::TokenExchangeRequest {
                    client_id: rig.trusted_client.client_id().clone(),
                    code,
                    redirect_uri: rig.trusted_client.redirect_uris()[0].clone(),
                    code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("tokens");
        let claims = rig
            .identity
            .validate_token(&rig.realm_id, tokens.access_token())
            .expect("claims");
        let mut held = claims.permissions.clone();
        held.sort();
        assert_eq!(held, expected, "asked {asked}, ticked {ticked}");
    }
}
