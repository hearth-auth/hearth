use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use data_encoding::BASE64URL_NOPAD;
use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, RealmId, SessionId, SystemClock, Timestamp};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OAuthClient, PasswordPolicy,
    RealmConfig, RegisterClientRequest, RequiredAction, SessionContext, UpdateUserRequest,
    UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [9u8; 32];

fn with_ra_csrf(ra_token: &str, body: impl std::fmt::Display) -> String {
    let token = hearth::protocol::web::required_action::ra_form_token_for(
        &hearth::protocol::web::CookieSecret::from_bytes(COOKIE_SECRET),
        ra_token,
    );
    format!("{body}&_csrf={token}")
}

fn ra_form_token(ra_token: &str) -> String {
    hearth::protocol::web::required_action::ra_form_token_for(
        &CookieSecret::from_bytes(COOKIE_SECRET),
        ra_token,
    )
}
const PASSWORD: &str = "TestPassword-hearth-ra";
const PKCE_VERIFIER: &str = "dGVzdC12ZXJpZmllci10aGlzLWlzLTQzLWNoYXJhY3RlcnM";

fn pkce_challenge(verifier: &str) -> String {
    BASE64URL_NOPAD
        .encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref())
}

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

struct Rig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    client: OAuthClient,
}

fn build_rig(clock: &Arc<dyn Clock>, realm_config: RealmConfig) -> Rig {
    build_rig_mode(clock, realm_config, true)
}

fn build_rig_mode(clock: &Arc<dyn Clock>, realm_config: RealmConfig, dev_mode: bool) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as _,
        Arc::clone(clock),
    ));
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as _,
            Arc::clone(clock),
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
        Arc::clone(clock),
    )) as Arc<dyn RbacEngine>;

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: format!("ra-pw-test-{}", uuid::Uuid::new_v4()),
            config: Some(realm_config),
        })
        .expect("create realm");

    let client = identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Test App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                require_consent: false,
                grant_types: vec!["authorization_code".to_string()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        null_email(),
        data_dir,
    ));

    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        Arc::clone(&audit) as _,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        Arc::clone(clock),
    )
    .with_dev_mode(dev_mode);

    Rig {
        app: web::router(state),
        identity,
        realm_id: realm.id().clone(),
        client,
    }
}

fn build_rig_default() -> Rig {
    build_rig(
        &(Arc::new(SystemClock) as Arc<dyn Clock>),
        RealmConfig {
            default_required_actions: vec![RequiredAction::UpdatePassword],
            ..Default::default()
        },
    )
}

fn create_user_with_session(rig: &Rig, email: &str) -> String {
    let user = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Test User".to_string(),
                first_name: "Test".to_string(),
                last_name: "User".to_string(),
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
        .expect("activate");

    let session = rig
        .identity
        .create_session(&rig.realm_id, user.id(), &SessionContext::default())
        .expect("session");

    session_cookie(&rig.realm_id, session.id(), "csrf-tok")
}

fn session_cookie(realm_id: &RealmId, session_id: &SessionId, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("hmac");
    mac.update(session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm_id.as_uuid().as_bytes());
    let tag = BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        session_id.as_uuid(),
        realm_id.as_uuid(),
        tag,
        csrf,
    )
}

fn authorize_uri(client: &OAuthClient, scope: &str) -> String {
    let challenge = pkce_challenge(PKCE_VERIFIER);
    format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state=s&code_challenge={}&code_challenge_method=S256",
        client.client_id().as_uuid(),
        urlencode("https://app.example.com/cb"),
        urlencode(scope),
        urlencode(&challenge),
    )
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

fn ra_cookie_value(resp: &axum::response::Response) -> Option<String> {
    for v in resp.headers().get_all(header::SET_COOKIE) {
        let s = v.to_str().ok()?;
        if let Some(rest) = s.strip_prefix("hearth_ra_session=") {
            return Some(rest.split(';').next()?.to_string());
        }
    }
    None
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

async fn obtain_ra_cookie(rig: &Rig, session_cookie_val: &str) -> String {
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(authorize_uri(&rig.client, "openid"))
                .header(header::COOKIE, session_cookie_val)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert!(
        resp.status().is_redirection(),
        "authorize should redirect to required-action page, got: {}",
        resp.status()
    );
    let loc = location_of(&resp).expect("Location header");
    assert!(
        loc.contains("/required-action/UPDATE_PASSWORD"),
        "unexpected redirect: {loc}"
    );
    ra_cookie_value(&resp).expect("RA session cookie in authorize response")
}

#[tokio::test]
async fn get_update_password_renders_form() {
    let rig = build_rig_default();
    let cookie = create_user_with_session(&rig, "get-form@example.com");
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("update-password-form"),
        "form data-testid not found in:\n{body}"
    );
    assert!(body.contains("new_password"), "new_password field missing");
    assert!(
        body.contains("confirm_password"),
        "confirm_password field missing"
    );
}

#[tokio::test]
async fn get_without_ra_cookie_returns_400() {
    let rig = build_rig_default();

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/required-action/UPDATE_PASSWORD")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn post_without_ra_cookie_returns_400() {
    let rig = build_rig_default();

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "current_password=x&new_password=Abc123!&confirm_password=Abc123!",
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn post_valid_password_resumes_oidc_flow() {
    let rig = build_rig_default();
    let cookie = create_user_with_session(&rig, "success@example.com");
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let new_password = "NewPassword-secure-1!";

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::from(with_ra_csrf(
                    &ra_token,
                    format!(
                        "current_password={}&new_password={}&confirm_password={}",
                        urlencode(PASSWORD),
                        urlencode(new_password),
                        urlencode(new_password)
                    ),
                )))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&resp);
    let loc = location_of(&resp).expect("Location header");
    assert!(
        loc.starts_with("https://app.example.com/cb?code="),
        "expected redirect to callback with code, got: {loc}"
    );
    let code = loc
        .split_once("code=")
        .and_then(|(_, rest)| rest.split('&').next())
        .expect("code");
    let tokens = rig
        .identity
        .exchange_authorization_code(
            &rig.realm_id,
            &hearth::identity::TokenExchangeRequest {
                client_id: rig.client.client_id().clone(),
                code: code.to_string(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                code_verifier: Some(PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange");
    let payload = tokens.id_token().split('.').nth(1).expect("payload");
    let id: serde_json::Value = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .expect("base64url"),
    )
    .expect("claims");
    assert!(
        id["auth_time"].is_i64(),
        "the ID token must say when the user signed in: {id}"
    );
}

#[tokio::test]
async fn post_valid_password_clears_required_action_from_user() {
    let rig = build_rig_default();
    let cookie = create_user_with_session(&rig, "clear-ra@example.com");

    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let ra_parts: Vec<&str> = ra_token.split('.').collect();
    assert_eq!(ra_parts.len(), 3);
    let claims_json = BASE64URL_NOPAD
        .decode(ra_parts[1].as_bytes())
        .expect("decode claims");
    let claims: serde_json::Value = serde_json::from_slice(&claims_json).expect("parse claims");
    let user_id_str = claims["sub"].as_str().expect("sub");
    let user_uuid = uuid::Uuid::parse_str(user_id_str).expect("uuid");
    let user_id = hearth::core::UserId::new(user_uuid);

    let new_password = "SecureNewPass-99!";

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::from(with_ra_csrf(
                    &ra_token,
                    format!(
                        "current_password={}&new_password={}&confirm_password={}",
                        urlencode(PASSWORD),
                        urlencode(new_password),
                        urlencode(new_password)
                    ),
                )))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&resp);

    let user = rig
        .identity
        .get_user(&rig.realm_id, &user_id)
        .expect("get_user ok")
        .expect("user exists");
    assert!(
        !user
            .required_actions()
            .contains(&RequiredAction::UpdatePassword),
        "UPDATE_PASSWORD should be removed from user record after completion"
    );
}

#[tokio::test]
async fn post_policy_violation_rerenders_form_with_error() {
    let rig = build_rig(
        &(Arc::new(SystemClock) as Arc<dyn Clock>),
        RealmConfig {
            default_required_actions: vec![RequiredAction::UpdatePassword],
            password_policy: Some(PasswordPolicy {
                min_length: Some(20),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let cookie = create_user_with_session(&rig, "policy@example.com");
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::from(with_ra_csrf(&ra_token, format!(
                    "current_password={PASSWORD}&new_password=twelve-chars!&confirm_password=twelve-chars!"
                ))))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "policy violation should re-render form (200), not redirect"
    );
    let body = body_text(resp).await;
    assert!(
        body.contains("update-password-form"),
        "form must be re-rendered on violation"
    );
    assert!(
        body.contains("at least 20"),
        "violation error message missing from: {body}"
    );
}

#[tokio::test]
async fn post_password_mismatch_rerenders_form() {
    let rig = build_rig_default();
    let cookie = create_user_with_session(&rig, "mismatch@example.com");
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::from(with_ra_csrf(&ra_token, format!(
                    "current_password={PASSWORD}&new_password=SecurePassword1!&confirm_password=DifferentPassword1!"
                ))))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_text(resp).await;
    assert!(
        body.contains("do not match"),
        "mismatch error not found in: {body}"
    );
}

#[tokio::test]
async fn post_expired_ra_token_redirects_to_the_sign_in_page() {
    use hearth::identity::ra_token::OidcParams;

    let rig = build_rig_default();

    let user = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "expired@example.com".to_string(),
                display_name: "Expired User".to_string(),
                first_name: "E".to_string(),
                last_name: "U".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let past = Timestamp::from_micros(1_000_000);
    let expired_token = rig
        .identity
        .generate_ra_token(
            &rig.realm_id,
            user.id(),
            vec![RequiredAction::UpdatePassword],
            OidcParams {
                session_id: None,
                dpop_jkt: None,
                organization: None,
                client_id: rig.client.client_id().as_uuid().to_string(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                scope: "openid".to_string(),
                code_challenge: "Y46VDv1_9BNSVpCJTxSBi3bHXX7h4wWOWpQ5xEoKcLs".to_string(),
                code_challenge_method: "S256".to_string(),
                nonce: None,
                state: Some("s".to_string()),
                response_type: "code".to_string(),
                response_mode: None,
                prompt: String::new(),
                mfa_proof: hearth::identity::MfaProof::None,
                sign_in: hearth::identity::SignInMethod::Unknown,
                browser_session_revoked: false,
                proof_added: false,
                old_factor_proved: false,
                resource: None,
            },
            uuid::Uuid::nil(),
            None,
            past,
        )
        .expect("generate expired ra token");

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={expired_token}"))
                .body(Body::from(with_ra_csrf(&expired_token, format!(
                    "current_password={PASSWORD}&new_password=SomePassword1!&confirm_password=SomePassword1!"
                ))))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&resp);
    assert_eq!(location_of(&resp), Some(login_page(&rig)));
}

#[tokio::test]
async fn update_password_in_multi_action_flow_advances_to_next() {
    let rig = build_rig_default();
    let cookie = create_user_with_session(&rig, "multi-action@example.com");
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::from(with_ra_csrf(&ra_token, format!(
                    "current_password={PASSWORD}&new_password=MultiActionPass1!&confirm_password=MultiActionPass1!"
                ))))
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_continue_page(&resp);
    let loc = location_of(&resp).unwrap_or_default();
    assert!(
        loc.starts_with("https://app.example.com/cb?code="),
        "expected auth code redirect after completing last action, got: {loc}"
    );
}

fn build_prod_rig() -> Rig {
    build_rig_mode(
        &(Arc::new(SystemClock) as Arc<dyn Clock>),
        RealmConfig {
            default_required_actions: vec![RequiredAction::UpdatePassword],
            ..Default::default()
        },
        false,
    )
}

fn csrf_cookie_value(resp: &axum::response::Response) -> Option<String> {
    for v in resp.headers().get_all(header::SET_COOKIE) {
        let s = v.to_str().ok()?;
        if let Some(rest) = s.strip_prefix("hearth_ui_csrf=") {
            return Some(rest.split(';').next()?.to_string());
        }
    }
    None
}

async fn post_update_password(
    rig: &Rig,
    ra_token: &str,
    cookie_extra: Option<&str>,
    body: String,
) -> axum::response::Response {
    let mut cookie = format!("hearth_ra_session={ra_token}");
    if let Some(extra) = cookie_extra {
        cookie.push_str("; ");
        cookie.push_str(extra);
    }
    let body = if body.split('&').any(|kv| kv.starts_with("_csrf=")) {
        body
    } else {
        format!("{body}&_csrf={}", ra_form_token(ra_token))
    };
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("oneshot")
}

fn password_still_matches(rig: &Rig, email: &str, candidate: &str) -> bool {
    let user = rig
        .identity
        .get_user_by_email(&rig.realm_id, email)
        .expect("lookup")
        .expect("user exists");
    rig.identity
        .verify_password(
            &rig.realm_id,
            user.id(),
            &CleartextPassword::from_string(candidate.to_string()),
        )
        .unwrap_or(false)
}

#[tokio::test]
async fn get_update_password_issues_csrf_and_asks_for_the_current_password() {
    let rig = build_prod_rig();
    let cookie = create_user_with_session(&rig, "csrf-get@example.com");
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/required-action/UPDATE_PASSWORD")
                .header(header::COOKIE, format!("hearth_ra_session={ra_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        csrf_cookie_value(&resp).is_none(),
        "a /ui-scoped CSRF cookie is useless here: the browser never sends it back"
    );
    let token = ra_form_token(&ra_token);
    let body = body_text(resp).await;
    assert!(
        body.contains(&format!(r#"name="_csrf" value="{token}""#)),
        "the form must carry the RA-bound token, got:\n{body}"
    );
    assert!(
        body.contains(r#"name="current_password""#),
        "the form must ask for the current password:\n{body}"
    );
}

#[tokio::test]
async fn post_without_csrf_token_is_forbidden_in_production() {
    let rig = build_prod_rig();
    let email = "csrf-missing@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = post_update_password(
        &rig,
        &ra_token,
        Some("hearth_ui_csrf=real-token"),
        format!(
            "_csrf=&current_password={}&new_password=Attacker-chosen-1!\
             &confirm_password=Attacker-chosen-1!",
            urlencode(PASSWORD)
        ),
    )
    .await;

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a POST with no _csrf token must be refused"
    );
    assert!(
        password_still_matches(&rig, email, PASSWORD),
        "the password was changed despite the CSRF failure"
    );
}

#[tokio::test]
async fn post_with_wrong_csrf_token_is_forbidden_in_production() {
    let rig = build_prod_rig();
    let email = "csrf-wrong@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = post_update_password(
        &rig,
        &ra_token,
        Some("hearth_ui_csrf=real-token"),
        format!(
            "_csrf=guessed&current_password={}&new_password=Attacker-chosen-1!&confirm_password=Attacker-chosen-1!",
            urlencode(PASSWORD)
        ),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        password_still_matches(&rig, email, PASSWORD),
        "the password was changed despite the CSRF failure"
    );
}

#[tokio::test]
async fn a_ui_double_submit_pair_is_not_accepted() {
    let rig = build_prod_rig();
    let email = "csrf-ui-pair@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = post_update_password(
        &rig,
        &ra_token,
        Some("hearth_ui_csrf=real-token"),
        format!(
            "_csrf=real-token&current_password={}&new_password=Attacker-chosen-1!\
             &confirm_password=Attacker-chosen-1!",
            urlencode(PASSWORD)
        ),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(password_still_matches(&rig, email, PASSWORD));
}

#[tokio::test]
async fn post_with_the_pages_form_token_succeeds_in_production() {
    let rig = build_prod_rig();
    let email = "csrf-ok@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;
    let new_password = "Csrf-ok-new-password-1!";

    let resp = post_update_password(
        &rig,
        &ra_token,
        None,
        format!(
            "_csrf={}&current_password={}&new_password={}&confirm_password={}",
            ra_form_token(&ra_token),
            urlencode(PASSWORD),
            urlencode(new_password),
            urlencode(new_password)
        ),
    )
    .await;

    assert_continue_page(&resp);
    assert!(
        password_still_matches(&rig, email, new_password),
        "the password was not actually changed"
    );
}

#[tokio::test]
async fn post_with_wrong_current_password_is_rejected_and_leaves_the_password_alone() {
    let rig = build_rig_default();
    let email = "oldpw-wrong@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = post_update_password(
        &rig,
        &ra_token,
        None,
        "current_password=not-the-password&new_password=Attacker-chosen-1!\
         &confirm_password=Attacker-chosen-1!"
            .to_string(),
    )
    .await;

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected the form re-rendered with an inline error"
    );
    let body = body_text(resp).await;
    assert!(
        body.contains("Current password is incorrect"),
        "expected an inline current-password error, got:\n{body}"
    );
    assert!(
        password_still_matches(&rig, email, PASSWORD),
        "the password was changed without the current one"
    );
    assert!(
        !password_still_matches(&rig, email, "Attacker-chosen-1!"),
        "the attacker's password was installed"
    );
}

#[tokio::test]
async fn post_with_empty_current_password_is_rejected() {
    let rig = build_rig_default();
    let email = "oldpw-empty@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let resp = post_update_password(
        &rig,
        &ra_token,
        None,
        "new_password=Attacker-chosen-1!&confirm_password=Attacker-chosen-1!".to_string(),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        password_still_matches(&rig, email, PASSWORD),
        "an omitted current_password let the change through"
    );
}

fn login_page(rig: &Rig) -> String {
    let realm = rig.identity.get_realm(&rig.realm_id).expect("lookup");
    format!("/ui/realms/{}/login", realm.expect("realm").name())
}

fn update_body(current: &str, new: &str) -> String {
    format!(
        "current_password={}&new_password={}&confirm_password={}",
        urlencode(current),
        urlencode(new),
        urlencode(new)
    )
}

#[tokio::test]
async fn a_second_submission_with_the_same_ra_cookie_is_refused() {
    let rig = build_rig_default();
    let email = "ra-replay@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;
    let first = "First-new-password-1!";
    let second = "Second-new-password-2!";

    let resp = post_update_password(&rig, &ra_token, None, update_body(PASSWORD, first)).await;
    assert_continue_page(&resp);

    let replay = post_update_password(&rig, &ra_token, None, update_body(first, second)).await;
    assert_eq!(
        location_of(&replay),
        Some(login_page(&rig)),
        "a replay resumes no flow"
    );
    let cookies = replay.headers().get_all(header::SET_COOKIE).iter();
    assert_eq!(
        cookies
            .filter(|c| c.as_bytes().starts_with(b"hearth_ui_session="))
            .count(),
        0,
        "a spent RA cookie opens no session"
    );
    assert!(
        password_still_matches(&rig, email, first),
        "the replay must not have changed the password"
    );
}

#[tokio::test]
async fn a_refused_submission_does_not_spend_the_ra_cookie() {
    let rig = build_rig_default();
    let email = "ra-retry@example.com";
    let cookie = create_user_with_session(&rig, email);
    let ra_token = obtain_ra_cookie(&rig, &cookie).await;

    let refused = post_update_password(
        &rig,
        &ra_token,
        None,
        update_body("not-the-password", "Retry-new-password-1!"),
    )
    .await;
    assert_eq!(
        refused.status(),
        StatusCode::OK,
        "re-rendered with an error"
    );

    let short = post_update_password(&rig, &ra_token, None, update_body(PASSWORD, "short")).await;
    assert_eq!(short.status(), StatusCode::OK, "re-rendered with an error");

    let ok = post_update_password(
        &rig,
        &ra_token,
        None,
        update_body(PASSWORD, "Retry-new-password-1!"),
    )
    .await;
    assert_continue_page(&ok);
    assert!(password_still_matches(&rig, email, "Retry-new-password-1!"));
}
