use hearth::identity::SessionContext;
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hearth::audit::{AuditEngine, AuditQuery};
use hearth::core::{Clock, IdpId, SystemClock, Timestamp};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::federation::{
    compute_federation_state_mac, FederationSecret, IdpConfig, IdpKind, LinkMode, StateBag,
    StubFederationTransport,
};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityEngine, RealmConfig, UpdateRealmRequest,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;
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

struct Rig {
    app: axum::Router,
    storage: Arc<HookedStorage>,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    rbac: Arc<dyn RbacEngine>,
    realm_id: hearth::core::RealmId,
    idp_id: IdpId,
}

fn build_rig(stub: Arc<StubFederationTransport>) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(HookedStorage::new(Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("open storage"),
    )));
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
            name: "demo".to_string(),
            config: Some(RealmConfig::default()),
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let idp_id = IdpId::generate();
    identity
        .register_idp(&IdpConfig {
            id: idp_id.clone(),
            realm_id: realm_id.clone(),
            name: "upstream".to_string(),
            kind: IdpKind::Oidc,
            display_name: "Upstream".to_string(),
            issuer: "https://idp.example".to_string(),
            authorization_endpoint: "https://idp.example/auth".to_string(),
            token_endpoint: "https://idp.example/token".to_string(),
            userinfo_endpoint: None,
            jwks_uri: Some("https://idp.example/jwks".to_string()),
            scopes: vec!["openid".to_string(), "email".to_string()],
            client_id: "demo-client".to_string(),
            client_secret: FederationSecret::new("demo-secret".to_string()),
            claim_mappings: BTreeMap::new(),
            leeway_seconds: IdpConfig::default_leeway_seconds(),
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            apple: None,
            created_at: hearth::core::Timestamp::from_micros(0),
            updated_at: hearth::core::Timestamp::from_micros(0),
        })
        .expect("register idp");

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
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(null_email_service()),
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_trust_forwarded_proto(true)
    .with_federation_http(stub as Arc<dyn hearth::identity::federation::FederationHttpTransport>);

    let app = web::router(state);

    Rig {
        app,
        storage,
        identity,
        audit,
        rbac: authz,
        realm_id,
        idp_id,
    }
}

fn send(app: &axum::Router, req: Request<Body>) -> axum::http::Response<Body> {
    let fut = app.clone().oneshot(req);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
        .expect("router response")
}

fn set_link_mode(rig: &Rig, mode: LinkMode) {
    rig.identity
        .update_realm(
            &rig.realm_id,
            &UpdateRealmRequest {
                only_from_status: None,
                name: None,
                status: None,
                config: Some(RealmConfig {
                    federation_link_mode: Some(mode),
                    ..RealmConfig::default()
                }),
            },
        )
        .expect("update realm");
}

fn fed_bind_cookie(state_token: &str) -> String {
    let mac = compute_federation_state_mac(&COOKIE_SECRET, state_token);
    format!("hearth_fed_bind={mac}")
}

fn seed_state(rig: &Rig, state_token: &str, nonce: &str) {
    rig.identity
        .put_federation_state(&StateBag {
            state_token: state_token.to_string(),
            realm_id: rig.realm_id.clone(),
            idp_id: rig.idp_id.clone(),
            nonce: nonce.to_string(),
            pkce_verifier: "verifier-123".to_string(),
            return_to: "/ui/account".to_string(),
            expires_at: Timestamp::from_micros(i64::MAX),
            apple_user_json: None,
        })
        .expect("seed federation state");
}

fn stub_successful_oidc_callback(
    transport: &StubFederationTransport,
    _code: &str,
    nonce: &str,
    sub: &str,
    email: &str,
    email_verified: bool,
) {
    let kid = "test-key-1";
    static KEY: std::sync::LazyLock<RsaSigningKey> = std::sync::LazyLock::new(|| {
        RsaSigningKey::generate("web-ui-fed", 1, SystemClock.now()).expect("generate rsa key")
    });
    let signing_key = &*KEY;
    let pub_jwk = signing_key.to_jwk().expect("jwk");
    let n_b64 = pub_jwk.n.expect("modulus");
    let e_b64 = pub_jwk.e.expect("exponent");

    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": kid,
    });
    let payload = serde_json::json!({
        "iss": "https://idp.example",
        "sub": sub,
        "aud": "demo-client",
        "exp": 4_102_444_800i64,
        "iat": 4_102_444_200i64,
        "nonce": nonce,
        "email": email,
        "email_verified": email_verified,
        "name": "Alice Federated",
        "preferred_username": "alice.federated@corp.example",
    });
    let header_b64 =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("serialize jwt header"));
    let payload_b64 =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("serialize jwt payload"));
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signature = signing_key
        .sign(signing_input.as_bytes())
        .expect("sign jwt");
    let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));

    transport.stub(
        "POST",
        "https://idp.example/token",
        200,
        serde_json::json!({ "id_token": jwt }).to_string(),
    );
    transport.stub(
        "GET",
        "https://idp.example/jwks",
        200,
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "alg": "RS256",
                "kid": kid,
                "n": n_b64,
                "e": e_b64,
            }]
        })
        .to_string(),
    );
}

#[test]
fn begin_unknown_connector_returns_404() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(stub);
    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/federation/begin?idp=does-not-exist")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn begin_known_connector_302s_to_upstream_and_persists_state() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/federation/begin?idp=upstream")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        location.starts_with("https://idp.example/auth?"),
        "got: {location}"
    );
    assert!(location.contains("client_id=demo-client"));
    assert!(location.contains("state="));
    assert!(location.contains("code_challenge="));

    let state_tok = location
        .split('&')
        .find_map(|p| p.strip_prefix("state="))
        .expect("state param");
    rig.identity
        .take_federation_state(&rig.realm_id, state_tok)
        .expect("state persisted");

    let events = rig
        .audit
        .query(&AuditQuery {
            realm_id: rig.realm_id.clone(),
            actor: None,
            action: Some(hearth::audit::AuditAction::FederationLoginStarted),
            start_time: None,
            end_time: None,
            limit: Some(10),
            agent_id: None,
            tool: None,
        })
        .expect("audit query");
    assert!(!events.is_empty(), "expected audit event");
}

#[test]
fn callback_with_error_redirects_to_login_denied() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(stub);
    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("whatever"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=whatever&error=access_denied")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    assert_eq!(location, "/ui/realms/demo/login?error=federation_denied");
}

#[test]
fn callback_with_unknown_state_redirects_to_login_failed() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(stub);
    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("unknown"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=unknown&code=xyz")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    assert_eq!(location, "/ui/realms/demo/login?error=federation_failed");
}

#[test]
fn login_page_renders_federation_buttons_when_connectors_exist() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(stub);
    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/login")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(to_bytes(resp.into_body(), 1024 * 1024))
        .unwrap();
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        body.contains("data-testid=\"federation-button\""),
        "body missing federation button marker"
    );
    assert!(
        body.contains("Sign in with Upstream"),
        "body missing button label"
    );
    assert!(
        body.contains("/ui/realms/demo/federation/begin?idp=upstream"),
        "button URL missing or unscoped"
    );
}

#[test]
fn login_page_omits_federation_section_when_no_connectors() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(stub);
    rig.identity
        .delete_idp(&rig.realm_id, &rig.idp_id)
        .expect("delete idp");
    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/login")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(to_bytes(resp.into_body(), 1024 * 1024))
        .unwrap();
    let body = String::from_utf8_lossy(&bytes);
    assert!(!body.contains("federation-button"));
    assert!(!body.contains("or continue with"));
}

#[test]
fn callback_auto_links_existing_user_on_verified_email() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Auto);
    let existing = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice Local".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create local user");
    seed_state(&rig, "state-auto", "nonce-auto");
    stub_successful_oidc_callback(
        &stub,
        "code-auto",
        "nonce-auto",
        "ext-auto-1",
        "alice@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("state-auto"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=state-auto&code=code-auto")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/ui/account"
    );
    assert_eq!(
        rig.identity
            .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-auto-1")
            .expect("lookup link"),
        Some(existing.id().clone())
    );
}

#[test]
fn callback_reads_the_state_cookie_from_any_cookie_field() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    seed_state(&rig, "state-h2", "nonce-h2");
    stub_successful_oidc_callback(
        &stub,
        "code-h2",
        "nonce-h2",
        "ext-h2",
        "h2@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", "hearth_ui_csrf=from-the-login-page")
            .header("cookie", fed_bind_cookie("state-h2"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=state-h2&code=code-h2")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/ui/account"
    );
}

#[test]
fn callback_revokes_the_prior_session_and_issues_a_new_one() {
    use hearth::protocol::web::auth::{issue_auth_cookies, SESSION_COOKIE};

    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Auto);
    let existing = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "rotate@example.com".to_string(),
                display_name: "Rotate Local".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create local user");
    let prior = rig
        .identity
        .create_session(&rig.realm_id, existing.id(), &SessionContext::default())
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

    let state = format!("state-rotate-{}", uuid::Uuid::new_v4());
    let nonce = format!("nonce-rotate-{}", uuid::Uuid::new_v4());
    seed_state(&rig, &state, &nonce);
    stub_successful_oidc_callback(
        &stub,
        "code-rotate",
        &nonce,
        "ext-rotate-1",
        "rotate@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header(
                "cookie",
                format!("{}; {prior_pair}", fed_bind_cookie(&state)),
            )
            .uri(format!(
                "/ui/realms/demo/federation/callback/upstream?state={state}&code=code-rotate"
            ))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/ui/account"
    );

    let new_pair = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE}=")))
        .and_then(|c| c.split(';').next())
        .expect("the login sets a session cookie")
        .to_string();
    assert_ne!(new_pair, prior_pair, "the new session must have a new ID");
    assert!(
        rig.identity
            .get_session(&rig.realm_id, prior.id())
            .expect("look up prior session")
            .is_none(),
        "the session the browser held before the federated login must be revoked"
    );
}

#[test]
fn callback_demands_mfa_when_the_realm_requires_it() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Auto);
    rig.identity
        .update_realm(
            &rig.realm_id,
            &UpdateRealmRequest {
                only_from_status: None,
                name: None,
                status: None,
                config: Some(RealmConfig {
                    federation_link_mode: Some(LinkMode::Auto),
                    mfa_required: Some(true).into(),
                    ..RealmConfig::default()
                }),
            },
        )
        .expect("update realm");
    rig.identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice Local".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create local user");
    seed_state(&rig, "state-mfa", "nonce-mfa");
    stub_successful_oidc_callback(
        &stub,
        "code-mfa",
        "nonce-mfa",
        "ext-mfa-1",
        "alice@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("state-mfa"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=state-mfa&code=code-mfa")
            .body(Body::empty())
            .unwrap(),
    );

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/ui/mfa-enroll-required"
    );
    let cookies: Vec<&str> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        !cookies.iter().any(|c| c.starts_with("hearth_ui_session=")),
        "no session cookie may be issued before the second factor: {cookies:?}"
    );
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_mfa_pending=")),
        "the MFA pending cookie must carry the proven identity: {cookies:?}"
    );
}

#[test]
fn callback_confirm_mode_redirects_to_confirm_link_for_existing_user() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Confirm);
    let existing = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice Local".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create local user");
    seed_state(&rig, "state-confirm", "nonce-confirm");
    stub_successful_oidc_callback(
        &stub,
        "code-confirm",
        "nonce-confirm",
        "ext-confirm-1",
        "alice@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("state-confirm"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=state-confirm&code=code-confirm")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp.headers().get("location").unwrap().to_str().unwrap();
    assert_eq!(
        location, "/ui/realms/demo/federation/confirm-link",
        "unexpected confirm redirect: {location}"
    );
    let ticket = ticket_from_confirm_cookie(&confirm_cookie_from(&resp));
    assert_eq!(
        rig.identity
            .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-confirm-1")
            .expect("link lookup"),
        None
    );
    let pending = rig
        .identity
        .take_confirm_link_ticket(&rig.realm_id, &ticket)
        .expect("load confirm-link ticket");
    assert_eq!(pending.user_id, *existing.id());
}

#[test]
fn callback_disabled_mode_creates_separate_user_on_email_collision() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Disabled);
    let existing = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice Local".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create local user");
    seed_state(&rig, "state-disabled", "nonce-disabled");
    stub_successful_oidc_callback(
        &stub,
        "code-disabled",
        "nonce-disabled",
        "ext-disabled-1",
        "alice@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("state-disabled"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=state-disabled&code=code-disabled")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/ui/account"
    );
    let linked_user = rig
        .identity
        .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-disabled-1")
        .expect("lookup link")
        .expect("linked user");
    assert_ne!(linked_user, *existing.id());
    let created = rig
        .identity
        .get_user(&rig.realm_id, &linked_user)
        .expect("get linked user")
        .expect("linked user exists");
    let own_domain = format!("@fed.{}.local", rig.idp_id.as_uuid());
    let made_up = created.email().strip_suffix(&own_domain);
    assert!(
        made_up.is_some_and(|name| uuid::Uuid::parse_str(name).is_ok()),
        "{}",
        created.email()
    );
}

fn add_second_realm(rig: &Rig) {
    rig.identity
        .create_realm(&CreateRealmRequest {
            name: "other".to_string(),
            config: Some(RealmConfig::default()),
        })
        .expect("create second realm");
}

fn ticket_from_confirm_cookie(cookie: &str) -> String {
    cookie
        .strip_prefix("hearth_ui_fed_confirm=")
        .and_then(|v| v.rsplit_once('.'))
        .map(|(ticket, _mac)| ticket.to_string())
        .expect("confirm cookie carries {ticket}.{mac}")
}

fn confirm_cookie_from(resp: &axum::http::Response<Body>) -> String {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("hearth_ui_fed_confirm="))
        .map(|v| v.split(';').next().unwrap_or("").to_string())
        .expect("confirm-link cookie must be set")
}

fn start_confirm_link_flow(
    rig: &Rig,
    stub: &StubFederationTransport,
) -> (String, String, hearth::core::UserId) {
    set_link_mode(rig, LinkMode::Confirm);
    let existing = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "scoped@example.com".to_string(),
                display_name: "Scoped Local".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create local user");
    rig.identity
        .set_password(
            &rig.realm_id,
            existing.id(),
            &hearth::identity::CleartextPassword::from_string("a-first-long-password".to_string()),
        )
        .expect("set password");
    seed_state(rig, "state-scoped", "nonce-scoped");
    stub_successful_oidc_callback(
        stub,
        "code-scoped",
        "nonce-scoped",
        "ext-scoped-1",
        "scoped@example.com",
        true,
    );

    let resp = send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie("state-scoped"))
            .uri("/ui/realms/demo/federation/callback/upstream?state=state-scoped&code=code-scoped")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie = confirm_cookie_from(&resp);
    (location, cookie, existing.id().clone())
}

#[test]
fn confirm_link_redirect_is_realm_scoped() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (location, _cookie, _user) = start_confirm_link_flow(&rig, &stub);
    assert_eq!(
        location, "/ui/realms/demo/federation/confirm-link",
        "confirm redirect must name the originating realm and carry no ticket \
         (GA audit L18), got: {location}"
    );
}

#[test]
fn scoped_confirm_page_renders_where_the_bare_route_cannot() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (location, cookie, _user) = start_confirm_link_flow(&rig, &stub);

    let scoped = send(
        &rig.app,
        Request::builder()
            .header("cookie", cookie.clone())
            .uri(&location)
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(
        scoped.status(),
        StatusCode::OK,
        "the scoped confirm page must render"
    );
    let body = to_bytes(scoped.into_body(), usize::MAX);
    let body = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(body)
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        text.contains("/ui/realms/demo/federation/confirm-link"),
        "the confirm form must POST back to the realm-scoped route"
    );

    let bare = send(
        &rig.app,
        Request::builder()
            .header("cookie", cookie)
            .uri("/ui/federation/confirm-link")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(bare.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        bare.headers().get("location").unwrap().to_str().unwrap(),
        "/ui/login",
        "the bare route cannot resolve the realm — which is why the callback \
         must not send the user there"
    );
}

#[test]
fn scoped_confirm_submit_links_the_external_identity() {
    use hearth::identity::{CleartextPassword, UpdateUserRequest, UserStatus};

    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (location, cookie, user_id) = start_confirm_link_flow(&rig, &stub);
    let ticket = ticket_from_confirm_cookie(&cookie);

    let page = send(
        &rig.app,
        Request::builder()
            .header("cookie", cookie.clone())
            .uri(&location)
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(page.status(), StatusCode::OK);
    let csrf_cookie = csrf_cookie_from(&page);
    let csrf_field = csrf_field_from(&body_text(page));
    let cookie = format!("{cookie}; {csrf_cookie}");

    rig.identity
        .set_password(
            &rig.realm_id,
            &user_id,
            &CleartextPassword::from_string("correct-horse-battery".to_string()),
        )
        .expect("set password");
    rig.identity
        .update_user(
            &rig.realm_id,
            &user_id,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");

    let body = format!("ticket={ticket}&password=correct-horse-battery&_csrf={csrf_field}");
    let resp = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("cookie", cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .uri("/ui/realms/demo/federation/confirm-link")
            .body(Body::from(body))
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        rig.identity
            .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-scoped-1")
            .expect("link lookup"),
        Some(user_id),
        "the confirm submit must persist the external-identity link"
    );
}

const APPLE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----";

fn register_apple_idp(rig: &Rig) {
    use hearth::identity::federation::AppleConfig;

    rig.identity
        .register_idp(&IdpConfig {
            id: IdpId::generate(),
            realm_id: rig.realm_id.clone(),
            name: "apple".to_string(),
            kind: IdpKind::Apple,
            display_name: "Apple".to_string(),
            issuer: "https://appleid.apple.com".to_string(),
            authorization_endpoint: "https://appleid.apple.com/auth/authorize".to_string(),
            token_endpoint: "https://appleid.apple.com/auth/token".to_string(),
            userinfo_endpoint: None,
            jwks_uri: Some("https://appleid.apple.com/auth/keys".to_string()),
            scopes: vec!["name".to_string(), "email".to_string()],
            client_id: "com.example.service".to_string(),
            client_secret: FederationSecret::new(String::new()),
            claim_mappings: BTreeMap::new(),
            leeway_seconds: IdpConfig::default_leeway_seconds(),
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            apple: Some(AppleConfig {
                team_id: "A1B2C3D4E5".to_string(),
                key_id: "ABCDE12345".to_string(),
                private_key_pem: FederationSecret::new(APPLE_KEY_PEM.to_string()),
            }),
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        })
        .expect("register apple idp");
}

fn bind_cookie_header(resp: &axum::http::Response<Body>) -> String {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("hearth_fed_bind="))
        .map(str::to_string)
        .expect("begin must plant the A-48 binding cookie")
}

#[test]
fn apple_begin_plants_a_cookie_a_browser_will_send_on_a_cross_site_post() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    register_apple_idp(&rig);

    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/federation/begin?idp=apple")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = bind_cookie_header(&resp);

    assert!(
        cookie.contains("SameSite=None"),
        "a form_post connector needs SameSite=None or its callback can never \
         authenticate; got: {cookie}"
    );
    assert!(
        cookie.contains("Secure"),
        "SameSite=None without Secure is rejected outright by browsers; got: {cookie}"
    );
    assert!(cookie.contains("HttpOnly"), "got: {cookie}");
}

#[test]
fn redirect_mode_connectors_keep_samesite_lax() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));

    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/federation/begin?idp=upstream")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = bind_cookie_header(&resp);
    assert!(cookie.contains("SameSite=Lax"), "got: {cookie}");
    assert!(
        !cookie.contains("SameSite=None"),
        "only form_post connectors get the relaxation; got: {cookie}"
    );
}

#[test]
fn form_post_callback_passes_the_binding_check_with_the_cookie_present() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    seed_state(&rig, "state-formpost", "nonce-formpost");

    let no_cookie = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("content-type", "application/x-www-form-urlencoded")
            .uri("/ui/realms/demo/federation/callback/upstream")
            .body(Body::from("state=state-formpost&code=c"))
            .unwrap(),
    );
    assert_eq!(no_cookie.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        no_cookie
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "/ui/realms/demo/login?error=federation_failed"
    );

    let with_cookie = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("cookie", fed_bind_cookie("state-formpost"))
            .header("content-type", "application/x-www-form-urlencoded")
            .uri("/ui/realms/demo/federation/callback/upstream")
            .body(Body::from("state=state-formpost&code=c"))
            .unwrap(),
    );
    assert_eq!(with_cookie.status(), StatusCode::SEE_OTHER);
    assert!(
        rig.identity
            .take_federation_state(&rig.realm_id, "state-formpost")
            .is_err(),
        "the POST callback must have consumed the state bag — i.e. it got past \
         the A-48 binding check rather than bouncing on it"
    );
}

fn body_text(resp: axum::http::Response<Body>) -> String {
    let fut = to_bytes(resp.into_body(), usize::MAX);
    let bytes = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn csrf_cookie_from(resp: &axum::http::Response<Body>) -> String {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("hearth_ui_csrf="))
        .map(|v| v.split(';').next().unwrap_or("").to_string())
        .expect("the confirm-link page must issue a CSRF cookie")
}

fn csrf_field_from(html: &str) -> String {
    let marker = r#"name="_csrf" value=""#;
    let start = html
        .find(marker)
        .map(|i| i + marker.len())
        .expect("the confirm-link form must carry a hidden _csrf field");
    let end = start + html[start..].find('"').expect("unterminated _csrf value");
    html[start..end].to_string()
}

fn confirm_page_context(
    rig: &Rig,
    stub: &StubFederationTransport,
) -> (String, String, String, String) {
    let (location, confirm_cookie, _user) = start_confirm_link_flow(rig, stub);
    let ticket = ticket_from_confirm_cookie(&confirm_cookie);

    let page = send(
        &rig.app,
        Request::builder()
            .header("cookie", confirm_cookie.clone())
            .uri(&location)
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(page.status(), StatusCode::OK);
    let csrf_cookie = csrf_cookie_from(&page);
    let csrf_field = csrf_field_from(&body_text(page));
    let cookie_header = format!("{confirm_cookie}; {csrf_cookie}");
    (
        "/ui/realms/demo/federation/confirm-link".to_string(),
        cookie_header,
        csrf_field,
        ticket,
    )
}

#[test]
fn confirm_link_page_issues_a_csrf_token() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (_uri, cookie_header, csrf_field, _ticket) = confirm_page_context(&rig, &stub);
    assert!(!csrf_field.is_empty(), "_csrf field must not be empty");
    assert!(
        cookie_header.contains(&format!("hearth_ui_csrf={csrf_field}")),
        "the hidden _csrf field must equal the cookie the page set"
    );
}

#[test]
fn confirm_link_submit_without_csrf_is_refused() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (uri, cookie_header, _csrf, ticket) = confirm_page_context(&rig, &stub);
    let resp = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("cookie", cookie_header)
            .header("content-type", "application/x-www-form-urlencoded")
            .uri(&uri)
            .body(Body::from(format!("ticket={ticket}&password=irrelevant")))
            .unwrap(),
    );
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a tokenless confirm-link POST must be refused"
    );
    assert!(
        rig.identity
            .take_confirm_link_ticket(&rig.realm_id, &ticket)
            .is_ok(),
        "a CSRF failure must not consume the ticket"
    );
}

#[test]
fn confirm_link_submit_with_a_wrong_csrf_is_refused() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (uri, cookie_header, csrf, ticket) = confirm_page_context(&rig, &stub);
    let last = csrf.chars().last().expect("non-empty token");
    let flipped = if last == 'A' { 'B' } else { 'A' };
    let forged = format!("{}{flipped}", &csrf[..csrf.len() - 1]);
    assert_ne!(forged, csrf);
    let resp = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("cookie", cookie_header)
            .header("content-type", "application/x-www-form-urlencoded")
            .uri(&uri)
            .body(Body::from(format!(
                "ticket={ticket}&password=irrelevant&_csrf={forged}"
            )))
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[test]
fn confirm_link_submit_with_the_matching_csrf_passes_the_gate() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (uri, cookie_header, csrf, ticket) = confirm_page_context(&rig, &stub);
    let resp = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("cookie", cookie_header)
            .header("content-type", "application/x-www-form-urlencoded")
            .uri(&uri)
            .body(Body::from(format!(
                "ticket={ticket}&password=not-the-password&_csrf={csrf}"
            )))
            .unwrap(),
    );
    assert_ne!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a matching token must not be refused by the CSRF gate"
    );
    assert!(
        rig.identity
            .take_confirm_link_ticket(&rig.realm_id, &ticket)
            .is_err(),
        "passing the gate must reach the handler, which consumes the ticket"
    );
}

#[test]
fn begin_transmits_the_absolute_realm_scoped_callback_as_redirect_uri() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let resp = send(
        &rig.app,
        Request::builder()
            .uri("/ui/realms/demo/federation/begin?idp=upstream")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp
        .headers()
        .get("location")
        .expect("redirect")
        .to_str()
        .unwrap()
        .to_string();

    let redirect_uri = location
        .split("redirect_uri=")
        .nth(1)
        .map(|rest| {
            let end = rest.find('&').unwrap_or(rest.len());
            rest[..end].to_string()
        })
        .expect("the authorize URL must carry a redirect_uri");
    let decoded = redirect_uri.replace("%3A", ":").replace("%2F", "/");

    assert_eq!(
        decoded, "http://localhost/ui/realms/demo/federation/callback/upstream",
        "the transmitted redirect_uri must be the absolute, realm-scoped \
         callback URL the admin page publishes"
    );
    assert!(
        !decoded.starts_with("/realms/"),
        "a relative redirect_uri is not a routable callback: {decoded}"
    );
}

#[test]
fn confirm_link_submit_reports_a_locked_account_as_locked() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);

    let (uri, cookie_header, csrf, ticket) = confirm_page_context(&rig, &stub);
    let user = rig
        .identity
        .get_user_by_email(&rig.realm_id, "scoped@example.com")
        .expect("lookup")
        .expect("the local user");
    let password = "correct-horse-battery";
    rig.identity
        .set_password(
            &rig.realm_id,
            user.id(),
            &hearth::identity::CleartextPassword::from_string(password.to_string()),
        )
        .expect("set password");
    rig.identity
        .update_user(
            &rig.realm_id,
            user.id(),
            &hearth::identity::UpdateUserRequest {
                status: Some(hearth::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let wrong =
        hearth::identity::CleartextPassword::from_string("not-the-password-at-all".to_string());
    let locked = (0..20).any(|_| {
        matches!(
            rig.identity
                .verify_password(&rig.realm_id, user.id(), &wrong),
            Err(hearth::identity::IdentityError::RateLimited)
        )
    });
    assert!(locked, "the login lockout engaged");

    let resp = send(
        &rig.app,
        Request::builder()
            .method("POST")
            .header("cookie", cookie_header)
            .header("content-type", "application/x-www-form-urlencoded")
            .uri(&uri)
            .body(Body::from(format!(
                "ticket={ticket}&password={password}&_csrf={csrf}"
            )))
            .unwrap(),
    );
    assert_eq!(
        resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a locked account is told it is locked, not that its password was wrong"
    );
    let retry_after: u64 = resp
        .headers()
        .get("retry-after")
        .expect("a 429 carries Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .expect("delta-seconds");
    assert!(
        (1..=300).contains(&retry_after),
        "Retry-After {retry_after}"
    );
    assert!(
        body_text(resp).contains("Too many failed"),
        "the page says why"
    );
    assert!(
        rig.identity
            .list_external_identities_for_user(&rig.realm_id, user.id())
            .expect("links")
            .is_empty(),
        "nothing is linked"
    );
}

fn second_connector(rig: &Rig) {
    let mut other = rig
        .identity
        .get_idp(&rig.realm_id, &rig.idp_id)
        .expect("read IdP")
        .expect("the rig registers one");
    other.id = IdpId::generate();
    other.name = "other".to_string();
    other.issuer = "https://other.example".to_string();
    rig.identity.register_idp(&other).expect("register IdP");
}

fn refused_without_an_exchange(rig: &Rig, stub: &StubFederationTransport, req: Request<Body>) {
    let resp = send(&rig.app, req);
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()["location"],
        "/ui/realms/demo/login?error=federation_failed"
    );
    assert!(
        stub.recorded().is_empty(),
        "the code was sent to a token endpoint"
    );
}

#[test]
fn an_answer_at_another_connectors_address_is_refused() {
    for method in ["GET", "POST"] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        second_connector(&rig);
        seed_state(&rig, "state-other", "nonce-other");
        let params = "state=state-other&code=c";
        let path = "/ui/realms/demo/federation/callback/other";
        let (uri, body) = if method == "GET" {
            (format!("{path}?{params}"), Body::empty())
        } else {
            (path.to_string(), Body::from(params))
        };
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", fed_bind_cookie("state-other"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .expect("request");
        refused_without_an_exchange(&rig, &stub, req);
    }
}

#[test]
fn a_posted_answer_that_names_another_issuer_is_refused() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    seed_state(&rig, "state-iss", "nonce-iss");
    let req = Request::builder()
        .method("POST")
        .uri("/ui/realms/demo/federation/callback/upstream")
        .header("cookie", fed_bind_cookie("state-iss"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "state=state-iss&code=c&iss=https%3A%2F%2Fother.example",
        ))
        .expect("request");
    refused_without_an_exchange(&rig, &stub, req);
}

fn get(rig: &Rig, uri: &str, cookie: &str) -> axum::http::Response<Body> {
    let request = Request::builder().uri(uri).header("cookie", cookie);
    send(&rig.app, request.body(Body::empty()).unwrap())
}

fn location(resp: &axum::http::Response<Body>) -> String {
    let value = resp.headers().get("location").expect("redirect");
    value.to_str().unwrap().to_string()
}

fn local_user(rig: &Rig, email: &str) -> hearth::core::UserId {
    let request = CreateUserRequest {
        email: email.to_string(),
        display_name: "Local".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: BTreeMap::new(),
    };
    let user = rig.identity.create_user(&rig.realm_id, &request);
    user.expect("create local user").id().clone()
}

const APP: &str = "/ui/realms/demo/oauth/authorize?client_id=app&state=1";
const APP_ENCODED: &str = "%2Fui%2Frealms%2Fdemo%2Foauth%2Fauthorize%3Fclient_id%3Dapp%26state%3D1";

fn seed_state_to(rig: &Rig, token: &str, return_to: &str) {
    seed_state(rig, token, "nonce");
    let mut bag = rig
        .identity
        .take_federation_state(&rig.realm_id, token)
        .expect("seeded state");
    bag.state_token = format!("{token}-app");
    bag.return_to = return_to.to_string();
    rig.identity.put_federation_state(&bag).expect("state");
}

fn answer(
    rig: &Rig,
    transport: &StubFederationTransport,
    token: &str,
    sub: &str,
    email: &str,
) -> axum::http::Response<Body> {
    stub_successful_oidc_callback(transport, "code", "nonce", sub, email, true);
    get(
        rig,
        &format!("/ui/realms/demo/federation/callback/upstream?state={token}&code=code"),
        &fed_bind_cookie(token),
    )
}

fn linked(rig: &Rig, sub: &str) -> Option<hearth::core::UserId> {
    rig.identity
        .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, sub)
        .expect("link lookup")
}

#[test]
fn a_provider_button_keeps_where_the_user_was_going() {
    let rig = build_rig(Arc::new(StubFederationTransport::new()));
    let page = get(
        &rig,
        &format!("/ui/realms/demo/login?return_to={APP_ENCODED}"),
        "",
    );
    let html = body_text(page);
    let start = html
        .find("/ui/realms/demo/federation/begin")
        .expect("button");
    let href = html[start..]
        .split('"')
        .next()
        .unwrap()
        .replace("&amp;", "&")
        .replace("&#38;", "&");

    let begun = location(&get(&rig, &href, ""));
    let token = begun
        .split('&')
        .find_map(|p| p.strip_prefix("state="))
        .expect("state");
    let bag = rig
        .identity
        .take_federation_state(&rig.realm_id, token)
        .expect("state persisted");
    assert_eq!(bag.return_to, APP);
}

#[test]
fn a_cancelled_sign_in_returns_to_the_realms_login_page_with_a_message() {
    let rig = build_rig(Arc::new(StubFederationTransport::new()));
    add_second_realm(&rig);
    seed_state_to(&rig, "cancel", APP);
    let resp = get(
        &rig,
        "/ui/realms/demo/federation/callback/upstream?state=cancel-app&error=access_denied",
        &fed_bind_cookie("cancel-app"),
    );
    let to = location(&resp);
    assert_eq!(
        to,
        format!("/ui/realms/demo/login?error=federation_denied&return_to={APP_ENCODED}")
    );
    let page = get(&rig, &to, "");
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_text(page);
    assert!(
        html.contains("The sign-in was cancelled"),
        "no message: {html}"
    );

    let unknown = body_text(get(&rig, "/ui/realms/demo/login?error=%3Cb%3Ehello", ""));
    assert!(
        !unknown.contains("hello"),
        "the page shows only its own messages"
    );
}

#[test]
fn a_subject_that_is_no_address_gets_its_own_account() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Disabled);
    let local = local_user(&rig, "alice@example.com");

    let mut accounts = vec![local];
    for (n, sub) in ["f:123:alice", "F:123:alice", "alice@example.com"]
        .into_iter()
        .enumerate()
    {
        let token = format!("s{n}");
        seed_state(&rig, &token, "nonce");
        let resp = answer(&rig, &stub, &token, sub, "alice@example.com");
        assert_eq!(location(&resp), "/ui/account", "{sub}");
        let user = linked(&rig, sub).expect("an account of its own");
        assert!(!accounts.contains(&user), "{sub} shares an account");
        accounts.push(user);
    }

    seed_state(&rig, "odd", "nonce");
    let resp = answer(&rig, &stub, "odd", "odd-1", "not an address");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(linked(&rig, "odd-1").is_some());
}

#[test]
fn a_mapped_address_is_not_verified_by_another_claim() {
    for (declared, expect_link) in [(false, false), (true, true)] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_link_mode(&rig, LinkMode::Auto);
        let boss = local_user(&rig, "alice.federated@corp.example");
        let mut config = rig
            .identity
            .get_idp(&rig.realm_id, &rig.idp_id)
            .expect("read")
            .expect("connector");
        config
            .claim_mappings
            .insert("email".to_string(), "preferred_username".to_string());
        if declared {
            config
                .claim_mappings
                .insert("email_verified".to_string(), "email_verified".to_string());
        }
        rig.identity.register_idp(&config).expect("update");
        seed_state(&rig, "mapped", "nonce");
        let resp = answer(&rig, &stub, "mapped", "mapped-1", "mallory@evil.example");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(linked(&rig, "mapped-1") == Some(boss), expect_link);
    }
}

#[test]
fn an_administrators_account_is_never_joined_without_asking() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Auto);
    let admin = local_user(&rig, "admin@example.com");
    make_admin(&rig, &admin);
    seed_state(&rig, "adm", "nonce");
    let resp = answer(&rig, &stub, "adm", "adm-1", "admin@example.com");
    assert_eq!(location(&resp), "/ui/realms/demo/federation/confirm-link");
    assert_eq!(linked(&rig, "adm-1"), None);
}

fn make_admin(rig: &Rig, user: &hearth::core::UserId) {
    rig.rbac.seed_realm(&rig.realm_id).expect("seed roles");
    let role = rig
        .rbac
        .get_role_by_name(&rig.realm_id, "hearth.users.admin")
        .expect("read role")
        .expect("seeded role");
    let request = hearth::rbac::AssignRoleRequest {
        subject: hearth::rbac::Subject::User(user.clone()),
        role_id: role.id,
        scope: hearth::rbac::Scope::Realm,
        assigned_by: None,
    };
    let assigned = rig.rbac.assign_role(&rig.realm_id, &request);
    assigned.expect("assign the admin role");
}

#[test]
fn an_account_without_a_password_confirms_the_link_by_signing_in() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);
    set_link_mode(&rig, LinkMode::Confirm);
    let user = local_user(&rig, "nopass@example.com");
    let other = local_user(&rig, "other@example.com");
    let before = session_cookie(&rig, &user);

    seed_state_to(&rig, "np", APP);
    let resp = answer(&rig, &stub, "np-app", "np-1", "nopass@example.com");
    let confirm = confirm_cookie_from(&resp);
    let ticket = ticket_from_confirm_cookie(&confirm);
    let url = "/ui/realms/demo/federation/confirm-link";

    let html = body_text(get(&rig, url, &confirm));
    assert!(
        !html.contains("type=\"password\""),
        "a password that does not exist: {html}"
    );
    assert!(
        html.contains(
            "/ui/realms/demo/login?return_to=%2Fui%2Frealms%2Fdemo%2Ffederation%2Fconfirm-link"
        ),
        "no way to sign in: {html}"
    );

    let submit = |session: &str| {
        let page = get(&rig, url, &format!("{confirm}; {session}"));
        let csrf_cookie = csrf_cookie_from(&page);
        let csrf = csrf_cookie.split_once('=').expect("cookie pair").1;
        let request = Request::builder()
            .method("POST")
            .header("cookie", format!("{confirm}; {session}; {csrf_cookie}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .uri(url)
            .body(Body::from(format!("ticket={ticket}&_csrf={csrf}")))
            .unwrap();
        send(&rig.app, request)
    };

    for (session, who) in [
        (String::from("a=b"), "nobody"),
        (before, "a session from before the ticket"),
        (session_cookie(&rig, &other), "another user"),
    ] {
        assert_ne!(location(&submit(&session)), APP, "{who} must not confirm");
        assert_eq!(linked(&rig, "np-1"), None, "{who} must not confirm");
    }

    let resp = submit(&session_cookie(&rig, &user));
    assert_eq!(linked(&rig, "np-1"), Some(user));
    assert_eq!(location(&resp), APP, "the app the user came from");
}

fn session_cookie(rig: &Rig, user: &hearth::core::UserId) -> String {
    let session = rig
        .identity
        .create_session(
            &rig.realm_id,
            user,
            &hearth::identity::SessionContext::default(),
        )
        .expect("session");
    let cookies = web::auth::issue_auth_cookies(
        &CookieSecret::from_bytes(COOKIE_SECRET),
        &rig.realm_id,
        session.id(),
        false,
    );
    cookies
        .session_cookie
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn the_registration_page_shows_the_provider_buttons() {
    let rig = build_rig(Arc::new(StubFederationTransport::new()));
    let config = RealmConfig {
        registration_policy: Some(hearth::identity::RegistrationPolicy::Open),
        ..RealmConfig::default()
    };
    let request = UpdateRealmRequest {
        config: Some(config),
        ..UpdateRealmRequest::default()
    };
    rig.identity
        .update_realm(&rig.realm_id, &request)
        .expect("open");
    let html = body_text(get(&rig, "/ui/realms/demo/register", ""));
    assert!(
        html.contains("/ui/realms/demo/federation/begin?idp=upstream"),
        "{html}"
    );
}

#[test]
fn the_registration_page_keeps_where_the_user_was_going() {
    let rig = build_rig(Arc::new(StubFederationTransport::new()));
    let open = UpdateRealmRequest {
        config: Some(RealmConfig {
            registration_policy: Some(hearth::identity::RegistrationPolicy::Open),
            ..RealmConfig::default()
        }),
        ..UpdateRealmRequest::default()
    };
    rig.identity
        .update_realm(&rig.realm_id, &open)
        .expect("open");
    let kept = format!("return_to={APP_ENCODED}");
    let login = format!("/ui/realms/demo/login?{kept}");
    let html = body_text(get(&rig, &login, ""))
        .replace("&amp;", "&")
        .replace("&#38;", "&");
    let link = html
        .split('"')
        .find(|part| part.starts_with("/ui/realms/demo/register"))
        .expect("a link to the registration page");
    assert!(link.contains(&kept), "{link}");

    let html = body_text(get(&rig, link, ""))
        .replace("&amp;", "&")
        .replace("&#38;", "&");
    let button = html
        .split('"')
        .find(|part| part.starts_with("/ui/realms/demo/federation/begin"))
        .expect("a provider button");
    assert!(button.contains(&kept), "{button}");
}

fn confirm_with_password(rig: &Rig, stub: &StubFederationTransport) -> Request<Body> {
    let (url, cookies, csrf, ticket) = confirm_page_context(rig, stub);
    Request::builder()
        .method("POST")
        .header("cookie", cookies)
        .header("content-type", "application/x-www-form-urlencoded")
        .uri(url)
        .body(Body::from(format!(
            "ticket={ticket}&_csrf={csrf}&password=a-first-long-password"
        )))
        .unwrap()
}

#[test]
fn a_link_offered_before_the_issuer_changed_is_not_made() {
    for changed in [false, true] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let request = confirm_with_password(&rig, &stub);
        if changed {
            let mut config = rig
                .identity
                .get_idp(&rig.realm_id, &rig.idp_id)
                .expect("read")
                .expect("connector");
            config.issuer = "https://other-issuer.example".to_string();
            rig.identity.register_idp(&config).expect("update");
        }
        let resp = send(&rig.app, request);
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let user = rig
            .identity
            .get_user_by_email(&rig.realm_id, "scoped@example.com")
            .expect("lookup")
            .expect("user");
        let links = rig
            .identity
            .list_external_identities_for_user(&rig.realm_id, user.id())
            .expect("links");
        assert_eq!(links.is_empty(), changed, "issuer changed: {changed}");
    }
}

#[test]
fn a_user_without_an_address_can_start_again_after_the_link_is_gone() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    seed_state(&rig, "first", "nonce");
    answer(&rig, &stub, "first", "no-mail", "");
    let before = linked(&rig, "no-mail").expect("an account");
    rig.identity
        .unlink_external_identity(&rig.realm_id, &before, &rig.idp_id)
        .expect("unlink");

    seed_state(&rig, "again", "nonce");
    let resp = answer(&rig, &stub, "again", "no-mail", "");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&resp), "/ui/account");
    let after = linked(&rig, "no-mail").expect("an account");
    assert_ne!(after, before, "the old account is not joined by itself");
}

#[test]
fn an_organization_administrators_account_is_never_joined_without_asking() {
    use hearth::identity::{CreateOrganizationRequest, OrganizationRole};
    for (role, asks) in [
        (OrganizationRole::Owner, true),
        (OrganizationRole::Admin, true),
        (OrganizationRole::Member, false),
    ] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_link_mode(&rig, LinkMode::Auto);
        let user = local_user(&rig, "boss@example.com");
        let org = rig
            .identity
            .create_organization(
                &rig.realm_id,
                &CreateOrganizationRequest {
                    name: "Acme".to_string(),
                    slug: "acme".to_string(),
                    ..Default::default()
                },
            )
            .expect("organization");
        rig.identity
            .add_member(&rig.realm_id, org.id(), &user, role)
            .expect("membership");
        seed_state(&rig, "org", "nonce");
        answer(&rig, &stub, "org", "org-1", "boss@example.com");
        assert_eq!(linked(&rig, "org-1").is_none(), asks, "{role:?}");
    }
}

#[test]
fn a_magic_link_returns_to_the_link_that_waits_for_it() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Confirm);
    local_user(&rig, "nopass@example.com");
    local_user(&rig, "other@example.com");
    seed_state(&rig, "ml", "nonce");
    let resp = answer(&rig, &stub, "ml", "ml-1", "nopass@example.com");
    let confirm = confirm_cookie_from(&resp);

    let redeem = |email: &str, cookies: &str| {
        let link = rig
            .identity
            .request_magic_link(&rig.realm_id, email)
            .expect("magic link");
        let secret = CookieSecret::from_bytes(COOKIE_SECRET);
        let binding = web::link_token::link_binding(&secret, link.token());
        let name = web::link_token::LINK_TOKEN_COOKIE;
        let request = Request::builder()
            .method("POST")
            .uri("/ui/realms/demo/magic-link")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", format!("{name}={}; {cookies}", link.token()))
            .body(Body::from(format!("link_binding={binding}&_csrf=")))
            .unwrap();
        location(&send(&rig.app, request))
    };
    let page = "/ui/realms/demo/federation/confirm-link";
    assert_eq!(redeem("nopass@example.com", &confirm), page);
    assert_eq!(redeem("other@example.com", &confirm), "/ui", "not theirs");
    assert_eq!(redeem("nopass@example.com", "a=b"), "/ui", "nothing waits");
}

#[test]
fn on_https_the_binding_cookie_is_one_that_no_other_host_can_set() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let https = |uri: &str, cookie: &str| {
        let request = Request::builder()
            .uri(uri)
            .header("x-forwarded-proto", "https")
            .header("cookie", cookie)
            .body(Body::empty());
        send(&rig.app, request.unwrap())
    };
    let begun = https("/ui/realms/demo/federation/begin?idp=upstream", "a=b");
    let set = begun.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(set.starts_with("__Host-hearth_fed_bind="), "{set}");
    assert!(set.contains("; Secure") && set.contains("Path=/;"), "{set}");
    assert!(!set.contains("Domain"), "{set}");

    let mine = fed_bind_cookie("https");
    for (cookie, signed_in) in [
        (format!("hearth_fed_bind=planted; __Host-{mine}"), true),
        (mine, false),
    ] {
        seed_state(&rig, "https", "nonce");
        stub_successful_oidc_callback(&stub, "c", "nonce", "h-1", "h@example.com", true);
        let resp = https(
            "/ui/realms/demo/federation/callback/upstream?state=https&code=c",
            &cookie,
        );
        assert_eq!(location(&resp) == "/ui/account", signed_in, "{cookie}");
    }
}

fn users(rig: &Rig) -> u64 {
    let page = hearth::core::PageRequest::new(0, 1);
    let found = rig.identity.list_users(&rig.realm_id, &page);
    found.expect("users").total
}

fn new_person(email: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: email.to_string(),
        display_name: "New".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: BTreeMap::new(),
    }
}

fn sign_in(
    rig: &Rig,
    stub: &StubFederationTransport,
    token: &str,
    person: &str,
    email: &str,
) -> String {
    seed_state(rig, token, "nonce");
    let resp = answer(rig, stub, token, person, email);
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{token}");
    location(&resp)
}

fn change_issuer(identity: &dyn IdentityEngine, rig: (&hearth::core::RealmId, &IdpId), to: &str) {
    let mut config = identity
        .get_idp(rig.0, rig.1)
        .expect("read")
        .expect("connector");
    config.issuer = to.to_string();
    identity.register_idp(&config).expect("update");
}

const NOT_FINISHED: &str = "/ui/realms/demo/login?error=federation_failed";
const BLOCKED: &str = "/ui/realms/demo/login?error=federation_account_blocked";

#[test]
fn a_first_sign_in_twice_at_once_ends_in_the_same_account() {
    for winners_address in ["new@example.com", "other@example.com"] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let (engine, realm) = (Arc::clone(&rig.identity), rig.realm_id.clone());
        let idp = rig.idp_id.clone();
        rig.storage.before_next_write("usr:email:", move || {
            let first = engine
                .create_user(&realm, &new_person(winners_address))
                .expect("first");
            engine
                .link_external_identity(&realm, first.id(), &idp, "https://idp.example", "new-1")
                .expect("first link");
        });

        let second = sign_in(&rig, &stub, "second", "new-1", "new@example.com");

        rig.storage.assert_hook_ran();
        assert_eq!(second, "/ui/account", "{winners_address}");
        assert_eq!(users(&rig), 1, "{winners_address}");
    }
}

#[test]
fn a_first_sign_in_that_fails_leaves_nothing_in_the_way() {
    for case in ["issuer changed", "address taken", "answer lost"] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let (engine, realm) = (Arc::clone(&rig.identity), rig.realm_id.clone());
        let idp = rig.idp_id.clone();
        match case {
            "issuer changed" => rig.storage.before_next_write("usr:email:", move || {
                change_issuer(engine.as_ref(), (&realm, &idp), "https://new.example");
            }),
            "address taken" => rig.storage.before_next_write("usr:email:", move || {
                let other = engine.create_user(&realm, &new_person("new@example.com"));
                other.expect("other");
            }),
            _ => rig
                .storage
                .lose_answer_of_next_conditional_write("usr:email:"),
        }

        let first = sign_in(&rig, &stub, "first", "new-1", "new@example.com");
        let finished = case == "answer lost";
        assert_eq!(first == "/ui/account", finished, "{case}: {first}");
        assert_eq!(first.starts_with(NOT_FINISHED), !finished, "{case}");
        assert_eq!(users(&rig), u64::from(case != "issuer changed"), "{case}");

        if case == "issuer changed" {
            let at = (&rig.realm_id, &rig.idp_id);
            change_issuer(rig.identity.as_ref(), at, "https://idp.example");
        }
        let again = sign_in(&rig, &stub, "again", "new-1", "new@example.com");
        let expected = match case {
            "address taken" => "/ui/realms/demo/federation/confirm-link",
            _ => "/ui/account",
        };
        assert_eq!(again, expected, "{case}");
    }
}

#[test]
fn an_empty_user_id_at_the_provider_signs_nobody_in() {
    for (sub, mapped) in [("", false), (" ", false), ("some-sub", true)] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        if mapped {
            let read = rig.identity.get_idp(&rig.realm_id, &rig.idp_id);
            let mut config = read.expect("read").expect("connector");
            let (to, from) = ("sub".to_string(), "email".to_string());
            config.claim_mappings.insert(to, from);
            rig.identity.register_idp(&config).expect("update");
        }
        let email = if mapped { "" } else { "new@example.com" };
        let resp = sign_in(&rig, &stub, "empty", sub, email);
        assert!(resp.starts_with(NOT_FINISHED), "{sub:?} {mapped}: {resp}");
        assert_eq!(users(&rig), 0, "{sub:?} {mapped}");
    }
}

fn disable(rig: &Rig, user: &hearth::core::UserId) {
    let request = hearth::identity::UpdateUserRequest {
        status: Some(hearth::identity::UserStatus::Disabled),
        ..Default::default()
    };
    rig.identity
        .update_user(&rig.realm_id, user, &request)
        .expect("disable");
}

#[test]
fn a_disabled_account_is_not_left_through_a_provider() {
    for mode in [LinkMode::Disabled, LinkMode::Confirm, LinkMode::Auto] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_link_mode(&rig, mode);
        let user = local_user(&rig, "blocked@example.com");
        disable(&rig, &user);
        let resp = sign_in(&rig, &stub, "one", "blocked-1", "blocked@example.com");
        assert!(resp.starts_with(BLOCKED), "{mode:?}: {resp}");
        assert_eq!(users(&rig), 1, "{mode:?}: no second account");
        assert_eq!(linked(&rig, "blocked-1"), None, "{mode:?}");

        seed_state(&rig, "unverified", "nonce");
        stub_successful_oidc_callback(
            &stub,
            "code",
            "nonce",
            "blocked-2",
            "blocked@example.com",
            false,
        );
        let uri = "/ui/realms/demo/federation/callback/upstream?state=unverified&code=code";
        let resp = location(&get(&rig, uri, &fed_bind_cookie("unverified")));
        assert!(resp.starts_with(NOT_FINISHED), "{mode:?}: {resp}");
        assert_eq!(users(&rig), 1, "{mode:?}: no second account");
    }
}

#[test]
fn a_blocked_person_gets_the_sign_in_page_with_a_message() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    assert_eq!(
        sign_in(&rig, &stub, "a", "p-1", "p@example.com"),
        "/ui/account"
    );
    let user = linked(&rig, "p-1").expect("account");
    disable(&rig, &user);
    let blocked = sign_in(&rig, &stub, "b", "p-1", "p@example.com");
    assert!(blocked.starts_with(BLOCKED), "{blocked}");
    let page = body_text(get(&rig, BLOCKED, ""));
    assert!(page.contains("cannot sign in"), "{page}");

    let suspend = UpdateRealmRequest {
        status: Some(hearth::identity::RealmStatus::Suspended),
        ..UpdateRealmRequest::default()
    };
    seed_state(&rig, "c", "nonce");
    rig.identity
        .update_realm(&rig.realm_id, &suspend)
        .expect("suspend");
    let resp = answer(&rig, &stub, "c", "q-1", "q@example.com");
    assert!(location(&resp).starts_with(BLOCKED), "{}", location(&resp));
    assert_eq!(users(&rig), 1);
}

#[test]
fn a_provider_sign_in_ends_only_in_the_browser_that_began_it() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let begin = || {
        let resp = get(&rig, "/ui/realms/demo/federation/begin?idp=upstream", "");
        let to = location(&resp);
        let parameter = |name: &str| {
            let (_, value) = to.split_once(&format!("{name}=")).expect("parameter");
            value.split('&').next().unwrap_or_default().to_string()
        };
        (
            parameter("&state"),
            parameter("&nonce"),
            bind_cookie_header(&resp),
        )
    };
    let (token, nonce, own) = begin();
    let (_, _, other) = begin();
    stub_successful_oidc_callback(&stub, "code", &nonce, "b-1", "b@example.com", true);
    let uri = format!("/ui/realms/demo/federation/callback/upstream?state={token}&code=code");

    for (browser, cookie) in [("no cookie", ""), ("another sign-in", other.as_str())] {
        let resp = get(&rig, &uri, cookie);
        assert!(location(&resp).starts_with(NOT_FINISHED), "{browser}");
        assert_eq!(linked(&rig, "b-1"), None, "{browser}");
        assert_eq!(users(&rig), 0, "{browser}");
    }

    assert_eq!(location(&get(&rig, &uri, &own)), "/ui/account");
    assert!(linked(&rig, "b-1").is_some());
}
