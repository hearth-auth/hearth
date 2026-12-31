use hearth::identity::SessionContext;
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hearth::audit::{AuditEngine, AuditQuery};
use hearth::core::{Clock, IdpId, PageRequest, SystemClock, Timestamp};
use hearth::identity::email::{
    EmailBranding, EmailError, EmailMessage, EmailSender, EmailService, LoggingEmailSender,
};
use hearth::identity::federation::{
    compute_federation_state_mac, FederationSecret, IdpConfig, IdpKind, LinkMode, StateBag,
    StubFederationTransport,
};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, RegistrationPolicy,
    UpdateRealmRequest,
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

#[derive(Default)]
struct Outbox(std::sync::Mutex<Vec<EmailMessage>>);

impl EmailSender for Outbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0.lock().expect("outbox").push(message.clone());
        Ok(())
    }
}

impl Outbox {
    fn service(self: &Arc<Self>) -> Arc<EmailService> {
        Arc::new(
            EmailService::new(
                Arc::clone(self) as Arc<dyn EmailSender>,
                "Hearth".to_string(),
                None,
                EmailBranding::default(),
                String::new(),
                None,
            )
            .expect("email service"),
        )
    }

    fn mails(&self) -> Vec<EmailMessage> {
        self.0.lock().expect("outbox").clone()
    }
}

fn build_rig(stub: Arc<StubFederationTransport>) -> Rig {
    build_rig_with_mail(stub, null_email_service())
}

fn build_rig_with_mail(stub: Arc<StubFederationTransport>, mail: Arc<EmailService>) -> Rig {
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
            disabled: false,
            allow_new_users: true,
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
        Some(mail),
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
    let answer_and_mails = async {
        let response = app.clone().oneshot(req).await.expect("router response");
        tokio::task::spawn_blocking(|| ())
            .await
            .expect("earlier jobs, such as mails, are done");
        response
    };
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
        .block_on(answer_and_mails)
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
            fresh: None,
            replaces: None,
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
        .disable_idp(&rig.realm_id, &rig.idp_id)
        .expect("disable idp");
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
    use hearth::protocol::web::auth::{session_cookies, SESSION_COOKIE};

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
    let prior_cookie = session_cookies(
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

#[test]
fn a_realm_that_cannot_be_read_never_offers_to_link_an_account() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Disabled);
    let email = "alice@example.com";
    let local = rig.identity.create_user(&rig.realm_id, &new_person(email));
    local.expect("local user");
    let mut lost = 0;
    loop {
        let name = format!("lost-{lost}");
        seed_state(&rig, &name, "nonce");
        rig.storage.refuse_read(lost, "realm:id:");
        let resp = answer(&rig, &stub, &name, &name, email);
        if rig.storage.forget_refused_read() {
            assert_eq!(location(&resp), "/ui/account");
            break;
        }
        let offered = resp.headers().get("location");
        let offered = offered.is_some_and(|to| to.to_str().unwrap().contains("confirm-link"));
        assert!(!offered, "read {lost}");
        lost += 1;
    }
    assert!(lost > 0);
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
            &CleartextPassword::from_string("correct-horse-battery".to_string()),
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
    use hearth::identity::{UpdateUserRequest, UserStatus};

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
            disabled: false,
            allow_new_users: true,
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
    let page = body_text(resp);
    assert!(
        page.contains("The password is not correct."),
        "a matching token reaches the check of the password: {page}"
    );
    assert!(
        rig.identity
            .take_confirm_link_ticket(&rig.realm_id, &ticket)
            .is_ok(),
        "a wrong password does not use up the offer"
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
    let page = body_text(resp);
    assert!(page.contains("href=\"/ui/realms/demo/login\""), "{page}");
    assert!(page.contains("Too many failed"), "the page says why");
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
        location(&resp),
        format!("{NOT_FINISHED}&return_to=%2Fui%2Faccount")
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

#[test]
fn a_posted_answer_ends_the_session_of_another_person_in_the_same_browser() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let bob = local_user(&rig, "bob@example.com");
    let context = hearth::identity::SessionContext::default();
    let bobs = rig.identity.create_session(&rig.realm_id, &bob, &context);
    let bobs = bobs.expect("session").id().clone();
    seed_state(&rig, "begun", "nonce");
    let taken = rig.identity.take_federation_state(&rig.realm_id, "begun");
    let mut bag = taken.expect("seeded state");
    bag.state_token = "posted".to_string();
    bag.replaces = Some((bobs.clone(), rig.realm_id.clone()));
    rig.identity.put_federation_state(&bag).expect("state");
    stub_successful_oidc_callback(&stub, "c", "nonce", "ann", "ann@example.com", true);

    let req = Request::builder()
        .method("POST")
        .uri("/ui/realms/demo/federation/callback/upstream")
        .header("cookie", fed_bind_cookie("posted"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("state=posted&code=c"))
        .expect("request");
    let resp = send(&rig.app, req);

    assert!(has_session(&resp), "{}", location(&resp));
    let old = rig.identity.get_session(&rig.realm_id, &bobs);
    assert!(
        old.expect("read").is_none(),
        "the first session is still open"
    );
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
    let cookies = web::auth::session_cookies(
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
            "ticket={ticket}&_csrf={csrf}&password=correct-horse-battery"
        )))
        .unwrap()
}

#[test]
fn a_link_offered_before_the_provider_changed_or_went_is_not_made() {
    for change in ["none", "issuer", "removed"] {
        let changed = change != "none";
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let request = confirm_with_password(&rig, &stub);
        if change == "issuer" {
            let mut config = rig
                .identity
                .get_idp(&rig.realm_id, &rig.idp_id)
                .expect("read")
                .expect("connector");
            config.issuer = "https://other-issuer.example".to_string();
            rig.identity.register_idp(&config).expect("update");
        }
        if change == "removed" {
            let removed = rig.identity.disable_idp(&rig.realm_id, &rig.idp_id);
            removed.expect("remove");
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
        assert_eq!(links.is_empty(), changed, "{change}");
    }
}

#[test]
fn a_confirmed_sign_in_ends_with_the_providers_session() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let (url, cookies, csrf, ticket) = confirm_page_context(&rig, &stub);
    let mut offered = rig
        .identity
        .get_confirm_link_ticket(&rig.realm_id, &ticket)
        .expect("ticket");
    let until = SystemClock.now().add_micros(60_000_000);
    offered.identity.session_until = Some(until);
    let stored = rig.identity.put_confirm_link_ticket(&offered);
    stored.expect("the provider's answer says when its session ends");
    let form = format!("ticket={ticket}&_csrf={csrf}&password=correct-horse-battery");
    let request = Request::builder()
        .method("POST")
        .header("cookie", cookies)
        .header("content-type", "application/x-www-form-urlencoded")
        .uri(url)
        .body(Body::from(form))
        .expect("request");

    send(&rig.app, request);

    let page = PageRequest::new(0, 10);
    let sessions = rig
        .identity
        .list_sessions_by_user(&rig.realm_id, &offered.user_id, &page)
        .expect("sessions");
    let [session] = sessions.items.as_slice() else {
        panic!("one session: {:?}", sessions.items);
    };
    let provider = hearth::identity::ProviderSignIn::new(&rig.idp_id, Some(until));
    assert_eq!(
        session.sign_in(),
        hearth::identity::SignInMethod::FederatedBy(provider)
    );
}

#[test]
fn a_user_without_an_address_can_start_again_after_the_link_is_gone() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    seed_state(&rig, "first", "nonce");
    answer(&rig, &stub, "first", "no-mail", "");
    let before = linked(&rig, "no-mail").expect("an account");
    rig.identity
        .set_password(
            &rig.realm_id,
            &before,
            &CleartextPassword::from_string("another-way-to-sign-in".to_string()),
        )
        .expect("another way to sign in");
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
            _ => rig.storage.lose_answer_of_next_write("usr:email:"),
        }

        seed_state(&rig, "first", "nonce");
        let first = answer(&rig, &stub, "first", "new-1", "new@example.com");
        assert_eq!(has_session(&first), case == "answer lost", "{case}");
        match case {
            "issuer changed" => assert!(location(&first).starts_with(NOT_FINISHED)),
            "address taken" => assert_eq!(location(&first), CONFIRM_LINK),
            _ => assert_eq!(location(&first), "/ui/account"),
        }
        assert_eq!(users(&rig), u64::from(case != "issuer changed"), "{case}");

        if case == "issuer changed" {
            let at = (&rig.realm_id, &rig.idp_id);
            change_issuer(rig.identity.as_ref(), at, "https://idp.example");
        }
        let again = sign_in(&rig, &stub, "again", "new-1", "new@example.com");
        let expected = match case {
            "address taken" => CONFIRM_LINK,
            _ => "/ui/account",
        };
        assert_eq!(again, expected, "{case}");
    }
}

#[test]
fn a_first_sign_in_never_ends_in_the_account_of_another_issuers_user() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let (engine, realm) = (Arc::clone(&rig.identity), rig.realm_id.clone());
    let idp = rig.idp_id.clone();
    rig.storage.before_next_write("usr:email:", move || {
        let issuer = "https://new.example";
        change_issuer(engine.as_ref(), (&realm, &idp), issuer);
        let other = engine
            .create_user(&realm, &new_person("other@example.com"))
            .expect("other");
        engine
            .link_external_identity(&realm, other.id(), &idp, issuer, "new-1")
            .expect("the new issuer's user");
    });

    let to = sign_in(&rig, &stub, "first", "new-1", "new@example.com");

    rig.storage.assert_hook_ran();
    assert!(to.starts_with(NOT_FINISHED), "{to}");
    assert_eq!(users(&rig), 1);
}

const CONFIRM_LINK: &str = "/ui/realms/demo/federation/confirm-link";
const CHECK_YOUR_MAIL: &str = "/ui/realms/demo/register/sent";

fn come_back(rig: &Rig, token: &str, cookies: &str) -> axum::http::Response<Body> {
    get(
        rig,
        &format!("/ui/realms/demo/federation/callback/upstream?state={token}&code=code"),
        &format!("{}; {cookies}", fed_bind_cookie(token)),
    )
}

#[test]
fn three_first_sign_ins_at_once_with_an_unverified_address_all_wait_for_the_mail() {
    for round in 0..5 {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let email = "new@example.com";
        stub_successful_oidc_callback(&stub, "code", "nonce", "new-1", email, false);
        let tokens = ["a", "b", "c"];
        for token in tokens {
            seed_state(&rig, token, "nonce");
        }
        let together = std::sync::Barrier::new(tokens.len());
        let answers = std::thread::scope(|scope| {
            let at_once = tokens.map(|token| {
                let (rig, together) = (&rig, &together);
                scope.spawn(move || {
                    together.wait();
                    come_back(rig, token, "")
                })
            });
            at_once.map(|one| one.join().expect("an answer"))
        });
        for resp in answers {
            assert_eq!(resp.status(), StatusCode::SEE_OTHER, "round {round}");
            assert_eq!(location(&resp), CHECK_YOUR_MAIL, "round {round}");
        }
        assert_eq!(users(&rig), 1, "round {round}");
        seed_state(&rig, "later", "nonce");
        let later = location(&come_back(&rig, "later", ""));
        assert_eq!(later, CHECK_YOUR_MAIL, "round {round}");
    }
}

#[test]
fn a_first_sign_in_that_finds_its_waiting_account_asks_for_the_mail() {
    let (rig, stub, outbox) = rig_with_outbox();
    rig.storage.lose_answer_of_next_write("usr:email:");
    seed_state(&rig, "lost", "nonce");
    let email = "new@example.com";
    stub_successful_oidc_callback(&stub, "code", "nonce", "new-1", email, false);
    let resp = come_back(&rig, "lost", "");
    assert_eq!(location(&resp), CHECK_YOUR_MAIL);
    assert_eq!(outbox.mails().len(), 1);
    assert_eq!(users(&rig), 1);
}

#[test]
fn only_an_account_that_was_never_active_is_joined_without_asking() {
    use hearth::identity::{CreateScimUserRequest, UpdateUserRequest, UserStatus};
    for (was_active, joined) in [(false, true), (true, false)] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_link_mode(&rig, LinkMode::Confirm);
        let request = CreateScimUserRequest {
            user: new_person("new@example.com"),
            status: UserStatus::PendingVerification,
            external_id: None,
            reuse_reserved_email: false,
            audit: None,
        };
        let user = rig.identity.create_scim_user(&rig.realm_id, &request);
        let user = user.expect("a waiting account").id().clone();
        let steps = [UserStatus::Active, UserStatus::PendingVerification];
        for status in steps.into_iter().filter(|_| was_active) {
            let request = UpdateUserRequest {
                status: Some(status),
                ..Default::default()
            };
            rig.identity
                .update_user(&rig.realm_id, &user, &request)
                .expect("status");
        }

        sign_in(&rig, &stub, "first", "new-1", "new@example.com");

        assert_eq!(linked(&rig, "new-1").is_some(), joined, "{was_active}");
    }
}

#[test]
fn an_account_disabled_during_the_sign_in_gets_the_refusal_page() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    sign_in(&rig, &stub, "first", "new-1", "new@example.com");
    let user = linked(&rig, "new-1").expect("linked");
    let (engine, realm) = (Arc::clone(&rig.identity), rig.realm_id.clone());
    rig.storage.after_next_read("mfa:totp:", move || {
        let off = hearth::identity::UpdateUserRequest {
            status: Some(hearth::identity::UserStatus::Disabled),
            ..Default::default()
        };
        engine.update_user(&realm, &user, &off).expect("disable");
    });

    seed_state(&rig, "again", "nonce");
    let resp = come_back(&rig, "again", "");

    rig.storage.assert_hook_ran();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let way_back = "&return_to=%2Fui%2Faccount";
    assert_eq!(location(&resp), format!("{BLOCKED}{way_back}"));
}

#[test]
fn a_sign_in_that_meets_its_own_new_account_goes_into_it() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let (engine, realm) = (Arc::clone(&rig.identity), rig.realm_id.clone());
    let idp = rig.idp_id.clone();
    rig.storage.after_next_read("fed:ext:", move || {
        let first = engine
            .create_user(&realm, &new_person("new@example.com"))
            .expect("first");
        engine
            .link_external_identity(&realm, first.id(), &idp, "https://idp.example", "new-1")
            .expect("first link");
    });
    let to = sign_in(&rig, &stub, "second", "new-1", "new@example.com");
    rig.storage.assert_hook_ran();
    assert_eq!(to, "/ui/account");
}

#[test]
fn a_linked_person_gets_no_session_in_a_suspended_realm() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    sign_in(&rig, &stub, "first", "new-1", "new@example.com");
    seed_state(&rig, "again", "nonce");
    let suspended = UpdateRealmRequest {
        status: Some(hearth::identity::RealmStatus::Suspended),
        config: Some(RealmConfig {
            mfa_required: Some(true).into(),
            ..RealmConfig::default()
        }),
        ..Default::default()
    };
    rig.identity
        .update_realm(&rig.realm_id, &suspended)
        .expect("suspend");
    let resp = come_back(&rig, "again", "");
    assert_eq!(location(&resp), BLOCKED);
    assert!(!has_session(&resp));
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

#[test]
fn a_provider_that_leaves_out_the_mapped_user_id_signs_nobody_in() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let first = sign_in(&rig, &stub, "first", "e-7", "ann@example.com");
    assert_eq!(first, "/ui/account");

    let read = rig.identity.get_idp(&rig.realm_id, &rig.idp_id);
    let mut config = read.expect("read").expect("connector");
    let (to, from) = ("sub".to_string(), "employee".to_string());
    config.claim_mappings.insert(to, from);
    rig.identity.register_idp(&config).expect("update");

    for email in ["ann@example.com", "bob@example.com"] {
        seed_state(&rig, email, "nonce");
        let resp = answer(&rig, &stub, email, "e-7", email);
        let at = location(&resp);
        assert!(
            at.starts_with("/ui/realms/demo/login?error=federation_no_user_id"),
            "{at}"
        );
        assert!(!has_session(&resp), "{email}");
    }
    assert_eq!(users(&rig), 1);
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
        assert_eq!(
            resp, CHECK_YOUR_MAIL,
            "{mode:?}: as for every unverified address"
        );
        assert_eq!(users(&rig), 1, "{mode:?}: no second account");
        assert_eq!(linked(&rig, "blocked-2"), None, "{mode:?}");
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

fn set_registration_policy(rig: &Rig, policy: Option<RegistrationPolicy>) {
    rig.identity
        .update_realm(
            &rig.realm_id,
            &UpdateRealmRequest {
                name: None,
                only_from_status: None,
                status: None,
                config: Some(RealmConfig {
                    registration_policy: policy,
                    federation_link_mode: Some(LinkMode::Disabled),
                    ..RealmConfig::default()
                }),
            },
        )
        .expect("update realm");
}

fn sign_in_upstream(
    rig: &Rig,
    stub: &StubFederationTransport,
    subject: &str,
    email: &str,
    email_verified: bool,
) -> axum::http::Response<Body> {
    let state = format!("state-{}", uuid::Uuid::new_v4());
    seed_state(rig, &state, "nonce-join");
    stub_successful_oidc_callback(
        stub,
        "code-join",
        "nonce-join",
        subject,
        email,
        email_verified,
    );
    send(
        &rig.app,
        Request::builder()
            .header("cookie", fed_bind_cookie(&state))
            .uri(format!(
                "/ui/realms/demo/federation/callback/upstream?state={state}&code=code-join"
            ))
            .body(Body::empty())
            .unwrap(),
    )
}

fn set_allow_new_users(rig: &Rig, allow_new_users: bool) {
    let connector = rig
        .identity
        .get_idp(&rig.realm_id, &rig.idp_id)
        .expect("look up connector")
        .expect("connector exists");
    rig.identity
        .register_idp(&IdpConfig {
            allow_new_users,
            ..connector
        })
        .expect("update connector");
}

fn has_session(resp: &axum::http::Response<Body>) -> bool {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| c.starts_with("hearth_ui_session=") && !c.starts_with("hearth_ui_session=;"))
}

fn user_count(rig: &Rig) -> usize {
    rig.identity
        .list_users(&rig.realm_id, &hearth::core::PageRequest::default())
        .expect("list users")
        .items
        .len()
}

#[test]
fn a_first_external_sign_in_follows_the_registration_policy() {
    let only_corp = || RegistrationPolicy::DomainRestricted(vec!["corp.example".to_string()]);
    let cases = [
        (None, "new@other.example", true, false),
        (
            Some(RegistrationPolicy::Disabled),
            "new@other.example",
            true,
            false,
        ),
        (
            Some(RegistrationPolicy::InviteOnly),
            "new@other.example",
            true,
            false,
        ),
        (Some(only_corp()), "new@other.example", true, false),
        (Some(only_corp()), "new@other.example", false, false),
        (Some(only_corp()), "", false, false),
        (Some(only_corp()), "taken@corp.example", false, false),
        (Some(RegistrationPolicy::Disabled), "", false, false),
        (Some(only_corp()), "new@corp.example", true, true),
        (
            Some(RegistrationPolicy::Open),
            "new@other.example",
            true,
            true,
        ),
    ];
    for (policy, email, verified, admitted) in cases {
        let case = format!("{policy:?}, {email:?}, verified: {verified}");
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_allow_new_users(&rig, false);
        set_registration_policy(&rig, policy);
        rig.identity
            .create_user(
                &rig.realm_id,
                &CreateUserRequest {
                    email: "taken@corp.example".to_string(),
                    display_name: "Taken".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .expect("an administrator can always add a user");

        let resp = sign_in_upstream(&rig, &stub, "ext-new", email, verified);

        assert_eq!(user_count(&rig), 1 + usize::from(admitted), "users: {case}");
        assert_eq!(has_session(&resp), admitted, "session: {case}");
        let mailed = email == "taken@corp.example";
        let expected = if admitted || mailed {
            StatusCode::SEE_OTHER
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(resp.status(), expected, "status: {case}");
    }
}

#[test]
fn a_connector_that_allows_new_users_admits_them_while_registration_is_closed() {
    for policy in [
        None,
        Some(RegistrationPolicy::Disabled),
        Some(RegistrationPolicy::InviteOnly),
        Some(RegistrationPolicy::DomainRestricted(vec![
            "corp.example".to_string()
        ])),
    ] {
        let case = format!("{policy:?}");
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_allow_new_users(&rig, true);
        set_registration_policy(&rig, policy);

        let resp = sign_in_upstream(&rig, &stub, "ext-staff", "staff@other.example", true);
        assert!(has_session(&resp), "first sign-in: {case}");
        assert_eq!(user_count(&rig), 1, "{case}");

        set_allow_new_users(&rig, false);
        let resp = sign_in_upstream(&rig, &stub, "ext-staff", "staff@other.example", true);
        assert!(
            has_session(&resp),
            "an existing user still signs in: {case}"
        );
        assert_eq!(user_count(&rig), 1, "{case}");
    }
}

fn add_local_user(rig: &Rig, email: &str) -> hearth::core::UserId {
    rig.identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Local".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("add user")
        .id()
        .clone()
}

#[test]
fn a_refused_first_sign_in_reads_the_same_with_and_without_an_account() {
    let mut pages = Vec::new();
    for has_account in [false, true] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_allow_new_users(&rig, false);
        if has_account {
            add_local_user(&rig, "person@corp.example");
        }
        let resp = sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", false);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{has_account}");
        pages.push(body_text(resp));
    }
    assert_eq!(pages[0], pages[1]);
    assert!(
        pages[0].contains("If you already have an account"),
        "{}",
        pages[0]
    );
    assert!(pages[0].contains("ask an administrator"), "{}", pages[0]);
    assert!(
        pages[0].contains("href=\"/ui/realms/demo/login\""),
        "{}",
        pages[0]
    );
}

#[test]
fn an_unverified_address_gets_one_answer_whether_it_is_free_taken_or_deleted() {
    let mut answers = Vec::new();
    for state in ["free", "taken", "deleted"] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_allow_new_users(&rig, false);
        set_registration_policy(
            &rig,
            Some(RegistrationPolicy::DomainRestricted(vec![
                "corp.example".to_string()
            ])),
        );
        if state != "free" {
            let user = add_local_user(&rig, "person@corp.example");
            if state == "deleted" {
                rig.identity
                    .delete_user(&rig.realm_id, &user)
                    .expect("delete user");
            }
        }
        for time in ["first", "second", "third", "fourth"] {
            let resp = sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", false);
            assert!(!has_session(&resp), "{state}, {time}");
            let cookies: Vec<String> = resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .map(|v| {
                    let cookie = v.to_str().expect("text");
                    let (name, tail) = cookie.split_once('=').expect("a cookie has a name");
                    let (value, attributes) = tail.split_once(';').expect("attributes");
                    format!("{name} {} {attributes}", value.len())
                })
                .collect();
            answers.push((
                (state, time),
                resp.status(),
                resp.headers().get("location").cloned(),
                cookies,
            ));
        }
    }
    assert_eq!(answers[0].1, StatusCode::SEE_OTHER);
    let (free, others) = answers.split_at(4);
    for (n, (case, status, location, cookies)) in others.iter().enumerate() {
        let (_, free_status, free_location, free_cookies) = &free[n % 4];
        assert_eq!(
            (status, location, cookies),
            (free_status, free_location, free_cookies),
            "{case:?}"
        );
    }
}

const STRANGERS_PASSWORD: &str = "a password that a stranger chose 1";

fn stranger_registers(rig: &Rig, email: &str) -> hearth::core::UserId {
    rig.identity
        .register_user(
            &rig.realm_id,
            &hearth::identity::RegisterUserRequest {
                email: email.to_string(),
                display_name: "Stranger".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: CleartextPassword::from_string(STRANGERS_PASSWORD.to_string()),
                client_ip: None,
                invitation_token: None,
            },
        )
        .expect("register")
        .user_id
}

fn open_registration(rig: &Rig, link_mode: LinkMode) {
    rig.identity
        .update_realm(
            &rig.realm_id,
            &UpdateRealmRequest {
                name: None,
                only_from_status: None,
                status: None,
                config: Some(RealmConfig {
                    registration_policy: Some(RegistrationPolicy::Open),
                    federation_link_mode: Some(link_mode),
                    ..RealmConfig::default()
                }),
            },
        )
        .expect("update realm");
}

fn token_in(mail: &EmailMessage) -> &str {
    mail.text_body
        .split_once("token=")
        .and_then(|(_, tail)| tail.split_whitespace().next())
        .expect("a link")
}

#[test]
fn the_owner_of_an_address_takes_over_the_account_that_a_stranger_registered_with_it() {
    use hearth::identity::VerificationOrigin;
    for (origin, link_mode) in [
        (VerificationOrigin::SameBrowser, LinkMode::Auto),
        (VerificationOrigin::Elsewhere, LinkMode::Auto),
        (VerificationOrigin::SameBrowser, LinkMode::Confirm),
        (VerificationOrigin::Elsewhere, LinkMode::Confirm),
    ] {
        let (rig, stub, outbox) = rig_with_outbox();
        open_registration(&rig, link_mode);
        second_connector(&rig);
        let strangers_provider = rig
            .identity
            .get_idp_by_name(&rig.realm_id, "other")
            .expect("look up connector")
            .expect("connector exists")
            .id;
        let user = stranger_registers(&rig, "owner@corp.example");
        rig.identity
            .link_external_identity(
                &rig.realm_id,
                &user,
                &strangers_provider,
                "https://other.example",
                "stranger",
            )
            .expect("the stranger's provider");
        rig.identity
            .link_external_identity(
                &rig.realm_id,
                &user,
                &rig.idp_id,
                "https://idp.example",
                "ext-stranger",
            )
            .expect("the stranger in the owner's provider");

        let resp = sign_in_upstream(&rig, &stub, "ext-owner", "owner@corp.example", true);
        assert!(!has_session(&resp), "{origin:?}");
        assert_eq!(
            rig.identity
                .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-stranger")
                .expect("look up link"),
            None,
            "{origin:?}"
        );
        rig.identity
            .verify_email_token_from(&rig.realm_id, token_in(&outbox.mails()[0]), origin)
            .expect("the owner opens the link");

        let strangers_password = CleartextPassword::from_string(STRANGERS_PASSWORD.to_string());
        assert!(
            !matches!(
                rig.identity
                    .verify_password(&rig.realm_id, &user, &strangers_password),
                Ok(true)
            ),
            "{origin:?}"
        );
        assert_eq!(
            rig.identity
                .find_user_by_external_identity(&rig.realm_id, &strangers_provider, "stranger")
                .expect("look up link"),
            None,
            "{origin:?}"
        );
        assert_eq!(
            rig.identity
                .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-owner")
                .expect("look up link")
                .is_some(),
            origin == VerificationOrigin::SameBrowser,
            "{origin:?}"
        );
        let resp = sign_in_upstream(&rig, &stub, "ext-owner", "owner@corp.example", true);
        if link_mode == LinkMode::Confirm && origin == VerificationOrigin::Elsewhere {
            confirm_cookie_from(&resp);
            continue;
        }
        assert!(has_session(&resp), "{origin:?}: {:?}", resp.headers());
        assert_eq!(
            rig.identity
                .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-owner")
                .expect("look up link"),
            Some(user),
            "{origin:?}"
        );
    }
}

#[test]
fn registrations_by_strangers_do_not_use_up_the_mails_of_a_verified_sign_in() {
    let (rig, stub, outbox) = rig_with_outbox();
    open_registration(&rig, LinkMode::Auto);
    for _ in 0..3 {
        stranger_registers(&rig, "person@corp.example");
    }
    for mails in 1..=3 {
        sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", true);
        assert_eq!(outbox.mails().len(), mails);
    }
}

fn rig_with_outbox() -> (Rig, Arc<StubFederationTransport>, Arc<Outbox>) {
    let stub = Arc::new(StubFederationTransport::new());
    let outbox = Arc::new(Outbox::default());
    let rig = build_rig_with_mail(Arc::clone(&stub), outbox.service());
    (rig, stub, outbox)
}

#[test]
fn a_person_who_signs_in_again_before_verifying_gets_a_new_working_link() {
    let (rig, stub, outbox) = rig_with_outbox();
    for _ in 0..2 {
        sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", false);
    }
    assert_eq!(user_count(&rig), 1);
    let mails = outbox.mails();
    assert_eq!(mails.len(), 2);
    let token = token_in(&mails[1]);
    rig.identity
        .verify_email_token_from(
            &rig.realm_id,
            token,
            hearth::identity::VerificationOrigin::SameBrowser,
        )
        .expect("the link works");
    let resp = sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", false);
    assert!(has_session(&resp), "{:?}", resp.headers());
}

#[test]
fn repeated_provider_sign_ins_send_an_address_three_mails_at_most() {
    for (case, provider_vouches, new_users) in [
        ("an account without a password", true, false),
        ("an unverified address that is taken", false, true),
    ] {
        let (rig, stub, outbox) = rig_with_outbox();
        set_allow_new_users(&rig, new_users);
        add_local_user(&rig, "person@corp.example");
        let mut pages = std::collections::BTreeSet::new();
        for address in ["person@corp.example"; 6] {
            let resp = sign_in_upstream(&rig, &stub, "ext-1", address, provider_vouches);
            assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{case}");
            pages.insert(
                resp.headers()["location"]
                    .to_str()
                    .expect("text")
                    .to_string(),
            );
        }
        assert_eq!(pages.len(), 1, "{case}: {pages:?}");
        assert_eq!(outbox.mails().len(), 3, "{case}");
    }
}

#[test]
fn an_account_with_a_passkey_is_not_connected_by_mail_whatever_the_realm_offers_now() {
    use hearth::identity::{ClientExtensionResults, RegistrationOptions};
    use hearth_test_support::webauthn_helper::TestAuthenticator;

    let (rig, stub, outbox) = rig_with_outbox();
    let user = add_local_user(&rig, "person@corp.example");
    let origin = "http://example.com";
    let challenge = rig
        .identity
        .start_webauthn_registration(
            &rig.realm_id,
            &user,
            &RegistrationOptions {
                rp_id: "example.com".to_string(),
                discoverable: true,
            },
        )
        .expect("start");
    let (client_data, attestation) = TestAuthenticator::new("example.com")
        .build_verified_registration_response(&challenge, origin);
    rig.identity
        .complete_webauthn_registration(
            &rig.realm_id,
            &user,
            &client_data,
            &attestation,
            origin,
            true,
            &ClientExtensionResults::default(),
        )
        .expect("passkey");
    rig.identity
        .update_realm(
            &rig.realm_id,
            &UpdateRealmRequest {
                name: None,
                only_from_status: None,
                status: None,
                config: Some(RealmConfig {
                    mfa_methods: Some(vec!["totp".to_string()]),
                    ..RealmConfig::default()
                }),
            },
        )
        .expect("update realm");

    let resp = sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", true);
    confirm_cookie_from(&resp);
    assert_eq!(outbox.mails().len(), 0);
}

struct Waiting {
    rig: Rig,
    outbox: Arc<Outbox>,
    user: hearth::core::UserId,
    page: String,
    browser: String,
}

fn person_without_a_password_signs_in_upstream() -> Waiting {
    let (rig, stub, outbox) = rig_with_outbox();
    set_allow_new_users(&rig, false);
    let user = add_local_user(&rig, "invited@corp.example");

    let resp = sign_in_upstream(&rig, &stub, "ext-invited", "invited@corp.example", true);
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let page = resp.headers()["location"]
        .to_str()
        .expect("text")
        .to_string();
    let browser = confirm_cookie_from(&resp);
    Waiting {
        rig,
        outbox,
        user,
        page,
        browser,
    }
}

impl Waiting {
    fn get(&self, uri: &str, cookies: &str) -> axum::http::Response<Body> {
        send(
            &self.rig.app,
            Request::builder()
                .header("cookie", cookies)
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
    }

    fn mailed_link(&self) -> String {
        let mails = self.outbox.mails();
        assert_eq!(mails.len(), 1, "one mail to the account's address");
        assert_eq!(mails[0].to, "invited@corp.example");
        let start = mails[0].text_body.find("/ui/").expect("a link");
        mails[0].text_body[start..]
            .split_whitespace()
            .next()
            .expect("a link")
            .to_string()
    }

    fn open_mailed_link(&self) -> String {
        let resp = self.get(&self.mailed_link(), &self.browser);
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let cookie = resp.headers()["set-cookie"].to_str().expect("text");
        cookie.split(';').next().expect("a cookie").to_string()
    }

    fn submit(&self, cookies: &str) -> axum::http::Response<Body> {
        let ticket = ticket_from_confirm_cookie(&self.browser);
        send(
            &self.rig.app,
            Request::builder()
                .method("POST")
                .uri(&self.page)
                .header(
                    "cookie",
                    format!("{}; hearth_ui_csrf=c-1; {cookies}", self.browser),
                )
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("ticket={ticket}&_csrf=c-1")))
                .expect("request"),
        )
    }

    fn linked(&self) -> Option<hearth::core::UserId> {
        self.rig
            .identity
            .find_user_by_external_identity(&self.rig.realm_id, &self.rig.idp_id, "ext-invited")
            .expect("look up link")
    }
}

#[test]
fn an_invited_person_without_a_password_connects_the_provider_through_a_mailed_link() {
    let person = person_without_a_password_signs_in_upstream();
    let page = body_text(person.get(&person.page, &person.browser));
    assert!(page.contains("Check your email"), "{page}");
    assert!(!page.contains("type=\"password\""), "{page}");
    assert_eq!(person.linked(), None, "nothing is connected yet");

    let mailed = person.open_mailed_link();
    let page = body_text(person.get(&person.page, &format!("{}; {mailed}", person.browser)));
    assert!(page.contains("Connect"), "{page}");
    assert_eq!(person.linked(), None, "opening the link connects nothing");

    let resp = person.submit(&mailed);
    assert!(has_session(&resp), "{:?}", resp.status());
    assert_eq!(person.linked(), Some(person.user.clone()));
}

#[test]
fn a_connected_person_goes_on_to_the_app_and_the_mailed_link_is_used_up() {
    for signs_in_instead in [false, true] {
        let (rig, stub, outbox) = rig_with_outbox();
        let user = local_user(&rig, "invited@corp.example");
        seed_state_to(&rig, "mail", APP);
        let resp = answer(
            &rig,
            &stub,
            "mail-app",
            "ext-invited",
            "invited@corp.example",
        );
        let person = Waiting {
            page: location(&resp),
            browser: confirm_cookie_from(&resp),
            rig,
            outbox,
            user,
        };
        let page = body_text(person.get(&person.page, &person.browser));
        assert!(page.contains("confirm-by-sign-in"), "{page}");
        let mut held = person.open_mailed_link();
        if signs_in_instead {
            held = format!("{held}; {}", session_cookie(&person.rig, &person.user));
        }

        let resp = person.submit(&held);

        assert_eq!(person.linked(), Some(person.user.clone()));
        assert_eq!(location(&resp), APP, "{signs_in_instead}");
        assert_eq!(has_session(&resp), !signs_in_instead);
        let cleared = resp.headers().get_all("set-cookie").iter().any(|cookie| {
            let cookie = cookie.to_str().unwrap_or_default();
            cookie.starts_with("hearth_link_token=") && cookie.contains("Max-Age=0")
        });
        assert!(cleared, "{signs_in_instead}");
    }
}

#[test]
fn a_mailed_link_connects_nothing_in_a_browser_that_did_not_start_the_sign_in() {
    let person = person_without_a_password_signs_in_upstream();
    let mailed = person.open_mailed_link();
    let resp = person.get(&person.page, &mailed);
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(body_text(resp).contains("same browser"));
    assert_eq!(person.linked(), None);
}

#[test]
fn the_browser_that_started_the_sign_in_connects_nothing_without_the_mail() {
    for guess in ["", "hearth_link_token=wrong"] {
        let person = person_without_a_password_signs_in_upstream();
        let resp = person.submit(guess);
        assert!(!has_session(&resp), "{guess:?}");
        assert_eq!(person.linked(), None, "{guess:?}");
    }
}

#[test]
fn a_mailed_link_stops_counting_once_the_account_has_a_password() {
    let person = person_without_a_password_signs_in_upstream();
    let mailed = person.open_mailed_link();
    person
        .rig
        .identity
        .set_password(
            &person.rig.realm_id,
            &person.user,
            &CleartextPassword::from_string("a-long-enough-password".to_string()),
        )
        .expect("set password");
    let resp = person.submit(&mailed);
    assert!(!has_session(&resp));
    assert_eq!(person.linked(), None);
}

#[test]
fn a_mailed_link_stops_counting_once_the_account_has_another_address_or_is_not_active() {
    use hearth::identity::{UpdateUserRequest, UserStatus};
    let moved = UpdateUserRequest {
        email: Some("moved@corp.example".to_string()),
        ..Default::default()
    };
    let waiting = UpdateUserRequest {
        status: Some(UserStatus::PendingVerification),
        ..Default::default()
    };
    for change in [moved, waiting] {
        let person = person_without_a_password_signs_in_upstream();
        let mailed = person.open_mailed_link();
        person
            .rig
            .identity
            .update_user(&person.rig.realm_id, &person.user, &change)
            .expect("change the account");
        let resp = person.submit(&mailed);
        assert!(!has_session(&resp), "{change:?}");
        assert_eq!(person.linked(), None, "{change:?}");
    }
}

fn refuse_every_address(rig: &Rig, mode: LinkMode, refuse: bool) {
    let deny = if refuse {
        vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
    } else {
        Vec::new()
    };
    rig.identity
        .update_realm(
            &rig.realm_id,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    federation_link_mode: Some(mode),
                    cidr_policy: Some(hearth::identity::CidrPolicy {
                        allow: Vec::new(),
                        deny,
                    }),
                    ..RealmConfig::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm");
}

#[test]
fn a_refused_address_links_no_account_and_the_provider_answer_stays_usable() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let existing = rig
        .identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    seed_state(&rig, "state-net", "nonce-net");
    stub_successful_oidc_callback(
        &stub,
        "code-net",
        "nonce-net",
        "ext-net",
        "alice@example.com",
        true,
    );
    let callback = || {
        send(
            &rig.app,
            Request::builder()
                .header("cookie", fed_bind_cookie("state-net"))
                .uri("/ui/realms/demo/federation/callback/upstream?state=state-net&code=code-net")
                .body(Body::empty())
                .unwrap(),
        )
        .status()
    };
    let linked = || {
        rig.identity
            .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-net")
            .expect("lookup link")
    };

    refuse_every_address(&rig, LinkMode::Auto, true);
    assert_eq!(callback(), StatusCode::FORBIDDEN);
    assert_eq!(linked(), None);
    refuse_every_address(&rig, LinkMode::Auto, false);
    assert_eq!(callback(), StatusCode::SEE_OTHER);
    assert_eq!(linked(), Some(existing.id().clone()));
}

#[test]
fn a_refused_address_does_not_spend_the_confirm_ticket() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);
    let (uri, cookie_header, csrf, ticket) = confirm_page_context(&rig, &stub);
    refuse_every_address(&rig, LinkMode::Confirm, true);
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
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    rig.identity
        .take_confirm_link_ticket(&rig.realm_id, &ticket)
        .expect("the ticket is still there");
}

#[test]
fn an_overloaded_confirm_link_can_be_tried_again() {
    assert!(hearth::identity::init_gate(
        hearth::identity::KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: std::time::Duration::from_millis(20),
            retry_after: std::time::Duration::from_secs(1),
            ..hearth::identity::KdfGateConfig::default()
        }
    ));
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);
    let (uri, cookies, csrf, ticket) = confirm_page_context(&rig, &stub);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let (held, holding) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = runtime.spawn(hearth::identity::gate().run(move || {
        held.send(()).expect("test waits");
        released.recv().expect("test releases");
    }));
    holding.recv().expect("the only permit is taken");

    let submit = Request::builder()
        .method("POST")
        .header("cookie", cookies.clone())
        .header("content-type", "application/x-www-form-urlencoded")
        .uri(&uri)
        .body(Body::from(format!(
            "ticket={ticket}&password=irrelevant&_csrf={csrf}"
        )))
        .unwrap();
    let shed = send(&rig.app, submit);
    assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    let page = body_text(shed);
    assert!(page.contains(&format!("href=\"{uri}\"")), "{page}");

    release.send(()).expect("holder waits");
    runtime.block_on(holder).expect("join").expect("holder ran");
    let again = send(
        &rig.app,
        Request::builder()
            .header("cookie", cookies)
            .uri(&uri)
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(again.status(), StatusCode::OK);
    assert!(body_text(again).contains(&ticket));
}

fn audited(rig: &Rig, action: hearth::audit::AuditAction) -> Vec<hearth::audit::AuditEvent> {
    let query = AuditQuery {
        action: Some(action),
        limit: None,
        ..AuditQuery::for_realm(rig.realm_id.clone())
    };
    rig.audit.query(&query).expect("audit query")
}

fn one_refusal(rig: &Rig, case: &str, reason: &str) {
    let events = audited(rig, hearth::audit::AuditAction::LoginFailed);
    assert_eq!(events.len(), 1, "{case}: one event, got {events:?}");
    let details = events[0].metadata.as_ref().expect("details");
    assert_eq!(details["method"], "federation", "{case}");
    assert_eq!(details["reason"], reason, "{case}");
    assert!(details["ip"].is_string(), "{case}: no address in {details}");
}

#[test]
fn a_refused_return_from_a_provider_is_recorded_as_a_failed_sign_in() {
    let bound = fed_bind_cookie("s");
    let cases = [
        (
            "cancelled",
            "state=s&error=access_denied",
            bound.as_str(),
            "denied",
        ),
        (
            "wrong set-up",
            "state=s&error=unauthorized_client&error_description=no+such+app",
            bound.as_str(),
            "provider_refused",
        ),
        ("another browser", "state=s&code=c", "", "browser"),
        ("no code", "state=s", bound.as_str(), "parse"),
        (
            "unknown state",
            "state=s&code=c",
            bound.as_str(),
            "rejected",
        ),
    ];
    for (case, query, cookie, reason) in cases {
        let rig = build_rig(Arc::new(StubFederationTransport::new()));
        let uri = format!("/ui/realms/demo/federation/callback/upstream?{query}");
        get(&rig, &uri, cookie);
        one_refusal(&rig, case, reason);
    }
}

#[test]
fn the_record_of_a_refused_answer_names_the_reason() {
    let answered = |nonce: &str| {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        seed_state(&rig, "s", "nonce");
        stub_successful_oidc_callback(&stub, "c", nonce, "sub-1", "a@b.example", true);
        (rig, stub)
    };
    let callback = "/ui/realms/demo/federation/callback/upstream?state=s&code=c";

    let (rig, _) = answered("another");
    get(&rig, callback, &fed_bind_cookie("s"));
    one_refusal(&rig, "nonce", "nonce");

    let (rig, stub) = answered("nonce");
    let keys = r#"{"keys":[{"kty":"RSA","kid":"other","n":"AQAB","e":"AQAB"}]}"#;
    stub.stub("GET", "https://idp.example/jwks", 200, keys);
    get(&rig, callback, &fed_bind_cookie("s"));
    one_refusal(&rig, "key", "key");

    let (rig, stub) = answered("nonce");
    let secret_ended = r#"{"error":"invalid_client"}"#;
    stub.stub("POST", "https://idp.example/token", 401, secret_ended);
    get(&rig, callback, &fed_bind_cookie("s"));
    one_refusal(&rig, "secret", "provider_error");
}

#[test]
fn a_linked_user_is_refused_on_the_login_page_when_the_realm_or_the_account_is_off() {
    use hearth::audit::{Actor, AuditAction, AuditContext};
    use hearth::identity::{UpdateUserRequest, UserStatus};
    for (case, reason) in [("realm", "realm_suspended"), ("account", "session")] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let user = local_user(&rig, "alice@example.com");
        rig.identity
            .link_external_identity(
                &rig.realm_id,
                &user,
                &rig.idp_id,
                "https://idp.example",
                "sub-off",
            )
            .expect("link");
        if case == "realm" {
            let admin = AuditContext {
                actor: Actor::Anonymous,
                metadata: None,
            };
            rig.identity
                .set_realm_suspended(&rig.realm_id, true, &admin)
                .expect("suspend");
        } else {
            let off = UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            };
            rig.identity
                .update_user(&rig.realm_id, &user, &off)
                .expect("disable");
        }
        seed_state(&rig, "s", "nonce");
        let resp = answer(&rig, &stub, "s", "sub-off", "alice@example.com");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{case}");
        let way_back = if case == "account" {
            "&return_to=%2Fui%2Faccount"
        } else {
            ""
        };
        assert_eq!(location(&resp), format!("{BLOCKED}{way_back}"), "{case}");
        one_refusal(&rig, case, reason);
        assert!(
            audited(&rig, AuditAction::FederationLoginCompleted).is_empty(),
            "{case}: no completed sign-in"
        );
    }
}

#[test]
fn a_first_sign_in_that_gets_no_account_is_recorded_as_a_failed_sign_in() {
    for (case, reason) in [("registration", "link"), ("method", "rejected")] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        if case == "registration" {
            set_allow_new_users(&rig, false);
            set_registration_policy(&rig, Some(RegistrationPolicy::Disabled));
        } else {
            allow_methods(&rig, &["password"]);
        }
        sign_in_upstream(&rig, &stub, "sub-new", "new@example.com", true);
        assert_eq!(linked(&rig, "sub-new"), None, "{case}");
        one_refusal(&rig, case, reason);
    }
}

#[test]
fn a_waiting_link_is_refused_when_the_realm_is_suspended_meanwhile() {
    use hearth::audit::{Actor, AuditAction, AuditContext};
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    let (uri, cookie, csrf, ticket) = confirm_page_context(&rig, &stub);
    let admin = AuditContext {
        actor: Actor::Anonymous,
        metadata: None,
    };
    rig.identity
        .set_realm_suspended(&rig.realm_id, true, &admin)
        .expect("suspend");

    let form = format!("ticket={ticket}&password=a-first-long-password&_csrf={csrf}");
    let request = Request::builder()
        .method("POST")
        .header("cookie", cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .uri(&uri)
        .body(Body::from(form))
        .unwrap();
    let resp = send(&rig.app, request);

    assert_eq!(
        location(&resp),
        "/ui/realms/demo/login?error=federation_account_blocked"
    );
    one_refusal(&rig, "waiting link", "realm_suspended");
    let linked = rig
        .identity
        .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-scoped-1")
        .expect("link lookup");
    assert_eq!(linked, None, "no link in a suspended realm");
    let sessions = audited(&rig, AuditAction::SessionCreated);
    assert_eq!(sessions.len(), 0, "no session: {sessions:?}");
}

#[test]
fn a_flood_of_begun_provider_sign_ins_is_limited() {
    let rig = build_rig(Arc::new(StubFederationTransport::new()));
    for _ in 0..603 {
        let resp = get(&rig, "/ui/realms/demo/federation/begin?idp=upstream", "");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }
    let begun = audited(&rig, hearth::audit::AuditAction::FederationLoginStarted);
    assert_eq!(begun.len(), 600);
}

fn allow_methods(rig: &Rig, methods: &[&str]) {
    let config = RealmConfig {
        federation_link_mode: Some(LinkMode::Auto),
        allowed_auth_methods: Some(methods.iter().map(ToString::to_string).collect()),
        ..RealmConfig::default()
    };
    let request = UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    rig.identity
        .update_realm(&rig.realm_id, &request)
        .expect("update realm");
}

#[test]
fn a_realm_whose_methods_leave_out_federation_refuses_providers() {
    const REFUSED: &str = "/ui/realms/demo/login?error=federation_not_allowed";
    for (methods, allowed) in [
        (&["password", "federation"][..], true),
        (&["password"][..], false),
    ] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        let request = confirm_with_password(&rig, &stub);
        allow_methods(&rig, methods);

        let page = body_text(get(&rig, "/ui/realms/demo/login", ""));
        assert_eq!(page.contains("/federation/begin"), allowed, "{methods:?}");

        let begun = get(&rig, "/ui/realms/demo/federation/begin?idp=upstream", "");
        assert_eq!(location(&begun).starts_with(REFUSED), !allowed);

        seed_state(&rig, "methods", "nonce");
        let resp = answer(&rig, &stub, "methods", "methods-1", "new@example.com");
        assert_eq!(location(&resp).starts_with(REFUSED), !allowed);
        assert_eq!(linked(&rig, "methods-1").is_some(), allowed);
        let account = rig
            .identity
            .get_user_by_email(&rig.realm_id, "new@example.com")
            .expect("lookup");
        assert_eq!(account.is_some(), allowed, "no account is left behind");

        let user = rig
            .identity
            .get_user_by_email(&rig.realm_id, "scoped@example.com")
            .expect("lookup")
            .expect("user");
        send(&rig.app, request);
        let links = rig
            .identity
            .list_external_identities_for_user(&rig.realm_id, user.id())
            .expect("links");
        assert_eq!(!links.is_empty(), allowed, "an offered link");
    }
    let shown = body_text(get(
        &build_rig(Arc::new(StubFederationTransport::new())),
        REFUSED,
        "",
    ));
    assert!(shown.contains("does not allow"), "{shown}");
}

#[test]
fn a_provider_sign_in_records_the_connector_on_the_session() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    seed_state(&rig, "record", "nonce");
    answer(&rig, &stub, "record", "record-1", "record@example.com");
    let user = linked(&rig, "record-1").expect("an account");
    let page = hearth::core::PageRequest::new(0, 10);
    let sessions = rig
        .identity
        .list_sessions_by_user(&rig.realm_id, &user, &page)
        .expect("sessions");
    let provider = hearth::identity::ProviderSignIn::new(&rig.idp_id, None);
    assert_eq!(
        sessions.items[0].sign_in(),
        hearth::identity::SignInMethod::FederatedBy(provider)
    );
}

#[test]
fn an_account_that_was_active_once_keeps_its_first_identity() {
    use hearth::identity::{UpdateUserRequest, UserStatus};
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    set_link_mode(&rig, LinkMode::Auto);
    let user = local_user(&rig, "new@example.com");
    rig.identity
        .link_external_identity(
            &rig.realm_id,
            &user,
            &rig.idp_id,
            "https://idp.example",
            "one",
        )
        .expect("link");
    let waits = UpdateUserRequest {
        status: Some(UserStatus::PendingVerification),
        ..Default::default()
    };
    rig.identity
        .update_user(&rig.realm_id, &user, &waits)
        .expect("waits");

    let to = sign_in(&rig, &stub, "second", "two", "new@example.com");

    assert!(to.contains("error=fed_already_linked"), "{to}");
    assert_eq!(linked(&rig, "one"), Some(user));
    assert_eq!(linked(&rig, "two"), None);
}

#[test]
fn an_account_that_appears_during_the_sign_in_is_found() {
    for (mode, joined) in [(LinkMode::Auto, true), (LinkMode::Confirm, false)] {
        let stub = Arc::new(StubFederationTransport::new());
        let rig = build_rig(Arc::clone(&stub));
        set_link_mode(&rig, mode);
        let (engine, realm) = (Arc::clone(&rig.identity), rig.realm_id.clone());
        rig.storage.after_next_read("usr:email:", move || {
            engine
                .create_user(&realm, &new_person("new@example.com"))
                .expect("the directory creates the account");
        });

        let to = sign_in(&rig, &stub, "first", "new-1", "new@example.com");

        rig.storage.assert_hook_ran();
        assert_eq!(users(&rig), 1, "{mode:?}: no second account");
        assert_eq!(linked(&rig, "new-1").is_some(), joined, "{mode:?}");
        let expected = if joined { "/ui/account" } else { CONFIRM_LINK };
        assert_eq!(to, expected);
    }
}

#[test]
fn an_address_that_gets_no_account_is_told_so_without_a_link() {
    for deleted in [false, true] {
        let (rig, stub, outbox) = rig_with_outbox();
        set_allow_new_users(&rig, true);
        let user = add_local_user(&rig, "person@corp.example");
        if deleted {
            rig.identity
                .delete_user(&rig.realm_id, &user)
                .expect("delete user");
        }
        sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", false);
        let mails = outbox.mails();
        assert_eq!(mails.len(), 1);
        for body in [&mails[0].text_body, &mails[0].html_body] {
            assert!(!body.contains("verify-email"), "{body}");
            assert!(body.contains("made no account"), "{body}");
        }
    }
}

#[test]
fn whoever_disconnects_a_provider_is_signed_out_everywhere_and_told_so() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig(Arc::clone(&stub));
    add_second_realm(&rig);
    let user = local_user(&rig, "new@example.com");
    rig.identity
        .link_external_identity(
            &rig.realm_id,
            &user,
            &rig.idp_id,
            "https://idp.example",
            "one",
        )
        .expect("link");
    rig.identity
        .set_password(
            &rig.realm_id,
            &user,
            &CleartextPassword::from_string(STRANGERS_PASSWORD.to_string()),
        )
        .expect("password");
    seed_state(&rig, "first", "nonce");
    let through_provider = answer(&rig, &stub, "first", "one", "new@example.com");
    assert_eq!(linked(&rig, "one"), Some(user.clone()));
    let browser = through_provider
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().expect("text").split(';').next().expect("pair"))
        .collect::<Vec<_>>();
    let csrf = browser
        .iter()
        .find_map(|pair| pair.strip_prefix("hearth_ui_csrf="))
        .expect("csrf cookie");
    let elsewhere = rig
        .identity
        .create_session(&rig.realm_id, &user, &SessionContext::default())
        .expect("another browser");
    let page = |uri: &str| {
        let request = Request::builder()
            .uri(uri)
            .header("cookie", browser.join("; "))
            .body(Body::empty())
            .expect("request");
        body_text(send(&rig.app, request))
    };
    let before = page("/ui/account/linked-accounts");
    assert!(before.contains("signs you out on all devices"), "{before}");
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("_csrf", csrf)
        .append_pair("password", STRANGERS_PASSWORD)
        .finish();
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/ui/account/linked-accounts/{}/unlink",
            rig.idp_id.as_uuid()
        ))
        .header("cookie", browser.join("; "))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .expect("request");

    let resp = send(&rig.app, request);

    assert_eq!(linked(&rig, "one"), None);
    let session = rig.identity.get_session(&rig.realm_id, elsewhere.id());
    assert!(session.expect("get").is_none(), "the other browser");
    let sign_in = location(&resp);
    assert_eq!(sign_in, "/ui/realms/demo/login?notice=unlinked");
    let after = page(&sign_in);
    assert!(
        after.contains("You are signed out on all devices"),
        "{after}"
    );
}

const LINKED: &str = "An outside sign-in was added to your Hearth account.";

fn link_mails(outbox: &Outbox) -> Vec<String> {
    let mails = outbox.mails().into_iter();
    mails
        .filter(|mail| mail.text_body.contains(LINKED))
        .map(|mail| mail.to)
        .collect()
}

#[test]
fn an_account_that_is_linked_without_asking_gets_one_mail_at_its_own_address() {
    let (rig, stub, outbox) = rig_with_outbox();
    set_link_mode(&rig, LinkMode::Auto);
    let user = local_user(&rig, "person@corp.example");

    for _ in 0..2 {
        let resp = sign_in_upstream(&rig, &stub, "ext-1", "Person@Corp.Example", true);
        assert!(has_session(&resp), "{:?}", resp.headers());
        assert_eq!(linked(&rig, "ext-1"), Some(user.clone()));
        assert_eq!(link_mails(&outbox), ["person@corp.example"]);
    }
}

#[test]
fn a_link_confirmed_with_the_password_is_mailed() {
    let (rig, stub, outbox) = rig_with_outbox();
    let request = confirm_with_password(&rig, &stub);
    assert!(link_mails(&outbox).is_empty(), "nothing is linked yet");

    let resp = send(&rig.app, request);

    assert!(has_session(&resp), "{:?}", resp.headers());
    assert!(linked(&rig, "ext-scoped-1").is_some());
    assert_eq!(link_mails(&outbox), ["scoped@example.com"]);
}

#[test]
fn a_link_confirmed_through_the_mailed_link_is_mailed() {
    let person = person_without_a_password_signs_in_upstream();
    let mailed = person.open_mailed_link();
    assert!(link_mails(&person.outbox).is_empty(), "nothing is linked");

    person.submit(&mailed);

    assert_eq!(person.linked(), Some(person.user.clone()));
    assert_eq!(link_mails(&person.outbox), ["invited@corp.example"]);
}

#[test]
fn a_link_confirmed_by_a_signed_in_user_is_mailed() {
    let person = person_without_a_password_signs_in_upstream();

    person.submit(&session_cookie(&person.rig, &person.user));

    assert_eq!(person.linked(), Some(person.user.clone()));
    assert_eq!(link_mails(&person.outbox), ["invited@corp.example"]);
}

#[test]
fn an_account_that_the_sign_in_created_gets_no_mail_about_a_link() {
    for vouched in [true, false] {
        let (rig, stub, outbox) = rig_with_outbox();
        sign_in_upstream(&rig, &stub, "ext-new", "new@corp.example", vouched);
        assert!(linked(&rig, "ext-new").is_some(), "{vouched}");
        assert!(link_mails(&outbox).is_empty(), "{vouched}");
    }
}

#[test]
fn a_mail_that_fails_does_not_undo_the_link_and_is_audited() {
    struct Down;
    impl EmailSender for Down {
        fn send(&self, _: &EmailMessage) -> Result<(), EmailError> {
            Err(EmailError::Transport {
                reason: "the mail server is down".to_string(),
            })
        }
    }
    let mail = EmailService::new(
        Arc::new(Down),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_rig_with_mail(Arc::clone(&stub), Arc::new(mail.expect("email service")));
    set_link_mode(&rig, LinkMode::Auto);
    let user = local_user(&rig, "person@corp.example");

    let resp = sign_in_upstream(&rig, &stub, "ext-1", "person@corp.example", true);

    assert!(has_session(&resp), "{:?}", resp.headers());
    assert_eq!(linked(&rig, "ext-1"), Some(user));
    let failed = audited(&rig, hearth::audit::AuditAction::SignInNoticeFailed);
    assert_eq!(failed.len(), 1);
}
