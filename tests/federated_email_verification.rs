use hearth_test_support::common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hearth::core::{ClientId, Clock, IdpId, RealmId, SystemClock, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::federation::{
    compute_federation_state_mac, FederationSecret, IdpConfig, IdpKind, StateBag,
    StubFederationTransport,
};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::{
    AuthorizationRequest, ClientTrustLevel, CodeChallengeMethod, CreateRealmRequest,
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    RealmConfig, RegisterClientRequest, TokenExchangeRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [53u8; 32];

#[derive(Default)]
struct Outbox(Mutex<Vec<(String, String)>>);

struct CapturingMail(Arc<Outbox>);
impl EmailSender for CapturingMail {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        self.0
             .0
            .lock()
            .unwrap()
            .push((message.to.clone(), message.text_body.clone()));
        Ok(())
    }
}

struct FedRig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn hearth::audit::AuditEngine>,
    realm_id: RealmId,
    idp_id: IdpId,
    outbox: Arc<Outbox>,
}

fn build_fed_rig(stub: Arc<StubFederationTransport>) -> FedRig {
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
    let rbac = Arc::new(EmbeddedRbacEngine::new(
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
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        })
        .expect("register idp");
    let outbox = Arc::new(Outbox::default());
    let email = Arc::new(
        EmailService::new(
            Arc::new(CapturingMail(Arc::clone(&outbox))),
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
        Arc::clone(&email),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        rbac,
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(email),
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_federation_http(stub as Arc<dyn hearth::identity::federation::FederationHttpTransport>);
    FedRig {
        app: web::router(state),
        identity,
        audit,
        realm_id,
        idp_id,
        outbox,
    }
}

fn send(app: &axum::Router, req: Request<Body>) -> axum::http::Response<Body> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let resp = rt.block_on(async {
        let resp = app.clone().oneshot(req).await.expect("router response");
        tokio::task::spawn_blocking(|| ())
            .await
            .expect("blocking pool drained");
        resp
    });
    drop(rt);
    resp
}

fn body_text(resp: axum::http::Response<Body>) -> String {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let bytes = rt
        .block_on(to_bytes(resp.into_body(), 1 << 20))
        .expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

fn set_cookies(resp: &axum::http::Response<Body>) -> Vec<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect()
}

fn issues_a_session(resp: &axum::http::Response<Body>) -> bool {
    set_cookies(resp)
        .iter()
        .any(|c| c.starts_with("hearth_ui_session=") && !c.starts_with("hearth_ui_session=;"))
}

fn stub_upstream_login(
    rig: &FedRig,
    stub: &StubFederationTransport,
    state: &str,
    external_sub: &str,
    email: &str,
    email_verified: bool,
) {
    let nonce = format!("nonce-{state}");
    seed_state(rig, state, &nonce);
    stub_id_token(stub, &nonce, external_sub, email, email_verified);
}

fn seed_state(rig: &FedRig, state: &str, nonce: &str) {
    rig.identity
        .put_federation_state(&StateBag {
            state_token: state.to_string(),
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

fn stub_id_token(
    stub: &StubFederationTransport,
    nonce: &str,
    external_sub: &str,
    email: &str,
    email_verified: bool,
) {
    let kid = "test-key-1";
    let signing_key =
        RsaSigningKey::generate("fed-email", 1, SystemClock.now()).expect("generate rsa key");
    let jwk = signing_key.to_jwk().expect("jwk");
    let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
    let payload = serde_json::json!({
        "iss": "https://idp.example",
        "sub": external_sub,
        "aud": "demo-client",
        "exp": 4_102_444_800i64,
        "iat": 4_102_444_200i64,
        "nonce": nonce,
        "email": email,
        "email_verified": email_verified,
        "name": "Federated User",
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    );
    let signature = signing_key.sign(signing_input.as_bytes()).expect("sign");
    let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
    stub.stub(
        "POST",
        "https://idp.example/token",
        200,
        serde_json::json!({ "id_token": jwt }).to_string(),
    );
    stub.stub(
        "GET",
        "https://idp.example/jwks",
        200,
        serde_json::json!({ "keys": [{
            "kty": "RSA", "alg": "RS256", "kid": kid,
            "n": jwk.n.expect("n"), "e": jwk.e.expect("e"),
        }]})
        .to_string(),
    );
}

fn callback(rig: &FedRig, state: &str) -> axum::http::Response<Body> {
    let mac = compute_federation_state_mac(&COOKIE_SECRET, state);
    send(
        &rig.app,
        Request::builder()
            .header("cookie", format!("hearth_fed_bind={mac}"))
            .uri(format!(
                "/ui/realms/demo/federation/callback/upstream?state={state}&code=code-{state}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
}

fn linked_user(rig: &FedRig, sub: &str) -> hearth::identity::User {
    let user_id = rig
        .identity
        .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, sub)
        .expect("lookup link")
        .expect("the external identity is linked");
    rig.identity
        .get_user(&rig.realm_id, &user_id)
        .expect("get user")
        .expect("user exists")
}

fn verification_token_sent_to(rig: &FedRig, recipient: &str) -> Option<String> {
    let outbox = rig.outbox.0.lock().unwrap();
    outbox
        .iter()
        .rev()
        .find(|(to, _)| to == recipient)
        .and_then(|(_, body)| body.split("verify-email?token=").nth(1))
        .map(|rest| {
            rest.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect()
        })
}

#[test]
fn jit_with_an_unverified_upstream_email_waits_for_the_address_owner() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_fed_rig(Arc::clone(&stub));
    stub_upstream_login(
        &rig,
        &stub,
        "st-unverified",
        "ext-1",
        "victim@corp.example",
        false,
    );

    let resp = callback(&rig, "st-unverified");
    assert!(
        !issues_a_session(&resp),
        "no session on an address nobody proved (status {}, location {:?})",
        resp.status(),
        resp.headers().get("location")
    );
    let user = linked_user(&rig, "ext-1");
    assert_eq!(user.email(), "victim@corp.example");
    assert_eq!(
        user.status(),
        UserStatus::PendingVerification,
        "the account waits for its address to be verified"
    );
    assert!(!user.email_verified());
    assert!(
        verification_token_sent_to(&rig, "victim@corp.example").is_some(),
        "the address owner is sent the verification link"
    );
}

fn cookie_jar(resp: &axum::http::Response<Body>) -> Vec<String> {
    set_cookies(resp)
        .iter()
        .filter(|c| !c.contains("Max-Age=0"))
        .filter_map(|c| c.split(';').next())
        .filter(|pair| pair.split_once('=').is_some_and(|(_, v)| !v.is_empty()))
        .map(str::to_string)
        .collect()
}

fn verify_in_browser(rig: &FedRig, token: &str, jar: &[String]) -> axum::http::Response<Body> {
    let binding = web::link_token::link_binding(&CookieSecret::from_bytes(COOKIE_SECRET), token);
    let mut cookies = vec![format!("{}={token}", web::link_token::LINK_TOKEN_COOKIE)];
    cookies.extend(jar.iter().cloned());
    send(
        &rig.app,
        Request::builder()
            .method("POST")
            .uri("/ui/realms/demo/verify-email")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", cookies.join("; "))
            .body(Body::from(format!("link_binding={binding}&_csrf=")))
            .unwrap(),
    )
}

fn pending_jit_account(
    rig: &FedRig,
    stub: &StubFederationTransport,
    state: &str,
    external_sub: &str,
    email: &str,
) -> (hearth::identity::User, String, Vec<String>) {
    stub_upstream_login(rig, stub, state, external_sub, email, false);
    let resp = callback(rig, state);
    assert!(!issues_a_session(&resp), "control: the JIT login waits");
    let jar = cookie_jar(&resp);
    let user = linked_user(rig, external_sub);
    assert_eq!(user.status(), UserStatus::PendingVerification);
    let token = verification_token_sent_to(rig, email).expect("verification link mailed");
    (user, token, jar)
}

#[test]
fn verifying_in_the_browser_that_signed_in_keeps_the_federated_link() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_fed_rig(Arc::clone(&stub));
    let (user, token, jar) =
        pending_jit_account(&rig, &stub, "st-same", "ext-same", "same@corp.example");

    let resp = verify_in_browser(&rig, &token, &jar);
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp);
    assert!(
        html.contains("/ui/realms/demo/login?return_to=%2Fui%2Faccount"),
        "the way back to where the user was going: {html}"
    );

    let linked = linked_user(&rig, "ext-same");
    assert_eq!(linked.id(), user.id(), "the link survives verification");
    assert_eq!(linked.status(), UserStatus::Active);
    assert!(linked.email_verified());

    seed_state(&rig, "st-same-again", "nonce-st-same");
    let resp = callback(&rig, "st-same-again");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        issues_a_session(&resp),
        "a verified account signs in through its link (location {:?})",
        resp.headers().get("location")
    );
}

#[test]
fn verifying_in_another_browser_activates_the_account_without_the_federated_link() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_fed_rig(Arc::clone(&stub));
    let (user, token, _attacker_jar) =
        pending_jit_account(&rig, &stub, "st-other", "ext-other", "owner@corp.example");

    let resp = verify_in_browser(&rig, &token, &[]);
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_text(resp));

    let account = rig
        .identity
        .get_user(&rig.realm_id, user.id())
        .expect("get user")
        .expect("user");
    assert_eq!(
        account.status(),
        UserStatus::Active,
        "the owner's account is active"
    );
    assert!(account.email_verified());
    assert_eq!(
        rig.identity
            .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-other")
            .expect("lookup"),
        None,
        "the upstream identity that pre-created the account is no longer linked"
    );
    assert!(
        rig.identity
            .list_external_identities_for_user(&rig.realm_id, user.id())
            .expect("list")
            .is_empty(),
        "the account holds no federated link"
    );
    let unlinked = rig
        .audit
        .query(&hearth::audit::AuditQuery {
            realm_id: rig.realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(hearth::audit::AuditAction::FederationAccountUnlinked),
            limit: None,
            agent_id: None,
            tool: None,
        })
        .expect("audit query");
    assert!(
        unlinked
            .iter()
            .any(|e| e.resource_id == rig.idp_id.as_uuid().to_string()),
        "the removal is audited: {unlinked:?}"
    );

    seed_state(&rig, "st-other-again", "nonce-st-other");
    let _ = callback(&rig, "st-other-again");
    let reached = rig
        .identity
        .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-other")
        .expect("lookup");
    assert_ne!(
        reached.as_ref(),
        Some(user.id()),
        "a later federated login by that upstream identity does not reach the account"
    );
    assert!(
        rig.identity
            .list_external_identities_for_user(&rig.realm_id, user.id())
            .expect("list")
            .is_empty(),
        "the later login did not re-link the account"
    );
}

#[test]
fn the_link_is_also_removed_while_its_connector_is_switched_off() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_fed_rig(Arc::clone(&stub));
    let (_, token, _) = pending_jit_account(&rig, &stub, "st-off", "ext-off", "off@corp.example");
    let connector = rig
        .identity
        .get_idp(&rig.realm_id, &rig.idp_id)
        .expect("read the connector")
        .expect("the connector");
    rig.identity
        .disable_idp(&rig.realm_id, &rig.idp_id)
        .expect("switch the connector off");

    let resp = verify_in_browser(&rig, &token, &[]);
    assert_eq!(resp.status(), StatusCode::OK, "{}", body_text(resp));

    rig.identity
        .register_idp(&connector)
        .expect("switch the connector on");
    assert_eq!(
        rig.identity
            .find_user_by_external_identity(&rig.realm_id, &rig.idp_id, "ext-off")
            .expect("lookup"),
        None,
        "the link does not come back with the connector"
    );
}

#[test]
fn jit_with_a_verified_upstream_email_is_active_and_verified() {
    let stub = Arc::new(StubFederationTransport::new());
    let rig = build_fed_rig(Arc::clone(&stub));
    stub_upstream_login(
        &rig,
        &stub,
        "st-verified",
        "ext-2",
        "alice@corp.example",
        true,
    );

    let resp = callback(&rig, "st-verified");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{}", body_text(resp));
    let user = linked_user(&rig, "ext-2");
    assert_eq!(user.status(), UserStatus::Active);
    assert!(
        user.email_verified(),
        "the upstream vouched for the address"
    );
}

const REDIRECT_URI: &str = "https://rp.example.com/cb";
const VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

fn email_scope_token(h: &common::TestHarness, realm: &RealmId, user: &UserId) -> String {
    let client: ClientId = h
        .identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "rp".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec!["authorization_code".into()],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register")
        .client_id()
        .clone();
    let challenge = URL_SAFE_NO_PAD.encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes()).as_ref(),
    );
    let code = h
        .identity()
        .authorize(
            realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.clone(),
                redirect_uri: REDIRECT_URI.into(),
                scope: "openid email".into(),
                state: "s".into(),
                response_type: "code".into(),
                user_id: user.clone(),
                code_challenge: Some(challenge),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize")
        .code()
        .to_string();
    h.identity()
        .exchange_authorization_code(
            realm,
            &TokenExchangeRequest {
                client_id: client,
                code,
                redirect_uri: REDIRECT_URI.into(),
                code_verifier: Some(VERIFIER.into()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange")
        .access_token()
        .to_string()
}

fn userinfo_setup(h: &common::TestHarness) -> (RealmId, UserId) {
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("userinfo-ev-{}", uuid::Uuid::new_v4().simple()),
            config: Some(RealmConfig::default()),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("u-{}@userinfo.test", uuid::Uuid::new_v4().simple()),
                display_name: "Userinfo".into(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();
    (realm, user)
}

#[tokio::test]
async fn userinfo_reports_the_accounts_own_email_verification_state() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let (realm, user) = userinfo_setup(&h);

    let token = email_scope_token(&h, &realm, &user);
    let info = h.identity().userinfo(&realm, &token).expect("userinfo");
    assert!(
        info.email.is_some(),
        "control: the email scope releases the address"
    );
    assert_eq!(
        info.email_verified,
        Some(false),
        "an address nobody proved is not attested as verified"
    );

    let verify = h
        .identity()
        .issue_email_verification_token(&realm, &user)
        .expect("issue token");
    h.identity()
        .verify_email_token(&realm, &verify)
        .expect("verify");
    let token = email_scope_token(&h, &realm, &user);
    let info = h.identity().userinfo(&realm, &token).expect("userinfo");
    assert_eq!(info.email_verified, Some(true));
}

#[tokio::test]
async fn changing_the_address_clears_its_verification() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let (realm, user) = userinfo_setup(&h);
    let verify = h
        .identity()
        .issue_email_verification_token(&realm, &user)
        .expect("issue token");
    h.identity()
        .verify_email_token(&realm, &verify)
        .expect("verify");
    assert!(
        h.identity()
            .get_user(&realm, &user)
            .unwrap()
            .unwrap()
            .email_verified(),
        "control: the address is verified"
    );

    let updated = h
        .identity()
        .update_user(
            &realm,
            &user,
            &UpdateUserRequest {
                email: Some(format!(
                    "moved-{}@userinfo.test",
                    uuid::Uuid::new_v4().simple()
                )),
                ..Default::default()
            },
        )
        .expect("update");
    assert!(
        !updated.email_verified(),
        "the new address has not been proved"
    );
}
