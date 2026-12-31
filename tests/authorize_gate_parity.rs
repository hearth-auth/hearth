use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, Response, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OAuthClient, RealmConfig,
    RegisterClientRequest, RequiredAction, SessionContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine, StorageError,
};
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [73u8; 32];
const CSRF: &str = "authorize-gate-parity-csrf";
const USER_EMAIL: &str = "gate-user@parity.test";
const REDIRECT: &str = "https://app.example.com/cb";
const PKCE_VERIFIER: &str = "verifier-verifier-verifier-verifier-7";
const JAR_KID: &str = "gate-parity-jar-key";
const RESOURCE: &str = "https://api.example.com/v1";

fn password() -> String {
    ["gate", "parity", "pass", "phrase"].join("-")
}

fn pkce_challenge() -> String {
    data_encoding::BASE64URL_NOPAD.encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes()).as_ref(),
    )
}

fn now_secs() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()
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

fn web_state(
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    audit: Arc<dyn AuditEngine>,
    clock: Arc<dyn Clock>,
    data_dir: std::path::PathBuf,
) -> WebState {
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        null_email(),
        data_dir,
    ));
    WebState::new(
        identity,
        rbac,
        audit,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        Some(null_email()),
        clock,
    )
}

struct Rig {
    _harness: common::TestHarness,
    _data_dir: tempfile::TempDir,
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    user_id: UserId,
}

async fn rig() -> Rig {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity_arc();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: format!("gate-parity-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig::default()),
        })
        .expect("realm");
    identity
        .register_protected_resource(
            realm.id(),
            &hearth::identity::RegisterProtectedResourceRequest {
                resource_uri: RESOURCE.to_string(),
                display_name: "Gate parity API".to_string(),
                scopes: Vec::new(),
                required_claims: Vec::new(),
                introspection_client_id: None,
            },
        )
        .expect("register the protected resource");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: USER_EMAIL.to_string(),
                display_name: "Gate".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("user");
    identity
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string(password()),
        )
        .expect("password");
    identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");

    let data_dir = tempfile::tempdir().expect("tempdir");
    let state = web_state(
        Arc::clone(&identity),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
        data_dir.path().to_path_buf(),
    )
    .with_default_realm(Some(realm.name().to_string()));
    Rig {
        app: web::router(state),
        _harness: harness,
        _data_dir: data_dir,
        identity,
        realm_id: realm.id().clone(),
        user_id: user.id().clone(),
    }
}

fn register(rig: &Rig, require_consent: bool, jwks: Option<String>) -> OAuthClient {
    rig.identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "Gate parity app".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                require_consent,
                grant_types: vec!["authorization_code".to_string()],
                trust_level: if require_consent {
                    hearth::identity::ClientTrustLevel::ThirdParty
                } else {
                    hearth::identity::ClientTrustLevel::FirstParty
                },
                jwks,
                ..Default::default()
            },
        )
        .expect("register client")
}

fn grant_consent(rig: &Rig, client: &OAuthClient) {
    rig.identity
        .grant_consent(
            &rig.realm_id,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: rig.user_id.clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");
}

fn require_password_update(rig: &Rig) {
    rig.identity
        .update_user(
            &rig.realm_id,
            &rig.user_id,
            &UpdateUserRequest {
                add_required_actions: vec![RequiredAction::UpdatePassword],
                ..Default::default()
            },
        )
        .expect("require a password update");
}

fn require_email_verification(rig: &Rig) {
    rig.identity
        .update_user(
            &rig.realm_id,
            &rig.user_id,
            &UpdateUserRequest {
                add_required_actions: vec![RequiredAction::VerifyEmail],
                ..Default::default()
            },
        )
        .expect("require email verification");
}

fn session_cookie(rig: &Rig) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let session = rig
        .identity
        .create_session(
            &rig.realm_id,
            &rig.user_id,
            &SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("session");
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(session.id().as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={CSRF}",
        session.id().as_uuid(),
        rig.realm_id.as_uuid(),
        tag,
    )
}

async fn get(rig: &Rig, uri: &str, cookies: &str) -> Response<Body> {
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, cookies)
                .body(Body::empty())
                .expect("build GET"),
        )
        .await
        .expect("GET")
}

async fn post_form(rig: &Rig, uri: &str, cookies: &str, body: String) -> Response<Body> {
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookies)
                .body(Body::from(body))
                .expect("build POST"),
        )
        .await
        .expect("POST")
}

fn location(resp: &Response<Body>) -> String {
    let value = |name| resp.headers().get(name).and_then(|v| v.to_str().ok());
    value(header::LOCATION)
        .or_else(|| value(header::REFRESH).and_then(|v| v.split_once(";url=").map(|(_, u)| u)))
        .unwrap_or_default()
        .to_string()
}

fn cookie_pair(resp: &Response<Body>, name: &str) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")) && !v.contains("Max-Age=0"))
        .map(|v| v.split(';').next().unwrap_or("").to_string())
}

fn redirect_param(location: &str, name: &str, in_fragment: bool) -> Option<String> {
    let part = if in_fragment {
        location.split_once('#')?.1
    } else {
        location.split('#').next()?.split_once('?')?.1
    };
    form_urlencoded::parse(part.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn assert_consent_prompt(resp: &Response<Body>, what: &str) {
    assert_eq!(
        location(resp),
        "/ui/oauth/consent",
        "{what}: a client that requires consent must get the consent prompt, not a code \
         (status {})",
        resp.status()
    );
    assert!(
        cookie_pair(resp, "hearth_ui_oauth_ticket").is_some(),
        "{what}: the consent ticket cookie must be set"
    );
}

async fn approve_consent(
    rig: &Rig,
    cookies: &str,
    authorize_resp: &Response<Body>,
) -> Response<Body> {
    decide_consent(rig, cookies, authorize_resp, "approve").await
}

async fn decide_consent(
    rig: &Rig,
    cookies: &str,
    authorize_resp: &Response<Body>,
    decision: &str,
) -> Response<Body> {
    let ticket_pair =
        cookie_pair(authorize_resp, "hearth_ui_oauth_ticket").expect("consent ticket cookie");
    let ticket = ticket_pair
        .strip_prefix("hearth_ui_oauth_ticket=")
        .and_then(|v| v.split('.').next())
        .expect("ticket value")
        .to_string();
    post_form(
        rig,
        "/ui/oauth/consent",
        &format!("{cookies}; {ticket_pair}"),
        format!("ticket={ticket}&decision={decision}&scope=openid&_csrf={CSRF}"),
    )
    .await
}

fn client_assertion(
    rig: &Rig,
    client: &OAuthClient,
    pair: &aws_lc_rs::signature::Ed25519KeyPair,
) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let cid = client.client_id().as_uuid().to_string();
    let realm_name = rig
        .identity
        .get_realm(&rig.realm_id)
        .expect("get_realm")
        .expect("realm")
        .name()
        .to_string();
    let now = i64::try_from(now_secs()).expect("now");
    let h = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({ "alg": "EdDSA", "kid": JAR_KID })).expect("header"),
    );
    let c = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "iss": cid, "sub": cid,
            "aud": format!("https://hearth.local/realms/{realm_name}"),
            "exp": now + 60, "iat": now, "jti": uuid::Uuid::new_v4().to_string(),
        }))
        .expect("claims"),
    );
    let input = format!("{h}.{c}");
    format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()).as_ref())
    )
}

fn exchanged_audience(
    rig: &Rig,
    client: &OAuthClient,
    pair: Option<&aws_lc_rs::signature::Ed25519KeyPair>,
    code: String,
) -> Vec<String> {
    let tokens = rig
        .identity
        .exchange_authorization_code(
            &rig.realm_id,
            &hearth::identity::TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code,
                redirect_uri: REDIRECT.to_string(),
                code_verifier: Some(PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: pair
                    .map(|_| "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_string()),
                client_assertion: pair.map(|pair| client_assertion(rig, client, pair)),
                resource: None,
            },
        )
        .expect("exchange the code");
    let payload = tokens
        .access_token()
        .split('.')
        .nth(1)
        .expect("JWT payload");
    let claims: serde_json::Value = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .expect("base64url payload"),
    )
    .expect("claims json");
    match &claims["aud"] {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        other => panic!("unexpected aud {other}"),
    }
}

fn plain_uri(client: &OAuthClient, extra: &str) -> String {
    format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &response_type=code&scope=openid&state=plain-state&code_challenge={}\
         &code_challenge_method=S256{extra}",
        client.client_id().as_uuid(),
        pkce_challenge()
    )
}

fn jar_client(
    rig: &Rig,
    require_consent: bool,
) -> (OAuthClient, aws_lc_rs::signature::Ed25519KeyPair) {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
    let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    let jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"{JAR_KID}","x":"{x}"}}]}}"#
    );
    (register(rig, require_consent, Some(jwks)), pair)
}

fn jar_uri(
    rig: &Rig,
    client: &OAuthClient,
    pair: &aws_lc_rs::signature::Ed25519KeyPair,
    overrides: &serde_json::Value,
    outer: &str,
) -> String {
    format!(
        "/ui/oauth/authorize?client_id={}&request={}{outer}",
        client.client_id().as_uuid(),
        jar_jwt(rig, client, pair, overrides)
    )
}

fn jar_jwt(
    rig: &Rig,
    client: &OAuthClient,
    pair: &aws_lc_rs::signature::Ed25519KeyPair,
    overrides: &serde_json::Value,
) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let cid = client.client_id().as_uuid().to_string();
    let realm_name = rig
        .identity
        .get_realm(&rig.realm_id)
        .expect("get_realm")
        .expect("realm")
        .name()
        .to_string();
    let now = i64::try_from(now_secs()).expect("now");
    let header = serde_json::json!({ "alg": "EdDSA", "kid": JAR_KID });
    let mut claims = serde_json::json!({
        "iss": cid,
        "aud": format!("https://hearth.local/realms/{realm_name}"),
        "exp": now + 600,
        "iat": now,
        "jti": uuid::Uuid::new_v4().to_string(),
        "client_id": cid,
        "response_type": "code",
        "redirect_uri": REDIRECT,
        "scope": "openid",
        "state": "jar-state",
        "code_challenge": pkce_challenge(),
        "code_challenge_method": "S256",
    });
    if let (Some(claims), Some(overrides)) = (claims.as_object_mut(), overrides.as_object()) {
        for (k, v) in overrides {
            claims.insert(k.clone(), v.clone());
        }
    }
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let input = format!("{h}.{c}");
    let sig = URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()).as_ref());
    format!("{input}.{sig}")
}

fn par_request(client: &OAuthClient) -> hearth::identity::PushedAuthorizationRequest {
    hearth::identity::PushedAuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client.client_id().clone(),
        redirect_uri: REDIRECT.to_string(),
        scope: "openid".to_string(),
        state: "par-state".to_string(),
        resource: None,
        response_type: "code".to_string(),
        code_challenge: Some(pkce_challenge()),
        code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
        nonce: None,
        request: None,
        response_mode: None,
        prompt: None,
        max_age: None,
        id_token_hint: None,
        login_hint: None,
    }
}

fn push(rig: &Rig, request: &hearth::identity::PushedAuthorizationRequest) -> String {
    let pushed = rig
        .identity
        .push_authorization_request(&rig.realm_id, request)
        .expect("push");
    format!(
        "/ui/oauth/authorize?client_id={}&request_uri={}",
        request.client_id.as_uuid(),
        form_urlencoded::byte_serialize(pushed.request_uri.as_bytes()).collect::<String>()
    )
}

fn par_uri(
    rig: &Rig,
    client: &OAuthClient,
    response_mode: Option<&str>,
    resource: Option<&str>,
) -> String {
    let mut request = par_request(client);
    request.response_mode = response_mode.map(str::to_string);
    request.resource = resource.map(str::to_string);
    push(rig, &request)
}

async fn complete_email_verification(rig: &Rig, authorize_resp: &Response<Body>) -> Response<Body> {
    assert_eq!(location(authorize_resp), "/required-action/VERIFY_EMAIL");
    let ra = cookie_pair(authorize_resp, "hearth_ra_session").expect("RA cookie");
    let token = rig
        .identity
        .issue_email_verification_token(&rig.realm_id, &rig.user_id)
        .expect("issue a verification token");
    rig.identity
        .verify_email_token(&rig.realm_id, &token)
        .expect("verify the email address");
    get(rig, "/required-action/VERIFY_EMAIL", &ra).await
}

async fn complete_password_update(rig: &Rig, authorize_resp: &Response<Body>) -> Response<Body> {
    let ra = cookie_pair(authorize_resp, "hearth_ra_session").expect("RA cookie");
    let new_password = ["a", "fresh", "gate", "parity", "phrase", "3"].join("-");
    let ra_value = ra
        .strip_prefix("hearth_ra_session=")
        .expect("RA cookie pair");
    let form_token = hearth::protocol::web::required_action::ra_form_token_for(
        &CookieSecret::from_bytes(COOKIE_SECRET),
        ra_value,
    );
    post_form(
        rig,
        "/required-action/UPDATE_PASSWORD",
        &ra,
        format!(
            "current_password={}&new_password={new_password}&confirm_password={new_password}\
             &_csrf={form_token}",
            password()
        ),
    )
    .await
}

#[tokio::test]
async fn plain_authorize_for_a_consent_client_shows_the_consent_prompt() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let resp = get(&rig, &plain_uri(&client, ""), &session_cookie(&rig)).await;
    assert_consent_prompt(&resp, "plain");
}

#[tokio::test]
async fn jar_authorize_for_a_consent_client_shows_the_consent_prompt() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    let uri = jar_uri(&rig, &client, &pair, &serde_json::json!({}), "");
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_consent_prompt(&resp, "JAR");
}

#[tokio::test]
async fn jar_authorize_with_prompt_none_and_no_consent_returns_consent_required() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "none" }),
        "&prompt=consent",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(
        loc.starts_with(REDIRECT),
        "prompt=none must redirect back; got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("consent_required"),
        "got {loc}"
    );
    assert!(
        redirect_param(&loc, "code", false).is_none(),
        "no code; got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("jar-state")
    );
}

#[tokio::test]
async fn jar_request_object_prompt_none_is_honoured() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "none" }),
        "",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("consent_required"),
        "a prompt=none request object must never show UI; got {loc}"
    );
}

#[tokio::test]
async fn jar_authorize_with_prompt_consent_reprompts_despite_a_recorded_consent() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    grant_consent(&rig, &client);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "consent" }),
        "&prompt=none",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_consent_prompt(&resp, "JAR prompt=consent");
}

#[tokio::test]
async fn jar_authorize_with_a_recorded_consent_issues_the_code() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    grant_consent(&rig, &client);
    let uri = jar_uri(&rig, &client, &pair, &serde_json::json!({}), "");
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(redirect_param(&loc, "code", false).is_some(), "got {loc}");
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("jar-state")
    );
}

#[tokio::test]
async fn jar_consent_approval_keeps_the_jar_response_mode_and_resource() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "response_mode": "fragment", "resource": RESOURCE }),
        "",
    );
    let cookies = session_cookie(&rig);
    let resp = get(&rig, &uri, &cookies).await;
    assert_consent_prompt(&resp, "JAR with resource");
    let resp = approve_consent(&rig, &cookies, &resp).await;
    let loc = location(&resp);
    let code = redirect_param(&loc, "code", true)
        .unwrap_or_else(|| panic!("fragment response_mode must deliver #code=; got {loc}"));
    assert_eq!(
        redirect_param(&loc, "state", true).as_deref(),
        Some("jar-state")
    );
    let aud = exchanged_audience(&rig, &client, Some(&pair), code);
    assert!(aud.iter().any(|a| a == RESOURCE), "aud = {aud:?}");
}

#[tokio::test]
async fn parameters_beside_a_request_object_are_ignored() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    grant_consent(&rig, &client);
    let outer = "&prompt=consent&scope=openid%20email&response_mode=fragment&max_age=0\
                 &organization=nobody&resource=https%3A%2F%2Funknown.example%2F";
    let uri = jar_uri(&rig, &client, &pair, &serde_json::json!({}), outer);
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", false).is_some(),
        "the signed request alone issues a code in the query; got {loc}"
    );
}

#[tokio::test]
async fn a_parameter_missing_from_the_request_object_is_missing() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    for (name, value) in [
        ("redirect_uri", REDIRECT),
        ("response_type", "code"),
        ("state", "outer-state"),
        ("code_challenge", pkce_challenge().as_str()),
        ("code_challenge_method", "S256"),
    ] {
        let mut overrides = serde_json::Map::new();
        overrides.insert(name.to_string(), serde_json::Value::Null);
        let encoded: String = form_urlencoded::byte_serialize(value.as_bytes()).collect();
        let uri = jar_uri(
            &rig,
            &client,
            &pair,
            &overrides.into(),
            &format!("&{name}={encoded}"),
        );
        let resp = get(&rig, &uri, &session_cookie(&rig)).await;
        if name == "state" {
            let loc = location(&resp);
            assert!(redirect_param(&loc, "code", false).is_some(), "got {loc}");
            assert_eq!(redirect_param(&loc, "state", false), None, "got {loc}");
            continue;
        }
        if name == "response_type" {
            let loc = location(&resp);
            assert_eq!(
                redirect_param(&loc, "error", false).as_deref(),
                Some("invalid_request"),
                "got {loc}"
            );
            continue;
        }
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{name}");
    }
}

#[tokio::test]
async fn a_signed_max_age_makes_the_user_sign_in_again() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let resp = get(
        &rig,
        &jar_uri(
            &rig,
            &client,
            &pair,
            &serde_json::json!({ "max_age": 0, "prompt": "none" }),
            "",
        ),
        &session_cookie(&rig),
    )
    .await;
    let loc = location(&resp);
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("login_required"),
        "got {loc}"
    );
}

#[tokio::test]
async fn a_signed_prompt_login_returns_without_the_spent_request_object() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "login", "nonce": "jar-nonce" }),
        "",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    let back = redirect_param(&loc, "return_to", false)
        .unwrap_or_else(|| panic!("a sign-in page with a return address; got {loc}"));
    for (name, value) in [
        ("request", None),
        ("client_id", Some(client.client_id().as_uuid().to_string())),
        ("redirect_uri", Some(REDIRECT.to_string())),
        ("state", Some("jar-state".to_string())),
        ("nonce", Some("jar-nonce".to_string())),
        ("prompt", Some("login".to_string())),
        ("code_challenge", Some(pkce_challenge())),
    ] {
        assert_eq!(
            redirect_param(&back, name, false),
            value,
            "{name} in {back}"
        );
    }
}

#[tokio::test]
async fn request_and_request_uri_together_are_refused() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let uri = format!(
        "{}&request={}",
        push(&rig, &par_request(&client)),
        jar_jwt(&rig, &client, &pair, &serde_json::json!({}))
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn jar_request_object_response_mode_is_honoured() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "response_mode": "fragment" }),
        "",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", true).is_some(),
        "the JAR's response_mode=fragment must deliver #code=; got {loc}"
    );
}

#[tokio::test]
async fn par_authorize_for_a_consent_client_shows_the_consent_prompt() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let uri = par_uri(&rig, &client, None, None);
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_consent_prompt(&resp, "PAR");
}

#[tokio::test]
async fn par_stored_response_mode_is_honoured() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = par_uri(&rig, &client, Some("fragment"), None);
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", true).is_some(),
        "the pushed response_mode=fragment must deliver #code=; got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", true).as_deref(),
        Some("par-state")
    );
}

#[tokio::test]
async fn par_consent_approval_keeps_the_pushed_response_mode_and_resource() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let uri = par_uri(&rig, &client, Some("fragment"), Some(RESOURCE));
    let cookies = session_cookie(&rig);
    let resp = get(&rig, &uri, &cookies).await;
    assert_consent_prompt(&resp, "PAR with resource");
    let resp = approve_consent(&rig, &cookies, &resp).await;
    let loc = location(&resp);
    let code = redirect_param(&loc, "code", true)
        .unwrap_or_else(|| panic!("fragment response_mode must deliver #code=; got {loc}"));
    let aud = exchanged_audience(&rig, &client, None, code);
    assert!(aud.iter().any(|a| a == RESOURCE), "aud = {aud:?}");
}

#[tokio::test]
async fn par_authorize_with_prompt_none_and_no_consent_returns_consent_required() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let mut request = par_request(&client);
    request.prompt = Some("none".to_string());
    let resp = get(&rig, &push(&rig, &request), &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(
        loc.starts_with(REDIRECT),
        "a pushed prompt=none must redirect back, never show the consent page; got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("consent_required"),
        "got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("par-state")
    );
    assert!(redirect_param(&loc, "code", false).is_none(), "got {loc}");
}

#[tokio::test]
async fn par_authorize_with_prompt_consent_reprompts_despite_a_recorded_consent() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    grant_consent(&rig, &client);
    let mut request = par_request(&client);
    request.prompt = Some("consent".to_string());
    let resp = get(&rig, &push(&rig, &request), &session_cookie(&rig)).await;
    assert_consent_prompt(&resp, "PAR prompt=consent");
}

#[tokio::test]
async fn par_authorize_with_a_recorded_consent_issues_the_code() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    grant_consent(&rig, &client);
    let resp = get(
        &rig,
        &push(&rig, &par_request(&client)),
        &session_cookie(&rig),
    )
    .await;
    let loc = location(&resp);
    assert!(redirect_param(&loc, "code", false).is_some(), "got {loc}");
}

#[tokio::test]
async fn par_pushed_request_object_prompt_none_is_honoured() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    let mut request = par_request(&client);
    request.request = Some(jar_jwt(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "none" }),
    ));
    let resp = get(&rig, &push(&rig, &request), &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("consent_required"),
        "the pushed request object's prompt=none must never show UI; got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("jar-state")
    );
}

#[tokio::test]
async fn par_pushed_request_object_prompt_wins_over_the_outer_prompt() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    grant_consent(&rig, &client);
    let mut request = par_request(&client);
    request.prompt = Some("consent".to_string());
    request.request = Some(jar_jwt(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "none" }),
    ));
    let resp = get(&rig, &push(&rig, &request), &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", false).is_some(),
        "prompt=none (claim) over prompt=consent (outer) with a recorded consent issues \
         the code silently; got {loc} ({})",
        resp.status()
    );
}

#[tokio::test]
async fn par_authorize_ignores_a_prompt_on_the_authorize_query() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let uri = format!("{}&prompt=none", push(&rig, &par_request(&client)));
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_consent_prompt(&resp, "PAR with an outer prompt=none");
}

#[tokio::test]
async fn engine_authorize_honours_the_fragment_response_mode() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let resp = rig
        .identity
        .authorize(
            &rig.realm_id,
            &hearth::identity::AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: REDIRECT.to_string(),
                scope: "openid".to_string(),
                state: "engine-state".to_string(),
                resource: None,
                response_type: "code".to_string(),
                user_id: rig.user_id.clone(),
                code_challenge: Some(pkce_challenge()),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                amr_values: Vec::new(),
                response_mode: Some(hearth::identity::ResponseMode::Fragment),
                request: None,
            },
        )
        .expect("authorize");
    assert_eq!(
        resp.response_mode(),
        &hearth::identity::ResponseMode::Fragment
    );
}

fn assert_fragment_error(loc: &str, error: &str, state: &str) {
    assert!(loc.starts_with(REDIRECT), "got {loc}");
    assert_eq!(
        redirect_param(loc, "error", true).as_deref(),
        Some(error),
        "the error must travel in the fragment; got {loc}"
    );
    assert_eq!(redirect_param(loc, "state", true).as_deref(), Some(state));
    assert!(
        redirect_param(loc, "error", false).is_none(),
        "no error in the query string; got {loc}"
    );
}

#[tokio::test]
async fn plain_prompt_none_error_uses_the_fragment_response_mode() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let uri = plain_uri(&client, "&prompt=none&response_mode=fragment");
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_fragment_error(&location(&resp), "consent_required", "plain-state");
}

#[tokio::test]
async fn jar_prompt_none_error_uses_the_fragment_response_mode() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, true);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "none", "response_mode": "fragment" }),
        "",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_fragment_error(&location(&resp), "consent_required", "jar-state");
}

#[tokio::test]
async fn par_prompt_none_error_uses_the_fragment_response_mode() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let mut request = par_request(&client);
    request.prompt = Some("none".to_string());
    request.response_mode = Some("fragment".to_string());
    let resp = get(&rig, &push(&rig, &request), &session_cookie(&rig)).await;
    assert_fragment_error(&location(&resp), "consent_required", "par-state");
}

#[tokio::test]
async fn consent_denial_uses_the_fragment_response_mode() {
    let rig = rig().await;
    let client = register(&rig, true, None);
    let uri = par_uri(&rig, &client, Some("fragment"), None);
    let cookies = session_cookie(&rig);
    let resp = get(&rig, &uri, &cookies).await;
    assert_consent_prompt(&resp, "PAR fragment");
    let resp = decide_consent(&rig, &cookies, &resp, "deny").await;
    assert_fragment_error(&location(&resp), "access_denied", "par-state");
}

#[tokio::test]
async fn plain_request_error_uses_the_fragment_response_mode() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &response_type=code&scope=openid&state=plain-state&code_challenge={}\
         &code_challenge_method=plain&response_mode=fragment",
        client.client_id().as_uuid(),
        pkce_challenge()
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_fragment_error(&location(&resp), "invalid_request", "plain-state");
}

#[tokio::test]
async fn plain_confidential_request_without_pkce_is_refused_with_an_error_redirect() {
    let rig = rig().await;
    let client = rig
        .identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "Confidential gate parity app".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                client_secret: Some("confidential-gate-parity-secret".to_string()),
                grant_types: vec!["authorization_code".to_string()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");
    assert!(
        client.is_confidential(),
        "the test needs a confidential client"
    );
    let uri = format!(
        "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
         &response_type=code&scope=openid&state=no-pkce-state&nonce=n-1",
        client.client_id().as_uuid(),
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = location(&resp);
    assert!(
        loc.starts_with(REDIRECT),
        "expected the client redirect, got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("invalid_request"),
        "got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("no-pkce-state"),
        "got {loc}"
    );
    assert!(
        redirect_param(&loc, "code", false).is_none(),
        "no code; got {loc}"
    );
}

#[tokio::test]
async fn a_client_without_the_pkce_requirement_gets_a_code_without_pkce() {
    let rig = rig().await;
    let client = rig
        .identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "No-PKCE gate parity app".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                client_secret: Some("no-pkce-gate-parity-secret".to_string()),
                grant_types: vec!["authorization_code".to_string()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                require_pkce: false,
                ..Default::default()
            },
        )
        .expect("register client");
    let uri = |extra: &str| {
        format!(
            "/ui/oauth/authorize?client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb\
             &response_type=code&scope=openid&state=no-pkce-state&nonce={}{extra}",
            client.client_id().as_uuid(),
            uuid::Uuid::new_v4(),
        )
    };

    let resp = get(&rig, &uri(""), &session_cookie(&rig)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = location(&resp);
    assert!(
        loc.starts_with(REDIRECT),
        "expected the client redirect, got {loc}"
    );
    assert!(
        redirect_param(&loc, "code", false).is_some(),
        "a code without PKCE for this client; got {loc}"
    );
    assert!(redirect_param(&loc, "error", false).is_none(), "got {loc}");

    let resp = get(
        &rig,
        &uri("&code_challenge_method=S256"),
        &session_cookie(&rig),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = location(&resp);
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("invalid_request"),
        "a method without a challenge is refused; got {loc}"
    );
}

fn scoped_plain_uri(rig: &Rig, client: &OAuthClient, extra: &str) -> String {
    let realm = rig
        .identity
        .get_realm(&rig.realm_id)
        .expect("realm lookup")
        .expect("realm");
    plain_uri(client, extra).replacen(
        "/ui/oauth/authorize",
        &format!("/ui/realms/{}/oauth/authorize", realm.name()),
        1,
    )
}

#[tokio::test]
async fn plain_prompt_none_without_a_session_returns_login_required() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let resp = get(&rig, &scoped_plain_uri(&rig, &client, "&prompt=none"), "").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = location(&resp);
    assert!(
        loc.starts_with(REDIRECT),
        "expected the client redirect, got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("login_required"),
        "got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("plain-state"),
        "got {loc}"
    );
    assert!(
        redirect_param(&loc, "code", false).is_none(),
        "no code; got {loc}"
    );
}

#[tokio::test]
async fn request_without_a_session_redirects_only_where_it_may() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let unregistered = scoped_plain_uri(&rig, &client, "&prompt=none")
        .replace("app.example.com%2Fcb", "evil.example.net%2Fcb");
    let resp = get(&rig, &unregistered, "").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        resp.headers().get(header::LOCATION).is_none(),
        "no redirect to an unregistered URI"
    );

    let resp = get(&rig, &scoped_plain_uri(&rig, &client, ""), "").await;
    let loc = location(&resp);
    assert!(
        loc.contains("/login"),
        "an interactive request goes to the sign-in page; got {loc}"
    );
}

#[tokio::test]
async fn plain_unsupported_response_mode_is_refused() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    for mode in ["unknown_mode", "query.jwt", "fragment.jwt", "jwt"] {
        let uri = plain_uri(&client, &format!("&response_mode={mode}"));
        let resp = get(&rig, &uri, &session_cookie(&rig)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{mode}");
        let loc = location(&resp);
        assert_eq!(
            redirect_param(&loc, "error", false).as_deref(),
            Some("invalid_request"),
            "{mode}: got {loc}"
        );
        assert_eq!(
            redirect_param(&loc, "error_description", false).as_deref(),
            Some("unsupported_response_mode"),
            "{mode}: got {loc}"
        );
        assert!(
            redirect_param(&loc, "code", false).is_none()
                && redirect_param(&loc, "code", true).is_none(),
            "{mode}: no code; got {loc}"
        );
    }
}

#[tokio::test]
async fn plain_absent_response_mode_uses_the_query() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let resp = get(&rig, &plain_uri(&client, ""), &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert!(loc.starts_with(REDIRECT), "got {loc}");
    assert!(
        redirect_param(&loc, "code", false).is_some(),
        "the code must travel in the query; got {loc}"
    );
    assert!(
        redirect_param(&loc, "error", false).is_none(),
        "no error; got {loc}"
    );
}

#[tokio::test]
async fn required_action_resume_for_a_consent_client_shows_the_consent_prompt() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, true, None);
    let resp = get(&rig, &plain_uri(&client, ""), &session_cookie(&rig)).await;
    let resp = complete_password_update(&rig, &resp).await;
    assert_consent_prompt(&resp, "after a required action");
}

#[tokio::test]
async fn required_action_resume_keeps_prompt_consent() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, true, None);
    grant_consent(&rig, &client);
    let resp = get(
        &rig,
        &plain_uri(&client, "&prompt=consent"),
        &session_cookie(&rig),
    )
    .await;
    let resp = complete_password_update(&rig, &resp).await;
    assert_consent_prompt(&resp, "prompt=consent after a required action");
}

#[tokio::test]
async fn required_action_resume_on_a_par_request_keeps_the_response_mode() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, false, None);
    let uri = par_uri(&rig, &client, Some("fragment"), None);
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let resp = complete_password_update(&rig, &resp).await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", true).is_some(),
        "the pushed response_mode must survive the required action; got {loc} ({})",
        resp.status()
    );
}

#[tokio::test]
async fn required_action_resume_keeps_the_requested_response_mode() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, false, None);
    let resp = get(
        &rig,
        &plain_uri(&client, "&response_mode=fragment"),
        &session_cookie(&rig),
    )
    .await;
    let resp = complete_password_update(&rig, &resp).await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", true).is_some(),
        "response_mode=fragment must survive the required action; got {loc} ({})",
        resp.status()
    );
}

#[tokio::test]
async fn jar_through_a_required_action_and_consent_keeps_resource_and_response_mode() {
    let rig = rig().await;
    require_email_verification(&rig);
    let (client, pair) = jar_client(&rig, true);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "response_mode": "fragment", "resource": RESOURCE }),
        "",
    );
    let cookies = session_cookie(&rig);
    let resp = get(&rig, &uri, &cookies).await;
    let resp = complete_email_verification(&rig, &resp).await;
    assert_consent_prompt(&resp, "JAR after a required action");
    let resp = approve_consent(&rig, &cookies, &resp).await;
    let loc = location(&resp);
    let code = redirect_param(&loc, "code", true)
        .unwrap_or_else(|| panic!("fragment response_mode must deliver #code=; got {loc}"));
    let aud = exchanged_audience(&rig, &client, Some(&pair), code);
    assert!(aud.iter().any(|a| a == RESOURCE), "aud = {aud:?}");
}

#[tokio::test]
async fn a_password_change_then_consent_delivers_the_code() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, true, None);
    let resp = get(&rig, &plain_uri(&client, ""), &session_cookie(&rig)).await;
    let resp = complete_password_update(&rig, &resp).await;
    assert_consent_prompt(&resp, "after a password change");

    let session = cookie_pair(&resp, "hearth_ui_session").expect(
        "the resumed flow must set a new session cookie: the password change revoked the old one",
    );
    let csrf_pair =
        cookie_pair(&resp, "hearth_ui_csrf").unwrap_or_else(|| format!("hearth_ui_csrf={CSRF}"));
    let csrf = csrf_pair
        .strip_prefix("hearth_ui_csrf=")
        .expect("CSRF cookie pair")
        .to_string();
    let ticket_pair = cookie_pair(&resp, "hearth_ui_oauth_ticket").expect("consent ticket cookie");
    let ticket = ticket_pair
        .strip_prefix("hearth_ui_oauth_ticket=")
        .and_then(|v| v.split('.').next())
        .expect("ticket value")
        .to_string();
    let resp = post_form(
        &rig,
        "/ui/oauth/consent",
        &format!("{session}; {csrf_pair}; {ticket_pair}"),
        format!("ticket={ticket}&decision=approve&scope=openid&_csrf={csrf}"),
    )
    .await;
    let loc = location(&resp);
    assert!(
        redirect_param(&loc, "code", false).is_some(),
        "the approval after a password change must deliver a code; got {loc} ({})",
        resp.status()
    );
}

fn assert_silent_refusal(resp: &Response<Body>, error: &str, state: &str, what: &str) {
    let loc = location(resp);
    assert!(
        loc.starts_with(REDIRECT),
        "{what}: prompt=none must redirect back to the client, never to an interstitial; \
         got {loc} ({})",
        resp.status()
    );
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some(error),
        "{what}: got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some(state),
        "{what}: got {loc}"
    );
    assert!(
        redirect_param(&loc, "code", false).is_none(),
        "{what}: no code; got {loc}"
    );
    assert!(
        cookie_pair(resp, "hearth_ra_session").is_none(),
        "{what}: no required-action session may be started"
    );
}

#[tokio::test]
async fn plain_prompt_none_with_a_pending_required_action_is_interaction_required() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, false, None);
    let resp = get(
        &rig,
        &plain_uri(&client, "&prompt=none"),
        &session_cookie(&rig),
    )
    .await;
    assert_silent_refusal(&resp, "interaction_required", "plain-state", "plain");
}

#[tokio::test]
async fn jar_prompt_none_with_a_pending_required_action_is_interaction_required() {
    let rig = rig().await;
    require_password_update(&rig);
    let (client, pair) = jar_client(&rig, false);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "prompt": "none" }),
        "",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_silent_refusal(&resp, "interaction_required", "jar-state", "JAR");
}

#[tokio::test]
async fn par_prompt_none_with_a_pending_required_action_is_interaction_required() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, false, None);
    let mut request = par_request(&client);
    request.prompt = Some("none".to_string());
    let resp = get(&rig, &push(&rig, &request), &session_cookie(&rig)).await;
    assert_silent_refusal(&resp, "interaction_required", "par-state", "PAR");
}

#[tokio::test]
async fn prompt_none_interstitial_refusal_uses_the_fragment_response_mode() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, false, None);
    let resp = get(
        &rig,
        &plain_uri(&client, "&prompt=none&response_mode=fragment"),
        &session_cookie(&rig),
    )
    .await;
    assert_fragment_error(&location(&resp), "interaction_required", "plain-state");
}

#[tokio::test]
async fn interactive_request_with_a_pending_required_action_is_still_sent_to_the_action() {
    let rig = rig().await;
    require_password_update(&rig);
    let client = register(&rig, false, None);
    let resp = get(&rig, &plain_uri(&client, ""), &session_cookie(&rig)).await;
    assert_eq!(location(&resp), "/required-action/UPDATE_PASSWORD");
    assert!(
        cookie_pair(&resp, "hearth_ra_session").is_some(),
        "an interactive request must start a required-action session"
    );
}

const USER_ID_PREFIX: &[u8] = b"usr:id:";
const OAUTH_CLIENT_PREFIX: &[u8] = b"oauth:client:";
const REALM_ID_PREFIX: &[u8] = b"realm:id:";

struct UserReadFault {
    inner: Arc<EmbeddedStorageEngine>,
    armed: Arc<AtomicBool>,
    arm_on_client_read: Arc<AtomicBool>,
    realm_armed: Arc<AtomicBool>,
    one_shot: Arc<Mutex<Option<Vec<u8>>>>,
    client_seen: AtomicBool,
    one_shot_live: Arc<AtomicBool>,
    one_shot_fired: Arc<AtomicBool>,
    disk_full: Arc<AtomicBool>,
}

impl UserReadFault {
    fn one_shot_fault(&self, key: &[u8]) -> bool {
        let target = self.one_shot.lock().unwrap().clone();
        let Some(target) = target else {
            return false;
        };
        if self.one_shot_fired.load(Ordering::SeqCst) {
            return false;
        }
        if self.one_shot_live.load(Ordering::SeqCst) && key.starts_with(&target) {
            self.one_shot_fired.store(true, Ordering::SeqCst);
            return true;
        }
        if key.starts_with(OAUTH_CLIENT_PREFIX) {
            self.client_seen.store(true, Ordering::SeqCst);
        } else if key.starts_with(USER_ID_PREFIX) && self.client_seen.load(Ordering::SeqCst) {
            self.one_shot_live.store(true, Ordering::SeqCst);
        }
        false
    }
}

impl StorageEngine for UserReadFault {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        if self.one_shot_fault(key) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected one-shot read fault",
            )));
        }
        if key.starts_with(OAUTH_CLIENT_PREFIX) && self.arm_on_client_read.load(Ordering::SeqCst) {
            self.armed.store(true, Ordering::SeqCst);
        }
        if self.armed.load(Ordering::SeqCst) && key.starts_with(USER_ID_PREFIX) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected user-record read fault",
            )));
        }
        if self.realm_armed.load(Ordering::SeqCst) && key.starts_with(REALM_ID_PREFIX) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected realm-record read fault",
            )));
        }
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        if self.disk_full.load(Ordering::SeqCst) {
            return Err(StorageError::DiskFull);
        }
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        if self.one_shot_fault(start) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected one-shot scan fault",
            )));
        }
        self.inner.scan(realm_id, start, end)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct FaultRig {
    _temp: tempfile::TempDir,
    state: Arc<WebState>,
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    realm_id: RealmId,
    user_id: UserId,
    armed: Arc<AtomicBool>,
    arm_on_client_read: Arc<AtomicBool>,
    realm_armed: Arc<AtomicBool>,
    rbac: Arc<dyn RbacEngine>,
    one_shot: Arc<Mutex<Option<Vec<u8>>>>,
    one_shot_live: Arc<AtomicBool>,
    one_shot_fired: Arc<AtomicBool>,
    disk_full: Arc<AtomicBool>,
}

fn fault_rig() -> FaultRig {
    fault_rig_with(None, vec![RequiredAction::UpdatePassword])
}

fn fault_rig_with(config: Option<RealmConfig>, pending: Vec<RequiredAction>) -> FaultRig {
    let temp = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().join("data")))
            .expect("open storage"),
    );
    let armed = Arc::new(AtomicBool::new(false));
    let arm_on_client_read = Arc::new(AtomicBool::new(false));
    let realm_armed = Arc::new(AtomicBool::new(false));
    let one_shot = Arc::new(Mutex::new(None));
    let one_shot_live = Arc::new(AtomicBool::new(false));
    let one_shot_fired = Arc::new(AtomicBool::new(false));
    let disk_full = Arc::new(AtomicBool::new(false));
    let storage: Arc<dyn StorageEngine> = Arc::new(UserReadFault {
        inner,
        armed: Arc::clone(&armed),
        arm_on_client_read: Arc::clone(&arm_on_client_read),
        realm_armed: Arc::clone(&realm_armed),
        one_shot: Arc::clone(&one_shot),
        client_seen: AtomicBool::new(false),
        one_shot_live: Arc::clone(&one_shot_live),
        one_shot_fired: Arc::clone(&one_shot_fired),
        disk_full: Arc::clone(&disk_full),
    });
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let identity: Arc<dyn IdentityEngine> = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&storage),
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac),
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    );
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: format!("gate-fault-{}", uuid::Uuid::new_v4()),
            config,
        })
        .expect("realm");
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: USER_EMAIL.to_string(),
                display_name: "Fault".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("user");
    identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                add_required_actions: pending,
                ..Default::default()
            },
        )
        .expect("activate with the pending actions");
    let state = web_state(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        audit,
        Arc::clone(&clock),
        temp.path().join("onboarding"),
    )
    .with_default_realm(Some(realm.name().to_string()));
    FaultRig {
        app: web::router(state.clone()),
        state: Arc::new(state),
        _temp: temp,
        identity,
        realm_id: realm.id().clone(),
        user_id: user.id().clone(),
        armed,
        arm_on_client_read,
        realm_armed,
        rbac,
        one_shot,
        one_shot_live,
        one_shot_fired,
        disk_full,
    }
}

fn fault_session_cookie(rig: &FaultRig) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let session = rig
        .identity
        .create_session(
            &rig.realm_id,
            &rig.user_id,
            &SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("session");
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(session.id().as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{tag}; hearth_ui_csrf={CSRF}",
        session.id().as_uuid(),
        rig.realm_id.as_uuid(),
    )
}

async fn fault_get(rig: &FaultRig, uri: &str, cookies: &str) -> Response<Body> {
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, cookies)
                .body(Body::empty())
                .expect("build GET"),
        )
        .await
        .expect("GET")
}

fn fault_client(rig: &FaultRig, mfa_required: bool) -> OAuthClient {
    rig.identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "Fault MFA app".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                require_consent: false,
                grant_types: vec!["authorization_code".to_string()],
                mfa_required: mfa_required.then_some(true),
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("client")
}

const RBAC_USER_ASSIGNMENT_PREFIX: &[u8] = b"rba:assign:user:";

fn role_mfa_rig() -> FaultRig {
    let rig = fault_rig_with(
        Some(RealmConfig {
            mfa_required_roles: Some(vec!["gate-admin".to_string()]),
            ..RealmConfig::default()
        }),
        Vec::new(),
    );
    let role = rig
        .rbac
        .create_role(
            &rig.realm_id,
            &hearth::rbac::CreateRoleRequest {
                name: "gate-admin".to_string(),
                description: None,
                permissions: vec![hearth::rbac::Permission::new("docs.read").expect("perm")],
                parent_roles: vec![],
                scope_kind: hearth::rbac::RoleScopeKind::Realm,
            },
        )
        .expect("role");
    rig.rbac
        .assign_role(
            &rig.realm_id,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(rig.user_id.clone()),
                role_id: role.id.clone(),
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    rig
}

#[tokio::test]
async fn client_mfa_requirement_routes_to_enrolment() {
    let rig = fault_rig_with(None, Vec::new());
    let client = fault_client(&rig, true);
    let resp = fault_get(&rig, &plain_uri(&client, ""), &fault_session_cookie(&rig)).await;
    assert_eq!(
        location(&resp),
        "/required-action/enroll-mfa",
        "status {}",
        resp.status()
    );
}

#[tokio::test]
async fn authorize_fails_closed_when_the_client_mfa_lookup_errors() {
    let rig = fault_rig_with(None, Vec::new());
    let client = fault_client(&rig, true);
    let cookies = fault_session_cookie(&rig);
    {
        *rig.one_shot.lock().unwrap() = Some(OAUTH_CLIENT_PREFIX.to_vec());
    }
    let resp = fault_get(&rig, &plain_uri(&client, ""), &cookies).await;
    assert!(
        rig.one_shot_fired.load(Ordering::SeqCst),
        "rig sanity: the one-shot client-read fault must have fired"
    );
    let loc = location(&resp);
    assert!(
        !loc.starts_with(REDIRECT),
        "a client lookup error must not skip the client's MFA requirement; got {loc}"
    );
    assert_eq!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "got {loc}"
    );
}

#[tokio::test]
async fn authorize_asks_to_try_again_when_the_disk_is_full() {
    let rig = fault_rig_with(None, Vec::new());
    let client = fault_client(&rig, false);
    let cookies = fault_session_cookie(&rig);
    rig.disk_full.store(true, Ordering::SeqCst);
    for (step, extra) in [("the code", ""), ("the consent page", "&prompt=consent")] {
        let resp = fault_get(&rig, &plain_uri(&client, extra), &cookies).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{step}");
    }

    rig.disk_full.store(false, Ordering::SeqCst);
    let resp = fault_get(&rig, &plain_uri(&client, ""), &cookies).await;
    assert!(location(&resp).starts_with(REDIRECT));
}

#[tokio::test]
async fn role_mfa_requirement_routes_to_enrolment() {
    let rig = role_mfa_rig();
    let client = fault_client(&rig, false);
    let resp = fault_get(&rig, &plain_uri(&client, ""), &fault_session_cookie(&rig)).await;
    assert_eq!(
        location(&resp),
        "/required-action/enroll-mfa",
        "status {}",
        resp.status()
    );
}

#[tokio::test]
async fn authorize_fails_closed_when_the_role_mfa_lookup_errors() {
    let rig = role_mfa_rig();
    let client = fault_client(&rig, false);
    let cookies = fault_session_cookie(&rig);
    {
        *rig.one_shot.lock().unwrap() = Some(RBAC_USER_ASSIGNMENT_PREFIX.to_vec());
    }
    rig.one_shot_live.store(true, Ordering::SeqCst);
    let resp = fault_get(&rig, &plain_uri(&client, ""), &cookies).await;
    assert!(
        rig.one_shot_fired.load(Ordering::SeqCst),
        "rig sanity: the one-shot RBAC-read fault must have fired"
    );
    let loc = location(&resp);
    assert!(
        !loc.starts_with(REDIRECT),
        "an RBAC lookup error must not skip the role's MFA requirement; got {loc}"
    );
    assert_eq!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "got {loc}"
    );
}

#[tokio::test]
async fn authorize_fails_closed_when_the_required_action_lookup_errors() {
    let rig = fault_rig();
    let client = rig
        .identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "Fault app".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                require_consent: false,
                grant_types: vec!["authorization_code".to_string()],
                ..Default::default()
            },
        )
        .expect("client");
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let session = rig
        .identity
        .create_session(
            &rig.realm_id,
            &rig.user_id,
            &SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("session");
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(session.id().as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    let cookies = format!(
        "hearth_ui_session={}.{}.{tag}; hearth_ui_csrf={CSRF}",
        session.id().as_uuid(),
        rig.realm_id.as_uuid(),
    );

    rig.arm_on_client_read.store(true, Ordering::SeqCst);
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(plain_uri(&client, ""))
                .header(header::COOKIE, cookies)
                .body(Body::empty())
                .expect("build authorize"),
        )
        .await
        .expect("authorize");
    assert!(
        rig.armed.load(Ordering::SeqCst),
        "rig sanity: the fault must have been armed by the client read"
    );
    let loc = location(&resp);
    assert!(
        !loc.starts_with(REDIRECT),
        "a user-lookup error must not issue a code past a pending action; got {loc}"
    );
    assert_eq!(
        resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "got {loc}"
    );
}

#[tokio::test]
async fn browser_required_action_check_fails_closed_on_a_lookup_error() {
    let rig = fault_rig();
    rig.armed.store(true, Ordering::SeqCst);
    let resp = web::required_action::required_action_check_browser(
        &rig.state,
        &rig.realm_id,
        &rig.user_id,
        None,
        &hearth::identity::SessionContext::default(),
        uuid::Uuid::nil(),
        web::auth::FirstFactor::Password,
        &axum::http::HeaderMap::new(),
        Timestamp::from_micros(0),
    )
    .await;
    let resp = resp.expect("a lookup error must be refused, not read as \"no actions\"");
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn browser_required_action_check_fails_closed_on_a_realm_lookup_error() {
    let rig = fault_rig();
    rig.identity
        .update_user(
            &rig.realm_id,
            &rig.user_id,
            &UpdateUserRequest {
                remove_required_actions: vec![RequiredAction::UpdatePassword],
                ..Default::default()
            },
        )
        .expect("clear the stored actions");
    rig.realm_armed.store(true, Ordering::SeqCst);
    let resp = web::required_action::required_action_check_browser(
        &rig.state,
        &rig.realm_id,
        &rig.user_id,
        None,
        &hearth::identity::SessionContext::default(),
        uuid::Uuid::nil(),
        web::auth::FirstFactor::Password,
        &axum::http::HeaderMap::new(),
        Timestamp::from_micros(0),
    )
    .await;
    let resp =
        resp.expect("a realm lookup error must be refused, not read as \"nothing required\"");
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn browser_required_action_check_routes_a_pending_action() {
    let rig = fault_rig();
    let resp = web::required_action::required_action_check_browser(
        &rig.state,
        &rig.realm_id,
        &rig.user_id,
        None,
        &hearth::identity::SessionContext::default(),
        uuid::Uuid::nil(),
        web::auth::FirstFactor::Password,
        &axum::http::HeaderMap::new(),
        Timestamp::from_micros(0),
    )
    .await
    .expect("a pending action intercepts");
    assert_eq!(
        location_of(&resp),
        "/required-action/UPDATE_PASSWORD",
        "status {}",
        resp.status()
    );
}

fn open_sessions(rig: &FaultRig) -> usize {
    rig.identity
        .list_sessions_by_user(
            &rig.realm_id,
            &rig.user_id,
            &hearth::core::PageRequest::default(),
        )
        .expect("sessions")
        .items
        .iter()
        .filter(|session| {
            rig.identity
                .get_session(&rig.realm_id, session.id())
                .expect("session")
                .is_some()
        })
        .count()
}

#[tokio::test]
async fn a_sign_in_whose_access_ended_starts_and_finishes_no_required_action() {
    let rig = fault_rig();
    let proved_under = rig
        .identity
        .access_generation(&rig.realm_id, &rig.user_id)
        .expect("access generation");
    let client = SessionContext::default();
    let session = rig
        .identity
        .create_session(&rig.realm_id, &rig.user_id, &client)
        .expect("session");
    let generation_of = |session_id| {
        web::required_action::generation_of_open_session(
            &rig.state,
            &rig.realm_id,
            &rig.user_id,
            Some(session_id),
        )
    };
    assert_eq!(
        generation_of(session.id())
            .await
            .expect("the session is open"),
        proved_under
    );
    rig.identity
        .revoke_all_user_sessions(&rig.realm_id, &rig.user_id, None)
        .expect("end all sessions");

    let after_the_session = generation_of(session.id())
        .await
        .expect_err("the session has ended");
    let started = web::required_action::required_action_check_browser(
        &rig.state,
        &rig.realm_id,
        &rig.user_id,
        None,
        &client,
        proved_under,
        web::auth::FirstFactor::Password,
        &axum::http::HeaderMap::new(),
        Timestamp::from_micros(0),
    )
    .await
    .expect("a pending action intercepts");
    let user = rig.user_id.as_uuid().to_string();
    let finished = web::required_action::resume_browser_flow(
        &rig.state,
        &rig.realm_id,
        &user,
        None,
        hearth::identity::MfaProof::Proved,
        hearth::identity::SignInMethod::Password,
        proved_under,
        &client,
        false,
    )
    .await;
    let finished_for_an_app = web::required_action::resume_oidc_flow(
        &rig.state,
        &rig.realm_id,
        &user,
        hearth::identity::ra_token::OidcParams {
            old_factor_proved: false,
            proof_added: false,
            dpop_jkt: None,
            session_id: None,
            client_id: uuid::Uuid::new_v4().to_string(),
            redirect_uri: "https://app.example.com/cb".to_string(),
            scope: "openid".to_string(),
            code_challenge: String::new(),
            code_challenge_method: String::new(),
            nonce: None,
            state: None,
            response_type: "code".to_string(),
            response_mode: None,
            prompt: String::new(),
            mfa_proof: hearth::identity::MfaProof::Proved,
            sign_in: hearth::identity::SignInMethod::Password,
            browser_session_revoked: true,
            resource: None,
            organization: None,
        },
        proved_under,
        &client,
        false,
    )
    .await;

    let realm = rig.identity.get_realm(&rig.realm_id).expect("lookup");
    let its_login = format!("/ui/realms/{}/login", realm.expect("realm").name());
    for (step, response, login) in [
        ("session", after_the_session, &its_login),
        ("start", started, &its_login),
        ("browser", finished, &its_login),
        ("app", finished_for_an_app, &its_login),
    ] {
        assert_eq!(&location_of(&response), login, "{step}");
    }
    assert_eq!(open_sessions(&rig), 0);
}

#[tokio::test]
async fn browser_required_action_check_treats_a_missing_user_as_nothing_pending() {
    let rig = fault_rig();
    let resp = web::required_action::required_action_check_browser(
        &rig.state,
        &rig.realm_id,
        &UserId::new(uuid::Uuid::new_v4()),
        None,
        &hearth::identity::SessionContext::default(),
        uuid::Uuid::nil(),
        web::auth::FirstFactor::Password,
        &axum::http::HeaderMap::new(),
        Timestamp::from_micros(0),
    )
    .await;
    assert!(
        resp.is_none(),
        "a missing user has no stored actions; got status {:?}",
        resp.map(|r| r.status())
    );
}

fn location_of(resp: &axum::response::Response) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

const UNDECLARED: &str = "https%3A%2F%2Fundeclared.example.com%2Fv1";

#[tokio::test]
async fn plain_authorize_refuses_an_unregistered_resource() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = plain_uri(&client, &format!("&resource={UNDECLARED}"));
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    assert_eq!(
        (
            redirect_param(&loc, "error", false).as_deref(),
            redirect_param(&loc, "code", false),
        ),
        (Some("invalid_target"), None),
        "an undeclared resource must answer invalid_target; got {} {loc}",
        resp.status()
    );
}

#[tokio::test]
async fn plain_authorize_carries_a_registered_resource_in_canonical_form() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = plain_uri(
        &client,
        "&resource=HTTPS%3A%2F%2FAPI.Example.com%3A443%2Fv1%2F",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    let loc = location(&resp);
    let code = redirect_param(&loc, "code", false)
        .unwrap_or_else(|| panic!("a registered resource gets a code; got {loc}"));
    let aud = exchanged_audience(&rig, &client, None, code);
    assert!(aud.iter().any(|a| a == RESOURCE), "aud = {aud:?}");
}

#[tokio::test]
async fn jar_authorize_refuses_an_unregistered_resource() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let uri = jar_uri(
        &rig,
        &client,
        &pair,
        &serde_json::json!({ "resource": "https://undeclared.example.com/v1" }),
        "",
    );
    let resp = get(&rig, &uri, &session_cookie(&rig)).await;
    assert_eq!(
        (resp.status(), location(&resp)),
        (StatusCode::BAD_REQUEST, String::new()),
        "a request object naming an undeclared resource must be refused"
    );
}

fn without(uri: &str, name: &str) -> String {
    let (path, query) = uri.split_once('?').expect("a query");
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.starts_with(&format!("{name}=")))
        .collect();
    format!("{path}?{}", kept.join("&"))
}

#[tokio::test]
async fn the_same_link_opened_twice_gives_two_codes() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = plain_uri(&client, "&nonce=one-link");
    let cookies = session_cookie(&rig);
    let mut codes = Vec::new();
    for visit in ["first", "second"] {
        let loc = location(&get(&rig, &uri, &cookies).await);
        codes.push(
            redirect_param(&loc, "code", false)
                .unwrap_or_else(|| panic!("the {visit} visit gives a code; got {loc}")),
        );
    }
    assert_ne!(codes[0], codes[1]);
}

#[tokio::test]
async fn a_refused_request_says_what_is_wrong_with_it() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = without(
        &plain_uri(&client, "&nonce=unused"),
        "code_challenge_method",
    );
    let loc = location(&get(&rig, &uri, &session_cookie(&rig)).await);
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("invalid_request"),
        "got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "error_description", false).as_deref(),
        Some("code_challenge requires code_challenge_method=S256"),
        "got {loc}"
    );
}

#[tokio::test]
async fn an_app_without_the_code_grant_gets_the_error_at_its_own_address() {
    let rig = rig().await;
    let client = rig
        .identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "Device app".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                grant_types: vec!["refresh_token".to_string()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");
    let loc = location(&get(&rig, &plain_uri(&client, ""), &session_cookie(&rig)).await);
    assert!(loc.starts_with(REDIRECT), "got {loc}");
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("unauthorized_client"),
        "got {loc}"
    );
    assert_eq!(
        redirect_param(&loc, "state", false).as_deref(),
        Some("plain-state")
    );

    let elsewhere = plain_uri(&client, "").replace("app", "evil");
    let resp = get(&rig, &elsewhere, &session_cookie(&rig)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_wrong_response_type_goes_back_to_the_app() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let right = plain_uri(&client, "&response_mode=fragment");
    let missing = without(&right, "response_type");
    let token = format!("{missing}&response_type=token");
    let signed = |response_type: serde_json::Value| {
        let claims = serde_json::json!({
            "response_type": response_type, "response_mode": "fragment", "state": "plain-state",
        });
        jar_uri(&rig, &client, &pair, &claims, "")
    };
    for (uri, error) in [
        (token, "unsupported_response_type"),
        (missing, "invalid_request"),
        (signed("token".into()), "unsupported_response_type"),
        (signed(serde_json::Value::Null), "invalid_request"),
    ] {
        let resp = get(&rig, &uri, &session_cookie(&rig)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{uri}");
        assert_fragment_error(&location(&resp), error, "plain-state");
    }

    let signed_out = scoped_plain_uri(&rig, &client, "&response_mode=fragment");
    let signed_out = signed_out.replace("response_type=code", "response_type=token");
    let resp = get(&rig, &signed_out, "").await;
    assert_fragment_error(&location(&resp), "unsupported_response_type", "plain-state");
}

#[tokio::test]
async fn an_unregistered_address_gets_a_bad_request_page_and_no_redirect() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let elsewhere = "https://other.example.net/cb";
    let plain = plain_uri(&client, "").replace(
        "redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb",
        "redirect_uri=https%3A%2F%2Fother.example.net%2Fcb",
    );
    let wrong_type = plain.replace("response_type=code", "response_type=token");
    let claims = serde_json::json!({ "redirect_uri": elsewhere, "response_type": "token" });
    for uri in [
        plain,
        wrong_type,
        jar_uri(&rig, &client, &pair, &claims, ""),
    ] {
        let resp = get(&rig, &uri, &session_cookie(&rig)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(location(&resp), "", "{uri}");
        let page = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("page");
        let page = String::from_utf8_lossy(&page);
        assert!(!page.contains("Not Found"), "{page}");
        assert!(page.contains("<title>Bad request</title>"), "{page}");
        assert!(page.contains("invalid redirect_uri"), "{page}");
    }
}

#[tokio::test]
async fn a_login_hint_reaches_the_sign_in_page() {
    let rig = rig().await;
    let (client, pair) = jar_client(&rig, false);
    let hint = "ada+1@example.com";
    let hinted = |resp: &Response<Body>, what: &str| {
        let loc = location(resp);
        assert_eq!(
            redirect_param(&loc, "login_hint", false).as_deref(),
            Some(hint),
            "{what}: {loc}"
        );
        let back = redirect_param(&loc, "return_to", false).expect("return_to");
        assert_eq!(
            redirect_param(&back, "login_hint", false).as_deref(),
            Some(hint),
            "{what}: {back}"
        );
    };
    let extra = "&login_hint=ada%2B1%40example.com";
    let signed_out = scoped_plain_uri(&rig, &client, extra);
    hinted(&get(&rig, &signed_out, "").await, "plain, signed out");
    let again = plain_uri(&client, &format!("{extra}&prompt=login"));
    hinted(
        &get(&rig, &again, &session_cookie(&rig)).await,
        "plain, prompt=login",
    );
    let claims = serde_json::json!({ "login_hint": hint, "prompt": "login" });
    let signed = jar_uri(
        &rig,
        &client,
        &pair,
        &claims,
        "&login_hint=eve%40example.com",
    );
    hinted(&get(&rig, &signed, &session_cookie(&rig)).await, "signed");
    let mut request = par_request(&client);
    request.login_hint = Some(hint.to_string());
    request.prompt = Some("login".to_string());
    let pushed = push(&rig, &request);
    hinted(&get(&rig, &pushed, &session_cookie(&rig)).await, "pushed");
    let without_hint = location(&get(&rig, &scoped_plain_uri(&rig, &client, ""), "").await);
    assert_eq!(redirect_param(&without_hint, "login_hint", false), None);
}

#[tokio::test]
async fn prompt_select_account_offers_the_sign_in_page_again() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let uri = plain_uri(&client, "&prompt=select_account");
    let loc = location(&get(&rig, &uri, &session_cookie(&rig)).await);
    assert!(
        loc.contains("/login?return_to="),
        "a signed-in user can pick another account; got {loc}"
    );
    let back = redirect_param(&loc, "return_to", false).expect("return_to");
    let loc = location(&get(&rig, &back, &session_cookie(&rig)).await);
    assert!(
        redirect_param(&loc, "code", false).is_some(),
        "one new sign-in is enough; got {loc}"
    );
}

#[tokio::test]
async fn prompt_consent_asks_also_for_a_first_party_app_and_stores_no_consent() {
    let rig = rig().await;
    let client = register(&rig, false, None);
    let cookies = session_cookie(&rig);
    let uri = plain_uri(&client, "&prompt=consent");
    let resp = get(&rig, &uri, &cookies).await;
    assert_consent_prompt(&resp, "first-party prompt=consent");

    let denied = decide_consent(&rig, &cookies, &resp, "deny").await;
    let loc = location(&denied);
    assert_eq!(
        redirect_param(&loc, "error", false).as_deref(),
        Some("access_denied"),
        "got {loc}"
    );

    let resp = get(&rig, &uri, &cookies).await;
    let loc = location(&approve_consent(&rig, &cookies, &resp).await);
    assert!(redirect_param(&loc, "code", false).is_some(), "got {loc}");
    let stored = rig
        .identity
        .list_consents_by_user(&rig.realm_id, &rig.user_id)
        .expect("consents");
    assert_eq!(stored.len(), 0, "a first-party app has no consent record");

    let loc = location(&get(&rig, &plain_uri(&client, ""), &cookies).await);
    assert!(redirect_param(&loc, "code", false).is_some(), "got {loc}");
}
