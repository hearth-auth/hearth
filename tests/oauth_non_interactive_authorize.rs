use hearth_test_support::common::{self, ListedExchange};

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use hearth::core::{ClientId, RealmId, UserId};
use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    AuthorizationRequest, ClientTrustLevel, CodeChallengeMethod, CreateRealmRequest,
    CreateUserRequest, RegisterClientRequest, Rfc8693Request, SessionContext, TokenExchangeRequest,
    TokenIssuanceContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use tower::ServiceExt as _;

const REDIRECT_URI: &str = "https://app.example.com/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct DPopKey {
    key_pair: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl DPopKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            pub_bytes,
        }
    }

    fn public_jwk_json(&self) -> serde_json::Value {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": b64.encode(&self.pub_bytes[1..33]),
            "y": b64.encode(&self.pub_bytes[33..65]),
        })
    }

    fn thumbprint(&self) -> String {
        let jwk = serde_json::to_string(&self.public_jwk_json()).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, jwk.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
    }

    fn resource_proof(&self, htm: &str, htu: &str, access_token: &str) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header =
            serde_json::json!({"alg": "ES256", "jwk": self.public_jwk_json(), "typ": "dpop+jwt"});
        let iat = SystemClock.now().as_secs();
        let ath = b64.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, access_token.as_bytes()).as_ref(),
        );
        let claims = serde_json::json!({
            "htm": htm, "htu": htu, "iat": iat,
            "jti": uuid::Uuid::new_v4().to_string(), "ath": ath,
        });
        let msg = format!(
            "{}.{}",
            b64.encode(serde_json::to_vec(&header).unwrap()),
            b64.encode(serde_json::to_vec(&claims).unwrap())
        );
        let sig = self
            .key_pair
            .sign(&SystemRandom::new(), msg.as_bytes())
            .unwrap();
        format!("{msg}.{}", b64.encode(sig.as_ref()))
    }
}

struct Fixture {
    harness: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    user: UserId,
    token: String,
}

async fn setup() -> Fixture {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_name = format!("nonint-{}", uuid::Uuid::new_v4());
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let user = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("u-{}@nonint.test", uuid::Uuid::new_v4()),
                display_name: "Non-interactive".into(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();
    let session = harness
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let token = harness
        .identity()
        .issue_tokens(&realm, &user, session.id())
        .expect("issue tokens")
        .access_token()
        .to_string();
    Fixture {
        harness,
        realm,
        realm_name,
        user,
        token,
    }
}

impl Fixture {
    fn register(&self, trust_level: ClientTrustLevel, require_consent: bool) -> ClientId {
        self.harness
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "nonint-client".into(),
                    redirect_uris: vec![REDIRECT_URI.into()],
                    grant_types: vec!["authorization_code".into(), "refresh_token".into()],
                    require_consent,
                    trust_level,
                    declared_scopes: vec!["openid".into(), "profile".into()],
                    ..Default::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    fn app(&self) -> axum::Router {
        router(Arc::new(AppState::new(
            self.harness.identity_arc(),
            self.harness.rbac_arc(),
            self.harness.audit_arc(),
            self.harness.clock_arc(),
        )))
    }

    fn scoped_session_token(&self, scope: &str) -> String {
        let session = self
            .harness
            .identity()
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .expect("session");
        self.harness
            .identity()
            .issue_tokens_with_context(
                &self.realm,
                &self.user,
                session.id(),
                &TokenIssuanceContext {
                    granted_scopes: scope.split_whitespace().map(String::from).collect(),
                    ..TokenIssuanceContext::default()
                },
            )
            .expect("issue tokens")
            .access_token()
            .to_string()
    }

    fn bound_token(&self, client: &ClientId, jkt: &str) -> String {
        self.client_token(client, Some(jkt))
    }

    fn client_token(&self, client: &ClientId, jkt: Option<&str>) -> String {
        let auth = self
            .harness
            .identity()
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    response_type: "code".into(),
                    scope: "openid profile".into(),
                    state: "s".into(),
                    nonce: None,
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    resource: None,
                    user_id: self.user.clone(),
                    amr_values: vec![],
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");
        self.harness
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client.clone(),
                    code: auth.code().to_string(),
                    redirect_uri: REDIRECT_URI.into(),
                    code_verifier: Some(PKCE_VERIFIER.into()),
                    dpop_jkt: jkt.map(str::to_string),
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange")
            .access_token()
            .to_string()
    }
}

fn delegated_token(
    h: &common::TestHarness,
    realm: &RealmId,
    subject_token: &str,
    scope: &str,
) -> String {
    let exchanger = h
        .identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("exchanger-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://exchange.example.com/callback".into()],
                client_secret: Some("exchanger-secret-0123456789".into()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".into()],
                declared_scopes: vec!["openid".into()],
                ..RegisterClientRequest::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    h.identity()
        .listed_exchange(
            realm,
            &Rfc8693Request {
                client_id: exchanger,
                subject_token: subject_token.to_string(),
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: Some(scope.to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("token exchange")
        .access_token
}

fn authorize_body(client: &ClientId, scope: &str) -> String {
    serde_json::json!({
        "client_id": client.as_uuid().to_string(),
        "redirect_uri": REDIRECT_URI,
        "scope": scope,
        "state": "st",
        "response_type": "code",
        "code_challenge": PKCE_CHALLENGE,
        "code_challenge_method": "S256",
    })
    .to_string()
}

async fn post_authorize(
    f: &Fixture,
    uri: &str,
    token: &str,
    body: String,
    dpop: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(
            "authorization",
            format!("{} {token}", dpop.map_or("Bearer", |_| "DPoP")),
        )
        .header("x-realm-id", f.realm.as_uuid().to_string())
        .header("content-type", "application/json");
    if let Some(proof) = dpop {
        req = req.header("dpop", proof);
    }
    let resp = f
        .app()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn assert_consent_required(status: StatusCode, body: &serde_json::Value, what: &str) {
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{what}: a client that requires consent, with no recorded consent, must \
         be refused; body {body}"
    );
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_CONSENT_REQUIRED"),
        "{what}: the refusal must be the consent refusal; body {body}"
    );
    assert!(body.get("code").is_none(), "{what}: no code may be issued");
}

#[tokio::test]
async fn json_authorize_refuses_a_client_that_requires_consent_without_a_recorded_consent() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::ThirdParty, true);
    let own = f.client_token(&client, None);

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &own,
        authorize_body(&client, "openid"),
        None,
    )
    .await;
    assert_consent_required(status, &body, "POST /authorize");

    let realm_uri = format!("/realms/{}/authorize", f.realm_name);
    let (status, body) = post_authorize(
        &f,
        &realm_uri,
        &own,
        authorize_body(&client, "openid"),
        None,
    )
    .await;
    assert_consent_required(status, &body, "POST /realms/{realm}/authorize");
}

#[tokio::test]
async fn json_authorize_issues_a_code_when_a_recorded_consent_covers_the_scopes() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::ThirdParty, true);
    let own = f.client_token(&client, None);
    f.harness
        .identity()
        .grant_consent(
            &f.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: f.user.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &own,
        authorize_body(&client, "openid"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "covered consent must issue; body {body}"
    );
    assert!(
        body["code"].as_str().is_some_and(|c| !c.is_empty()),
        "a code must be issued; body {body}"
    );

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &own,
        authorize_body(&client, "openid profile"),
        None,
    )
    .await;
    assert_consent_required(status, &body, "POST /authorize with an unconsented scope");
}

fn assert_client_mismatch(status: StatusCode, body: &serde_json::Value, what: &str) {
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{what}: a token issued to another client must be refused; body {body}"
    );
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_CLIENT_MISMATCH"),
        "{what}: the refusal must name the client mismatch; body {body}"
    );
    assert!(body.get("code").is_none(), "{what}: no code may be issued");
}

#[tokio::test]
async fn json_authorize_refuses_a_third_party_clients_token_for_a_first_party_client() {
    let f = setup().await;
    let third_party = f.register(ClientTrustLevel::ThirdParty, true);
    let first_party = f.register(ClientTrustLevel::FirstParty, false);
    let stolen = f.client_token(&third_party, None);

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &stolen,
        authorize_body(&first_party, "openid"),
        None,
    )
    .await;
    assert_client_mismatch(status, &body, "POST /authorize");

    let realm_uri = format!("/realms/{}/authorize", f.realm_name);
    let (status, body) = post_authorize(
        &f,
        &realm_uri,
        &stolen,
        authorize_body(&first_party, "openid"),
        None,
    )
    .await;
    assert_client_mismatch(status, &body, "POST /realms/{realm}/authorize");

    f.harness
        .identity()
        .grant_consent(
            &f.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: f.user.clone(),
                    client_id: third_party.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");
    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &stolen,
        authorize_body(&third_party, "openid"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a token issued to the requested client is accepted; body {body}"
    );
    assert!(
        body["code"].as_str().is_some_and(|c| !c.is_empty()),
        "a code must be issued; body {body}"
    );
}

#[tokio::test]
async fn json_authorize_refuses_a_token_issued_to_a_different_first_party_client() {
    let f = setup().await;
    let issued_to = f.register(ClientTrustLevel::FirstParty, false);
    let other = f.register(ClientTrustLevel::FirstParty, false);
    let token = f.client_token(&issued_to, None);

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &token,
        authorize_body(&other, "openid"),
        None,
    )
    .await;
    assert_client_mismatch(
        status,
        &body,
        "POST /authorize (first-party to first-party)",
    );
}

#[tokio::test]
async fn json_authorize_refuses_a_session_token_for_a_third_party_client() {
    let f = setup().await;
    let third_party = f.register(ClientTrustLevel::ThirdParty, true);
    f.harness
        .identity()
        .grant_consent(
            &f.realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: f.user.clone(),
                    client_id: third_party.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("grant consent");

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &f.token,
        authorize_body(&third_party, "openid"),
        None,
    )
    .await;
    assert_client_mismatch(
        status,
        &body,
        "POST /authorize (session token, third party)",
    );
}

#[tokio::test]
async fn json_authorize_issues_a_code_for_a_client_that_does_not_require_consent() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &f.token,
        authorize_body(&client, "openid"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "no consent needed; body {body}");
    assert!(
        body["code"].as_str().is_some_and(|c| !c.is_empty()),
        "a code must be issued; body {body}"
    );
}

#[tokio::test]
async fn json_authorize_refuses_an_mfa_required_client_for_an_unproved_session() {
    let f = setup().await;
    let client = f
        .harness
        .identity()
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "mfa-app".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec!["authorization_code".into()],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                mfa_required: Some(true),
                ..Default::default()
            },
        )
        .expect("register")
        .client_id()
        .clone();

    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &f.token,
        authorize_body(&client, "openid"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body {body}");
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_MFA_REQUIRED"),
        "the refusal must be the MFA refusal; body {body}"
    );

    let proved = f
        .harness
        .identity()
        .create_session(
            &f.realm,
            &f.user,
            &SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..SessionContext::default()
            },
        )
        .expect("proved session");
    let proved_token = f
        .harness
        .identity()
        .issue_tokens(&f.realm, &f.user, proved.id())
        .expect("issue")
        .access_token()
        .to_string();
    let (status, body) = post_authorize(
        &f,
        "/authorize",
        &proved_token,
        authorize_body(&client, "openid"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a proved session gets the code; body {body}"
    );
}

#[tokio::test]
async fn json_authorize_asks_for_the_passkey_that_the_realm_requires() {
    let f = setup().await;
    let client = f
        .harness
        .identity()
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "passkey-app".into(),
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
    let token_with = |mfa_proof| {
        let id = f.harness.identity();
        let session = id
            .create_session(
                &f.realm,
                &f.user,
                &SessionContext {
                    mfa_proof,
                    ..SessionContext::default()
                },
            )
            .expect("session");
        id.issue_tokens(&f.realm, &f.user, session.id())
            .expect("issue")
            .access_token()
            .to_string()
    };
    let by_code = token_with(hearth::identity::MfaProof::Proved);
    let by_passkey = token_with(hearth::identity::MfaProof::ProvedWebAuthn);
    f.harness
        .identity()
        .update_realm(
            &f.realm,
            &hearth::identity::UpdateRealmRequest {
                config: Some(hearth::identity::RealmConfig {
                    mfa_required: Some(false).into(),
                    webauthn_required: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("the realm asks for a passkey");

    for (token, expected) in [
        (&by_code, StatusCode::FORBIDDEN),
        (&by_passkey, StatusCode::OK),
    ] {
        let body = authorize_body(&client, "openid");
        let (status, body) = post_authorize(&f, "/authorize", token, body, None).await;
        assert_eq!(status, expected, "body {body}");
    }
}

#[tokio::test]
async fn realm_authorize_accepts_a_dpop_proof_for_the_full_request_path() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    let key = DPopKey::generate();
    let bound = f.bound_token(&client, &key.thumbprint());

    let path = format!("/realms/{}/authorize", f.realm_name);
    let issuer = f.harness.identity().oidc_discovery().issuer;
    let proof = key.resource_proof("POST", &format!("{issuer}{path}"), &bound);
    let (status, body) = post_authorize(
        &f,
        &path,
        &bound,
        authorize_body(&client, "openid"),
        Some(&proof),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a DPoP proof signed over the path the client actually called must be \
         accepted; body {body}"
    );
}

#[tokio::test]
async fn realm_authorize_refuses_a_dpop_bound_token_without_a_proof() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    let key = DPopKey::generate();
    let bound = f.bound_token(&client, &key.thumbprint());
    let path = format!("/realms/{}/authorize", f.realm_name);

    let (status, body) =
        post_authorize(&f, &path, &bound, authorize_body(&client, "openid"), None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a cnf-bound token without a DPoP proof must be refused; body {body}"
    );
    assert!(body.get("code").is_none(), "no code may be issued: {body}");

    let issuer = f.harness.identity().oidc_discovery().issuer;
    let proof = key.resource_proof("POST", &format!("{issuer}{path}"), &bound);
    let (status, body) = post_authorize(
        &f,
        &path,
        &bound,
        authorize_body(&client, "openid"),
        Some(&proof),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "control: proved; body {body}");
    assert!(
        body["code"].as_str().is_some_and(|c| !c.is_empty()),
        "control: a code is issued: {body}"
    );
}

#[tokio::test]
async fn realm_authorize_consumes_a_pushed_authorization_request() {
    use hearth::identity::PushedAuthorizationRequest;

    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    let push = || {
        f.harness
            .identity()
            .push_authorization_request(
                &f.realm,
                &PushedAuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    scope: "openid".into(),
                    state: "pushed-state".into(),
                    resource: None,
                    response_type: "code".into(),
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    request: None,
                    response_mode: None,
                    prompt: None,
                    max_age: None,
                    id_token_hint: None,
                    login_hint: None,
                },
            )
            .expect("push authorization request")
            .request_uri
    };
    let par_body = |request_uri: &str| {
        serde_json::json!({
            "client_id": client.as_uuid().to_string(),
            "request_uri": request_uri,
        })
        .to_string()
    };

    let (status, body) = post_authorize(&f, "/authorize", &f.token, par_body(&push()), None).await;
    assert_eq!(status, StatusCode::OK, "global PAR; body {body}");
    assert_eq!(body["state"], "pushed-state", "body {body}");

    let realm_uri = format!("/realms/{}/authorize", f.realm_name);
    let request_uri = push();
    let (status, body) =
        post_authorize(&f, &realm_uri, &f.token, par_body(&request_uri), None).await;
    assert_eq!(status, StatusCode::OK, "realm-twin PAR; body {body}");
    assert!(
        body["code"].as_str().is_some_and(|c| !c.is_empty()),
        "a code must be issued; body {body}"
    );
    assert_eq!(
        body["state"], "pushed-state",
        "the pushed parameters are used; body {body}"
    );

    let (status, body) =
        post_authorize(&f, &realm_uri, &f.token, par_body(&request_uri), None).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a spent request_uri; body {body}"
    );
}

#[tokio::test]
async fn json_authorize_refuses_a_pushed_request_with_an_unsupported_response_mode() {
    use hearth::identity::PushedAuthorizationRequest;

    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    let realm_uri = format!("/realms/{}/authorize", f.realm_name);
    for uri in ["/authorize", realm_uri.as_str()] {
        let request_uri = f
            .harness
            .identity()
            .push_authorization_request(
                &f.realm,
                &PushedAuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    scope: "openid".into(),
                    state: "pushed-state".into(),
                    resource: None,
                    response_type: "code".into(),
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    request: None,
                    response_mode: Some("query.jwt".into()),
                    prompt: None,
                    max_age: None,
                    id_token_hint: None,
                    login_hint: None,
                },
            )
            .expect("push authorization request")
            .request_uri;
        let body = serde_json::json!({
            "client_id": client.as_uuid().to_string(),
            "request_uri": request_uri,
        })
        .to_string();
        let (status, body) = post_authorize(&f, uri, &f.token, body, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: body {body}");
        assert_eq!(body["error"], "invalid_request", "{uri}: body {body}");
        assert!(body.get("code").is_none(), "{uri}: no code; body {body}");
    }
}

#[tokio::test]
async fn json_authorize_refuses_a_delegated_token() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    let own = f.client_token(&client, None);
    let other = f.register(ClientTrustLevel::FirstParty, false);
    let others = f.client_token(&other, None);
    let realm_uri = format!("/realms/{}/authorize", f.realm_name);

    for uri in ["/authorize", realm_uri.as_str()] {
        for subject in [&own, &others] {
            let delegated = delegated_token(&f.harness, &f.realm, subject, "openid");
            let (status, body) =
                post_authorize(&f, uri, &delegated, authorize_body(&client, "openid"), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
            assert_eq!(body["error_code"], "HEARTH_CLIENT_MISMATCH", "{uri}");
            assert!(body.get("code").is_none(), "{uri}: no code may be issued");

            let pushed = f.push(&client, "openid", None, None);
            let (status, body) = post_authorize(&f, uri, &delegated, pushed.clone(), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}, pushed: {body}");
            let (status, body) = post_authorize(&f, uri, &own, pushed, None).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{uri}: a refused token leaves the pushed request unused: {body}"
            );
        }
        let (status, body) = post_authorize(
            &f,
            uri,
            &own,
            authorize_body(&client, "openid profile"),
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "control: the client's own token on {uri}: {body}"
        );
    }
}

#[tokio::test]
async fn json_authorize_never_grants_more_scope_than_the_bearer_has() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    let narrow = f.scoped_session_token("openid");
    for (scope, expected) in [
        ("openid", StatusCode::OK),
        ("openid profile", StatusCode::BAD_REQUEST),
    ] {
        let (status, body) = post_authorize(
            &f,
            "/authorize",
            &narrow,
            authorize_body(&client, scope),
            None,
        )
        .await;
        assert_eq!(status, expected, "scope {scope}: {body}");
    }
}

#[tokio::test]
async fn json_authorize_keeps_a_permission_limited_bearer_limited() {
    let f = setup().await;
    let rbac = f.harness.rbac();
    let role = rbac
        .create_role(
            &f.realm,
            &CreateRoleRequest {
                name: "docs-editor".into(),
                permissions: vec![
                    Permission::new("docs.view").expect("permission"),
                    Permission::new("docs.edit").expect("permission"),
                ],
                ..Default::default()
            },
        )
        .expect("role");
    rbac.assign_role(
        &f.realm,
        &AssignRoleRequest {
            subject: Subject::User(f.user.clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign");
    let client = f
        .harness
        .identity()
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "docs".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec!["authorization_code".into()],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone();
    let limited = f.scoped_session_token("openid docs.view");

    for (scope, expected) in [
        ("openid docs.view", StatusCode::OK),
        ("docs.view", StatusCode::OK),
        ("openid", StatusCode::BAD_REQUEST),
        ("", StatusCode::BAD_REQUEST),
        ("openid docs.view docs.edit", StatusCode::BAD_REQUEST),
    ] {
        let (status, body) = post_authorize(
            &f,
            "/authorize",
            &limited,
            authorize_body(&client, scope),
            None,
        )
        .await;
        assert_eq!(status, expected, "scope '{scope}': {body}");
    }
}

const NOTES_API: &str = "https://notes.example.com/api";
const FILES_API: &str = "https://files.example.com/api";

impl Fixture {
    fn push(
        &self,
        client: &ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> String {
        let request_uri = self
            .harness
            .identity()
            .push_authorization_request(
                &self.realm,
                &hearth::identity::PushedAuthorizationRequest {
                    max_age: None,
                    id_token_hint: None,
                    login_hint: None,
                    dpop_jkt: None,
                    organization: organization.map(String::from),
                    client_id: client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    scope: scope.into(),
                    state: "st".into(),
                    resource: resource.map(String::from),
                    response_type: "code".into(),
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    request: None,
                    response_mode: None,
                    prompt: None,
                },
            )
            .expect("push")
            .request_uri;
        serde_json::json!({
            "client_id": client.as_uuid().to_string(),
            "request_uri": request_uri,
        })
        .to_string()
    }

    fn grant_role(&self, name: &str, permissions: &[&str], scope: Scope) {
        let role = self
            .harness
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: name.into(),
                    permissions: permissions
                        .iter()
                        .map(|p| Permission::new(*p).expect("permission"))
                        .collect(),
                    ..Default::default()
                },
            )
            .expect("role");
        self.harness
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(self.user.clone()),
                    role_id: role.id,
                    scope,
                    assigned_by: None,
                },
            )
            .expect("assign");
    }

    fn undeclared_client(&self) -> ClientId {
        self.harness
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "notes".into(),
                    redirect_uris: vec![REDIRECT_URI.into()],
                    grant_types: vec!["authorization_code".into()],
                    require_consent: false,
                    trust_level: ClientTrustLevel::FirstParty,
                    ..Default::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    fn redeem(&self, client: &ClientId, code: &str) -> String {
        self.harness
            .identity()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: client.clone(),
                    code: code.to_string(),
                    redirect_uri: REDIRECT_URI.into(),
                    code_verifier: Some(PKCE_VERIFIER.into()),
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

    fn browser_token(
        &self,
        client: &ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> String {
        let auth = self
            .harness
            .identity()
            .authorize(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: organization.map(String::from),
                    client_id: client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    response_type: "code".into(),
                    scope: scope.into(),
                    state: "s".into(),
                    nonce: None,
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    resource: resource.map(String::from),
                    user_id: self.user.clone(),
                    amr_values: vec![],
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");
        self.redeem(client, auth.code())
    }

    fn notes_scope_with_a_meaning_per_resource(&self) {
        let bundle = |permission: &str| hearth::rbac::ScopeBundle {
            name: "notes:use".into(),
            display_name: "Notes".into(),
            description: None,
            permissions: vec![Permission::new(permission).expect("permission")],
        };
        for uri in [NOTES_API, FILES_API] {
            self.harness
                .identity()
                .register_protected_resource(
                    &self.realm,
                    &hearth::identity::RegisterProtectedResourceRequest {
                        resource_uri: uri.into(),
                        display_name: "API".into(),
                        scopes: vec!["notes:use".into()],
                        required_claims: Vec::new(),
                        introspection_client_id: None,
                    },
                )
                .expect("register resource");
        }
        let resource = |uri: &str, permission: &str| hearth::rbac::ProtectedResource {
            resource_uri: uri.into(),
            display_name: "API".into(),
            scopes: vec![bundle(permission)],
        };
        self.harness
            .rbac()
            .reconcile_protected_resources(
                &self.realm,
                &[
                    resource(NOTES_API, "docs.view"),
                    resource(FILES_API, "docs.edit"),
                ],
            )
            .expect("resource scopes");
        self.harness
            .rbac()
            .reconcile_scopes(
                &self.realm,
                &[hearth::rbac::ScopeSpec {
                    name: "notes:use".into(),
                    permissions: Some(vec!["docs.view".into()]),
                }],
            )
            .expect("realm scope");
    }
}

#[tokio::test]
async fn json_authorize_compares_what_a_scope_means_at_each_resource() {
    let f = setup().await;
    f.grant_role("editor", &["docs.view", "docs.edit"], Scope::Realm);
    f.notes_scope_with_a_meaning_per_resource();
    let client = f.undeclared_client();
    let scope = "openid notes:use";
    let at_notes = f.browser_token(&client, scope, Some(NOTES_API), None);
    let at_realm = f.browser_token(&client, scope, None, None);

    let (ok, bad, no) = (
        StatusCode::OK,
        StatusCode::BAD_REQUEST,
        StatusCode::UNAUTHORIZED,
    );
    for (what, token, resource, expected, error) in [
        (
            "same resource",
            &at_notes,
            Some(NOTES_API),
            no,
            "invalid_token",
        ),
        ("no resource", &at_notes, None, no, "invalid_token"),
        (
            "another resource",
            &at_notes,
            Some(FILES_API),
            no,
            "invalid_token",
        ),
        ("realm to realm", &at_realm, None, ok, ""),
        (
            "realm to a resource with the same permission",
            &at_realm,
            Some(NOTES_API),
            ok,
            "",
        ),
        (
            "realm to a resource with another permission",
            &at_realm,
            Some(FILES_API),
            bad,
            "invalid_scope",
        ),
    ] {
        let pushed = ("pushed", f.push(&client, scope, resource, None));
        let plain = resource
            .is_none()
            .then(|| ("plain", authorize_body(&client, scope)));
        for (how, body) in std::iter::once(pushed).chain(plain) {
            let (status, body) = post_authorize(&f, "/authorize", token, body, None).await;
            assert_eq!(status, expected, "{what}, {how}: {body}");
            if status != StatusCode::OK {
                assert_eq!(body["error"], error, "{what}, {how}");
            }
        }
    }
}

#[tokio::test]
async fn json_authorize_keeps_the_organization_of_the_bearer() {
    let f = setup().await;
    let org = f
        .harness
        .identity()
        .create_organization(
            &f.realm,
            &hearth::identity::CreateOrganizationRequest {
                name: "acme".into(),
                slug: "acme".into(),
                description: None,
                config: None,
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect("organization")
        .id()
        .clone();
    f.harness
        .identity()
        .add_member(
            &f.realm,
            &org,
            &f.user,
            hearth::identity::OrganizationRole::Member,
        )
        .expect("member");
    let client = f.undeclared_client();
    let in_realm = f.browser_token(&client, "openid", None, None);
    let in_acme = f.browser_token(&client, "openid", None, Some("acme"));

    for token in [&in_realm, &f.token] {
        let body = f.push(&client, "openid", None, Some("acme"));
        let (status, body) = post_authorize(&f, "/authorize", token, body, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "access_denied", "{body}");
    }

    for organization in [None, Some("acme")] {
        let (status, body) = post_authorize(
            &f,
            "/authorize",
            &in_acme,
            f.push(&client, "openid", None, organization),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{organization:?}: {body}");
        let token = f.redeem(&client, body["code"].as_str().expect("code"));
        let oid = hearth::identity::tokens::decode_claims_unverified(&token)
            .expect("claims")
            .oid;
        assert_eq!(
            oid,
            Some(org.as_uuid().to_string()),
            "{organization:?}: the code keeps acme"
        );
    }
}

async fn authorize_a_pushed_prompt(
    f: &Fixture,
    client: &ClientId,
    bearer: &str,
    prompt: Option<&str>,
) -> [(StatusCode, serde_json::Value); 2] {
    let realm_uri = format!("/realms/{}/authorize", f.realm_name);
    let mut answers = Vec::new();
    for uri in ["/authorize", realm_uri.as_str()] {
        let pushed = f
            .harness
            .identity()
            .push_authorization_request(
                &f.realm,
                &hearth::identity::PushedAuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.clone(),
                    redirect_uri: REDIRECT_URI.into(),
                    scope: "openid".into(),
                    state: "pushed-state".into(),
                    resource: None,
                    response_type: "code".into(),
                    code_challenge: Some(PKCE_CHALLENGE.into()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    request: None,
                    response_mode: None,
                    prompt: prompt.map(str::to_string),
                    max_age: None,
                    id_token_hint: None,
                    login_hint: None,
                },
            )
            .expect("push");
        let body = serde_json::json!({
            "client_id": client.as_uuid().to_string(),
            "request_uri": pushed.request_uri,
        })
        .to_string();
        answers.push(post_authorize(f, uri, bearer, body, None).await);
    }
    answers.try_into().expect("two answers")
}

#[tokio::test]
async fn json_authorize_refuses_a_pushed_prompt_that_needs_a_page() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    for prompt in [None, Some("none")] {
        for (status, body) in authorize_a_pushed_prompt(&f, &client, &f.token, prompt).await {
            assert_eq!(status, StatusCode::OK, "{prompt:?}: {body}");
        }
    }
    for (prompt, error) in [
        ("login", "login_required"),
        ("consent", "consent_required"),
        ("select_account", "account_selection_required"),
        ("consent login", "consent_required"),
    ] {
        for (status, body) in authorize_a_pushed_prompt(&f, &client, &f.token, Some(prompt)).await {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{prompt}: {body}");
            assert_eq!(body["error"], error, "{prompt}");
            assert!(
                body.get("code").is_none(),
                "{prompt}: no code may be issued"
            );
        }
    }
}

#[tokio::test]
async fn json_authorize_refuses_a_user_with_a_pending_required_action() {
    use hearth::identity::{RequiredAction, UpdateUserRequest};

    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    f.harness
        .identity()
        .update_user(
            &f.realm,
            &f.user,
            &UpdateUserRequest {
                add_required_actions: vec![RequiredAction::UpdatePassword],
                ..Default::default()
            },
        )
        .expect("update user");
    let realm_uri = format!("/realms/{}/authorize", f.realm_name);
    for uri in ["/authorize", realm_uri.as_str()] {
        let (status, body) =
            post_authorize(&f, uri, &f.token, authorize_body(&client, "openid"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"], "required_actions_pending", "{uri}");
        assert!(body.get("code").is_none(), "{uri}: no code may be issued");
    }
}

async fn push_form(
    f: &Fixture,
    client: &ClientId,
    max_age: &str,
) -> (StatusCode, serde_json::Value) {
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client.as_uuid().to_string())
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid")
        .append_pair("state", "s")
        .append_pair("code_challenge", PKCE_CHALLENGE)
        .append_pair("code_challenge_method", "S256")
        .append_pair("max_age", max_age)
        .finish();
    let request = Request::builder()
        .method("POST")
        .uri("/as/par")
        .header("x-realm-id", f.realm.as_uuid().to_string())
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .expect("request");
    let resp = f.app().oneshot(request).await.expect("response");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    (status, serde_json::from_slice(&bytes).expect("JSON"))
}

#[tokio::test]
async fn json_authorize_refuses_a_sign_in_older_than_max_age() {
    let f = setup().await;
    let client = f.register(ClientTrustLevel::FirstParty, false);
    for (max_age, expected) in [("3600", StatusCode::OK), ("0", StatusCode::BAD_REQUEST)] {
        let (status, pushed) = push_form(&f, &client, max_age).await;
        assert_eq!(status, StatusCode::CREATED, "{pushed}");
        let pushed = serde_json::json!({
            "client_id": client.as_uuid().to_string(),
            "request_uri": pushed["request_uri"],
        })
        .to_string();
        let (status, body) = post_authorize(&f, "/authorize", &f.token, pushed, None).await;
        assert_eq!(status, expected, "{max_age}: {body}");
        if expected == StatusCode::BAD_REQUEST {
            assert_eq!(body["error"], "login_required", "{body}");
        }
    }
    for bad in ["-1", "soon"] {
        let (status, body) = push_form(&f, &client, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert_eq!(body["error"], "invalid_request", "{bad}: {body}");
    }
}
