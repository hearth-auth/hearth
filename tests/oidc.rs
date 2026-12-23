use hearth_test_support::common;
#[cfg(feature = "dev-endpoints")]
use hearth_test_support::poll;
#[cfg(feature = "dev-endpoints")]
use hearth_test_support::server_output;
use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::RealmId;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateUserRequest, IdentityError,
    RegisterClientRequest, TokenExchangeRequest, User,
};
use ring::rand::SecureRandom;

fn pkce_challenge(verifier: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref())
}
const TEST_PKCE_VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("oidc-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "OIDC Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

#[tokio::test]
async fn oidc_authorization_code_flow_roundtrip() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Integration Test App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    assert_eq!(client.client_name(), "Integration Test App");
    assert_eq!(client.redirect_uris().len(), 1);

    let auth_response = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "integration-test-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    assert_ne!(auth_response.code(), "");
    assert_eq!(auth_response.state(), "integration-test-state");

    let token_response = harness
        .identity()
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    assert_ne!(token_response.access_token(), "");
    assert_ne!(token_response.id_token(), "");
    assert_ne!(token_response.refresh_token(), "");
    assert_eq!(token_response.token_type(), "Bearer");
    assert!(token_response.expires_in() > 0);

    let claims = harness
        .identity()
        .validate_token(&realm, token_response.access_token())
        .expect("validate access token");
    assert_eq!(claims.sub, user.id().to_string());
    assert_eq!(claims.tid, realm.to_string());

    let id_claims = hearth::identity::decode_claims_unverified(token_response.id_token())
        .expect("decode ID token");
    assert_eq!(id_claims.sub, user.id().to_string());
    assert_eq!(id_claims.token_type, "id_token");

    let jwks = harness.identity().realm_jwks(&realm).expect("realm JWKS");
    let jwk = jwks
        .keys
        .iter()
        .find(|j| j.alg == "EdDSA")
        .expect("JWKS must include EdDSA signer");
    let x_b64 = jwk.x.as_deref().expect("Ed25519 JWK must include x");
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(x_b64)
        .expect("decode JWKS public key");
    let verified_claims =
        hearth::identity::verify_token_signature(token_response.access_token(), &pub_bytes)
            .expect("cryptographic verification");
    assert_eq!(verified_claims.sub, user.id().to_string());

    let doc = harness.identity().oidc_discovery();
    assert_ne!(doc.issuer, "");
    assert_ne!(doc.authorization_endpoint, "");
    assert_ne!(doc.token_endpoint, "");
    assert_ne!(doc.jwks_uri, "");
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_authorization_code_flow_via_http() {
    use std::net::TcpListener;
    use std::process::Command;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind to port 0");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let hearth_bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"));

    let mut child = Command::new(hearth_bin)
        .args(["serve", "--dev", "--port", &port.to_string()])
        .env("RUST_LOG", "info,tower_http::trace=debug")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn hearth server");
    let server_output = server_output::ServerOutput::default();
    server_output.capture(child.stdout.take().expect("server stdout is piped"));
    server_output.capture(child.stderr.take().expect("server stderr is piped"));

    let start = std::time::Instant::now();
    poll::eventually(Duration::from_secs(10), async || {
        std::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .map(drop)
            .map_err(|e| {
                format!(
                    "{e}\n--- server output, last 80 lines ---\n{}",
                    server_output.tail(80)
                )
            })
    })
    .await;

    let base = format!("http://127.0.0.1:{port}");
    let http_client = reqwest::Client::new();

    let bootstrap_started = std::time::Instant::now();
    let bootstrap_resp: serde_json::Value = match http_client
        .post(format!("{base}/admin/bootstrap"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) => resp.json().await.expect("parse bootstrap json"),
        Err(e) => panic!(
            "bootstrap request failed after {:?} ({:?} after spawn): {e}\n\
             --- server output, last 80 lines ---\n{}",
            bootstrap_started.elapsed(),
            start.elapsed(),
            server_output.tail(80)
        ),
    };
    let realm_id = bootstrap_resp["realm_id"]
        .as_str()
        .expect("realm_id in bootstrap response")
        .to_string();
    let admin_token = bootstrap_resp["access_token"]
        .as_str()
        .expect("access_token in bootstrap response")
        .to_string();

    let user_resp = http_client
        .post(format!("{base}/users"))
        .header("X-Realm-ID", &realm_id)
        .header("Authorization", format!("Bearer {admin_token}"))
        .json(&serde_json::json!({
            "email": "http-oidc@example.com",
            "display_name": "HTTP OIDC Test User"
        }))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("create user request");
    assert_eq!(user_resp.status(), 201, "create user should return 201");
    let user_body: serde_json::Value = user_resp.json().await.expect("parse user json");
    let user_id = user_body["id"].as_str().expect("user id in response");

    let register_resp = http_client
        .post(format!("{base}/clients"))
        .header("X-Realm-ID", &realm_id)
        .header("Authorization", format!("Bearer {admin_token}"))
        .json(&serde_json::json!({
            "client_name": "HTTP Integration Test App",
            "redirect_uris": ["https://app.example.com/callback"],
            "trust_level": "CLIENT_TRUST_LEVEL_FIRST_PARTY"
        }))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("register client request");
    assert_eq!(register_resp.status(), 201, "register should return 201");
    let register_body: serde_json::Value = register_resp.json().await.expect("parse register json");
    let client_id = register_body["client_id"]
        .as_str()
        .expect("client_id in response");

    let auth_resp = http_client
        .post(format!("{base}/authorize"))
        .header("X-Realm-ID", &realm_id)
        .header("Authorization", format!("Bearer {admin_token}"))
        .json(&serde_json::json!({
            "client_id": client_id,
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid",
            "state": "http-test-state",
            "response_type": "code",
            "user_id": user_id,
            "code_challenge": pkce_challenge(TEST_PKCE_VERIFIER),
            "code_challenge_method": "S256"
        }))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("authorize request");
    assert_eq!(auth_resp.status(), 200, "authorize should return 200");
    let auth_body: serde_json::Value = auth_resp.json().await.expect("parse auth json");
    let code = auth_body["code"].as_str().expect("code in response");
    assert!(!code.is_empty(), "auth code should be non-empty");
    assert_eq!(
        auth_body["state"].as_str().expect("state"),
        "http-test-state"
    );

    let token_resp = http_client
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "client_id": client_id,
            "code": code,
            "redirect_uri": "https://app.example.com/callback",
            "code_verifier": TEST_PKCE_VERIFIER
        }))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("token exchange request");
    assert_eq!(token_resp.status(), 200, "token exchange should return 200");
    let token_body: serde_json::Value = token_resp.json().await.expect("parse token json");

    assert!(
        !token_body["access_token"].as_str().unwrap_or("").is_empty(),
        "access_token should be non-empty"
    );
    assert!(
        !token_body["id_token"].as_str().unwrap_or("").is_empty(),
        "id_token should be non-empty"
    );
    assert!(
        !token_body["refresh_token"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "refresh_token should be non-empty"
    );
    assert_eq!(
        token_body["token_type"].as_str().unwrap_or(""),
        "Bearer",
        "token_type should be Bearer"
    );
    assert!(
        token_body["expires_in"].as_i64().unwrap_or(0) > 0,
        "expires_in should be positive"
    );

    let jwks_resp = http_client
        .get(format!("{base}/jwks"))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .expect("jwks request");
    assert_eq!(jwks_resp.status(), 200);
    let cc = jwks_resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        cc.contains("max-age=3600") && cc.contains("must-revalidate"),
        "JWKS must have Cache-Control with max-age=3600 and must-revalidate, got: {cc:?}"
    );
    let jwks_body: serde_json::Value = jwks_resp.json().await.expect("parse jwks");
    assert!(
        jwks_body["keys"].as_array().is_some_and(|k| !k.is_empty()),
        "JWKS should have at least one key"
    );
    for key in jwks_body["keys"].as_array().expect("keys array") {
        assert!(
            key.get("x-key-role").is_some(),
            "JWKS key missing x-key-role annotation: {key}"
        );
    }

    let no_realm_resp = http_client
        .post(format!("{base}/clients"))
        .json(&serde_json::json!({
            "client_name": "No Realm App",
            "redirect_uris": ["https://app.example.com/callback"]
        }))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect("request without realm");
    assert_eq!(
        no_realm_resp.status(),
        400,
        "missing realm header should return 400"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_pkce_s256_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "PKCE Test App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let rng = ring::rand::SystemRandom::new();
    let mut verifier_bytes = [0u8; 32];
    rng.fill(&mut verifier_bytes).expect("fill random bytes");
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);

    let digest = ring::digest::digest(&ring::digest::SHA256, code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(digest.as_ref());

    let auth_response = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "pkce-test-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(code_challenge),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize with PKCE");

    let no_verifier_result = harness.identity().exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: None,
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(&no_verifier_result, Err(IdentityError::InvalidGrant { .. })),
        "exchange with a missing PKCE verifier must return InvalidGrant, got: {no_verifier_result:?}"
    );

    let auth_response2 = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "pkce-test-state-2".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(URL_SAFE_NO_PAD.encode(digest.as_ref())),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize with PKCE again");

    let wrong_verifier_result = harness.identity().exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response2.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some("wrong-verifier-value".to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(
            &wrong_verifier_result,
            Err(IdentityError::InvalidGrant { .. })
        ),
        "exchange with mismatched PKCE verifier must return InvalidGrant"
    );

    let auth_response3 = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "pkce-test-state-3".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(URL_SAFE_NO_PAD.encode(digest.as_ref())),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize with PKCE third time");

    let token_response = harness
        .identity()
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response3.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(code_verifier),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange with correct verifier");

    assert_ne!(token_response.access_token(), "");
    assert_ne!(token_response.id_token(), "");
    assert_eq!(token_response.token_type(), "Bearer");

    let claims = harness
        .identity()
        .validate_token(&realm, token_response.access_token())
        .expect("validate access token");
    assert_eq!(claims.sub, user.id().to_string());
}

#[tokio::test]
async fn conformance_oidc_discovery_1_0() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let doc = harness.identity().oidc_discovery();

    assert!(!doc.issuer.is_empty(), "issuer MUST be present");
    assert!(
        doc.issuer.starts_with("https://"),
        "issuer MUST use https scheme, got: {}",
        doc.issuer
    );
    assert!(
        !doc.issuer.contains('?'),
        "issuer MUST NOT contain query component"
    );
    assert!(
        !doc.issuer.contains('#'),
        "issuer MUST NOT contain fragment component"
    );

    assert!(
        !doc.authorization_endpoint.is_empty(),
        "authorization_endpoint MUST be present"
    );
    assert!(
        doc.authorization_endpoint.starts_with("https://"),
        "authorization_endpoint MUST be a valid URL"
    );

    assert!(
        !doc.token_endpoint.is_empty(),
        "token_endpoint MUST be present"
    );
    assert!(
        doc.token_endpoint.starts_with("https://"),
        "token_endpoint MUST be a valid URL"
    );

    assert!(!doc.jwks_uri.is_empty(), "jwks_uri MUST be present");
    assert!(
        doc.jwks_uri.starts_with("https://"),
        "jwks_uri MUST be a valid URL"
    );

    assert!(
        !doc.response_types_supported.is_empty(),
        "response_types_supported MUST be present"
    );
    assert!(
        doc.response_types_supported.contains(&"code".to_string()),
        "response_types_supported MUST include 'code' for authorization code flow"
    );

    assert!(
        !doc.subject_types_supported.is_empty(),
        "subject_types_supported MUST be present"
    );
    assert!(
        doc.subject_types_supported
            .iter()
            .all(|t| t == "public" || t == "pairwise"),
        "subject_types_supported must contain valid values (public/pairwise)"
    );

    assert!(
        !doc.id_token_signing_alg_values_supported.is_empty(),
        "id_token_signing_alg_values_supported MUST be present"
    );
    assert!(
        !doc.id_token_signing_alg_values_supported
            .contains(&"none".to_string()),
        "id_token_signing_alg_values_supported MUST NOT include 'none'"
    );

    assert!(
        doc.scopes_supported.contains(&"openid".to_string()),
        "scopes_supported MUST include 'openid' per OIDC Core spec"
    );

    assert!(
        doc.authorization_endpoint.starts_with(&doc.issuer),
        "authorization_endpoint MUST be under issuer"
    );
    assert!(
        doc.token_endpoint.starts_with(&doc.issuer),
        "token_endpoint MUST be under issuer"
    );
    assert!(
        doc.jwks_uri.starts_with(&doc.issuer),
        "jwks_uri MUST be under issuer"
    );

    let json = serde_json::to_string(&doc).expect("discovery doc must be JSON-serializable");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("must produce valid JSON");
    assert!(parsed.is_object(), "discovery doc must be a JSON object");

    for field in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    ] {
        assert!(
            parsed.get(field).is_some(),
            "REQUIRED field '{field}' must appear in JSON output"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn conformance_token_endpoint_rfc6749() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &hearth::identity::RegisterClientRequest {
                client_name: "RFC 6749 Conformance App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let auth_response = harness
        .identity()
        .authorize(
            &realm,
            &hearth::identity::AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "rfc6749-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    assert!(
        !auth_response.code().is_empty(),
        "RFC 6749 §4.1.2: authorization code MUST be non-empty"
    );
    assert_eq!(
        auth_response.state(),
        "rfc6749-state",
        "RFC 6749 §4.1.2: state MUST be echoed back"
    );

    let token_response = harness
        .identity()
        .exchange_authorization_code(
            &realm,
            &hearth::identity::TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    assert!(
        !token_response.access_token().is_empty(),
        "RFC 6749 §5.1: access_token REQUIRED in response"
    );

    assert!(
        !token_response.token_type().is_empty(),
        "RFC 6749 §5.1: token_type REQUIRED in response"
    );
    assert_eq!(
        token_response.token_type().to_lowercase(),
        "bearer",
        "RFC 6749 §5.1: token_type must be 'Bearer'"
    );

    assert!(
        token_response.expires_in() > 0,
        "RFC 6749 §5.1: expires_in MUST be a positive integer"
    );

    assert!(
        !token_response.refresh_token().is_empty(),
        "refresh_token should be present in OIDC flow"
    );

    let reuse_result = harness.identity().exchange_authorization_code(
        &realm,
        &hearth::identity::TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(&reuse_result, Err(IdentityError::InvalidAuthorizationCode)),
        "RFC 6749 §4.1.2: reusing authorization code must return InvalidAuthorizationCode"
    );

    let invalid_result = harness.identity().exchange_authorization_code(
        &realm,
        &hearth::identity::TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: "totally-invalid-code-value".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(
            &invalid_result,
            Err(IdentityError::InvalidAuthorizationCode)
        ),
        "RFC 6749 §5.2: invalid code must return InvalidAuthorizationCode"
    );

    let auth_response2 = harness
        .identity()
        .authorize(
            &realm,
            &hearth::identity::AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state-2".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize again");

    let wrong_redirect = harness.identity().exchange_authorization_code(
        &realm,
        &hearth::identity::TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response2.code().to_string(),
            redirect_uri: "https://evil.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(
            &wrong_redirect,
            Err(IdentityError::InvalidAuthorizationCode)
        ),
        "RFC 6749 §4.1.3: mismatched redirect_uri must return InvalidAuthorizationCode"
    );

    assert!(
        !token_response.id_token().is_empty(),
        "OIDC Core §3.1.3.3: id_token MUST be present when scope includes 'openid'"
    );

    let id_token_parts: Vec<&str> = token_response.id_token().split('.').collect();
    assert_eq!(
        id_token_parts.len(),
        3,
        "OIDC id_token MUST be a valid JWT (header.payload.signature)"
    );
}
