#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use hearth::core::SystemClock;
use hearth::core::{Clock, FakeClock, Timestamp};
use hearth::identity::{ClientTrustLevel, CreateRealmRequest, RegisterClientRequest};
use hearth::protocol::http::{router, AppState};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use tower::ServiceExt as _;

struct DPopKey {
    key_pair: EcdsaKeyPair,
    pub_bytes: Vec<u8>,
}

impl DPopKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let pub_bytes = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            pub_bytes,
        }
    }

    fn public_jwk_json(&self) -> serde_json::Value {
        let x = &self.pub_bytes[1..33];
        let y = &self.pub_bytes[33..65];
        let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x);
        let y_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(y);
        serde_json::json!({"crv":"P-256","kty":"EC","x":x_b64,"y":y_b64})
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        self.key_pair.sign(&rng, data).unwrap().as_ref().to_vec()
    }
}

#[allow(clippy::similar_names)]
fn make_dpop_proof(key: &DPopKey, htm: &str, htu: &str, nonce: Option<&str>) -> String {
    let jwk = key.public_jwk_json();
    let header = serde_json::json!({
        "alg": "ES256",
        "jwk": jwk,
        "typ": "dpop+jwt"
    });
    let iat = SystemClock.now().as_secs();
    let jti = uuid::Uuid::new_v4().to_string();
    let mut claims = serde_json::json!({
        "htm": htm,
        "htu": htu,
        "iat": iat,
        "jti": jti
    });
    if let Some(n) = nonce {
        claims["nonce"] = serde_json::Value::String(n.to_string());
    }

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header_b64 = b64.encode(serde_json::to_string(&header).unwrap().as_bytes());
    let claims_b64 = b64.encode(serde_json::to_string(&claims).unwrap().as_bytes());
    let msg = format!("{header_b64}.{claims_b64}");
    let sig = key.sign(msg.as_bytes());
    let sig_b64 = b64.encode(&sig);
    format!("{header_b64}.{claims_b64}.{sig_b64}")
}

async fn build_app_with_key(harness: &common::TestHarness, nonce_secret: [u8; 32]) -> axum::Router {
    let state = AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    )
    .with_dpop_nonce_secret(nonce_secret);
    router(Arc::new(state))
}

async fn setup_realm_and_client(harness: &common::TestHarness) -> (String, String, String) {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("dpop-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .unwrap();
    let realm_id = realm.id().as_uuid().to_string();
    let secret = "dpop-test-secret-123!".to_string();
    let client = harness
        .identity()
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "DPoP Test Client".to_string(),
                redirect_uris: vec![],
                client_secret: Some(secret.clone()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                client_logo_url: None,
                trust_level: ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .unwrap();
    (realm_id, client.client_id().as_uuid().to_string(), secret)
}

#[tokio::test]
async fn dpop_client_credentials_bound_token() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let dpop_key = DPopKey::generate();
    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": &client_id,
        "client_secret": &client_secret
    });

    let proof_no_nonce = make_dpop_proof(&dpop_key, "POST", "https://hearth.local/token", None);
    let nonce_resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", proof_no_nonce)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = nonce_resp
        .headers()
        .get("DPoP-Nonce")
        .expect("401 must carry DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();

    let proof = make_dpop_proof(
        &dpop_key,
        "POST",
        "https://hearth.local/token",
        Some(&nonce),
    );
    let resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK, "expected 200 with DPoP");

    assert!(
        resp.headers().get("DPoP-Nonce").is_some(),
        "response must include DPoP-Nonce header"
    );

    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(
        json["token_type"].as_str().unwrap(),
        "DPoP",
        "DPoP-bound token must have token_type=DPoP"
    );
    assert!(json["access_token"].as_str().is_some_and(|t| !t.is_empty()));
}

#[tokio::test]
async fn dpop_access_token_carries_cnf_jkt() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let dpop_key = DPopKey::generate();
    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": &client_id,
        "client_secret": &client_secret
    });

    let proof_no_nonce = make_dpop_proof(&dpop_key, "POST", "https://hearth.local/token", None);
    let nonce_resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", proof_no_nonce)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = nonce_resp
        .headers()
        .get("DPoP-Nonce")
        .expect("401 must carry DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();

    let proof = make_dpop_proof(
        &dpop_key,
        "POST",
        "https://hearth.local/token",
        Some(&nonce),
    );
    let resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let access_token = json["access_token"].as_str().unwrap();

    let claims = hearth::identity::decode_claims_unverified(access_token).unwrap();
    let cnf = claims.cnf.expect("access token must carry cnf claim");

    let jwk_json = dpop_key.public_jwk_json();
    let jwk_str = serde_json::to_string(&jwk_json).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, jwk_str.as_bytes());
    let expected_jkt = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref());

    assert_eq!(
        cnf.jkt, expected_jkt,
        "cnf.jkt must match the DPoP key thumbprint"
    );
}

#[tokio::test]
async fn dpop_replay_rejected() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let dpop_key = DPopKey::generate();
    let body_json = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": &client_id,
        "client_secret": &client_secret
    });

    let mk_req = |proof: &str| {
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("X-Realm-ID", &realm_id)
            .header("Content-Type", "application/json")
            .header("DPoP", proof)
            .body(Body::from(serde_json::to_string(&body_json).unwrap()))
            .unwrap()
    };

    let proof_no_nonce = make_dpop_proof(&dpop_key, "POST", "https://hearth.local/token", None);
    let nonce_resp = router(Arc::clone(&state))
        .oneshot(mk_req(&proof_no_nonce))
        .await
        .unwrap();
    let nonce = nonce_resp
        .headers()
        .get("DPoP-Nonce")
        .expect("401 must carry DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();

    let proof = make_dpop_proof(
        &dpop_key,
        "POST",
        "https://hearth.local/token",
        Some(&nonce),
    );

    let app1 = router(Arc::clone(&state));
    let app2 = router(Arc::clone(&state));

    let resp1 = app1.oneshot(mk_req(&proof)).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK, "first request must succeed");

    let resp2 = app2.oneshot(mk_req(&proof)).await.unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::BAD_REQUEST,
        "a replay at the token endpoint must be rejected with 400 (RFC 6749 §5.2, #626)"
    );
    let bytes = to_bytes(resp2.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"].as_str().unwrap(), "use_dpop_nonce");
}

#[tokio::test]
async fn dpop_invalid_proof_rejected() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let app = build_app_with_key(&h, [0u8; 32]).await;

    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", "not.a.valid.jwt")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "a bad proof at the token endpoint must be 400 (RFC 9449 §5, #626)"
    );
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"].as_str().unwrap(), "invalid_dpop_proof");
}

#[tokio::test]
async fn no_dpop_yields_bearer_token_with_nonce_header() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let app = build_app_with_key(&h, [0u8; 32]).await;

    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);

    assert!(
        resp.headers().get("DPoP-Nonce").is_some(),
        "server must always return DPoP-Nonce header"
    );

    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["token_type"].as_str().unwrap(), "Bearer");

    let access_token = json["access_token"].as_str().unwrap();
    let claims = hearth::identity::decode_claims_unverified(access_token).unwrap();
    assert!(
        claims.cnf.is_none(),
        "plain Bearer token must not carry cnf claim"
    );
}

#[tokio::test]
async fn dpop_nonce_required_missing_nonce_rejected() {
    let nonce_secret = [0xAB_u8; 32];
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_dpop_nonce_secret(nonce_secret),
    );
    let dpop_key = DPopKey::generate();
    let body_json = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": &client_id,
        "client_secret": &client_secret
    });
    let proof_no_nonce = make_dpop_proof(&dpop_key, "POST", "https://hearth.local/token", None);
    let app1 = router(Arc::clone(&state));
    let resp1 = app1
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", &proof_no_nonce)
                .body(Body::from(serde_json::to_string(&body_json).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp1.status(),
        StatusCode::BAD_REQUEST,
        "DPoP without nonce at the token endpoint must be 400 (RFC 9449 §8, #626)"
    );
    let issued_nonce = resp1
        .headers()
        .get("DPoP-Nonce")
        .expect("400 response must contain DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();
    let b1 = to_bytes(resp1.into_body(), 64 * 1024).await.unwrap();
    let j1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
    assert_eq!(j1["error"].as_str().unwrap(), "use_dpop_nonce");
    let proof_with_nonce = make_dpop_proof(
        &dpop_key,
        "POST",
        "https://hearth.local/token",
        Some(&issued_nonce),
    );
    let app2 = router(Arc::clone(&state));
    let resp2 = app2
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", &proof_with_nonce)
                .body(Body::from(serde_json::to_string(&body_json).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::OK,
        "DPoP with nonce must succeed"
    );
    let b2 = to_bytes(resp2.into_body(), 1024 * 1024).await.unwrap();
    let j2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
    assert_eq!(j2["token_type"].as_str().unwrap(), "DPoP");
}

#[tokio::test]
async fn app_state_with_dpop_nonce_secret_stores_value() {
    let h = common::TestHarness::in_process().await.unwrap();
    let secret = [0xDE_u8; 32];
    let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_dpop_nonce_secret(secret);
    let now_secs = 0_i64;
    let expected = hearth::identity::dpop::current_dpop_nonce(&secret, now_secs);
    assert_eq!(state.dpop.current_nonce(now_secs), expected);
}

#[tokio::test]
async fn auto_generated_dpop_nonce_secret_is_nonzero() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();

    let secret1 = h.identity().get_realm_dpop_nonce_secret(&realm).unwrap();
    assert_ne!(
        secret1, [0u8; 32],
        "Hearth's auto-generated nonce secret must not be the zero key"
    );

    let secret2 = h.identity().get_realm_dpop_nonce_secret(&realm).unwrap();
    assert_eq!(
        secret1, secret2,
        "the nonce secret for a realm must be stable across calls"
    );
}

#[tokio::test]
async fn dpop_nonce_secret_hex_decodes_correctly() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm_a = h.create_realm();
    let realm_b = h.create_realm();

    let secret_a = h.identity().get_realm_dpop_nonce_secret(&realm_a).unwrap();
    let secret_b = h.identity().get_realm_dpop_nonce_secret(&realm_b).unwrap();

    assert_ne!(
        secret_a, secret_b,
        "each realm must receive an independent DPoP nonce secret"
    );

    let now_secs = 1_700_000_000_i64;
    let nonce = hearth::identity::dpop::current_dpop_nonce(&secret_a, now_secs);
    assert!(
        hearth::identity::dpop::is_valid_dpop_nonce(&secret_a, &nonce, now_secs),
        "a nonce minted from realm A's secret must validate against realm A"
    );
    assert!(
        !hearth::identity::dpop::is_valid_dpop_nonce(&secret_b, &nonce, now_secs),
        "realm A's nonce must not validate against realm B's independent secret"
    );
}

#[allow(clippy::similar_names)]
fn make_resource_dpop_proof(key: &DPopKey, htm: &str, htu: &str, access_token: &str) -> String {
    use ring::digest;
    let jwk = key.public_jwk_json();
    let header = serde_json::json!({"alg": "ES256", "jwk": jwk, "typ": "dpop+jwt"});
    let iat = SystemClock.now().as_secs();
    let jti = uuid::Uuid::new_v4().to_string();
    let ath_bytes = digest::digest(&digest::SHA256, access_token.as_bytes());
    let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ath_bytes.as_ref());
    let claims = serde_json::json!({"htm": htm, "htu": htu, "iat": iat, "jti": jti, "ath": ath});

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header_b64 = b64.encode(serde_json::to_string(&header).unwrap().as_bytes());
    let claims_b64 = b64.encode(serde_json::to_string(&claims).unwrap().as_bytes());
    let msg = format!("{header_b64}.{claims_b64}");
    let sig = key.sign(msg.as_bytes());
    format!("{header_b64}.{claims_b64}.{}", b64.encode(&sig))
}

#[tokio::test]
async fn dpop_cnf_bound_token_without_proof_at_resource_endpoint_is_401() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));
    let token_app = router(Arc::clone(&state));
    let resource_app = router(Arc::clone(&state));

    let dpop_key = DPopKey::generate();
    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": &client_id,
        "client_secret": &client_secret
    });

    let nonce_proof = make_dpop_proof(&dpop_key, "POST", "https://hearth.local/token", None);
    let nonce_resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", nonce_proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = nonce_resp
        .headers()
        .get("DPoP-Nonce")
        .expect("401 must carry DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();

    let token_proof = make_dpop_proof(
        &dpop_key,
        "POST",
        "https://hearth.local/token",
        Some(&nonce),
    );
    let token_resp = token_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", token_proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        token_resp.status(),
        StatusCode::OK,
        "token issuance must succeed"
    );
    let bytes = to_bytes(token_resp.into_body(), 1024 * 1024).await.unwrap();
    let token_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let access_token = token_json["access_token"].as_str().unwrap().to_string();
    assert_eq!(token_json["token_type"].as_str().unwrap(), "DPoP");

    let resp = resource_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/oauth/consents")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "cnf-bound token without DPoP proof must be rejected with 401"
    );
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["error"].as_str().unwrap(),
        "invalid_token",
        "error body must be invalid_token"
    );
    assert!(
        json["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("DPoP")),
        "error_description must indicate DPoP proof was required; got: {json}"
    );
}

#[tokio::test]
async fn dpop_cnf_bound_token_with_valid_proof_at_resource_endpoint_passes_auth() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));
    let token_app = router(Arc::clone(&state));
    let resource_app = router(Arc::clone(&state));

    let dpop_key = DPopKey::generate();
    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": &client_id,
        "client_secret": &client_secret
    });

    let nonce_proof = make_dpop_proof(&dpop_key, "POST", "https://hearth.local/token", None);
    let nonce_resp = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", nonce_proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let nonce = nonce_resp
        .headers()
        .get("DPoP-Nonce")
        .expect("401 must carry DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();

    let token_proof = make_dpop_proof(
        &dpop_key,
        "POST",
        "https://hearth.local/token",
        Some(&nonce),
    );
    let token_resp = token_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", token_proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let bytes = to_bytes(token_resp.into_body(), 1024 * 1024).await.unwrap();
    let token_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let access_token = token_json["access_token"].as_str().unwrap().to_string();

    let resource_proof = make_resource_dpop_proof(
        &dpop_key,
        "GET",
        "https://hearth.local/oauth/consents",
        &access_token,
    );
    let resp = resource_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/oauth/consents")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {access_token}"))
                .header("DPoP", resource_proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let status = resp.status();
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "client_credentials token must reach the resource endpoint and 401 on sub-parsing; got {status}"
    );

    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(
        json.get("error_description").is_none(),
        "valid DPoP proof must not be rejected by DPoP enforcement; got: {json}"
    );
}

#[tokio::test]
async fn dpop_htm_mismatch_rejected() {
    let h = common::TestHarness::in_process().await.unwrap();
    let (realm_id, client_id, client_secret) = setup_realm_and_client(&h).await;
    let app = build_app_with_key(&h, [0u8; 32]).await;

    let dpop_key = DPopKey::generate();
    let proof = make_dpop_proof(&dpop_key, "GET", "https://hearth.local/token", None);

    let body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .header("DPoP", proof)
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"].as_str().unwrap(), "invalid_dpop_proof");
}

#[tokio::test]
async fn token_endpoint_dpop_nonce_follows_the_injected_clock() {
    let fake_secs = 1_000_000_000_i64;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        fake_secs * 1_000_000,
    )));
    let h = common::TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .unwrap();
    let secret = [0x5A_u8; 32];
    let app = router(Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_dpop_nonce_secret(secret),
    ));

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"grant_type":"client_credentials"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    let nonce = resp
        .headers()
        .get("DPoP-Nonce")
        .expect("the token endpoint answers with a DPoP-Nonce")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        nonce,
        hearth::identity::dpop::current_dpop_nonce(&secret, fake_secs),
        "the nonce must come from the server clock, not the OS clock"
    );
}
