use hearth_test_support::common;

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use hearth::core::{Clock, SystemClock};
use hearth::identity::{CreateRealmRequest, CreateUserRequest};
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

fn token_endpoint_proof(key: &EcdsaKeyPair, htu: &str, nonce: Option<&str>) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let public = key.public_key().as_ref();
    let jwk = serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": b64.encode(&public[1..33]),
        "y": b64.encode(&public[33..65]),
    });
    let header = serde_json::json!({"alg": "ES256", "jwk": jwk, "typ": "dpop+jwt"});
    let iat = SystemClock.now().as_secs();
    let mut claims = serde_json::json!({
        "htm": "POST", "htu": htu, "iat": iat, "jti": uuid::Uuid::new_v4().to_string(),
    });
    if let Some(n) = nonce {
        claims["nonce"] = serde_json::Value::String(n.to_string());
    }
    let msg = format!(
        "{}.{}",
        b64.encode(serde_json::to_vec(&header).unwrap()),
        b64.encode(serde_json::to_vec(&claims).unwrap())
    );
    let sig = key.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
    format!("{msg}.{}", b64.encode(sig.as_ref()))
}

#[tokio::test]
async fn magic_link_grant_binds_its_token_to_a_proved_key() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ml-type-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    h.identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "type@magic.test".into(),
                display_name: "Magic".into(),
                ..Default::default()
            },
        )
        .expect("create user");
    let minted = h
        .identity()
        .request_magic_link(&realm, "type@magic.test")
        .expect("mint magic link");

    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));
    let htu = h.identity().oidc_discovery().token_endpoint;
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let link_app = h
        .identity()
        .register_client(
            &realm,
            &hearth::identity::RegisterClientRequest {
                client_name: "Link App".into(),
                grant_types: vec!["authorization_code".into()],
                redirect_uris: vec!["https://app.example.com/cb".into()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("application");
    let body = serde_json::json!({
        "grant_type": "urn:hearth:grant-type:magic-link",
        "token": minted.token(),
        "client_id": link_app.client_id().as_uuid().to_string(),
    })
    .to_string();
    let send = |proof: String| {
        router(Arc::clone(&state)).oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("x-realm-id", realm.as_uuid().to_string())
                .header("content-type", "application/json")
                .header("dpop", proof)
                .body(Body::from(body.clone()))
                .unwrap(),
        )
    };

    let first = send(token_endpoint_proof(&key, &htu, None)).await.unwrap();
    let nonce = first
        .headers()
        .get("DPoP-Nonce")
        .expect("DPoP-Nonce header")
        .to_str()
        .unwrap()
        .to_string();

    let resp = send(token_endpoint_proof(&key, &htu, Some(&nonce)))
        .await
        .unwrap();
    let status = resp.status();
    let json: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::OK, "magic-link grant; body {json}");

    let access = json["access_token"].as_str().expect("access_token");
    let claims = h.identity().validate_token(&realm, access).expect("valid");
    assert!(
        claims.cnf.is_some(),
        "the token is bound to the key of the proof"
    );
    assert_eq!(
        json["token_type"].as_str(),
        Some("DPoP"),
        "a bound token must be announced as DPoP; body {json}"
    );
}
