use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

async fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

async fn fetch_jwks(app: &axum::Router, path: &str) -> serde_json::Value {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "GET {path}");
    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    serde_json::from_slice(&body_bytes).expect("JWKS JSON")
}

#[tokio::test]
async fn certs_publishes_only_the_algorithm_hearth_signs_with() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = build_app(&h).await;

    let body = fetch_jwks(&app, "/certs").await;

    let keys = body["keys"].as_array().expect("keys array");
    assert!(!keys.is_empty(), "JWKS must not be empty");
    let algs: Vec<&str> = keys
        .iter()
        .map(|k| k["alg"].as_str().unwrap_or_default())
        .collect();

    assert!(
        algs.contains(&"EdDSA"),
        "JWKS must include EdDSA (the signer); got {algs:?}"
    );
    assert!(
        algs.iter().all(|a| *a == "EdDSA"),
        "JWKS must publish only algorithms Hearth signs with; got {algs:?}"
    );

    for entry in keys {
        assert!(entry["kty"].as_str().is_some(), "kty required");
        assert!(entry["kid"].as_str().is_some(), "kid required");
        assert_eq!(entry["use"].as_str(), Some("sig"), "use must be sig");
        assert!(entry["alg"].as_str().is_some(), "alg required");
    }

    for entry in keys {
        assert_eq!(entry["kty"].as_str(), Some("OKP"));
        assert_eq!(entry["crv"].as_str(), Some("Ed25519"));
        let x = entry["x"].as_str().expect("OKP entry must include x");
        let decoded = URL_SAFE_NO_PAD.decode(x).expect("x is base64url");
        assert_eq!(decoded.len(), 32, "Ed25519 public key is 32 bytes");
        assert!(entry.get("y").is_none_or(serde_json::Value::is_null));
        assert!(entry.get("n").is_none_or(serde_json::Value::is_null));
        assert!(entry.get("e").is_none_or(serde_json::Value::is_null));
    }
}

#[tokio::test]
async fn global_jwks_includes_system_realm_signing_key() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = build_app(&h).await;

    let sys = hearth::core::RealmId::new(uuid::Uuid::nil());
    let realm_doc = h.identity().realm_jwks(&sys).expect("system realm JWKS");
    assert!(
        !realm_doc.keys.is_empty(),
        "system realm must have at least one signing key"
    );
    let sys_kid = &realm_doc.keys[0].kid;

    let global = fetch_jwks(&app, "/.well-known/jwks.json").await;
    let global_keys = global["keys"].as_array().expect("keys array");
    let found = global_keys
        .iter()
        .any(|k| k["kid"].as_str() == Some(sys_kid.as_str()));
    assert!(
        found,
        "global JWKS must contain system-realm kid '{sys_kid}' so \
         bootstrap tokens can be verified"
    );
}

#[tokio::test]
async fn jwks_aliases_return_same_document() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = build_app(&h).await;

    let certs = fetch_jwks(&app, "/certs").await;
    let jwks = fetch_jwks(&app, "/jwks").await;
    let well_known = fetch_jwks(&app, "/.well-known/jwks.json").await;

    assert_eq!(certs, jwks, "/certs and /jwks must match");
    assert_eq!(
        certs, well_known,
        "/certs and /.well-known/jwks.json must match"
    );
}

#[tokio::test]
async fn jwt_kid_header_matches_a_jwks_entry() {
    use hearth::identity::{verify_token_signature, CreateUserRequest, SessionContext};

    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_id = h.create_realm();

    let user = h
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("kid-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Kid Match Test".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let session = h
        .identity()
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = h
        .identity()
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let header_b64 = pair
        .access_token()
        .split('.')
        .next()
        .expect("access token has header segment");
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .expect("decode JWT header");
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).expect("parse JWT header");
    let token_kid = header["kid"].as_str().expect("JWT must carry kid");

    let jwks_doc = h
        .identity()
        .realm_jwks(&realm_id)
        .expect("realm_jwks must succeed");
    let jwks = serde_json::to_value(&jwks_doc).expect("jwks to json");
    let keys = jwks["keys"].as_array().expect("keys array");

    let matched = keys
        .iter()
        .find(|j| j["kid"].as_str() == Some(token_kid))
        .unwrap_or_else(|| {
            panic!(
                "no JWKS entry with kid {token_kid}; JWKS kids = {:?}",
                keys.iter().map(|j| j["kid"].as_str()).collect::<Vec<_>>()
            )
        });

    assert_eq!(matched["alg"].as_str(), Some("EdDSA"));

    let x_b64 = matched["x"].as_str().expect("Ed25519 JWK x");
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(x_b64)
        .expect("decode Ed25519 pubkey");
    verify_token_signature(pair.access_token(), &pub_bytes)
        .expect("token must verify under matched JWKS entry");
}
