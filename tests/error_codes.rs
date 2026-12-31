#![cfg(feature = "dev-endpoints")]

use hearth_test_support::common;

use std::sync::Arc;

use hearth::core::{Clock, SystemClock};
use hearth::identity::tokens::{Audience, JwtAssertionClaims};
use hearth::identity::{IdentityEngine, SigningKey};
use hearth::protocol::http::{router, AppState};
use serde_json::Value;
use tokio::net::TcpListener;

const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn now_secs() -> i64 {
    SystemClock.now().as_secs()
}

fn make_assertion(key: &SigningKey, client_id: &str, audience: &str) -> String {
    let now = now_secs();
    let claims = JwtAssertionClaims {
        iss: client_id.to_string(),
        sub: client_id.to_string(),
        aud: Audience::single(audience.to_string()),
        exp: now + 300,
        jti: Some(uuid::Uuid::new_v4().to_string()),
        iat: Some(now),
        nbf: None,
    };
    key.issue_assertion_jwt(&claims).expect("sign assertion")
}

async fn start_server() -> (
    String,
    Arc<dyn IdentityEngine>,
    tokio::sync::oneshot::Sender<()>,
) {
    let harness = common::TestHarness::in_process()
        .await
        .expect("in-process harness");

    let identity = harness.identity_arc();

    let state = Arc::new(AppState::new_dev(
        Arc::clone(&identity),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind random port");
    let port = listener.local_addr().expect("local addr").port();

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _harness = harness;
        axum::serve(
            listener,
            router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            rx.await.ok();
        })
        .await
        .ok();
    });

    (format!("http://127.0.0.1:{port}"), identity, tx)
}

async fn bootstrap(base: &str) -> (String, String) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/admin/bootstrap"))
        .send()
        .await
        .expect("bootstrap")
        .json::<Value>()
        .await
        .expect("parse bootstrap");

    let realm_id = resp["realm_id"].as_str().expect("realm_id").to_string();
    let token = resp["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    (realm_id, token)
}

#[tokio::test]
async fn token_exchange_bad_code_returns_invalid_grant_code() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, _) = bootstrap(&base).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "grant_type": "authorization_code",
            "code": "not-a-real-code",
            "redirect_uri": "https://example.com/cb",
            "client_id": uuid::Uuid::new_v4().to_string()
        }))
        .send()
        .await
        .expect("token exchange");

    assert_eq!(resp.status().as_u16(), 400);
    let body: Value = resp.json().await.expect("parse body");
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_INVALID_GRANT"),
        "expected HEARTH_INVALID_GRANT, got: {body}"
    );
    assert!(
        body["error"].as_str().is_some(),
        "error field must be present"
    );
}

#[tokio::test]
async fn admin_create_user_duplicate_email_returns_error_code() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, token) = bootstrap(&base).await;

    let client = reqwest::Client::new();
    let body = serde_json::json!({
        "email": "dup@example.com",
        "display_name": "Dup Test"
    });

    let first = client
        .post(format!("{base}/admin/users"))
        .header("X-Realm-ID", &realm_id)
        .header("Authorization", format!("Bearer {token}"))
        .json(&body)
        .send()
        .await
        .expect("first create");
    assert_eq!(first.status().as_u16(), 201, "first create must succeed");

    let second = client
        .post(format!("{base}/admin/users"))
        .header("X-Realm-ID", &realm_id)
        .header("Authorization", format!("Bearer {token}"))
        .json(&body)
        .send()
        .await
        .expect("duplicate create");

    assert_eq!(second.status().as_u16(), 409);
    let second_body: Value = second.json().await.expect("parse body");
    assert_eq!(
        second_body["error_code"].as_str(),
        Some("HEARTH_DUPLICATE_EMAIL"),
        "expected HEARTH_DUPLICATE_EMAIL, got: {second_body}"
    );
    assert!(
        second_body["error"].as_str().is_some(),
        "error field must be present"
    );
}

#[tokio::test]
async fn reserved_and_in_use_emails_answer_the_same_body() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, token) = bootstrap(&base).await;
    let client = reqwest::Client::new();

    let create = |email: &'static str| {
        client
            .post(format!("{base}/admin/users"))
            .header("X-Realm-ID", &realm_id)
            .header("Authorization", format!("Bearer {token}"))
            .json(&serde_json::json!({"email": email, "display_name": "Mail"}))
            .send()
    };

    assert_eq!(
        create("in-use@example.com")
            .await
            .expect("request")
            .status(),
        201
    );
    let doomed = create("reserved@example.com").await.expect("request");
    assert_eq!(doomed.status(), 201);
    let doomed: Value = doomed.json().await.expect("request");
    let doomed_id = doomed["id"].as_str().expect("created user id").to_string();
    let deleted = client
        .delete(format!("{base}/admin/users/{doomed_id}"))
        .header("X-Realm-ID", &realm_id)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("request");
    assert!(
        deleted.status().is_success(),
        "delete: {}",
        deleted.status()
    );

    let in_use = create("in-use@example.com").await.expect("request");
    let reserved = create("reserved@example.com").await.expect("request");
    let (in_use_status, reserved_status) = (in_use.status(), reserved.status());
    let in_use_body = in_use.bytes().await.expect("request");
    let reserved_body = reserved.bytes().await.expect("request");

    assert_eq!(in_use_status.as_u16(), 409);
    assert_eq!(
        reserved_status, in_use_status,
        "a reserved address must answer the in-use status"
    );
    assert_eq!(
        String::from_utf8_lossy(&reserved_body),
        String::from_utf8_lossy(&in_use_body),
        "a reserved address must answer the in-use body byte for byte"
    );
    assert_eq!(
        hearth::identity::IdentityError::EmailReserved.to_string(),
        hearth::identity::IdentityError::DuplicateEmail.to_string(),
        "the two errors must also read the same wherever their text is shown"
    );
}

#[tokio::test]
async fn client_credentials_unknown_client_returns_401_and_error_code() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, _) = bootstrap(&base).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "grant_type": "client_credentials",
            "client_id": uuid::Uuid::new_v4().to_string(),
            "client_secret": "not-a-real-secret"
        }))
        .send()
        .await
        .expect("client credentials request");

    assert_eq!(resp.status().as_u16(), 401);
    let body: Value = resp.json().await.expect("parse body");
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_INVALID_CLIENT"),
        "expected HEARTH_INVALID_CLIENT, got: {body}"
    );
    assert!(
        body["error"].as_str().is_some(),
        "error field must be present"
    );
}

#[tokio::test]
async fn private_key_jwt_unknown_client_returns_401() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, _) = bootstrap(&base).await;

    let key = SigningKey::generate().expect("generate key");
    let nonexistent_client_id = uuid::Uuid::new_v4().to_string();
    let aud = format!("{base}/token");
    let assertion = make_assertion(&key, &nonexistent_client_id, &aud);

    let resp = reqwest::Client::new()
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "grant_type": "client_credentials",
            "client_id": nonexistent_client_id,
            "client_assertion_type": CLIENT_ASSERTION_TYPE,
            "client_assertion": assertion,
        }))
        .send()
        .await
        .expect("private_key_jwt request");

    assert_eq!(
        resp.status().as_u16(),
        401,
        "non-existent client via private_key_jwt must return 401, not {}",
        resp.status().as_u16()
    );
    let body: Value = resp.json().await.expect("parse body");
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_INVALID_CLIENT"),
        "expected HEARTH_INVALID_CLIENT, got: {body}"
    );
    assert!(
        body["error"].as_str().is_some(),
        "error field must be present"
    );
}

#[tokio::test]
async fn error_response_always_contains_error_code_field() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, _) = bootstrap(&base).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "grant_type": "authorization_code",
            "code": "bad-code",
            "redirect_uri": "https://example.com",
            "client_id": uuid::Uuid::new_v4().to_string()
        }))
        .send()
        .await
        .expect("request");

    let body: Value = resp.json().await.expect("parse body");
    assert!(
        body.get("error_code").is_some(),
        "error_code field must always be present (got: {body})"
    );
    assert!(
        body.get("error").is_some(),
        "error field must always be present (got: {body})"
    );
}

#[tokio::test]
async fn token_exchange_unknown_grant_type_returns_error_code() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, _) = bootstrap(&base).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "grant_type": "urn:example:unsupported_grant",
            "client_id": uuid::Uuid::new_v4().to_string(),
            "code": "whatever"
        }))
        .send()
        .await
        .expect("request");

    assert_eq!(resp.status().as_u16(), 400);
    let body: Value = resp.json().await.expect("parse body");
    assert_eq!(
        body["error_code"].as_str(),
        Some("HEARTH_UNSUPPORTED_GRANT_TYPE"),
        "expected HEARTH_UNSUPPORTED_GRANT_TYPE, got: {body}"
    );
}

#[tokio::test]
async fn token_exchange_password_grant_returns_unsupported() {
    let (base, _identity, _shutdown) = start_server().await;
    let (realm_id, _) = bootstrap(&base).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/token"))
        .header("X-Realm-ID", &realm_id)
        .json(&serde_json::json!({
            "grant_type": "password",
            "client_id": uuid::Uuid::new_v4().to_string(),
            "username": "user@example.com",
            "password": "hunter2"
        }))
        .send()
        .await
        .expect("request");

    assert_eq!(
        resp.status().as_u16(),
        400,
        "ROPC password grant must be rejected"
    );
    let body: Value = resp.json().await.expect("parse body");
    assert_eq!(
        body["error"].as_str(),
        Some("unsupported_grant_type"),
        "expected unsupported_grant_type, got: {body}"
    );
    assert!(
        body.get("access_token").is_none(),
        "ROPC must never mint a token, got: {body}"
    );
}

#[tokio::test]
async fn realm_token_exchange_password_grant_returns_unsupported() {
    let (base, _identity, _shutdown) = start_server().await;
    let _ = bootstrap(&base).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/realms/dev-realm/token"))
        .json(&serde_json::json!({
            "grant_type": "password",
            "client_id": uuid::Uuid::new_v4().to_string(),
            "username": "user@example.com",
            "password": "hunter2"
        }))
        .send()
        .await
        .expect("request");

    assert_eq!(
        resp.status().as_u16(),
        400,
        "ROPC password grant must be rejected on realm-scoped endpoint"
    );
    let body: Value = resp.json().await.expect("parse body");
    let error = body["error"].as_str().unwrap_or("");
    assert!(
        error.contains("unsupported"),
        "expected unsupported error, got: {body}"
    );
    assert!(
        body.get("access_token").is_none(),
        "ROPC must never mint a token, got: {body}"
    );
}
