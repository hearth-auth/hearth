use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, RegisterClientRequest,
};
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

struct Fixture {
    realm_id_str: String,
    client_id: String,
    email: String,
    password: String,
}

async fn fixture(h: &common::TestHarness, label: &str, grant_types: &[&str]) -> Fixture {
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ropc-{label}-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let client = h
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: format!("ROPC {label}"),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: grant_types.iter().map(|g| (*g).to_string()).collect(),
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    let email = format!("ropc-{label}@example.com");
    let password = "HearthRopc123!".to_string();
    let user = h
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: email.clone(),
                display_name: "ROPC Test".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    h.identity()
        .set_password(
            &realm_id,
            user.id(),
            &CleartextPassword::from_string(password.clone()),
        )
        .expect("set password");

    Fixture {
        realm_id_str: realm_id.as_uuid().to_string(),
        client_id: client.client_id().as_uuid().to_string(),
        email,
        password,
    }
}

async fn post_ropc(
    app: axum::Router,
    f: &Fixture,
    password: &str,
) -> (StatusCode, serde_json::Value) {
    let body = serde_json::to_string(&serde_json::json!({
        "grant_type": "password",
        "client_id": f.client_id,
        "username": f.email,
        "password": password,
    }))
    .unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", &f.realm_id_str)
                .header("Content-Type", "application/json")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("resp");

    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    (status, json)
}

#[tokio::test]
async fn ropc_rejected_when_client_not_registered_for_password_grant() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let f = fixture(&h, "gate", &["authorization_code"]).await;

    let (status, body) = post_ropc(build_app(&h).await, &f, &f.password).await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ROPC must be rejected for a client not registered for the password grant"
    );
    assert_eq!(
        body["error"].as_str().unwrap_or(""),
        "unsupported_grant_type",
        "error must be `unsupported_grant_type`, got: {body}"
    );
    assert!(
        body["access_token"].is_null(),
        "no token may be issued: {body}"
    );
}

#[tokio::test]
async fn a_client_cannot_be_registered_or_updated_for_the_password_grant() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ropc-optin-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let request = |grants: &[&str]| RegisterClientRequest {
        client_name: "ROPC opt-in".to_string(),
        redirect_uris: vec!["https://app.example.com/cb".to_string()],
        grant_types: grants.iter().map(|g| (*g).to_string()).collect(),
        ..Default::default()
    };

    let err = h
        .identity()
        .register_client(realm.id(), &request(&["authorization_code", "password"]))
        .expect_err("registering the password grant must be refused");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidInput { .. }),
        "got: {err:?}"
    );

    let client = h
        .identity()
        .register_client(realm.id(), &request(&["authorization_code"]))
        .expect("control: a standard client registers");
    let err = h
        .identity()
        .update_client(
            realm.id(),
            client.client_id(),
            &hearth::identity::UpdateClientRequest {
                grant_types: Some(vec!["password".to_string()]),
                ..Default::default()
            },
        )
        .expect_err("updating a client to the password grant must be refused");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidInput { .. }),
        "got: {err:?}"
    );
}

#[tokio::test]
async fn ropc_refusal_is_identical_for_valid_and_invalid_passwords() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let f = fixture(&h, "oracle", &["authorization_code"]).await;

    let (good_status, good_body) = post_ropc(build_app(&h).await, &f, &f.password).await;
    let invalid_password = format!("invalid-for-{}", f.email);
    let (bad_status, bad_body) =
        post_ropc(build_app(&h).await, &f, invalid_password.as_str()).await;

    assert_eq!(
        good_status,
        StatusCode::BAD_REQUEST,
        "valid-password ROPC must be refused"
    );
    assert_eq!(
        good_status, bad_status,
        "status must not vary with password validity"
    );
    assert_eq!(
        good_body, bad_body,
        "response body must not vary with password validity: {good_body} vs {bad_body}"
    );
    assert_eq!(
        good_body["error"].as_str().unwrap_or(""),
        "unsupported_grant_type",
        "error must be `unsupported_grant_type`, got: {good_body}"
    );
}
