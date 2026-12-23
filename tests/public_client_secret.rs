use hearth_test_support::common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use data_encoding::BASE64;
use hearth::identity::{ClientTrustLevel, CreateRealmRequest, RegisterClientRequest};
use hearth::protocol::http::{router, AppState};
use serde_json::Value;
use tower::ServiceExt as _;

const REDIRECT_URI: &str = "https://app.example.com/callback";

const REQUESTS: [(&str, &[(&str, &str)]); 5] = [
    (
        "token",
        &[
            ("grant_type", "authorization_code"),
            ("code", "unknown"),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", "unknown"),
        ],
    ),
    (
        "token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", "unknown"),
        ],
    ),
    (
        "token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", "unknown"),
        ],
    ),
    ("revoke", &[("token", "unknown")]),
    ("device_authorization", &[("scope", "openid")]),
];

#[derive(Clone, Copy, Debug)]
enum Secret {
    Absent,
    EmptyBasic,
    Basic,
    Body,
}

#[tokio::test]
async fn a_public_client_that_sends_a_secret_is_refused_everywhere() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm_name = format!("public-secret-{}", uuid::Uuid::new_v4());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "public app".into(),
                redirect_uris: vec![REDIRECT_URI.into()],
                grant_types: vec![
                    "authorization_code".into(),
                    "refresh_token".into(),
                    "urn:ietf:params:oauth:grant-type:device_code".into(),
                ],
                trust_level: ClientTrustLevel::FirstParty,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .as_uuid()
        .to_string();
    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));
    for prefix in [String::new(), format!("/realms/{realm_name}")] {
        for (path, fields) in REQUESTS {
            for secret in [
                Secret::Absent,
                Secret::EmptyBasic,
                Secret::Basic,
                Secret::Body,
            ] {
                let mut form = fields.to_vec();
                form.push(("client_id", &client));
                let mut request = Request::post(format!("{prefix}/{path}"))
                    .header("x-realm-id", realm.as_uuid().to_string())
                    .header("content-type", "application/x-www-form-urlencoded");
                let password = match secret {
                    Secret::Absent => None,
                    Secret::Body => {
                        form.push(("client_secret", "made-up"));
                        None
                    }
                    Secret::EmptyBasic => Some(""),
                    Secret::Basic => Some("made-up"),
                };
                if let Some(password) = password {
                    let pair = BASE64.encode(format!("{client}:{password}").as_bytes());
                    request = request.header("authorization", format!("Basic {pair}"));
                }
                let resp = app
                    .clone()
                    .oneshot(
                        request
                            .body(Body::from(serde_urlencoded::to_string(form).expect("form")))
                            .expect("request"),
                    )
                    .await
                    .expect("response");
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
                let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
                let refused =
                    status == StatusCode::UNAUTHORIZED && body["error"] == "invalid_client";
                assert_eq!(
                    refused,
                    matches!(secret, Secret::Basic | Secret::Body),
                    "{prefix}/{path} {fields:?} {secret:?}: {status} {body}"
                );
            }
        }
    }
}
