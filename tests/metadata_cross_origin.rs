#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::identity::CreateRealmRequest;
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

const REALM: &str = "cors-acme";
const PAGE_ORIGIN: &str = "https://app.example.com";

fn app(h: &common::TestHarness) -> axum::Router {
    router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )))
}

async fn harness() -> common::TestHarness {
    let h = common::TestHarness::in_process().await.expect("harness");
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: REALM.to_string(),
            config: None,
        })
        .expect("create realm");
    h
}

async fn cross_origin_get(
    app: &axum::Router,
    path: &str,
) -> (StatusCode, Option<String>, Option<String>) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .header("origin", PAGE_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    };
    (
        resp.status(),
        header("access-control-allow-origin"),
        header("access-control-allow-credentials"),
    )
}

#[tokio::test]
async fn every_metadata_document_answers_a_cross_origin_read() {
    let h = harness().await;
    let app = app(&h);
    for path in [
        "/.well-known/openid-configuration".to_string(),
        format!("/realms/{REALM}/.well-known/openid-configuration"),
        "/.well-known/jwks.json".to_string(),
        "/jwks".to_string(),
        "/certs".to_string(),
        format!("/realms/{REALM}/.well-known/jwks.json"),
        "/.well-known/oauth-protected-resource".to_string(),
    ] {
        let (status, allow_origin, allow_credentials) = cross_origin_get(&app, &path).await;
        assert_eq!(
            allow_origin.as_deref(),
            Some("*"),
            "GET {path} ({status}) must allow any origin"
        );
        assert_eq!(
            allow_credentials, None,
            "GET {path} must not allow credentials"
        );
    }
}

#[tokio::test]
async fn the_realm_documents_the_sdk_reads_are_served() {
    let h = harness().await;
    let app = app(&h);
    for path in [
        format!("/realms/{REALM}/.well-known/openid-configuration"),
        format!("/realms/{REALM}/.well-known/jwks.json"),
    ] {
        let (status, allow_origin, _) = cross_origin_get(&app, &path).await;
        assert_eq!(status, StatusCode::OK, "GET {path}");
        assert_eq!(allow_origin.as_deref(), Some("*"), "GET {path}");
    }
}

#[tokio::test]
async fn an_unknown_realms_error_is_readable() {
    let h = harness().await;
    let app = app(&h);
    let (status, allow_origin, _) =
        cross_origin_get(&app, "/realms/no-such-realm/.well-known/jwks.json").await;
    assert!(status.is_client_error(), "got {status}");
    assert_eq!(allow_origin.as_deref(), Some("*"));
}

#[tokio::test]
async fn a_credentialed_endpoint_gets_no_wildcard() {
    let h = harness().await;
    let app = app(&h);
    for path in ["/userinfo".to_string(), format!("/realms/{REALM}/userinfo")] {
        let (status, allow_origin, _) = cross_origin_get(&app, &path).await;
        assert_eq!(
            allow_origin, None,
            "GET {path} ({status}) must not allow other origins"
        );
    }
}
