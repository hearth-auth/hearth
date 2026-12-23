use hearth_test_support::common;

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
        format!("/.well-known/oauth-protected-resource/realms/{REALM}"),
        format!("/.well-known/oauth-authorization-server/realms/{REALM}"),
        format!("/.well-known/openid-configuration/realms/{REALM}"),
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

async fn document(app: &axum::Router, path: &str) -> serde_json::Value {
    let request = Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("request");
    let resp = app.clone().oneshot(request).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "GET {path}");
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("a JSON document")
}

#[tokio::test]
async fn every_discovery_address_of_a_realm_leads_to_the_same_issuer() {
    let h = harness().await;
    let app = app(&h);
    let discovery = document(
        &app,
        &format!("/realms/{REALM}/.well-known/openid-configuration"),
    )
    .await;
    for path in [
        format!("/.well-known/oauth-authorization-server/realms/{REALM}"),
        format!("/.well-known/openid-configuration/realms/{REALM}"),
    ] {
        assert_eq!(document(&app, &path).await, discovery, "GET {path}");
    }
    for path in [
        format!("/.well-known/oauth-protected-resource/realms/{REALM}"),
        "/.well-known/oauth-protected-resource".to_string(),
    ] {
        assert_eq!(
            document(&app, &path).await["authorization_servers"],
            serde_json::json!([discovery["issuer"]]),
            "GET {path}"
        );
    }
}

#[tokio::test]
async fn the_server_document_names_the_default_realm_when_there_are_several() {
    let h = harness().await;
    let name = "metadata-default";
    h.identity()
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: name.to_string(),
            config: None,
        })
        .expect("second realm");
    let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_default_realm(Some(name.to_string()));
    let app = router(Arc::new(state));
    let server =
        &document(&app, "/.well-known/oauth-protected-resource").await["authorization_servers"][0];
    assert!(
        server
            .as_str()
            .is_some_and(|issuer| issuer.ends_with("/realms/metadata-default")),
        "{server}"
    );
}

#[tokio::test]
async fn a_browser_app_registers_itself_and_then_reads_token_answers() {
    let h = harness().await;
    let mut realm = h
        .identity()
        .get_realm_by_name(REALM)
        .expect("lookup")
        .expect("realm")
        .config()
        .clone();
    realm.dcr_policy = Some(hearth::identity::DcrPolicy::Open);
    let id = h
        .identity()
        .get_realm_by_name(REALM)
        .expect("lookup")
        .expect("realm")
        .id()
        .clone();
    h.identity()
        .update_realm(
            &id,
            &hearth::identity::UpdateRealmRequest {
                config: Some(realm),
                ..hearth::identity::UpdateRealmRequest::default()
            },
        )
        .expect("open registration");
    let app = app(&h);
    let send = |method: &'static str, path: String, body: String| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("Origin", PAGE_ORIGIN)
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .expect("request");
        app.clone().oneshot(request)
    };
    let register = format!("/realms/{REALM}/register");
    let resp = send("OPTIONS", register.clone(), String::new())
        .await
        .expect("preflight");
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let metadata = serde_json::json!({
        "client_name": "Browser app",
        "redirect_uris": [format!("{PAGE_ORIGIN}/cb")],
        "token_endpoint_auth_method": "none",
    });
    let resp = send("POST", register, metadata.to_string())
        .await
        .expect("registration");
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(resp.headers()["access-control-allow-origin"], "*");
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&bytes).expect("client");

    let refused = serde_json::json!({
        "grant_type": "authorization_code",
        "client_id": client["client_id"],
        "code": "none",
    });
    let resp = send(
        "POST",
        format!("/realms/{REALM}/token"),
        refused.to_string(),
    )
    .await
    .expect("token answer");
    assert_eq!(resp.headers()["access-control-allow-origin"], PAGE_ORIGIN);
}
