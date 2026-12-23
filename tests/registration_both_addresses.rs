use hearth_test_support::common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::RealmId;
use hearth::identity::{CreateRealmRequest, DcrPolicy, RealmConfig};
use hearth::protocol::http::{router, AppState};
use serde_json::{json, Value};
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    name: String,
}

async fn setup() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let name = format!("reg-{}", uuid::Uuid::new_v4());
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: name.clone(),
            config: Some(RealmConfig {
                dcr_policy: Some(DcrPolicy::Open),
                ..Default::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    Fixture { h, realm, name }
}

impl Fixture {
    async fn register_at_both(&self, extra: Value) -> [(StatusCode, Value); 2] {
        let mut body = json!({
            "client_name": "Notes",
            "redirect_uris": ["https://notes.example.com/callback"],
        });
        for (name, value) in extra.as_object().expect("an object") {
            body[name] = value.clone();
        }
        let root = Request::builder()
            .uri("/register")
            .header("x-realm-id", self.realm.as_uuid().to_string());
        let realm = Request::builder().uri(format!("/realms/{}/register", self.name));
        let mut answers = Vec::new();
        for request in [root, realm] {
            let resp = router(Arc::new(AppState::new(
                self.h.identity_arc(),
                self.h.rbac_arc(),
                self.h.audit_arc(),
                self.h.clock_arc(),
            )))
            .oneshot(
                request
                    .method("POST")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
            let status = resp.status();
            assert_eq!(
                resp.headers()
                    .get("cache-control")
                    .map(axum::http::HeaderValue::as_bytes),
                Some(&b"no-store"[..]),
                "an answer that can hold a client secret must not be cached"
            );
            let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
            answers.push((status, serde_json::from_slice(&bytes).expect("JSON")));
        }
        answers.try_into().expect("two answers")
    }
}

#[tokio::test]
async fn a_plain_registration_gives_the_same_client_at_both_addresses() {
    let f = setup().await;
    let answers = f.register_at_both(json!({})).await;
    for (status, body) in &answers {
        assert_eq!(*status, StatusCode::CREATED, "{body}");
        assert_eq!(body["token_endpoint_auth_method"], "client_secret_basic");
        assert_eq!(body["client_secret_expires_at"], 0);
        assert!(body["client_secret"].is_string(), "{body}");
        assert!(body["client_id_issued_at"].is_number(), "{body}");
        assert_eq!(body["grant_types"], json!(["authorization_code"]));
        let id = body["client_id"].as_str().expect("client_id");
        let stored =
            f.h.identity()
                .get_client(&f.realm, &id.parse().expect("a client id"))
                .expect("lookup")
                .expect("stored");
        assert_eq!(stored.declared_scopes(), &[] as &[String]);
    }
    let [root, realm] = answers.map(|(_, body)| {
        let object = body.as_object().expect("an object").clone();
        object.keys().cloned().collect::<Vec<_>>()
    });
    assert_eq!(root, realm, "both answers have the same members");

    let registered =
        f.h.audit()
            .query(&AuditQuery {
                action: Some(AuditAction::ClientRegistered),
                ..AuditQuery::for_realm(f.realm.clone())
            })
            .expect("audit query");
    let dynamic = registered
        .iter()
        .filter(|event| json!(event)["metadata"]["via"] == "dynamic_registration")
        .count();
    assert_eq!(dynamic, 2, "both registrations are in the audit log");
}

#[tokio::test]
async fn metadata_that_hearth_does_not_know_is_ignored() {
    let f = setup().await;
    for extra in [
        json!({"scope": "openid"}),
        json!({"client_uri": "https://notes.example.com"}),
        json!({"contacts": ["ops@notes.example.com"]}),
        json!({"software_version": 3}),
    ] {
        for (status, body) in f.register_at_both(extra.clone()).await {
            assert_eq!(status, StatusCode::CREATED, "{extra}: {body}");
        }
    }
}

#[tokio::test]
async fn metadata_that_hearth_cannot_honour_is_refused_at_both_addresses() {
    let f = setup().await;
    for extra in [
        json!({"response_types": ["token"]}),
        json!({"grant_types": ["authorization_code", "implicit"]}),
        json!({"grant_types": []}),
        json!({"grant_types": "authorization_code"}),
        json!({"id_token_signed_response_alg": "HS256"}),
        json!({"token_endpoint_auth_method": "tls_client_auth"}),
        json!({"jwks_uri": 5}),
        json!({"dpop_bound_access_tokens": "yes"}),
        json!({"redirect_uris": []}),
    ] {
        for (status, body) in f.register_at_both(extra.clone()).await {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{extra}: {body}");
            assert_eq!(body["error"], "invalid_client_metadata", "{extra}: {body}");
        }
    }
}

#[tokio::test]
async fn a_grant_without_a_user_needs_an_administrator() {
    let f = setup().await;
    for grant in [
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    ] {
        let grants = json!({"grant_types": ["authorization_code", grant]});
        for (status, body) in f.register_at_both(grants).await {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{grant}: {body}");
            assert_eq!(body["error"], "invalid_client_metadata", "{grant}: {body}");
        }
    }
    let user_grants = json!({"grant_types": [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    ]});
    for (status, body) in f.register_at_both(user_grants).await {
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
}

#[tokio::test]
async fn a_setting_of_the_administrator_is_refused_not_ignored() {
    let f = setup().await;
    for setting in [
        json!({"require_pkce": false}),
        json!({"trust_level": "first_party"}),
        json!({"require_consent": false}),
        json!({"access_token_authorization": "EMBEDDED"}),
        json!({"declared_scopes": ["openid"]}),
        json!({"consent_spans_orgs": true}),
        json!({"mfa_required": false}),
        json!({"cors_origins": ["https://app.example.com"]}),
        json!({"trust_level": null}),
    ] {
        for (status, body) in f.register_at_both(setting.clone()).await {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{setting}: {body}");
            assert_eq!(
                body["error"], "invalid_client_metadata",
                "{setting}: {body}"
            );
            let name = setting.as_object().and_then(|s| s.keys().next());
            assert_eq!(
                body["error_description"].as_str().map(str::to_string),
                name.map(|name| format!("{name} is set by an administrator")),
                "{setting}: {body}"
            );
        }
    }
}
