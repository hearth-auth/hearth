use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{ClientId, RealmId};
use hearth::identity::{ClientTrustLevel, CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

fn register_body() -> serde_json::Value {
    serde_json::json!({
        "client_name": "Attacker App",
        "redirect_uris": ["https://evil.example.com/cb"],
        "grant_types": ["authorization_code"]
    })
}

fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

fn issue_admin_token(h: &common::TestHarness, realm: &RealmId, role_name: &str) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("{}-admin@hea1750.test", role_name.replace('.', "-")),
                display_name: "Admin".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let role = h
        .rbac()
        .get_role_by_name(realm, role_name)
        .expect("lookup role")
        .unwrap_or_else(|| panic!("seed role '{role_name}' not found"));
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string()
}

#[tokio::test]
async fn rest_post_clients_unauthenticated_rejected() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed rbac");
    let realm_id = realm.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/clients")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_string(&register_body()).unwrap()))
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "unauthenticated POST /clients must be rejected"
    );
}

#[tokio::test]
async fn rest_post_clients_admin_succeeds() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed rbac");
    let realm_id = realm.as_uuid().to_string();
    let token = issue_admin_token(&h, &realm, "hearth.clients.admin");

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/clients")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_string(&register_body()).unwrap()))
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "hearth.clients.admin must be allowed to register a client"
    );

    let body_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
    let body: serde_json::Value = serde_json::from_slice(&body_bytes).expect("json");
    assert!(body["client_id"].as_str().is_some_and(|s| !s.is_empty()));
}

async fn call(
    app: &axum::Router,
    realm: &RealmId,
    token: &str,
    (method, uri, body): (&str, &str, serde_json::Value),
) -> (StatusCode, serde_json::Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("req"),
        )
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

const FIRST_PARTY: &str = "CLIENT_TRUST_LEVEL_FIRST_PARTY";
const THIRD_PARTY: &str = "CLIENT_TRUST_LEVEL_THIRD_PARTY";

fn app_body(trust_level: &str) -> serde_json::Value {
    serde_json::json!({
        "client_name": "App",
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "client_secret_basic",
        "trust_level": trust_level,
    })
}

#[tokio::test]
async fn only_a_full_admin_creates_or_changes_a_first_party_app() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed rbac");
    let clients_admin = issue_admin_token(&h, &realm, "hearth.clients.admin");
    let full_admin = issue_admin_token(&h, &realm, "realm.admin");
    let app = build_app(&h);

    for uri in ["/clients", "/admin/applications"] {
        for (token, trust_level, expected) in [
            (&clients_admin, FIRST_PARTY, StatusCode::FORBIDDEN),
            (&clients_admin, THIRD_PARTY, StatusCode::CREATED),
            (&full_admin, FIRST_PARTY, StatusCode::CREATED),
        ] {
            let (status, _) = call(&app, &realm, token, ("POST", uri, app_body(trust_level))).await;
            assert_eq!(status, expected, "POST {uri} {trust_level}");
        }
    }

    for (trust_level, allowed) in [(FIRST_PARTY, false), (THIRD_PARTY, true)] {
        let create = ("POST", "/admin/applications", app_body(trust_level));
        let (_, created) = call(&app, &realm, &full_admin, create).await;
        let id = created["client_id"].as_str().expect("client_id");
        let client_id = ClientId::new(id.parse().expect("uuid"));
        let stored = h.identity().get_client(&realm, &client_id);
        assert_eq!(
            stored.expect("lookup").expect("stored").trust_level() == ClientTrustLevel::FirstParty,
            !allowed,
            "stored as {trust_level}"
        );
        let uri = format!("/admin/applications/{id}");
        let secret = format!("{uri}/regenerate-secret");
        let promote = serde_json::json!({"trust_level": "first_party"});
        let demote = serde_json::json!({"trust_level": "third_party"});
        let redirect = serde_json::json!({"redirect_uris": ["https://other.example.com/cb"]});
        let none = serde_json::Value::Null;

        for (method, uri, body, allowed) in [
            ("GET", &uri, &none, true),
            ("PATCH", &uri, &promote, false),
            ("PATCH", &uri, &demote, allowed),
            ("PATCH", &uri, &redirect, allowed),
            ("POST", &secret, &none, allowed),
            ("DELETE", &uri, &none, allowed),
        ] {
            let (status, answer) =
                call(&app, &realm, &clients_admin, (method, uri, body.clone())).await;
            if allowed {
                assert!(
                    status.is_success(),
                    "{trust_level} {method} {body}: {status}"
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{trust_level} {method} {body}"
                );
                assert!(
                    answer.get("client_secret").is_none(),
                    "no secret in a refusal"
                );
            }
        }
        if !allowed {
            let get = ("GET", uri.as_str(), none.clone());
            let (_, after) = call(&app, &realm, &full_admin, get).await;
            assert_eq!(
                after["redirect_uris"], created["redirect_uris"],
                "unchanged"
            );
            for (method, uri, body) in [
                ("PATCH", &uri, &redirect),
                ("POST", &secret, &none),
                ("DELETE", &uri, &none),
            ] {
                let (status, _) =
                    call(&app, &realm, &full_admin, (method, uri, body.clone())).await;
                assert!(status.is_success(), "full admin {method}: {status}");
            }
        }
    }
}

#[tokio::test]
async fn a_trust_level_is_read_by_either_name_and_anything_else_is_refused() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed rbac");
    let token = issue_admin_token(&h, &realm, "realm.admin");
    let app = build_app(&h);
    let stored = |id: &str| {
        let client_id = ClientId::new(id.parse().expect("uuid"));
        let client = h.identity().get_client(&realm, &client_id);
        client.expect("lookup").expect("stored").trust_level()
    };
    let known = [
        ("first_party", ClientTrustLevel::FirstParty),
        ("third_party", ClientTrustLevel::ThirdParty),
        (FIRST_PARTY, ClientTrustLevel::FirstParty),
        (THIRD_PARTY, ClientTrustLevel::ThirdParty),
    ];
    let unknown = [
        serde_json::json!("firstparty"),
        serde_json::json!("FIRST_PARTY"),
        serde_json::json!("CLIENT_TRUST_LEVEL_UNSPECIFIED"),
        serde_json::json!(""),
        serde_json::json!(3),
    ];

    let mut id = String::new();
    for uri in ["/clients", "/admin/applications"] {
        for (name, level) in known {
            let (status, created) = call(&app, &realm, &token, ("POST", uri, app_body(name))).await;
            assert_eq!(status, StatusCode::CREATED, "POST {uri} {name}: {created}");
            id = created["client_id"]
                .as_str()
                .expect("client_id")
                .to_string();
            assert_eq!(stored(&id), level, "POST {uri} {name}");
        }
        for value in &unknown {
            let mut body = app_body("");
            body["trust_level"] = value.clone();
            let (status, answer) = call(&app, &realm, &token, ("POST", uri, body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "POST {uri} {value}");
            assert_eq!(answer["error"], "invalid_request", "POST {uri} {value}");
        }
    }

    let uri = format!("/admin/applications/{id}");
    for (name, level) in known {
        let body = serde_json::json!({ "trust_level": name });
        let (status, answer) = call(&app, &realm, &token, ("PATCH", &uri, body)).await;
        assert_eq!(status, StatusCode::OK, "PATCH {name}: {answer}");
        assert_eq!(stored(&id), level, "PATCH {name}");
    }
    for value in &unknown[..4] {
        let body = serde_json::json!({"trust_level": value, "client_name": "Renamed"});
        let (status, answer) = call(&app, &realm, &token, ("PATCH", &uri, body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "PATCH {value}");
        assert_eq!(answer["error"], "invalid_request", "PATCH {value}");
    }
    let client_id = ClientId::new(id.parse().expect("uuid"));
    let client = h.identity().get_client(&realm, &client_id);
    let client = client.expect("lookup").expect("stored");
    assert_eq!(
        client.client_name(),
        "App",
        "a refused change stores nothing"
    );
}
