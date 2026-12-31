use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{RealmId, UserId};
use hearth::identity::{CreateUserRequest, SessionContext, UpdateUserRequest};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

fn build_app(h: &common::TestHarness) -> axum::Router {
    router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )))
}

fn admin_token(h: &common::TestHarness, realm: &RealmId) -> String {
    admin_token_with_email(h, realm, "admin@ra-test.example")
}

fn admin_token_with_email(h: &common::TestHarness, realm: &RealmId, email: &str) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.into(),
                display_name: "Admin".into(),
                first_name: "Admin".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create admin");

    let role = h
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .expect("lookup")
        .expect("realm.admin seeded");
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
        .expect("assign admin role");

    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string()
}

fn non_admin_token(h: &common::TestHarness, realm: &RealmId) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: "nonadmin@ra-test.example".into(),
                display_name: "Non-Admin".into(),
                first_name: "Non".into(),
                last_name: "Admin".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create non-admin");

    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string()
}

fn create_target_user(h: &common::TestHarness, realm: &RealmId) -> String {
    create_target_user_with_email(h, realm, "target@ra-test.example")
}

fn create_target_user_with_email(h: &common::TestHarness, realm: &RealmId, email: &str) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.into(),
                display_name: "Target User".into(),
                first_name: "Target".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create target user");
    user.id().as_uuid().to_string()
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body bytes");
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

#[tokio::test]
async fn assign_adds_action_to_user() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let uid = create_target_user(&h, &realm);
    let realm_uuid = realm.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{realm_uuid}/users/{uid}/required-actions"
                ))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    let actions = body["required_actions"]
        .as_array()
        .expect("required_actions array");
    assert!(
        actions.iter().any(|v| v.as_str() == Some("VERIFY_EMAIL")),
        "VERIFY_EMAIL must appear in required_actions; got {actions:?}"
    );
}

#[tokio::test]
async fn remove_removes_action_from_user() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let uid = create_target_user(&h, &realm);
    let realm_uuid = realm.as_uuid().to_string();
    let app = build_app(&h);

    app.clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{realm_uuid}/users/{uid}/required-actions"
                ))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#))
                .expect("build"),
        )
        .await
        .expect("assign");

    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{realm_uuid}/users/{uid}/required-actions"
                ))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":[],"remove":["VERIFY_EMAIL"]}"#))
                .expect("build"),
        )
        .await
        .expect("remove");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    let actions = body["required_actions"].as_array();
    let is_empty = actions.is_none_or(Vec::is_empty);
    assert!(
        is_empty,
        "required_actions must be empty after remove; got {body:?}"
    );
}

#[tokio::test]
async fn non_admin_gets_403() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = non_admin_token(&h, &realm);
    let uid = create_target_user(&h, &realm);
    let realm_uuid = realm.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{realm_uuid}/users/{uid}/required-actions"
                ))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#))
                .expect("build"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "non-admin must receive 403"
    );
}

#[tokio::test]
async fn unknown_action_type_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let uid = create_target_user(&h, &realm);
    let realm_uuid = realm.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{realm_uuid}/users/{uid}/required-actions"
                ))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":["UNKNOWN_ACTION"],"remove":[]}"#))
                .expect("build"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "unknown action type must return 400"
    );
    let body = body_json(resp).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|s| s.contains("UNKNOWN_ACTION")),
        "error message must mention the bad value; got {body:?}"
    );
}

#[tokio::test]
async fn assign_action_emits_required_action_assigned_audit_event() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let uid = create_target_user(&h, &realm);
    let realm_uuid = realm.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{realm_uuid}/users/{uid}/required-actions"
                ))
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK, "PATCH must succeed");

    let events = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::RequiredActionAssigned),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("audit query");

    let matched = events.iter().any(|e| {
        e.action == AuditAction::RequiredActionAssigned
            && e.resource_id == uid
            && e.metadata
                .as_ref()
                .and_then(|m| m.get("action_type"))
                .and_then(|v| v.as_str())
                == Some("VERIFY_EMAIL")
    });
    assert!(
        matched,
        "RequiredActionAssigned(VERIFY_EMAIL) must be in audit log; events: {events:?}"
    );
}

#[tokio::test]
async fn cross_realm_patch_user_required_actions_is_forbidden() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_a = h.create_realm();
    h.rbac().seed_realm(&realm_a).expect("seed realm_a");

    let realm_b = h.create_realm();
    h.rbac().seed_realm(&realm_b).expect("seed realm_b");

    let admin_a_token = admin_token_with_email(&h, &realm_a, "bola-admin-a@ra-test.example");
    let uid_b = create_target_user_with_email(&h, &realm_b, "bola-target-b@ra-test.example");

    let realm_a_uuid = realm_a.as_uuid().to_string();
    let target_realm_uuid = realm_b.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/admin/realms/{target_realm_uuid}/users/{uid_b}/required-actions"
                ))
                .header("Authorization", format!("Bearer {admin_a_token}"))
                .header("X-Realm-ID", realm_a_uuid)
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "realm-A admin must not modify users in realm-B (cross-realm BOLA)"
    );
}

#[tokio::test]
async fn cross_realm_patch_realm_config_is_forbidden() {
    let h = common::TestHarness::in_process().await.expect("harness");

    let realm_a = h.create_realm();
    h.rbac().seed_realm(&realm_a).expect("seed realm_a");

    let realm_b = h.create_realm();
    h.rbac().seed_realm(&realm_b).expect("seed realm_b");

    let admin_a_token = admin_token_with_email(&h, &realm_a, "bola-cfg-admin-a@ra-test.example");

    let realm_a_uuid = realm_a.as_uuid().to_string();
    let target_realm_uuid = realm_b.as_uuid().to_string();

    let app = build_app(&h);
    let resp = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/admin/realms/{target_realm_uuid}/config"))
                .header("Authorization", format!("Bearer {admin_a_token}"))
                .header("X-Realm-ID", realm_a_uuid)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"default_required_actions":["VERIFY_EMAIL"]}"#,
                ))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "realm-A admin must not modify config of realm-B (cross-realm BOLA)"
    );
}

#[tokio::test]
async fn a_registered_client_gets_a_client_credentials_token() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let realm_uuid = realm.as_uuid().to_string();
    let app = build_app(&h);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/clients")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{"client_name":"hearth-loadtest-cc","grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_basic"}"#,
                ))
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let reg = body_json(resp).await;
    let cc_client_id = reg["client_id"].as_str().expect("client_id").to_string();
    let cc_secret = reg["client_secret"]
        .as_str()
        .expect("a generated client_secret")
        .to_string();
    assert_ne!(cc_secret, "");

    let token_body = serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": cc_client_id,
        "client_secret": cc_secret,
        "scope": "openid",
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", realm_uuid.clone())
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&token_body).expect("serialize"),
                ))
                .expect("build"),
        )
        .await
        .expect("oneshot");
    let status = resp.status();
    let tok = body_json(resp).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "client_credentials mint over POST /token must succeed; body={tok}"
    );
    assert!(
        tok["access_token"].as_str().is_some_and(|s| !s.is_empty()),
        "POST /token must return a signed access token: {tok}"
    );
}

#[tokio::test]
async fn assigning_email_codes_ends_the_switch_that_turned_them_off() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = admin_token(&h, &realm);
    let uid = create_target_user(&h, &realm);
    let user = UserId::new(uid.parse().expect("user ID"));
    let off = UpdateUserRequest {
        email_codes_off: Some(true),
        ..Default::default()
    };
    h.identity().update_user(&realm, &user, &off).expect("off");

    for (action, still_off) in [("VERIFY_EMAIL", true), ("ENROLL_EMAIL_OTP", false)] {
        let request = Request::builder()
            .method("PATCH")
            .uri(format!(
                "/admin/realms/{}/users/{uid}/required-actions",
                realm.as_uuid()
            ))
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Content-Type", "application/json")
            .body(Body::from(format!(r#"{{"add":["{action}"],"remove":[]}}"#)));
        let answer = build_app(&h).oneshot(request.expect("request")).await;
        assert_eq!(answer.expect("response").status(), StatusCode::OK);
        let user = h.identity().get_user(&realm, &user).expect("get user");
        assert_eq!(user.expect("user").email_codes_off(), still_off, "{action}");
    }
}
