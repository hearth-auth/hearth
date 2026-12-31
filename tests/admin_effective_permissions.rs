use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::RealmId;
use hearth::identity::{CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use tower::ServiceExt as _;

fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

fn issue_token_for(
    harness: &common::TestHarness,
    realm: &RealmId,
    email: &str,
    with_admin: bool,
) -> (String, String) {
    let user = harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.into(),
                display_name: "T".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let user_id = user.id().as_uuid().to_string();

    if with_admin {
        let role = harness
            .rbac()
            .get_role_by_name(realm, "realm.admin")
            .expect("lookup")
            .expect("seeded");
        harness
            .rbac()
            .assign_role(
                realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.id().clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign admin");
    }

    let session = harness
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    let token = harness
        .identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string();

    (token, user_id)
}

#[tokio::test]
async fn happy_path_returns_effective_permissions() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let target_user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "target@example.com".into(),
                display_name: "Target".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create target user");
    let doc_perm = Permission::new("docs.view").expect("valid perm");
    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "docs.viewer".into(),
                description: None,
                permissions: vec![doc_perm.clone()],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(target_user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let (admin_token, _) = issue_token_for(&h, &realm, "admin@example.com", true);
    let app = build_app(&h);
    let uri = format!(
        "/admin/users/{}/effective-permissions",
        target_user.id().as_uuid()
    );

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("Authorization", format!("Bearer {admin_token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1_000_000).await.expect("bytes");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");

    let roles: Vec<&str> = body["roles"]
        .as_array()
        .expect("roles array")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    let perms: Vec<&str> = body["permissions"]
        .as_array()
        .expect("permissions array")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();

    assert!(
        roles.contains(&"docs.viewer"),
        "must include assigned role name"
    );
    assert!(
        perms.contains(&"docs.view"),
        "must include docs.view permission"
    );
}

#[tokio::test]
async fn non_admin_token_returns_403() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let (non_admin_token, _) = issue_token_for(&h, &realm, "user@example.com", false);
    let app = build_app(&h);

    let dummy_id = "00000000-0000-0000-0000-000000000000";
    let uri = format!("/admin/users/{dummy_id}/effective-permissions");

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("Authorization", format!("Bearer {non_admin_token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unknown_user_returns_404() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let (admin_token, _) = issue_token_for(&h, &realm, "admin@example.com", true);
    let app = build_app(&h);

    let nonexistent_id = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    let uri = format!("/admin/users/{nonexistent_id}/effective-permissions");

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("Authorization", format!("Bearer {admin_token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bad_org_id_returns_400() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let target_user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "target@example.com".into(),
                display_name: "Target".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create target user");

    let (admin_token, _) = issue_token_for(&h, &realm, "admin@example.com", true);
    let app = build_app(&h);
    let uri = format!(
        "/admin/users/{}/effective-permissions?org_id=not-a-uuid",
        target_user.id().as_uuid()
    );

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("Authorization", format!("Bearer {admin_token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "malformed org_id must return 400"
    );
}

#[tokio::test]
async fn scope_narrowing_filters_permissions() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let target_user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "target@example.com".into(),
                display_name: "Target".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create target user");

    let doc_read = Permission::new("docs.read").expect("valid");
    let doc_write = Permission::new("docs.write").expect("valid");
    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "docs.editor".into(),
                description: None,
                permissions: vec![doc_read.clone(), doc_write.clone()],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(target_user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    h.rbac()
        .reconcile_scopes(
            &realm,
            &[hearth::rbac::ScopeSpec {
                name: "docs_read_only".into(),
                permissions: Some(vec!["docs.read".to_string()]),
            }],
        )
        .expect("reconcile scopes");

    let (admin_token, _) = issue_token_for(&h, &realm, "admin@example.com", true);
    let app = build_app(&h);
    let uri = format!(
        "/admin/users/{}/effective-permissions?scope=docs_read_only",
        target_user.id().as_uuid()
    );

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("Authorization", format!("Bearer {admin_token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 1_000_000).await.expect("bytes");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");

    let perms: Vec<&str> = body["permissions"]
        .as_array()
        .expect("permissions array")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();

    assert!(
        perms.contains(&"docs.read"),
        "scope-narrowed permissions must include docs.read"
    );
    assert!(
        !perms.contains(&"docs.write"),
        "scope-narrowed permissions must exclude docs.write"
    );
}

#[tokio::test]
async fn invalid_token_returns_401() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");

    let app = build_app(&h);
    let dummy_id = "00000000-0000-0000-0000-000000000000";
    let uri = format!("/admin/users/{dummy_id}/effective-permissions");

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header("Authorization", "Bearer not-a-valid-token")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

async fn preview(app: &axum::Router, token: &str, realm: &RealmId, path: &str) -> (u16, String) {
    let request = Request::get(path)
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", realm.as_uuid().to_string())
        .body(Body::empty())
        .expect("request");
    let answer = app.clone().oneshot(request).await.expect("answer");
    let status = answer.status().as_u16();
    let body = to_bytes(answer.into_body(), 1_000_000).await.expect("body");
    (status, String::from_utf8(body.to_vec()).expect("text"))
}

#[tokio::test]
async fn the_preview_matches_the_issued_token() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let (admin_token, _) = issue_token_for(&h, &realm, "admin@example.com", true);
    let (_, user) = issue_token_for(&h, &realm, "target@example.com", false);
    let role = CreateRoleRequest {
        name: "docs.owner".into(),
        permissions: ["docs.view", "docs.delete"]
            .map(|p| Permission::new(p).expect("permission"))
            .to_vec(),
        ..Default::default()
    };
    let role = h.rbac().create_role(&realm, &role).expect("role");
    let assigned = AssignRoleRequest {
        subject: Subject::User(hearth::core::UserId::new(user.parse().expect("uuid"))),
        role_id: role.id,
        scope: Scope::Realm,
        assigned_by: None,
    };
    h.rbac().assign_role(&realm, &assigned).expect("assign");
    let scopes = [("docs:read", "docs.view"), ("mail:send", "mail.send")].map(|(name, holds)| {
        hearth::rbac::ScopeSpec {
            name: name.into(),
            permissions: Some(vec![holds.into()]),
        }
    });
    h.rbac().reconcile_scopes(&realm, &scopes).expect("scopes");

    let app = build_app(&h);
    let path = format!("/admin/users/{user}/effective-permissions");
    for (scope, permissions) in [
        ("?scope=openid%20docs:read", r#"["docs.view"]"#),
        ("?scope=docs:read%20mail:send", r#"["docs.view"]"#),
        ("?scope=openid", r#"["docs.delete","docs.view"]"#),
        ("?scope=", r#"["docs.delete","docs.view"]"#),
        ("", r#"["docs.delete","docs.view"]"#),
    ] {
        let (status, body) = preview(&app, &admin_token, &realm, &format!("{path}{scope}")).await;
        assert_eq!(status, 200, "{scope}: {body}");
        let expected = format!(r#""permissions":{permissions}"#);
        assert!(body.contains(&expected), "{scope}: {body}");
    }
    for scope in ["?scope=nobody:knows", "?scope=mail:send"] {
        let (status, body) = preview(&app, &admin_token, &realm, &format!("{path}{scope}")).await;
        assert_eq!(status, 400, "{scope}: {body}");
        assert!(body.contains("invalid_scope"), "{scope}: {body}");
    }
}
