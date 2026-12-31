use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::RealmId;
use hearth::identity::{CreateUserRequest, SessionContext, User};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
use serde_json::json;
use tower::ServiceExt as _;

struct Ctx {
    h: common::TestHarness,
    realm: RealmId,
    token: String,
    subject_user: User,
}

async fn ctx() -> Ctx {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let admin = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("a-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "A".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("admin");
    let role = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .expect("lookup")
        .expect("seed");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(admin.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("admin assign");
    let session = h
        .identity()
        .create_session(&realm, admin.id(), &SessionContext::default())
        .expect("sess");
    let token = h
        .identity()
        .issue_tokens(&realm, admin.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string();

    let target = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("t-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "T".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("target");

    Ctx {
        h,
        realm,
        token,
        subject_user: target,
    }
}

async fn send(
    c: &Ctx,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let app = router(Arc::new(AppState::new(
        c.h.identity_arc(),
        c.h.rbac_arc(),
        c.h.audit_arc(),
        c.h.clock_arc(),
    )));
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {}", c.token))
        .header("X-Realm-ID", c.realm.as_uuid().to_string());
    if body.is_some() {
        req = req.header("content-type", "application/json");
    }
    let b = body.map_or(Body::empty(), |v| Body::from(v.to_string()));
    let resp = app.oneshot(req.body(b).expect("req")).await.expect("resp");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_000_000)
        .await
        .expect("body bytes");
    let json: serde_json::Value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

#[tokio::test]
async fn assignment_crud_happy_path() {
    let c = ctx().await;

    let docs =
        c.h.rbac()
            .create_role(
                &c.realm,
                &CreateRoleRequest {
                    name: "docs.viewer".into(),
                    description: None,
                    permissions: vec![Permission::new("docs.view").expect("valid")],
                    parent_roles: vec![],
                    scope_kind: hearth::rbac::RoleScopeKind::Any,
                },
            )
            .expect("role");

    let (status, body) = send(
        &c,
        "POST",
        &format!("/admin/users/{}/roles", c.subject_user.id()),
        Some(json!({"role_id": docs.id.to_string(), "org_id": null})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let assignment_id = body["id"].as_str().expect("id").to_string();

    let (status, body) = send(
        &c,
        "GET",
        &format!("/admin/users/{}/roles", c.subject_user.id()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "expected exactly one assignment: {body}");
    assert_eq!(
        items[0]["id"].as_str(),
        Some(assignment_id.as_str()),
        "listed assignment id must match the created assignment: {body}"
    );
    assert_eq!(
        items[0]["role_id"].as_str(),
        Some(docs.id.as_uuid().to_string().as_str()),
        "listed assignment must reference the assigned role: {body}"
    );

    let (status, _) = send(
        &c,
        "DELETE",
        &format!("/admin/assignments/{assignment_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn assign_unknown_role_returns_404() {
    let c = ctx().await;
    let missing = hearth::rbac::RoleId::generate();
    let (status, body) = send(
        &c,
        "POST",
        &format!("/admin/users/{}/roles", c.subject_user.id()),
        Some(json!({"role_id": missing.to_string(), "org_id": null})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn invalid_org_id_returns_400() {
    let c = ctx().await;
    let role =
        c.h.rbac()
            .create_role(
                &c.realm,
                &CreateRoleRequest {
                    name: "x".into(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    scope_kind: hearth::rbac::RoleScopeKind::Any,
                },
            )
            .expect("role");
    let (status, _) = send(
        &c,
        "POST",
        &format!("/admin/users/{}/roles", c.subject_user.id()),
        Some(json!({"role_id": role.id.to_string(), "org_id": "not-a-uuid"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn assigning_a_role_to_an_unknown_org_is_refused() {
    let c = ctx().await;
    let role =
        c.h.rbac()
            .create_role(
                &c.realm,
                &CreateRoleRequest {
                    name: "org-scoped".into(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    scope_kind: hearth::rbac::RoleScopeKind::Any,
                },
            )
            .expect("role");

    let (status, _) = send(
        &c,
        "POST",
        &format!("/admin/users/{}/roles", c.subject_user.id()),
        Some(json!({
            "role_id": role.id.to_string(),
            "org_id": uuid::Uuid::new_v4().to_string(),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an organisation that does not exist must be refused, not written as a \
         scope that can never grant anything"
    );

    let org =
        c.h.identity()
            .create_organization(
                &c.realm,
                &hearth::identity::CreateOrganizationRequest {
                    name: "acme-assign".to_string(),
                    slug: "acme-assign".to_string(),
                    description: None,
                    config: Some(hearth::identity::OrganizationConfig::default()),
                    ..Default::default()
                },
            )
            .expect("create organization");
    let uri = format!("/admin/users/{}/roles", c.subject_user.id());
    let in_org = json!({
        "role_id": role.id.to_string(),
        "org_id": org.id().as_uuid().to_string(),
    });
    let (status, answer) = send(&c, "POST", &uri, Some(in_org.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request");
    assert!(
        c.h.rbac()
            .list_user_assignments(&c.realm, c.subject_user.id())
            .expect("assignments")
            .is_empty(),
        "a role in an organization is for its members"
    );

    c.h.identity()
        .add_member(
            &c.realm,
            org.id(),
            c.subject_user.id(),
            hearth::identity::OrganizationRole::Member,
        )
        .expect("add member");
    let (status, answer) = send(&c, "POST", &uri, Some(in_org)).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}

#[tokio::test]
async fn a_permission_in_an_organization_is_only_for_its_members() {
    let c = ctx().await;
    let org =
        c.h.identity()
            .create_organization(
                &c.realm,
                &hearth::identity::CreateOrganizationRequest {
                    name: "Members Only".to_string(),
                    slug: "members-only".to_string(),
                    ..Default::default()
                },
            )
            .expect("create organization");
    let uri = format!("/admin/users/{}/permissions", c.subject_user.id());
    let in_org = json!({
        "permission": "billing.read",
        "org_id": org.id().as_uuid().to_string(),
    });

    let (status, answer) = send(&c, "POST", &uri, Some(in_org.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request");

    c.h.identity()
        .add_member(
            &c.realm,
            org.id(),
            c.subject_user.id(),
            hearth::identity::OrganizationRole::Member,
        )
        .expect("add member");
    let (status, answer) = send(&c, "POST", &uri, Some(in_org)).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}
