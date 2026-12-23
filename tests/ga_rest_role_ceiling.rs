use hearth_test_support::common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use hearth::core::RealmId;
use hearth::identity::{CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, Permission, Role, Scope, Subject,
};
use tower::ServiceExt as _;

fn create_role(h: &common::TestHarness, realm: &RealmId, name: &str, perms: &[&str]) -> Role {
    h.rbac()
        .create_role(
            realm,
            &CreateRoleRequest {
                name: name.to_string(),
                description: None,
                permissions: perms
                    .iter()
                    .map(|p| Permission::new((*p).to_string()).unwrap())
                    .collect(),
                parent_roles: Vec::new(),
                scope_kind: hearth::rbac::RoleScopeKind::Realm,
            },
        )
        .unwrap()
}

fn sub_admin_token(h: &common::TestHarness, realm: &RealmId, extra: &Role) -> String {
    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("sub-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Sub".into(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap();
    let seeded = h
        .rbac()
        .get_role_by_name(realm, "hearth.realm.admin")
        .unwrap()
        .expect("seeded hearth.realm.admin role");
    for role_id in [seeded.id, extra.id.clone()] {
        h.rbac()
            .assign_role(
                realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.id().clone()),
                    role_id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .unwrap();
    }
    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .unwrap();
    h.identity()
        .issue_tokens(realm, user.id(), session.id())
        .unwrap()
        .access_token()
        .to_string()
}

async fn send(
    h: &common::TestHarness,
    method: Method,
    uri: &str,
    token: &str,
    realm: &RealmId,
    body: serde_json::Value,
) -> StatusCode {
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));
    router(state)
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

struct Env {
    h: common::TestHarness,
    realm: RealmId,
    own_role: Role,
    token: String,
}

async fn env() -> Env {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).unwrap();
    let own_role = create_role(&h, &realm, "docs-reader", &["docs.read"]);
    let token = sub_admin_token(&h, &realm, &own_role);
    Env {
        h,
        realm,
        own_role,
        token,
    }
}

#[tokio::test]
async fn sub_admin_cannot_add_a_permission_it_lacks_to_its_own_role() {
    let e = env().await;
    let uri = format!("/admin/roles/{}", e.own_role.id);

    let ok = send(
        &e.h,
        Method::PATCH,
        &uri,
        &e.token,
        &e.realm,
        serde_json::json!({"permissions": ["docs.read"]}),
    )
    .await;
    assert_eq!(ok, StatusCode::OK, "a permission the caller holds is fine");

    let escalated = send(
        &e.h,
        Method::PATCH,
        &uri,
        &e.token,
        &e.realm,
        serde_json::json!({"permissions": ["docs.read", "user.impersonate"]}),
    )
    .await;
    assert_eq!(
        escalated,
        StatusCode::FORBIDDEN,
        "a sub-admin must not add a permission it does not hold to a role"
    );
    let role =
        e.h.rbac()
            .get_role(&e.realm, &e.own_role.id)
            .unwrap()
            .unwrap();
    assert!(
        !role
            .permissions
            .iter()
            .any(|p| p.as_str() == "user.impersonate"),
        "the refused update must not have been written"
    );
}

#[tokio::test]
async fn sub_admin_cannot_create_a_role_exceeding_its_own_permissions() {
    let e = env().await;
    let ok = send(
        &e.h,
        Method::POST,
        "/admin/roles",
        &e.token,
        &e.realm,
        serde_json::json!({"name": "held-only", "permissions": ["docs.read"]}),
    )
    .await;
    assert_eq!(ok, StatusCode::CREATED, "control: held permissions only");

    let escalated = send(
        &e.h,
        Method::POST,
        "/admin/roles",
        &e.token,
        &e.realm,
        serde_json::json!({"name": "escalated", "permissions": ["user.impersonate"]}),
    )
    .await;
    assert_eq!(escalated, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sub_admin_cannot_inherit_permissions_it_lacks_through_parent_roles() {
    let e = env().await;
    let powerful = create_role(&e.h, &e.realm, "impersonators", &["user.impersonate"]);

    let created = send(
        &e.h,
        Method::POST,
        "/admin/roles",
        &e.token,
        &e.realm,
        serde_json::json!({
            "name": "child",
            "permissions": [],
            "parent_roles": [powerful.id.to_string()],
        }),
    )
    .await;
    assert_eq!(created, StatusCode::FORBIDDEN, "create with a parent role");

    let updated = send(
        &e.h,
        Method::PATCH,
        &format!("/admin/roles/{}", e.own_role.id),
        &e.token,
        &e.realm,
        serde_json::json!({"parent_roles": [powerful.id.to_string()]}),
    )
    .await;
    assert_eq!(updated, StatusCode::FORBIDDEN, "update with a parent role");
}

#[tokio::test]
async fn full_admin_is_not_bound_by_the_ceiling() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).unwrap();
    let own_role = create_role(&h, &realm, "docs-reader", &["docs.read"]);
    let full = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .unwrap()
        .unwrap();
    let token = sub_admin_token(&h, &realm, &full);

    let status = send(
        &h,
        Method::PATCH,
        &format!("/admin/roles/{}", own_role.id),
        &token,
        &realm,
        serde_json::json!({"permissions": ["docs.read", "user.impersonate"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn sub_admin_adds_members_only_to_groups_that_confer_what_it_holds() {
    let e = env().await;
    let stronger = create_role(&e.h, &e.realm, "billing-admin", &["billing.admin"]);
    let member =
        e.h.identity()
            .create_user(
                &e.realm,
                &CreateUserRequest {
                    email: "member@example.com".into(),
                    display_name: "Member".into(),
                    ..CreateUserRequest::default()
                },
            )
            .unwrap();
    for (slug, role, expected) in [
        ("readers", &e.own_role, StatusCode::CREATED),
        ("billing", &stronger, StatusCode::FORBIDDEN),
    ] {
        let group =
            e.h.rbac()
                .create_group(
                    &e.realm,
                    &CreateGroupRequest {
                        name: slug.into(),
                        slug: slug.into(),
                        description: None,
                    },
                )
                .unwrap();
        e.h.rbac()
            .assign_role(
                &e.realm,
                &AssignRoleRequest {
                    subject: Subject::Group(group.id.clone()),
                    role_id: role.id.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .unwrap();
        let status = send(
            &e.h,
            Method::POST,
            &format!("/admin/groups/{}/members", group.id.as_uuid()),
            &e.token,
            &e.realm,
            serde_json::json!({"type": "user", "id": member.id().as_uuid().to_string()}),
        )
        .await;
        assert_eq!(status, expected, "adding a member to {slug}");
    }
}
