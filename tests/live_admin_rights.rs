use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    CreateOrganizationRequest, CreateUserRequest, DcrPolicy, OperatorTokenIssuer, OrganizationRole,
    RealmConfig, SessionContext, TokenIssuanceContext, UpdateRealmRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, AssignmentId, Permission, Scope, Subject, UserPermissionGrant,
};
use hearth_test_support::common;
use serde_json::{json, Value};
use tower::ServiceExt as _;

const USERS: &str = "/admin/users";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
    boss: String,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h.create_realm();
        Self::on(h, realm)
    }

    fn on(h: common::TestHarness, realm: RealmId) -> Self {
        h.rbac().seed_realm(&realm).expect("seed realm");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        let mut f = Self {
            h,
            realm,
            app,
            boss: String::new(),
        };
        let boss = f.user("boss");
        f.seed_role(&boss, "realm.admin");
        f.boss = f.token(&boss, None);
        f
    }

    fn user(&self, label: &str) -> UserId {
        let request = CreateUserRequest {
            email: format!("{label}-{}@live.test", uuid::Uuid::new_v4()),
            display_name: label.into(),
            ..CreateUserRequest::default()
        };
        let user = if self.realm.as_uuid().is_nil() {
            self.h.identity().create_admin_user(&request)
        } else {
            self.h.identity().create_user(&self.realm, &request)
        };
        user.expect("create user").id().clone()
    }

    fn seed_role(&self, user: &UserId, role: &str) -> AssignmentId {
        let role = self
            .h
            .rbac()
            .get_role_by_name(&self.realm, role)
            .expect("lookup")
            .expect("seeded role");
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role")
            .id
    }

    fn token(&self, user: &UserId, org: Option<&OrganizationId>) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens_with_context(
                &self.realm,
                user,
                session.id(),
                &TokenIssuanceContext {
                    oid: org.map(|o| o.as_uuid().to_string()),
                    ..TokenIssuanceContext::default()
                },
            )
            .expect("tokens")
            .access_token()
            .to_string()
    }

    fn org_with(&self, member: &UserId) -> OrganizationId {
        let org = self
            .h
            .identity()
            .create_organization(
                &self.realm,
                &CreateOrganizationRequest {
                    name: "Org".into(),
                    slug: format!("org-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                    config: None,
                    attributes: std::collections::BTreeMap::new(),
                },
            )
            .expect("organization")
            .id()
            .clone();
        self.h
            .identity()
            .add_member(&self.realm, &org, member, OrganizationRole::Member)
            .expect("member");
        org
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let content_type = if uri.starts_with("/scim/") {
            "application/scim+json"
        } else {
            "application/json"
        };
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", content_type)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn by_boss(&self, method: &str, uri: &str, body: Option<Value>) -> Value {
        let (status, answer) = self.call(method, uri, &self.boss, body).await;
        assert!(status.is_success(), "{method} {uri}: {status} {answer}");
        answer
    }

    async fn create(&self, uri: &str, body: Value) -> String {
        let made = self.by_boss("POST", uri, Some(body)).await;
        made["id"].as_str().expect("id").to_string()
    }

    fn seeded(&self, role: &str) -> String {
        let role = self.h.rbac().get_role_by_name(&self.realm, role);
        let role = role.expect("lookup").expect("seeded role");
        role.id.as_uuid().to_string()
    }

    async fn role(&self, parent: &str) -> String {
        let name = format!("role-{}", uuid::Uuid::new_v4().simple());
        self.create(
            "/admin/roles",
            json!({"name": name, "parent_roles": [parent]}),
        )
        .await
    }

    async fn admin_role(&self) -> String {
        self.role(&self.seeded("hearth.users.admin")).await
    }

    async fn group_with(&self, member: &UserId) -> String {
        let slug = format!("group-{}", uuid::Uuid::new_v4().simple());
        let group = self
            .create("/admin/groups", json!({"name": "Group", "slug": slug}))
            .await;
        self.by_boss(
            "POST",
            &format!("/admin/groups/{group}/members"),
            Some(json!({"type": "user", "id": member.as_uuid().to_string()})),
        )
        .await;
        group
    }

    async fn assign_to_user(&self, user: &UserId, role: &str) -> String {
        self.create(
            &format!("/admin/users/{}/roles", user.as_uuid()),
            json!({"role_id": role}),
        )
        .await
    }

    async fn assign_to_group(&self, group: &str, role: &str) -> String {
        self.create(
            &format!("/admin/groups/{group}/roles"),
            json!({"role_id": role}),
        )
        .await
    }

    async fn status(&self, uri: &str, bearer: &str) -> StatusCode {
        self.call("GET", uri, bearer, None).await.0
    }

    async fn administrator(&self, user: &UserId) -> String {
        let token = self.token(user, None);
        assert_eq!(self.status(USERS, &token).await, StatusCode::OK);
        token
    }

    async fn assert_refused(&self, token: &str) {
        let (status, body) = self.call("GET", USERS, token, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "forbidden", "{body}");
    }
}

#[tokio::test]
async fn a_role_taken_from_the_user_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    let assignment = f.assign_to_user(&user, &role).await;
    let token = f.administrator(&user).await;

    f.by_boss("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn a_role_taken_from_the_group_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    let group = f.group_with(&user).await;
    let assignment = f.assign_to_group(&group, &role).await;
    let token = f.administrator(&user).await;

    f.by_boss("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn leaving_the_group_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    let group = f.group_with(&user).await;
    f.assign_to_group(&group, &role).await;
    let token = f.administrator(&user).await;

    let member = format!("/admin/groups/{group}/members/{}", user.as_uuid());
    f.by_boss("DELETE", &format!("{member}?type=user"), None)
        .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn a_deleted_group_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    let group = f.group_with(&user).await;
    f.assign_to_group(&group, &role).await;
    let token = f.administrator(&user).await;

    f.by_boss("DELETE", &format!("/admin/groups/{group}"), None)
        .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn a_revoked_direct_permission_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let grant = UserPermissionGrant {
        realm_id: f.realm.clone(),
        user_id: user.clone(),
        permission: Permission::new("hearth.users.admin").expect("name"),
        scope: Scope::Realm,
        granted_at: f.h.clock_arc().now(),
        granted_by: None,
    };
    f.h.rbac()
        .seed_user_permission_unchecked(&f.realm, &grant)
        .expect("grant");
    let token = f.administrator(&user).await;

    let permission = format!(
        "/admin/users/{}/permissions/hearth.users.admin",
        user.as_uuid()
    );
    f.by_boss("DELETE", &permission, None).await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn an_edited_role_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    f.assign_to_user(&user, &role).await;
    let token = f.administrator(&user).await;

    f.by_boss(
        "PATCH",
        &format!("/admin/roles/{role}"),
        Some(json!({"parent_roles": []})),
    )
    .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn an_edited_parent_role_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let parent = f.admin_role().await;
    let child = f.role(&parent).await;
    f.assign_to_user(&user, &child).await;
    let token = f.administrator(&user).await;

    f.by_boss(
        "PATCH",
        &format!("/admin/roles/{parent}"),
        Some(json!({"parent_roles": []})),
    )
    .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn a_deleted_role_ends_admin_access_at_once() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    f.assign_to_user(&user, &role).await;
    let token = f.administrator(&user).await;

    f.by_boss("DELETE", &format!("/admin/roles/{role}?cascade=true"), None)
        .await;

    f.assert_refused(&token).await;
}

#[tokio::test]
async fn a_role_in_an_organization_opens_nothing_before_or_after_it_is_removed() {
    let f = Fixture::new().await;
    let user = f.user("member");
    let org = f.org_with(&user);
    let name = format!("role-{}", uuid::Uuid::new_v4().simple());
    let role = f
        .create(
            "/admin/roles",
            json!({"name": name, "permissions": [], "scope_kind": "any"}),
        )
        .await;
    let extra = format!(
        "/admin/organizations/{}/members/{}/roles",
        org.as_uuid(),
        user.as_uuid()
    );
    f.by_boss("POST", &extra, Some(json!({"role_name": name})))
        .await;
    let realm_wide = f.admin_role().await;
    let assignment = f.assign_to_user(&user, &realm_wide).await;
    f.by_boss(
        "PATCH",
        &format!("/admin/roles/{role}"),
        Some(json!({"parent_roles": [f.seeded("hearth.users.admin")]})),
    )
    .await;
    let token = f.token(&user, Some(&org));
    assert_eq!(f.status(USERS, &token).await, StatusCode::OK);

    f.by_boss("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;
    f.assert_refused(&token).await;

    f.by_boss("DELETE", &format!("{extra}/{name}"), None).await;
    f.assert_refused(&token).await;
    f.assert_refused(&f.token(&user, None)).await;
}

#[tokio::test]
async fn an_old_token_never_gains_what_the_user_got_later() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let before = f.token(&user, None);
    let role = f.admin_role().await;
    f.assign_to_user(&user, &role).await;
    f.assert_refused(&before).await;

    let token = f.administrator(&user).await;
    f.seed_role(&user, "realm.admin");
    assert_eq!(
        f.status("/admin/roles", &token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(f.status(USERS, &token).await, StatusCode::OK);
    assert_eq!(
        f.status("/admin/roles", &f.token(&user, None)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn losing_one_admin_permission_keeps_the_other() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let users = f.admin_role().await;
    let clients = f.role(&f.seeded("hearth.clients.admin")).await;
    let assignment = f.assign_to_user(&user, &users).await;
    f.assign_to_user(&user, &clients).await;
    let token = f.administrator(&user).await;

    f.by_boss("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;

    f.assert_refused(&token).await;
    assert_eq!(
        f.status("/admin/applications", &token).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn scim_refuses_an_administrator_who_lost_the_role() {
    let f = Fixture::new().await;
    let user = f.user("admin");
    let role = f.admin_role().await;
    let assignment = f.assign_to_user(&user, &role).await;
    let token = f.token(&user, None);
    assert_eq!(f.status("/scim/v2/Users", &token).await, StatusCode::OK);

    f.by_boss("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;

    assert_eq!(
        f.status("/scim/v2/Users", &token).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn client_registration_refuses_an_administrator_who_lost_the_role() {
    let f = Fixture::new().await;
    f.h.identity()
        .update_realm(
            &f.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    dcr_policy: Some(DcrPolicy::Authenticated),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("policy");
    let user = f.user("admin");
    let role = f.role(&f.seeded("hearth.clients.admin")).await;
    let assignment = f.assign_to_user(&user, &role).await;
    let token = f.token(&user, None);
    let app = json!({"client_name": "app", "redirect_uris": ["https://app.example.com/cb"]});
    let (status, body) = f.call("POST", "/register", &token, Some(app.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    f.by_boss("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;

    let (status, body) = f.call("POST", "/register", &token, Some(app)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn an_operator_token_ends_with_the_role_in_the_system_realm() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let f = Fixture::on(h, RealmId::new(uuid::Uuid::nil()));
    let operator = f.user("operator");
    let assignment = f.seed_role(&operator, "realm.admin");
    let token =
        f.h.identity()
            .issue_operator_token(
                &operator,
                std::time::Duration::from_secs(900),
                &OperatorTokenIssuer::HostCli,
            )
            .expect("operator token");
    let token = token.access_token();
    assert_eq!(f.status("/admin/realms", token).await, StatusCode::OK);

    f.h.rbac()
        .unassign_role(&f.realm, &assignment)
        .expect("unassign");

    assert_eq!(
        f.status("/admin/realms", token).await,
        StatusCode::FORBIDDEN
    );
}
