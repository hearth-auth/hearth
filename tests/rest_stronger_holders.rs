use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth_test_support::common;

use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    CreateOrganizationRequest, CreateUserRequest, OrganizationRole, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupId, GroupMember, Permission,
    RoleId, Scope, Subject,
};
use serde_json::{json, Value};
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    app: axum::Router,
    realm: RealmId,
    org: OrganizationId,
    full: String,
    sub: String,
    stronger: UserId,
    plain: UserId,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h.create_realm();
        h.rbac().seed_realm(&realm).expect("seed");
        let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc());
        let org = CreateOrganizationRequest {
            name: "org".into(),
            slug: "org".into(),
            description: None,
            config: None,
            attributes: BTreeMap::new(),
        };
        let org = h.identity().create_organization(&realm, &org).expect("org");
        let mut f = Self {
            app: router(Arc::new(state)),
            org: org.id().clone(),
            realm,
            full: String::new(),
            sub: String::new(),
            stronger: UserId::generate(),
            plain: UserId::generate(),
            h,
        };
        f.stronger = f.member("stronger");
        f.plain = f.member("plain");
        let (full, sub) = (f.member("full"), f.member("sub"));
        for (user, role) in [
            (&f.stronger, "realm.admin"),
            (&full, "realm.admin"),
            (&sub, "hearth.realm.admin"),
        ] {
            let role = f.h.rbac().get_role_by_name(&f.realm, role);
            f.assign(user, &role.expect("lookup").expect("seed role").id);
        }
        f.assign(&sub, &f.role("docs", 1));
        f.full = f.token(&full);
        f.sub = f.token(&sub);
        f
    }

    fn member(&self, name: &str) -> UserId {
        let req = CreateUserRequest {
            email: format!("{name}@example.com"),
            display_name: name.into(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        };
        let identity = self.h.identity();
        let user = identity.create_user(&self.realm, &req).expect("user");
        identity
            .add_member(&self.realm, &self.org, user.id(), OrganizationRole::Member)
            .expect("member");
        user.id().clone()
    }

    fn token(&self, user: &UserId) -> String {
        let identity = self.h.identity();
        let session = identity
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("session");
        identity
            .issue_tokens(&self.realm, user, session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }

    fn assign(&self, user: &UserId, role_id: &RoleId) {
        let req = AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: role_id.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        };
        self.h.rbac().assign_role(&self.realm, &req).expect("role");
    }

    fn role(&self, name: &str, permissions: usize) -> RoleId {
        let req = CreateRoleRequest {
            name: name.into(),
            permissions: (0..permissions)
                .map(|n| Permission::new(format!("{name}.p{n}")).expect("permission"))
                .collect(),
            ..CreateRoleRequest::default()
        };
        self.h
            .rbac()
            .create_role(&self.realm, &req)
            .expect("role")
            .id
    }

    fn group(&self, slug: &str, members: &[GroupMember]) -> GroupId {
        let req = CreateGroupRequest {
            name: slug.into(),
            slug: slug.into(),
            description: None,
        };
        let rbac = self.h.rbac();
        let id = rbac.create_group(&self.realm, &req).expect("group").id;
        for member in members {
            rbac.add_group_member(&self.realm, &id, member)
                .expect("member");
        }
        id
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("answer");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        let answer = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, answer)
    }
}

#[tokio::test]
async fn a_sub_admin_gives_nothing_to_somebody_who_outranks_them() {
    let f = Fixture::new().await;
    let role = f.role("ordinary", 0);
    let target = f.group("target", &[]);
    let holding = |name: &str, user: &UserId| {
        let inner = f.group(&format!("{name}-inner"), &[GroupMember::User(user.clone())]);
        f.group(&format!("{name}-outer"), &[GroupMember::Group(inner)])
    };
    let groups = [holding("stronger", &f.stronger), holding("plain", &f.plain)];

    let ways = |user: &UserId, group: &GroupId| {
        let (user, group) = (user.as_uuid(), group.as_uuid());
        let role = json!({"role_id": role.as_uuid().to_string()});
        [
            (format!("/admin/users/{user}/roles"), role.clone()),
            (format!("/admin/groups/{group}/roles"), role),
            (
                format!(
                    "/admin/organizations/{}/members/{user}/roles",
                    f.org.as_uuid()
                ),
                json!({"role_name": "ordinary"}),
            ),
            (
                format!("/admin/users/{user}/permissions"),
                json!({"permission": "docs.p0"}),
            ),
            (
                format!("/admin/groups/{}/members", target.as_uuid()),
                json!({"type": "user", "id": user.to_string()}),
            ),
            (
                format!("/admin/groups/{}/members", target.as_uuid()),
                json!({"type": "group", "id": group.to_string()}),
            ),
        ]
    };
    for (uri, body) in ways(&f.stronger, &groups[0]) {
        let (status, answer) = f.call("POST", &uri, &f.sub, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri} {body}: {answer}");
        assert_eq!(
            answer["error_description"],
            "this changes what a stronger administrator holds; \
             an administrator with hearth.admin has to make this change",
            "{uri}"
        );
    }
    for (uri, body) in ways(&f.plain, &groups[1]) {
        let (status, answer) = f.call("POST", &uri, &f.sub, &body).await;
        assert!(
            status.is_success(),
            "ordinary user, {uri} {body}: {status} {answer}"
        );
    }
    for (uri, body) in ways(&f.stronger, &groups[0]) {
        let (status, answer) = f.call("POST", &uri, &f.full, &body).await;
        assert!(
            status.is_success(),
            "full admin, {uri} {body}: {status} {answer}"
        );
    }
}

#[tokio::test]
async fn a_role_edit_never_takes_a_stronger_holder_over_a_token_limit() {
    let f = Fixture::new().await;
    let many: Vec<String> = (0..50)
        .map(|n| f.role(&format!("empty-{n:02}"), 0).as_uuid().to_string())
        .collect();
    let few = json!({"parent_roles": many[..5]});
    let many = json!({"parent_roles": many});

    let direct = f.role("direct", 0);
    f.assign(&f.stronger, &direct);
    let in_group = f.role("in-group", 0);
    let group = f.group("staff", &[GroupMember::User(f.stronger.clone())]);
    let req = AssignRoleRequest {
        subject: Subject::Group(group),
        role_id: in_group.clone(),
        scope: Scope::Realm,
        assigned_by: None,
    };
    f.h.rbac().assign_role(&f.realm, &req).expect("group role");
    let extra = f.role("extra", 0);
    f.h.rbac()
        .add_additional_role(&f.realm, &f.org, &f.stronger, "extra", None)
        .expect("extra role");
    let ordinary = f.role("ordinary", 0);
    f.assign(&f.plain, &ordinary);

    for (role, body, expected) in [
        (&direct, &few, StatusCode::OK),
        (&direct, &many, StatusCode::FORBIDDEN),
        (&in_group, &many, StatusCode::FORBIDDEN),
        (&extra, &many, StatusCode::FORBIDDEN),
        (&ordinary, &many, StatusCode::OK),
    ] {
        let uri = format!("/admin/roles/{}", role.as_uuid());
        let (status, answer) = f.call("PATCH", &uri, &f.sub, body).await;
        assert_eq!(status, expected, "{uri}: {answer}");
    }
    for org in [None, Some(&f.org)] {
        f.h.rbac()
            .resolve_permissions(&f.stronger, &f.realm, org, None)
            .expect("the stronger admin still gets tokens");
    }
}

#[tokio::test]
async fn a_sub_admin_can_take_roles_from_an_ordinary_user_who_has_too_many() {
    let f = Fixture::new().await;
    let roles: Vec<RoleId> = (0..51).map(|n| f.role(&format!("r-{n:02}"), 0)).collect();
    for role in &roles {
        f.assign(&f.plain, role);
    }
    let assignments = f.h.rbac().list_user_assignments(&f.realm, &f.plain);
    let first = assignments.expect("list").swap_remove(0).id;
    let uri = format!("/admin/assignments/{}", first.as_uuid());
    let (status, answer) = f.call("DELETE", &uri, &f.sub, &Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
}

#[tokio::test]
async fn a_user_admin_does_not_read_sessions_or_consents_of_somebody_who_outranks_them() {
    let f = Fixture::new().await;
    let clerk = f.member("clerk");
    let role = f.h.rbac().get_role_by_name(&f.realm, "hearth.users.admin");
    f.assign(&clerk, &role.expect("lookup").expect("seed role").id);
    let clerk = f.token(&clerk);
    for (user, bearer, expected) in [
        (&f.stronger, &clerk, StatusCode::FORBIDDEN),
        (&f.plain, &clerk, StatusCode::OK),
        (&f.stronger, &f.full, StatusCode::OK),
    ] {
        f.token(user);
        for list in ["sessions", "consents"] {
            let uri = format!("/admin/users/{}/{list}", user.as_uuid());
            let (status, answer) = f.call("GET", &uri, bearer, &Value::Null).await;
            assert_eq!(status, expected, "{uri}: {answer}");
            assert_eq!(answer["items"].is_array(), status == StatusCode::OK);
        }
    }
}
