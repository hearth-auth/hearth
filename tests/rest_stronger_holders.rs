use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth_test_support::common;

use hearth::audit::AuditQuery;
use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    CreateOrganizationRequest, CreateUserRequest, OrganizationRole, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupId, GroupMember, Permission,
    RoleId, RoleScopeKind, RoleSpec, Scope, Subject,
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
            scope_kind: hearth::rbac::RoleScopeKind::Any,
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
        let events = || {
            let query = AuditQuery::for_realm(self.realm.clone());
            self.h.audit().query(&query).expect("audit").len()
        };
        let before = events();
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
        if [StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE].contains(&status) {
            assert_eq!(events(), before, "{method} {uri}: a refusal is no change");
        } else if method != "GET" {
            assert!(events() > before, "{method} {uri}: a change is recorded");
        }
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
async fn one_permission_added_to_a_role_never_locks_a_stronger_holder_out() {
    let f = Fixture::new().await;
    let rbac = f.h.rbac();
    let resolved = || rbac.resolve_permissions(&f.stronger, &f.realm, None, None);
    let held = resolved().expect("resolve").permissions.len();
    f.assign(&f.stronger, &f.role("wide", 100 - held));
    assert_eq!(resolved().expect("at the limit").permissions.len(), 100);
    let edited = f.role("edited", 0);
    f.assign(&f.stronger, &edited);
    let ordinary = f.role("ordinary", 0);
    f.assign(&f.plain, &ordinary);

    let body = json!({"permissions": ["docs.p0"]});
    for (role, expected) in [
        (&edited, StatusCode::FORBIDDEN),
        (&ordinary, StatusCode::OK),
    ] {
        let uri = format!("/admin/roles/{}", role.as_uuid());
        let (status, answer) = f.call("PATCH", &uri, &f.sub, &body).await;
        assert_eq!(status, expected, "{uri}: {answer}");
    }
    resolved().expect("the stronger admin still gets tokens");
}

#[tokio::test]
async fn a_role_edit_is_checked_for_every_holder_or_refused() {
    let f = Fixture::new().await;
    let rbac = f.h.rbac();
    let resolved = || rbac.resolve_permissions(&f.stronger, &f.realm, Some(&f.org), None);
    let held = resolved().expect("resolve").permissions.len();
    f.assign(&f.stronger, &f.role("wide", 100 - held));
    let edited = f.role("edited", 0);
    let child = CreateRoleRequest {
        name: "child".into(),
        parent_roles: vec![edited.clone()],
        scope_kind: hearth::rbac::RoleScopeKind::Any,
        ..CreateRoleRequest::default()
    };
    rbac.create_role(&f.realm, &child).expect("child role");
    let give = |user: &UserId, role: &str| {
        rbac.add_additional_role(&f.realm, &f.org, user, role, None)
            .expect("extra role");
    };
    give(&f.stronger, "child");

    let uri = format!("/admin/roles/{}", edited.as_uuid());
    let body = json!({"permissions": ["docs.p0"]});
    let (status, answer) = f.call("PATCH", &uri, &f.sub, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");

    for n in 1..=100_001 {
        give(&UserId::new(uuid::Uuid::from_u128(n)), "edited");
    }
    let (status, answer) = f.call("PATCH", &uri, &f.sub, &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    resolved().expect("the stronger admin still gets tokens");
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

#[tokio::test]
async fn a_role_or_permission_archived_by_the_file_gives_nobody_more_when_it_returns() {
    for archive_role in [true, false] {
        let f = Fixture::new().await;
        let rbac = f.h.rbac();
        let refund = ["payments.refund".to_string()];
        let spec = |name: &str, permissions: &[String], parents: &[&str]| RoleSpec {
            name: name.into(),
            description: None,
            permissions: permissions.to_vec(),
            parent_names: parents.iter().map(ToString::to_string).collect(),
            scope_kind: RoleScopeKind::default(),
        };
        let file = [
            spec("cashier", &refund, &[]),
            spec("head-cashier", &[], &["cashier"]),
        ];
        rbac.reconcile_permissions(&f.realm, &refund).expect("file");
        rbac.reconcile_roles(&f.realm, &file).expect("file");
        let named = |name: &str| {
            let role = rbac.get_role_by_name(&f.realm, name).expect("lookup");
            role.expect(name).id
        };
        let holding = f.group("holding", &[]);
        for name in ["cashier", "head-cashier"] {
            let req = AssignRoleRequest {
                subject: Subject::Group(holding.clone()),
                role_id: named(name),
                scope: Scope::Realm,
                assigned_by: None,
            };
            rbac.assign_role(&f.realm, &req).expect("group role");
        }
        if archive_role {
            rbac.archive_removed_roles(&f.realm, &HashSet::new())
        } else {
            rbac.archive_removed_permissions(&f.realm, &HashSet::new())
        }
        .expect("archive");

        let me = f.member("me");
        let role = rbac.get_role_by_name(&f.realm, "hearth.realm.admin");
        f.assign(&me, &role.expect("lookup").expect("seed role").id);
        let token = f.token(&me);
        let (user, org) = (me.as_uuid(), f.org.as_uuid());
        let mine = f.role("mine", 0);
        let empty = f.group("empty", &[GroupMember::User(me.clone())]);
        for name in ["cashier", "head-cashier"] {
            let id = named(name);
            let id = id.as_uuid();
            let by_id = json!({"role_id": id.to_string()});
            let parent = json!({"parent_roles": [id.to_string()]});
            for (method, uri, body) in [
                (
                    "POST",
                    "/admin/roles".to_string(),
                    json!({"name": format!("new-{name}"), "parent_roles": [id.to_string()]}),
                ),
                ("PATCH", format!("/admin/roles/{}", mine.as_uuid()), parent),
                (
                    "POST",
                    format!("/admin/organizations/{org}/members/{user}/roles"),
                    json!({"role_name": name}),
                ),
                ("POST", format!("/admin/users/{user}/roles"), by_id.clone()),
                (
                    "POST",
                    format!("/admin/groups/{}/roles", empty.as_uuid()),
                    by_id,
                ),
                (
                    "POST",
                    format!("/admin/groups/{}/members", holding.as_uuid()),
                    json!({"type": "user", "id": user.to_string()}),
                ),
            ] {
                let (status, answer) = f.call(method, &uri, &token, &body).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{method} {uri} {body}: {answer}"
                );
            }
        }
        rbac.reconcile_permissions(&f.realm, &refund).expect("file");
        rbac.reconcile_roles(&f.realm, &file).expect("file");
        for org in [None, Some(&f.org)] {
            let held = rbac.resolve_permissions(&me, &f.realm, org, None);
            let held = held.expect("resolve").permissions;
            assert!(
                !held.iter().any(|p| p.as_str() == refund[0]),
                "the caller now holds {held:?}"
            );
        }
    }
}

#[tokio::test]
async fn scim_adds_nobody_who_outranks_the_caller_to_an_organization() {
    let f = Fixture::new().await;
    let group = |name: &str, member: &UserId| json!({"displayName": name, "members": [{"value": member.as_uuid().to_string()}]});
    let patch = |member: &UserId| {
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "add", "path": "members", "value": [{"value": member.as_uuid().to_string()}]}]
        })
    };
    let (_, made) = f
        .call(
            "POST",
            "/scim/v2/Groups",
            &f.full,
            &json!({"displayName": "Team"}),
        )
        .await;
    let team = format!("/scim/v2/Groups/{}", made["id"].as_str().expect("id"));
    for (user, bearer, refused) in [
        (&f.stronger, &f.sub, true),
        (&f.plain, &f.sub, false),
        (&f.stronger, &f.full, false),
    ] {
        for (method, uri, body) in [
            ("POST", "/scim/v2/Groups", group("Other", user)),
            ("PUT", &*team, group("Team", user)),
            ("PATCH", &*team, patch(user)),
        ] {
            let (status, answer) = f.call(method, uri, bearer, &body).await;
            assert_eq!(
                status == StatusCode::FORBIDDEN,
                refused,
                "{method}: {answer}"
            );
            assert_eq!(status.is_success(), !refused, "{method}: {status} {answer}");
        }
        if refused {
            let (_, all) = f.call("GET", "/scim/v2/Groups", bearer, &Value::Null).await;
            assert!(
                !all.to_string().contains("Other"),
                "nothing was made: {all}"
            );
        }
    }
}

#[tokio::test]
async fn a_group_slug_stays_while_somebody_who_outranks_the_caller_is_in_the_group() {
    let f = Fixture::new().await;
    let inner = f.group("inner", &[GroupMember::User(f.stronger.clone())]);
    let outer = f.group("outer", &[GroupMember::Group(inner)]);
    let plain = f.group("plain", &[GroupMember::User(f.plain.clone())]);
    let new_name = json!({"name": "Renamed", "slug": "outer"});
    let new_slug = json!({"slug": "renamed"});
    for (group, bearer, body, expected) in [
        (&outer, &f.sub, &new_slug, StatusCode::FORBIDDEN),
        (&outer, &f.sub, &new_name, StatusCode::OK),
        (&plain, &f.sub, &new_slug, StatusCode::OK),
        (&outer, &f.full, &json!({"slug": "moved"}), StatusCode::OK),
    ] {
        let uri = format!("/admin/groups/{}", group.as_uuid());
        let (status, answer) = f.call("PATCH", &uri, bearer, body).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
}
