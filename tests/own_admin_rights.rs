use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{CreateUserRequest, SessionContext, UpdateUserRequest, UserStatus};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, GroupId, GroupMember,
    Permission, RbacError, RoleId, Scope, Subject, UserPermissionGrant,
};
use hearth_test_support::common;
use serde_json::json;
use tower::ServiceExt as _;

const SECRET: [u8; 32] = [42; 32];
const CSRF: &str = "csrf";

struct Fixture {
    h: common::TestHarness,
    ui: axum::Router,
    api: axum::Router,
    system: RealmId,
    tenant: RealmId,
    tenant_name: String,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let system = RealmId::new(uuid::Uuid::nil());
        let tenant = h.create_realm();
        for realm in [&system, &tenant] {
            h.rbac().seed_realm(realm).expect("seed");
        }
        let row = h.identity().get_realm(&tenant).expect("read");
        let tenant_name = row.expect("realm").name().to_string();
        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".into(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        );
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let onboarding = OnboardingService::new(
            h.identity_arc(),
            h.rbac_arc(),
            Arc::new(email.expect("email")),
            dir,
        );
        let web = WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(SECRET),
            None,
            h.clock_arc(),
        );
        let api = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc());
        Self {
            ui: web::router(web.with_dev_mode(true)),
            api: hearth::protocol::http::router(Arc::new(api)),
            system,
            tenant,
            tenant_name,
            h,
        }
    }

    fn operator(&self, name: &str) -> UserId {
        let request = user_request(name);
        let user = self.h.identity().create_admin_user(&request).expect("user");
        let active = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..UpdateUserRequest::default()
        };
        self.h
            .identity()
            .update_user(&self.system, user.id(), &active)
            .expect("activate");
        user.id().clone()
    }

    fn realm_admin(&self, realm: &RealmId) -> RoleId {
        let role = self.h.rbac().get_role_by_name(realm, "realm.admin");
        role.expect("lookup").expect("seed role").id
    }

    fn assign(&self, realm: &RealmId, subject: Subject, role: &RoleId) -> AssignmentId {
        let request = AssignRoleRequest {
            subject,
            role_id: role.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        };
        self.h.rbac().assign_role(realm, &request).expect("role").id
    }

    fn grant_admin(&self, realm: &RealmId, user: &UserId) {
        let grant = UserPermissionGrant {
            realm_id: realm.clone(),
            user_id: user.clone(),
            permission: Permission::new("hearth.admin").expect("name"),
            scope: Scope::Realm,
            granted_at: self.h.clock_arc().now(),
            granted_by: None,
        };
        self.h
            .rbac()
            .seed_user_permission_unchecked(realm, &grant)
            .expect("grant");
    }

    fn group_with(&self, realm: &RealmId, slug: &str, member: &GroupMember) -> GroupId {
        let request = CreateGroupRequest {
            name: slug.into(),
            slug: slug.into(),
            description: None,
        };
        let group = self.h.rbac().create_group(realm, &request).expect("group");
        self.h
            .rbac()
            .add_group_member(realm, &group.id, member)
            .expect("member");
        group.id
    }

    fn is_admin(&self, realm: &RealmId, user: &UserId) -> bool {
        let status = self.h.identity().get_user(realm, user).expect("read");
        let held = self.h.rbac().resolve_permissions(user, realm, None, None);
        status.is_some_and(|u| u.status() == UserStatus::Active)
            && held
                .expect("resolve")
                .permissions
                .iter()
                .any(|p| p.as_str() == "hearth.admin")
    }

    fn assignments(&self, user: &UserId) -> usize {
        let held = self.h.rbac().list_user_assignments(&self.tenant, user);
        held.expect("read").len()
    }

    fn cookie(&self, user: &UserId) -> String {
        use hmac::{Hmac, Mac};
        let session = self
            .h
            .identity()
            .create_session(&self.system, user, &SessionContext::default())
            .expect("session");
        let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&SECRET).expect("key");
        mac.update(session.id().as_uuid().as_bytes());
        mac.update(b"|");
        mac.update(self.system.as_uuid().as_bytes());
        let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
        format!(
            "hearth_ui_session={}.{}.{tag}; hearth_ui_csrf={CSRF}",
            session.id().as_uuid(),
            self.system.as_uuid(),
        )
    }

    async fn page(&self, actor: &UserId, path: &str, flash: Option<&str>) -> String {
        let mut cookie = self.cookie(actor);
        if let Some(flash) = flash {
            cookie = format!("{cookie}; {flash}");
        }
        let request = Request::get(format!("/ui/admin/realms/{path}"))
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("request");
        let response = self.ui.clone().oneshot(request).await.expect("answer");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let body = to_bytes(response.into_body(), 1 << 22).await.expect("body");
        String::from_utf8(body.to_vec()).expect("utf8")
    }

    async fn post(
        &self,
        actor: &UserId,
        path: &str,
        form: &str,
        htmx: bool,
    ) -> axum::response::Response {
        let mut request = Request::post(format!("/ui/admin/realms/{path}"))
            .header(header::COOKIE, self.cookie(actor))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if htmx {
            request = request.header("HX-Request", "true");
        }
        let request = request
            .body(Body::from(format!("_csrf={CSRF}&{form}")))
            .expect("request");
        self.ui.clone().oneshot(request).await.expect("answer")
    }

    async fn rest(&self, actor: &UserId, method: &str, path: &str, body: &str) -> StatusCode {
        let identity = self.h.identity();
        let session = identity
            .create_session(&self.system, actor, &SessionContext::default())
            .expect("session");
        let tokens = identity
            .issue_tokens(&self.system, actor, session.id())
            .expect("tokens");
        let request = Request::builder()
            .method(method)
            .uri(format!("/admin/{path}"))
            .header("X-Realm-ID", self.system.as_uuid().to_string())
            .header("Authorization", format!("Bearer {}", tokens.access_token()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let answer = self.api.clone().oneshot(request).await.expect("answer");
        answer.status()
    }
}

fn user_request(name: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: format!("{name}@example.com"),
        display_name: name.into(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: BTreeMap::new(),
    }
}

#[tokio::test]
async fn an_operator_cannot_take_the_own_account_away() {
    let f = Fixture::new().await;
    let me = f.operator("me");
    let other = f.operator("other");
    for user in [&me, &other] {
        f.assign(
            &f.system,
            Subject::User(user.clone()),
            &f.realm_admin(&f.system),
        );
    }
    let id = me.as_uuid();
    let both = format!("ids={},{id}&bulk_action=deactivate", other.as_uuid());
    let edit = "email=me@example.com&display_name=me";
    for (path, form) in [
        (format!("system/users/{id}/delete"), String::new()),
        (
            format!("system/users/{id}/edit"),
            format!("{edit}&status=Disabled&admin=on"),
        ),
        (
            format!("system/users/{id}/edit"),
            format!("{edit}&status=PendingVerification&admin=on"),
        ),
        (
            format!("system/users/{id}/edit"),
            format!("{edit}&status=Active"),
        ),
        ("system/users/bulk-action".into(), both),
        (format!("system/admins/{id}/revoke"), String::new()),
    ] {
        let _answer = f.post(&me, &path, &form, false).await;
        assert!(f.is_admin(&f.system, &me), "{path} {form}");
        assert!(f.is_admin(&f.system, &other), "{path} {form}");
    }
    let bulk = json!({"operation": "disable", "user_ids": [other.as_uuid(), id]}).to_string();
    for (method, path, body) in [
        ("DELETE", format!("users/{id}"), ""),
        (
            "PATCH",
            format!("users/{id}"),
            r#"{"status": "USER_STATUS_DISABLED"}"#,
        ),
        ("POST", "users/bulk".into(), bulk.as_str()),
    ] {
        let status = f.rest(&me, method, &path, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{method} {path}");
        assert!(f.is_admin(&f.system, &me), "{method} {path}");
        assert!(f.is_admin(&f.system, &other), "{method} {path}");
    }

    let renamed = format!("{edit}2&status=Active&admin=on");
    let answer = f
        .post(&me, &format!("system/users/{id}/edit"), &renamed, false)
        .await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    let status = f.rest(&other, "DELETE", &format!("users/{id}"), "").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "another operator may");
}

#[tokio::test]
async fn an_operator_cannot_take_the_own_admin_rights_away() {
    for htmx in [false, true] {
        let f = Fixture::new().await;
        let rbac = f.h.rbac();
        let admin_role = f.realm_admin(&f.system);

        let direct = f.operator("direct");
        let direct_assignment = f.assign(&f.system, Subject::User(direct.clone()), &admin_role);

        let member = f.operator("member");
        let inner = f.group_with(&f.system, "inner", &GroupMember::User(member.clone()));
        let outer = f.group_with(&f.system, "outer", &GroupMember::Group(inner.clone()));
        let group_assignment = f.assign(&f.system, Subject::Group(outer.clone()), &admin_role);

        let child = CreateRoleRequest {
            name: "ops".into(),
            parent_roles: vec![admin_role.clone()],
            ..CreateRoleRequest::default()
        };
        let child = rbac.create_role(&f.system, &child).expect("child role").id;
        let heir = f.operator("heir");
        f.assign(&f.system, Subject::User(heir.clone()), &child);

        let granted = f.operator("granted");
        f.grant_admin(&f.system, &granted);

        let (inner, outer) = (inner.as_uuid(), outer.as_uuid());
        let (d, m, g) = (direct.as_uuid(), member.as_uuid(), granted.as_uuid());
        let (to_direct, to_group) = (direct_assignment.as_uuid(), group_assignment.as_uuid());
        let (child, admin_role_id) = (child.as_uuid(), admin_role.as_uuid());
        let org = uuid::Uuid::new_v4();
        let empty = "name=realm.admin&permissions=&scope_kind=realm";
        let revoke = "permission=hearth.admin&scope=realm";
        let removals = [
            (&direct, format!("users/{d}/roles/{to_direct}/unassign"), ""),
            (
                &direct,
                format!("organizations/{org}/members/{d}/rbac/{to_direct}/unassign"),
                "",
            ),
            (
                &member,
                format!("groups/{outer}/roles/{to_group}/unassign"),
                "",
            ),
            (&member, format!("groups/{inner}/delete"), ""),
            (&member, format!("groups/{outer}/delete"), ""),
            (
                &member,
                format!("groups/{inner}/members/user/{m}/remove"),
                "",
            ),
            (
                &member,
                format!("groups/{outer}/members/group/{inner}/remove"),
                "",
            ),
            (&heir, format!("rbac/roles/{child}/delete"), ""),
            (&heir, format!("rbac/roles/{admin_role_id}/delete"), ""),
            (&heir, format!("rbac/roles/{admin_role_id}/edit"), empty),
            (&granted, format!("users/{g}/permissions/revoke"), revoke),
            (
                &granted,
                format!("organizations/{org}/members/{g}/permissions/revoke"),
                revoke,
            ),
        ];
        for (actor, path, form) in &removals {
            let answer = f.post(actor, &format!("system/{path}"), form, htmx).await;
            assert!(f.is_admin(&f.system, actor), "{path} (htmx {htmx})");
            if htmx {
                let toast = answer.headers().get("hx-trigger").expect("a toast");
                assert!(toast.to_str().expect("text").contains("your own"), "{path}");
            } else {
                assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{path}");
            }
        }

        f.assign(&f.system, Subject::User(member.clone()), &admin_role);
        let path = format!("system/groups/{outer}/delete");
        let _answer = f.post(&member, &path, "", htmx).await;
        let gone = rbac
            .get_group(&f.system, &GroupId::new(*outer))
            .expect("read");
        assert!(gone.is_none(), "the direct role still gives the rights");
        assert!(f.is_admin(&f.system, &member));

        let path = format!("system/{}", removals[0].1);
        let _answer = f.post(&heir, &path, "", htmx).await;
        assert!(!f.is_admin(&f.system, &direct), "another operator may");
    }
}

#[tokio::test]
async fn the_admin_api_never_takes_the_own_admin_rights_away() {
    let f = Fixture::new().await;
    let admin_role = f.realm_admin(&f.system);
    let me = f.operator("me");
    let subject = Subject::User(me.clone());
    let assignment = f.assign(&f.system, subject, &admin_role);
    let member = f.operator("member");
    let inner = f.group_with(&f.system, "inner", &GroupMember::User(member.clone()));
    let outer = f.group_with(&f.system, "outer", &GroupMember::Group(inner.clone()));
    let to_group = f.assign(&f.system, Subject::Group(outer.clone()), &admin_role);
    let granted = f.operator("granted");
    f.grant_admin(&f.system, &granted);

    let (role, inner, outer) = (admin_role.as_uuid(), inner.as_uuid(), outer.as_uuid());
    let (m, g) = (member.as_uuid(), granted.as_uuid());
    let (own, to_group) = (assignment.as_uuid(), to_group.as_uuid());
    let no_rights = r#"{"permissions":[]}"#;
    for (actor, method, path, body) in [
        (&me, "DELETE", format!("assignments/{own}"), ""),
        (&me, "DELETE", format!("roles/{role}?cascade=true"), ""),
        (&me, "PATCH", format!("roles/{role}"), no_rights),
        (&member, "DELETE", format!("assignments/{to_group}"), ""),
        (&member, "DELETE", format!("groups/{inner}"), ""),
        (&member, "DELETE", format!("groups/{outer}"), ""),
        (&member, "DELETE", format!("groups/{inner}/members/{m}"), ""),
        (
            &member,
            "DELETE",
            format!("groups/{outer}/members/{inner}?type=group"),
            "",
        ),
        (
            &granted,
            "DELETE",
            format!("users/{g}/permissions/hearth.admin"),
            "",
        ),
    ] {
        let status = f.rest(actor, method, &path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
        assert!(f.is_admin(&f.system, actor), "{method} {path}");
    }
}

#[tokio::test]
async fn the_console_lists_every_administrator_and_names_what_else_gives_the_rights() {
    let f = Fixture::new().await;
    let operator = f.operator("operator");
    f.assign(
        &f.system,
        Subject::User(operator.clone()),
        &f.realm_admin(&f.system),
    );
    let admin_role = f.realm_admin(&f.tenant);
    let make = |name: &str| {
        let user = f.h.identity().create_user(&f.tenant, &user_request(name));
        user.expect("user").id().clone()
    };
    let (direct, member, granted, plain) = (
        make("direct"),
        make("member"),
        make("granted"),
        make("plain"),
    );
    f.assign(&f.tenant, Subject::User(direct.clone()), &admin_role);
    f.assign(&f.tenant, Subject::User(member.clone()), &admin_role);
    let group = f.group_with(&f.tenant, "admins", &GroupMember::User(member.clone()));
    f.assign(&f.tenant, Subject::Group(group.clone()), &admin_role);
    f.grant_admin(&f.tenant, &granted);
    let sub = f.h.rbac().get_role_by_name(&f.tenant, "hearth.realm.admin");
    f.assign(
        &f.tenant,
        Subject::User(plain),
        &sub.expect("lookup").expect("seed role").id,
    );

    let page = f.page(&operator, &f.tenant_name, None).await;
    for name in ["direct", "member", "granted"] {
        assert!(page.contains(&format!("{name}@example.com")), "{name}");
    }
    assert!(
        !page.contains("plain@example.com"),
        "holds hearth.realm.admin only"
    );

    let revokes = || {
        let mut query = hearth::audit::AuditQuery::for_realm(f.tenant.clone());
        query.action = Some(hearth::audit::AuditAction::RoleRevoked);
        f.h.audit().query(&query).expect("audit").len()
    };
    for (user, reason) in [
        (&direct, None),
        (&member, Some("the group admins")),
        (&granted, Some("the direct permission hearth.admin")),
    ] {
        let before = (revokes(), f.assignments(user));
        let path = format!("{}/admins/{}/revoke", f.tenant_name, user.as_uuid());
        let answer = f.post(&operator, &path, "", false).await;
        assert_eq!(answer.status(), StatusCode::SEE_OTHER);
        assert_eq!(f.is_admin(&f.tenant, user), reason.is_some());
        let flash = answer.headers().get(header::SET_COOKIE);
        let flash = flash.map(|c| c.to_str().expect("text").split(';').next().expect("pair"));
        assert_eq!(flash.is_some(), reason.is_some());
        let Some(reason) = reason else {
            assert_eq!(revokes(), before.0 + 1);
            continue;
        };
        assert_eq!(
            (revokes(), f.assignments(user)),
            before,
            "nothing is changed"
        );
        let page = f.page(&operator, &f.tenant_name, flash).await;
        assert!(page.contains(reason), "{reason}");

        let edit = format!("{}/users/{}/edit", f.tenant_name, user.as_uuid());
        let form = "email=new@example.com&display_name=new&status=Active";
        let answer = f.post(&operator, &edit, form, false).await;
        let body = to_bytes(answer.into_body(), 1 << 22).await.expect("body");
        let page = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(page.contains(reason), "{reason}");
        assert_eq!(
            (revokes(), f.assignments(user)),
            before,
            "nothing is changed"
        );
        let row = f.h.identity().get_user(&f.tenant, user).expect("read");
        assert_ne!(row.expect("user").email(), "new@example.com");
    }

    let to_member = f.h.rbac().list_group_assignments(&f.tenant, &group);
    let to_member = to_member.expect("read").remove(0).id;
    f.h.rbac()
        .unassign_role(&f.tenant, &to_member)
        .expect("off");
    let path = format!("{}/admins/{}/revoke", f.tenant_name, member.as_uuid());
    let _answer = f.post(&operator, &path, "", false).await;
    assert!(
        !f.is_admin(&f.tenant, &member),
        "now the role is the last source"
    );
}

#[tokio::test]
async fn an_operator_over_a_token_limit_still_runs_the_console() {
    let f = Fixture::new().await;
    let rbac = f.h.rbac();
    let admin_role = f.realm_admin(&f.system);
    let role_with = |name: String, permissions: Vec<Permission>| {
        let request = CreateRoleRequest {
            name,
            permissions,
            ..CreateRoleRequest::default()
        };
        rbac.create_role(&f.system, &request).expect("role").id
    };

    let many_groups = f.operator("groups");
    let member = GroupMember::User(many_groups.clone());
    let groups: Vec<_> = (0..51)
        .map(|n| f.group_with(&f.system, &format!("g{n}"), &member))
        .collect();
    let leave = format!(
        "groups/{}/members/user/{}/remove",
        groups[0].as_uuid(),
        many_groups.as_uuid()
    );

    let many_roles = f.operator("roles");
    let subject = Subject::User(many_roles.clone());
    let roles: Vec<_> = (0..50)
        .map(|n| {
            f.assign(
                &f.system,
                subject.clone(),
                &role_with(format!("r{n}"), vec![]),
            )
        })
        .collect();
    let unassign = format!(
        "users/{}/roles/{}/unassign",
        many_roles.as_uuid(),
        roles[0].as_uuid()
    );

    let many_permissions = f.operator("permissions");
    let wide = (0..100).map(|n| Permission::new(format!("app.p{n}")).expect("name"));
    let wide = role_with("wide".into(), wide.collect());
    f.assign(&f.system, Subject::User(many_permissions.clone()), &wide);
    let delete = format!("rbac/roles/{}/delete", wide.as_uuid());

    for (operator, undo) in [
        (&many_groups, leave),
        (&many_roles, unassign),
        (&many_permissions, delete),
    ] {
        f.assign(&f.system, Subject::User(operator.clone()), &admin_role);
        let token = || rbac.resolve_permissions(operator, &f.system, None, None);
        assert!(
            matches!(token(), Err(RbacError::TokenSizeExceeded { .. })),
            "{undo}: a token stays refused"
        );
        let page = f.page(operator, "system", None).await;
        let email = f.h.identity().get_user(&f.system, operator).expect("read");
        assert!(
            page.contains(email.expect("user").email()),
            "{undo}: listed"
        );
        let answer = f.post(operator, &format!("system/{undo}"), "", false).await;
        assert_eq!(answer.status(), StatusCode::SEE_OTHER, "{undo}");
        assert!(f.is_admin(&f.system, operator), "{undo}");
    }

    let user = f.h.identity().create_user(&f.tenant, &user_request("over"));
    let user = user.expect("user").id().clone();
    for n in 0..51 {
        f.group_with(
            &f.tenant,
            &format!("g{n}"),
            &GroupMember::User(user.clone()),
        );
    }
    let held = f.realm_admin(&f.tenant);
    f.assign(&f.tenant, Subject::User(user.clone()), &held);
    let page = f.page(&many_groups, &f.tenant_name, None).await;
    assert!(page.contains("over@example.com"));
    let revoke = format!("{}/admins/{}/revoke", f.tenant_name, user.as_uuid());
    f.post(&many_groups, &revoke, "", false).await;
    assert_eq!(f.assignments(&user), 0, "Revoke works over the limit");
}
