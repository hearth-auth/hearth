use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{OrganizationId, PageRequest, RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateOrganizationRequest, CreateUserRequest, EmbeddedIdentityEngine, ExternalIdChange,
    IdentityConfig, IdentityEngine, OrganizationRole, SessionContext,
    UpdateScimOrganizationRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::prelude::*;
use hearth::rbac::{
    AccessRemoval, AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest,
    EmbeddedRbacEngine, GroupId, GroupMember, Permission, RbacEngine, RbacError, RoleId,
    RoleStatus, Scope, Subject, UpdateRoleRequest, UserPermissionGrant,
};
use hearth::storage::{RetryClass, StorageEngine};
use hearth_test_support::browser::opened_field;
use hearth_test_support::common;
use hearth_test_support::hooked_storage::HookedStorage;
use serde_json::json;
use tower::ServiceExt as _;

const SECRET: [u8; 32] = [42; 32];
const CSRF: &str = "csrf";

struct Fixture {
    h: Arc<common::TestHarness>,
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
        Self::on(Arc::new(h), &tenant, None)
    }

    fn on(
        h: Arc<common::TestHarness>,
        tenant: &RealmId,
        node: Option<(Arc<dyn IdentityEngine>, Arc<dyn RbacEngine>)>,
    ) -> Self {
        let row = h.identity().get_realm(tenant).expect("read");
        let tenant_name = row.expect("realm").name().to_string();
        let (identity, rbac) = node.unwrap_or_else(|| (h.identity_arc(), h.rbac_arc()));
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
            Arc::clone(&identity),
            Arc::clone(&rbac),
            Arc::new(email.expect("email")),
            dir,
        );
        let web = WebState::new(
            Arc::clone(&identity),
            Arc::clone(&rbac),
            h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(SECRET),
            None,
            h.clock_arc(),
        );
        let api = AppState::new(identity, rbac, h.audit_arc(), h.clock_arc());
        Self {
            ui: web::router(web.with_dev_mode(true)),
            api: hearth::protocol::http::router(Arc::new(api)),
            system: RealmId::new(uuid::Uuid::nil()),
            tenant: tenant.clone(),
            tenant_name,
            h,
        }
    }

    fn second_node(&self) -> (Self, Arc<HookedStorage>) {
        let (identity, rbac, storage) = self.second_engines();
        let node = Self::on(Arc::clone(&self.h), &self.tenant, Some((identity, rbac)));
        (node, storage)
    }

    fn second_engine(&self) -> (Arc<dyn IdentityEngine>, Arc<HookedStorage>) {
        let (identity, _, storage) = self.second_engines();
        (identity, storage)
    }

    fn second_engines(
        &self,
    ) -> (
        Arc<dyn IdentityEngine>,
        Arc<dyn RbacEngine>,
        Arc<HookedStorage>,
    ) {
        let storage = Arc::new(HookedStorage::new(self.h.storage_arc()));
        let shared = || Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let rbac = Arc::new(EmbeddedRbacEngine::new(shared(), self.h.clock_arc()));
        let identity = EmbeddedIdentityEngine::with_rbac(
            shared(),
            self.h.clock_arc(),
            IdentityConfig::default(),
            Arc::clone(&rbac) as Arc<dyn RbacEngine>,
            Arc::new(EmbeddedAuditEngine::new(shared(), self.h.clock_arc())),
        );
        (Arc::new(identity.expect("identity engine")), rbac, storage)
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
        let rbac = EmbeddedRbacEngine::new(self.h.storage_arc(), self.h.clock_arc());
        let held = rbac.resolve_permissions(user, realm, None, None);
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
        let request = self.form(actor, path, form, htmx);
        self.ui.clone().oneshot(request).await.expect("answer")
    }

    fn system_form(&self, actor: &UserId, path: &str, form: &str, htmx: bool) -> Request<Body> {
        self.form(actor, &format!("system/{path}"), form, htmx)
    }

    fn form(&self, actor: &UserId, path: &str, form: &str, htmx: bool) -> Request<Body> {
        let uri = format!("/ui/admin/realms/{path}");
        let cookie = self.cookie(actor);
        let opened = if path.ends_with("/edit") {
            let (app, cookie, uri) = (self.ui.clone(), cookie.clone(), uri.clone());
            apart(async move { opened_field(&app, &cookie, &uri).await })
        } else {
            String::new()
        };
        let mut request = Request::post(uri)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if htmx {
            request = request.header("HX-Request", "true");
        }
        request
            .body(Body::from(format!("_csrf={CSRF}&{form}{opened}")))
            .expect("request")
    }

    async fn rest(&self, actor: &UserId, method: &str, path: &str, body: &str) -> StatusCode {
        let request = self.rest_request(actor, method, &format!("/admin/{path}"), body);
        let answer = self.api.clone().oneshot(request).await.expect("answer");
        answer.status()
    }

    fn rest_request(&self, actor: &UserId, method: &str, uri: &str, body: &str) -> Request<Body> {
        self.rest_request_in(&self.system, actor, method, uri, body)
    }

    fn rest_request_in(
        &self,
        realm: &RealmId,
        actor: &UserId,
        method: &str,
        uri: &str,
        body: &str,
    ) -> Request<Body> {
        let identity = self.h.identity();
        let session = identity
            .create_session(realm, actor, &SessionContext::default())
            .expect("session");
        let tokens = identity
            .issue_tokens(realm, actor, session.id())
            .expect("tokens");
        Request::builder()
            .method(method)
            .uri(uri)
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Authorization", format!("Bearer {}", tokens.access_token()))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request")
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
            scope_kind: hearth::rbac::RoleScopeKind::Any,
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
            scope_kind: hearth::rbac::RoleScopeKind::Any,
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

struct Removal {
    name: &'static str,
    written: &'static str,
    from: fn(&Fixture, &UserId),
    request: fn(&Fixture, &UserId, &UserId) -> Request<Body>,
    in_console: bool,
}

fn role_holder(f: &Fixture, user: &UserId) {
    let role = f.realm_admin(&f.system);
    f.assign(&f.system, Subject::User(user.clone()), &role);
}

fn own_role_holder(f: &Fixture, user: &UserId) {
    let role = CreateRoleRequest {
        name: "ops".into(),
        parent_roles: vec![f.realm_admin(&f.system)],
        scope_kind: hearth::rbac::RoleScopeKind::Any,
        ..CreateRoleRequest::default()
    };
    let role = f.h.rbac().create_role(&f.system, &role).expect("role").id;
    f.assign(&f.system, Subject::User(user.clone()), &role);
}

fn group_member(f: &Fixture, user: &UserId) {
    let group = f.group_with(&f.system, "ops", &GroupMember::User(user.clone()));
    let role = f.realm_admin(&f.system);
    f.assign(&f.system, Subject::Group(group), &role);
}

fn direct_holder(f: &Fixture, user: &UserId) {
    f.grant_admin(&f.system, user);
}

fn ops_role(f: &Fixture) -> uuid::Uuid {
    let role = f.h.rbac().get_role_by_name(&f.system, "ops");
    *role.expect("read").expect("role").id.as_uuid()
}

fn ops_group(f: &Fixture) -> uuid::Uuid {
    let page = PageRequest::new(0, 10);
    let groups = f.h.rbac().list_groups(&f.system, &page).expect("read");
    let group = groups.items.iter().find(|group| group.slug == "ops");
    *group.expect("group").id.as_uuid()
}

fn over_the_api() -> Vec<Removal> {
    let over_the_api = |name, request| Removal {
        name,
        written: "usr:id:",
        from: role_holder,
        request,
        in_console: false,
    };
    vec![
        over_the_api("PATCH the user", |f, me, them| {
            let path = format!("/admin/users/{}", them.as_uuid());
            f.rest_request(me, "PATCH", &path, r#"{"status":"USER_STATUS_DISABLED"}"#)
        }),
        over_the_api("DELETE the user", |f, me, them| {
            let path = format!("/admin/users/{}", them.as_uuid());
            f.rest_request(me, "DELETE", &path, "")
        }),
        over_the_api("disable in bulk", |f, me, them| {
            let body = json!({"operation": "disable", "user_ids": [them.as_uuid()]});
            f.rest_request(me, "POST", "/admin/users/bulk", &body.to_string())
        }),
        over_the_api("SCIM DELETE", |f, me, them| {
            let path = format!("/scim/v2/Users/{}", them.as_uuid());
            f.rest_request(me, "DELETE", &path, "")
        }),
        over_the_api("SCIM PUT", |f, me, them| {
            let path = format!("/scim/v2/Users/{}", them.as_uuid());
            let body = r#"{"userName":"them@example.com","active":false}"#;
            f.rest_request(me, "PUT", &path, body)
        }),
        over_the_api("SCIM PATCH", |f, me, them| {
            let path = format!("/scim/v2/Users/{}", them.as_uuid());
            let body = r#"{"Operations":[{"op":"replace","path":"active","value":false}]}"#;
            f.rest_request(me, "PATCH", &path, body)
        }),
    ]
}

fn in_the_console() -> Vec<Removal> {
    let in_console = |name, written, from, request| Removal {
        name,
        written,
        from,
        request,
        in_console: true,
    };
    vec![
        in_console("delete the user", "usr:id:", role_holder, |f, me, them| {
            f.system_form(me, &format!("users/{}/delete", them.as_uuid()), "", false)
        }),
        in_console("edit the user", "usr:id:", role_holder, |f, me, them| {
            let form = "email=them@example.com&display_name=them&status=Disabled&admin=on";
            f.system_form(me, &format!("users/{}/edit", them.as_uuid()), form, false)
        }),
        in_console(
            "deactivate in bulk",
            "usr:id:",
            role_holder,
            |f, me, them| {
                let form = format!("ids={}&bulk_action=deactivate", them.as_uuid());
                f.system_form(me, "users/bulk-action", &form, false)
            },
        ),
        in_console("revoke", "rba:assign:", role_holder, |f, me, them| {
            f.system_form(me, &format!("admins/{}/revoke", them.as_uuid()), "", false)
        }),
        in_console(
            "clear the box",
            "rba:assign:",
            role_holder,
            |f, me, them| {
                let form = "email=them@example.com&display_name=them&status=Active";
                f.system_form(me, &format!("users/{}/edit", them.as_uuid()), form, false)
            },
        ),
        in_console("unassign", "rba:assign:", role_holder, |f, me, them| {
            let held = f.h.rbac().list_user_assignments(&f.system, them);
            let held = held.expect("read")[0].id.as_uuid().to_string();
            let path = format!("users/{}/roles/{held}/unassign", them.as_uuid());
            f.system_form(me, &path, "", false)
        }),
        in_console(
            "remove the member",
            "rba:gm:",
            group_member,
            |f, me, them| {
                let (group, them) = (ops_group(f), them.as_uuid());
                let path = format!("groups/{group}/members/user/{them}/remove");
                f.system_form(me, &path, "", false)
            },
        ),
        in_console(
            "delete the group",
            "rba:group:",
            group_member,
            |f, me, _| f.system_form(me, &format!("groups/{}/delete", ops_group(f)), "", false),
        ),
        in_console("edit the role", "rba:role:", own_role_holder, |f, me, _| {
            let form = "name=ops&permissions=&scope_kind=any";
            let path = format!("rbac/roles/{}/edit", ops_role(f));
            f.system_form(me, &path, form, false)
        }),
        in_console("delete the role", "rba:", own_role_holder, |f, me, _| {
            f.system_form(me, &format!("rbac/roles/{}/delete", ops_role(f)), "", false)
        }),
        in_console(
            "revoke directly",
            "rba:user_perm:",
            direct_holder,
            |f, me, them| {
                let path = format!("users/{}/permissions/revoke", them.as_uuid());
                f.system_form(me, &path, "permission=hearth.admin&scope=realm", false)
            },
        ),
    ]
}

fn run_apart(app: axum::Router, request: Request<Body>) -> StatusCode {
    apart(async move { app.oneshot(request).await.expect("answer").status() })
}

fn apart<T: Send + 'static>(work: impl std::future::Future<Output = T> + Send + 'static) -> T {
    let run = std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        runtime.block_on(work)
    });
    run.join().expect("the other request")
}

#[tokio::test(flavor = "multi_thread")]
async fn two_operators_who_remove_each_other_at_once_leave_one() {
    let mut wrong = Vec::new();
    for removal in over_the_api().into_iter().chain(in_the_console()) {
        let there = Fixture::new().await;
        let (here, storage) = there.second_node();
        let me = there.operator("me");
        let them = there.operator("them");
        direct_holder(&there, &me);
        (removal.from)(&there, &them);

        let mine = (removal.request)(&here, &me, &them);
        let path = format!("/admin/users/{}", me.as_uuid());
        let theirs = there.rest_request(&them, "DELETE", &path, "");
        let other_app = there.api.clone();
        storage.before_next_write(removal.written, move || {
            assert_eq!(run_apart(other_app, theirs), StatusCode::NO_CONTENT);
        });
        let app = if removal.in_console {
            &here.ui
        } else {
            &here.api
        };
        let answer = app.clone().oneshot(mine).await.expect("answer").status();
        storage.assert_hook_ran();
        let refused = answer == StatusCode::FORBIDDEN || removal.name == "disable in bulk";
        if !removal.in_console && !refused {
            wrong.push(format!("{} answers {answer}, not 403", removal.name));
        }
        if answer.is_server_error() {
            wrong.push(format!("{} answers {answer}", removal.name));
        }
        if !there.is_admin(&there.system, &them) {
            wrong.push(format!("{} answers {answer}: nobody is left", removal.name));
        }
    }
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_who_gives_up_two_sources_at_once_keeps_one() {
    let there = Fixture::new().await;
    let (here, storage) = there.second_node();
    let me = there.operator("me");
    group_member(&there, &me);
    let role = there.realm_admin(&there.system);
    let held = there.assign(&there.system, Subject::User(me.clone()), &role);

    let (id, group) = (me.as_uuid(), ops_group(&there));
    let leave = format!("groups/{group}/members/user/{id}/remove");
    let leave = there.system_form(&me, &leave, "", false);
    let other_app = there.ui.clone();
    storage.before_next_write("rba:assign:", move || {
        assert_eq!(run_apart(other_app, leave), StatusCode::SEE_OTHER);
    });
    let unassign = format!("system/users/{id}/roles/{}/unassign", held.as_uuid());
    let answer = here.post(&me, &unassign, "", false).await;
    storage.assert_hook_ran();
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    assert!(there.is_admin(&there.system, &me));
}

#[tokio::test(flavor = "multi_thread")]
async fn removals_that_do_not_touch_each_other_all_succeed() {
    let there = Fixture::new().await;
    let (here, storage) = there.second_node();
    let [me, other, first, second] = ["me", "other", "first", "second"].map(|n| there.operator(n));
    for user in [&me, &other, &first, &second] {
        direct_holder(&there, user);
    }
    let path = format!("/admin/users/{}", second.as_uuid());
    let theirs = there.rest_request(&other, "DELETE", &path, "");
    let other_app = there.api.clone();
    storage.before_next_write("usr:id:", move || {
        assert_eq!(run_apart(other_app, theirs), StatusCode::NO_CONTENT);
    });
    let path = format!("users/{}", first.as_uuid());
    let answer = here.rest(&me, "DELETE", &path, "").await;
    storage.assert_hook_ran();
    assert_eq!(answer, StatusCode::NO_CONTENT);
    for (user, stays) in [
        (&me, true),
        (&other, true),
        (&first, false),
        (&second, false),
    ] {
        let account = there.h.identity().get_user(&there.system, user);
        assert_eq!(account.expect("read").is_some(), stays);
    }
}

#[tokio::test]
async fn the_check_before_a_role_change_sees_the_role_as_it_will_be_written() {
    let admin = Permission::new("hearth.admin").expect("name");
    let unchanged = UpdateRoleRequest::default;
    let changes = [
        (
            "a new text",
            UpdateRoleRequest {
                description: Some(Some("text".into())),
                ..unchanged()
            },
            true,
        ),
        (
            "no parent",
            UpdateRoleRequest {
                parent_roles: Some(Vec::new()),
                ..unchanged()
            },
            false,
        ),
        (
            "archived",
            UpdateRoleRequest {
                status: Some(RoleStatus::Archived),
                ..unchanged()
            },
            false,
        ),
    ];
    for (what, change, stays_admin) in changes {
        let f = Fixture::new().await;
        let user = f.operator("operator");
        let rbac = f.h.rbac();
        let role = CreateRoleRequest {
            name: "child".into(),
            parent_roles: vec![f.realm_admin(&f.system)],
            scope_kind: hearth::rbac::RoleScopeKind::Any,
            ..CreateRoleRequest::default()
        };
        let role = rbac.create_role(&f.system, &role).expect("role").id;
        f.assign(&f.system, Subject::User(user.clone()), &role);
        assert!(f.is_admin(&f.system, &user), "{what}: before");

        let update = AccessRemoval::RoleUpdate(role.clone(), change.clone());
        let seen = rbac.resolve_without(&user, &f.system, None, Some(&update));
        let seen = seen.expect("resolve").permissions.contains(&admin);
        rbac.update_role(&f.system, &role, &change).expect("update");
        assert_eq!(seen, stays_admin, "{what}: the check");
        assert_eq!(
            f.is_admin(&f.system, &user),
            stays_admin,
            "{what}: the store"
        );
    }
}

const MEMBERSHIP: &str = "orgm:org:";

struct InOrganization {
    f: Fixture,
    me: UserId,
    member: UserId,
    org: OrganizationId,
    role: RoleId,
}

impl InOrganization {
    async fn new() -> Self {
        let f = Fixture::new().await;
        let [me, member] = ["me", "member"].map(|name| {
            let user = f.h.identity().create_user(&f.tenant, &user_request(name));
            user.expect("user").id().clone()
        });
        f.grant_admin(&f.tenant, &me);
        let org = CreateOrganizationRequest {
            name: "Org".into(),
            slug: "org".into(),
            ..CreateOrganizationRequest::default()
        };
        let org = f.h.identity().create_organization(&f.tenant, &org);
        let org = org.expect("organization").id().clone();
        let role = CreateRoleRequest {
            name: "editor".into(),
            scope_kind: hearth::rbac::RoleScopeKind::Any,
            ..CreateRoleRequest::default()
        };
        let role = f.h.rbac().create_role(&f.tenant, &role).expect("role").id;
        let joined = Self {
            f,
            me,
            member,
            org,
            role,
        };
        joined.join();
        joined
    }

    fn join(&self) {
        self.f
            .h
            .identity()
            .add_member(
                &self.f.tenant,
                &self.org,
                &self.member,
                OrganizationRole::Member,
            )
            .expect("join");
    }

    fn grants(&self) -> [(String, String); 2] {
        let (user, org) = (self.member.as_uuid(), self.org.as_uuid());
        let role = self.role.as_uuid();
        [
            (
                format!("/admin/users/{user}/roles"),
                json!({"role_id": role, "org_id": org}).to_string(),
            ),
            (
                format!("/admin/users/{user}/permissions"),
                json!({"permission": "billing.read", "org_id": org}).to_string(),
            ),
        ]
    }

    fn held(&self) -> (usize, usize) {
        let rbac = EmbeddedRbacEngine::new(self.f.h.storage_arc(), self.f.h.clock_arc());
        let roles = rbac.list_user_assignments(&self.f.tenant, &self.member);
        let permissions = rbac.list_user_permissions(&self.f.tenant, &self.member);
        (
            roles.expect("roles").len(),
            permissions.expect("permissions").len(),
        )
    }
}

fn leave(identity: &dyn IdentityEngine, o: &InOrganization, over_scim: bool) {
    let (realm, org) = (&o.f.tenant, &o.org);
    if over_scim {
        let change = UpdateScimOrganizationRequest {
            name: None,
            external_id: ExternalIdChange::Keep,
            expected_updated_at: None,
            add_members: Vec::new(),
            remove_members: vec![o.member.clone()],
            audit: None,
        };
        let left = identity.update_scim_organization(realm, org, &change);
        left.expect("leave");
    } else {
        identity
            .remove_member(realm, org, &o.member)
            .expect("leave");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_leaves_keeps_no_right_in_the_organization() {
    for over_scim in [false, true] {
        let o = InOrganization::new().await;
        for (path, body) in o.grants() {
            let request =
                o.f.rest_request_in(&o.f.tenant, &o.me, "POST", &path, &body);
            let answer = o.f.api.clone().oneshot(request).await.expect("answer");
            assert_eq!(answer.status(), StatusCode::CREATED, "{path}");
        }
        assert_eq!(o.held(), (1, 1));

        leave(o.f.h.identity(), &o, over_scim);
        assert_eq!(o.held(), (0, 0), "over SCIM: {over_scim}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_in_an_organization_is_refused_when_the_member_leaves_first() {
    for (which, written) in [(0, "rba:assign:"), (1, "rba:user_perm:")] {
        let o = InOrganization::new().await;
        let (here, storage) = o.f.second_node();
        let (path, body) = &o.grants()[which];
        let request = o.f.rest_request_in(&o.f.tenant, &o.me, "POST", path, body);
        let there = o.f.h.identity_arc();
        let (realm, org, member) = (o.f.tenant.clone(), o.org.clone(), o.member.clone());
        storage.before_next_write(written, move || {
            there.remove_member(&realm, &org, &member).expect("leave");
        });

        let answer = here.api.clone().oneshot(request).await.expect("answer");
        storage.assert_hook_ran();
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(o.held(), (0, 0), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rights_in_an_organization_go_in_the_same_write_as_the_membership() {
    for over_scim in [false, true] {
        let o = Arc::new(InOrganization::new().await);
        for (path, body) in o.grants() {
            let request =
                o.f.rest_request_in(&o.f.tenant, &o.me, "POST", &path, &body);
            let answer = o.f.api.clone().oneshot(request).await.expect("answer");
            assert_eq!(answer.status(), StatusCode::CREATED, "{path}");
        }
        let (identity, storage) = o.f.second_engine();
        let seen = Arc::clone(&o);
        storage.after_next_write(MEMBERSHIP, move || {
            assert_eq!(seen.held(), (0, 0), "over SCIM: {over_scim}");
        });
        leave(identity.as_ref(), &o, over_scim);
        storage.assert_hook_ran();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_given_while_the_member_leaves_goes_too() {
    for over_scim in [false, true] {
        let o = InOrganization::new().await;
        let (identity, storage) = o.f.second_engine();
        for (path, body) in o.grants() {
            let request =
                o.f.rest_request_in(&o.f.tenant, &o.me, "POST", &path, &body);
            let app = o.f.api.clone();
            storage.before_next_write(MEMBERSHIP, move || {
                assert_eq!(run_apart(app, request), StatusCode::CREATED);
            });
            leave(identity.as_ref(), &o, over_scim);
            storage.assert_hook_ran();
            assert_eq!(o.held(), (0, 0), "{path}, over SCIM: {over_scim}");
            o.join();
        }
    }
}

#[tokio::test]
async fn a_bulk_disable_has_its_event_when_those_of_its_users_failed() {
    let f = Fixture::new().await;
    let [me, them] = ["me", "them"].map(|name| {
        let user = f.operator(name);
        role_holder(&f, &user);
        user
    });
    let signed_in =
        f.h.identity()
            .create_session(&f.system, &them, &SessionContext::default());
    signed_in.expect("session");
    let (node, storage) = f.second_node();
    storage.cut_off_writes_of("audit:", RetryClass::Unavailable);

    let body = json!({"operation": "disable", "user_ids": [them.as_uuid()]});
    let request = f.rest_request(&me, "POST", "/admin/users/bulk", &body.to_string());
    let answer = node.api.oneshot(request).await.expect("answer");
    assert_eq!(answer.status(), StatusCode::OK);
    let body = to_bytes(answer.into_body(), 10_000).await.expect("body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert!(
        body["results"][0]["error"].is_string(),
        "the event of the ended session failed: {body}"
    );
    let disabled = f.h.identity().get_user(&f.system, &them).expect("read");
    assert_eq!(disabled.expect("user").status(), UserStatus::Disabled);
    let bulk = AuditQuery {
        action: Some(AuditAction::BulkUsersDisabled),
        ..AuditQuery::for_realm(f.system.clone())
    };
    let events = f.h.audit().query(&bulk).expect("query");
    assert_eq!(events.len(), 1, "{events:?}");
}
