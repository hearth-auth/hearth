use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::cluster::{ClusterEngine, ClusterStorageAdapter};
use hearth::core::{ClientId, Clock, OrganizationId, RealmId, SystemClock, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::{
    ConsentGrant, ConsentKey, ConsentSurface, CreateOrganizationRequest, CreateRealmRequest,
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine,
    OrganizationRole, RegisterClientRequest, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::prelude::*;
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, EmbeddedRbacEngine, GroupId,
    GroupMember, Permission, RbacEngine, RoleId, RoleScopeKind, Scope, Subject, UpdateRoleRequest,
    UserPermissionGrant,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;
use serde_json::{json, Value};
use tower::ServiceExt as _;

type Act = Box<dyn FnOnce() + Send>;

struct Node {
    storage: Arc<HookedStorage>,
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<EmbeddedRbacEngine>,
}

impl Node {
    fn on(store: &Arc<EmbeddedStorageEngine>) -> (Self, Arc<dyn AuditEngine>) {
        let single = ClusterEngine::single_node(Arc::clone(store));
        let storage = Arc::new(HookedStorage::new(Arc::new(ClusterStorageAdapter::new(
            Arc::new(single),
        ))));
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let shared = || Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let rbac = Arc::new(EmbeddedRbacEngine::new(shared(), Arc::clone(&clock)));
        let audit = Arc::new(EmbeddedAuditEngine::new(shared(), Arc::clone(&clock)));
        let identity = EmbeddedIdentityEngine::with_rbac(
            shared(),
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac) as Arc<dyn RbacEngine>,
            Arc::clone(&audit) as Arc<dyn AuditEngine>,
        );
        let node = Self {
            storage,
            identity: Arc::new(identity.expect("identity engine")),
            rbac,
        };
        (node, audit)
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    app: axum::Router,
    serving: Node,
    other: Arc<Node>,
    realm: RealmId,
    sub: String,
    full: UserId,
    client: ClientId,
}

struct Target {
    user: UserId,
    group: GroupId,
    org: OrganizationId,
    admin_role: RoleId,
    plain_role: RoleId,
}

struct Case {
    method: &'static str,
    uri: String,
    body: Value,
}

fn case(method: &'static str, uri: String, body: Value) -> Case {
    Case { method, uri, body }
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("storage");
        let store = Arc::new(store);
        let (serving, audit) = Node::on(&store);
        let (other, _) = Node::on(&store);
        let realm = CreateRealmRequest {
            name: "acme".into(),
            config: None,
        };
        let realm = serving.identity.create_realm(&realm).expect("realm");
        let realm = realm.id().clone();
        serving.rbac.seed_realm(&realm).expect("seed");
        let client = RegisterClientRequest {
            client_name: "app".into(),
            redirect_uris: vec!["https://app.example.com/cb".into()],
            grant_types: vec!["authorization_code".into()],
            declared_scopes: vec!["openid".into()],
            ..RegisterClientRequest::default()
        };
        let client = serving.identity.register_client(&realm, &client);
        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".into(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        );
        let state = AppState::new(
            Arc::clone(&serving.identity),
            Arc::clone(&serving.rbac) as Arc<dyn RbacEngine>,
            audit,
            Arc::new(SystemClock),
        )
        .with_email(Some(Arc::new(email.expect("email"))));
        let mut f = Self {
            _dir: dir,
            app: router(Arc::new(state)),
            serving,
            other: Arc::new(other),
            realm,
            sub: String::new(),
            full: UserId::generate(),
            client: client.expect("client").client_id().clone(),
        };
        f.role("docs", &["docs.read"], &[]);
        let sub = f.user("sub");
        for role in ["hearth.users.admin", "hearth.realm.admin", "docs"] {
            f.assign(Subject::User(sub.clone()), &f.role_named(role));
        }
        f.full = f.user("full");
        f.assign(Subject::User(f.full.clone()), &f.role_named("realm.admin"));
        let session = f.session(&sub);
        let tokens = f
            .serving
            .identity
            .issue_tokens(&f.realm, &sub, &session)
            .expect("tokens");
        f.sub = tokens.access_token().to_string();
        f
    }

    fn session(&self, user: &UserId) -> hearth::core::SessionId {
        let session =
            self.serving
                .identity
                .create_session(&self.realm, user, &SessionContext::default());
        session.expect("session").id().clone()
    }

    fn user(&self, name: &str) -> UserId {
        let request = CreateUserRequest {
            email: format!("{name}@example.com"),
            display_name: name.into(),
            ..CreateUserRequest::default()
        };
        let user = self.serving.identity.create_user(&self.realm, &request);
        user.expect("user").id().clone()
    }

    fn role_named(&self, name: &str) -> RoleId {
        let role = self.serving.rbac.get_role_by_name(&self.realm, name);
        role.expect("lookup").expect("role").id
    }

    fn role(&self, name: &str, permissions: &[&str], parents: &[RoleId]) -> RoleId {
        let permissions = permissions.iter().map(|p| Permission::new(*p));
        let request = CreateRoleRequest {
            name: name.into(),
            permissions: permissions.collect::<Result<_, _>>().expect("permission"),
            parent_roles: parents.to_vec(),
            scope_kind: RoleScopeKind::Any,
            ..CreateRoleRequest::default()
        };
        let role = self.serving.rbac.create_role(&self.realm, &request);
        role.expect("role").id
    }

    fn group(&self, slug: &str, members: &[UserId]) -> GroupId {
        let request = CreateGroupRequest {
            name: slug.into(),
            slug: slug.into(),
            description: None,
        };
        let group = self.serving.rbac.create_group(&self.realm, &request);
        let group = group.expect("group").id;
        for user in members {
            self.join(&group, user);
        }
        group
    }

    fn join(&self, group: &GroupId, user: &UserId) {
        let member = GroupMember::User(user.clone());
        let rbac = &self.serving.rbac;
        let joined = rbac.add_group_member(&self.realm, group, &member);
        joined.expect("member");
    }

    fn assign(&self, subject: Subject, role_id: &RoleId) {
        assign(&self.serving.rbac, &self.realm, subject, role_id);
    }

    fn organization(&self, slug: &str) -> OrganizationId {
        let request = CreateOrganizationRequest {
            name: slug.into(),
            slug: slug.into(),
            description: None,
            config: None,
            attributes: std::collections::BTreeMap::new(),
        };
        let org = self
            .serving
            .identity
            .create_organization(&self.realm, &request);
        org.expect("organization").id().clone()
    }

    fn target(&self, name: &str) -> Target {
        let user = self.user(name);
        let admin_role = self.role(
            &format!("{name}-admin"),
            &[],
            &[self.role_named("hearth.users.admin")],
        );
        let plain_role = self.role(&format!("{name}-plain"), &[], &[]);
        for role in [&admin_role, &plain_role] {
            self.assign(Subject::User(user.clone()), role);
        }
        let grant = UserPermissionGrant {
            realm_id: self.realm.clone(),
            user_id: user.clone(),
            permission: Permission::new("docs.read").expect("permission"),
            scope: Scope::Realm,
            granted_at: SystemClock.now(),
            granted_by: None,
        };
        let rbac = &self.serving.rbac;
        rbac.grant_user_permission(&self.realm, &grant)
            .expect("grant");
        let org = self.organization(name);
        let identity = &self.serving.identity;
        identity
            .add_member(&self.realm, &org, &user, OrganizationRole::Member)
            .expect("member");
        rbac.add_additional_role(&self.realm, &org, &user, &format!("{name}-plain"), None)
            .expect("extra role");
        let consent = ConsentGrant {
            key: ConsentKey {
                user_id: user.clone(),
                client_id: self.client.clone(),
                org_id: None,
                resource: None,
            },
            scopes: vec!["openid".into()],
            via: ConsentSurface::Web,
        };
        let consent = identity.grant_consent(&self.realm, &consent);
        consent.expect("consent");
        Target {
            group: self.group(name, std::slice::from_ref(&user)),
            user,
            org,
            admin_role,
            plain_role,
        }
    }

    fn changes_to_the_user(&self, name: &str, t: &Target) -> Vec<Case> {
        let (user, session) = (t.user.as_uuid(), self.session(&t.user));
        let assignments = self
            .serving
            .rbac
            .list_user_assignments(&self.realm, &t.user);
        let plain = assignments.expect("assignments");
        let plain = plain.into_iter().find(|a| a.role_id == t.plain_role);
        let plain = plain.expect("held").id;
        let docs = self.role_named("docs");
        let scim = json!({"userName": format!("{name}@example.com"), "displayName": "New"});
        let patch =
            json!({"Operations": [{"op": "replace", "path": "displayName", "value": "New"}]});
        vec![
            case(
                "DELETE",
                format!("/admin/sessions/{}", session.as_uuid()),
                Value::Null,
            ),
            case(
                "DELETE",
                format!("/admin/users/{user}/consents/{}", self.client.as_uuid()),
                Value::Null,
            ),
            case(
                "PATCH",
                format!("/admin/users/{user}"),
                json!({"display_name": "New"}),
            ),
            case(
                "POST",
                format!("/admin/users/{user}/password-email"),
                Value::Null,
            ),
            case("DELETE", format!("/admin/users/{user}"), Value::Null),
            case(
                "PATCH",
                format!(
                    "/admin/realms/{}/users/{user}/required-actions",
                    self.realm.as_uuid()
                ),
                json!({"add": ["VERIFY_EMAIL"]}),
            ),
            case(
                "POST",
                format!("/admin/users/{user}/roles"),
                json!({"role_id": docs.as_uuid().to_string()}),
            ),
            case(
                "DELETE",
                format!("/admin/assignments/{}", plain.as_uuid()),
                Value::Null,
            ),
            case(
                "POST",
                format!("/admin/users/{user}/permissions"),
                json!({"permission": "docs.read", "org_id": t.org.as_uuid().to_string()}),
            ),
            case(
                "DELETE",
                format!("/admin/users/{user}/permissions/docs.read"),
                Value::Null,
            ),
            case("PUT", format!("/scim/v2/Users/{user}"), scim),
            case("PATCH", format!("/scim/v2/Users/{user}"), patch),
            case("DELETE", format!("/scim/v2/Users/{user}"), Value::Null),
        ]
    }

    fn changes_through_groups_and_roles(&self, name: &str, t: &Target) -> Vec<Case> {
        let (user, group) = (t.user.as_uuid(), t.group.as_uuid());
        let empty = self.group(&format!("{name}-empty"), &[]);
        let empty = empty.as_uuid();
        let docs = self.role_named("docs");
        let admin_role = t.admin_role.as_uuid();
        vec![
            case(
                "POST",
                format!("/admin/groups/{group}/roles"),
                json!({"role_id": docs.as_uuid().to_string()}),
            ),
            case(
                "PATCH",
                format!("/admin/groups/{group}"),
                json!({"slug": format!("{name}-new")}),
            ),
            case("DELETE", format!("/admin/groups/{group}"), Value::Null),
            case(
                "POST",
                format!("/admin/groups/{empty}/members"),
                json!({"type": "user", "id": user.to_string()}),
            ),
            case(
                "POST",
                format!("/admin/groups/{empty}/members"),
                json!({"type": "group", "id": group.to_string()}),
            ),
            case(
                "DELETE",
                format!("/admin/groups/{group}/members/{user}"),
                Value::Null,
            ),
            case(
                "PATCH",
                format!("/admin/roles/{admin_role}"),
                json!({"parent_roles": []}),
            ),
            case(
                "DELETE",
                format!("/admin/roles/{admin_role}?cascade=true"),
                Value::Null,
            ),
        ]
    }

    fn changes_through_organizations(&self, name: &str, t: &Target) -> Vec<Case> {
        let (user, org) = (t.user.as_uuid(), t.org.as_uuid());
        let empty = self.organization(&format!("{name}-empty"));
        let empty = empty.as_uuid();
        let members = json!([{"value": user.to_string()}]);
        let add = json!({"Operations": [{"op": "add", "path": "members", "value": members}]});
        vec![
            case(
                "PATCH",
                format!("/admin/organizations/{org}"),
                json!({"status": "suspended"}),
            ),
            case("DELETE", format!("/admin/organizations/{org}"), Value::Null),
            case(
                "POST",
                format!("/admin/organizations/{org}/members/{user}/roles"),
                json!({"role_name": "docs"}),
            ),
            case(
                "DELETE",
                format!("/admin/organizations/{org}/members/{user}/roles/{name}-plain"),
                Value::Null,
            ),
            case(
                "POST",
                format!("/admin/organizations/{empty}/members"),
                json!({"user_id": user.to_string(), "role": "member"}),
            ),
            case(
                "PATCH",
                format!("/admin/organizations/{org}/members/{user}"),
                json!({"role": "admin"}),
            ),
            case(
                "DELETE",
                format!("/admin/organizations/{org}/members/{user}"),
                Value::Null,
            ),
            case(
                "POST",
                "/scim/v2/Groups".into(),
                json!({"displayName": format!("{name} team"), "members": members}),
            ),
            case(
                "PUT",
                format!("/scim/v2/Groups/{empty}"),
                json!({"displayName": "Renamed", "members": members}),
            ),
            case("PATCH", format!("/scim/v2/Groups/{empty}"), add),
            case("DELETE", format!("/scim/v2/Groups/{org}"), Value::Null),
        ]
    }

    fn rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        rows(&self.other.storage, &self.realm)
    }

    async fn call(&self, case: &Case) -> (StatusCode, Value) {
        let key = uuid::Uuid::new_v4().to_string();
        let request = Request::builder()
            .header("idempotency-key", key)
            .method(case.method)
            .uri(&case.uri)
            .header("content-type", "application/json")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {}", self.sub))
            .body(Body::from(case.body.to_string()))
            .expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("answer");
        let status = answer.status();
        let bytes = to_bytes(answer.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn on_the_other_node(&self, act: impl FnOnce(&Node, &RealmId) + Send + 'static) -> Act {
        let (node, realm) = (Arc::clone(&self.other), self.realm.clone());
        Box::new(move || act(&node, &realm))
    }

    fn promotion_of(&self, user: &UserId) -> Act {
        self.assignment_of(user, &self.role_named("realm.admin"))
    }

    fn assignment_of(&self, user: &UserId, role: &RoleId) -> Act {
        let (user, role) = (user.clone(), role.clone());
        self.on_the_other_node(move |node, realm| {
            assign(&node.rbac, realm, Subject::User(user), &role);
        })
    }

    fn full_admin_joins_the_group(&self, t: &Target) -> Act {
        let (full, group) = (GroupMember::User(self.full.clone()), t.group.clone());
        self.on_the_other_node(move |node, realm| {
            let joined = node.rbac.add_group_member(realm, &group, &full);
            joined.expect("member");
        })
    }

    fn full_admin_joins_the_organization(&self, t: &Target) -> Act {
        let (full, org) = (self.full.clone(), t.org.clone());
        self.on_the_other_node(move |node, realm| {
            let joined = node
                .identity
                .add_member(realm, &org, &full, OrganizationRole::Member);
            joined.expect("member");
        })
    }

    fn full_admin_gets_the_admin_role(&self, t: &Target) -> Act {
        self.assignment_of(&self.full, &t.admin_role)
    }

    async fn call_with(&self, case: &Case, act: Act) -> (StatusCode, Value, bool) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (node, realm, after_act) = (
            Arc::clone(&self.other),
            self.realm.clone(),
            Arc::clone(&seen),
        );
        self.serving.storage.before_next_write("", move || {
            elsewhere(act);
            *after_act.lock().expect("rows") = rows(&node.storage, &realm);
        });
        let (status, answer) = self.call(case).await;
        self.serving.storage.assert_hook_ran();
        let unchanged = *seen.lock().expect("rows") == self.rows();
        (status, answer, unchanged)
    }
}

fn elsewhere(act: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("runtime");
        let _in_the_runtime = runtime.enter();
        act();
    })
    .join()
    .expect("the other request");
}

fn rows(storage: &HookedStorage, realm: &RealmId) -> Vec<(Vec<u8>, Vec<u8>)> {
    const BESIDE: [&[u8]; 3] = [b"audit:", b"rl:", b"wh:"];
    let all = storage.scan(realm, &[], &[0xff; 16]).expect("scan");
    all.into_iter()
        .map(|row| (row.key, row.value))
        .filter(|(key, _)| !BESIDE.iter().any(|prefix| key.starts_with(prefix)))
        .collect()
}

fn assign(rbac: &EmbeddedRbacEngine, realm: &RealmId, subject: Subject, role_id: &RoleId) {
    let request = AssignRoleRequest {
        subject,
        role_id: role_id.clone(),
        scope: Scope::Realm,
        assigned_by: None,
    };
    rbac.assign_role(realm, &request).expect("assign");
}

type Changes = fn(&Fixture, &str, &Target) -> Vec<Case>;

const CHANGES: [Changes; 3] = [
    Fixture::changes_to_the_user,
    Fixture::changes_through_groups_and_roles,
    Fixture::changes_through_organizations,
];

async fn race_every_change(act: impl Fn(&Fixture, &Target) -> Act, refused: bool) {
    let mut wrong = Vec::new();
    for (n, changes) in CHANGES.into_iter().enumerate() {
        let f = Fixture::new();
        let count = changes(&f, "count", &f.target("count")).len();
        for i in 0..count {
            let name = format!("t{n}-{i}");
            let target = f.target(&name);
            let case = changes(&f, &name, &target).swap_remove(i);
            let act = act(&f, &target);
            let (status, answer, unchanged) = f.call_with(&case, act).await;
            let as_expected = if refused {
                status == StatusCode::FORBIDDEN && unchanged
            } else {
                status.is_success() && !unchanged
            };
            if !as_expected {
                let Case { method, uri, .. } = case;
                wrong.push(format!(
                    "{method} {uri}: {status}, unchanged: {unchanged}, {answer}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_who_became_a_full_admin_a_moment_ago_is_changed_by_a_sub_admin() {
    race_every_change(|f, target| f.promotion_of(&target.user), true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_ends_as_if_the_stronger_admin_had_joined_before_it() {
    let joins = [
        (
            "group",
            Fixture::full_admin_joins_the_group as fn(&Fixture, &Target) -> Act,
        ),
        ("organization", Fixture::full_admin_joins_the_organization),
        ("admin role", Fixture::full_admin_gets_the_admin_role),
    ];
    let mut wrong = Vec::new();
    let mut refused = std::collections::BTreeSet::new();
    for (j, (what, join)) in joins.into_iter().enumerate() {
        for (n, changes) in CHANGES.into_iter().enumerate() {
            let f = Fixture::new();
            let count = changes(&f, "count", &f.target("count")).len();
            for i in 0..count {
                let name = format!("before{j}-{n}-{i}");
                let target = f.target(&name);
                let case = changes(&f, &name, &target).swap_remove(i);
                elsewhere(join(&f, &target));
                let (expected, _) = f.call(&case).await;

                let name = format!("between{j}-{n}-{i}");
                let target = f.target(&name);
                let case = changes(&f, &name, &target).swap_remove(i);
                let act = join(&f, &target);
                let (status, answer, unchanged) = f.call_with(&case, act).await;
                if expected == StatusCode::FORBIDDEN {
                    refused.insert(what);
                }
                if status != expected || unchanged == status.is_success() {
                    let Case { method, uri, .. } = case;
                    wrong.push(format!(
                        "{what}: {method} {uri}: {status}, not {expected}, unchanged: {unchanged}, {answer}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(refused.len(), joins.len(), "refused only for {refused:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_does_not_grow_too_large_for_the_token_of_its_new_holder() {
    let f = Fixture::new();
    let role = f.role("growing", &[], &[]);
    let parents = (0..50).map(|i| f.role(&format!("empty{i}"), &[], &[]));
    let parents: Vec<_> = parents.map(|id| id.as_uuid().to_string()).collect();
    let uri = format!("/admin/roles/{}", role.as_uuid());
    let grow = case("PATCH", uri, json!({"parent_roles": parents}));
    let act = f.assignment_of(&f.full, &role);
    let (status, answer, unchanged) = f.call_with(&grow, act).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert!(unchanged);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bulk_disable_leaves_out_whoever_becomes_a_full_admin_meanwhile() {
    for promoted in 0..2 {
        let f = Fixture::new();
        let users = [f.user("first"), f.user("second")];
        let ids = users.each_ref().map(|user| user.as_uuid().to_string());
        let body = json!({"operation": "disable", "user_ids": ids});
        let bulk = case("POST", "/admin/users/bulk".into(), body);
        let promotion = f.promotion_of(&users[promoted]);
        let (status, answer, _) = f.call_with(&bulk, promotion).await;

        assert_eq!(status, StatusCode::OK, "{answer}");
        for (i, user) in users.iter().enumerate() {
            let stored = f.other.identity.get_user(&f.realm, user);
            let status = stored.expect("read").expect("user").status();
            let disabled = status == hearth::identity::UserStatus::Disabled;
            assert_eq!(disabled, i != promoted, "user {i}: {answer}");
            let said = answer["results"][i]["error"].as_str().unwrap_or_default();
            assert_eq!(
                said.contains("holds admin permissions"),
                i == promoted,
                "{answer}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_role_does_not_get_what_its_parent_was_given_meanwhile() {
    let f = Fixture::new();
    let parent = f.role("parent", &["docs.read"], &[]);
    let body = json!({
        "name": "child",
        "permissions": [],
        "parent_roles": [parent.as_uuid().to_string()],
        "scope_kind": "any",
    });
    let create = case("POST", "/admin/roles".into(), body);
    let more = f.on_the_other_node(move |node, realm| {
        let update = UpdateRoleRequest {
            permissions: Some(vec![Permission::new("billing.write").expect("permission")]),
            ..UpdateRoleRequest::default()
        };
        let updated = node.rbac.update_role(realm, &parent, &update);
        updated.expect("update");
    });
    let (status, answer, unchanged) = f.call_with(&create, more).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert!(unchanged);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sub_admin_does_not_read_what_a_new_full_admin_did_since() {
    for (rows, list) in [("ses:user:", "sessions"), ("oauth:consent:", "consents")] {
        let f = Fixture::new();
        let target = f.target(list);
        let uri = format!("/admin/users/{}/{list}", target.user.as_uuid());
        let list = case("GET", uri, Value::Null);
        assert_eq!(f.call(&list).await.0, StatusCode::OK);
        let promotion = f.promotion_of(&target.user);
        let promote = move || elsewhere(promotion);
        f.serving.storage.after_next_scan(rows, promote);
        let (status, answer) = f.call(&list).await;
        f.serving.storage.assert_hook_ran();
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn many_changes_of_sub_admins_at_once_all_go_through() {
    let f = Arc::new(Fixture::new());
    let docs = json!({"role_id": f.role_named("docs").as_uuid().to_string()});
    let changes = (0..40).map(|i| {
        let user = f.user(&format!("user{i}"));
        let uri = format!("/admin/users/{}/roles", user.as_uuid());
        let (f, assign) = (Arc::clone(&f), case("POST", uri, docs.clone()));
        tokio::spawn(async move { f.call(&assign).await })
    });
    for change in changes.collect::<Vec<_>>() {
        let (status, answer) = change.await.expect("request");
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }
    let changes = (0..20).map(|i| {
        let group = f.group(&format!("group{i}"), &[]);
        let uri = format!("/admin/groups/{}/roles", group.as_uuid());
        let (f, assign) = (Arc::clone(&f), case("POST", uri, docs.clone()));
        tokio::spawn(async move { f.call(&assign).await })
    });
    for change in changes.collect::<Vec<_>>() {
        let (status, answer) = change.await.expect("request");
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_goes_through_while_somebody_else_becomes_a_full_admin() {
    let promote_a_stranger = |f: &Fixture, target: &Target| {
        let stranger = format!("stranger-{}", target.user.as_uuid());
        f.promotion_of(&f.user(&stranger))
    };
    race_every_change(promote_a_stranger, false).await;
}
