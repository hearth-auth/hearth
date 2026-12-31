use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{ClientId, OrganizationId, RealmId, UserId};
use hearth::identity::{
    ClientTrustLevel, CreateOrganizationRequest, CreateUserRequest, OrganizationRole,
    RegisterClientRequest, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupMember, Permission, RoleId,
    Scope, Subject,
};
use serde_json::{json, Value};
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h.create_realm();
        h.rbac().seed_realm(&realm).expect("seed realm");
        let app = router(Arc::new(
            AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
                .with_agent_identity(true),
        ));
        Self { h, realm, app }
    }

    fn user_in(&self, realm: &RealmId, label: &str) -> UserId {
        self.h
            .identity()
            .create_user(
                realm,
                &CreateUserRequest {
                    email: format!("{label}-{}@bfla.test", uuid::Uuid::new_v4()),
                    display_name: label.into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user")
            .id()
            .clone()
    }

    fn user(&self, label: &str) -> UserId {
        self.user_in(&self.realm, label)
    }

    fn admin(&self, role: &str) -> String {
        let id = self.user(role);
        let role_id = self
            .h
            .rbac()
            .get_role_by_name(&self.realm, role)
            .expect("lookup")
            .unwrap_or_else(|| panic!("seed role '{role}' missing"))
            .id;
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(id.clone()),
                    role_id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
        let session = self
            .h
            .identity()
            .create_session(&self.realm, &id, &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens(&self.realm, &id, session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }

    fn org(&self, name: &str) -> OrganizationId {
        self.h
            .identity()
            .create_organization(
                &self.realm,
                &CreateOrganizationRequest {
                    name: name.into(),
                    slug: format!("{name}-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                    config: None,
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create org")
            .id()
            .clone()
    }

    fn client(&self) -> ClientId {
        self.h
            .identity()
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: format!("app-{}", uuid::Uuid::new_v4()),
                    redirect_uris: vec!["https://app.example.com/cb".into()],
                    grant_types: vec!["authorization_code".into()],
                    require_consent: true,
                    trust_level: ClientTrustLevel::ThirdParty,
                    declared_scopes: vec!["openid".into()],
                    ..RegisterClientRequest::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone()
    }

    fn consent_clients(&self, user: &UserId) -> Vec<ClientId> {
        self.h
            .identity()
            .list_consents_by_user(&self.realm, user)
            .expect("list consents")
            .into_iter()
            .map(|c| c.record.client_id)
            .collect()
    }

    fn role_exists(&self, realm: &RealmId, name: &str) -> bool {
        self.h
            .rbac()
            .get_role_by_name(realm, name)
            .expect("lookup")
            .is_some()
    }

    async fn call_in(
        &self,
        realm: &RealmId,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-realm-id", realm.as_uuid().to_string())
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

    async fn call(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        self.call_in(&self.realm, method, uri, bearer, body).await
    }

    async fn create_role(&self, bearer: &str, name: &str) -> (StatusCode, Value) {
        self.call(
            "POST",
            "/admin/roles",
            bearer,
            Some(&json!({"name": name, "permissions": [], "scope_kind": "any"})),
        )
        .await
    }
}

#[tokio::test]
async fn group_crud_round_trip() {
    let f = Fixture::new().await;
    let admin = f.admin("realm.admin");

    let (status, created) = f
        .call(
            "POST",
            "/admin/groups",
            &admin,
            Some(&json!({"name": "Rest Group", "slug": "rest-group"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["slug"], "rest-group", "{created}");
    assert_eq!(created["name"], "Rest Group", "name must round-trip");
    let id = created["id"].as_str().expect("group id").to_string();
    let uri = format!("/admin/groups/{id}");

    let (status, got) = f.call("GET", &uri, &admin, None).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["slug"], "rest-group", "{got}");

    let (status, body) = f.call("DELETE", &uri, &admin, None).await;
    assert!(status.is_success(), "delete: {status} {body}");

    let (status, body) = f.call("GET", &uri, &admin, None).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a deleted group must not be retrievable: {body}"
    );
}

#[tokio::test]
async fn cross_realm_role_create_is_refused() {
    let f = Fixture::new().await;
    let admin = f.admin("realm.admin");
    let realm_b = f.h.create_realm();
    f.h.rbac().seed_realm(&realm_b).expect("seed realm b");

    let (status, body) = f.create_role(&admin, "home-role").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(f.role_exists(&f.realm, "home-role"));

    let (status, body) = f
        .call_in(
            &realm_b,
            "POST",
            "/admin/roles",
            &admin,
            Some(&json!({"name": "attacker-role", "permissions": []})),
        )
        .await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "a realm-A token must not write into realm B: {status} {body}"
    );
    assert!(!f.role_exists(&realm_b, "attacker-role"));
}

async fn assert_role_create_denied_for(sub_admin_role: &str) {
    let f = Fixture::new().await;
    let control = f.admin("hearth.realm.admin");
    let (status, body) = f.create_role(&control, "control-role").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "control: hearth.realm.admin creates a role: {body}"
    );
    assert!(f.role_exists(&f.realm, "control-role"));

    let token = f.admin(sub_admin_role);
    let (status, body) = f.create_role(&token, "denied-role").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{sub_admin_role} must not create a role: {body}"
    );
    assert!(!f.role_exists(&f.realm, "denied-role"));
}

#[tokio::test]
async fn users_admin_denied_on_create_role() {
    assert_role_create_denied_for("hearth.users.admin").await;
}

#[tokio::test]
async fn clients_admin_denied_on_create_role() {
    assert_role_create_denied_for("hearth.clients.admin").await;
}

#[tokio::test]
async fn agents_admin_denied_on_create_role() {
    assert_role_create_denied_for("hearth.agents.admin").await;
}

#[tokio::test]
async fn realm_admin_denied_on_create_user() {
    let f = Fixture::new().await;
    let users_admin = f.admin("hearth.users.admin");
    let (status, body) = f
        .call(
            "POST",
            "/admin/users",
            &users_admin,
            Some(&json!({"email": "allowed@bfla.test", "display_name": "Allowed"})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "control: hearth.users.admin creates a user: {body}"
    );

    let realm_admin = f.admin("hearth.realm.admin");
    let (status, body) = f
        .call(
            "POST",
            "/admin/users",
            &realm_admin,
            Some(&json!({"email": "denied@bfla.test", "display_name": "Denied"})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "hearth.realm.admin must not create users: {body}"
    );
    assert!(
        f.h.identity()
            .get_user_by_email(&f.realm, "denied@bfla.test")
            .expect("lookup")
            .is_none(),
        "no user may be created by a refused call"
    );
}

async fn assert_list_applications_denied_for(sub_admin_role: &str) {
    let f = Fixture::new().await;
    let control = f.admin("hearth.clients.admin");
    let (status, body) = f.call("GET", "/admin/applications", &control, None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "control: hearth.clients.admin lists applications: {body}"
    );

    let token = f.admin(sub_admin_role);
    let (status, body) = f.call("GET", "/admin/applications", &token, None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{sub_admin_role} must not list applications: {body}"
    );
}

#[tokio::test]
async fn realm_admin_denied_on_list_applications() {
    assert_list_applications_denied_for("hearth.realm.admin").await;
}

#[tokio::test]
async fn agents_admin_denied_on_list_applications() {
    assert_list_applications_denied_for("hearth.agents.admin").await;
}

#[tokio::test]
async fn users_admin_denied_on_list_applications() {
    assert_list_applications_denied_for("hearth.users.admin").await;
}

#[tokio::test]
async fn realm_admin_denied_on_list_agents() {
    let f = Fixture::new().await;
    let control = f.admin("hearth.agents.admin");
    let (status, body) = f.call("GET", "/v1/agents", &control, None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "control: hearth.agents.admin lists agents: {body}"
    );

    let token = f.admin("hearth.realm.admin");
    let (status, body) = f.call("GET", "/v1/agents", &token, None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "hearth.realm.admin must not list agents: {body}"
    );
}

#[tokio::test]
async fn users_admin_allowed_on_revoke_consent() {
    let f = Fixture::new().await;
    let token = f.admin("hearth.users.admin");
    let target = f.user("consent-target");
    let revoked = f.client();
    let kept = f.client();
    for client in [&revoked, &kept] {
        f.h.identity()
            .grant_consent(
                &f.realm,
                &hearth::identity::ConsentGrant {
                    key: hearth::identity::ConsentKey {
                        user_id: target.clone(),
                        client_id: client.clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: vec!["openid".to_string()],
                    via: hearth::identity::ConsentSurface::Web,
                },
            )
            .expect("grant consent");
    }
    let before = f.consent_clients(&target);
    assert!(
        before.contains(&revoked) && before.contains(&kept),
        "precondition: both consents exist"
    );

    let (status, body) = f
        .call(
            "DELETE",
            &format!(
                "/admin/users/{}/consents/{}",
                target.as_uuid(),
                revoked.as_uuid()
            ),
            &token,
            None,
        )
        .await;
    assert!(
        status.is_success(),
        "hearth.users.admin must revoke a consent: {status} {body}"
    );

    let after = f.consent_clients(&target);
    assert!(!after.contains(&revoked), "the revoked consent is gone");
    assert!(after.contains(&kept), "the other consent is untouched");
}

#[tokio::test]
async fn full_admin_can_add_a_role_with_permissions_it_does_not_list() {
    let f = Fixture::new().await;
    let full = f.admin("realm.admin");
    let org = f.org("full-admin-addrole");
    let target = f.user("target");
    f.h.identity()
        .add_member(&f.realm, &org, &target, OrganizationRole::Member)
        .expect("add member");
    let uri = format!(
        "/admin/organizations/{}/members/{}/roles",
        org.as_uuid(),
        target.as_uuid()
    );

    f.h.rbac()
        .create_role(
            &f.realm,
            &CreateRoleRequest {
                name: "billing".into(),
                permissions: vec![Permission::new("invoices.write").expect("permission")],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
                ..CreateRoleRequest::default()
            },
        )
        .expect("create role");

    let (status, body) = f
        .call("POST", &uri, &full, Some(&json!({"role_name": "billing"})))
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "hearth.admin must be able to add a role it does not hold itself (HEA-1722): {body}"
    );

    let (status, list) = f.call("GET", &uri, &full, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["items"], json!(["billing"]), "{list}");
}

#[tokio::test]
async fn renaming_roles_gives_nobody_a_role_the_caller_cannot_grant() {
    for parent in ["hearth.users.admin", "realm.admin"] {
        let strong = "strong";
        let f = Fixture::new().await;
        let parent_role = f.h.rbac().get_role_by_name(&f.realm, parent);
        f.h.rbac()
            .create_role(
                &f.realm,
                &CreateRoleRequest {
                    name: strong.into(),
                    parent_roles: vec![parent_role.expect("lookup").expect("seed role").id],
                    scope_kind: hearth::rbac::RoleScopeKind::Any,
                    ..CreateRoleRequest::default()
                },
            )
            .expect("create role");
        let caller = f.admin("hearth.realm.admin");
        let org = f.org("rename");
        let member = f.user("member");
        f.h.identity()
            .add_member(&f.realm, &org, &member, OrganizationRole::Member)
            .expect("add member");
        let extra = format!(
            "/admin/organizations/{}/members/{}/roles",
            org.as_uuid(),
            member.as_uuid()
        );
        let role_uri = |name: &str| {
            let role = f.h.rbac().get_role_by_name(&f.realm, name);
            let id = role.expect("lookup").expect("role").id;
            format!("/admin/roles/{}", id.as_uuid())
        };

        let (status, _) = f.create_role(&caller, "helper").await;
        assert_eq!(status, StatusCode::CREATED);
        for (name, expected) in [
            (strong, StatusCode::FORBIDDEN),
            ("helper", StatusCode::NO_CONTENT),
        ] {
            let body = json!({"role_name": name});
            let (status, _) = f.call("POST", &extra, &caller, Some(&body)).await;
            assert_eq!(status, expected, "extra role {name}");
        }
        for (from, to) in [("helper", "helper2"), (strong, "helper")] {
            let body = json!({"name": to});
            let (status, answer) = f.call("PATCH", &role_uri(from), &caller, Some(&body)).await;
            assert_eq!(status, StatusCode::OK, "{from} -> {to}: {answer}");
        }

        let held =
            f.h.rbac()
                .resolve_permissions(&member, &f.realm, Some(&org), None)
                .expect("resolve");
        assert!(
            held.permissions.is_empty(),
            "{parent}: {:?}",
            held.permissions
        );
        let (_, list) = f.call("GET", &extra, &caller, None).await;
        assert_eq!(
            list["items"],
            json!(["helper2"]),
            "the member keeps its role"
        );
    }
}

#[tokio::test]
async fn a_superuser_past_the_first_page_still_stops_a_sub_admin() {
    let f = Fixture::new().await;
    let caller = f.admin("hearth.realm.admin");
    let rbac = f.h.rbac();
    let superuser_role = rbac
        .get_role_by_name(&f.realm, "realm.admin")
        .expect("lookup")
        .expect("seed role")
        .id;
    let new_role = |name: String, parent_roles: Vec<RoleId>| {
        let req = CreateRoleRequest {
            name,
            parent_roles,
            scope_kind: hearth::rbac::RoleScopeKind::Any,
            ..CreateRoleRequest::default()
        };
        rbac.create_role(&f.realm, &req).expect("create role").id
    };
    let assign = |user: &UserId, role_id: &RoleId| {
        let req = AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: role_id.clone(),
            scope: Scope::Realm,
            assigned_by: None,
        };
        rbac.assign_role(&f.realm, &req).expect("assign role").id
    };

    let group = rbac
        .create_group(
            &f.realm,
            &CreateGroupRequest {
                name: "Everyone".into(),
                slug: "everyone".into(),
                description: None,
            },
        )
        .expect("group")
        .id;
    let superuser = f.user("superuser");
    let direct = assign(&superuser, &superuser_role);
    let members = (1..=200).map(|n| UserId::new(uuid::Uuid::from_u128(n)));
    for member in members.chain([superuser]) {
        rbac.add_group_member(&f.realm, &group, &GroupMember::User(member))
            .expect("member");
    }
    let uri = format!("/admin/groups/{}", group.as_uuid());
    let (status, answer) = f.call("DELETE", &uri, &caller, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "group: {answer}");

    let seeded = rbac
        .list_roles(&f.realm, None, 200)
        .expect("roles")
        .items
        .len();
    for n in seeded..200 {
        new_role(format!("pad-{n:03}"), vec![]);
    }
    let lead = new_role("zzz-lead".into(), vec![superuser_role.clone()]);
    rbac.unassign_role(&f.realm, &direct).expect("unassign");
    assign(&f.user("lead"), &lead);
    let uri = format!("/admin/roles/{}", superuser_role.as_uuid());
    let body = json!({"permissions": []});
    let (status, answer) = f.call("PATCH", &uri, &caller, Some(&body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "role: {answer}");
}

#[tokio::test]
async fn a_sub_admin_cannot_stop_a_superuser_from_resolving_with_a_parent_chain() {
    let f = Fixture::new().await;
    let caller = f.admin("hearth.realm.admin");
    f.admin("realm.admin");
    let superuser_role =
        f.h.rbac()
            .get_role_by_name(&f.realm, "realm.admin")
            .expect("lookup")
            .expect("seed role")
            .id;

    let mut below = superuser_role.as_uuid().to_string();
    let mut answers = Vec::new();
    for n in 0..11 {
        let (_, role) = f.create_role(&caller, &format!("link-{n:02}")).await;
        let above = role["id"].as_str().expect("role id").to_string();
        let body = json!({"parent_roles": [above]});
        let uri = format!("/admin/roles/{below}");
        let (status, answer) = f.call("PATCH", &uri, &caller, Some(&body)).await;
        answers.push((status, answer["error"].clone()));
        below = above;
    }
    let refused = answers.pop().expect("eleven answers");
    assert!(
        answers.iter().all(|(s, _)| *s == StatusCode::OK),
        "{answers:?}"
    );
    assert_eq!(
        refused,
        (StatusCode::PAYLOAD_TOO_LARGE, json!("resource_exhausted"))
    );
    f.h.rbac()
        .resolve_role_permissions(&f.realm, &superuser_role)
        .expect("the superuser role still resolves");
}

#[tokio::test]
async fn a_sub_admin_cannot_put_somebody_who_outranks_them_into_a_group() {
    let f = Fixture::new().await;
    let caller = f.admin("hearth.realm.admin");
    let full = f.admin("realm.admin");
    let rbac = f.h.rbac();
    let group = |slug: &str| {
        let req = CreateGroupRequest {
            name: slug.into(),
            slug: slug.into(),
            description: None,
        };
        rbac.create_group(&f.realm, &req).expect("group").id
    };
    let superuser_role = rbac
        .get_role_by_name(&f.realm, "realm.admin")
        .expect("lookup")
        .expect("seed role")
        .id;
    let superuser = f.user("superuser");
    let req = AssignRoleRequest {
        subject: Subject::User(superuser.clone()),
        role_id: superuser_role,
        scope: Scope::Realm,
        assigned_by: None,
    };
    rbac.assign_role(&f.realm, &req).expect("assign role");
    let (inner, outer, target) = (group("inner"), group("outer"), group("target"));
    rbac.add_group_member(&f.realm, &inner, &GroupMember::User(superuser.clone()))
        .expect("member");
    rbac.add_group_member(&f.realm, &outer, &GroupMember::Group(inner))
        .expect("nested");

    let uri = format!("/admin/groups/{}/members", target.as_uuid());
    let plain = f.user("plain");
    for (kind, id, expected) in [
        ("user", superuser.as_uuid(), StatusCode::FORBIDDEN),
        ("group", outer.as_uuid(), StatusCode::FORBIDDEN),
        ("user", plain.as_uuid(), StatusCode::CREATED),
    ] {
        let body = json!({"type": kind, "id": id.to_string()});
        let (status, answer) = f.call("POST", &uri, &caller, Some(&body)).await;
        assert_eq!(status, expected, "{kind}: {answer}");
    }
    let body = json!({"type": "user", "id": superuser.as_uuid().to_string()});
    let (status, answer) = f.call("POST", &uri, &full, Some(&body)).await;
    assert_eq!(status, StatusCode::CREATED, "full admin: {answer}");
}

#[tokio::test]
async fn only_a_full_administrator_rotates_the_signing_key_of_the_realm() {
    let f = Fixture::new().await;
    let full = f.admin("realm.admin");
    let uri = format!("/admin/realms/{}/rotate-signing-key", f.realm.as_uuid());

    for role in ["hearth.realm.admin", "hearth.users.admin"] {
        let sub_admin = f.admin(role);
        for query in ["", "?grace_period_secs=3600"] {
            let (status, body) = f
                .call("POST", &format!("{uri}{query}"), &sub_admin, None)
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role}: {body}");
            assert_eq!(
                body["error_description"], "hearth.admin permission required",
                "{role}"
            );
        }
    }
    let (status, _) = f.call("GET", "/admin/users", &full, None).await;
    assert_eq!(status, StatusCode::OK, "nobody was signed out");

    let (status, body) = f.call("POST", &uri, &full, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
