use hearth::rbac::RoleScopeKind;
use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    OrganizationRole, RealmConfig, SessionContext, TokenIssuanceContext, UpdateRealmRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, CreateRoleRequest, GroupMember,
    Permission, RoleAssignment, RoleId, RoleSpec, Scope, Subject, UpdateRoleRequest,
    UserPermissionGrant,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: format!("ga4-ceiling-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        h.rbac().seed_realm(&realm).expect("seed realm");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        Self { h, realm, app }
    }

    fn user(&self, label: &str) -> UserId {
        self.h
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: format!("{label}-{}@ga4.test", uuid::Uuid::new_v4()),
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

    fn role_id(&self, name: &str) -> RoleId {
        self.h
            .rbac()
            .get_role_by_name(&self.realm, name)
            .expect("lookup")
            .unwrap_or_else(|| panic!("role '{name}' missing"))
            .id
    }

    fn assign(&self, user: &UserId, role: &RoleId) {
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
    }

    fn token(&self, user: &UserId) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens(&self.realm, user, session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }

    fn org_tokens(&self, org: &OrganizationId, user: &UserId) -> hearth::identity::TokenPair {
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
                    oid: Some(org.as_uuid().to_string()),
                    ..Default::default()
                },
            )
            .expect("tokens")
    }

    fn role(&self, name: &str, parent_roles: Vec<RoleId>) -> RoleId {
        self.h
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: name.into(),
                    description: None,
                    permissions: vec![Permission::new("docs.read").expect("perm")],
                    parent_roles,
                    scope_kind: RoleScopeKind::default(),
                },
            )
            .expect("role")
            .id
    }

    async fn assert_no_admin_route(&self, org: &OrganizationId, user: &UserId, way: &str) {
        let issued = self.org_tokens(org, user);
        let refreshed = self
            .h
            .identity()
            .refresh_tokens(&self.realm, issued.refresh_token(), None, None)
            .expect("refresh");
        for token in [issued.access_token(), refreshed.access_token()] {
            let claims = self
                .h
                .identity()
                .validate_token(&self.realm, token)
                .expect("claims");
            assert!(
                claims.permissions.iter().any(|p| p.starts_with("hearth.")),
                "{way}: the token carries the permission: {:?}",
                claims.permissions
            );
            assert_eq!(
                self.rest("GET", "/admin/users", token, None).await,
                StatusCode::FORBIDDEN,
                "through {way}"
            );
        }
    }

    fn group_of(&self, user: &UserId) -> hearth::rbac::GroupId {
        let group = self
            .h
            .rbac()
            .create_group(
                &self.realm,
                &CreateGroupRequest {
                    name: "Holders".into(),
                    slug: "holders".into(),
                    description: None,
                },
            )
            .expect("group")
            .id;
        self.h
            .rbac()
            .add_group_member(&self.realm, &group, &GroupMember::User(user.clone()))
            .expect("group member");
        group
    }

    fn assign_in(&self, org: &OrganizationId, subject: Subject, role: &RoleId) {
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject,
                    role_id: role.clone(),
                    scope: Scope::Org {
                        org_id: org.clone(),
                    },
                    assigned_by: None,
                },
            )
            .expect("organization-scoped assignment");
    }

    fn sub_admin(&self, role: &str) -> String {
        let id = self.user("sub");
        self.assign(&id, &self.role_id(role));
        self.token(&id)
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

    fn join(&self, org: &OrganizationId, user: &UserId) {
        self.h
            .identity()
            .add_member(&self.realm, org, user, OrganizationRole::Member)
            .expect("add member");
    }

    fn org_superuser(&self, org: &OrganizationId) -> UserId {
        let id = self.user("org-root");
        self.join(org, &id);
        self.h
            .rbac()
            .seed_user_permission_unchecked(
                &self.realm,
                &UserPermissionGrant {
                    realm_id: self.realm.clone(),
                    user_id: id.clone(),
                    permission: Permission::new("hearth.admin").expect("perm"),
                    scope: Scope::Org {
                        org_id: org.clone(),
                    },
                    granted_at: hearth::core::Timestamp::from_micros(0),
                    granted_by: None,
                },
            )
            .expect("org-scoped grant");
        id
    }

    fn is_member(&self, org: &OrganizationId, user: &UserId) -> bool {
        self.h
            .identity()
            .get_membership(&self.realm, org, user)
            .expect("lookup")
            .is_some()
    }

    fn org_exists(&self, org: &OrganizationId) -> bool {
        self.h
            .identity()
            .get_organization(&self.realm, org)
            .expect("lookup")
            .is_some()
    }

    fn holds_superuser(&self, user: &UserId, org: Option<&OrganizationId>) -> bool {
        self.h
            .rbac()
            .resolve_permissions(user, &self.realm, org, None)
            .expect("resolve")
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin")
    }

    fn role_exists(&self, role: &RoleId) -> bool {
        self.h
            .rbac()
            .get_role(&self.realm, role)
            .expect("lookup")
            .is_some()
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        content_type: &str,
        bearer: &str,
        body: Option<&serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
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
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    async fn rest(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<&serde_json::Value>,
    ) -> StatusCode {
        self.call(method, uri, "application/json", bearer, body)
            .await
            .0
    }

    async fn scim(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<&serde_json::Value>,
    ) -> StatusCode {
        self.call(method, uri, "application/scim+json", bearer, body)
            .await
            .0
    }

    fn scim_token(&self) -> String {
        let token = format!("ga4-scim-{}", uuid::Uuid::new_v4());
        let mut h = Sha256::new();
        h.update(token.as_bytes());
        let hash: String = hex::encode(h.finalize());
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        scim_bearer_token_hash: Some(hash),
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("set scim token");
        token
    }
}

fn group_uri(org: &OrganizationId) -> String {
    format!("/scim/v2/Groups/{}", org.as_uuid())
}

fn group_body(name: &str, members: &[&UserId]) -> serde_json::Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": name,
        "members": members
            .iter()
            .map(|u| json!({"value": u.as_uuid().to_string(), "type": "User"}))
            .collect::<Vec<_>>(),
    })
}

fn remove_member_patch(user: &UserId) -> serde_json::Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{
            "op": "remove",
            "path": "members",
            "value": [{"value": user.as_uuid().to_string()}],
        }]
    })
}

#[tokio::test]
async fn realm_sub_admin_cannot_delete_an_org_holding_an_org_scoped_superuser() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let root = f.org_superuser(&org);
    let plain_org = f.org("plain");
    f.join(&plain_org, &f.user("plain"));
    let token = f.sub_admin("hearth.realm.admin");

    let refused = f
        .rest(
            "DELETE",
            &format!("/admin/organizations/{}", org.as_uuid()),
            &token,
            None,
        )
        .await;
    let allowed = f
        .rest(
            "DELETE",
            &format!("/admin/organizations/{}", plain_org.as_uuid()),
            &token,
            None,
        )
        .await;

    assert_eq!(
        refused,
        StatusCode::FORBIDDEN,
        "deleting an org superuser's org"
    );
    assert!(f.org_exists(&org), "the refused org must survive");
    assert!(f.is_member(&org, &root), "the superuser stays a member");
    assert_eq!(
        allowed,
        StatusCode::NO_CONTENT,
        "an org of plain members stays deletable"
    );
    assert!(!f.org_exists(&plain_org), "the plain org is gone");
}

#[tokio::test]
async fn scim_realm_sub_admin_cannot_remove_or_delete_an_org_superuser() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let root = f.org_superuser(&org);
    let plain = f.user("plain");
    f.join(&org, &plain);
    let token = f.sub_admin("hearth.realm.admin");
    let uri = group_uri(&org);

    let put = f
        .scim("PUT", &uri, &token, Some(&group_body("acme", &[&plain])))
        .await;
    let patch = f
        .scim("PATCH", &uri, &token, Some(&remove_member_patch(&root)))
        .await;
    let delete = f.scim("DELETE", &uri, &token, None).await;

    assert_eq!(put, StatusCode::FORBIDDEN, "PUT dropping the superuser");
    assert_eq!(patch, StatusCode::FORBIDDEN, "PATCH removing the superuser");
    assert_eq!(delete, StatusCode::FORBIDDEN, "DELETE of the group");
    assert!(f.org_exists(&org), "the org must survive");
    assert!(f.is_member(&org, &root), "the superuser stays a member");
    assert!(f.holds_superuser(&root, Some(&org)));

    let drop_plain = f
        .scim("PUT", &uri, &token, Some(&group_body("acme", &[&root])))
        .await;
    assert_eq!(drop_plain, StatusCode::OK, "a plain member stays removable");
    assert!(!f.is_member(&org, &plain), "the plain member is gone");
    assert!(f.is_member(&org, &root));
}

#[tokio::test]
async fn scim_token_cannot_delete_its_group_once_an_admin_is_a_member() {
    let f = Fixture::new().await;
    let token = f.scim_token();
    let (created, body) = f
        .call(
            "POST",
            "/scim/v2/Groups",
            "application/scim+json",
            &token,
            Some(&group_body("scim-made", &[])),
        )
        .await;
    assert_eq!(
        created,
        StatusCode::CREATED,
        "fixture: SCIM creates the group"
    );
    let org = OrganizationId::new(
        body["id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .expect("the created group's id"),
    );
    let root = f.org_superuser(&org);
    let uri = group_uri(&org);

    let patch = f
        .scim("PATCH", &uri, &token, Some(&remove_member_patch(&root)))
        .await;
    let delete = f.scim("DELETE", &uri, &token, None).await;

    assert_eq!(patch, StatusCode::FORBIDDEN, "PATCH removing an admin");
    assert_eq!(
        delete,
        StatusCode::FORBIDDEN,
        "DELETE of a group with an admin"
    );
    assert!(f.org_exists(&org));
    assert!(f.is_member(&org, &root));
}

#[tokio::test]
async fn rest_realm_sub_admin_cannot_demote_through_a_role_definition() {
    let f = Fixture::new().await;
    let admin_role = f.role_id("realm.admin");
    let root = f.user("root");
    f.assign(&root, &admin_role);
    let child =
        f.h.rbac()
            .create_role(
                &f.realm,
                &CreateRoleRequest {
                    name: "ops-lead".into(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![admin_role.clone()],
                    scope_kind: RoleScopeKind::default(),
                },
            )
            .expect("child role")
            .id;
    let heir = f.user("heir");
    f.assign(&heir, &child);
    let plain_role =
        f.h.rbac()
            .create_role(
                &f.realm,
                &CreateRoleRequest {
                    name: "reader".into(),
                    description: None,
                    permissions: vec![Permission::new("docs.read").expect("perm")],
                    parent_roles: vec![],
                    scope_kind: RoleScopeKind::default(),
                },
            )
            .expect("plain role")
            .id;
    f.assign(&root, &plain_role);
    let token = f.sub_admin("hearth.realm.admin");
    let admin_uri = format!("/admin/roles/{}", admin_role.as_uuid());
    let child_uri = format!("/admin/roles/{}", child.as_uuid());

    let strip = f
        .rest(
            "PATCH",
            &admin_uri,
            &token,
            Some(&json!({"permissions": []})),
        )
        .await;
    let unparent = f
        .rest(
            "PATCH",
            &child_uri,
            &token,
            Some(&json!({"parent_roles": []})),
        )
        .await;
    let delete = f.rest("DELETE", &admin_uri, &token, None).await;
    let delete_child = f.rest("DELETE", &child_uri, &token, None).await;

    assert_eq!(strip, StatusCode::FORBIDDEN, "strip hearth.admin");
    assert_eq!(unparent, StatusCode::FORBIDDEN, "drop the admin parent");
    assert_eq!(delete, StatusCode::FORBIDDEN, "delete the admin role");
    assert_eq!(delete_child, StatusCode::FORBIDDEN, "delete the child role");
    assert!(f.holds_superuser(&root, None), "root keeps hearth.admin");
    assert!(f.holds_superuser(&heir, None), "heir keeps hearth.admin");

    let describe = f
        .rest(
            "PATCH",
            &admin_uri,
            &token,
            Some(&json!({"description": "superusers"})),
        )
        .await;
    let delete_plain = f
        .rest(
            "DELETE",
            &format!("/admin/roles/{}?cascade=true", plain_role.as_uuid()),
            &token,
            None,
        )
        .await;
    assert_eq!(describe, StatusCode::OK, "an edit removing nothing");
    assert_eq!(delete_plain, StatusCode::NO_CONTENT, "a plain role");
    assert!(!f.role_exists(&plain_role));

    let peer = f.sub_admin("realm.admin");
    let peer_delete = f
        .rest("DELETE", &format!("{child_uri}?cascade=true"), &peer, None)
        .await;
    assert_eq!(peer_delete, StatusCode::NO_CONTENT, "a peer superuser");
}

#[tokio::test]
async fn rest_realm_sub_admin_cannot_demote_an_additional_role_holder() {
    let f = Fixture::new().await;
    let admin_role = f.role_id("realm.admin");
    let org = f.org("acme");
    let root = f.user("root");
    f.join(&org, &root);
    f.h.rbac()
        .add_additional_role(&f.realm, &org, &root, "realm.admin", None)
        .expect("additional role");
    assert!(
        f.holds_superuser(&root, Some(&org)),
        "fixture: superuser in the org"
    );
    let token = f.sub_admin("hearth.realm.admin");
    let uri = format!("/admin/roles/{}", admin_role.as_uuid());

    let rename = f
        .rest("PATCH", &uri, &token, Some(&json!({"name": "retired"})))
        .await;
    let delete = f.rest("DELETE", &uri, &token, None).await;

    assert_eq!(
        rename,
        StatusCode::FORBIDDEN,
        "rename orphans the extra role"
    );
    assert_eq!(delete, StatusCode::FORBIDDEN, "delete the role");
    assert!(f.holds_superuser(&root, Some(&org)));
}

impl Fixture {
    fn fill(&self, org: &OrganizationId, n: usize) {
        const THREADS: usize = 16;
        let identity = self.h.identity_arc();
        std::thread::scope(|scope| {
            for t in 0..THREADS {
                let identity = identity.clone();
                scope.spawn(move || {
                    for i in (t..n).step_by(THREADS) {
                        let user = identity
                            .create_user(
                                &self.realm,
                                &CreateUserRequest {
                                    email: format!("m{i}-{}@ga4.test", uuid::Uuid::new_v4()),
                                    display_name: format!("m{i}"),
                                    first_name: String::new(),
                                    last_name: String::new(),
                                    attributes: BTreeMap::new(),
                                },
                            )
                            .expect("create user");
                        identity
                            .add_member(&self.realm, org, user.id(), OrganizationRole::Member)
                            .expect("add member");
                    }
                });
            }
        });
    }

    fn member_count(&self, org: &OrganizationId) -> usize {
        let mut n = 0;
        let mut cursor: Option<String> = None;
        loop {
            let page = self
                .h
                .identity()
                .list_members(&self.realm, org, cursor.as_deref(), 500)
                .expect("list members");
            n += page.items.len();
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => return n,
            }
        }
    }

    fn org_name(&self, org: &OrganizationId) -> String {
        self.h
            .identity()
            .get_organization(&self.realm, org)
            .expect("lookup")
            .expect("exists")
            .name()
            .to_string()
    }
}

#[tokio::test]
async fn scim_groups_handle_every_member_beyond_the_first_page() {
    const MEMBERS: usize = 1_030;
    let f = Fixture::new().await;
    let org = f.org("big");
    f.fill(&org, MEMBERS);
    let first_page: std::collections::HashSet<UserId> =
        f.h.identity()
            .list_members(&f.realm, &org, None, 1000)
            .expect("first page")
            .items
            .iter()
            .map(|m| m.user_id().clone())
            .collect();
    let (hidden, all_but_hidden, keep) = {
        let mut cursor: Option<String> = None;
        let mut all = Vec::new();
        loop {
            let page =
                f.h.identity()
                    .list_members(&f.realm, &org, cursor.as_deref(), 500)
                    .expect("list");
            all.extend(page.items.iter().map(|m| m.user_id().clone()));
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        let hidden = all
            .iter()
            .find(|u| !first_page.contains(*u))
            .expect("a member beyond the first page")
            .clone();
        let dropped_first: Vec<&UserId> = all
            .iter()
            .filter(|u| first_page.contains(*u))
            .take(2)
            .collect();
        let keep: Vec<UserId> = all
            .iter()
            .filter(|u| **u != hidden && !dropped_first.contains(u))
            .cloned()
            .collect();
        let all_but_hidden: Vec<UserId> = all.iter().filter(|u| **u != hidden).cloned().collect();
        (hidden, all_but_hidden, keep)
    };
    f.h.rbac()
        .seed_user_permission_unchecked(
            &f.realm,
            &UserPermissionGrant {
                realm_id: f.realm.clone(),
                user_id: hidden.clone(),
                permission: Permission::new("hearth.admin").expect("perm"),
                scope: Scope::Org {
                    org_id: org.clone(),
                },
                granted_at: hearth::core::Timestamp::from_micros(0),
                granted_by: None,
            },
        )
        .expect("org-scoped grant");
    let sub = f.sub_admin("hearth.realm.admin");
    let root = f.sub_admin("realm.admin");
    let uri = group_uri(&org);

    let others: Vec<&UserId> = all_but_hidden.iter().collect();
    let refused = f
        .scim("PUT", &uri, &sub, Some(&group_body("big", &others)))
        .await;
    assert_eq!(
        refused,
        StatusCode::FORBIDDEN,
        "sub-admin dropping the admin"
    );
    assert_eq!(f.member_count(&org), MEMBERS, "nothing was removed");
    assert!(f.is_member(&org, &hidden));

    let (status, body) = f
        .call("GET", &uri, "application/scim+json", &root, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["members"].as_array().map(Vec::len),
        Some(MEMBERS),
        "every member is listed"
    );

    let keep_refs: Vec<&UserId> = keep.iter().collect();
    let put = f
        .scim("PUT", &uri, &root, Some(&group_body("big", &keep_refs)))
        .await;
    assert_eq!(put, StatusCode::OK);
    assert_eq!(f.member_count(&org), MEMBERS - 3, "three members removed");
    assert!(
        !f.is_member(&org, &hidden),
        "the member beyond page one too"
    );
    assert!(
        keep.iter().all(|u| f.is_member(&org, u)),
        "the rest are kept"
    );
}

#[tokio::test]
async fn scim_put_with_an_unknown_member_changes_nothing() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let plain = f.user("plain");
    f.join(&org, &plain);
    let root = f.sub_admin("realm.admin");
    let ghost = UserId::new(uuid::Uuid::new_v4());

    let status = f
        .scim(
            "PUT",
            &group_uri(&org),
            &root,
            Some(&group_body("renamed", &[&ghost])),
        )
        .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_ne!(f.org_name(&org), "renamed", "the rename was not applied");
    assert!(f.is_member(&org, &plain), "no member was removed");
}

struct ReferencedRole {
    role: RoleId,
    child: RoleId,
    user: UserId,
    group: hearth::rbac::GroupId,
    org: OrganizationId,
    member: UserId,
}

impl Fixture {
    fn referenced_role(&self, name: &str) -> ReferencedRole {
        let rbac = self.h.rbac();
        let role = rbac
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: name.into(),
                    description: None,
                    permissions: vec![Permission::new("docs.read").expect("perm")],
                    parent_roles: vec![],
                    scope_kind: RoleScopeKind::default(),
                },
            )
            .expect("role")
            .id;
        let child = rbac
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: format!("{name}-child"),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![role.clone()],
                    scope_kind: RoleScopeKind::default(),
                },
            )
            .expect("child")
            .id;
        let user = self.user("holder");
        self.assign(&user, &role);
        let group = rbac
            .create_group(
                &self.realm,
                &CreateGroupRequest {
                    name: format!("{name}-g"),
                    slug: format!("{name}-g"),
                    description: None,
                },
            )
            .expect("group")
            .id;
        rbac.add_group_member(&self.realm, &group, &GroupMember::User(self.user("gm")))
            .expect("group member");
        rbac.assign_role(
            &self.realm,
            &AssignRoleRequest {
                subject: Subject::Group(group.clone()),
                role_id: role.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("group assignment");
        let org = self.org(name);
        let member = self.user("extra");
        self.join(&org, &member);
        rbac.add_additional_role(&self.realm, &org, &member, name, None)
            .expect("extra role");
        ReferencedRole {
            role,
            child,
            user,
            group,
            org,
            member,
        }
    }

    fn assert_no_references(&self, r: &ReferencedRole, name: &str) {
        let rbac = self.h.rbac();
        assert!(!self.role_exists(&r.role), "the role is gone");
        assert!(
            rbac.list_role_members(&self.realm, &r.role, None, 10)
                .expect("members")
                .items
                .is_empty(),
            "no by-role assignment index remains"
        );
        assert!(
            rbac.list_user_assignments(&self.realm, &r.user)
                .expect("user assignments")
                .iter()
                .all(|a| a.role_id != r.role),
            "the user's assignment is gone"
        );
        assert!(
            rbac.list_group_assignments(&self.realm, &r.group)
                .expect("group assignments")
                .iter()
                .all(|a| a.role_id != r.role),
            "the group's assignment is gone"
        );
        let child = rbac
            .get_role(&self.realm, &r.child)
            .expect("lookup")
            .expect("the child role survives");
        assert!(
            !child.parent_roles.contains(&r.role),
            "the parent link is gone: {:?}",
            child.parent_roles
        );
        assert!(
            !rbac
                .list_additional_roles(&self.realm, &r.org, &r.member)
                .expect("extra roles")
                .iter()
                .any(|n| n == name),
            "the extra org-role row is gone"
        );
    }
}

#[tokio::test]
async fn rest_role_delete_refuses_references_or_cascades_them() {
    let f = Fixture::new().await;
    let r = f.referenced_role("editor");
    let root = f.sub_admin("realm.admin");
    let uri = format!("/admin/roles/{}", r.role.as_uuid());

    let (status, body) = f
        .call("DELETE", &uri, "application/json", &root, None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "role_in_use");
    assert!(f.role_exists(&r.role), "a refused delete keeps the role");

    let cascaded = f
        .rest("DELETE", &format!("{uri}?cascade=true"), &root, None)
        .await;
    assert_eq!(cascaded, StatusCode::NO_CONTENT);
    f.assert_no_references(&r, "editor");

    let lone =
        f.h.rbac()
            .create_role(
                &f.realm,
                &CreateRoleRequest {
                    name: "lone".into(),
                    description: None,
                    permissions: vec![],
                    parent_roles: vec![],
                    scope_kind: RoleScopeKind::default(),
                },
            )
            .expect("role")
            .id;
    let plain = f
        .rest(
            "DELETE",
            &format!("/admin/roles/{}", lone.as_uuid()),
            &root,
            None,
        )
        .await;
    assert_eq!(plain, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn rest_role_cascade_delete_honours_the_ceiling() {
    let f = Fixture::new().await;
    let r = f.referenced_role("auditor");
    let sub = f.sub_admin("hearth.realm.admin");
    let admin_role = f.role_id("realm.admin");
    let holder = f.user("root");
    f.assign(&holder, &admin_role);

    let denied = f
        .rest(
            "DELETE",
            &format!("/admin/roles/{}?cascade=true", admin_role.as_uuid()),
            &sub,
            None,
        )
        .await;
    assert_eq!(
        denied,
        StatusCode::FORBIDDEN,
        "cascade-deleting the superuser role"
    );
    assert!(f.role_exists(&admin_role));
    assert!(f.holds_superuser(&holder, None));

    let allowed = f
        .rest(
            "DELETE",
            &format!("/admin/roles/{}?cascade=true", r.role.as_uuid()),
            &sub,
            None,
        )
        .await;
    assert_eq!(
        allowed,
        StatusCode::NO_CONTENT,
        "cascade delete of a plain role"
    );
    f.assert_no_references(&r, "auditor");
}

#[tokio::test]
async fn non_member_org_scoped_authority_counts_for_the_ceiling() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let granted = f.user("granted");
    f.h.rbac()
        .seed_user_permission_unchecked(
            &f.realm,
            &UserPermissionGrant {
                realm_id: f.realm.clone(),
                user_id: granted.clone(),
                permission: Permission::new("hearth.admin").expect("perm"),
                scope: Scope::Org {
                    org_id: org.clone(),
                },
                granted_at: hearth::core::Timestamp::from_micros(0),
                granted_by: None,
            },
        )
        .expect("grant");
    let grouped = f.user("grouped");
    let group =
        f.h.rbac()
            .create_group(
                &f.realm,
                &CreateGroupRequest {
                    name: "ops".into(),
                    slug: "ops".into(),
                    description: None,
                },
            )
            .expect("group")
            .id;
    f.h.rbac()
        .add_group_member(&f.realm, &group, &GroupMember::User(grouped.clone()))
        .expect("group member");
    f.h.rbac()
        .assign_role(
            &f.realm,
            &AssignRoleRequest {
                subject: Subject::Group(group),
                role_id: f.role_id("realm.admin"),
                scope: Scope::Org {
                    org_id: org.clone(),
                },
                assigned_by: None,
            },
        )
        .expect("org-scoped group assignment");
    assert!(!f.is_member(&org, &granted) && !f.is_member(&org, &grouped));

    let (status, body) = f
        .call(
            "GET",
            &format!("/v1/me/permissions?org_id={}", org.as_uuid()),
            "application/json",
            &f.token(&granted),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let token = f.sub_admin("hearth.users.admin");
    for target in [&granted, &grouped] {
        let status = f
            .rest(
                "PATCH",
                &format!("/admin/users/{}", target.as_uuid()),
                &token,
                Some(&json!({"email": format!("x-{}@evil.test", target.as_uuid())})),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", target.as_uuid());
    }

    let stranger = f.user("stranger");
    let status = f
        .rest(
            "POST",
            &format!(
                "/admin/organizations/{}/members/{}/roles",
                org.as_uuid(),
                stranger.as_uuid()
            ),
            &f.sub_admin("realm.admin"),
            Some(&json!({"role_name": "realm.admin"})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an additional role for a non-member"
    );
}

#[tokio::test]
async fn org_delete_ceiling_scales_to_large_orgs() {
    const MEMBERS: usize = 5_000;
    let f = Fixture::new().await;
    let guarded = f.org("guarded");
    f.fill(&guarded, MEMBERS);
    let root = f.org_superuser(&guarded);
    let open = f.org("open");
    f.fill(&open, MEMBERS);
    let token = f.sub_admin("hearth.realm.admin");
    let started = std::time::Instant::now();

    let refused = f
        .rest(
            "DELETE",
            &format!("/admin/organizations/{}", guarded.as_uuid()),
            &token,
            None,
        )
        .await;
    let allowed = f
        .rest(
            "DELETE",
            &format!("/admin/organizations/{}", open.as_uuid()),
            &token,
            None,
        )
        .await;
    let elapsed = started.elapsed();

    assert_eq!(
        refused,
        StatusCode::FORBIDDEN,
        "an org with an out-ranking member"
    );
    assert!(f.org_exists(&guarded) && f.is_member(&guarded, &root));
    assert_eq!(allowed, StatusCode::NO_CONTENT, "an org of plain members");
    assert!(!f.org_exists(&open));
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "two 5,000-member ceiling checks took {elapsed:?}"
    );
}

impl Fixture {
    fn nested_group_holder(&self, user: &UserId, role: &RoleId) {
        let rbac = self.h.rbac();
        let mk_group = |slug: &str| {
            rbac.create_group(
                &self.realm,
                &CreateGroupRequest {
                    name: slug.into(),
                    slug: slug.into(),
                    description: None,
                },
            )
            .expect("group")
            .id
        };
        let (parent, child) = (mk_group("parent"), mk_group("child"));
        rbac.add_group_member(&self.realm, &child, &GroupMember::User(user.clone()))
            .expect("member");
        rbac.add_group_member(&self.realm, &parent, &GroupMember::Group(child))
            .expect("nest");
        rbac.assign_role(
            &self.realm,
            &AssignRoleRequest {
                subject: Subject::Group(parent),
                role_id: role.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("group assignment");
    }
}

#[tokio::test]
async fn admin_holder_set_covers_every_source_of_admin_permission() {
    use hearth::protocol::admin_auth::{check_users_admin_ceiling, UserCeilingError};

    let f = Fixture::new().await;
    let admin_role = f.role_id("realm.admin");
    let plain: Vec<UserId> = (0..20).map(|i| f.user(&format!("p{i}"))).collect();
    let actor = vec!["hearth.realm.admin".to_string()];
    let org = f.org("acme");
    let rbac = f.h.rbac();

    let direct = f.user("direct");
    f.assign(&direct, &admin_role);
    let nested = f.user("nested");
    f.nested_group_holder(&nested, &admin_role);
    let heir = f.user("heir");
    let lead = rbac
        .create_role(
            &f.realm,
            &CreateRoleRequest {
                name: "lead".into(),
                description: None,
                permissions: vec![],
                parent_roles: vec![admin_role.clone()],
                scope_kind: RoleScopeKind::default(),
            },
        )
        .expect("role")
        .id;
    f.assign(&heir, &lead);
    let extra = f.user("extra");
    f.join(&org, &extra);
    rbac.add_additional_role(&f.realm, &org, &extra, "realm.admin", None)
        .expect("extra role");
    let scoped = f.user("scoped");
    rbac.assign_role(
        &f.realm,
        &AssignRoleRequest {
            subject: Subject::User(scoped.clone()),
            role_id: admin_role.clone(),
            scope: Scope::Org {
                org_id: org.clone(),
            },
            assigned_by: None,
        },
    )
    .expect("org-scoped assignment");
    let granted = f.user("granted");
    rbac.seed_user_permission_unchecked(
        &f.realm,
        &UserPermissionGrant {
            realm_id: f.realm.clone(),
            user_id: granted.clone(),
            permission: Permission::new("hearth.users.admin").expect("perm"),
            scope: Scope::Realm,
            granted_at: hearth::core::Timestamp::from_micros(0),
            granted_by: None,
        },
    )
    .expect("grant");

    let identity = hearth::identity::IdentityFacade::new(f.h.identity_arc());
    let check = async |last: Option<&UserId>| {
        let users: Vec<&UserId> = plain.iter().chain(last).collect();
        check_users_admin_ceiling(&identity, rbac, &f.realm, users, &actor).await
    };
    assert_eq!(check(None).await, Ok(()), "plain users only");
    for (source, user) in [
        ("realm assignment", &direct),
        ("nested group", &nested),
        ("inherited role", &heir),
        ("extra org role", &extra),
        ("org-scoped assignment, non-member", &scoped),
        ("direct grant", &granted),
    ] {
        assert_eq!(
            check(Some(user)).await,
            Err(UserCeilingError::Exceeded),
            "{source}"
        );
    }
}

#[tokio::test]
async fn scim_create_group_with_a_bad_member_creates_nothing() {
    let f = Fixture::new().await;
    let root = f.sub_admin("realm.admin");
    let plain = f.user("plain");
    let ghost = UserId::new(uuid::Uuid::new_v4());
    let malformed = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": "malformed",
        "members": [{"value": "not-a-user-id", "type": "User"}],
    });

    let unknown = f
        .scim(
            "POST",
            "/scim/v2/Groups",
            &root,
            Some(&group_body("unknown", &[&plain, &ghost])),
        )
        .await;
    let bad = f
        .scim("POST", "/scim/v2/Groups", &root, Some(&malformed))
        .await;

    assert_eq!(unknown, StatusCode::BAD_REQUEST, "unknown member");
    assert_eq!(bad, StatusCode::BAD_REQUEST, "malformed member");
    let names: Vec<String> =
        f.h.identity()
            .list_user_organizations(&f.realm, &plain, None, 10)
            .expect("orgs")
            .items
            .iter()
            .map(|m| m.org_id().as_uuid().to_string())
            .collect();
    assert!(
        names.is_empty(),
        "the plain member joined nothing: {names:?}"
    );
    for slug in ["unknown", "malformed"] {
        assert!(
            f.h.identity()
                .get_organization_by_slug(&f.realm, slug)
                .expect("lookup")
                .is_none(),
            "no organization '{slug}' was created"
        );
    }
}

#[tokio::test]
async fn an_admin_role_held_in_one_organization_opens_no_admin_route() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let member = f.user("org-admin");
    f.join(&org, &member);
    let other = f.user("bystander");
    let user_uri = format!("/admin/users/{}", other.as_uuid());
    let rename = json!({"display_name": "Renamed"});

    f.h.rbac()
        .assign_role(
            &f.realm,
            &AssignRoleRequest {
                subject: Subject::User(member.clone()),
                role_id: f.role_id("realm.admin"),
                scope: Scope::Org {
                    org_id: org.clone(),
                },
                assigned_by: None,
            },
        )
        .expect("organization-scoped assignment");
    f.h.identity()
        .update_realm(
            &f.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    dcr_policy: Some(hearth::identity::DcrPolicy::Authenticated),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("registration needs an admin token");
    let registration = json!({
        "client_name": "app",
        "redirect_uris": ["https://app.example.com/callback"],
    });
    let token = f.org_tokens(&org, &member).access_token().to_string();
    for (method, uri, body) in [
        ("GET", "/admin/users", None),
        ("GET", user_uri.as_str(), None),
        ("PATCH", user_uri.as_str(), Some(&rename)),
        ("GET", "/scim/v2/Users", None),
        ("GET", "/oauth/session-versions?since=0", None),
        ("GET", "/oauth/session-versions/snapshot", None),
        ("POST", "/register", Some(&registration)),
    ] {
        assert_eq!(
            f.rest(method, uri, &token, body).await,
            StatusCode::FORBIDDEN,
            "{method} {uri} with a role held in one organization"
        );
    }

    f.assign(&member, &f.role_id("hearth.clients.admin"));
    let token = f.org_tokens(&org, &member).access_token().to_string();
    assert_eq!(
        f.rest("GET", "/admin/applications", &token, None).await,
        StatusCode::OK,
        "a role held in the whole realm still counts in an organization's token"
    );
    assert_eq!(
        f.rest("GET", "/admin/users", &token, None).await,
        StatusCode::FORBIDDEN,
        "the organization's role does not add to it"
    );
    assert_eq!(
        f.rest("POST", "/register", &token, Some(&registration))
            .await,
        StatusCode::CREATED,
        "the realm-wide clients role may register an app"
    );
}

#[tokio::test]
async fn every_way_to_hold_an_admin_role_in_one_organization_opens_no_admin_route() {
    let f = Fixture::new().await;
    let rbac = f.h.rbac();
    let org = f.org("acme");
    let admin = f.role_id("hearth.users.admin");
    let member = |label: &str| {
        let user = f.user(label);
        f.join(&org, &user);
        user
    };

    let through_a_group = member("group");
    f.assign_in(&org, Subject::Group(f.group_of(&through_a_group)), &admin);

    let through_a_parent = member("parent");
    let composite = f.role("support", vec![admin.clone()]);
    f.assign_in(&org, Subject::User(through_a_parent.clone()), &composite);

    let configured = member("configured");
    rbac.reconcile_roles(
        &f.realm,
        &[RoleSpec {
            name: "configured".into(),
            description: None,
            permissions: vec![],
            parent_names: vec!["hearth.users.admin".into()],
            scope_kind: RoleScopeKind::Organization,
        }],
    )
    .expect("role from hearth.yaml");
    f.assign_in(
        &org,
        Subject::User(configured.clone()),
        &f.role_id("configured"),
    );

    let extra_role = member("extra");
    rbac.add_additional_role(&f.realm, &org, &extra_role, "hearth.users.admin", None)
        .expect("extra role");

    let edited_later = member("edited");
    let harmless = f.role("reader", vec![]);
    f.assign_in(&org, Subject::User(edited_later.clone()), &harmless);
    rbac.update_role(
        &f.realm,
        &harmless,
        &UpdateRoleRequest {
            parent_roles: Some(vec![admin.clone()]),
            ..UpdateRoleRequest::default()
        },
    )
    .expect("role edit");

    let restored = member("restored");
    rbac.import_assignment(
        &f.realm,
        &RoleAssignment {
            id: AssignmentId::generate(),
            realm_id: f.realm.clone(),
            subject: Subject::User(restored.clone()),
            role_id: admin.clone(),
            scope: Scope::Org {
                org_id: org.clone(),
            },
            assigned_at: hearth::core::Timestamp::from_micros(0),
            assigned_by: None,
        },
        false,
    )
    .expect("restored assignment");

    for (way, user) in [
        ("a group", &through_a_group),
        ("a parent role", &through_a_parent),
        ("a role from hearth.yaml", &configured),
        ("an extra organization role", &extra_role),
        ("a role changed after its assignment", &edited_later),
        ("a restored assignment", &restored),
        ("a direct grant", &f.org_superuser(&org)),
    ] {
        f.assert_no_admin_route(&org, user, way).await;
    }
}

#[tokio::test]
async fn an_invited_organization_owner_opens_no_admin_route() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let invitation =
        f.h.identity()
            .create_invitation(
                &f.realm,
                &CreateInvitationRequest {
                    org_id: org.clone(),
                    email: "invited@ga4.test".into(),
                    role: OrganizationRole::Owner,
                    invited_by: f.user("inviter"),
                },
            )
            .expect("invitation");
    let invited =
        f.h.identity()
            .accept_invitation(&f.realm, &invitation.1)
            .expect("membership");
    assert_eq!(
        f.rest(
            "GET",
            "/admin/users",
            f.org_tokens(&org, invited.user_id()).access_token(),
            None
        )
        .await,
        StatusCode::FORBIDDEN,
        "an invited organization owner"
    );
}

#[tokio::test]
async fn an_admin_role_cannot_be_assigned_for_one_organization() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let member = f.user("member");
    f.join(&org, &member);
    let root = f.user("root");
    f.assign(&root, &f.role_id("realm.admin"));
    let token = f.token(&root);
    let group =
        f.h.rbac()
            .create_group(
                &f.realm,
                &CreateGroupRequest {
                    name: "Staff".into(),
                    slug: "staff".into(),
                    description: None,
                },
            )
            .expect("group");
    let org_id = org.as_uuid().to_string();
    let extra = format!(
        "/admin/organizations/{org_id}/members/{}/roles",
        member.as_uuid()
    );
    f.role("support", vec![f.role_id("hearth.users.admin")]);
    for (role, expected) in [
        ("hearth.users.admin", StatusCode::BAD_REQUEST),
        ("support", StatusCode::BAD_REQUEST),
        ("org.member", StatusCode::CREATED),
    ] {
        let body = json!({"role_id": f.role_id(role).as_uuid().to_string(), "org_id": org_id});
        for uri in [
            format!("/admin/users/{}/roles", member.as_uuid()),
            format!("/admin/groups/{}/roles", group.id.as_uuid()),
        ] {
            assert_eq!(
                f.rest("POST", &uri, &token, Some(&body)).await,
                expected,
                "{role} at {uri}"
            );
        }
        let added = f
            .rest("POST", &extra, &token, Some(&json!({"role_name": role})))
            .await;
        assert_eq!(added.is_success(), expected.is_success(), "{role}: {added}");
    }
    let roles =
        f.h.rbac()
            .list_user_assignments(&f.realm, &member)
            .expect("assignments");
    assert_eq!(roles.len(), 1, "only org.member was assigned");
}

#[tokio::test]
async fn an_admin_with_more_permissions_than_a_token_holds_keeps_the_admin_api() {
    let f = Fixture::new().await;
    let org = f.org("acme");
    let member = f.user("clients-admin");
    f.join(&org, &member);
    f.assign(&member, &f.role_id("hearth.clients.admin"));
    let token = f.org_tokens(&org, &member).access_token().to_string();

    let many = CreateRoleRequest {
        name: "many".into(),
        permissions: (0..101)
            .map(|n| Permission::new(format!("docs.p{n}")).expect("permission"))
            .collect(),
        ..CreateRoleRequest::default()
    };
    let many = f.h.rbac().create_role(&f.realm, &many).expect("role").id;
    f.assign(&member, &many);

    assert_eq!(
        f.rest("GET", "/admin/applications", &token, None).await,
        StatusCode::OK
    );
    assert_eq!(
        f.rest("GET", "/admin/users", &token, None).await,
        StatusCode::FORBIDDEN
    );
}
