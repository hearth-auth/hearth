//! GA audit round 3 — the privilege ceiling covers demotion and revocation.
//!
//! Round 2 stopped a sub-admin from modifying or deleting a user who
//! out-ranks it. The same sub-admin could still *demote* that user — unassign
//! the role that makes them a superuser, revoke a direct grant, drop them from
//! the group that carries the role, or delete that group — and could revoke
//! their sessions and consents. Every such operation now runs
//! `admin_auth::check_user_admin_ceiling` (or its group form) on each affected
//! user, over REST. The ceiling also counts admin permissions a user
//! holds only through an organization-scoped grant.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::core::{OrganizationId, RealmId, SessionId, UserId};
use hearth::identity::{
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, OrganizationRole,
    SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, AssignmentId, CreateGroupRequest, GroupId, GroupMember, Permission, Scope,
    Subject, UserPermissionGrant,
};
use serde_json::json;
use tower::ServiceExt as _;

// ── fixture ──────────────────────────────────────────────────────────────────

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
                name: format!("ga3-demote-{}", uuid::Uuid::new_v4()),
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
        )));
        Self { h, realm, app }
    }

    fn user(&self, label: &str) -> UserId {
        self.h
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: format!("{label}-{}@ga3.test", uuid::Uuid::new_v4()),
                    display_name: label.into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: Default::default(),
                },
            )
            .expect("create user")
            .id()
            .clone()
    }

    fn assign(&self, subject: Subject, role: &str) -> AssignmentId {
        let role = self
            .h
            .rbac()
            .get_role_by_name(&self.realm, role)
            .expect("lookup")
            .unwrap_or_else(|| panic!("seeded role '{role}' missing"));
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject,
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role")
            .id
    }

    /// A superuser (seeded `realm.admin`): `(user, its assignment)`.
    fn superuser(&self) -> (UserId, AssignmentId) {
        let id = self.user("root");
        let a = self.assign(Subject::User(id.clone()), "realm.admin");
        (id, a)
    }

    fn session(&self, user: &UserId) -> SessionId {
        self.h
            .identity()
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("session")
            .id()
            .clone()
    }

    fn token(&self, user: &UserId) -> String {
        let session = self.session(user);
        self.h
            .identity()
            .issue_tokens(&self.realm, user, &session)
            .expect("tokens")
            .access_token()
            .to_string()
    }

    /// A token for a fresh sub-admin holding exactly `role`.
    fn sub_admin(&self, role: &str) -> String {
        let id = self.user("sub");
        self.assign(Subject::User(id.clone()), role);
        self.token(&id)
    }

    fn group_with(&self, member: GroupMember) -> GroupId {
        let group = self
            .h
            .rbac()
            .create_group(
                &self.realm,
                &CreateGroupRequest {
                    name: format!("g-{}", uuid::Uuid::new_v4().simple()),
                    slug: format!("g-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                },
            )
            .expect("create group");
        self.h
            .rbac()
            .add_group_member(&self.realm, &group.id, &member)
            .expect("add member");
        group.id
    }

    /// A new group with no members and no role assignment.
    fn empty_group(&self) -> GroupId {
        self.h
            .rbac()
            .create_group(
                &self.realm,
                &CreateGroupRequest {
                    name: format!("g-{}", uuid::Uuid::new_v4().simple()),
                    slug: format!("g-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                },
            )
            .expect("create group")
            .id
    }

    fn holds_superuser(&self, user: &UserId) -> bool {
        self.h
            .rbac()
            .resolve_permissions(user, &self.realm, None, None)
            .expect("resolve")
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin")
    }

    async fn rest(&self, method: &str, uri: &str, bearer: &str) -> StatusCode {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .expect("request");
        self.app
            .clone()
            .oneshot(req)
            .await
            .expect("oneshot")
            .status()
    }

    async fn rest_json(
        &self,
        method: &str,
        uri: &str,
        bearer: &str,
        body: &serde_json::Value,
    ) -> StatusCode {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .expect("request");
        self.app
            .clone()
            .oneshot(req)
            .await
            .expect("oneshot")
            .status()
    }
}

// ── demotion over REST ───────────────────────────────────────────────────────

/// `DELETE /admin/assignments/{id}` on a superuser's role, by a realm
/// sub-admin, must be refused; the same sub-admin may still unassign a role
/// from a plain user.
#[tokio::test]
async fn rest_realm_sub_admin_cannot_unassign_a_superusers_role() {
    let f = Fixture::new().await;
    let (root, root_assignment) = f.superuser();
    let plain = f.user("plain");
    let plain_assignment = f.assign(Subject::User(plain.clone()), "realm.member");
    let token = f.sub_admin("hearth.realm.admin");

    let refused = f
        .rest(
            "DELETE",
            &format!("/admin/assignments/{}", root_assignment.as_uuid()),
            &token,
        )
        .await;
    let allowed = f
        .rest(
            "DELETE",
            &format!("/admin/assignments/{}", plain_assignment.as_uuid()),
            &token,
        )
        .await;

    assert_eq!(refused, StatusCode::FORBIDDEN, "superuser's assignment");
    assert!(
        f.holds_superuser(&root),
        "the superuser must keep hearth.admin"
    );
    assert_eq!(allowed, StatusCode::NO_CONTENT, "plain user's assignment");
}

/// Dropping a superuser from the group that carries their role, deleting that
/// group, or unassigning the role from the group, all demote them.
#[tokio::test]
async fn rest_realm_sub_admin_cannot_demote_through_a_group() {
    let f = Fixture::new().await;
    let root = f.user("root");
    let group = f.group_with(GroupMember::User(root.clone()));
    let group_assignment = f.assign(Subject::Group(group.clone()), "realm.admin");
    assert!(f.holds_superuser(&root), "fixture: superuser via the group");
    let token = f.sub_admin("hearth.realm.admin");

    let remove_member = f
        .rest(
            "DELETE",
            &format!(
                "/admin/groups/{}/members/{}",
                group.as_uuid(),
                root.as_uuid()
            ),
            &token,
        )
        .await;
    let unassign = f
        .rest(
            "DELETE",
            &format!("/admin/assignments/{}", group_assignment.as_uuid()),
            &token,
        )
        .await;
    let delete_group = f
        .rest(
            "DELETE",
            &format!("/admin/groups/{}", group.as_uuid()),
            &token,
        )
        .await;

    assert_eq!(remove_member, StatusCode::FORBIDDEN, "remove group member");
    assert_eq!(unassign, StatusCode::FORBIDDEN, "unassign the group's role");
    assert_eq!(delete_group, StatusCode::FORBIDDEN, "delete the group");
    assert!(
        f.holds_superuser(&root),
        "the superuser must keep hearth.admin"
    );
}

// ── grant ceiling on group-member ADD over REST ──────────────────────────────

/// Adding a member to a group confers the group's roles on the member. A
/// realm sub-admin must not place a principal into a group that grants a
/// permission the sub-admin does not hold: that is a self-serve escalation
/// (POST /admin/groups/{id}/members). The REMOVE path already has this
/// ceiling; the ADD path must too.
#[tokio::test]
async fn rest_realm_sub_admin_cannot_add_a_member_to_a_group_above_its_ceiling() {
    let f = Fixture::new().await;
    // A group that confers superuser (`hearth.admin`) through `realm.admin`.
    let group = f.empty_group();
    f.assign(Subject::Group(group.clone()), "realm.admin");
    let victim = f.user("victim");
    let token = f.sub_admin("hearth.realm.admin");

    let status = f
        .rest_json(
            "POST",
            &format!("/admin/groups/{}/members", group.as_uuid()),
            &token,
            &json!({ "type": "user", "id": victim.as_uuid().to_string() }),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "add to a superuser group");
    assert!(
        !f.holds_superuser(&victim),
        "the refused add must not have granted hearth.admin"
    );
}

/// The same escalation through a nested group: the target group carries no
/// role itself, but is a member of a parent group that grants `realm.admin`,
/// so its members inherit superuser. The ceiling must see the inherited grant.
#[tokio::test]
async fn rest_realm_sub_admin_cannot_add_through_a_nested_group() {
    let f = Fixture::new().await;
    let parent = f.empty_group();
    f.assign(Subject::Group(parent.clone()), "realm.admin");
    // `child` carries no role, but is a member of `parent`.
    let child = f.empty_group();
    f.h.rbac()
        .add_group_member(&f.realm, &parent, &GroupMember::Group(child.clone()))
        .expect("nest child under parent");
    let victim = f.user("victim");
    let token = f.sub_admin("hearth.realm.admin");

    let status = f
        .rest_json(
            "POST",
            &format!("/admin/groups/{}/members", child.as_uuid()),
            &token,
            &json!({ "type": "user", "id": victim.as_uuid().to_string() }),
        )
        .await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "add to a nested superuser group"
    );
    assert!(
        !f.holds_superuser(&victim),
        "the refused add must not have granted hearth.admin"
    );
}

/// A superuser (`hearth.admin`) clears the grant ceiling: it may add a member
/// to a group that confers superuser.
#[tokio::test]
async fn rest_superuser_may_add_a_member_to_a_superuser_group() {
    let f = Fixture::new().await;
    let group = f.empty_group();
    f.assign(Subject::Group(group.clone()), "realm.admin");
    let newcomer = f.user("newcomer");
    // `realm.admin` grants `hearth.admin` (superuser), which clears the ceiling.
    let token = f.sub_admin("realm.admin");

    let status = f
        .rest_json(
            "POST",
            &format!("/admin/groups/{}/members", group.as_uuid()),
            &token,
            &json!({ "type": "user", "id": newcomer.as_uuid().to_string() }),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "superuser add");
    assert!(
        f.holds_superuser(&newcomer),
        "the add must have granted hearth.admin"
    );
}

/// The ceiling does not block an ordinary add: a realm sub-admin may add a
/// member to a group that confers no permission it lacks (here, no role).
#[tokio::test]
async fn rest_realm_sub_admin_may_add_a_member_to_a_plain_group() {
    let f = Fixture::new().await;
    let group = f.empty_group();
    let member = f.user("member");
    let token = f.sub_admin("hearth.realm.admin");

    let status = f
        .rest_json(
            "POST",
            &format!("/admin/groups/{}/members", group.as_uuid()),
            &token,
            &json!({ "type": "user", "id": member.as_uuid().to_string() }),
        )
        .await;

    assert_eq!(status, StatusCode::CREATED, "plain add");
}

// ── sessions and consents over REST ──────────────────────────────────────────

/// A users-admin may not revoke (or sv-bump) a superuser's session, nor
/// revoke their consents; a plain user's session is still revocable.
#[tokio::test]
async fn rest_sub_admin_cannot_revoke_a_superusers_sessions_or_consents() {
    let f = Fixture::new().await;
    let (root, _) = f.superuser();
    let root_session = f.session(&root);
    let plain = f.user("plain");
    let plain_session = f.session(&plain);
    let users_admin = f.sub_admin("hearth.users.admin");
    let realm_admin = f.sub_admin("hearth.realm.admin");
    let client = uuid::Uuid::new_v4();

    let revoke = f
        .rest(
            "DELETE",
            &format!("/admin/sessions/{}", root_session.as_uuid()),
            &users_admin,
        )
        .await;
    let bump = f
        .rest(
            "POST",
            &format!("/admin/sessions/{}/sv-bump", root_session.as_uuid()),
            &realm_admin,
        )
        .await;
    let consent = f
        .rest(
            "DELETE",
            &format!("/admin/users/{}/consents/{client}", root.as_uuid()),
            &users_admin,
        )
        .await;
    let plain_revoke = f
        .rest(
            "DELETE",
            &format!("/admin/sessions/{}", plain_session.as_uuid()),
            &users_admin,
        )
        .await;

    assert_eq!(revoke, StatusCode::FORBIDDEN, "revoke session");
    assert_eq!(bump, StatusCode::FORBIDDEN, "sv-bump session");
    assert_eq!(consent, StatusCode::FORBIDDEN, "revoke consent");
    assert!(
        f.h.identity()
            .get_session(&f.realm, &root_session)
            .expect("lookup")
            .is_some(),
        "the superuser's session must survive"
    );
    assert_eq!(plain_revoke, StatusCode::NO_CONTENT, "plain user's session");
}

// ── organization-scoped admin permissions ────────────────────────────────────

/// `hearth.admin` held only through an organization-scoped grant still
/// out-ranks a realm-level users-admin.
#[tokio::test]
async fn org_scoped_admin_permission_counts_for_the_ceiling() {
    let f = Fixture::new().await;
    let target = f.user("org-root");
    let org: OrganizationId =
        f.h.identity()
            .create_organization(
                &f.realm,
                &CreateOrganizationRequest {
                    name: "Acme".into(),
                    slug: format!("acme-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                    config: None,
                    attributes: Default::default(),
                },
            )
            .expect("create org")
            .id()
            .clone();
    f.h.identity()
        .add_member(&f.realm, &org, &target, OrganizationRole::Member)
        .expect("add member");
    f.h.rbac()
        .seed_user_permission_unchecked(
            &f.realm,
            &UserPermissionGrant {
                realm_id: f.realm.clone(),
                user_id: target.clone(),
                permission: Permission::new("hearth.admin").expect("perm"),
                scope: Scope::Org {
                    org_id: org.clone(),
                },
                granted_at: hearth::core::Timestamp::from_micros(0),
                granted_by: None,
            },
        )
        .expect("org-scoped grant");
    let before =
        f.h.identity()
            .get_user(&f.realm, &target)
            .expect("lookup")
            .expect("exists")
            .email()
            .to_string();
    let token = f.sub_admin("hearth.users.admin");

    let status = f
        .rest_json(
            "PATCH",
            &format!("/admin/users/{}", target.as_uuid()),
            &token,
            &json!({"email": "attacker@evil.test"}),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    let after =
        f.h.identity()
            .get_user(&f.realm, &target)
            .expect("lookup")
            .expect("exists")
            .email()
            .to_string();
    assert_eq!(after, before);
}
