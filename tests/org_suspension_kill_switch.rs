use hearth_test_support::common;

use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    CreateOrganizationRequest, CreateUserRequest, DecidePermissionRequest, IdentityError,
    OrganizationConfig, OrganizationRole, OrganizationStatus, SessionContext, TokenIssuanceContext,
    UpdateOrganizationRequest,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};

fn perms(list: &[&str]) -> Vec<Permission> {
    list.iter()
        .map(|p| Permission::new(*p).expect("valid perm"))
        .collect()
}

fn make_org(h: &common::TestHarness, realm: &RealmId, slug: &str) -> OrganizationId {
    h.identity()
        .create_organization(
            realm,
            &CreateOrganizationRequest {
                name: slug.to_string(),
                slug: slug.to_string(),
                description: None,
                config: Some(OrganizationConfig::default()),
                ..Default::default()
            },
        )
        .expect("create org")
        .id()
        .clone()
}

fn make_user(h: &common::TestHarness, realm: &RealmId) -> UserId {
    h.identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("member-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Member".into(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn set_status(
    h: &common::TestHarness,
    realm: &RealmId,
    org: &OrganizationId,
    status: OrganizationStatus,
) {
    h.identity()
        .update_organization(
            realm,
            org,
            &UpdateOrganizationRequest {
                status: Some(status),
                ..Default::default()
            },
        )
        .expect("update org status");
}

#[tokio::test]
async fn suspended_org_blocks_token_issuance_in_that_org_context() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let org = make_org(&h, &realm, "acme-suspend-token");
    let user = make_user(&h, &realm);
    h.identity()
        .add_member(&realm, &org, &user, OrganizationRole::Member)
        .expect("add member");
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("create session")
        .id()
        .clone();

    h.identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            &session,
            &TokenIssuanceContext {
                oid: Some(org.to_string()),
                ..Default::default()
            },
        )
        .expect("active org issues");

    set_status(&h, &realm, &org, OrganizationStatus::Suspended);

    let err = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            &session,
            &TokenIssuanceContext {
                oid: Some(org.to_string()),
                ..Default::default()
            },
        )
        .expect_err("suspended org must not mint an org-context token");
    assert!(
        matches!(err, IdentityError::OrganizationSuspended),
        "expected OrganizationSuspended, got {err}"
    );
}

#[tokio::test]
async fn archived_org_blocks_token_issuance_in_that_org_context() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let org = make_org(&h, &realm, "acme-archived-token");
    let user = make_user(&h, &realm);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("create session")
        .id()
        .clone();

    set_status(&h, &realm, &org, OrganizationStatus::Archived);

    let err = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            &session,
            &TokenIssuanceContext {
                oid: Some(org.to_string()),
                ..Default::default()
            },
        )
        .expect_err("archived org must not mint an org-context token");
    assert!(
        matches!(err, IdentityError::OrganizationSuspended),
        "expected OrganizationSuspended, got {err}"
    );
}

#[tokio::test]
async fn suspended_org_does_not_block_realm_scoped_token_issuance() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let org = make_org(&h, &realm, "acme-suspend-realm-scope");
    let user = make_user(&h, &realm);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("create session")
        .id()
        .clone();

    set_status(&h, &realm, &org, OrganizationStatus::Suspended);

    h.identity()
        .issue_tokens_with_context(&realm, &user, &session, &TokenIssuanceContext::default())
        .expect("realm-scoped issuance must be unaffected by an org suspension");
}

fn seed_decision_fixture(
    h: &common::TestHarness,
    realm: &RealmId,
    org: &OrganizationId,
    user: &UserId,
) -> String {
    h.rbac()
        .create_role(
            realm,
            &CreateRoleRequest {
                name: "realm-reader".into(),
                description: None,
                permissions: perms(&["docs.read"]),
                parent_roles: vec![],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
            },
        )
        .expect("create realm role");
    let org_role = h
        .rbac()
        .create_role(
            realm,
            &CreateRoleRequest {
                name: "org-writer".into(),
                description: None,
                permissions: perms(&["docs.write"]),
                parent_roles: vec![],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
            },
        )
        .expect("create org role");
    let _ = org_role;
    let realm_role = h
        .rbac()
        .get_role_by_name(realm, "realm-reader")
        .expect("get role")
        .expect("role exists");
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: realm_role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign realm role");
    h.identity()
        .add_member(realm, org, user, OrganizationRole::Member)
        .expect("add member");
    h.rbac()
        .add_additional_role(realm, org, user, "org-writer", None)
        .expect("grant org extra role");

    let session = h
        .identity()
        .create_session(realm, user, &SessionContext::default())
        .expect("create session")
        .id()
        .clone();
    h.identity()
        .issue_tokens_with_context(
            realm,
            user,
            &session,
            &TokenIssuanceContext {
                oid: Some(org.to_string()),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("issue token")
        .access_token()
        .to_string()
}

fn decide(h: &common::TestHarness, realm: &RealmId, token: &str, perm: &str, org: &str) -> bool {
    h.identity()
        .decide_token_permission(
            realm,
            &DecidePermissionRequest {
                token: token.to_string(),
                permission: perm.to_string(),
                organization_id: Some(org.to_string()),
                resource: None,
            },
        )
        .expect("decide")
        .allowed
}

#[tokio::test]
async fn suspended_org_strips_org_scoped_authority_from_the_decision_endpoint() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let org = make_org(&h, &realm, "acme-decide");
    let user = make_user(&h, &realm);
    let token = seed_decision_fixture(&h, &realm, &org, &user);
    let org_str = org.to_string();

    assert!(
        decide(&h, &realm, &token, "docs.write", &org_str),
        "precondition: an active org must grant its org-scoped permission"
    );

    set_status(&h, &realm, &org, OrganizationStatus::Suspended);

    assert!(
        !decide(&h, &realm, &token, "docs.write", &org_str),
        "a suspended org must not keep granting its org-scoped permission"
    );
    assert!(
        decide(&h, &realm, &token, "docs.read", &org_str),
        "realm-scoped permissions must survive an org suspension"
    );
}

#[tokio::test]
async fn suspended_org_blocks_member_role_changes() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let org = make_org(&h, &realm, "acme-role-change");
    let user = make_user(&h, &realm);
    h.identity()
        .add_member(&realm, &org, &user, OrganizationRole::Member)
        .expect("add member");

    set_status(&h, &realm, &org, OrganizationStatus::Suspended);

    let err = h
        .identity()
        .update_member_role(&realm, &org, &user, OrganizationRole::Owner)
        .expect_err("promoting inside a suspended org must be refused");
    assert!(
        matches!(err, IdentityError::OrganizationSuspended),
        "expected OrganizationSuspended, got {err}"
    );

    h.identity()
        .remove_member(&realm, &org, &user)
        .expect("remove_member must remain available while suspended");
}
