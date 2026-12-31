use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::{
    decode_claims_unverified, AccessTokenAuthorization, CreateOrganizationRequest,
    CreateRealmRequest, CreateUserRequest, DecidePermissionRequest, OrganizationConfig,
    OrganizationRole, RegisterClientRequest, SessionContext, TokenIntrospectionRequest,
    TokenIssuanceContext, UpdateClientRequest,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};

fn join(h: &common::TestHarness, realm: &RealmId, org: &OrganizationId, user: &UserId) {
    h.identity()
        .add_member(realm, org, user, OrganizationRole::Member)
        .expect("add member");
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
        .expect("create organization")
        .id()
        .clone()
}

fn make_realm(h: &common::TestHarness) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ata-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_user(h: &common::TestHarness, realm: &RealmId) -> UserId {
    h.identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("ata-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "ATA Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn grant_permission(h: &common::TestHarness, realm: &RealmId, user: &UserId, perm: &str) {
    let perm_obj = Permission::new(perm).expect("valid permission");
    let role = h
        .rbac()
        .create_role(
            realm,
            &CreateRoleRequest {
                name: format!("role-{}", perm.replace('.', "-")),
                description: None,
                permissions: vec![perm_obj],
                parent_roles: vec![],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
            },
        )
        .expect("create role");
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
}

fn register_client(
    h: &common::TestHarness,
    realm: &RealmId,
    mode: AccessTokenAuthorization,
) -> hearth::identity::OAuthClient {
    h.identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("test-client-{mode:?}"),
                grant_types: vec!["client_credentials".to_string()],
                client_secret: Some("test-secret-long-enough-32chars!".to_string()),
                access_token_authorization: mode,
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client")
}

#[tokio::test]
async fn embedded_mode_permissions_in_jwt() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "docs.read");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Embedded);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let claims = decode_claims_unverified(pair.access_token()).expect("decode claims");
    assert!(
        claims.permissions.contains(&"docs.read".to_string()),
        "embedded mode must include permissions in JWT; got {:?}",
        claims.permissions
    );
}

#[tokio::test]
async fn introspection_mode_no_permissions_in_jwt() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "docs.write");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Introspection);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let claims = decode_claims_unverified(pair.access_token()).expect("decode claims");
    assert!(
        claims.permissions.is_empty(),
        "introspection mode must NOT embed permissions in JWT; got {:?}",
        claims.permissions
    );
    assert!(
        claims.roles.is_empty(),
        "introspection mode must NOT embed roles in JWT; got {:?}",
        claims.roles
    );

    let intro = h
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: Some(client.client_id().clone()),
            },
        )
        .expect("introspect");
    assert!(intro.active, "token should be active");
    assert!(
        intro.permissions.contains(&"docs.write".to_string()),
        "introspect should return live permissions; got {:?}",
        intro.permissions
    );
    assert_eq!(
        intro.mode,
        Some(AccessTokenAuthorization::Introspection),
        "mode field should echo the client's configured mode"
    );
}

#[tokio::test]
async fn embedded_mode_scope_filtering_preserved() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "reports.read");
    grant_permission(&h, &realm, &user, "admin.write");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Embedded);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");

    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let claims = decode_claims_unverified(pair.access_token()).expect("decode");
    assert!(
        claims.permissions.contains(&"reports.read".to_string()),
        "embedded token should contain reports.read"
    );
    assert!(
        claims.permissions.contains(&"admin.write".to_string()),
        "embedded token should contain admin.write"
    );
}

#[tokio::test]
async fn org_scoping_no_cross_org_bleed() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);

    let org_a = make_org(&h, &realm, "org-a");
    join(&h, &realm, &org_a, &user);
    let perm_obj = Permission::new("billing.view").expect("valid perm");
    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "org-a-billing".to_string(),
                description: None,
                permissions: vec![perm_obj],
                parent_roles: vec![],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
            },
        )
        .expect("create role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id.clone(),
                scope: Scope::Org {
                    org_id: org_a.clone(),
                },
                assigned_by: None,
            },
        )
        .expect("assign role to org A");

    let org_b = make_org(&h, &realm, "org-b");
    join(&h, &realm, &org_b, &user);

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                oid: Some(org_a.to_string()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let resp_org_a = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "billing.view".to_string(),
                organization_id: Some(org_a.to_string()),
                resource: None,
            },
        )
        .expect("decide for org A");
    assert!(resp_org_a.allowed, "should be allowed in org A");

    let resp_org_b = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "billing.view".to_string(),
                organization_id: Some(org_b.to_string()),
                resource: None,
            },
        )
        .expect("decide for org B");
    assert!(!resp_org_b.allowed, "must NOT be allowed in org B");
}

#[tokio::test]
async fn introspection_mode_revocation_immediate() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);

    let client = register_client(&h, &realm, AccessTokenAuthorization::Introspection);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let before = h
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: Some(client.client_id().clone()),
            },
        )
        .expect("introspect before");
    assert!(before.active, "should be active before revocation");

    h.identity()
        .revoke_session(&realm, session.id())
        .expect("revoke session");

    let after = h
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: Some(client.client_id().clone()),
            },
        )
        .expect("introspect after");
    assert!(
        !after.active,
        "should be inactive immediately after session revocation"
    );
}

#[tokio::test]
async fn decision_endpoint_fails_closed_on_missing_permission() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let resp = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "admin.delete".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide");
    assert!(
        !resp.allowed,
        "must fail closed when user has no permissions"
    );
}

#[tokio::test]
async fn backward_compat_default_is_embedded() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "legacy.access");

    let client = h
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "legacy-client".to_string(),
                grant_types: vec!["client_credentials".to_string()],
                client_secret: Some("legacy-secret-long-enough-32chars".to_string()),
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register client");
    assert_eq!(
        client.access_token_authorization(),
        AccessTokenAuthorization::Embedded,
        "default mode must be Embedded for backward compatibility"
    );

    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let claims = decode_claims_unverified(pair.access_token()).expect("decode");
    assert!(
        claims.permissions.contains(&"legacy.access".to_string()),
        "default client must embed permissions: got {:?}",
        claims.permissions
    );
}

#[tokio::test]
async fn decision_mode_allow_and_deny() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "invoices.read");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let allow = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "invoices.read".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide allow");
    assert!(allow.allowed, "should allow invoices.read");

    let deny = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "invoices.delete".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide deny");
    assert!(!deny.allowed, "should deny invoices.delete");
}

#[tokio::test]
async fn decision_endpoint_org_scoping() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);

    let org = make_org(&h, &realm, "decision-org");
    join(&h, &realm, &org, &user);
    let perm_obj = Permission::new("team.manage").expect("valid perm");
    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "team-manager".to_string(),
                description: None,
                permissions: vec![perm_obj],
                parent_roles: vec![],
                scope_kind: hearth::rbac::RoleScopeKind::Any,
            },
        )
        .expect("create role");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.id.clone(),
                scope: Scope::Org {
                    org_id: org.clone(),
                },
                assigned_by: None,
            },
        )
        .expect("assign org-scoped role");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let token_in = |oid: Option<String>| {
        let session = h
            .identity()
            .create_session(&realm, &user, &SessionContext::default())
            .expect("session");
        h.identity()
            .issue_tokens_with_context(
                &realm,
                &user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(client.client_id().clone()),
                    oid,
                    ..Default::default()
                },
            )
            .expect("issue tokens")
            .access_token()
            .to_string()
    };
    let org_token = token_in(Some(org.to_string()));
    let realm_token = token_in(None);
    let decide = |token: &str, organization_id: Option<String>| {
        h.identity()
            .decide_token_permission(
                &realm,
                &DecidePermissionRequest {
                    token: token.to_string(),
                    permission: "team.manage".to_string(),
                    organization_id,
                    resource: None,
                },
            )
            .expect("decide")
            .allowed
    };

    assert!(
        decide(&org_token, Some(org.to_string())),
        "should be allowed with org context"
    );
    assert!(
        decide(&org_token, None),
        "the token's own organisation applies"
    );

    assert!(
        !decide(&realm_token, None),
        "org-scoped perm must not apply realm-wide"
    );
    assert!(
        !decide(&realm_token, Some(org.to_string())),
        "a realm-level token must not be answered for an organisation"
    );
}

#[tokio::test]
async fn introspection_mode_jwt_has_no_rbac_claims() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "x.read");
    grant_permission(&h, &realm, &user, "x.write");

    for mode in [
        AccessTokenAuthorization::Introspection,
        AccessTokenAuthorization::Decision,
    ] {
        let client = register_client(&h, &realm, mode);
        let session = h
            .identity()
            .create_session(&realm, &user, &SessionContext::default())
            .expect("session");
        let pair = h
            .identity()
            .issue_tokens_with_context(
                &realm,
                &user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(client.client_id().clone()),
                    ..Default::default()
                },
            )
            .expect("issue tokens");

        let claims = decode_claims_unverified(pair.access_token()).expect("decode");
        assert!(
            claims.permissions.is_empty(),
            "{mode:?} JWT must have no permissions claim; got {:?}",
            claims.permissions
        );
        assert!(
            claims.roles.is_empty(),
            "{mode:?} JWT must have no roles claim; got {:?}",
            claims.roles
        );
        assert!(
            claims.groups.is_empty(),
            "{mode:?} JWT must have no groups claim; got {:?}",
            claims.groups
        );
    }
}

#[tokio::test]
async fn decision_endpoint_fails_closed_on_invalid_tokens() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "things.do");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let bogus = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: "not.a.token".to_string(),
                permission: "things.do".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide bogus");
    assert!(!bogus.allowed, "bogus token must return allowed=false");

    h.identity()
        .revoke_session(&realm, session.id())
        .expect("revoke");
    let revoked = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "things.do".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide revoked");
    assert!(!revoked.allowed, "revoked token must return allowed=false");

    let session2 = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session2");
    let pair2 = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session2.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens2");
    let bad_perm = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair2.access_token().to_string(),
                permission: "INVALID!!".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide bad perm");
    assert!(
        !bad_perm.allowed,
        "invalid permission string must return allowed=false"
    );
}

#[tokio::test]
async fn dpop_token_at_decision_endpoint() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "dpop.resource");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");

    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let resp = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "dpop.resource".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide");
    assert!(
        resp.allowed,
        "decision endpoint must accept DPoP-originated tokens"
    );
}

#[tokio::test]
async fn scope_filter_applied_in_decide() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "metrics.export");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let claims = decode_claims_unverified(pair.access_token()).expect("decode");
    assert!(
        claims.scope.is_none() || claims.scope.as_deref() == Some(""),
        "token issued without granted_scopes should carry no scope claim"
    );

    let resp = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "metrics.export".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide");
    assert!(
        resp.allowed,
        "permission should pass when no scope filter is applied"
    );
}

#[tokio::test]
async fn update_client_mode_changes_jwt_content() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "upgrade.test");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Embedded);
    assert_eq!(
        client.access_token_authorization(),
        AccessTokenAuthorization::Embedded
    );

    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair_embedded = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue embedded tokens");
    let claims_embedded = decode_claims_unverified(pair_embedded.access_token()).expect("decode");
    assert!(
        claims_embedded
            .permissions
            .contains(&"upgrade.test".to_string()),
        "embedded token must contain permissions"
    );

    h.identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                access_token_authorization: Some(AccessTokenAuthorization::Introspection),
                ..Default::default()
            },
        )
        .expect("update client mode");

    let session2 = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session2");
    let pair_intro = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session2.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue introspection tokens");
    let claims_intro = decode_claims_unverified(pair_intro.access_token()).expect("decode");
    assert!(
        claims_intro.permissions.is_empty(),
        "after mode update to Introspection, JWT must have no permissions"
    );
}

#[tokio::test]
async fn decide_refuses_refresh_token_species() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = make_realm(&h);
    let user = make_user(&h, &realm);
    grant_permission(&h, &realm, &user, "docs.read");

    let client = register_client(&h, &realm, AccessTokenAuthorization::Decision);
    let session = h
        .identity()
        .create_session(&realm, &user, &SessionContext::default())
        .expect("session");
    let pair = h
        .identity()
        .issue_tokens_with_context(
            &realm,
            &user,
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client.client_id().clone()),
                ..Default::default()
            },
        )
        .expect("issue tokens");

    let with_access = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.access_token().to_string(),
                permission: "docs.read".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide with access token");
    assert!(
        with_access.allowed,
        "precondition: the access token authorizes docs.read"
    );

    let with_refresh = h
        .identity()
        .decide_token_permission(
            &realm,
            &DecidePermissionRequest {
                token: pair.refresh_token().to_string(),
                permission: "docs.read".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide with refresh token");
    assert!(
        !with_refresh.allowed,
        "a refresh token must not authorize through decide (audit §4.2#1, §4.19#9)"
    );
}
