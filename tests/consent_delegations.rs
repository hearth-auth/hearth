use hearth_test_support::common::{self, ListedExchange};

use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::{
    AccessTokenAuthorization, ClientCredentialsRequest, ClientTrustLevel, CreateRealmRequest,
    CreateUserRequest, IdentityEngine, IdentityError, RegisterClientRequest, Rfc8693Request,
    SessionContext, TokenIssuanceContext,
};

fn make_realm(harness: &common::TestHarness) -> RealmId {
    let realm_id = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("cd-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    harness.declare_scopes(&realm_id, &["mcp:tools:invoke"]);
    realm_id
}

fn make_user(identity: &dyn IdentityEngine, realm_id: &RealmId) -> UserId {
    identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("cd-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "CD User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn make_actor_token(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    scope: &str,
) -> (ClientId, String) {
    const SECRET: &str = "actor-test-secret!";
    let declared: Vec<String> = scope.split_whitespace().map(String::from).collect();
    let client = identity
        .register_client(
            realm_id,
            &RegisterClientRequest {
                client_name: format!("cd-actor-{}", uuid::Uuid::new_v4()),
                client_secret: Some(SECRET.to_string()),
                grant_types: vec![
                    "client_credentials".to_string(),
                    "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
                ],
                require_consent: false,
                trust_level: ClientTrustLevel::FirstParty,
                declared_scopes: declared,
                access_token_authorization: AccessTokenAuthorization::Embedded,
                ..Default::default()
            },
        )
        .expect("register actor client");
    let client_id = client.client_id().clone();
    let resp = identity
        .client_credentials_token(
            realm_id,
            &ClientCredentialsRequest {
                client_id: client_id.clone(),
                client_secret: Some(SECRET.to_string()),
                scope: if scope.is_empty() {
                    None
                } else {
                    Some(scope.to_string())
                },
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("issue actor access token");
    (client_id, resp.access_token().to_string())
}

fn build_subject_jwt(
    identity: &dyn IdentityEngine,
    user_id: &UserId,
    realm_id: &RealmId,
    scope: &str,
) -> String {
    use std::collections::BTreeSet;

    let session = identity
        .create_session(realm_id, user_id, &SessionContext::default())
        .expect("create session for subject token");
    let granted_scopes: BTreeSet<String> = scope.split_whitespace().map(String::from).collect();
    identity
        .issue_tokens_with_context(
            realm_id,
            user_id,
            session.id(),
            &TokenIssuanceContext {
                amr: Vec::new(),
                client_id: Some(common::issuing_app(identity, realm_id)),
                granted_scopes,
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string()
}

#[tokio::test]
async fn delegation_grant_persisted_after_exchange() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = build_subject_jwt(identity, &user_id, &realm_id, "mcp:tools:invoke");

    let (actor_client_id, actor_token) = make_actor_token(identity, &realm_id, "mcp:tools:invoke");

    let request = Rfc8693Request {
        client_id: actor_client_id.clone(),
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    identity
        .listed_exchange(&realm_id, &request)
        .expect("token exchange should succeed");

    let user_sub = user_id.to_string();
    let grants = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list should succeed");

    assert_eq!(grants.len(), 1, "exactly one delegation grant expected");
    let g = &grants[0];
    assert_eq!(
        g.actor_sub,
        actor_client_id.as_uuid().to_string(),
        "actor_sub must equal the actor's client_id"
    );
    assert!(
        g.granted_scopes.contains(&"mcp:tools:invoke".to_string()),
        "granted_scopes should contain the requested scope"
    );
    assert!(!g.delegation_id.is_empty(), "delegation_id must be set");
}

#[tokio::test]
async fn revoked_delegation_rejects_previously_issued_obo_token() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = build_subject_jwt(identity, &user_id, &realm_id, "mcp:tools:invoke");
    let (actor_client_id, actor_token) = make_actor_token(identity, &realm_id, "mcp:tools:invoke");

    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let exchange = identity
        .listed_exchange(&realm_id, &request)
        .expect("exchange should succeed");
    let obo_token = exchange.access_token.clone();

    identity
        .validate_token(&realm_id, &obo_token)
        .expect("OBO token must be valid before consent revocation");

    let user_sub = user_id.to_string();
    let grants = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list should succeed");
    assert_eq!(grants.len(), 1, "setup: one delegation expected");
    let delegation_id = grants[0].delegation_id.clone();

    identity
        .revoke_delegation_grant(&realm_id, &delegation_id, &user_sub)
        .expect("revoke should succeed");

    let after = identity.validate_token(&realm_id, &obo_token);
    assert!(
        after.is_err(),
        "revoked delegation must invalidate the previously-issued OBO token, got: {after:?}"
    );

    let grants_after = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list after revoke should succeed");
    assert!(
        grants_after.is_empty(),
        "revoked delegation must not appear in listing"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn revoked_delegation_is_inactive_on_introspect_and_decide() {
    use hearth::identity::{DecidePermissionRequest, TokenIntrospectionRequest};
    use hearth::rbac::{
        AssignRoleRequest, CreateRoleRequest, Permission, Scope, ScopeSpec, Subject,
    };

    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let role = harness
        .rbac()
        .create_role(
            &realm_id,
            &CreateRoleRequest {
                name: "tools.user".to_string(),
                description: None,
                permissions: vec![Permission::new("tools.invoke").expect("perm")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    harness
        .rbac()
        .assign_role(
            &realm_id,
            &AssignRoleRequest {
                subject: Subject::User(user_id.clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    harness
        .rbac()
        .reconcile_scopes(
            &realm_id,
            &[ScopeSpec {
                name: "mcp:tools:invoke".to_string(),
                permissions: Some(vec!["tools.invoke".to_string()]),
            }],
        )
        .expect("bundle tools.invoke under the MCP scope");
    let scope = "mcp:tools:invoke openid";
    let subject_token = build_subject_jwt(identity, &user_id, &realm_id, scope);
    let (actor_client_id, _actor_token) = make_actor_token(identity, &realm_id, scope);
    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some(scope.to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };
    let obo_token = identity
        .listed_exchange(&realm_id, &request)
        .expect("exchange should succeed")
        .access_token;

    let intro_before = identity
        .introspect_token(
            &realm_id,
            &TokenIntrospectionRequest {
                token: obo_token.clone(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect before");
    assert!(
        intro_before.active,
        "setup: OBO token must introspect active"
    );
    let decide_before = identity
        .decide_token_permission(
            &realm_id,
            &DecidePermissionRequest {
                token: obo_token.clone(),
                permission: "tools.invoke".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide before");
    assert!(
        !decide_before.allowed,
        "a delegated token without an actor token carries no permissions"
    );

    let user_sub = user_id.to_string();
    let delegation_id = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list")[0]
        .delegation_id
        .clone();
    identity
        .revoke_delegation_grant(&realm_id, &delegation_id, &user_sub)
        .expect("revoke");

    let intro_after = identity
        .introspect_token(
            &realm_id,
            &TokenIntrospectionRequest {
                token: obo_token.clone(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect after");
    assert!(
        !intro_after.active,
        "a revoked delegation's OBO token must introspect inactive (§4.19#5)"
    );
    let decide_after = identity
        .decide_token_permission(
            &realm_id,
            &DecidePermissionRequest {
                token: obo_token,
                permission: "tools.invoke".to_string(),
                organization_id: None,
                resource: None,
            },
        )
        .expect("decide after");
    assert!(
        !decide_after.allowed,
        "a revoked delegation's OBO token must be denied by decide (§4.19#5)"
    );
}

fn exchange_onward(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    subject_token: String,
) -> String {
    let (actor_client_id, actor_token) = make_actor_token(identity, realm_id, "mcp:tools:invoke");
    identity
        .listed_exchange(
            realm_id,
            &Rfc8693Request {
                client_id: actor_client_id,
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: Some(actor_token),
                actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("exchange should succeed")
        .access_token
}

fn introspects_active(identity: &dyn IdentityEngine, realm_id: &RealmId, token: &str) -> bool {
    use hearth::identity::TokenIntrospectionRequest;
    identity
        .introspect_token(
            realm_id,
            &TokenIntrospectionRequest {
                token: token.to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect")
        .active
}

#[tokio::test]
async fn revoking_a_delegation_revokes_onward_exchanges() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let user_sub = user_id.to_string();

    let subject = build_subject_jwt(identity, &user_id, &realm_id, "mcp:tools:invoke");
    let first = exchange_onward(identity, &realm_id, subject);
    let first_delegation = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list")[0]
        .delegation_id
        .clone();
    let second = exchange_onward(identity, &realm_id, first.clone());
    let third = exchange_onward(identity, &realm_id, second.clone());
    for token in [&first, &second, &third] {
        identity
            .validate_token(&realm_id, token)
            .expect("setup: every hop validates before the revoke");
    }

    identity
        .revoke_delegation_grant(&realm_id, &first_delegation, &user_sub)
        .expect("revoke the first delegation");

    for (hop, token) in [(1, &first), (2, &second), (3, &third)] {
        let err = identity
            .validate_token(&realm_id, token)
            .expect_err("every onward token dies with the first delegation");
        assert!(
            matches!(
                err,
                IdentityError::TokenRevoked | IdentityError::InvalidToken
            ),
            "hop {hop}: got {err:?}"
        );
        assert!(
            !introspects_active(identity, &realm_id, token),
            "hop {hop} must introspect inactive"
        );
    }
    assert_eq!(
        identity
            .list_delegation_grants(&realm_id, &user_sub)
            .expect("list after revoke")
            .len(),
        0,
        "every delegation in the tree is revoked"
    );
}

#[tokio::test]
async fn deleting_a_user_ends_what_was_delegated_in_the_users_name() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let subject = build_subject_jwt(identity, &user_id, &realm_id, "mcp:tools:invoke");
    let first = exchange_onward(identity, &realm_id, subject);
    let second = exchange_onward(identity, &realm_id, first.clone());

    identity.delete_user(&realm_id, &user_id).expect("delete");

    let refused = |token: &str| {
        let answer = identity.validate_token(&realm_id, token);
        matches!(
            answer,
            Err(IdentityError::TokenRevoked | IdentityError::InvalidToken)
        ) && !introspects_active(identity, &realm_id, token)
    };
    assert_eq!([refused(&first), refused(&second)], [true, true]);
    let left = harness.storage().scan(&realm_id, b"dgrant:", b"dgrant;");
    let mut left = left.expect("scan");
    left.retain(|row| !row.key.starts_with(b"dgrant:parent:"));
    assert_eq!(left, Vec::new());
}

#[tokio::test]
async fn revoke_other_users_delegation_is_not_found() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_a = make_user(identity, &realm_id);
    let user_b = make_user(identity, &realm_id);

    let subject_token = build_subject_jwt(identity, &user_a, &realm_id, "mcp:tools:invoke");
    let (actor_client_id, actor_token) = make_actor_token(identity, &realm_id, "mcp:tools:invoke");

    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    identity
        .listed_exchange(&realm_id, &request)
        .expect("exchange should succeed");

    let sub_a = user_a.to_string();
    let grants = identity
        .list_delegation_grants(&realm_id, &sub_a)
        .expect("list should succeed");
    assert_eq!(grants.len(), 1);
    let delegation_id = grants[0].delegation_id.clone();

    let sub_b = user_b.to_string();
    let err = identity
        .revoke_delegation_grant(&realm_id, &delegation_id, &sub_b)
        .expect_err("cross-user revoke should be rejected");

    assert!(
        matches!(err, IdentityError::DelegationGrantNotFound),
        "expected DelegationGrantNotFound for cross-user revoke, got: {err}"
    );
}

#[tokio::test]
async fn revoke_delegation_is_idempotent() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = build_subject_jwt(identity, &user_id, &realm_id, "mcp:tools:invoke");
    let (actor_client_id, actor_token) = make_actor_token(identity, &realm_id, "mcp:tools:invoke");

    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    identity
        .listed_exchange(&realm_id, &request)
        .expect("exchange should succeed");

    let user_sub = user_id.to_string();
    let grants = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list should succeed");
    let delegation_id = grants[0].delegation_id.clone();

    assert!(
        grants.iter().any(|g| g.delegation_id == delegation_id),
        "grant must be present before revocation"
    );

    identity
        .revoke_delegation_grant(&realm_id, &delegation_id, &user_sub)
        .expect("first revoke should succeed");

    let after_first = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list after first revoke");
    assert!(
        !after_first.iter().any(|g| g.delegation_id == delegation_id),
        "grant must be absent after the first revoke"
    );

    identity
        .revoke_delegation_grant(&realm_id, &delegation_id, &user_sub)
        .expect("second revoke should be idempotent");

    let after_second = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list after second revoke");
    assert!(
        !after_second
            .iter()
            .any(|g| g.delegation_id == delegation_id),
        "grant must remain absent after the idempotent second revoke"
    );
}

#[tokio::test]
async fn list_delegation_grants_empty_for_new_user() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let user_sub = user_id.to_string();
    let grants = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list should succeed for user with no delegations");

    assert!(
        grants.is_empty(),
        "new user should have no delegation grants"
    );
}

#[tokio::test]
async fn t_reexchange_after_revoke_is_refused() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = build_subject_jwt(identity, &user_id, &realm_id, "mcp:tools:invoke");
    let (actor_client_id, actor_token) = make_actor_token(identity, &realm_id, "mcp:tools:invoke");

    let mk = |subj: String, act: String| Rfc8693Request {
        client_id: actor_client_id.clone(),
        subject_token: subj,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(act),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    identity
        .listed_exchange(&realm_id, &mk(subject_token.clone(), actor_token.clone()))
        .expect("first exchange should succeed");

    let user_sub = user_id.to_string();
    let grants = identity
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list");
    assert_eq!(grants.len(), 1, "setup: one delegation expected");
    let delegation_id = grants[0].delegation_id.clone();
    identity
        .revoke_delegation_grant(&realm_id, &delegation_id, &user_sub)
        .expect("revoke should succeed");

    let after = identity.listed_exchange(&realm_id, &mk(subject_token, actor_token));
    assert!(
        matches!(
            &after,
            Err(IdentityError::TokenExchangeRejected { reason, .. })
                if reason == "the user revoked this delegation"
        ),
        "re-exchange with the still-live subject token after the user revoked consent must be refused, got: {after:?}"
    );
}
