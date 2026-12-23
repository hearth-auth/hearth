use hearth_test_support::common::{self, ListedExchange};
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    AccessTokenAuthorization, ClientCredentialsRequest, ClientTrustLevel, CreateUserRequest,
    IdentityEngine, RegisterClientRequest, Rfc8693Request, SessionContext, TokenIssuanceContext,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};

fn perms(list: &[&str]) -> Vec<Permission> {
    list.iter()
        .map(|s| Permission::new(*s).expect("valid permission"))
        .collect()
}

fn make_subject_token_with_perms(
    h: &common::TestHarness,
    realm: &RealmId,
    permissions: &[&str],
    scope: &str,
) -> String {
    use std::collections::BTreeSet;

    let user = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("subj-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Subject".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create subject user");

    let role = h
        .rbac()
        .create_role(
            realm,
            &CreateRoleRequest {
                name: format!("test-role-{}", uuid::Uuid::new_v4()),
                description: None,
                permissions: perms(permissions),
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");

    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let session = h
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("create session");

    let granted_scopes: BTreeSet<String> = scope.split_whitespace().map(String::from).collect();
    h.identity()
        .issue_tokens_with_context(
            realm,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                amr: Vec::new(),
                client_id: Some(common::issuing_app(h.identity(), realm)),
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

fn make_actor_token_no_rbac(
    identity: &dyn IdentityEngine,
    realm: &RealmId,
    scope: &str,
) -> (hearth::core::ClientId, String) {
    const SECRET: &str = "actor-secret-HEA-1726";
    let declared: Vec<String> = scope.split_whitespace().map(String::from).collect();
    let client = identity
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("actor-{}", uuid::Uuid::new_v4()),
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
            realm,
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

#[tokio::test]
async fn actor_with_no_permissions_yields_empty_delegated_permissions() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();

    let subject_token = make_subject_token_with_perms(
        &h,
        &realm,
        &["app.admin", "app.delete", "billing.read"],
        "openid",
    );

    let subject_claims = h
        .identity()
        .validate_token(&realm, &subject_token)
        .expect("validate subject token");
    assert!(
        subject_claims
            .permissions
            .contains(&"app.admin".to_string()),
        "test setup: subject token must have app.admin"
    );

    let (actor_client_id, actor_token) = make_actor_token_no_rbac(h.identity(), &realm, "openid");

    let actor_claims = h
        .identity()
        .validate_token(&realm, &actor_token)
        .expect("validate actor token");
    assert!(
        actor_claims.permissions.is_empty(),
        "test setup: actor token must have no permissions"
    );

    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("openid".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let resp = h
        .identity()
        .listed_exchange(&realm, &request)
        .expect("token exchange must succeed");

    let delegated = h
        .identity()
        .validate_token(&realm, &resp.access_token)
        .expect("validate delegated token");

    assert!(
        delegated.permissions.is_empty(),
        "delegated token MUST have no permissions when actor has no permissions; \
         got: {:?}",
        delegated.permissions
    );

    assert!(
        delegated.act.is_some(),
        "delegated token must carry act claim"
    );

    assert!(
        delegated.roles.is_empty(),
        "delegated token must have empty roles"
    );
    assert!(
        delegated.groups.is_empty(),
        "delegated token must have empty groups"
    );
}

#[tokio::test]
async fn no_actor_token_attenuates_to_client_permissions() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();

    let subject_token = make_subject_token_with_perms(
        &h,
        &realm,
        &["docs.delete", "docs.edit", "docs.view"],
        "openid",
    );

    let (client_id, _) = make_actor_token_no_rbac(h.identity(), &realm, "openid");

    let request = Rfc8693Request {
        client_id: client_id.clone(),
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some("openid".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let resp = h
        .identity()
        .listed_exchange(&realm, &request)
        .expect("token exchange must succeed");

    let delegated = h
        .identity()
        .validate_token(&realm, &resp.access_token)
        .expect("validate delegated token");

    let act = delegated
        .act
        .as_ref()
        .expect("delegated token must carry an act claim");
    assert_eq!(
        act.sub,
        client_id.as_uuid().to_string(),
        "act.sub must name the exchanging client"
    );
    assert_eq!(
        delegated.permissions,
        [] as [String; 0],
        "the exchanging client holds no permissions, so the delegated token carries none"
    );
}
