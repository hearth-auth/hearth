use super::*;

use crate::identity::tokens::{ActClaim, TokenClaims};
use crate::identity::{
    AgentOwner, CreateAgentRequest, CreateOrganizationRequest, OrganizationRole,
    OrganizationStatus, TokenIssuanceContext, UpdateOrganizationRequest,
};
use crate::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};

const TOOL: &str = "tool.mail.invoke";

fn claims_of(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    user: &User,
    oid: Option<String>,
) -> TokenClaims {
    let session = engine
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    let context = TokenIssuanceContext {
        oid,
        ..TokenIssuanceContext::default()
    };
    let pair = engine
        .issue_tokens_with_context(realm, user.id(), session.id(), &context)
        .expect("tokens");
    engine
        .validate_token(realm, pair.access_token())
        .expect("claims")
        .as_ref()
        .clone()
}

#[test]
fn introspection_asks_for_the_owner_of_the_agent_and_not_only_for_the_cut_off() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (user, owner) = (
        create_test_user(&engine, &realm),
        create_test_user(&engine, &realm),
    );
    let agent = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "mailer".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("agent");
    let delegated = || TokenClaims {
        act: Some(ActClaim {
            sub: agent.id().to_string(),
            act: None,
        }),
        ..claims_of(&engine, &realm, &user, None)
    };
    let live = |claims: &TokenClaims| {
        engine
            .introspected_token_is_live(&realm, claims)
            .expect("introspection")
    };
    assert!(live(&delegated()), "setup: a served agent");

    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    engine
        .update_user(&realm, owner.id(), &disable)
        .expect("disable the owner");
    clock.advance(600 * 1_000_000);
    let after_the_cut_off = delegated();

    assert!(
        !engine.token_is_revoked(&realm, &after_the_cut_off),
        "setup: the cut-off does not reach this token"
    );
    assert!(!live(&after_the_cut_off));
}

#[test]
fn an_exchange_takes_tools_from_the_organization_only_while_it_is_active() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let org = engine
        .create_organization(
            &realm,
            &CreateOrganizationRequest {
                name: "Team".to_string(),
                slug: "team".to_string(),
                ..Default::default()
            },
        )
        .expect("organization")
        .id()
        .clone();
    engine
        .add_member(&realm, &org, user.id(), OrganizationRole::Member)
        .expect("member");
    let role = CreateRoleRequest {
        name: "mail".to_string(),
        permissions: vec![Permission::new(TOOL).expect("permission")],
        scope_kind: crate::rbac::RoleScopeKind::Any,
        ..CreateRoleRequest::default()
    };
    let role_id = engine.rbac.create_role(&realm, &role).expect("role").id;
    let assignment = AssignRoleRequest {
        subject: Subject::User(user.id().clone()),
        role_id,
        scope: Scope::Org {
            org_id: org.clone(),
        },
        assigned_by: None,
    };
    engine
        .rbac
        .assign_role(&realm, &assignment)
        .expect("assign");

    let subject = claims_of(&engine, &realm, &user, Some(org.as_uuid().to_string()));
    let tools = || {
        engine
            .delegated_authority(&realm, &subject, &subject)
            .expect("authority")
            .1
    };
    assert_eq!(tools(), [TOOL]);

    let suspend = UpdateOrganizationRequest {
        status: Some(OrganizationStatus::Suspended),
        ..UpdateOrganizationRequest::default()
    };
    engine
        .update_organization(&realm, &org, &suspend)
        .expect("suspend");
    assert!(tools().is_empty(), "{:?}", tools());
}
