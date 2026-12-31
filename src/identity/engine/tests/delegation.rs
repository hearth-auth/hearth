use super::*;

#[test]
fn revoking_a_delegation_revokes_the_delegations_exchanged_from_it() {
    use crate::identity::{Rfc8693Request, TokenIssuanceContext};

    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let client_id = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "delegation-chain-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("delegation-chain-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let subject_token = engine
        .issue_tokens_with_context(
            &realm_id,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                client_id: Some(client_id.clone()),
                granted_scopes: BTreeSet::from(["openid".to_string()]),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string();
    let exchange = |subject_token: String| {
        engine
            .rfc8693_token_exchange(
                &realm_id,
                &Rfc8693Request {
                    client_id: client_id.clone(),
                    subject_token,
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                    actor_token: None,
                    actor_token_type: None,
                    requested_token_type: None,
                    scope: Some("openid".to_string()),
                    resource: None,
                    audience: None,
                    dpop_jti: None,
                    dpop_jkt: None,
                },
            )
            .expect("token exchange")
            .access_token
    };
    let first = exchange(subject_token);
    clock.advance(1_000_000);
    let second = exchange(first.clone());

    let user_sub = user.id().to_string();
    let mut grants = engine
        .list_delegation_grants(&realm_id, &user_sub)
        .expect("list delegation grants");
    assert_eq!(
        grants.len(),
        2,
        "setup: two delegations, one from the other"
    );
    grants.sort_by_key(|g| g.created_at.as_micros());
    engine
        .validate_token(&realm_id, &second)
        .expect("setup: the onward token is valid");

    engine
        .revoke_delegation_grant(&realm_id, &grants[0].delegation_id, &user_sub)
        .expect("revoke the first delegation");
    assert!(
        engine
            .list_delegation_grants(&realm_id, &user_sub)
            .expect("list delegation grants")
            .is_empty(),
        "the onward delegation must be revoked with the first"
    );
    assert!(
        engine.validate_token(&realm_id, &second).is_err(),
        "the onward token must be revoked with the first delegation"
    );
    let claims = tokens::decode_claims_unverified(&first).expect("decode");
    let row = keys::encode_revoked_jti(claims.jti.as_deref().expect("jti"));
    assert_eq!(
        engine.storage.get(&realm_id, &row).expect("read"),
        Some(claims.exp.to_le_bytes().to_vec()),
        "the revocation is kept until the token ends"
    );
}

#[test]
fn chain_depth_ceiling_honors_strict_prior_delegator() {
    use crate::identity::tokens::ActClaim;
    use crate::identity::{AgentOwner, CreateAgentRequest};

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let owner = create_test_user(&engine, &realm);
    let agent_a = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "strict-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 2,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent A");

    let agent_a_sub = format!("{}", agent_a.id());
    let existing_act = ActClaim {
        sub: agent_a_sub,
        act: None,
    };

    let ceiling = engine
        .chain_depth_ceiling(&realm, Some(&existing_act), 10)
        .expect("chain ceiling");
    assert_eq!(
        ceiling, 2,
        "strict prior delegator (max=2) must cap the ceiling even when new actor allows 10"
    );
}

#[test]
fn chain_depth_ceiling_new_actor_is_the_binding_constraint() {
    use crate::identity::tokens::ActClaim;
    use crate::identity::{AgentOwner, CreateAgentRequest};

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let owner = create_test_user(&engine, &realm);
    let agent_a = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "loose-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent A");

    let agent_a_sub = format!("{}", agent_a.id());
    let existing_act = ActClaim {
        sub: agent_a_sub,
        act: None,
    };

    let ceiling = engine
        .chain_depth_ceiling(&realm, Some(&existing_act), 2)
        .expect("chain ceiling");
    assert_eq!(
        ceiling, 2,
        "new actor ceiling (2) must win when it is stricter than the chain agent (3)"
    );
}

#[test]
fn chain_depth_ceiling_no_existing_act_returns_actor_ceiling() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let ceiling = engine
        .chain_depth_ceiling(&realm, None, 5)
        .expect("chain ceiling");
    assert_eq!(
        ceiling, 5,
        "no prior act chain: ceiling must equal actor's own max_delegation_depth"
    );
}

#[test]
fn agent_sub_is_not_active_distinguishes_every_status_and_nonagent() {
    use crate::identity::{AgentOwner, CreateAgentRequest};

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let owner = create_test_user(&engine, &realm);
    let make = |name: &str| {
        engine
            .create_agent(
                &realm,
                &CreateAgentRequest {
                    display_name: name.to_string(),
                    description: None,
                    owner: AgentOwner::User(owner.id().clone()),
                    capabilities: vec![],
                    max_delegation_depth: 3,
                    endpoint_url: None,
                },
                None,
            )
            .expect("create agent")
    };

    let agent = make("revocable-agent");
    let agent_sub = crate::core::TokenSubject::Agent(agent.id().clone()).to_string();

    assert!(
        !engine
            .agent_sub_is_not_active(&realm, &agent_sub)
            .expect("status lookup"),
        "active agent must not be flagged"
    );
    assert!(
        !engine
            .agent_sub_is_not_active(&realm, &uuid::Uuid::new_v4().to_string())
            .expect("status lookup"),
        "a bare-UUID non-agent subject must never be flagged"
    );

    let suspended = make("suspended-agent");
    let suspended_sub = crate::core::TokenSubject::Agent(suspended.id().clone()).to_string();
    engine
        .suspend_agent(&realm, suspended.id(), None)
        .expect("suspend agent");
    assert!(
        engine
            .agent_sub_is_not_active(&realm, &suspended_sub)
            .expect("status lookup"),
        "suspended agent must be flagged"
    );
    engine
        .reactivate_agent(&realm, suspended.id(), None)
        .expect("reactivate agent");
    assert!(
        !engine
            .agent_sub_is_not_active(&realm, &suspended_sub)
            .expect("status lookup"),
        "reactivation must restore delegation"
    );

    let deleted = make("deleted-agent");
    let deleted_sub = crate::core::TokenSubject::Agent(deleted.id().clone()).to_string();
    engine
        .delete_agent(&realm, deleted.id(), None)
        .expect("delete agent");
    assert!(
        engine
            .agent_sub_is_not_active(&realm, &deleted_sub)
            .expect("status lookup"),
        "a deleted agent's agt_-shaped subject must be flagged"
    );

    engine
        .revoke_agent(&realm, agent.id(), None)
        .expect("revoke agent");
    assert!(
        engine
            .agent_sub_is_not_active(&realm, &agent_sub)
            .expect("status lookup"),
        "revoked agent must be flagged"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn token_exchange_rejects_revoked_agent_in_act_chain() {
    use crate::identity::tokens::{decode_claims_unverified, ActClaim};
    use crate::identity::{
        AgentOwner, CreateAgentRequest, Rfc8693Request, SessionContext, TokenIssuanceContext,
    };
    use std::collections::BTreeSet;

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let owner = create_test_user(&engine, &realm);
    let agent_a = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "chain-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent A");
    let agent_a_sub = format!("{}", agent_a.id());

    declare_test_scopes(&engine, &realm, &["mcp:tools:invoke"]);
    let subject = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, subject.id(), &SessionContext::default())
        .expect("create subject session");
    let mut granted = BTreeSet::new();
    granted.insert("mcp:tools:invoke".to_string());
    let base = engine
        .issue_tokens_with_context(
            &realm,
            subject.id(),
            session.id(),
            &TokenIssuanceContext {
                amr: Vec::new(),
                client_id: None,
                granted_scopes: granted,
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token");
    let mut claims = decode_claims_unverified(base.access_token()).expect("decode subject claims");
    claims.act = Some(ActClaim {
        sub: agent_a_sub.clone(),
        act: None,
    });
    let subject_token = engine
        .issuing_key(&realm)
        .expect("signing key")
        .issue_token(&claims)
        .expect("re-sign subject token with act chain");

    let client_id = engine
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "act-chain-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("act-chain-exchanger-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let make_req = || Rfc8693Request {
        client_id: client_id.clone(),
        subject_token: subject_token.clone(),
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    engine
        .update_agent_login(
            &realm,
            agent_a.id(),
            &crate::identity::UpdateAgentLoginRequest {
                token_exchange_clients: Some(vec![client_id.clone()]),
                ..Default::default()
            },
            None,
        )
        .expect("the agent lets the client exchange");
    let before = engine.rfc8693_token_exchange(&realm, &make_req());
    assert!(
        before.is_ok(),
        "exchange with an active agent in the act chain should succeed, got: {before:?}"
    );

    engine
        .revoke_agent(&realm, agent_a.id(), None)
        .expect("revoke agent A");
    let after = engine.rfc8693_token_exchange(&realm, &make_req());
    assert!(
        matches!(
            after,
            Err(IdentityError::TokenExchangeRejected { ref reason, .. })
                if reason == "invalid or expired subject_token"
        ),
        "a revoked agent in the act chain must reject the exchange, got: {after:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn decide_denies_a_delegated_token_after_its_delegation_is_revoked() {
    use crate::identity::oidc::DecidePermissionRequest;
    use crate::identity::tokens::decode_claims_unverified;
    use crate::identity::{Rfc8693Request, SessionContext, TokenIssuanceContext};
    use crate::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
    use std::collections::BTreeSet;

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let role = engine
        .rbac
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "tools.user".to_string(),
                description: None,
                permissions: vec![Permission::new("tool.search.invoke").expect("perm")],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    engine
        .rbac
        .reconcile_scopes(
            &realm,
            &[crate::rbac::ScopeSpec {
                name: "mcp:tools:invoke".to_string(),
                permissions: Some(vec!["tool.search.invoke".to_string()]),
            }],
        )
        .expect("bundle tools.invoke under the MCP scope");

    let client_id = engine
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "decide-revocation-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("decide-revocation-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                trust_level: crate::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let subject_token = engine
        .issue_tokens_with_context(
            &realm,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                amr: Vec::new(),
                client_id: Some(client_id.clone()),
                granted_scopes: BTreeSet::from(["mcp:tools:invoke".to_string()]),
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("issue subject token")
        .access_token()
        .to_string();
    let delegated = engine
        .rfc8693_token_exchange(
            &realm,
            &Rfc8693Request {
                client_id: client_id.clone(),
                subject_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: None,
                actor_token_type: None,
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("token exchange")
        .access_token;

    let mut without_id = decode_claims_unverified(&delegated).expect("decode");
    without_id.jti = None;
    let without_id = engine
        .issuing_key(&realm)
        .expect("signing key")
        .issue_token(&without_id)
        .expect("sign");
    let refused = engine.rfc8693_token_exchange(
        &realm,
        &Rfc8693Request {
            client_id,
            subject_token: without_id,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: None,
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        },
    );
    assert!(
        matches!(
            refused,
            Err(IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            })
        ),
        "a token that cannot be revoked by its id: {refused:?}"
    );

    let mut claims = decode_claims_unverified(&delegated).expect("decode delegated claims");
    assert!(claims.act.is_some(), "the exchanged token is delegated");
    claims.permissions = vec!["tool.search.invoke".to_string()];
    let with_permission = engine
        .issuing_key(&realm)
        .expect("signing key")
        .issue_token(&claims)
        .expect("re-sign delegated token");
    let decide = |token: &str| {
        engine
            .decide_token_permission(
                &realm,
                &DecidePermissionRequest {
                    token: token.to_string(),
                    permission: "tool.search.invoke".to_string(),
                    organization_id: None,
                    resource: None,
                },
            )
            .expect("decide")
            .allowed
    };
    assert!(
        decide(&with_permission),
        "control: the delegated permission is allowed before revocation"
    );

    let user_sub = user.id().to_string();
    let grants = engine
        .list_delegation_grants(&realm, &user_sub)
        .expect("list delegation grants");
    assert_eq!(grants.len(), 1, "the exchange recorded one delegation");
    engine
        .revoke_delegation_grant(&realm, &grants[0].delegation_id, &user_sub)
        .expect("revoke delegation");

    assert!(
        engine
            .get_session(&realm, session.id())
            .expect("get session")
            .is_some(),
        "the subject's session outlives the delegation"
    );
    assert!(
        !decide(&with_permission),
        "decide must deny a token whose delegation was revoked"
    );
}
