mod common;

use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::{
    mcp::{intersect_scopes, intersect_three, is_mcp_scope, validate_mcp_scope_string},
    tokens::{decode_claims_unverified, ActClaim},
    AccessTokenAuthorization, ClientCredentialsRequest, ClientTrustLevel, CreateRealmRequest,
    CreateUserRequest, IdentityEngine, IdentityError, RegisterClientRequest, Rfc8693Request,
    SessionContext, TokenIssuanceContext,
};

const FIXTURE_SCOPES: &[&str] = &[
    "mcp:tools:invoke",
    "mcp:tools:list",
    "mcp:resources:read",
    "tool:delete-db:invoke",
];

fn make_realm(harness: &common::TestHarness) -> RealmId {
    let realm_id = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("te-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    harness.declare_scopes(&realm_id, FIXTURE_SCOPES);
    realm_id
}

fn make_user(identity: &dyn IdentityEngine, realm_id: &RealmId) -> UserId {
    identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("te-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "TE User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn make_exchange_client(identity: &dyn IdentityEngine, realm_id: &RealmId) -> ClientId {
    identity
        .register_client(
            realm_id,
            &RegisterClientRequest {
                client_name: format!("exchange-client-{}", uuid::Uuid::new_v4()),
                client_secret: Some("exchange-client-secret!".to_string()),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone()
}

fn make_actor_token(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    scope: Option<&str>,
) -> (ClientId, String) {
    const SECRET: &str = "actor-test-secret!";
    let declared: Vec<String> = scope
        .unwrap_or("")
        .split_whitespace()
        .map(String::from)
        .collect();
    let client = identity
        .register_client(
            realm_id,
            &RegisterClientRequest {
                client_name: format!("actor-client-{}", uuid::Uuid::new_v4()),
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
        .expect("register actor OAuth client");
    let client_id = client.client_id().clone();
    let resp = identity
        .client_credentials_token(
            realm_id,
            &ClientCredentialsRequest {
                client_id: client_id.clone(),
                client_secret: Some(SECRET.to_string()),
                scope: scope.map(str::to_string),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("issue actor access token");
    (client_id, resp.access_token().to_string())
}

fn make_subject_token(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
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
                client_id: None,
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

fn build_mock_jwt(sub: &str, aud: &str, scope: &str, exp: i64, iat: i64, tid: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","typ":"JWT","kid":"test"}"#);
    let payload_json = serde_json::json!({
        "sub": sub,
        "iss": "hearth",
        "aud": aud,
        "exp": exp,
        "iat": iat,
        "sid": "sid-test",
        "tid": tid,
        "token_type": "access",
        "jti": uuid::Uuid::new_v4().to_string(),
        "scope": scope,
        "roles": [],
        "groups": [],
        "permissions": [],
        "required_actions": [],
    });
    let payload = URL_SAFE_NO_PAD.encode(payload_json.to_string());
    let sig = URL_SAFE_NO_PAD.encode("fakesig");
    format!("{header}.{payload}.{sig}")
}

#[test]
fn mcp_scope_valid_three_part() {
    validate_mcp_scope_string("mcp:tools:invoke").expect("mcp:tools:invoke is a valid scope");
    validate_mcp_scope_string("mcp:resources:read").expect("mcp:resources:read is valid");
    validate_mcp_scope_string("mcp:resources:write").expect("mcp:resources:write is valid");
    validate_mcp_scope_string("mcp:prompts:read").expect("mcp:prompts:read is valid");
    validate_mcp_scope_string("custom:ns:action").expect("custom:ns:action is valid");
}

#[test]
fn mcp_scope_rejects_two_parts() {
    let msg = validate_mcp_scope_string("mcp:tools")
        .expect_err("two-part scope mcp:tools should be rejected");
    assert!(
        msg.contains("three components"),
        "error message should mention three-component requirement: {msg}"
    );
}

#[test]
fn mcp_scope_rejects_empty_component() {
    for bad in [":tools:invoke", "mcp::invoke", "mcp:tools:"] {
        let msg = validate_mcp_scope_string(bad).expect_err(&format!(
            "scope with empty component '{bad}' should be rejected"
        ));
        assert!(
            msg.contains("empty"),
            "error for '{bad}' should mention empty component: {msg}"
        );
    }
}

#[test]
fn mcp_scope_rejects_invalid_chars() {
    let msg = validate_mcp_scope_string("mcp:tools:invoke me")
        .expect_err("scope with space should be rejected");
    assert!(
        msg.contains("invalid characters"),
        "error should mention invalid chars: {msg}"
    );
    let msg2 = validate_mcp_scope_string("mcp.tools.invoke")
        .expect_err("dot-separated scope should be rejected");
    assert!(
        msg2.contains("three components"),
        "error should mention three-component requirement: {msg2}"
    );
}

#[test]
fn is_mcp_scope_check() {
    assert!(
        is_mcp_scope("mcp:tools:invoke"),
        "mcp:tools:invoke starts with mcp:"
    );
    assert!(!is_mcp_scope("openid"), "openid is not an MCP scope");
}

#[test]
fn scope_intersection_basic() {
    let a = "openid profile mcp:tools:invoke";
    let b = "mcp:tools:invoke mcp:resources:read";
    assert_eq!(intersect_scopes(a, b), "mcp:tools:invoke");
}

#[test]
fn scope_intersection_empty_on_no_overlap() {
    assert_eq!(intersect_scopes("openid", "mcp:tools:invoke"), "");
}

#[test]
fn three_way_intersection_narrows_to_requested() {
    let result = intersect_three(
        "mcp:tools:invoke mcp:resources:read openid",
        "mcp:tools:invoke mcp:resources:read",
        Some("mcp:tools:invoke"),
    );
    assert_eq!(result, "mcp:tools:invoke");
}

#[test]
fn three_way_intersection_empty_when_no_overlap() {
    let result = intersect_three(
        "openid profile",
        "mcp:tools:invoke",
        Some("mcp:tools:invoke"),
    );
    assert!(result.is_empty(), "expected empty scope intersection");
}

#[test]
fn act_claim_depth_counts_chain() {
    let depth_1 = ActClaim {
        sub: "agent:A".to_string(),
        act: None,
    };
    assert_eq!(depth_1.depth_up_to(3), 1);

    let depth_2 = ActClaim {
        sub: "agent:B".to_string(),
        act: Some(Box::new(ActClaim {
            sub: "agent:A".to_string(),
            act: None,
        })),
    };
    assert_eq!(depth_2.depth_up_to(3), 2);

    let depth_3 = ActClaim {
        sub: "agent:C".to_string(),
        act: Some(Box::new(ActClaim {
            sub: "agent:B".to_string(),
            act: Some(Box::new(ActClaim {
                sub: "agent:A".to_string(),
                act: None,
            })),
        })),
    };
    assert_eq!(depth_3.depth_up_to(3), 3);
}

#[tokio::test]
async fn token_exchange_requires_access_token_type() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let client_id = make_exchange_client(identity, &realm_id);

    let subject_token = build_mock_jwt(
        &user_id.as_uuid().to_string(),
        "hearth",
        "mcp:tools:invoke",
        (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test setup failed")
            .as_secs() as i64)
            + 900,
        0,
        &realm_id.to_string(),
    );

    let request = Rfc8693Request {
        client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: None,
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let err = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect_err("expected error");
    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_request",
                ..
            }
        ),
        "expected invalid_request for wrong subject_token_type, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_rejects_expired_subject_token() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let client_id = make_exchange_client(identity, &realm_id);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test setup failed")
        .as_secs() as i64;
    let subject_token = build_mock_jwt(
        &user_id.as_uuid().to_string(),
        "hearth",
        "mcp:tools:invoke",
        now - 60,
        0,
        &realm_id.to_string(),
    );

    let request = Rfc8693Request {
        client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: None,
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let err = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect_err("expected error");
    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            }
        ),
        "expected invalid_grant for expired/invalid subject_token, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_empty_scope_intersection_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let client_id = make_exchange_client(identity, &realm_id);

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "openid");

    let request = Rfc8693Request {
        client_id,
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
    };

    let err = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect_err("expected error");
    assert!(
        matches!(err, IdentityError::EmptyScopeIntersection),
        "expected EmptyScopeIntersection, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_produces_act_claim() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = make_subject_token(
        identity,
        &realm_id,
        &user_id,
        "mcp:tools:invoke mcp:resources:read",
    );

    let (actor_client_id, actor_token) = make_actor_token(
        identity,
        &realm_id,
        Some("mcp:tools:invoke mcp:resources:read"),
    );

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

    let response = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect("exchange should succeed");

    assert_eq!(
        response.issued_token_type,
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(response.scope, "mcp:tools:invoke");
    assert!(response.expires_in > 0 && response.expires_in <= 900);

    let claims = decode_claims_unverified(&response.access_token).expect("decode token");
    let act = claims.act.expect("expected act claim in issued token");
    assert_eq!(
        act.sub,
        actor_client_id.as_uuid().to_string(),
        "act.sub must equal the actor's client_id"
    );
    assert!(act.act.is_none(), "single-hop: no nested act");
}

#[tokio::test]
async fn token_exchange_actor_token_requires_jwt_actor_token_type() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);

    for actor_token_type in [
        Some("urn:ietf:params:oauth:token-type:access_token".to_string()),
        None,
    ] {
        let user_id = make_user(identity, &realm_id);
        let subject_token = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");
        let (actor_client_id, actor_token) =
            make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));
        let request = Rfc8693Request {
            client_id: actor_client_id,
            subject_token,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: Some(actor_token),
            actor_token_type: actor_token_type.clone(),
            requested_token_type: None,
            scope: Some("mcp:tools:invoke".to_string()),
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        };

        let err = identity
            .rfc8693_token_exchange(&realm_id, &request)
            .expect_err("an actor token without the JWT token type must be refused");
        assert!(
            matches!(
                err,
                IdentityError::TokenExchangeRejected {
                    oauth_error: "invalid_request",
                    ..
                }
            ),
            "expected invalid_request for actor_token_type {actor_token_type:?}, got: {err}"
        );
    }
}

#[tokio::test]
async fn token_exchange_actor_jti_replay_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let (actor_client_id, actor_token) =
        make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));

    let make_request = |subject_token: String| Rfc8693Request {
        client_id: actor_client_id.clone(),
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token.clone()),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let subject_token_1 = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");
    let user_id_2 = make_user(identity, &realm_id);
    let subject_token_2 = make_subject_token(identity, &realm_id, &user_id_2, "mcp:tools:invoke");

    identity
        .rfc8693_token_exchange(&realm_id, &make_request(subject_token_1))
        .expect("first exchange should succeed");

    let err = identity
        .rfc8693_token_exchange(&realm_id, &make_request(subject_token_2))
        .expect_err("replay should be rejected");

    assert!(
        matches!(err, IdentityError::ActorTokenReplayed),
        "expected ActorTokenReplayed, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_delegation_depth_enforced() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let max_depth = 3;

    let mut current_subject = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");

    for i in 0..max_depth {
        let (hop_actor_id, hop_actor_token) =
            make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));
        current_subject = identity
            .rfc8693_token_exchange(
                &realm_id,
                &Rfc8693Request {
                    client_id: hop_actor_id,
                    subject_token: current_subject,
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                    actor_token: Some(hop_actor_token),
                    actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
                    requested_token_type: None,
                    scope: Some("mcp:tools:invoke".to_string()),
                    resource: None,
                    audience: None,
                    dpop_jkt: None,
                    dpop_jti: None,
                },
            )
            .unwrap_or_else(|e| panic!("hop {i} of {max_depth} failed: {e}"))
            .access_token;
    }

    let (final_actor_id, final_actor_token) =
        make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));

    let err = identity
        .rfc8693_token_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: final_actor_id,
                subject_token: current_subject,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: Some(final_actor_token),
                actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect_err("depth at global ceiling + 1 must be rejected");

    assert!(
        matches!(
            err,
            IdentityError::DelegationDepthExceeded {
                max: 3,
                attempted: 4
            }
        ),
        "expected DelegationDepthExceeded {{ max: 3, attempted: 4 }}, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_lifetime_bounded_by_subject() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let client_id = make_exchange_client(identity, &realm_id);

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");
    let subject_claims = decode_claims_unverified(&subject_token).expect("decode subject claims");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test setup failed")
        .as_secs() as i64;
    let subject_remaining = subject_claims.exp - now_secs;

    let request = Rfc8693Request {
        client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: None,
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let response = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect("exchange should succeed");

    assert!(
        response.expires_in > 0,
        "issued token must have a positive TTL"
    );
    assert!(
        response.expires_in <= subject_remaining,
        "issued token TTL {} must be ≤ subject remaining {} s",
        response.expires_in,
        subject_remaining
    );
}

#[tokio::test]
async fn token_exchange_nested_act_chain_two_hops() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let user_token = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");
    let (first_actor_id, first_actor_token) =
        make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));

    let subject_with_first_hop = identity
        .rfc8693_token_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: first_actor_id.clone(),
                subject_token: user_token,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: Some(first_actor_token),
                actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("first hop should succeed")
        .access_token;

    let (second_actor_id, second_actor_token) =
        make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));

    let response = identity
        .rfc8693_token_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id: second_actor_id.clone(),
                subject_token: subject_with_first_hop,
                subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                actor_token: Some(second_actor_token),
                actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
                requested_token_type: None,
                scope: Some("mcp:tools:invoke".to_string()),
                resource: None,
                audience: None,
                dpop_jkt: None,
                dpop_jti: None,
            },
        )
        .expect("two-hop exchange should succeed");

    let claims = decode_claims_unverified(&response.access_token).expect("decode");
    let act = claims.act.expect("act claim present");

    assert_eq!(act.sub, second_actor_id.as_uuid().to_string());
    let inner = act.act.expect("inner act present for 2-hop chain");
    assert_eq!(inner.sub, first_actor_id.as_uuid().to_string());
}

#[test]
fn property_scope_only_narrows() {
    let test_cases = [
        ("mcp:tools:invoke mcp:resources:read", "mcp:tools:invoke"),
        ("mcp:tools:invoke", "mcp:tools:invoke mcp:resources:read"),
        ("openid profile email mcp:tools:invoke", "mcp:tools:invoke"),
        ("mcp:tools:invoke", "openid"),
    ];
    for (subject, requested) in &test_cases {
        let effective = intersect_scopes(subject, requested);
        let subject_set: std::collections::HashSet<&str> = subject.split_whitespace().collect();
        let effective_set: std::collections::HashSet<&str> = effective.split_whitespace().collect();
        for s in &effective_set {
            assert!(
                subject_set.contains(s),
                "scope '{s}' in effective but not in subject '{subject}'"
            );
        }
    }
}

#[tokio::test]
async fn token_exchange_actor_scope_limits_result() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = make_subject_token(
        identity,
        &realm_id,
        &user_id,
        "mcp:tools:invoke mcp:tools:list",
    );

    let (actor_client_id, actor_token) =
        make_actor_token(identity, &realm_id, Some("mcp:tools:list"));

    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: None,
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let response = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect("exchange should succeed — actor and subject share mcp:tools:list");

    assert_eq!(
        response.scope, "mcp:tools:list",
        "result scope must be limited to actor's scope (mcp:tools:list), not subject's full scope"
    );

    let claims = decode_claims_unverified(&response.access_token).expect("decode token");
    let scope_claim = claims.scope.expect("issued token must carry scope claim");
    assert!(
        !scope_claim.contains("mcp:tools:invoke"),
        "issued token must NOT contain mcp:tools:invoke — actor never held that scope"
    );
}

#[tokio::test]
async fn token_exchange_zero_scope_actor_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "tool:delete-db:invoke");

    let (actor_client_id, actor_token) = make_actor_token(identity, &realm_id, Some(""));

    let request = Rfc8693Request {
        client_id: actor_client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("tool:delete-db:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let err = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect_err("zero-scope actor must be rejected");

    assert!(
        matches!(err, IdentityError::EmptyScopeIntersection),
        "expected EmptyScopeIntersection for zero-scope actor, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_rejects_cross_realm_subject_tid() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_a = make_realm(&harness);
    let realm_b = make_realm(&harness);
    let user_id = make_user(identity, &realm_a);
    let client_id = make_exchange_client(identity, &realm_b);

    let subject_token = make_subject_token(identity, &realm_a, &user_id, "mcp:tools:invoke");

    let request = Rfc8693Request {
        client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: None,
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let err = identity
        .rfc8693_token_exchange(&realm_b, &request)
        .expect_err("cross-realm subject token must be rejected");

    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            }
        ),
        "expected invalid_grant for cross-realm subject tid, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_actor_sub_mismatch_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");

    let (client_a, actor_token_a) = make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));
    let (client_b, _) = make_actor_token(identity, &realm_id, Some("mcp:tools:invoke"));
    assert_ne!(client_a, client_b);

    let request = Rfc8693Request {
        client_id: client_b,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: Some(actor_token_a),
        actor_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let err = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect_err("sub mismatch must be rejected");

    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            }
        ),
        "expected TokenExchangeRejected(invalid_grant) for mismatched sub, got: {err}"
    );
}

#[tokio::test]
async fn token_exchange_overrides_iss_and_tid_to_serving_realm() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let client_id = make_exchange_client(identity, &realm_id);

    let subject_token = make_subject_token(identity, &realm_id, &user_id, "mcp:tools:invoke");

    let request = Rfc8693Request {
        client_id,
        subject_token,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: None,
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };

    let response = identity
        .rfc8693_token_exchange(&realm_id, &request)
        .expect("same-realm exchange should succeed");

    let claims = decode_claims_unverified(&response.access_token).expect("decode issued token");

    assert_eq!(
        claims.tid,
        realm_id.to_string(),
        "issued token tid must equal the serving realm, not the subject's original tid"
    );

    assert!(!claims.iss.is_empty(), "issued token iss must be non-empty");
}

#[tokio::test]
async fn token_exchange_rejects_forged_subject_token_bogus_signature() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("test setup failed");
    let identity = harness.identity();
    let realm_id = make_realm(&harness);
    let user_id = make_user(identity, &realm_id);
    let client_id = make_exchange_client(identity, &realm_id);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test setup failed")
        .as_secs() as i64;

    let forged = build_mock_jwt(
        &user_id.as_uuid().to_string(),
        "hearth",
        "mcp:tools:invoke",
        now + 900,
        now,
        &realm_id.to_string(),
    );

    let err = identity
        .rfc8693_token_exchange(
            &realm_id,
            &Rfc8693Request {
                client_id,
                subject_token: forged,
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
        )
        .expect_err("forged subject_token must be rejected");

    assert!(
        matches!(
            err,
            IdentityError::TokenExchangeRejected {
                oauth_error: "invalid_grant",
                ..
            }
        ),
        "expected invalid_grant for forged subject_token, got: {err}"
    );
}
