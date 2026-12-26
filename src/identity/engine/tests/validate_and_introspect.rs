use super::*;

#[test]
fn refresh_token_subject_must_match_session_user() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let session_user = create_test_user(&engine, &realm_id);
    let forged_subject = create_test_user(&engine, &realm_id);

    let session = engine
        .create_session(&realm_id, session_user.id(), &SessionContext::default())
        .expect("create session");
    let token_pair = engine
        .issue_tokens(&realm_id, session_user.id(), session.id())
        .expect("issue token pair");

    let mut forged_claims = tokens::decode_claims_unverified(token_pair.refresh_token())
        .expect("decode refresh claims");
    forged_claims.sub = forged_subject.id().to_string();
    let signing_key = engine
        .get_or_load_realm_signing_key(&realm_id)
        .expect("load signing key");
    let forged_token = signing_key
        .issue_token(&forged_claims)
        .expect("issue forged token");

    let result = engine.refresh_tokens(&realm_id, &forged_token, None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "subject/session mismatch must be rejected, got: {result:?}"
    );
}

#[test]
fn forged_access_token_with_escalated_permissions_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    engine
        .validate_token(&realm_id, tokens.access_token())
        .expect("real token should validate");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let forged_claims = TokenClaims {
        permissions: vec!["admin".to_string(), "*".to_string()],
        roles: vec!["superadmin".to_string()],
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged");

    let result = engine.validate_token(&realm_id, &forged_token);
    assert!(
        result.is_err(),
        "forged token with escalated permissions must be rejected"
    );
}

#[test]
fn forged_refresh_token_rejected() {
    use crate::identity::oidc::AuthorizationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let client = engine
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "Forged Refresh App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    engine
        .grant_consent(
            &realm_id,
            &crate::identity::ConsentGrant {
                key: crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: crate::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");

    let auth = engine
        .authorize(
            &realm_id,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                state: "csrf-state".to_string(),
                response_type: "code".to_string(),
                scope: "openid".to_string(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                user_id: user.id().clone(),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let response = engine
        .exchange_authorization_code(
            &realm_id,
            &crate::identity::oidc::TokenExchangeRequest {
                code: auth.code().to_string(),
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange");

    engine
        .refresh_tokens(&realm_id, response.refresh_token(), None, None)
        .expect("legitimate refresh should succeed");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(response.refresh_token()).expect("decode");
    let forged_claims = TokenClaims {
        exp: real_claims.exp + 86400,
        token_type: "refresh".to_string(),
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged refresh");

    let result = engine.refresh_tokens(&realm_id, &forged_token, None, None);
    assert!(result.is_err(), "forged refresh token must be rejected");
}

#[test]
fn forged_revoke_token_silently_ignored() {
    use crate::identity::oidc::TokenRevocationRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let forged_claims = TokenClaims {
        token_type: "access".to_string(),
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged revoke");

    engine
        .revoke_token(
            &realm_id,
            &TokenRevocationRequest {
                token: forged_token,
                token_type_hint: Some("access_token".to_string()),
                revoking_client_id: None,
            },
        )
        .expect("forged revoke should silently succeed per RFC 7009");

    let result = engine.validate_token(&realm_id, tokens.access_token());
    assert!(
        result.is_ok(),
        "real session must not be revoked by forged token"
    );
}

#[test]
fn forged_introspection_shows_inactive() {
    use crate::identity::oidc::TokenIntrospectionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let real_response = engine
        .introspect_token(
            &realm_id,
            &TokenIntrospectionRequest {
                token: tokens.access_token().to_string(),
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: None,
            },
        )
        .expect("real introspection");
    assert!(real_response.active, "real token should be active");

    let attacker_key = SigningKey::generate().expect("attacker keygen");
    let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let forged_claims = TokenClaims {
        exp: real_claims.exp + 86400,
        token_type: "access".to_string(),
        permissions: vec!["admin".to_string()],
        ..real_claims
    };
    let forged_token = attacker_key
        .issue_token(&forged_claims)
        .expect("issue forged introspect");

    let response = engine
        .introspect_token(
            &realm_id,
            &TokenIntrospectionRequest {
                token: forged_token,
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: None,
            },
        )
        .expect("forged introspection should not error");

    assert!(
        !response.active,
        "forged token introspection must return inactive"
    );
}

fn resign_for_realm(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    claims: &TokenClaims,
) -> String {
    let key = engine
        .get_or_load_realm_signing_key(realm_id)
        .expect("realm signing key");
    key.issue_token(claims).expect("re-issue token")
}

fn nbf_token_pair(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
    session_id: &SessionId,
    offset_secs: i64,
) -> (String, String) {
    let tokens = engine
        .issue_tokens(realm_id, user_id, session_id)
        .expect("issue tokens");
    let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let now_secs = engine.clock.now().as_micros() / 1_000_000;
    let control = resign_for_realm(engine, realm_id, &base);
    let with_nbf = TokenClaims {
        nbf: Some(now_secs + offset_secs),
        ..base
    };
    (control, resign_for_realm(engine, realm_id, &with_nbf))
}

#[test]
fn validate_token_rejects_a_token_that_is_not_yet_valid() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let (control, not_yet) = nbf_token_pair(&engine, &realm_id, user.id(), session.id(), 3600);

    engine
        .validate_token(&realm_id, &control)
        .expect("a re-signed token with no nbf must still validate");

    assert!(
        matches!(
            engine.validate_token(&realm_id, &not_yet),
            Err(IdentityError::InvalidToken)
        ),
        "a token whose nbf is an hour away must not be accepted yet"
    );
}

#[test]
fn validate_token_accepts_nbf_within_clock_skew() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let (_control, barely_ahead) = nbf_token_pair(
        &engine,
        &realm_id,
        user.id(),
        session.id(),
        CLOCK_SKEW_SECS - 1,
    );

    engine
        .validate_token(&realm_id, &barely_ahead)
        .expect("an nbf inside the clock-skew window must be accepted");
}

fn access_claims_now(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) -> (TokenClaims, i64) {
    let user = create_test_user(engine, realm_id);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(realm_id, user.id(), session.id())
        .expect("issue tokens");
    let claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    (claims, engine.clock.now().as_micros() / 1_000_000)
}

#[test]
fn validate_token_accepts_iat_at_the_clock_skew_edge() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);

    let at_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS,
        ..base.clone()
    };
    engine
        .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &at_edge))
        .expect("an iat at the clock-skew edge must be accepted");

    let past_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS + 1,
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &past_edge)),
            Err(IdentityError::InvalidToken)
        ),
        "an iat past the clock-skew window must be rejected"
    );
}

#[test]
fn validate_token_accepts_iat_equal_to_exp_and_rejects_iat_after_exp() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);

    let equal = TokenClaims {
        iat: now_secs + 10,
        exp: now_secs + 10,
        ..base.clone()
    };
    engine
        .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &equal))
        .expect("a token with iat == exp must be accepted");

    let after = TokenClaims {
        iat: now_secs + 11,
        exp: now_secs + 10,
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &after)),
            Err(IdentityError::InvalidToken)
        ),
        "a token with iat after exp must be rejected"
    );
}

#[test]
fn validate_token_accepts_nbf_at_the_clock_skew_edge() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);

    let at_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS),
        ..base.clone()
    };
    engine
        .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &at_edge))
        .expect("an nbf at the clock-skew edge must be accepted");

    let past_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS + 1),
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &past_edge)),
            Err(IdentityError::InvalidToken)
        ),
        "an nbf past the clock-skew window must be rejected"
    );
}

#[test]
fn validate_token_rejects_a_foreign_issuer() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);

    let configured = TokenClaims {
        iss: engine.config.token.issuer.clone(),
        ..base.clone()
    };
    engine
        .validate_token(
            &realm_id,
            &resign_for_realm(&engine, &realm_id, &configured),
        )
        .expect("the configured token.issuer must be accepted");

    let foreign = TokenClaims {
        iss: "https://foreign.example".to_string(),
        ..base
    };
    assert!(
        matches!(
            engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &foreign)),
            Err(IdentityError::InvalidToken)
        ),
        "a token that names a foreign issuer must be rejected"
    );
}

fn genuine_refresh_token(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) -> String {
    let user = create_test_user(engine, realm_id);
    let session = engine
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    engine
        .issue_tokens(realm_id, user.id(), session.id())
        .expect("issue tokens")
        .refresh_token()
        .to_string()
}

#[test]
fn refresh_tokens_accepts_iat_at_the_clock_skew_edge() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let refresh = genuine_refresh_token(&engine, &realm_id);

    clock.advance(-(CLOCK_SKEW_SECS + 1) * 1_000_000);
    assert!(
        matches!(
            engine.refresh_tokens(&realm_id, &refresh, None, None),
            Err(IdentityError::InvalidToken)
        ),
        "a refresh token with an iat past the clock-skew window must be rejected"
    );

    clock.advance(1_000_000);
    engine
        .refresh_tokens(&realm_id, &refresh, None, None)
        .expect("a refresh token with an iat at the clock-skew edge must be accepted");
}

#[test]
fn refresh_tokens_claim_checks_accept_iat_equal_to_exp_and_reject_iat_after_exp() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let base = tokens::decode_claims_unverified(&genuine_refresh_token(&engine, &realm_id))
        .expect("decode");
    let now_secs = engine.clock.now().as_micros() / 1_000_000;

    let after = TokenClaims {
        iat: now_secs + 11,
        exp: now_secs + 10,
        ..base.clone()
    };
    let after = resign_for_realm(&engine, &realm_id, &after);
    assert!(
        matches!(
            engine.refresh_tokens(&realm_id, &after, None, None),
            Err(IdentityError::InvalidToken)
        ),
        "a refresh token with iat after exp must fail the claim checks"
    );

    let equal = TokenClaims {
        iat: now_secs + 10,
        exp: now_secs + 10,
        ..base
    };
    let equal = resign_for_realm(&engine, &realm_id, &equal);
    assert!(
        matches!(
            engine.refresh_tokens(&realm_id, &equal, None, None),
            Err(IdentityError::TokenRevoked)
        ),
        "a refresh token with iat == exp must pass the claim checks and reach the \
         grant-family check"
    );
}

fn introspect_resigned(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    claims: &TokenClaims,
    client: Option<&ClientId>,
) -> bool {
    use crate::identity::oidc::TokenIntrospectionRequest;

    engine
        .introspect_token(
            realm_id,
            &TokenIntrospectionRequest {
                token: resign_for_realm(engine, realm_id, claims),
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: client.cloned(),
            },
        )
        .expect("introspection")
        .active
}

#[test]
fn introspection_applies_the_time_claim_edges() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, now_secs) = access_claims_now(&engine, &realm_id);
    let active = |claims: &TokenClaims| introspect_resigned(&engine, &realm_id, claims, None);

    let iat_at_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS,
        ..base.clone()
    };
    assert!(
        active(&iat_at_edge),
        "an iat at the clock-skew edge must be active"
    );
    let iat_past_edge = TokenClaims {
        iat: now_secs + CLOCK_SKEW_SECS + 1,
        ..base.clone()
    };
    assert!(
        !active(&iat_past_edge),
        "an iat past the clock-skew window must be inactive"
    );

    let iat_equal_exp = TokenClaims {
        iat: now_secs + 10,
        exp: now_secs + 10,
        ..base.clone()
    };
    assert!(
        active(&iat_equal_exp),
        "a token with iat == exp must be active"
    );
    let iat_after_exp = TokenClaims {
        iat: now_secs + 11,
        exp: now_secs + 10,
        ..base.clone()
    };
    assert!(
        !active(&iat_after_exp),
        "a token with iat after exp must be inactive"
    );

    let nbf_at_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS),
        ..base.clone()
    };
    assert!(
        active(&nbf_at_edge),
        "an nbf at the clock-skew edge must be active"
    );
    let nbf_past_edge = TokenClaims {
        nbf: Some(now_secs + CLOCK_SKEW_SECS + 1),
        ..base
    };
    assert!(
        !active(&nbf_past_edge),
        "an nbf past the clock-skew window must be inactive"
    );
}

#[test]
fn introspection_by_a_client_follows_the_token_azp() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);
    let caller = ClientId::generate();
    let other = ClientId::generate();
    assert!(
        !base
            .aud
            .contains(tokens::issued_client_id(&caller).as_str()),
        "the caller must not be in aud, or the azp rule is not what decides"
    );

    let own = TokenClaims {
        azp: Some(tokens::issued_client_id(&caller)),
        ..base.clone()
    };
    assert!(
        introspect_resigned(&engine, &realm_id, &own, Some(&caller)),
        "the client that azp names must see the token active"
    );

    let foreign = TokenClaims {
        azp: Some(tokens::issued_client_id(&other)),
        ..base
    };
    assert!(
        !introspect_resigned(&engine, &realm_id, &foreign, Some(&caller)),
        "a client that neither azp nor aud names must see the token inactive"
    );
}

#[test]
fn decide_answers_only_for_a_resource_the_token_audience_names() {
    use crate::identity::oidc::DecidePermissionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let role = engine
        .rbac
        .create_role(
            &realm_id,
            &crate::rbac::CreateRoleRequest {
                name: "resource-decide-role".to_string(),
                description: None,
                permissions: vec![
                    crate::rbac::Permission::new("docs.read").expect("valid permission")
                ],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.id().clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let token = resign_for_realm(
        &engine,
        &realm_id,
        &TokenClaims {
            aud: tokens::Audience::Multi(vec![
                engine.config.token.audience.clone(),
                "https://api.example".to_string(),
            ]),
            ..base
        },
    );

    let decide = |resource: &str| {
        engine
            .decide_token_permission(
                &realm_id,
                &DecidePermissionRequest {
                    token: token.clone(),
                    permission: "docs.read".to_string(),
                    organization_id: None,
                    resource: Some(resource.to_string()),
                },
            )
            .expect("decide")
            .allowed
    };
    assert!(
        decide("https://api.example"),
        "the resource the token's aud names must be answered"
    );
    assert!(
        !decide("https://other.example"),
        "a resource the token's aud does not name must be refused"
    );
}

#[test]
fn introspection_reports_the_client_of_a_sessionless_client_token() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);
    let client = engine
        .register_client(
            &realm_id,
            &crate::identity::oidc::RegisterClientRequest {
                client_name: "app".to_string(),
                redirect_uris: vec!["https://app.example/cb".to_string()],
                ..Default::default()
            },
        )
        .expect("register the client")
        .client_id()
        .clone();
    let mut custom = base.custom.clone();
    custom.remove(tokens::CLIENT_ID_CLAIM);
    let claims = TokenClaims {
        sub: format!("client_{}", tokens::issued_client_id(&client)),
        sid: "none".to_string(),
        custom,
        ..base
    };

    let response = engine
        .introspect_token(
            &realm_id,
            &crate::identity::oidc::TokenIntrospectionRequest {
                token: resign_for_realm(&engine, &realm_id, &claims),
                token_type_hint: Some("access_token".to_string()),
                introspecting_client_id: None,
            },
        )
        .expect("introspection");
    assert!(response.active, "setup: the client token must be active");
    assert_eq!(response.client_id, Some(tokens::issued_client_id(&client)));
}

#[test]
fn an_organization_context_token_is_refused_once_the_organization_is_suspended() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let org = engine
        .create_organization(
            &realm_id,
            &CreateOrganizationRequest {
                name: "Suspend Me".to_string(),
                slug: "suspend-me".to_string(),
                ..CreateOrganizationRequest::default()
            },
        )
        .expect("create organization");
    engine
        .add_member(&realm_id, org.id(), user.id(), OrganizationRole::Member)
        .expect("add member");
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let in_org = TokenIssuanceContext {
        oid: Some(org.id().to_string()),
        ..TokenIssuanceContext::default()
    };
    engine
        .issue_tokens_with_context(&realm_id, user.id(), session.id(), &in_org)
        .expect("setup: an active organization issues");

    engine
        .update_organization(
            &realm_id,
            org.id(),
            &UpdateOrganizationRequest {
                status: Some(crate::identity::OrganizationStatus::Suspended),
                ..UpdateOrganizationRequest::default()
            },
        )
        .expect("suspend organization");
    assert!(
        matches!(
            engine.issue_tokens_with_context(&realm_id, user.id(), session.id(), &in_org),
            Err(IdentityError::OrganizationSuspended)
        ),
        "a suspended organization must not be the context of a token"
    );
}

#[test]
fn only_the_owning_client_introspects_its_sessionless_token() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let owner = register_test_client(&engine, &realm_id);
    let other = register_test_client(&engine, &realm_id);
    let (base, _now_secs) = access_claims_now(&engine, &realm_id);
    let mut custom = base.custom.clone();
    custom.remove(tokens::CLIENT_ID_CLAIM);
    let claims = TokenClaims {
        sub: format!("client_{}", tokens::issued_client_id(owner.client_id())),
        sid: "none".to_string(),
        azp: None,
        custom,
        ..base
    };
    for client in [owner.client_id(), other.client_id()] {
        assert!(
            !claims
                .aud
                .contains(tokens::issued_client_id(client).as_str()),
            "setup: the token's aud must not name a client"
        );
    }
    let token = resign_for_realm(&engine, &realm_id, &claims);
    let introspect = |client: &OAuthClient| {
        engine
            .introspect_token(
                &realm_id,
                &crate::identity::oidc::TokenIntrospectionRequest {
                    token: token.clone(),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: Some(client.client_id().clone()),
                },
            )
            .expect("introspection")
            .active
    };

    assert!(
        introspect(&owner),
        "the owning client must see its own token as active"
    );
    assert!(
        !introspect(&other),
        "a different client must see the token as inactive"
    );
}

#[test]
fn introspection_reports_a_not_yet_valid_token_inactive() {
    use crate::identity::oidc::TokenIntrospectionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let (control, not_yet) = nbf_token_pair(&engine, &realm_id, user.id(), session.id(), 3600);

    let introspect = |token: &str| {
        engine
            .introspect_token(
                &realm_id,
                &TokenIntrospectionRequest {
                    token: token.to_string(),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: None,
                },
            )
            .expect("introspection")
            .active
    };

    assert!(
        introspect(&control),
        "control token must introspect active, or the assertion below is vacuous"
    );
    assert!(
        !introspect(&not_yet),
        "a token whose nbf has not arrived must introspect inactive"
    );
}

#[test]
fn decide_refuses_a_not_yet_valid_token() {
    use crate::identity::oidc::DecidePermissionRequest;

    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    let role = engine
        .rbac
        .create_role(
            &realm_id,
            &crate::rbac::CreateRoleRequest {
                name: "nbf-decide-role".to_string(),
                description: None,
                permissions: vec![
                    crate::rbac::Permission::new("docs.read").expect("valid permission")
                ],
                parent_roles: vec![],
                ..Default::default()
            },
        )
        .expect("create role");
    engine
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(user.id().clone()),
                role_id: role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
    let now_secs = engine.clock.now().as_micros() / 1_000_000;
    let permitted = base;
    let control = resign_for_realm(&engine, &realm_id, &permitted);
    let not_yet = resign_for_realm(
        &engine,
        &realm_id,
        &TokenClaims {
            nbf: Some(now_secs + 3600),
            ..permitted
        },
    );

    let decide = |token: &str| {
        engine
            .decide_token_permission(
                &realm_id,
                &DecidePermissionRequest {
                    token: token.to_string(),
                    permission: "docs.read".to_string(),
                    organization_id: None,
                    resource: None,
                },
            )
            .expect("decide")
            .allowed
    };

    assert!(
        decide(&control),
        "control token must be allowed, or the assertion below is vacuous"
    );
    assert!(
        !decide(&not_yet),
        "a token whose nbf has not arrived must not authorize"
    );
}

#[test]
fn a_token_for_a_removed_resource_stays_dead_when_the_resource_returns() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let register = |address: &str| {
        engine
            .register_protected_resource(
                &realm,
                &crate::identity::RegisterProtectedResourceRequest {
                    resource_uri: address.to_string(),
                    display_name: "API".to_string(),
                    scopes: vec![],
                    required_claims: vec![],
                    introspection_client_id: None,
                },
            )
            .expect("resource")
            .id
    };
    let token = |address: &str| {
        let ctx = TokenIssuanceContext {
            resource: Some(crate::core::Uri::try_from(address.to_string()).expect("uri")),
            ..TokenIssuanceContext::default()
        };
        engine
            .issue_tokens_with_context(&realm, user.id(), session.id(), &ctx)
            .expect("tokens")
            .access_token()
            .to_string()
    };
    let works = |token: &str| match engine.validate_resource_token(&realm, token) {
        Ok(_) => true,
        Err(IdentityError::InvalidToken) => false,
        Err(other) => panic!("{other:?}"),
    };
    let (api, other) = ("https://api.example.com", "https://files.example.com");
    let resource = register(api);
    register(other);
    let (old, of_other) = (token(api), token(other));
    assert!(works(&old) && works(&of_other), "before the removal");

    engine
        .delete_protected_resource(&realm, &resource)
        .expect("remove");
    register(api);
    clock.advance(1_000_000);
    assert!(!works(&old), "the token of before the removal");
    assert!(works(&of_other), "the token of the other resource");
    assert!(works(&token(api)), "a token of after the return");
}
