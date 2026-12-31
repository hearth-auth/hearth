use super::*;

#[test]
fn deleting_a_client_scrubs_its_extended_key_consent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    engine
        .grant_consent(
            &realm,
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
        .expect("grant consent");
    assert!(
        engine
            .get_consent(
                &realm,
                &crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None
                }
            )
            .expect("get consent")
            .is_some(),
        "consent must exist before deletion"
    );

    engine
        .delete_client(&realm, client.client_id())
        .expect("delete client");

    assert!(
        engine
            .get_consent(
                &realm,
                &crate::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.client_id().clone(),
                    org_id: None,
                    resource: None
                }
            )
            .expect("get consent after delete")
            .is_none(),
        "consent must be scrubbed when the client is deleted"
    );

    let residual = engine
        .storage
        .scan(
            &realm,
            keys::oauth_consent_scan_prefix().as_slice(),
            keys::prefix_end(&keys::oauth_consent_scan_prefix()).as_slice(),
        )
        .expect("scan consents");
    let client_uuid = client.client_id().as_uuid().to_string();
    for entry in &residual {
        let k = String::from_utf8_lossy(&entry.key);
        assert!(
            !k.contains(&client_uuid),
            "residual consent key references the deleted client: {k}"
        );
    }
}

#[test]
fn generate_authorization_code_with_correct_params() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "random-state-value".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize should succeed");

    assert!(!response.code().is_empty(), "code must not be empty");
    assert_eq!(response.state(), "random-state-value");
}

#[test]
fn exchange_authorization_code_returns_tokens() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state1".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let token_response = engine
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    assert_ne!(token_response.access_token(), "");
    assert_ne!(token_response.id_token(), "");
    assert_ne!(token_response.refresh_token(), "");
    assert_eq!(token_response.token_type(), "Bearer");
    assert!(token_response.expires_in() > 0);

    let claims = engine
        .validate_token(&realm, token_response.access_token())
        .expect("validate access token");
    assert_eq!(claims.sub, user.id().to_string());

    let id_claims =
        tokens::decode_claims_unverified(token_response.id_token()).expect("decode id token");
    assert_eq!(id_claims.sub, user.id().to_string());
    assert_eq!(id_claims.token_type, "id_token");
}

#[test]
fn authorization_code_single_use() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state2".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let result1 = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(result1.is_ok(), "first exchange should succeed");

    let result2 = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(result2, Err(IdentityError::InvalidAuthorizationCode)),
        "second exchange must fail, got: {result2:?}"
    );
}

#[test]
fn a_reused_code_ends_the_grant_of_the_first_exchange() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state-reuse".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize")
        .code()
        .to_string();
    let exchange = TokenExchangeRequest {
        client_id: client.client_id().clone(),
        code,
        redirect_uri: "https://app.example.com/callback".to_string(),
        code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    };
    let first = engine
        .exchange_authorization_code(&realm, &exchange)
        .expect("first exchange");
    engine
        .validate_token(&realm, first.access_token())
        .expect("the first access token validates before the reuse");

    let second = engine.exchange_authorization_code(&realm, &exchange);
    assert!(
        matches!(second, Err(IdentityError::InvalidAuthorizationCode)),
        "second exchange must fail, got: {second:?}"
    );
    assert!(
        engine.validate_token(&realm, first.access_token()).is_err(),
        "the reuse must end the grant of the first exchange"
    );
}

#[test]
fn a_public_client_cannot_register_without_pkce() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let result = engine.register_client(
        &realm,
        &RegisterClientRequest {
            client_name: "Public App".to_string(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            client_secret: None,
            grant_types: vec!["authorization_code".to_string()],
            require_pkce: false,
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidInput { .. })),
        "a public client with require_pkce: false must be refused, got: {result:?}"
    );
}

#[test]
fn authorization_code_expiration() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state3".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    clock.advance(601 * 1_000_000);

    let result = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
        "expired code must be rejected, got: {result:?}"
    );
}

#[test]
fn discovery_document_correct_metadata() {
    let (_dir, engine, _clock) = setup_engine();

    let doc = engine.oidc_discovery();

    assert_eq!(doc.issuer, "https://hearth.local");
    assert_eq!(doc.authorization_endpoint, "https://hearth.local/authorize");
    assert_eq!(doc.token_endpoint, "https://hearth.local/token");
    assert_eq!(doc.jwks_uri, "https://hearth.local/.well-known/jwks.json");
    assert!(doc.response_types_supported.contains(&"code".to_string()));
    assert!(doc.subject_types_supported.contains(&"public".to_string()));
    assert!(doc
        .id_token_signing_alg_values_supported
        .contains(&"EdDSA".to_string()));
    assert!(doc.scopes_supported.contains(&"openid".to_string()));
    assert!(doc
        .code_challenge_methods_supported
        .contains(&"S256".to_string()));
    assert_eq!(
        doc.prompt_values_supported,
        ["none", "login", "consent", "select_account"]
    );
}

#[test]
fn adversarial_authorization_code_reuse_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let auth_response = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "adv-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    engine
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("first exchange");

    let reuse = engine.exchange_authorization_code(
        &realm,
        &TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: auth_response.code().to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        },
    );
    assert!(
        matches!(reuse, Err(IdentityError::InvalidAuthorizationCode)),
        "code reuse must be rejected, got: {reuse:?}"
    );
}

#[test]
fn code_exchange_that_sees_a_reuse_mark_ends_its_own_grant() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = mint_test_code(&engine, &realm, &client, &user);
    let code_hash = EmbeddedIdentityEngine::sha256_hex(code.as_bytes());
    engine
        .storage
        .put(
            &realm,
            &keys::encode_consumed_code_reuse(&code_hash),
            &[0u8; 8],
        )
        .expect("reuse mark");

    let result = engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
    assert!(
        matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
        "an exchange that sees a reuse mark must refuse, got: {:?}",
        result.as_ref().map(|_| "tokens issued")
    );
    let sessions = engine
        .list_sessions_by_user(&realm, user.id(), &crate::core::PageRequest::new(0, 100))
        .expect("sessions");
    assert!(
        sessions.items.iter().all(Session::is_revoked),
        "the session the exchange opened must be revoked"
    );
}

#[test]
fn code_redemption_that_loses_the_claim_writes_a_reuse_mark() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = mint_test_code(&engine, &realm, &client, &user);
    let code_hash = EmbeddedIdentityEngine::sha256_hex(code.as_bytes());
    assert!(engine
        .claim_single_use(
            &realm,
            &keys::encode_consumed_code(&code_hash),
            engine.clock.now(),
        )
        .expect("claim"));

    let result = engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
    assert!(
        matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
        "a redemption that loses the claim must refuse, got: {:?}",
        result.as_ref().map(|_| "tokens issued")
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_consumed_code_reuse(&code_hash))
            .expect("get")
            .is_some(),
        "the losing redemption must leave a reuse mark"
    );
}

#[test]
fn adversarial_open_redirect_non_registered_uri_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://evil.example.com/steal-tokens".to_string(),
            scope: "openid".to_string(),
            state: "state-val".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidRedirectUri)),
        "unregistered redirect URI must be rejected, got: {result:?}"
    );
}

#[test]
fn a_request_without_any_csrf_protection_is_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: String::new(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidGrant { .. })),
        "a request with no state, nonce or PKCE must be refused, got: {result:?}"
    );
}

#[test]
fn a_code_ends_when_its_app_gives_up_the_address_it_was_sent_to() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    let code = mint_test_code(&engine, &realm, &client, &user);
    engine
        .update_client(
            &realm,
            client.client_id(),
            &crate::identity::UpdateClientRequest {
                redirect_uris: Some(vec!["https://new.example.com/callback".to_string()]),
                ..crate::identity::UpdateClientRequest::default()
            },
        )
        .expect("move the app");
    let exchanged = engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
    assert!(
        matches!(exchanged, Err(IdentityError::InvalidAuthorizationCode)),
        "{exchanged:?}"
    );
}
