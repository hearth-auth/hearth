use super::*;

fn setup_engine_with_nonce_enforcement(
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        oidc: OidcConfig::default(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, clock)
}

#[test]
fn nonce_reuse_in_authorization_request_rejected() {
    let (_dir, engine, _clock) = setup_engine_with_nonce_enforcement();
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
            state: "state-1".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("unique-nonce-abc".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(result.is_ok(), "first use of nonce should succeed");

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state-2".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("unique-nonce-abc".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::InvalidGrant { .. })),
        "reused nonce must be rejected, got: {result:?}"
    );

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state-3".to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("different-nonce-xyz".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        },
    );
    assert!(result.is_ok(), "different nonce should succeed");
}

#[test]
fn nonce_reusable_after_ttl_expiry() {
    let (_dir, engine, clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let make_request = |nonce: &str, state: &str| AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client.client_id().clone(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        scope: "openid".to_string(),
        state: state.to_string(),
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        nonce: Some(nonce.to_string()),
        resource: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: None,
    };

    assert!(
        engine
            .authorize(&realm, &make_request("expiry-nonce", "state-1"))
            .is_ok(),
        "first use must succeed"
    );

    assert!(
        matches!(
            engine.authorize(&realm, &make_request("expiry-nonce", "state-2")),
            Err(IdentityError::InvalidGrant { .. })
        ),
        "same nonce reused before TTL must be rejected"
    );

    let ttl_micros = engine.config.oidc.authorization_code_ttl_secs * 1_000_000;
    clock.advance(ttl_micros);

    assert!(
        engine
            .authorize(&realm, &make_request("expiry-nonce", "state-3"))
            .is_ok(),
        "nonce must be accepted after TTL expiry"
    );
}

#[test]
fn nonce_replay_set_is_scoped_per_client() {
    let (_dir, engine, _clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client_a = register_test_client(&engine, &realm);
    let client_b = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let make_request = |client: &crate::core::ClientId, state: &str| AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client.clone(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        scope: "openid".to_string(),
        state: state.to_string(),
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        nonce: Some("shared-nonce".to_string()),
        resource: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: None,
    };

    assert!(
        engine
            .authorize(&realm, &make_request(client_a.client_id(), "state-a"))
            .is_ok(),
        "client A first use of the nonce must succeed"
    );

    assert!(
        engine
            .authorize(&realm, &make_request(client_b.client_id(), "state-b"))
            .is_ok(),
        "identical nonce from a different client must not be treated as replay"
    );

    assert!(
        matches!(
            engine.authorize(&realm, &make_request(client_a.client_id(), "state-a2")),
            Err(IdentityError::InvalidGrant { .. })
        ),
        "client A replaying its own nonce must still be rejected"
    );
}

#[test]
fn nonce_set_does_not_grow_unbounded() {
    let (_dir, engine, clock) = setup_engine_with_nonce_enforcement();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let ttl_micros = engine.config.oidc.authorization_code_ttl_secs * 1_000_000;

    for i in 0..5u32 {
        let req = AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: format!("batch-a-state-{i}"),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some(format!("batch-a-nonce-{i}")),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };
        assert!(engine.authorize(&realm, &req).is_ok());
    }

    assert_eq!(count_nonce_sentinels(&engine, &realm), 5, "5 after batch A");

    clock.advance(ttl_micros);

    for i in 0..3u32 {
        let req = AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: format!("batch-b-state-{i}"),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some(format!("batch-b-nonce-{i}")),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };
        assert!(engine.authorize(&realm, &req).is_ok());
    }

    assert_eq!(
        count_nonce_sentinels(&engine, &realm),
        8,
        "authorize must not sweep the nonce store on the request path"
    );

    let now_secs = clock.now().as_micros() / 1_000_000;
    let deleted = crate::identity::cleanup::sweep_oidc_nonces(
        &realm,
        engine.storage.as_ref(),
        now_secs,
        usize::MAX,
    )
    .expect("sweep");
    assert_eq!(deleted, 5, "sweep must reclaim exactly the expired batch A");
    assert_eq!(
        count_nonce_sentinels(&engine, &realm),
        3,
        "only batch B nonces survive the sweep"
    );
}

fn count_nonce_sentinels(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> usize {
    let prefix = keys::oidc_nonce_scan_prefix();
    let end = keys::prefix_end(&prefix);
    engine
        .storage
        .scan(realm, &prefix, &end)
        .expect("scan nonce sentinels")
        .len()
}

#[test]
fn public_client_requires_pkce_s256() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);
    assert!(
        !client.is_confidential(),
        "register_test_client must be public"
    );

    let err = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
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
        )
        .expect_err("must reject public client with no PKCE");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("PKCE is required")),
        "got: {err}"
    );
}

#[test]
fn pkce_challenge_without_s256_method_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let err = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: None,
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect_err("must reject challenge without S256 method");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("S256")),
        "got: {err}"
    );
}

#[test]
fn confidential_client_without_pkce_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Confidential Auth Code App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: Some("s3cr3t".to_string()),
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register confidential client");
    let user = create_test_user(&engine, &realm);
    assert!(client.is_confidential());

    let result = engine.authorize(
        &realm,
        &AuthorizationRequest {
            dpop_jkt: None,
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "s".to_string(),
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
        matches!(&result, Err(IdentityError::InvalidInput { reason }) if reason.contains("PKCE")),
        "confidential client without PKCE must be rejected; got: {result:?}"
    );
}

#[test]
fn redirect_uri_fragment_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Frag App".to_string(),
                redirect_uris: vec!["https://app.example.com/cb#fragment".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect_err("fragment URI must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("fragment")),
        "got: {err}"
    );
}

#[test]
fn redirect_uri_wildcard_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Wild App".to_string(),
                redirect_uris: vec!["https://*.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect_err("wildcard URI must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("wildcard")),
        "got: {err}"
    );
}

#[test]
fn a_redirect_uri_that_hides_its_host_is_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    for uri in [
        "https://good.example.com@evil.example/cb",
        "https://user:pass@evil.example/cb",
        "https://evil.example\\@good.example.com/cb",
        "myapp://good.example.com@evil.example/cb",
    ] {
        let err = engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Hidden".to_string(),
                    redirect_uris: vec![uri.to_string()],
                    ..Default::default()
                },
            )
            .expect_err(uri);
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("user name")),
            "{uri}: {err}"
        );
    }
}

#[test]
fn redirect_uri_http_non_localhost_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Bad App".to_string(),
                redirect_uris: vec!["http://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect_err("http non-localhost URI must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("loopback")),
        "got: {err}"
    );
}

#[test]
fn redirect_uri_http_localhost_allowed() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Native App".to_string(),
                redirect_uris: vec!["http://localhost:8080/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("localhost http must be allowed");
}

#[test]
fn scope_with_invalid_characters_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let err = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid \"bad-scope\"".to_string(),
                state: "s".to_string(),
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
        .expect_err("invalid scope chars must be rejected");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("scope")),
        "got: {err}"
    );
}

#[test]
fn authorization_response_includes_iss() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm);
    let user = create_test_user(&engine, &realm);

    let resp = engine
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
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
        .expect("authorize must succeed");

    assert!(!resp.iss().is_empty(), "iss must be present in response");
    assert!(
        resp.iss().starts_with("http"),
        "iss must be an absolute URL, got: {}",
        resp.iss()
    );
}

#[test]
fn discovery_doc_includes_iss_parameter_supported() {
    let (_dir, engine, _clock) = setup_engine();
    let doc = engine.oidc_discovery();
    assert!(
        doc.authorization_response_iss_parameter_supported,
        "discovery must advertise iss parameter support"
    );
}

fn par_setup_engine_and_public_client() -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    Arc<FakeClock>,
    RealmId,
    crate::identity::oidc::OAuthClient,
) {
    use crate::identity::oidc::RegisterClientRequest;
    let (dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "PAR Public Client".to_string(),
                redirect_uris: vec!["https://example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    (dir, engine, clock, realm, client)
}

fn par_pkce_challenge() -> (String, String) {
    use data_encoding::BASE64URL_NOPAD;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = BASE64URL_NOPAD.encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref(),
    );
    (verifier.to_string(), challenge)
}

fn par_request(
    client_id: crate::core::ClientId,
    challenge: &str,
) -> crate::identity::oidc::PushedAuthorizationRequest {
    crate::identity::oidc::PushedAuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id,
        redirect_uri: "https://example.com/callback".to_string(),
        scope: "openid".to_string(),
        state: "state-xyz".to_string(),
        resource: None,
        response_type: "code".to_string(),
        code_challenge: Some(challenge.to_string()),
        code_challenge_method: Some(crate::identity::oidc::CodeChallengeMethod::S256),
        nonce: None,
        request: None,
        response_mode: None,
        prompt: None,
        max_age: None,
        id_token_hint: None,
    }
}

#[test]
fn par_consume_happy_path_claims_the_single_use_marker() {
    let (_dir, engine, _clock, realm, client) = par_setup_engine_and_public_client();
    let (_, challenge) = par_pkce_challenge();

    let resp = engine
        .push_authorization_request(&realm, &par_request(client.client_id().clone(), &challenge))
        .expect("push");
    let stored = engine
        .consume_par(&realm, &resp.request_uri)
        .expect("first consume must succeed");

    assert_eq!(stored.state, "state-xyz");
    let id = resp
        .request_uri
        .strip_prefix("urn:ietf:params:oauth:request_uri:")
        .expect("urn");
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_consumed_par(id))
            .expect("get marker")
            .is_some(),
        "consume must claim the request_uri's single-use marker"
    );
}

#[test]
fn par_single_use_enforced() {
    let (_dir, engine, _clock, realm, client) = par_setup_engine_and_public_client();
    let (_, challenge) = par_pkce_challenge();

    let resp = engine
        .push_authorization_request(&realm, &par_request(client.client_id().clone(), &challenge))
        .expect("push");

    engine
        .consume_par(&realm, &resp.request_uri)
        .expect("first consume");
    let second = engine.consume_par(&realm, &resp.request_uri);
    assert!(
        matches!(
            second,
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "second consume must be rejected as replay, got: {second:?}"
    );
}

#[test]
fn par_expired_rejected() {
    let (_dir, engine, clock, realm, client) = par_setup_engine_and_public_client();
    let (_, challenge) = par_pkce_challenge();

    let resp = engine
        .push_authorization_request(&realm, &par_request(client.client_id().clone(), &challenge))
        .expect("push");

    clock.advance(91 * 1_000_000);

    let result = engine.consume_par(&realm, &resp.request_uri);
    assert!(
        matches!(
            result,
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "expired request_uri must be rejected, got: {result:?}"
    );
}

#[test]
fn par_unknown_uri_rejected() {
    let (_dir, engine, _clock, realm, _client) = par_setup_engine_and_public_client();
    let bogus = "urn:ietf:params:oauth:request_uri:00000000-0000-0000-0000-000000000000";
    assert!(
        matches!(
            engine.consume_par(&realm, bogus),
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "unknown request_uri must return InvalidPushedAuthorizationRequest"
    );
}

#[test]
fn par_malformed_uri_prefix_rejected() {
    let (_dir, engine, _clock, realm, _client) = par_setup_engine_and_public_client();
    assert!(
        matches!(
            engine.consume_par(&realm, "not-a-urn"),
            Err(IdentityError::InvalidPushedAuthorizationRequest)
        ),
        "malformed request_uri must return InvalidPushedAuthorizationRequest"
    );
}

#[test]
fn an_outside_app_asks_for_bundles_and_never_for_a_bare_permission() {
    let client = |trust_level| {
        let mut client = OAuthClient::new(
            ClientId::generate(),
            "App".to_string(),
            Vec::new(),
            crate::core::Timestamp::from_micros(0),
        );
        client.set_trust_level(trust_level);
        client
    };
    let outside = client(crate::identity::ClientTrustLevel::ThirdParty);
    let own = client(crate::identity::ClientTrustLevel::FirstParty);
    let check = |client: &OAuthClient, scope: &str| {
        EmbeddedIdentityEngine::validate_client_scope_request(client, scope)
    };
    let refused = check(&outside, "openid docs.delete");
    assert!(
        matches!(&refused, Err(IdentityError::InvalidScope { reason }) if reason.contains("raw")),
        "{refused:?}"
    );
    check(&outside, "openid docs:read").expect("a bundle is for outside apps");
    check(&own, "openid docs.delete").expect("an own app may name a permission");
}
