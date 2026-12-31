use hearth_test_support::common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::core::{Clock, SystemClock};
use hearth::identity::tokens::Audience;
use hearth::identity::tokens::JwtAssertionClaims;
use hearth::identity::{
    CreateRealmRequest, JwtBearerRequest, RegisterClientRequest, SigningKey, UpdateClientRequest,
};

const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

fn realm_issuer(harness: &common::TestHarness, realm_id: &hearth::core::RealmId) -> String {
    let base = harness.identity().oidc_discovery().issuer;
    let realm = harness
        .identity()
        .get_realm(realm_id)
        .expect("get realm")
        .expect("realm exists");
    format!("{}/realms/{}", base, realm.name())
}

fn create_realm(h: &common::TestHarness) -> hearth::core::RealmId {
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("jb-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    h.declare_scopes(&realm, &["read"]);
    realm
}

fn make_assertion(
    key: &SigningKey,
    client_id: &str,
    audience: &str,
    exp_offset_secs: i64,
    jti: Option<String>,
) -> String {
    let now = SystemClock.now().as_secs();
    let claims = JwtAssertionClaims {
        iss: client_id.to_string(),
        sub: client_id.to_string(),
        aud: Audience::single(audience.to_string()),
        exp: now + exp_offset_secs,
        jti,
        iat: Some(now),
        nbf: None,
    };
    key.issue_assertion_jwt(&claims).expect("sign assertion")
}

#[tokio::test]
async fn jwt_bearer_valid_assertion_issues_token() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);

    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "JWT Bearer Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let audience = realm_issuer(&harness, &realm);

    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &audience,
        60,
        Some(uuid::Uuid::new_v4().to_string()),
    );

    let resp = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: Some("read".to_string()),
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect("jwt bearer token");

    assert!(!resp.access_token().is_empty(), "must return access token");
    assert_eq!(resp.token_type(), "Bearer");
    assert!(resp.expires_in() > 0);
}

#[tokio::test]
async fn jwt_bearer_token_for_a_resource_names_only_that_resource() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);

    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "JWT Bearer Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let audience = realm_issuer(&harness, &realm);

    harness
        .identity()
        .register_protected_resource(
            &realm,
            &hearth::identity::RegisterProtectedResourceRequest {
                resource_uri: "https://mcp.example.com".into(),
                display_name: "MCP".into(),
                scopes: vec![],
                required_claims: vec![],
                introspection_client_id: None,
            },
        )
        .expect("register resource");
    let request = |resource: &str| {
        harness.identity().jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion: make_assertion(
                    &assertion_key,
                    &client.client_id().as_uuid().to_string(),
                    &audience,
                    60,
                    Some(uuid::Uuid::new_v4().to_string()),
                ),
                scope: None,
                resource: Some(resource.to_string()),
                dpop_jkt: None,
            },
        )
    };
    let refused = request("https://unknown.example.com");
    assert!(
        matches!(
            refused,
            Err(hearth::identity::IdentityError::InvalidTarget { .. })
        ),
        "an unregistered resource"
    );
    let token = request("https://mcp.example.com").expect("token");
    assert_eq!(
        hearth::identity::tokens::decode_claims_unverified(token.access_token())
            .expect("claims")
            .aud,
        hearth::identity::tokens::Audience::single("https://mcp.example.com")
    );
}

#[tokio::test]
async fn jwt_bearer_expired_assertion_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Expired Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let issuer = realm_issuer(&harness, &realm);
    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &issuer,
        -1,
        Some(uuid::Uuid::new_v4().to_string()),
    );

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("expired assertion must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_jti_replay_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Replay Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let issuer = realm_issuer(&harness, &realm);
    let jti = uuid::Uuid::new_v4().to_string();
    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &issuer,
        60,
        Some(jti.clone()),
    );

    harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion: assertion.clone(),
                scope: Some("read".to_string()),
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect("first use must succeed");

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("replay must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for replay, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_wrong_issuer_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "ISS Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let issuer = realm_issuer(&harness, &realm);
    let claims = JwtAssertionClaims {
        iss: "not-the-client-id".to_string(),
        sub: client.client_id().as_uuid().to_string(),
        aud: Audience::single(issuer),
        exp: SystemClock.now().as_secs() + 60,
        jti: Some(uuid::Uuid::new_v4().to_string()),
        iat: None,
        nbf: None,
    };
    let assertion = assertion_key.issue_assertion_jwt(&claims).expect("sign");

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("wrong issuer must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for wrong iss, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_wrong_audience_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "AUD Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        "https://wrong-audience.example.com",
        60,
        Some(uuid::Uuid::new_v4().to_string()),
    );

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("wrong audience must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for wrong aud, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_no_registered_key_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "No Key Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    let issuer = realm_issuer(&harness, &realm);
    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &issuer,
        60,
        Some(uuid::Uuid::new_v4().to_string()),
    );

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("missing key must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for missing key, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_tampered_signature_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Tamper Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let issuer = realm_issuer(&harness, &realm);
    let good_assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &issuer,
        60,
        Some(uuid::Uuid::new_v4().to_string()),
    );

    let parts: Vec<&str> = good_assertion.split('.').collect();
    let tampered = format!("{}.{}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", parts[0], parts[1]);

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion: tampered,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("tampered assertion must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for tampered sig, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_no_jti_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "No JTI Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let audience = realm_issuer(&harness, &realm);
    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &audience,
        60,
        None,
    );

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("assertion without jti must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for missing jti, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_sub_mismatch_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Sub Mismatch Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let audience = realm_issuer(&harness, &realm);
    let now = SystemClock.now().as_secs();
    let claims = JwtAssertionClaims {
        iss: client.client_id().as_uuid().to_string(),
        sub: "not-the-client-id".to_string(),
        aud: Audience::single(audience),
        exp: now + 60,
        jti: Some(uuid::Uuid::new_v4().to_string()),
        iat: Some(now),
        nbf: None,
    };
    let assertion = assertion_key.issue_assertion_jwt(&claims).expect("sign");

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("sub != client_id must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for sub mismatch, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_exp_too_far_future_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Long Exp Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let audience = realm_issuer(&harness, &realm);
    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &audience,
        1200,
        Some(uuid::Uuid::new_v4().to_string()),
    );

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("assertion with exp > 10 min must be rejected");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "expected JwtBearerAssertionInvalid for excessive lifetime, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_damaged_jti_row_still_counts_as_used() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let pk_b64 = URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes());

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Corruption Client".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(pk_b64)),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let issuer = realm_issuer(&harness, &realm);
    let jti = uuid::Uuid::new_v4().to_string();
    let assertion = make_assertion(
        &assertion_key,
        &client.client_id().as_uuid().to_string(),
        &issuer,
        60,
        Some(jti.clone()),
    );

    harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion: assertion.clone(),
                scope: Some("read".to_string()),
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect("first use must succeed");

    let jti_key = format!("oauth:ca-jti:{jti}").into_bytes();
    let row = harness.storage().get(&realm, &jti_key).expect("read");
    assert!(row.is_some(), "the first use leaves a row");
    harness
        .storage()
        .put(&realm, &jti_key, &[0u8, 1, 2])
        .expect("corrupt storage write");

    let err = harness
        .identity()
        .jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: None,
                dpop_jkt: None,
                resource: None,
            },
        )
        .expect_err("a damaged row must not free the jti");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { .. }
        ),
        "a row that cannot be read still means used, got: {err:?}"
    );
}

#[tokio::test]
async fn jwt_bearer_grant_in_discovery() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let discovery = harness.identity().oidc_discovery();

    assert!(
        discovery
            .grant_types_supported
            .contains(&JWT_BEARER_GRANT.to_string()),
        "OIDC discovery must list jwt-bearer grant type; got: {:?}",
        discovery.grant_types_supported
    );
}

#[tokio::test]
async fn jwt_bearer_assertion_before_its_nbf_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let assertion_key = SigningKey::generate().expect("generate key");
    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Early Client".to_string(),
                grant_types: vec![JWT_BEARER_GRANT.to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");
    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                assertion_public_key: Some(Some(
                    URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes()),
                )),
                ..Default::default()
            },
        )
        .expect("set assertion key");

    let now = SystemClock.now().as_secs();
    let id = client.client_id().as_uuid().to_string();
    let grant = |nbf: i64| {
        let assertion = assertion_key
            .issue_assertion_jwt(&JwtAssertionClaims {
                iss: id.clone(),
                sub: id.clone(),
                aud: Audience::single(realm_issuer(&harness, &realm)),
                exp: now + 500,
                jti: Some(uuid::Uuid::new_v4().to_string()),
                iat: Some(now),
                nbf: Some(nbf),
            })
            .expect("sign");
        harness.identity().jwt_bearer_token(
            &realm,
            &JwtBearerRequest {
                client_id: client.client_id().clone(),
                assertion,
                scope: Some("read".to_string()),
                dpop_jkt: None,
                resource: None,
            },
        )
    };
    grant(now).expect("valid from now on");
    let refused = grant(now + 300).expect_err("not valid for five minutes");
    assert!(
        matches!(
            &refused,
            hearth::identity::IdentityError::JwtBearerAssertionInvalid { reason }
                if reason.contains("nbf")
        ),
        "{refused:?}"
    );
}
