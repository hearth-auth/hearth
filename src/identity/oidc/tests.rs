use super::*;

#[test]
fn effective_response_mode_defaults_to_query() {
    use ResponseMode::{Fragment, Query};
    assert_eq!(ResponseMode::effective(None), Query);
    assert_eq!(ResponseMode::effective(Some(&Fragment)), Fragment);
    assert!(Fragment.uses_fragment() && !Query.uses_fragment());
}

#[test]
fn oidc_config_default_values() {
    let config = OidcConfig::default();
    assert_eq!(config.authorization_code_ttl_secs, 60);
    assert_eq!(config.issuer, "https://hearth.local");
}

#[test]
fn oauth_client_serde_round_trip() {
    let client = OAuthClient::new(
        ClientId::generate(),
        "Test App".to_string(),
        vec!["https://app.example.com/callback".to_string()],
        Timestamp::from_micros(1_700_000_000_000_000),
    );

    let json = serde_json::to_string(&client).expect("serialize");
    let deserialized: OAuthClient = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(client, deserialized);
}

#[test]
fn id_token_signing_alg_accepts_exactly_rs256_and_eddsa() {
    assert_eq!(
        IdTokenSigningAlg::parse("RS256").expect("RS256"),
        IdTokenSigningAlg::Rs256
    );
    assert_eq!(
        IdTokenSigningAlg::parse("EdDSA").expect("EdDSA"),
        IdTokenSigningAlg::EdDsa
    );
    for refused in [
        "none", "None", "HS256", "HS384", "HS512", "rs256", "eddsa", "ES256", "PS256", "RS512", "",
        " RS256",
    ] {
        assert!(
            matches!(
                IdTokenSigningAlg::parse(refused),
                Err(crate::identity::IdentityError::InvalidInput { .. })
            ),
            "{refused:?} must be refused"
        );
    }
}

#[test]
fn id_token_signing_alg_serializes_as_its_jwa_name() {
    assert_eq!(
        serde_json::to_string(&IdTokenSigningAlg::Rs256).expect("ser"),
        "\"RS256\""
    );
    assert_eq!(
        serde_json::to_string(&IdTokenSigningAlg::EdDsa).expect("ser"),
        "\"EdDSA\""
    );
    assert_eq!(IdTokenSigningAlg::Rs256.as_str(), "RS256");
    assert_eq!(IdTokenSigningAlg::EdDsa.as_str(), "EdDSA");
}

#[test]
fn legacy_client_record_without_the_field_reads_as_eddsa() {
    let client = OAuthClient::new(
        ClientId::generate(),
        "Legacy App".to_string(),
        vec!["https://app.example.com/cb".to_string()],
        Timestamp::from_micros(1_000_000),
    );
    let mut json = serde_json::to_value(&client).expect("serialize");
    json.as_object_mut()
        .expect("object")
        .remove("id_token_signed_response_alg");
    let legacy: OAuthClient = serde_json::from_value(json).expect("deserialize legacy");
    assert_eq!(
        legacy.id_token_signed_response_alg(),
        IdTokenSigningAlg::EdDsa
    );
}

#[test]
fn refresh_grant_follows_grant_types_except_on_pre_enforcement_records() {
    let mut client = OAuthClient::new(
        ClientId::generate(),
        "Code only".to_string(),
        vec!["https://app.example.com/cb".to_string()],
        Timestamp::from_micros(1_000_000),
    );
    client.set_grant_types(vec![GRANT_AUTHORIZATION_CODE.to_string()]);
    assert!(
        !client.allows_refresh_token(),
        "declared without refresh_token"
    );
    assert!(client.allows_grant_type(GRANT_AUTHORIZATION_CODE));
    assert!(!client.allows_grant_type(GRANT_DEVICE_CODE));

    let mut json = serde_json::to_value(&client).expect("serialize");
    assert_eq!(
        json["grant_types_enforced"], true,
        "new records carry the marker"
    );
    json.as_object_mut()
        .expect("object")
        .remove("grant_types_enforced");
    let mut legacy: OAuthClient = serde_json::from_value(json).expect("deserialize");
    assert!(
        legacy.allows_refresh_token(),
        "a pre-enforcement record keeps its refresh tokens"
    );
    assert!(
        !legacy.allows_grant_type(GRANT_DEVICE_CODE),
        "the exception covers the refresh grant only"
    );

    legacy.set_grant_types(vec![GRANT_AUTHORIZATION_CODE.to_string()]);
    assert!(
        !legacy.allows_refresh_token(),
        "editing the grant types makes them authoritative"
    );
}

#[test]
fn client_alg_round_trips_through_storage_json() {
    let mut client = OAuthClient::new(
        ClientId::generate(),
        "RS App".to_string(),
        vec!["https://app.example.com/cb".to_string()],
        Timestamp::from_micros(1_000_000),
    );
    client.set_id_token_signed_response_alg(IdTokenSigningAlg::Rs256);
    let json = serde_json::to_value(&client).expect("serialize");
    assert_eq!(json["id_token_signed_response_alg"], "RS256");
    let back: OAuthClient = serde_json::from_value(json).expect("deserialize");
    assert_eq!(
        back.id_token_signed_response_alg(),
        IdTokenSigningAlg::Rs256
    );
}

#[test]
fn oauth_client_accessors() {
    let client_id = ClientId::generate();
    let now = Timestamp::from_micros(1_000_000);
    let client = OAuthClient::new(
        client_id.clone(),
        "My App".to_string(),
        vec![
            "https://app.example.com/cb".to_string(),
            "https://app.example.com/alt".to_string(),
        ],
        now,
    );

    assert_eq!(client.client_id(), &client_id);
    assert_eq!(client.client_name(), "My App");
    assert_eq!(client.redirect_uris().len(), 2);
    assert_eq!(client.created_at(), now);
}

#[test]
fn authorization_response_accessors() {
    let resp = AuthorizationResponse::new(
        "code123".to_string(),
        "state456".to_string(),
        "https://auth.example.com".to_string(),
        "https://app.example.com/cb".to_string(),
    );
    assert_eq!(resp.code(), "code123");
    assert_eq!(resp.state(), "state456");
    assert_eq!(resp.redirect_uri(), "https://app.example.com/cb");
    assert_eq!(resp.iss(), "https://auth.example.com");
}

#[test]
fn oidc_token_response_accessors() {
    let resp = OidcTokenResponse::new(
        "access".to_string(),
        "id".to_string(),
        "Bearer".to_string(),
        900,
        "refresh".to_string(),
    );
    assert_eq!(resp.access_token(), "access");
    assert_eq!(resp.id_token(), "id");
    assert_eq!(resp.token_type(), "Bearer");
    assert_eq!(resp.expires_in(), 900);
    assert_eq!(resp.refresh_token(), "refresh");
}

#[test]
fn stored_authorization_code_serde_round_trip() {
    let code = StoredAuthorizationCode {
        dpop_jkt: None,
        org_id: None,
        code_hash: "abc123".to_string(),
        client_id: ClientId::generate(),
        user_id: crate::core::UserId::generate(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        scope: "openid".to_string(),
        code_challenge: Some("challenge".to_string()),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        created_at: Timestamp::from_micros(1_000_000),
        expires_at: Timestamp::from_micros(2_000_000),
        nonce: Some("test-nonce-abc".to_string()),
        resource: None,
        amr_values: Vec::new(),
        mfa_proof: crate::identity::MfaProof::None,
        scope_narrowed: false,
        authorizing_session_id: Some(crate::core::SessionId::generate()),
        issued_session_id: None,
        auth_time: None,
        auth_time_source: crate::identity::AuthTime::default(),
        access_generation: uuid::Uuid::nil(),
        browser_address: None,
    };

    let json = serde_json::to_string(&code).expect("serialize");
    let deserialized: StoredAuthorizationCode = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(deserialized.code_hash, code.code_hash);
    assert_eq!(deserialized.nonce, code.nonce);
    assert_eq!(
        deserialized.authorizing_session_id,
        code.authorizing_session_id
    );
}

#[test]
fn a_stored_code_without_an_authorizing_session_decodes() {
    let code = StoredAuthorizationCode {
        dpop_jkt: None,
        org_id: None,
        code_hash: "abc123".to_string(),
        client_id: ClientId::generate(),
        user_id: crate::core::UserId::generate(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        scope: "openid".to_string(),
        code_challenge: None,
        code_challenge_method: None,
        created_at: Timestamp::from_micros(1_000_000),
        expires_at: Timestamp::from_micros(2_000_000),
        nonce: None,
        resource: None,
        amr_values: Vec::new(),
        mfa_proof: crate::identity::MfaProof::None,
        scope_narrowed: false,
        authorizing_session_id: None,
        issued_session_id: None,
        auth_time: None,
        auth_time_source: crate::identity::AuthTime::default(),
        access_generation: uuid::Uuid::nil(),
        browser_address: None,
    };
    let json = serde_json::to_string(&code).expect("serialize");
    assert!(
        !json.contains("authorizing_session_id"),
        "an absent session is not written: {json}"
    );
    let deserialized: StoredAuthorizationCode = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(deserialized.authorizing_session_id, None);
}

#[test]
fn discovery_document_serde_round_trip() {
    let doc = OidcDiscoveryDocument {
        issuer: "https://hearth.local".to_string(),
        authorization_endpoint: "https://hearth.local/authorize".to_string(),
        token_endpoint: "https://hearth.local/token".to_string(),
        jwks_uri: "https://hearth.local/.well-known/jwks.json".to_string(),
        userinfo_endpoint: "https://hearth.local/userinfo".to_string(),
        response_types_supported: vec!["code".to_string()],
        response_modes_supported: vec!["query".to_string()],
        subject_types_supported: vec!["public".to_string()],
        id_token_signing_alg_values_supported: vec!["EdDSA".to_string()],
        scopes_supported: vec!["openid".to_string()],
        claims_supported: vec!["sub".to_string()],
        token_endpoint_auth_methods_supported: vec![
            "none".to_string(),
            "client_secret_basic".to_string(),
        ],
        code_challenge_methods_supported: vec!["S256".to_string()],
        prompt_values_supported: vec!["none".to_string()],
        grant_types_supported: vec![
            "authorization_code".to_string(),
            "client_credentials".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ],
        registration_endpoint: Some("https://hearth.local/register".to_string()),
        device_authorization_endpoint: Some("https://hearth.local/device/authorize".to_string()),
        revocation_endpoint: Some("https://hearth.local/revoke".to_string()),
        introspection_endpoint: Some("https://hearth.local/introspect".to_string()),
        revocation_endpoint_auth_methods_supported: vec![],
        introspection_endpoint_auth_methods_supported: vec![],
        token_endpoint_auth_signing_alg_values_supported: vec![],
        revocation_endpoint_auth_signing_alg_values_supported: vec![],
        introspection_endpoint_auth_signing_alg_values_supported: vec![],
        authorization_response_iss_parameter_supported: true,
        end_session_endpoint: Some("https://hearth.local/end_session".to_string()),
        backchannel_logout_supported: false,
        backchannel_logout_session_supported: false,
        frontchannel_logout_supported: false,
        frontchannel_logout_session_supported: false,
        pushed_authorization_request_endpoint: None,
        dpop_signing_alg_values_supported: Vec::new(),
        request_object_signing_alg_values_supported: Vec::new(),
        request_parameter_supported: true,
        request_uri_parameter_supported: false,
        client_id_metadata_document_supported: false,
    };

    let json = serde_json::to_string(&doc).expect("serialize");
    let deserialized: OidcDiscoveryDocument = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(doc, deserialized);
}
