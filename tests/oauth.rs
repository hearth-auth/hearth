use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    ApplicationStatus, AuthorizationRequest, ClientCredentialsRequest, CreateRealmRequest,
    CreateUserRequest, CredentialConfig, DeviceAuthorizationRequest, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, RateLimitConfig, RegisterClientRequest, TokenRevocationRequest,
    UpdateClientRequest, User,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn pkce_challenge(verifier: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref())
}
const TEST_PKCE_VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

fn create_realm(harness: &common::TestHarness) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("oauth-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    realm.id().clone()
}

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("oauth-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "OAuth Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

#[tokio::test]
async fn client_credentials_full_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    harness.declare_scopes(&realm, &["read", "write"]);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Machine Client".to_string(),
                redirect_uris: vec![],
                client_secret: Some("super-secret-value-123!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register confidential client");

    assert!(client.is_confidential(), "client should be confidential");
    assert!(
        client
            .grant_types()
            .contains(&"client_credentials".to_string()),
        "client should support client_credentials grant"
    );

    let token_resp = harness
        .identity()
        .client_credentials_token(
            &realm,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("super-secret-value-123!".to_string()),
                scope: Some("read write".to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("client credentials token");

    assert_ne!(token_resp.access_token(), "");
    assert_eq!(token_resp.token_type(), "Bearer");
    assert!(token_resp.expires_in() > 0);

    let introspect = harness
        .identity()
        .introspect_token(
            &realm,
            &hearth::identity::TokenIntrospectionRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect token");

    assert!(introspect.active, "token should be active");
    assert_eq!(introspect.token_type.as_deref(), Some("Bearer"));

    harness
        .identity()
        .revoke_token(
            &realm,
            &TokenRevocationRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: Some("access_token".to_string()),
                revoking_client_id: None,
            },
        )
        .expect("revoke token");

    let introspect_after = harness
        .identity()
        .introspect_token(
            &realm,
            &hearth::identity::TokenIntrospectionRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect after revocation");

    assert!(
        !introspect_after.active,
        "token should be inactive after revocation"
    );
}

#[tokio::test]
async fn device_authorization_full_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "TV App".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![
                    "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register device client");

    let device_resp = harness
        .identity()
        .device_authorize(
            &realm,
            &DeviceAuthorizationRequest {
                client_id: client.client_id().clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .expect("device authorize");

    assert_ne!(device_resp.device_code, "");
    assert_ne!(device_resp.user_code, "");
    assert_eq!(
        device_resp.user_code.len(),
        8,
        "user code should be 8 chars"
    );
    assert!(device_resp.expires_in > 0);
    assert!(device_resp.interval > 0);
    assert!(
        !device_resp.verification_uri.is_empty(),
        "verification URI should be present"
    );

    harness
        .identity()
        .approve_device(&realm, &device_resp.user_code, user.id())
        .expect("approve device");

    let token_resp = harness
        .identity()
        .poll_device_token(
            &realm,
            &device_resp.device_code,
            client.client_id(),
            None,
            None,
        )
        .expect("poll device token after approval");

    assert_ne!(token_resp.access_token(), "");
    assert_ne!(token_resp.id_token(), "");
    assert_ne!(token_resp.refresh_token(), "");
    assert_eq!(token_resp.token_type(), "Bearer");
    assert!(token_resp.expires_in() > 0);

    let claims = harness
        .identity()
        .validate_token(&realm, token_resp.access_token())
        .expect("validate device flow access token");
    assert_eq!(claims.sub, user.id().to_string());
    assert_eq!(claims.tid, realm.to_string());
}

fn grant_openid_consent(
    harness: &common::TestHarness,
    realm: &RealmId,
    user: &User,
    client: &hearth::core::ClientId,
) {
    harness
        .identity()
        .grant_consent(
            realm,
            &hearth::identity::ConsentGrant {
                key: hearth::identity::ConsentKey {
                    user_id: user.id().clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: hearth::identity::ConsentSurface::Web,
            },
        )
        .expect("consent");
}

#[tokio::test]
async fn refresh_token_rotation_e2e() {
    use hearth::identity::{AuthorizationRequest, CodeChallengeMethod, TokenExchangeRequest};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Rotation Test App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    grant_openid_consent(&harness, &realm, &user, client.client_id());
    let auth_resp = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "rotation-test".to_string(),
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

    let token_resp = harness
        .identity()
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_resp.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    let original_refresh = token_resp.refresh_token();

    let refresh_bind = hearth::identity::RefreshBindContext {
        authenticated_client_id: Some(client.client_id().clone()),
        dpop_jti: None,
    };
    let refreshed = harness
        .identity()
        .refresh_tokens(&realm, original_refresh, None, Some(&refresh_bind))
        .expect("refresh tokens");

    let claims = harness
        .identity()
        .validate_token(&realm, refreshed.access_token())
        .expect("validate new access token");
    assert_eq!(claims.sub, user.id().to_string());
    let identity = harness.identity();
    let refreshed = identity
        .refresh_tokens(&realm, refreshed.refresh_token(), None, Some(&refresh_bind))
        .expect("the successor is used");

    let reuse_err = identity
        .refresh_tokens(&realm, original_refresh, None, None)
        .expect_err("reusing a rotated refresh token must fail");
    assert!(
        matches!(reuse_err, hearth::identity::IdentityError::TokenRevoked),
        "expected TokenRevoked (theft detection revokes the family), got {reuse_err:?}"
    );

    let new_refresh_err = identity
        .refresh_tokens(&realm, refreshed.refresh_token(), None, None)
        .expect_err("current refresh token must be revoked after theft");
    assert!(
        matches!(
            new_refresh_err,
            hearth::identity::IdentityError::TokenRevoked
        ),
        "expected TokenRevoked for the still-current token once the family is \
         revoked, got {new_refresh_err:?}"
    );
}

fn decode_jwt_claims(token: &str) -> serde_json::Value {
    use data_encoding::BASE64URL_NOPAD;
    let payload_b64 = token.split('.').nth(1).expect("jwt payload segment");
    let bytes = BASE64URL_NOPAD
        .decode(payload_b64.as_bytes())
        .expect("decode jwt payload");
    serde_json::from_slice(&bytes).expect("parse jwt claims")
}

#[tokio::test]
async fn auth_code_flow_iss_matches_discovery_issuer() {
    use hearth::identity::{AuthorizationRequest, CodeChallengeMethod, TokenExchangeRequest};

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let discovery = harness
        .identity()
        .realm_oidc_discovery(&realm)
        .expect("realm discovery");
    let expected_iss = discovery.issuer.clone();
    assert!(
        expected_iss.contains("/realms/"),
        "precondition: realm discovery issuer must be a per-realm URL, got {expected_iss}"
    );

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "HEA-2110 Issuer App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let auth_resp = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "hea-2110".to_string(),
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

    let token_resp = harness
        .identity()
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_resp.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    let access_claims = decode_jwt_claims(token_resp.access_token());
    assert_eq!(
        access_claims["iss"].as_str(),
        Some(expected_iss.as_str()),
        "access-token iss must equal the realm discovery issuer, got {:?}",
        access_claims["iss"]
    );

    let refresh_claims = decode_jwt_claims(token_resp.refresh_token());
    assert_eq!(
        refresh_claims["iss"].as_str(),
        Some(expected_iss.as_str()),
        "refresh-token iss must equal the realm discovery issuer, got {:?}",
        refresh_claims["iss"]
    );

    let id_claims = decode_jwt_claims(token_resp.id_token());
    assert_eq!(
        id_claims["aud"].as_str(),
        Some(client.client_id().as_uuid().to_string().as_str()),
        "id-token aud must be the client_id per OIDC Core, got {:?}",
        id_claims["aud"]
    );

    let validated = harness
        .identity()
        .validate_token(&realm, token_resp.access_token())
        .expect("flow-issued access token must validate");
    assert_eq!(validated.iss, expected_iss);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn conformance_rfc7662_introspection_response() {
    use hearth::identity::{
        AuthorizationRequest, CodeChallengeMethod, TokenExchangeRequest, TokenIntrospectionRequest,
    };

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "RFC 7662 Test".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let auth = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                scope: "openid".to_string(),
                state: "rfc7662-state".to_string(),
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

    let tokens = harness
        .identity()
        .exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth.code().to_string(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange");

    let active_resp = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: tokens.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect active token");

    assert!(active_resp.active, "active token must have active=true");

    let json = serde_json::to_value(&active_resp).expect("serialize introspection response");

    assert!(
        json["active"].is_boolean(),
        "RFC 7662 §2.2: 'active' MUST be a JSON boolean"
    );
    assert_eq!(json["active"].as_bool(), Some(true));

    assert!(
        json["sub"].is_string(),
        "RFC 7662 §2.2: active response SHOULD include 'sub'"
    );
    assert!(
        json["exp"].is_number(),
        "RFC 7662 §2.2: active response SHOULD include 'exp'"
    );
    assert!(
        json["iat"].is_number(),
        "RFC 7662 §2.2: active response SHOULD include 'iat'"
    );
    assert!(
        json["token_type"].is_string(),
        "RFC 7662 §2.2: active response SHOULD include 'token_type'"
    );

    assert_eq!(
        json["sub"].as_str(),
        Some(user.id().to_string().as_str()),
        "sub must match the token's subject"
    );

    let exp = json["exp"].as_i64().expect("exp is numeric");
    let iat = json["iat"].as_i64().expect("iat is numeric");
    assert!(exp > iat, "exp must be greater than iat");

    let inactive_resp = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: "this-is-not-a-valid-token".to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect invalid token should succeed per RFC 7662");

    assert!(
        !inactive_resp.active,
        "invalid token must have active=false"
    );

    let inactive_json = serde_json::to_value(&inactive_resp).expect("serialize inactive response");

    assert_eq!(inactive_json["active"].as_bool(), Some(false));

    assert!(
        inactive_json["sub"].is_null(),
        "inactive response should omit 'sub'"
    );
    assert!(
        inactive_json["exp"].is_null(),
        "inactive response should omit 'exp'"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn conformance_rfc8628_device_authorization() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "RFC 8628 Conformance".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![
                    "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register device client");

    let device_resp = harness
        .identity()
        .device_authorize(
            &realm,
            &DeviceAuthorizationRequest {
                client_id: client.client_id().clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .expect("device authorize");

    assert!(
        !device_resp.device_code.is_empty(),
        "RFC 8628 §3.2: device_code REQUIRED"
    );

    assert!(
        !device_resp.user_code.is_empty(),
        "RFC 8628 §3.2: user_code REQUIRED"
    );

    assert!(
        !device_resp.verification_uri.is_empty(),
        "RFC 8628 §3.2: verification_uri REQUIRED"
    );

    let realm_name = harness
        .identity()
        .get_realm(&realm)
        .expect("lookup")
        .expect("realm")
        .name()
        .to_string();
    assert!(
        device_resp
            .verification_uri
            .ends_with(&format!("/ui/realms/{realm_name}/device")),
        "verification_uri must name the realm's routed approval page; got {}",
        device_resp.verification_uri
    );

    assert!(
        device_resp.expires_in > 0,
        "RFC 8628 §3.2: expires_in REQUIRED and must be positive"
    );

    assert!(
        device_resp.interval > 0,
        "interval should be a positive integer"
    );

    let unambiguous_chars = "BCDFGHJKMNPQRSTVWXYZ23456789";
    for ch in device_resp.user_code.chars() {
        assert!(
            unambiguous_chars.contains(ch),
            "RFC 8628 §6.1: user_code char '{ch}' not in unambiguous set"
        );
    }
    assert_eq!(
        device_resp.user_code.len(),
        8,
        "user_code should be 8 characters"
    );

    let pending = harness.identity().poll_device_token(
        &realm,
        &device_resp.device_code,
        client.client_id(),
        None,
        None,
    );
    assert!(
        pending.is_err(),
        "RFC 8628 §3.3: unapproved device should return error"
    );

    harness
        .identity()
        .approve_device(&realm, &device_resp.user_code, user.id())
        .expect("approve device");

    let device_resp2 = harness
        .identity()
        .device_authorize(
            &realm,
            &DeviceAuthorizationRequest {
                client_id: client.client_id().clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .expect("device authorize 2");

    harness
        .identity()
        .approve_device(&realm, &device_resp2.user_code, user.id())
        .expect("approve device 2");

    let token_resp = harness
        .identity()
        .poll_device_token(
            &realm,
            &device_resp2.device_code,
            client.client_id(),
            None,
            None,
        )
        .expect("poll approved device");

    assert!(
        !token_resp.access_token().is_empty(),
        "RFC 6749 §5.1: access_token REQUIRED"
    );
    assert_eq!(
        token_resp.token_type(),
        "Bearer",
        "RFC 6749 §5.1: token_type REQUIRED"
    );
    assert!(
        token_resp.expires_in() > 0,
        "RFC 6749 §5.1: expires_in RECOMMENDED, positive"
    );
}

#[tokio::test]
async fn archived_client_blocks_and_restore_allows_authorize() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Archive Test App".to_string(),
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

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                status: Some(ApplicationStatus::Archived),
                ..Default::default()
            },
        )
        .expect("archive client");

    let challenge = pkce_challenge(TEST_PKCE_VERIFIER);

    let err = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                scope: "openid".to_string(),
                state: "test-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect_err("authorize on archived client must fail");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidClient),
        "expected InvalidClient for archived client, got {err}"
    );

    harness
        .identity()
        .update_client(
            &realm,
            client.client_id(),
            &UpdateClientRequest {
                status: Some(ApplicationStatus::Active),
                ..Default::default()
            },
        )
        .expect("restore client");

    harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/cb".to_string(),
                scope: "openid".to_string(),
                state: "test-state".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(challenge),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize on restored client must succeed");
}

fn build_engine_with_ip_rl(ip_max: u32) -> (impl IdentityEngine, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::new(hearth::rbac::EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                ip_max_attempts: ip_max,
                ip_window_micros: 60_000_000,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine");
    (engine, temp)
}

#[test]
fn per_ip_rate_limit_blocks_after_threshold() {
    let (engine, _temp) = build_engine_with_ip_rl(3);
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("ip-rl-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let ip = "10.0.0.1";

    for _ in 0..3 {
        engine.record_ip_login_attempt(&realm, ip);
    }

    assert!(
        engine.check_ip_login_rate_limit(&realm, ip).is_err(),
        "IP should be blocked after threshold"
    );
}

#[test]
fn per_ip_rate_limit_different_ips_independent() {
    let (engine, _temp) = build_engine_with_ip_rl(3);
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("ip-rl-indep-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    for _ in 0..3 {
        engine.record_ip_login_attempt(&realm, "192.168.1.1");
    }

    assert!(
        engine
            .check_ip_login_rate_limit(&realm, "192.168.1.2")
            .is_ok(),
        "unaffected IP must not be rate limited"
    );
}

#[tokio::test]
async fn introspection_scoped_to_intended_audience() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    harness.declare_scopes(&realm, &["read"]);

    let register_confidential = |name: &str| {
        harness
            .identity()
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: name.to_string(),
                    redirect_uris: vec![],
                    client_secret: Some("secret-value".to_string()),
                    grant_types: vec!["client_credentials".to_string()],
                    require_consent: false,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register client")
    };

    let client_a = register_confidential("ClientA");
    let client_b = register_confidential("ClientB");

    let token_resp = harness
        .identity()
        .client_credentials_token(
            &realm,
            &ClientCredentialsRequest {
                client_id: client_a.client_id().clone(),
                client_secret: Some("secret-value".to_string()),
                scope: Some("read".to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("token for client_a");

    let scoped_inactive = harness
        .identity()
        .introspect_token(
            &realm,
            &hearth::identity::TokenIntrospectionRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: Some(client_b.client_id().clone()),
            },
        )
        .expect("introspect call should not error");

    assert!(
        !scoped_inactive.active,
        "client_b must not see client_a's token as active"
    );

    let self_introspect = harness
        .identity()
        .introspect_token(
            &realm,
            &hearth::identity::TokenIntrospectionRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: Some(client_a.client_id().clone()),
            },
        )
        .expect("self-introspect should not error");

    assert!(
        self_introspect.active,
        "client_a must be able to introspect its own M2M token"
    );

    let unscoped_active = harness
        .identity()
        .introspect_token(
            &realm,
            &hearth::identity::TokenIntrospectionRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("unscoped introspect should not error");

    assert!(
        unscoped_active.active,
        "unscoped introspect (server-side) must still return active"
    );
}

#[tokio::test]
async fn session_refresh_token_carries_fid_and_rotates() {
    use hearth::identity::decode_claims_unverified;

    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let response = common::user_token_pair(harness.identity(), &realm, user.id());

    let refresh = response.refresh_token().to_string();
    let claims = decode_claims_unverified(&refresh).expect("decode refresh token");
    assert!(
        claims.fid.is_some(),
        "a session refresh token must carry a grant-family identifier (fid), got none"
    );

    let rotated = harness
        .identity()
        .refresh_tokens(&realm, &refresh, None, None)
        .expect("first refresh must succeed");
    assert!(
        decode_claims_unverified(rotated.refresh_token())
            .expect("decode rotated refresh")
            .fid
            .is_some(),
        "the rotated refresh token must keep its fid"
    );
    harness
        .identity()
        .refresh_tokens(&realm, rotated.refresh_token(), None, None)
        .expect("the successor is used");

    let replay = harness
        .identity()
        .refresh_tokens(&realm, &refresh, None, None);
    assert!(
        matches!(replay, Err(IdentityError::TokenRevoked)),
        "replaying a rotated session refresh token must trip reuse detection \
         (TokenRevoked), got: {replay:?}"
    );
}

#[tokio::test]
async fn device_grant_refresh_token_carries_fid() {
    use hearth::identity::decode_claims_unverified;

    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);
    let client = harness
        .identity()
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Device Grant Fid".to_string(),
                redirect_uris: vec![],
                client_secret: None,
                grant_types: vec![
                    "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                    "refresh_token".to_string(),
                ],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");

    let device_resp = harness
        .identity()
        .device_authorize(
            &realm,
            &DeviceAuthorizationRequest {
                client_id: client.client_id().clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .expect("device authorize");
    harness
        .identity()
        .approve_device(&realm, &device_resp.user_code, user.id())
        .expect("approve device");

    let tokens = harness
        .identity()
        .poll_device_token(
            &realm,
            &device_resp.device_code,
            client.client_id(),
            None,
            None,
        )
        .expect("poll after approval must return tokens");
    let claims =
        decode_claims_unverified(tokens.refresh_token()).expect("decode device refresh token");
    assert!(
        claims.fid.is_some(),
        "a device-grant refresh token must carry a grant-family identifier (fid), got none"
    );
}
