use hearth_test_support::common;
use std::collections::BTreeMap;

use base64::Engine as _;
use hearth::core::RealmId;
use hearth::identity::tokens::{decode_claims_unverified, verify_token_signature, Audience};
use hearth::identity::IdentityError;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateRealmRequest, CreateUserRequest, OAuthClient,
    RegisterClientRequest, TokenExchangeRequest,
};

async fn setup_oidc_env() -> (
    common::TestHarness,
    RealmId,
    hearth::core::UserId,
    OAuthClient,
) {
    let harness = common::TestHarness::in_process()
        .await
        .expect("in-process harness");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "oidc-conformance-realm".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice Smith".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let client = harness
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "OIDC Conformance App".to_string(),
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

    (harness, realm_id, user.id().clone(), client)
}

fn pkce_challenge(verifier: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref())
}
const TEST_PKCE_VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

fn authorize_and_exchange(
    harness: &common::TestHarness,
    realm_id: &RealmId,
    user_id: &hearth::core::UserId,
    client: &OAuthClient,
    nonce: Option<String>,
) -> hearth::identity::OidcTokenResponse {
    let auth_response = harness
        .identity()
        .authorize(
            realm_id,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid profile email".to_string(),
                state: "csrf-state-123".to_string(),
                response_type: "code".to_string(),
                user_id: user_id.clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    harness
        .identity()
        .exchange_authorization_code(
            realm_id,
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
        .expect("exchange code")
}

#[tokio::test]
async fn oidc_core_required_claims_and_signing() {
    let (harness, realm_id, user_id, client) = setup_oidc_env().await;

    let token_response = authorize_and_exchange(&harness, &realm_id, &user_id, &client, None);

    let id_token = token_response.id_token();
    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3, "ID token must be a 3-part JWT");

    let claims = decode_claims_unverified(id_token).expect("decode ID token claims");

    assert!(!claims.sub.is_empty(), "sub claim MUST be present");
    assert!(!claims.iss.is_empty(), "iss claim MUST be present");
    assert!(
        claims
            .aud
            .contains(&client.client_id().as_uuid().to_string()),
        "aud must contain client_id"
    );
    assert!(
        matches!(&claims.aud, Audience::Single(s) if !s.is_empty())
            || matches!(&claims.aud, Audience::Multi(list) if !list.is_empty()),
        "aud claim MUST be present"
    );

    assert!(
        claims
            .aud
            .contains(&client.client_id().as_uuid().to_string()),
        "aud must match client_id"
    );

    let discovery = harness
        .identity()
        .realm_oidc_discovery(&realm_id)
        .expect("realm discovery");
    assert_eq!(
        claims.iss, discovery.issuer,
        "iss must match discovery issuer"
    );

    assert_eq!(claims.token_type, "id_token", "must be id_token");

    let jwks = harness.identity().realm_jwks(&realm_id).expect("jwks");
    assert!(!jwks.keys.is_empty(), "JWKS must have at least one key");
    let pub_key_b64 = jwks.keys[0]
        .x
        .as_deref()
        .expect("Ed25519 JWK must include x");
    let pub_key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(pub_key_b64)
        .expect("decode public key");
    let verified_claims = verify_token_signature(id_token, &pub_key_bytes)
        .expect("ID token signature must verify with realm key");
    assert_eq!(
        verified_claims.sub, claims.sub,
        "verified signature claims must match decoded claims"
    );

    assert!(claims.exp > claims.iat, "exp must be after iat");

    let access_claims =
        decode_claims_unverified(token_response.access_token()).expect("decode access token");
    assert_eq!(access_claims.token_type, "access");
    assert_eq!(
        access_claims.sub,
        user_id.to_string(),
        "access token sub must be user_id"
    );

    assert!(
        !token_response.refresh_token().is_empty(),
        "refresh token must be present"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_discovery_all_required_fields() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("in-process harness");

    let doc = harness.identity().oidc_discovery();

    assert!(!doc.issuer.is_empty(), "issuer REQUIRED");
    assert!(
        !doc.authorization_endpoint.is_empty(),
        "authorization_endpoint REQUIRED"
    );
    assert!(!doc.token_endpoint.is_empty(), "token_endpoint REQUIRED");
    assert!(!doc.jwks_uri.is_empty(), "jwks_uri REQUIRED");
    assert!(
        !doc.userinfo_endpoint.is_empty(),
        "userinfo_endpoint REQUIRED"
    );
    assert!(
        !doc.response_types_supported.is_empty(),
        "response_types_supported REQUIRED"
    );
    assert!(
        !doc.subject_types_supported.is_empty(),
        "subject_types_supported REQUIRED"
    );
    assert!(
        !doc.id_token_signing_alg_values_supported.is_empty(),
        "id_token_signing_alg_values_supported REQUIRED"
    );

    assert!(
        !doc.scopes_supported.is_empty(),
        "scopes_supported RECOMMENDED"
    );
    assert!(
        !doc.claims_supported.is_empty(),
        "claims_supported RECOMMENDED"
    );
    assert!(
        !doc.response_modes_supported.is_empty(),
        "response_modes_supported RECOMMENDED"
    );
    assert!(
        !doc.grant_types_supported.is_empty(),
        "grant_types_supported RECOMMENDED"
    );
    assert!(
        !doc.token_endpoint_auth_methods_supported.is_empty(),
        "token_endpoint_auth_methods_supported RECOMMENDED"
    );

    assert!(
        doc.response_types_supported.contains(&"code".to_string()),
        "must support authorization code response type"
    );
    assert!(
        doc.subject_types_supported.contains(&"public".to_string()),
        "must support public subject type"
    );
    assert!(
        doc.id_token_signing_alg_values_supported
            .contains(&"EdDSA".to_string()),
        "must support EdDSA signing"
    );
    assert!(
        doc.scopes_supported.contains(&"openid".to_string()),
        "must support openid scope"
    );

    for claim in &["sub", "iss", "aud", "exp", "iat", "nonce", "email", "name"] {
        assert!(
            doc.claims_supported.contains(&(*claim).to_owned()),
            "claims_supported must include {claim}"
        );
    }

    assert!(
        doc.authorization_endpoint.starts_with(&doc.issuer),
        "authorization_endpoint must start with issuer"
    );
    assert!(
        doc.token_endpoint.starts_with(&doc.issuer),
        "token_endpoint must start with issuer"
    );
    assert!(
        doc.jwks_uri.starts_with(&doc.issuer),
        "jwks_uri must start with issuer"
    );
    assert!(
        doc.userinfo_endpoint.starts_with(&doc.issuer),
        "userinfo_endpoint must start with issuer"
    );

    assert!(
        doc.registration_endpoint
            .as_deref()
            .is_some_and(|u| u.ends_with("/register")),
        "registration_endpoint must end with /register"
    );
    assert!(
        doc.registration_endpoint
            .as_deref()
            .is_some_and(|u| u.starts_with(&doc.issuer)),
        "registration_endpoint must start with issuer"
    );

    assert!(
        doc.code_challenge_methods_supported
            .contains(&"S256".to_string()),
        "must support S256 PKCE"
    );
}

#[tokio::test]
async fn oidc_userinfo_endpoint() {
    let (harness, realm_id, user_id, client) = setup_oidc_env().await;

    let token_response = authorize_and_exchange(&harness, &realm_id, &user_id, &client, None);

    let userinfo = harness
        .identity()
        .userinfo(&realm_id, token_response.access_token())
        .expect("userinfo should succeed");

    assert_eq!(
        userinfo.sub,
        user_id.to_string(),
        "sub must match authenticated user"
    );

    assert!(!userinfo.sub.is_empty(), "sub must be non-empty");

    let bad_result = harness.identity().userinfo(&realm_id, "invalid.token.here");
    assert!(
        matches!(bad_result, Err(IdentityError::InvalidToken)),
        "userinfo with invalid token must return InvalidToken"
    );

    let claims =
        decode_claims_unverified(token_response.access_token()).expect("decode access token");
    let session_id: hearth::core::SessionId = claims.sid.parse().expect("parse session id");
    harness
        .identity()
        .revoke_session(&realm_id, &session_id)
        .expect("revoke session");

    let revoked_result = harness
        .identity()
        .userinfo(&realm_id, token_response.access_token());
    assert!(
        matches!(&revoked_result, Err(IdentityError::InvalidToken)),
        "userinfo with revoked session token must return InvalidToken"
    );
}

#[tokio::test]
async fn oidc_id_token_required_claims_with_nonce() {
    let (harness, realm_id, user_id, client) = setup_oidc_env().await;

    let nonce = "conformance-nonce-12345".to_string();
    let token_response =
        authorize_and_exchange(&harness, &realm_id, &user_id, &client, Some(nonce.clone()));

    let id_token = token_response.id_token();
    let claims = decode_claims_unverified(id_token).expect("decode ID token");

    let discovery = harness
        .identity()
        .realm_oidc_discovery(&realm_id)
        .expect("realm discovery");
    assert_eq!(claims.iss, discovery.issuer, "iss must match discovery");

    assert_eq!(claims.sub, user_id.as_uuid().to_string());

    assert!(
        claims
            .aud
            .contains(&client.client_id().as_uuid().to_string()),
        "aud must contain the client_id"
    );

    assert!(claims.exp > claims.iat, "exp must be after iat");

    assert!(claims.iat > 0, "iat must be positive");

    assert_eq!(
        claims.nonce.as_deref(),
        Some("conformance-nonce-12345"),
        "nonce must be echoed from authorization request"
    );

    let jwks = harness.identity().realm_jwks(&realm_id).expect("jwks");
    let x_b64 = jwks.keys[0]
        .x
        .as_deref()
        .expect("Ed25519 JWK must include x");
    let pub_key_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(x_b64)
        .expect("decode public key");
    let verified_claims =
        verify_token_signature(id_token, &pub_key_bytes).expect("signature must verify");
    assert_eq!(verified_claims.sub, claims.sub);

    let no_nonce_response = authorize_and_exchange(&harness, &realm_id, &user_id, &client, None);
    let no_nonce_claims =
        decode_claims_unverified(no_nonce_response.id_token()).expect("decode no-nonce ID token");
    assert!(
        no_nonce_claims.nonce.is_none(),
        "nonce must be absent when not provided in authorization request"
    );

    assert!(
        claims.jti.is_some(),
        "jti must be present for token uniqueness"
    );

    let other_response = authorize_and_exchange(
        &harness,
        &realm_id,
        &user_id,
        &client,
        Some("other-nonce".to_string()),
    );
    let other_claims =
        decode_claims_unverified(other_response.id_token()).expect("decode other ID token");
    assert_ne!(
        claims.jti, other_claims.jti,
        "different ID tokens must have different jti values"
    );
}
