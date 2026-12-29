use hearth_test_support::common;
use std::collections::BTreeMap;

use base64::Engine as _;
use hearth::core::RealmId;
use hearth::identity::{
    AuthorizationRequest, CodeChallengeMethod, CreateRealmRequest, CreateUserRequest,
    IdentityError, RealmStatus, RegisterClientRequest, SessionContext, TokenExchangeRequest,
    TokenIntrospectionRequest, TokenRevocationRequest, UpdateRealmRequest, User,
};

fn pkce_challenge(verifier: &str) -> String {
    use data_encoding::BASE64URL_NOPAD;
    BASE64URL_NOPAD
        .encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref())
}
const ADV_PKCE_VERIFIER: &str = "AdvTestVerifierForHEASEC22ConurrentTest_ABCDEF";

fn register_adv_client(
    engine: &dyn hearth::identity::IdentityEngine,
    realm: &RealmId,
) -> hearth::identity::OAuthClient {
    engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("adv-client-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://adv.test/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client")
}

fn make_realm(engine: &impl hearth::identity::IdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("adv-tok-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("adv-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "Adversarial User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

fn forge_alg_none(valid_token: &str) -> String {
    let parts: Vec<&str> = valid_token.split('.').collect();
    assert_eq!(parts.len(), 3, "token must have three dot-separated parts");
    let header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    format!("{}.{}.", header, parts[1])
}

fn forge_hs256(harness: &common::TestHarness, realm: &RealmId, valid_token: &str) -> String {
    let base64url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let parts: Vec<&str> = valid_token.split('.').collect();
    assert_eq!(parts.len(), 3, "token must have three dot-separated parts");
    let header = base64url.decode(parts[0]).expect("base64url header");
    let mut header: serde_json::Value = serde_json::from_slice(&header).expect("JSON header");
    let jwks = harness.identity().realm_jwks(realm).expect("jwks");
    let key = jwks
        .keys
        .iter()
        .find(|key| header["kid"] == key.kid)
        .expect("the key that signed the token");
    let public_key = base64url
        .decode(key.x.as_ref().expect("an Ed25519 key"))
        .expect("base64url key");
    header["alg"] = "HS256".into();
    let signed = format!("{}.{}", base64url.encode(header.to_string()), parts[1]);
    let mac = aws_lc_rs::hmac::sign(
        &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &public_key),
        signed.as_bytes(),
    );
    format!("{signed}.{}", base64url.encode(mac))
}

fn engine_with_fake_clock() -> (
    impl hearth::identity::IdentityEngine,
    std::sync::Arc<hearth::core::FakeClock>,
    tempfile::TempDir,
) {
    use hearth::audit::EmbeddedAuditEngine;
    use hearth::core::{Clock, FakeClock, Timestamp};
    use hearth::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig};
    use hearth::rbac::EmbeddedRbacEngine;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac) as Arc<dyn hearth::rbac::RbacEngine>,
        Arc::clone(&audit) as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine");
    (engine, clock, temp)
}

#[tokio::test]
async fn alg_none_rejected_by_validate_token() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_alg_none(pair.access_token());
    let result = harness.identity().validate_token(&realm, &forged);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "alg:none access token must be rejected with InvalidToken, got: {result:?}"
    );
}

#[tokio::test]
async fn alg_none_rejected_by_userinfo() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_alg_none(pair.access_token());
    let result = harness.identity().userinfo(&realm, &forged);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "alg:none token must be rejected by userinfo with InvalidToken, got: {result:?}"
    );
}

#[tokio::test]
async fn alg_none_rejected_by_refresh_tokens() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_alg_none(pair.refresh_token());
    let result = harness
        .identity()
        .refresh_tokens(&realm, &forged, None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "alg:none refresh token must be rejected by refresh_tokens with InvalidToken, got: {result:?}"
    );
}

#[tokio::test]
async fn alg_none_on_introspect_returns_inactive() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_alg_none(pair.access_token());
    let response = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: forged,
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "alg:none token must introspect as inactive"
    );
}

#[tokio::test]
async fn alg_none_on_revoke_is_silent_noop() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_alg_none(pair.access_token());
    harness
        .identity()
        .revoke_token(
            &realm,
            &TokenRevocationRequest {
                token: forged,
                token_type_hint: None,
                revoking_client_id: None,
            },
        )
        .expect("revoke of alg:none token must silently succeed (RFC 7009)");

    let claims = harness
        .identity()
        .validate_token(&realm, pair.access_token())
        .expect("real access token must still be valid after forged-token revoke attempt");
    assert_eq!(
        claims.sub,
        user.id().to_string(),
        "claims.sub must match the issued user — forged revoke must not corrupt state"
    );
    assert_eq!(
        claims.tid,
        realm.to_string(),
        "claims.tid must match the issued realm"
    );
    assert_eq!(claims.token_type, "access", "token_type must be 'access'");
}

#[tokio::test]
async fn hs256_forgery_rejected_by_validate_token() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_hs256(&harness, &realm, pair.access_token());
    let result = harness.identity().validate_token(&realm, &forged);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "HS256-claimed token must be rejected by validate_token with InvalidToken, got: {result:?}"
    );
}

#[tokio::test]
async fn hs256_forgery_on_introspect_returns_inactive() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_hs256(&harness, &realm, pair.access_token());
    let response = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: forged,
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "HS256-claimed token must introspect as inactive"
    );
}

#[tokio::test]
async fn hs256_forgery_rejected_by_refresh_tokens() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let forged = forge_hs256(&harness, &realm, pair.refresh_token());
    let result = harness
        .identity()
        .refresh_tokens(&realm, &forged, None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "HS256-claimed refresh token must be rejected with InvalidToken, got: {result:?}"
    );
}

#[tokio::test]
async fn expired_refresh_token_rejected() {
    use hearth::identity::prelude::*;

    let (engine, clock, _tmp) = engine_with_fake_clock();
    let realm = make_realm(&engine);

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("exp-refresh-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    clock.advance(31 * 24 * 3600 * 1_000_000);

    let result = engine.refresh_tokens(&realm, pair.refresh_token(), None, None);
    assert!(
        matches!(result, Err(IdentityError::TokenExpired)),
        "expired refresh token must be rejected with TokenExpired, got: {result:?}"
    );
}

#[tokio::test]
async fn expired_token_introspects_inactive() {
    use hearth::identity::prelude::*;

    let (engine, clock, _tmp) = engine_with_fake_clock();
    let realm = make_realm(&engine);

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("exp-introspect-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    clock.advance(901 * 1_000_000);

    let response = engine
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "expired token must introspect as inactive"
    );
}

#[tokio::test]
async fn cross_realm_replay_rejected_by_validate_token() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_a = harness.create_realm();
    let realm_b = harness.create_realm();

    let user = create_user(&harness, &realm_a);
    let session = harness
        .identity()
        .create_session(&realm_a, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm_a, user.id(), session.id())
        .expect("tokens");

    let result = harness
        .identity()
        .validate_token(&realm_b, pair.access_token());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "access token from realm A must be rejected by realm B validate_token with InvalidToken: {result:?}"
    );
}

fn decode_jwt_payload(token: &str) -> String {
    let payload_b64 = token.split('.').nth(1).expect("jwt payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("decode payload");
    String::from_utf8(bytes).expect("utf8 payload")
}

#[tokio::test]
async fn per_realm_issuer_token_validates() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let payload = decode_jwt_payload(pair.access_token());
    assert!(
        payload.contains("/realms/"),
        "issued access token should carry a per-realm issuer URL, payload: {payload}"
    );

    let claims = harness
        .identity()
        .validate_token(&realm, pair.access_token())
        .expect("per-realm issuer token must validate");
    assert!(
        claims.iss.contains("/realms/"),
        "validated issuer must be the per-realm URL, got: {}",
        claims.iss
    );
}

#[tokio::test]
async fn cross_realm_replay_on_refresh_tokens() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_a = harness.create_realm();
    let realm_b = harness.create_realm();

    let user = create_user(&harness, &realm_a);
    let session = harness
        .identity()
        .create_session(&realm_a, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm_a, user.id(), session.id())
        .expect("tokens");

    let result = harness
        .identity()
        .refresh_tokens(&realm_b, pair.refresh_token(), None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "refresh token from realm A must be rejected by realm B with InvalidToken: {result:?}"
    );
}

#[tokio::test]
async fn cross_realm_replay_on_introspect_returns_inactive() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_a = harness.create_realm();
    let realm_b = harness.create_realm();

    let user = create_user(&harness, &realm_a);
    let session = harness
        .identity()
        .create_session(&realm_a, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm_a, user.id(), session.id())
        .expect("tokens");

    let response = harness
        .identity()
        .introspect_token(
            &realm_b,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "token from realm A must introspect as inactive against realm B"
    );
}

#[tokio::test]
async fn cross_realm_revoke_is_silent_noop() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm_a = harness.create_realm();
    let realm_b = harness.create_realm();

    let user = create_user(&harness, &realm_a);
    let session = harness
        .identity()
        .create_session(&realm_a, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm_a, user.id(), session.id())
        .expect("tokens");

    harness
        .identity()
        .revoke_token(
            &realm_b,
            &TokenRevocationRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                revoking_client_id: None,
            },
        )
        .expect("cross-realm revoke must silently succeed (RFC 7009)");

    let claims = harness
        .identity()
        .validate_token(&realm_a, pair.access_token())
        .expect("session in realm A must not be revoked by a cross-realm revoke attempt");
    assert_eq!(
        claims.sub,
        user.id().to_string(),
        "claims.sub must match the issued user — cross-realm revoke must not corrupt realm_a state"
    );
    assert_eq!(
        claims.tid,
        realm_a.to_string(),
        "claims.tid must match realm_a, not realm_b"
    );
    assert_eq!(claims.token_type, "access", "token_type must be 'access'");
}

#[tokio::test]
async fn revoked_session_token_introspects_inactive() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let session = harness
        .identity()
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = harness
        .identity()
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    harness
        .identity()
        .revoke_token(
            &realm,
            &TokenRevocationRequest {
                token: pair.access_token().to_string(),
                token_type_hint: Some("access_token".to_string()),
                revoking_client_id: None,
            },
        )
        .expect("revoke");

    let response = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "revoked token must introspect as inactive"
    );
}

#[tokio::test]
async fn future_iat_rejected_by_validate_token() {
    use hearth::identity::prelude::*;

    let (engine, clock, _tmp) = engine_with_fake_clock();
    let realm = make_realm(&engine);

    clock.advance(3600 * 1_000_000);
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("fut-iat-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    clock.advance(-3600 * 1_000_000);

    let result = engine.validate_token(&realm, pair.access_token());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "token with future iat must be rejected by validate_token with InvalidToken: {result:?}"
    );
}

#[tokio::test]
async fn future_iat_rejected_by_refresh_tokens() {
    use hearth::identity::prelude::*;

    let (engine, clock, _tmp) = engine_with_fake_clock();
    let realm = make_realm(&engine);

    clock.advance(3600 * 1_000_000);
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("fut-iat-ref-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    clock.advance(-3600 * 1_000_000);

    let result = engine.refresh_tokens(&realm, pair.refresh_token(), None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "refresh token with future iat must be rejected with InvalidToken: {result:?}"
    );
}

#[tokio::test]
async fn future_iat_introspects_inactive() {
    use hearth::identity::prelude::*;

    let (engine, clock, _tmp) = engine_with_fake_clock();
    let realm = make_realm(&engine);

    clock.advance(3600 * 1_000_000);
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("fut-iat-intro-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    clock.advance(-3600 * 1_000_000);

    let response = engine
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "token with future iat must introspect as inactive"
    );
}

#[tokio::test]
async fn token_within_clock_skew_accepted() {
    use hearth::identity::prelude::*;

    let (engine, clock, _tmp) = engine_with_fake_clock();
    let realm = make_realm(&engine);

    clock.advance(30 * 1_000_000);
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("skew-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    clock.advance(-30 * 1_000_000);

    let claims = engine
        .validate_token(&realm, pair.access_token())
        .expect("token with iat within clock-skew tolerance must be accepted");
    assert_eq!(
        claims.sub,
        user.id().to_string(),
        "claims.sub must match the issued user"
    );
    assert_eq!(
        claims.tid,
        realm.to_string(),
        "claims.tid must match the issued realm"
    );
    assert_eq!(claims.token_type, "access", "token_type must be 'access'");
}

fn build_engine_for_aud_test(
    storage: std::sync::Arc<dyn hearth::storage::StorageEngine>,
    clock: std::sync::Arc<dyn hearth::core::Clock>,
    audience: impl Into<String>,
) -> impl hearth::identity::IdentityEngine {
    use hearth::audit::EmbeddedAuditEngine;
    use hearth::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, TokenConfig};
    use hearth::rbac::EmbeddedRbacEngine;
    let audit = std::sync::Arc::new(EmbeddedAuditEngine::new(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
    ));
    let rbac = std::sync::Arc::new(EmbeddedRbacEngine::new(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
    ));
    EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            token: TokenConfig {
                audience: audience.into(),
                ..TokenConfig::default()
            },
            ..IdentityConfig::default()
        },
        rbac as std::sync::Arc<dyn hearth::rbac::RbacEngine>,
        audit as std::sync::Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine")
}

#[tokio::test]
async fn wrong_aud_rejected_by_validate_token() {
    use hearth::core::{FakeClock, Timestamp};
    use hearth::identity::prelude::*;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = std::sync::Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as std::sync::Arc<dyn StorageEngine>;
    let clock = std::sync::Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    ))) as std::sync::Arc<dyn hearth::core::Clock>;

    let engine_a = build_engine_for_aud_test(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
        "hearth",
    );
    let engine_b = build_engine_for_aud_test(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
        "other-service",
    );

    let realm = make_realm(&engine_a);
    let user = engine_a
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("aud-mismatch-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine_a
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine_a
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let claims = engine_a
        .validate_token(&realm, pair.access_token())
        .expect("token must be valid for its own engine (aud=hearth)");
    assert_eq!(
        claims.sub,
        user.id().to_string(),
        "claims.sub must match the issued user"
    );
    assert_eq!(
        claims.tid,
        realm.to_string(),
        "claims.tid must match the issued realm"
    );
    assert_eq!(claims.token_type, "access", "token_type must be 'access'");
    let result = engine_b.validate_token(&realm, pair.access_token());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "aud=hearth must be rejected by engine expecting aud=other-service with InvalidToken: {result:?}"
    );
}

#[tokio::test]
async fn wrong_aud_rejected_by_refresh_tokens() {
    use hearth::core::{FakeClock, Timestamp};
    use hearth::identity::prelude::*;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = std::sync::Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as std::sync::Arc<dyn StorageEngine>;
    let clock = std::sync::Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    ))) as std::sync::Arc<dyn hearth::core::Clock>;

    let engine_a = build_engine_for_aud_test(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
        "hearth",
    );
    let engine_b = build_engine_for_aud_test(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
        "other-service",
    );

    let realm = make_realm(&engine_a);
    let user = engine_a
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("aud-mismatch-ref-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine_a
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine_a
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let result = engine_b.refresh_tokens(&realm, pair.refresh_token(), None, None);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "aud=hearth refresh token must be rejected by engine expecting aud=other-service with InvalidToken: {result:?}"
    );
}

#[tokio::test]
async fn wrong_aud_introspects_inactive() {
    use hearth::core::{FakeClock, Timestamp};
    use hearth::identity::prelude::*;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = std::sync::Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as std::sync::Arc<dyn StorageEngine>;
    let clock = std::sync::Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    ))) as std::sync::Arc<dyn hearth::core::Clock>;

    let engine_a = build_engine_for_aud_test(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
        "hearth",
    );
    let engine_b = build_engine_for_aud_test(
        std::sync::Arc::clone(&storage),
        std::sync::Arc::clone(&clock),
        "other-service",
    );

    let realm = make_realm(&engine_a);
    let user = engine_a
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("aud-mismatch-intr-{}@test.example", uuid::Uuid::new_v4()),
                display_name: "U".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let session = engine_a
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = engine_a
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    let response = engine_b
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: pair.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect must not error");
    assert!(
        !response.active,
        "aud=hearth token must introspect as inactive when engine expects aud=other-service"
    );
}

fn setup_registered_realm(id: &dyn hearth::identity::IdentityEngine) -> hearth::core::RealmId {
    let realm = id
        .create_realm(&CreateRealmRequest {
            name: format!("hea544-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    realm.id().clone()
}

fn create_user_in_realm(id: &dyn hearth::identity::IdentityEngine, realm: &RealmId) -> User {
    id.create_user(
        realm,
        &CreateUserRequest {
            email: format!("hea544-{}@test.example", uuid::Uuid::new_v4()),
            display_name: "HEA-544 User".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        },
    )
    .expect("create user")
}

#[tokio::test]
async fn validate_token_rejected_for_suspended_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let id = harness.identity();
    let realm = setup_registered_realm(id);
    let user = create_user_in_realm(id, &realm);
    let session = id
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = id
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    id.validate_token(&realm, pair.access_token())
        .expect("token must be valid before suspension");

    id.update_realm(
        &realm,
        &UpdateRealmRequest {
            status: Some(RealmStatus::Suspended),
            ..UpdateRealmRequest::default()
        },
    )
    .expect("suspend realm");

    let err = id
        .validate_token(&realm, pair.access_token())
        .expect_err("token from suspended realm must be rejected");
    assert!(
        matches!(err, IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn validate_token_rejected_for_archived_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let id = harness.identity();
    let realm = setup_registered_realm(id);
    let user = create_user_in_realm(id, &realm);
    let session = id
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let pair = id
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");

    id.update_realm(
        &realm,
        &UpdateRealmRequest {
            status: Some(RealmStatus::Archived),
            ..UpdateRealmRequest::default()
        },
    )
    .expect("archive realm");

    let err = id
        .validate_token(&realm, pair.access_token())
        .expect_err("token from archived realm must be rejected");
    assert!(
        matches!(err, IdentityError::RealmSuspended),
        "expected RealmSuspended, got {err:?}"
    );
}

#[tokio::test]
async fn suspend_realm_revokes_sessions() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let id = harness.identity();
    let realm = setup_registered_realm(id);
    let user = create_user_in_realm(id, &realm);
    let session = id
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");

    id.get_session(&realm, session.id())
        .expect("get_session must not error before suspend")
        .expect("session must exist before suspension");

    id.update_realm(
        &realm,
        &UpdateRealmRequest {
            status: Some(RealmStatus::Suspended),
            ..UpdateRealmRequest::default()
        },
    )
    .expect("suspend realm");

    let after = id
        .get_session(&realm, session.id())
        .expect("get_session must not error after suspend");
    assert!(
        after.is_none(),
        "session must not be returned by get_session after realm suspension"
    );
}

#[tokio::test]
async fn id_token_on_introspect_returns_inactive() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let client = register_adv_client(harness.identity(), &realm);

    let auth = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://adv.test/callback".to_string(),
                scope: "openid".to_string(),
                state: "adv-state-idtoken".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(ADV_PKCE_VERIFIER)),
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
                code: auth.code().to_string(),
                redirect_uri: "https://adv.test/callback".to_string(),
                code_verifier: Some(ADV_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("exchange code");

    let access_resp = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: token_resp.access_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect access token must not error");
    assert!(
        access_resp.active,
        "access token baseline must introspect as active"
    );

    let id_resp = harness
        .identity()
        .introspect_token(
            &realm,
            &TokenIntrospectionRequest {
                token: token_resp.id_token().to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .expect("introspect_token must not return an error for an ID token");
    assert!(
        !id_resp.active,
        "ID token must introspect as inactive — token substitution (OAUTH-08) must be rejected"
    );
}

#[tokio::test]
async fn concurrent_auth_code_exchange_only_one_succeeds() {
    use std::sync::{Arc, Barrier};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let user = create_user(&harness, &realm);
    let client = register_adv_client(harness.identity(), &realm);

    let auth = harness
        .identity()
        .authorize(
            &realm,
            &AuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://adv.test/callback".to_string(),
                scope: "openid".to_string(),
                state: "adv-state-race".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(ADV_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        )
        .expect("authorize");

    let code = auth.code().to_string();
    let engine = harness.identity_arc();
    let barrier = Arc::new(Barrier::new(2));

    let handles: Vec<_> = (0..2)
        .map(|_| {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            let realm = realm.clone();
            let client_id = client.client_id().clone();
            let code = code.clone();
            std::thread::spawn(move || {
                barrier.wait();
                engine.exchange_authorization_code(
                    &realm,
                    &TokenExchangeRequest {
                        client_id,
                        code,
                        redirect_uri: "https://adv.test/callback".to_string(),
                        code_verifier: Some(ADV_PKCE_VERIFIER.to_string()),
                        dpop_jkt: None,
                        client_assertion_type: None,
                        client_assertion: None,
                        resource: None,
                    },
                )
            })
        })
        .collect();

    let results: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread panicked"))
        .collect();

    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    assert!(
        ok_count <= 1,
        "at most one exchange may succeed; got {ok_count} successes"
    );
    for r in &results {
        match r {
            Ok(tokens) => assert!(
                harness
                    .identity()
                    .validate_token(&realm, tokens.access_token())
                    .is_err(),
                "the access token of a code used twice must be revoked"
            ),
            Err(e) => assert!(
                matches!(e, IdentityError::InvalidAuthorizationCode),
                "a refused exchange must get InvalidAuthorizationCode, got: {e:?}"
            ),
        }
    }
}
