use super::*;
use crate::core::{Clock, SystemClock, Timestamp};

#[test]
fn a_logout_token_carries_the_backchannel_logout_event_as_an_empty_object() {
    let claims = LogoutTokenClaims::new(
        "https://issuer".to_string(),
        "user".to_string(),
        Audience::Single("client".to_string()),
        "sid".to_string(),
        "jti".to_string(),
        7,
    );
    let json = serde_json::to_string(&claims.events).expect("serialize");
    assert_eq!(
        json,
        r#"{"http://schemas.openid.net/event/backchannel-logout":{}}"#
    );
}

#[test]
fn token_claims_keep_unknown_claims_and_read_the_client_id() {
    let json = r#"{"sub":"u","iss":"i","aud":"hearth","exp":2,"iat":1,"sid":"s","tid":"t","token_type":"access","client_id":"c-1","tier":"gold"}"#;
    let claims: TokenClaims = serde_json::from_str(json).expect("parse");
    assert_eq!(claims.client_id(), Some("c-1"));
    assert_eq!(claims.custom.text("tier"), Some("gold"));
    let out: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&claims).expect("serialize")).expect("reparse");
    assert_eq!(out["tier"], "gold");
    assert_eq!(out["client_id"], "c-1");
}

fn test_signing_key() -> SigningKey {
    SigningKey::generate().expect("key generation should succeed")
}

fn test_claims(now_secs: i64) -> TokenClaims {
    TokenClaims {
        sub: "user_550e8400-e29b-41d4-a716-446655440000".to_string(),
        iss: "hearth".to_string(),
        aud: Audience::single("hearth"),
        exp: now_secs + 900,
        iat: now_secs,
        nbf: None,
        sid: "session_660e8400-e29b-41d4-a716-446655440000".to_string(),
        tid: "realm_770e8400-e29b-41d4-a716-446655440000".to_string(),
        oid: None,
        token_type: "access".to_string(),
        jti: None,
        fid: None,
        scope: None,
        nonce: None,
        azp: None,
        cnf: None,
        roles: Vec::new(),
        groups: Vec::new(),
        org_groups: Vec::new(),
        permissions: Vec::new(),
        custom: CustomClaims::new(),
        act: None,
        amr: Vec::new(),
    }
}

#[test]
fn issue_jwt_has_correct_standard_claims() {
    let key = test_signing_key();
    let now_secs = 1_700_000_000_i64;
    let claims = test_claims(now_secs);

    let token = key.issue_token(&claims).expect("issue should succeed");

    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 parts");

    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("header decode");
    let header: JwtHeader = serde_json::from_slice(&header_bytes).expect("header parse");
    assert_eq!(header.alg, "EdDSA");
    assert_eq!(header.typ, "at+jwt");
    assert_eq!(header.kid, key.key_id());

    let decoded_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("claims decode");
    let decoded: TokenClaims = serde_json::from_slice(&decoded_bytes).expect("claims parse");
    assert_eq!(decoded.sub, claims.sub, "sub mismatch");
    assert_eq!(decoded.iss, "hearth", "iss mismatch");
    assert!(
        matches!(&decoded.aud, Audience::Single(a) if a == "hearth"),
        "aud mismatch"
    );
    assert_eq!(decoded.exp, now_secs + 900, "exp mismatch");
    assert_eq!(decoded.iat, now_secs, "iat mismatch");
    assert_eq!(decoded.sid, claims.sid, "sid mismatch");
    assert_eq!(decoded.tid, claims.tid, "tid mismatch");
}

#[test]
fn validate_jwt_correct_signature_returns_claims() {
    let key = test_signing_key();
    let now_secs = 1_700_000_000_i64;
    let claims = test_claims(now_secs);

    let token = key.issue_token(&claims).expect("issue");

    let validated =
        verify_token_signature(&token, key.public_key_bytes()).expect("validation should succeed");

    assert_eq!(validated, claims);
}

#[test]
fn reject_expired_jwt() {
    let key = test_signing_key();
    let past_secs = 1_600_000_000_i64;
    let claims = TokenClaims {
        exp: past_secs,
        ..test_claims(past_secs - 900)
    };

    let token = key.issue_token(&claims).expect("issue");

    let verified = verify_token_signature(&token, key.public_key_bytes());
    assert!(verified.is_ok(), "signature should be valid");

    let now = Timestamp::from_micros(past_secs * MICROS_PER_SEC + 1_000_000);
    let result = validate_token_with_time(&token, key.public_key_bytes(), now);
    assert!(
        matches!(result, Err(IdentityError::TokenExpired)),
        "expired token should be rejected, got: {result:?}"
    );
}

#[test]
fn reject_tampered_payload() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);

    let token = key.issue_token(&claims).expect("issue");

    let parts: Vec<&str> = token.split('.').collect();
    let mut tampered_claims = URL_SAFE_NO_PAD.decode(parts[1]).expect("decode");
    if let Some(byte) = tampered_claims.get_mut(10) {
        *byte = byte.wrapping_add(1);
    }
    let tampered_b64 = URL_SAFE_NO_PAD.encode(&tampered_claims);
    let tampered_token = format!("{}.{}.{}", parts[0], tampered_b64, parts[2]);

    let result = verify_token_signature(&tampered_token, key.public_key_bytes());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "tampered token should be rejected, got: {result:?}"
    );
}

#[test]
fn reject_wrong_signing_key() {
    let key1 = test_signing_key();
    let key2 = test_signing_key();
    let claims = test_claims(1_700_000_000);

    let token = key1.issue_token(&claims).expect("issue with key1");

    let result = verify_token_signature(&token, key2.public_key_bytes());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "wrong key should be rejected, got: {result:?}"
    );
}

#[test]
fn token_pair_refresh_has_extended_expiration() {
    let key = test_signing_key();
    let now = Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC);
    let now_secs = 1_700_000_000_i64;
    let config = TokenConfig {
        issuer: "hearth".to_string(),
        audience: "hearth".to_string(),
        access_token_ttl_secs: 900,
        refresh_token_ttl_secs: 604_800,
        claims_cache_max: 65_536,
    };

    let pair = key
        .issue_token_pair(&IssueTokenRequest {
            amr: Vec::new(),
            sub: "user_abc",
            sid: "session_xyz",
            tid: "realm_123",
            oid: None,
            now,
            config: &config,
            issuer_override: None,
            roles: &[],
            groups: &[],
            org_slug: None,
            permissions: &[],
            custom: CustomClaims::new(),
            resource: None,
            dpop_jkt: None,
            scope: None,
            fid: None,
        })
        .expect("issue pair");

    let access_claims = verify_token_signature(pair.access_token(), key.public_key_bytes())
        .expect("access token valid");
    assert_eq!(access_claims.exp, now_secs + config.access_token_ttl_secs);
    assert_eq!(access_claims.token_type, "access");

    let refresh_claims = verify_token_signature(pair.refresh_token(), key.public_key_bytes())
        .expect("refresh token valid");
    assert_eq!(refresh_claims.exp, now_secs + config.refresh_token_ttl_secs);
    assert_eq!(refresh_claims.token_type, "refresh");

    assert!(
        refresh_claims.exp > access_claims.exp,
        "refresh token should expire later than access token"
    );

    let later = Timestamp::from_micros((now_secs + 600) * MICROS_PER_SEC);
    let later_secs = now_secs + 600;
    let new_pair = key
        .issue_token_pair(&IssueTokenRequest {
            amr: Vec::new(),
            sub: "user_abc",
            sid: "session_xyz",
            tid: "realm_123",
            oid: None,
            now: later,
            config: &config,
            issuer_override: None,
            roles: &[],
            groups: &[],
            org_slug: None,
            permissions: &[],
            custom: CustomClaims::new(),
            resource: None,
            dpop_jkt: None,
            scope: None,
            fid: None,
        })
        .expect("reissue pair");

    let new_access = verify_token_signature(new_pair.access_token(), key.public_key_bytes())
        .expect("new access valid");
    assert_eq!(new_access.exp, later_secs + config.access_token_ttl_secs);
    assert!(
        new_access.exp > access_claims.exp,
        "refreshed token should have later expiration"
    );
}

#[test]
fn jwks_returns_correct_public_key_format() {
    let key = test_signing_key();
    let jwks = key.to_jwks();

    assert_eq!(jwks.keys.len(), 1, "should have exactly one key");

    let jwk = &jwks.keys[0];
    assert_eq!(jwk.kty, "OKP", "key type must be OKP");
    assert_eq!(jwk.crv.as_deref(), Some("Ed25519"), "curve must be Ed25519");
    assert_eq!(jwk.alg, "EdDSA", "algorithm must be EdDSA");
    assert_eq!(jwk.use_, "sig", "use must be sig");
    assert_eq!(jwk.kid, key.key_id(), "kid must match signing key id");

    let x_b64 = jwk.x.as_deref().expect("Ed25519 JWK must include x");
    let decoded_pub = URL_SAFE_NO_PAD
        .decode(x_b64)
        .expect("x should be valid base64url");
    assert_eq!(
        decoded_pub,
        key.public_key_bytes(),
        "JWK public key must match signing key"
    );

    let json = serde_json::to_string_pretty(&jwks).expect("JWKS should serialize");
    assert!(json.contains("\"keys\""), "JWKS must have keys array");
}

#[test]
fn jwks_key_can_verify_issued_token() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);
    let token = key.issue_token(&claims).expect("issue");

    let jwks = key.to_jwks();
    let jwk = &jwks.keys[0];
    let x_b64 = jwk.x.as_deref().expect("Ed25519 JWK must include x");
    let pub_bytes = URL_SAFE_NO_PAD.decode(x_b64).expect("decode pub from JWKS");

    let validated = verify_token_signature(&token, &pub_bytes).expect("should verify");
    assert_eq!(validated, claims);
}

#[test]
fn signing_key_debug_does_not_leak_key_material() {
    let key = test_signing_key();
    let debug = format!("{key:?}");
    assert!(debug.contains("SigningKey"), "should contain type name");
    assert!(debug.contains("key_id"), "should contain key_id field");
    assert!(!debug.contains("pkcs8"), "must not leak pkcs8");
}

#[test]
fn key_id_is_deterministic_for_same_key() {
    let key = test_signing_key();
    let kid1 = key.key_id().to_string();
    let kid2 = compute_key_id(key.public_key_bytes());
    assert_eq!(kid1, kid2, "key ID must be deterministic");
}

#[test]
fn different_keys_have_different_key_ids() {
    let key1 = test_signing_key();
    let key2 = test_signing_key();
    assert_ne!(
        key1.key_id(),
        key2.key_id(),
        "different keys should have different IDs"
    );
}

#[test]
fn decode_claims_unverified_extracts_claims() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);
    let token = key.issue_token(&claims).expect("issue");

    let decoded = decode_claims_unverified(&token).expect("decode");
    assert_eq!(decoded, claims);
}

#[test]
fn decode_claims_unverified_rejects_malformed() {
    assert!(matches!(
        decode_claims_unverified("not.a.valid.jwt"),
        Err(IdentityError::InvalidToken)
    ));
    assert!(matches!(
        decode_claims_unverified("onlytwoparts.here"),
        Err(IdentityError::InvalidToken)
    ));
    assert!(matches!(
        decode_claims_unverified(""),
        Err(IdentityError::InvalidToken)
    ));
}

#[test]
fn reject_alg_none_header() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);

    let header = JwtHeader {
        alg: "none".to_string(),
        typ: "JWT".to_string(),
        kid: key.key_id().to_string(),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("ser"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("ser"));
    let token = format!("{header_b64}.{claims_b64}.");

    let result = verify_token_signature(&token, key.public_key_bytes());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "alg=none must be rejected, got: {result:?}"
    );
}

#[test]
fn reject_unsupported_algorithm() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);

    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: "JWT".to_string(),
        kid: key.key_id().to_string(),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("ser"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("ser"));
    let token = format!("{header_b64}.{claims_b64}.fakesig");

    let result = verify_token_signature(&token, key.public_key_bytes());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "HS256 must be rejected, got: {result:?}"
    );
}

#[test]
fn token_config_default_values() {
    let config = TokenConfig::default();
    assert_eq!(config.issuer, "hearth");
    assert_eq!(config.audience, "hearth");
    assert_eq!(config.access_token_ttl_secs, 900);
    assert_eq!(config.refresh_token_ttl_secs, 604_800);
}

#[test]
fn adversarial_alg_none_with_valid_claims_rejected() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);

    let token = key.issue_token(&claims).expect("issue");
    let parts: Vec<&str> = token.split('.').collect();

    let none_header = JwtHeader {
        alg: "none".to_string(),
        typ: "JWT".to_string(),
        kid: key.key_id().to_string(),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&none_header).expect("ser"));
    let stripped = format!("{header_b64}.{}.", parts[1]);

    let result = verify_token_signature(&stripped, key.public_key_bytes());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "alg=none attack must be rejected even with valid claims"
    );
}

#[test]
fn adversarial_hmac_key_confusion_rejected() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);

    let confused_header = JwtHeader {
        alg: "HS256".to_string(),
        typ: "JWT".to_string(),
        kid: key.key_id().to_string(),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&confused_header).expect("ser"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("ser"));

    let mac = |header: &str| {
        let hmac_key =
            aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key.public_key_bytes());
        let signed = format!("{header}.{claims_b64}");
        URL_SAFE_NO_PAD.encode(aws_lc_rs::hmac::sign(&hmac_key, signed.as_bytes()))
    };
    let token = format!("{header_b64}.{claims_b64}.{}", mac(&header_b64));

    let result = verify_token_signature(&token, key.public_key_bytes());
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "HMAC key confusion attack must be rejected, got: {result:?}"
    );

    let rs_header = JwtHeader {
        alg: "RS256".to_string(),
        typ: "JWT".to_string(),
        kid: key.key_id().to_string(),
    };
    let rs_header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&rs_header).expect("ser"));
    let rs_token = format!("{rs_header_b64}.{claims_b64}.{}", mac(&rs_header_b64));

    let rs_result = verify_token_signature(&rs_token, key.public_key_bytes());
    assert!(
        matches!(rs_result, Err(IdentityError::InvalidToken)),
        "RS256 confusion attack must be rejected, got: {rs_result:?}"
    );
}

#[test]
fn adversarial_modified_claims_detected() {
    let key = test_signing_key();
    let claims = test_claims(1_700_000_000);
    let token = key.issue_token(&claims).expect("issue");
    let parts: Vec<&str> = token.split('.').collect();

    let mut modified = claims.clone();
    modified.exp = claims.exp + 86400;
    let mod_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified).expect("ser"));
    let tampered = format!("{}.{}.{}", parts[0], mod_b64, parts[2]);
    assert!(
        matches!(
            verify_token_signature(&tampered, key.public_key_bytes()),
            Err(IdentityError::InvalidToken)
        ),
        "modified exp must be rejected"
    );

    let mut modified_iss = claims.clone();
    modified_iss.iss = "evil-issuer".to_string();
    let iss_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified_iss).expect("ser"));
    let tampered_iss = format!("{}.{}.{}", parts[0], iss_b64, parts[2]);
    assert!(
        matches!(
            verify_token_signature(&tampered_iss, key.public_key_bytes()),
            Err(IdentityError::InvalidToken)
        ),
        "modified iss must be rejected"
    );

    let mut modified_aud = claims.clone();
    modified_aud.aud = Audience::single("other-service");
    let aud_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified_aud).expect("ser"));
    let tampered_aud = format!("{}.{}.{}", parts[0], aud_b64, parts[2]);
    assert!(
        matches!(
            verify_token_signature(&tampered_aud, key.public_key_bytes()),
            Err(IdentityError::InvalidToken)
        ),
        "modified aud must be rejected"
    );

    let mut modified_sub = claims;
    modified_sub.sub = "user_attacker".to_string();
    let sub_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified_sub).expect("ser"));
    let tampered_sub = format!("{}.{}.{}", parts[0], sub_b64, parts[2]);
    assert!(
        matches!(
            verify_token_signature(&tampered_sub, key.public_key_bytes()),
            Err(IdentityError::InvalidToken)
        ),
        "modified sub must be rejected"
    );
}

#[test]
fn adversarial_garbage_input_never_panics() {
    let key = test_signing_key();
    let pub_key = key.public_key_bytes();

    let cases = [
        "",
        ".",
        "..",
        "...",
        "a.b.c",
        "not-base64.also-not.base64",
        "\0\0\0.\0\0\0.\0\0\0",
        &"A".repeat(10_000),
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.e30.",
    ];

    for input in &cases {
        let result = verify_token_signature(input, pub_key);
        assert!(result.is_err(), "should reject garbage: {input:?}");

        let result2 = decode_claims_unverified(input);
        assert!(
            result2.is_err(),
            "unverified should reject garbage: {input:?}"
        );

        let now = Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC);
        let result3 = validate_token_with_time(input, pub_key, now);
        assert!(
            result3.is_err(),
            "timed validation should reject garbage: {input:?}"
        );
    }
}

#[test]
fn audience_single_string_deserializes_from_old_tokens() {
    let json = r#"{
            "sub":"user_abc",
            "iss":"hearth",
            "aud":"hearth",
            "exp":2000000000,
            "iat":1700000000,
            "sid":"session_xyz",
            "tid":"realm_123",
            "token_type":"access",
            "permissions":[]
        }"#;
    let claims: TokenClaims =
        serde_json::from_str(json).expect("should deserialize old-format aud");
    assert!(
        matches!(&claims.aud, Audience::Single(a) if a == "hearth"),
        "old single-string aud should deserialize into Audience::Single"
    );
    assert!(claims.aud.contains("hearth"));
    assert!(!claims.aud.contains("other"));
}

#[test]
fn sec27_nbf_in_future_is_rejected() {
    let key = test_signing_key();
    let base_secs = 1_700_000_000_i64;

    let mut claims = test_claims(base_secs);
    claims.nbf = Some(base_secs + 120);
    let token = key.issue_token(&claims).expect("issue");

    let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
    let result = validate_token_with_time(&token, key.public_key_bytes(), now);
    assert!(
        matches!(result, Err(IdentityError::InvalidToken)),
        "token with nbf 120 s ahead must be rejected; got: {result:?}"
    );
}

#[test]
fn sec27_nbf_within_clock_skew_is_accepted() {
    let key = test_signing_key();
    let base_secs = 1_700_000_000_i64;

    let mut claims = test_claims(base_secs);
    claims.nbf = Some(base_secs + 30);
    let token = key.issue_token(&claims).expect("issue");

    let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
    let result = validate_token_with_time(&token, key.public_key_bytes(), now);
    assert!(
        result.is_ok(),
        "token with nbf within clock-skew must be accepted; got: {result:?}"
    );
}

#[test]
fn sec27_nbf_in_past_is_accepted() {
    let key = test_signing_key();
    let base_secs = 1_700_000_000_i64;

    let mut claims = test_claims(base_secs);
    claims.nbf = Some(base_secs - 300);
    let token = key.issue_token(&claims).expect("issue");

    let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
    let result = validate_token_with_time(&token, key.public_key_bytes(), now);
    assert!(
        result.is_ok(),
        "token with past nbf must be accepted; got: {result:?}"
    );
}

#[test]
fn sec27_absent_nbf_is_accepted() {
    let key = test_signing_key();
    let base_secs = 1_700_000_000_i64;

    let claims = test_claims(base_secs);
    let token = key.issue_token(&claims).expect("issue");

    let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
    let result = validate_token_with_time(&token, key.public_key_bytes(), now);
    assert!(
        result.is_ok(),
        "token without nbf must be accepted for backward compat; got: {result:?}"
    );
}

#[test]
fn sec27_issue_token_pair_access_always_has_jti() {
    let key = test_signing_key();
    let now = Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC);
    let config = TokenConfig::default();

    let pair = key
        .issue_token_pair(&IssueTokenRequest {
            amr: Vec::new(),
            sub: "user_abc",
            sid: "session_xyz",
            tid: "realm_123",
            oid: None,
            now,
            config: &config,
            issuer_override: None,
            roles: &[],
            groups: &[],
            org_slug: None,
            permissions: &[],
            custom: CustomClaims::new(),
            resource: None,
            dpop_jkt: None,
            scope: None,
            fid: None,
        })
        .expect("issue pair");

    let access_claims =
        verify_token_signature(pair.access_token(), key.public_key_bytes()).expect("valid");
    assert!(
        access_claims.jti.is_some(),
        "access token must always carry a JTI (HEA-SEC-27)"
    );
    assert!(
        !access_claims.jti.as_deref().unwrap_or("").is_empty(),
        "access token JTI must not be empty"
    );

    let pair2 = key
        .issue_token_pair(&IssueTokenRequest {
            amr: Vec::new(),
            sub: "user_abc",
            sid: "session_xyz",
            tid: "realm_123",
            oid: None,
            now,
            config: &config,
            issuer_override: None,
            roles: &[],
            groups: &[],
            org_slug: None,
            permissions: &[],
            custom: CustomClaims::new(),
            resource: None,
            dpop_jkt: None,
            scope: None,
            fid: None,
        })
        .expect("issue pair2");
    let second_access_claims =
        verify_token_signature(pair2.access_token(), key.public_key_bytes()).expect("valid");
    assert_ne!(
        access_claims.jti, second_access_claims.jti,
        "JTI must be unique across tokens with identical claims (collision would break revocation)"
    );
}

#[test]
fn audience_multi_serializes_as_array() {
    let uri = Uri::try_from("https://api.example.com".to_string()).expect("valid URI");
    let aud = Audience::with_resource("hearth", &uri);
    let json = serde_json::to_string(&aud).expect("serialize");
    assert!(
        json.starts_with('['),
        "multi-audience should serialize as JSON array, got: {json}"
    );
    assert!(json.contains("hearth"));
    assert!(json.contains("https://api.example.com"));
}

#[test]
fn rsa_signing_key_generates_and_round_trips() {
    let key = RsaSigningKey::generate("hearth-test", 30, SystemClock.now()).expect("generate");

    assert!(!key.pkcs8_bytes().is_empty(), "pkcs8 bytes empty");
    assert!(!key.cert_der().is_empty(), "cert DER empty");
    let reloaded =
        RsaSigningKey::from_pkcs8_and_cert(key.pkcs8_bytes(), key.cert_der()).expect("reload");
    assert_eq!(reloaded.key_id(), key.key_id(), "kid must be deterministic");

    let sig = key.sign(b"hello").expect("sign");
    assert_eq!(sig.len(), 256, "RSA-2048 produces 256-byte signatures");

    let jwk = key.to_jwk().expect("jwk");
    assert_eq!(jwk.kty, "RSA");
    assert_eq!(jwk.alg, "RS256");
    assert_eq!(jwk.kid, key.key_id());
    let n_b64 = jwk.n.as_deref().expect("modulus present");
    let e_b64 = jwk.e.as_deref().expect("exponent present");
    let n_raw = URL_SAFE_NO_PAD.decode(n_b64).expect("decode n");
    assert_eq!(n_raw.len(), 256, "RSA-2048 modulus is 256 bytes");
    assert_eq!(e_b64, "AQAB");
}

fn id_token_claims(now_secs: i64) -> TokenClaims {
    let mut claims = test_claims(now_secs);
    claims.token_type = ID_TOKEN_TYPE.to_string();
    claims.nonce = Some("n-0S6_WzA2Mj".to_string());
    claims.azp = Some("client-a".to_string());
    claims
}

fn jws_header(token: &str) -> serde_json::Value {
    let header_b64 = token.split('.').next().expect("header segment");
    let bytes = URL_SAFE_NO_PAD.decode(header_b64).expect("header b64");
    serde_json::from_slice(&bytes).expect("header json")
}

fn raw_rs256_jwt(key: &RsaIdTokenSigningKey, claims: &TokenClaims) -> String {
    let header = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": key.key_id()});
    raw_rs256_jwt_with_header(key, &header, claims)
}

fn raw_rs256_jwt_with_header(
    key: &RsaIdTokenSigningKey,
    header: &serde_json::Value,
    claims: &TokenClaims,
) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims"));
    let signing_input = format!("{header_b64}.{claims_b64}");
    let pair = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(key.pkcs8_bytes()).expect("pkcs8");
    let mut sig = vec![0u8; pair.public_modulus_len()];
    pair.sign(
        &aws_lc_rs::signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut sig,
    )
    .expect("sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

#[test]
fn rsa_id_token_key_size_is_rsa_3072() {
    assert_eq!(RSA_ID_TOKEN_MODULUS_BITS, 3072);
}

#[test]
fn rsa_id_token_key_follows_the_configured_size_and_publishes_an_rs256_jwk() {
    let key = RsaIdTokenSigningKey::generate().expect("generate");
    assert_eq!(
        key.modulus_bits(),
        RSA_ID_TOKEN_MODULUS_BITS,
        "new ID-token keys must have the configured modulus size"
    );

    let jwk = key.to_jwk().expect("jwk");
    assert_eq!(jwk.kty, "RSA");
    assert_eq!(jwk.alg, "RS256");
    assert_eq!(jwk.use_, "sig");
    assert_eq!(jwk.kid, key.key_id());
    assert_eq!(jwk.x_key_role.as_deref(), Some("id-token-signing"));
    assert!(jwk.crv.is_none() && jwk.x.is_none() && jwk.y.is_none());
    let n = URL_SAFE_NO_PAD
        .decode(jwk.n.as_deref().expect("n"))
        .expect("decode n");
    assert_eq!(
        n.len(),
        RSA_ID_TOKEN_MODULUS_BITS / 8,
        "n is the minimal big-endian modulus: no ASN.1 sign byte"
    );
    assert_eq!(jwk.e.as_deref(), Some("AQAB"));
}

#[test]
fn rsa_id_token_key_round_trips_through_pkcs8_with_a_stable_kid() {
    let key = RsaIdTokenSigningKey::generate().expect("generate");
    let reloaded = RsaIdTokenSigningKey::from_pkcs8(key.pkcs8_bytes()).expect("reload");
    assert_eq!(reloaded.key_id(), key.key_id(), "kid must survive a reload");
    assert_eq!(reloaded.to_jwk().expect("jwk"), key.to_jwk().expect("jwk"));

    let other = RsaIdTokenSigningKey::generate().expect("generate");
    assert_ne!(other.key_id(), key.key_id(), "distinct keys, distinct kids");
}

#[test]
fn rsa_id_token_key_refuses_non_rsa_material() {
    let ed25519 = test_signing_key();
    assert!(
        matches!(
            RsaIdTokenSigningKey::from_pkcs8(ed25519.pkcs8_bytes()),
            Err(IdentityError::SigningError { .. })
        ),
        "an Ed25519 PKCS#8 document must not load as an RSA ID-token key"
    );
    assert!(matches!(
        RsaIdTokenSigningKey::from_pkcs8(b"not a key"),
        Err(IdentityError::SigningError { .. })
    ));
}

#[test]
fn rs256_id_token_carries_rs256_header_and_verifies_against_its_jwk() {
    let key = RsaIdTokenSigningKey::generate().expect("generate");
    let claims = id_token_claims(1_700_000_000);
    let token = key.issue_id_token(&claims).expect("issue");

    let header = jws_header(&token);
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["kid"].as_str(), Some(key.key_id()));

    let verified = verify_rs256_id_token_signature(&token, key.public_key_der()).expect("verify");
    assert_eq!(verified, claims);

    let jwk = key.to_jwk().expect("jwk");
    let n = URL_SAFE_NO_PAD.decode(jwk.n.expect("n")).expect("n");
    let e = URL_SAFE_NO_PAD.decode(jwk.e.expect("e")).expect("e");
    let (signing_input, sig_b64) = token.rsplit_once('.').expect("jws");
    let sig = URL_SAFE_NO_PAD.decode(sig_b64).expect("sig");
    aws_lc_rs::signature::RsaPublicKeyComponents { n: &n, e: &e }
        .verify(
            &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            signing_input.as_bytes(),
            &sig,
        )
        .expect("the JWK alone must verify the ID token");
}

#[test]
fn rsa_id_token_key_refuses_to_sign_anything_but_an_id_token() {
    let key = RsaIdTokenSigningKey::generate().expect("generate");
    for token_type in ["access", "refresh", ""] {
        let mut claims = id_token_claims(1_700_000_000);
        claims.token_type = token_type.to_string();
        assert!(
            matches!(
                key.issue_id_token(&claims),
                Err(IdentityError::SigningError { .. })
            ),
            "an RSA key must never sign a {token_type:?} token"
        );
    }
}

#[test]
fn eddsa_verifiers_reject_an_rs256_id_token() {
    let rsa = RsaIdTokenSigningKey::generate().expect("generate");
    let ed = test_signing_key();
    let token = rsa
        .issue_id_token(&id_token_claims(1_700_000_000))
        .expect("issue");
    assert!(matches!(
        verify_token_signature(&token, ed.public_key_bytes()),
        Err(IdentityError::InvalidToken)
    ));
    assert!(matches!(
        validate_token_with_time(
            &token,
            ed.public_key_bytes(),
            Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC)
        ),
        Err(IdentityError::InvalidToken)
    ));
    assert!(matches!(
        verify_jwt_typed::<TokenClaims>(&token, ed.public_key_bytes(), Some("JWT")),
        Err(IdentityError::InvalidToken)
    ));
}

#[test]
fn rs256_verifier_rejects_eddsa_tampered_and_foreign_tokens() {
    let rsa = RsaIdTokenSigningKey::generate().expect("generate");
    let claims = id_token_claims(1_700_000_000);

    let ed_token = test_signing_key().issue_token(&claims).expect("issue");
    assert!(matches!(
        verify_rs256_id_token_signature(&ed_token, rsa.public_key_der()),
        Err(IdentityError::InvalidToken)
    ));

    let token = rsa.issue_id_token(&claims).expect("issue");
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let mut forged = claims.clone();
    forged.sub = "user_attacker".to_string();
    parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).expect("claims"));
    assert!(matches!(
        verify_rs256_id_token_signature(&parts.join("."), rsa.public_key_der()),
        Err(IdentityError::InvalidToken)
    ));

    let other = RsaIdTokenSigningKey::generate().expect("generate");
    assert!(matches!(
        verify_rs256_id_token_signature(&token, other.public_key_der()),
        Err(IdentityError::InvalidToken)
    ));
}

#[test]
fn rs256_verifier_rejects_a_validly_signed_non_id_token() {
    let rsa = RsaIdTokenSigningKey::generate().expect("generate");
    let mut claims = id_token_claims(1_700_000_000);
    claims.token_type = "access".to_string();
    let token = raw_rs256_jwt(&rsa, &claims);
    assert!(matches!(
        verify_rs256_id_token_signature(&token, rsa.public_key_der()),
        Err(IdentityError::InvalidToken)
    ));
}

#[test]
fn validate_token_with_time_accepts_nbf_at_the_clock_skew_edge() {
    let key = test_signing_key();
    let base_secs = 1_700_000_000_i64;
    let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);

    let mut claims = test_claims(base_secs);
    claims.nbf = Some(base_secs + CLOCK_SKEW_SECS);
    let at_edge = key.issue_token(&claims).expect("issue");
    validate_token_with_time(&at_edge, key.public_key_bytes(), now)
        .expect("an nbf at the clock-skew edge must be accepted");

    claims.nbf = Some(base_secs + CLOCK_SKEW_SECS + 1);
    let past_edge = key.issue_token(&claims).expect("issue");
    assert!(matches!(
        validate_token_with_time(&past_edge, key.public_key_bytes(), now),
        Err(IdentityError::InvalidToken)
    ));
}

#[test]
fn delegation_chain_lists_sub_then_actors_earliest_first() {
    let act = ActClaim {
        sub: "agent:B".to_string(),
        act: Some(Box::new(ActClaim {
            sub: "agent:A".to_string(),
            act: None,
        })),
    };
    assert_eq!(
        delegation_chain("user:U", Some(&act)),
        vec!["user:U", "agent:A", "agent:B"]
    );
    assert_eq!(delegation_chain("user:U", None), vec!["user:U"]);
}

#[test]
fn audience_resource_is_the_entry_that_is_not_hearths_own() {
    assert_eq!(Audience::single("hearth").resource("hearth"), None);
    assert_eq!(
        Audience::Multi(vec!["hearth".to_string()]).resource("hearth"),
        None
    );
    assert_eq!(
        Audience::Multi(vec![
            "hearth".to_string(),
            "https://api.example/".to_string()
        ])
        .resource("hearth"),
        Some("https://api.example/")
    );
    assert_eq!(
        Audience::single("https://api.example/").resource("hearth"),
        Some("https://api.example/")
    );
}

#[test]
fn rsa_id_token_key_of_the_minimum_size_loads() {
    let pair = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .expect("generate RSA-2048");
    assert_eq!(RSA_ID_TOKEN_MIN_MODULUS_BITS, 2048);
    RsaIdTokenSigningKey::from_pkcs8(&pair.serialize_der())
        .expect("a key of exactly the minimum size must load");
}

#[test]
fn rs256_verifier_refuses_a_header_with_another_typ() {
    let key = RsaIdTokenSigningKey::generate().expect("generate");
    let claims = id_token_claims(1_700_000_000);
    let control = raw_rs256_jwt_with_header(
        &key,
        &serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": key.key_id()}),
        &claims,
    );
    verify_rs256_id_token_signature(&control, key.public_key_der())
        .expect("control: the same token with typ JWT verifies");

    let other_typ = raw_rs256_jwt_with_header(
        &key,
        &serde_json::json!({"alg": "RS256", "typ": "at+jwt", "kid": key.key_id()}),
        &claims,
    );
    assert!(matches!(
        verify_rs256_id_token_signature(&other_typ, key.public_key_der()),
        Err(IdentityError::InvalidToken)
    ));
}

#[test]
fn a_header_type_that_contradicts_the_token_type_is_refused() {
    let key = test_signing_key();
    let mut claims = test_claims(1_700_000_000);
    for (token_type, header_type, accepted) in [
        ("access", "at+jwt", true),
        ("refresh", "rt+jwt", true),
        ("id_token", "JWT", true),
        ("capability", "cap+jwt", true),
        ("capability", "JWT", false),
        ("access", "JWT", false),
        ("refresh", "JWT", false),
        ("refresh", "at+jwt", false),
        ("access", "rt+jwt", false),
        ("id_token", "at+jwt", false),
        ("access", "aat+jwt", false),
        ("access", "AT+JWT", false),
        ("access", "unknown", false),
        ("access", "", false),
    ] {
        claims.token_type = token_type.to_string();
        let token = key.sign_jwt(&claims, header_type).expect("sign");
        let result = verify_token_signature(&token, key.public_key_bytes());
        assert_eq!(
            result.map(|c| c.token_type).ok().as_deref(),
            accepted.then_some(token_type),
            "token_type {token_type} under typ {header_type}"
        );
    }
}

#[test]
fn tokens_and_private_keys_do_not_show_in_debug_output() {
    let pair = TokenPair {
        access_token: "secret-access".to_string(),
        refresh_token: "secret-refresh".to_string(),
    };
    assert_eq!(
        format!("{pair:?}"),
        r#"TokenPair { access_token: "<redacted>", refresh_token: "<redacted>" }"#
    );
    let ed25519 = SigningKey::generate().expect("key");
    assert_eq!(
        format!("{ed25519:?}"),
        format!("SigningKey {{ key_id: {:?}, .. }}", ed25519.key_id())
    );
    let saml = RsaSigningKey::generate("saml", 1, SystemClock.now()).expect("key");
    assert_eq!(
        format!("{saml:?}"),
        format!("RsaSigningKey {{ key_id: {:?}, .. }}", saml.key_id())
    );
    let id_token = RsaIdTokenSigningKey::generate().expect("key");
    let shown = format!("{id_token:?}");
    assert!(shown.contains(id_token.key_id()), "{shown}");
    assert!(shown.ends_with(", .. }"), "{shown}");
}

#[test]
fn the_groups_of_an_organization_carry_its_slug() {
    let groups = ["admins".to_string(), "devs".to_string()];
    assert_eq!(
        groups_of_org("team", &groups),
        ["/team/admins", "/team/devs"]
    );
    assert_eq!(groups_of_org("team", &[]), [""; 0]);
}

#[test]
fn a_der_length_has_one_to_four_bytes_that_are_there() {
    for (input, read) in [
        (&[][..], None),
        (&[0x7F, 9], Some((0x7F, &[9][..]))),
        (&[0x80, 9], None),
        (&[0x81, 0xC8], Some((200, &[]))),
        (&[0x82, 1, 2, 9], Some((258, &[9]))),
        (&[0x82, 1], None),
        (&[0x84, 1, 2, 3, 4, 9], Some((0x0102_0304, &[9]))),
        (&[0x85, 0, 0, 0, 0, 1], None),
    ] {
        assert_eq!(der_take_length(input), read, "{input:?}");
    }
}

#[test]
fn a_sign_byte_is_taken_off_when_something_follows_it() {
    for (input, left) in [
        (&[0, 0x80][..], &[0x80][..]),
        (&[1, 0], &[1, 0]),
        (&[0], &[0]),
        (&[], &[]),
    ] {
        assert_eq!(strip_asn1_sign_byte(input), left);
    }
}

#[test]
fn a_new_certificate_counts_from_the_day_before() {
    let now = Timestamp::from_micros(1_800_000_000 * 1_000_000);
    let key = RsaSigningKey::generate("hearth-test", 30, now).expect("generate");
    let (_, certificate) =
        x509_parser::parse_x509_certificate(key.cert_der()).expect("certificate");
    let validity = certificate.validity();
    let day = 24 * 60 * 60;
    assert_eq!(validity.not_before.timestamp(), 1_800_000_000 - day);
    assert_eq!(validity.not_after.timestamp(), 1_800_000_000 + 30 * day);
}

#[test]
fn an_rsa_key_signs_the_logout_token_it_was_given() {
    let key = RsaIdTokenSigningKey::generate().expect("generate");
    let claims = LogoutTokenClaims::new(
        "https://issuer".to_string(),
        "user".to_string(),
        Audience::Single("client".to_string()),
        "sid".to_string(),
        "jti".to_string(),
        7,
    );
    let token = key.issue_logout_token(&claims).expect("sign");
    let header = jws_header(&token);
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], LOGOUT_TOKEN_TYPE);
    let body = token.split('.').nth(1).expect("claims");
    let body = URL_SAFE_NO_PAD.decode(body).expect("base64");
    assert_eq!(body, serde_json::to_vec(&claims).expect("claims"));
}
