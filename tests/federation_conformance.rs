use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hearth::core::{Clock, SystemClock};
use hearth::core::{IdpId, RealmId, Timestamp};
use hearth::identity::federation::{
    verify_id_token_claims, verify_jws, FederationSecret, IdTokenClaims, IdpConfig, IdpKind, Jwk,
    StateBag,
};
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::IdentityError;

fn verify_rs256(jwt: &str, key: &Jwk) -> Result<(), String> {
    let (signed, signature) = jwt.rsplit_once('.').expect("a signed token");
    verify_jws("RS256", key, signed, signature)
}

fn sample_cfg() -> IdpConfig {
    IdpConfig {
        id: IdpId::generate(),
        realm_id: RealmId::generate(),
        name: "upstream".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Upstream".to_string(),
        issuer: "https://idp.example".to_string(),
        authorization_endpoint: "https://idp.example/auth".to_string(),
        token_endpoint: "https://idp.example/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: Some("https://idp.example/jwks".to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "conformance-client".to_string(),
        client_secret: FederationSecret::new("s".to_string()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: IdpConfig::default_leeway_seconds(),
        sign_authn_requests: false,
        portal_sign_in: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        disabled: false,
        allow_new_users: false,
        apple: None,
        created_at: Timestamp::from_micros(0),
        updated_at: Timestamp::from_micros(0),
    }
}

fn bag_with_nonce(nonce: &str) -> StateBag {
    StateBag {
        state_token: "st".to_string(),
        realm_id: RealmId::generate(),
        idp_id: IdpId::generate(),
        nonce: nonce.to_string(),
        pkce_verifier: "v".to_string(),
        return_to: "/".to_string(),
        expires_at: Timestamp::from_micros(i64::MAX),
        apple_user_json: None,
        fresh: None,
        replaces: None,
    }
}

#[test]
fn rejects_mismatched_issuer() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: "https://wrong.example".to_string(),
        sub: "sub".into(),
        aud: Some(hearth::identity::federation::IdpAudience::One(
            cfg.client_id.clone(),
        )),
        azp: None,
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    assert!(matches!(
        verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_000),
        Err(IdentityError::FederationTokenVerificationFailed { .. })
    ));
}

#[test]
fn accepts_audience_as_string() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(hearth::identity::federation::IdpAudience::One(
            cfg.client_id.clone(),
        )),
        azp: None,
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_000).expect("aud=string");
}

#[test]
fn accepts_audience_as_array_containing_client() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(audience(serde_json::json!([
            "other",
            cfg.client_id.clone(),
            "still-other"
        ]))),
        azp: Some(cfg.client_id.clone()),
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_000).expect("aud=array");
}

#[test]
fn rejects_audience_array_without_client() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(audience(serde_json::json!(["a", "b"]))),
        azp: None,
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    assert!(matches!(
        verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_000),
        Err(IdentityError::FederationTokenVerificationFailed { .. })
    ));
}

#[test]
fn rejects_missing_nonce_when_expected() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("expected");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(hearth::identity::federation::IdpAudience::One(
            cfg.client_id.clone(),
        )),
        azp: None,
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: None,
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    assert!(matches!(
        verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_000),
        Err(IdentityError::FederationTokenVerificationFailed { .. })
    ));
}

#[test]
fn rejects_exp_past_skew_tolerance() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(hearth::identity::federation::IdpAudience::One(
            cfg.client_id.clone(),
        )),
        azp: None,
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    assert!(matches!(
        verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_120),
        Err(IdentityError::FederationTokenVerificationFailed { .. })
    ));
}

#[test]
fn accepts_exp_within_skew_tolerance() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(hearth::identity::federation::IdpAudience::One(
            cfg.client_id.clone(),
        )),
        azp: None,
        nbf: None,
        exp: 2_000_000_000,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_030).expect("within skew");
}

#[test]
fn rejects_nbf_in_the_future_past_skew() {
    let cfg = sample_cfg();
    let bag = bag_with_nonce("n");
    let claims = IdTokenClaims {
        iss: cfg.issuer.clone(),
        sub: "sub".into(),
        aud: Some(hearth::identity::federation::IdpAudience::One(
            cfg.client_id.clone(),
        )),
        azp: None,
        nbf: Some(2_000_000_120),
        exp: 2_000_000_600,
        iat: Some(2_000_000_000 - 60),
        auth_time: None,
        nonce: Some("n".into()),
        email: None,
        email_verified: None,
        name: None,
        picture: None,
        given_name: None,
        family_name: None,
    };
    assert!(matches!(
        verify_id_token_claims(&claims, &cfg, &bag, 2_000_000_000),
        Err(IdentityError::FederationTokenVerificationFailed { .. })
    ));
}

#[test]
fn rs256_signature_verify_round_trip() {
    let signing_key =
        RsaSigningKey::generate("rs256-roundtrip", 1, SystemClock.now()).expect("generate rsa key");
    let pub_jwk = signing_key.to_jwk().expect("jwk");
    let rsa_jwk = Jwk {
        kty: "RSA".into(),
        alg: Some("RS256".into()),
        kid: Some("test-key-1".into()),
        n: pub_jwk.n,
        e: pub_jwk.e,
        x: None,
        crv: None,
        y: None,
    };

    let header = r#"{"alg":"RS256","typ":"JWT","kid":"test-key-1"}"#;
    let payload =
        r#"{"iss":"https://idp.example","sub":"alice","aud":"c","exp":9999999999,"nonce":"n"}"#;
    let header_b64 = URL_SAFE_NO_PAD.encode(header.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signature = signing_key
        .sign(signing_input.as_bytes())
        .expect("sign rs256");

    let sig_b64 = URL_SAFE_NO_PAD.encode(&signature);
    let jwt = format!("{signing_input}.{sig_b64}");

    verify_rs256(&jwt, &rsa_jwk).expect("valid RS256 signature");

    let mut tampered = signature.clone();
    tampered[0] ^= 0x01;
    let bad_sig_b64 = URL_SAFE_NO_PAD.encode(&tampered);
    let bad_jwt = format!("{signing_input}.{bad_sig_b64}");
    verify_rs256(&bad_jwt, &rsa_jwk).expect_err("refused");

    let other_key =
        RsaSigningKey::generate("rs256-other", 1, SystemClock.now()).expect("another key");
    let other_jwk = other_key.to_jwk().expect("other jwk");
    let other_rsa_jwk = Jwk {
        kty: "RSA".into(),
        alg: Some("RS256".into()),
        kid: Some("test-key-1".into()),
        n: other_jwk.n,
        e: other_jwk.e,
        x: None,
        crv: None,
        y: None,
    };
    verify_rs256(&jwt, &other_rsa_jwk).expect_err("refused");
}

#[test]
fn rs256_rejects_non_rsa_jwk() {
    let jwk = Jwk {
        kty: "EC".into(),
        alg: Some("ES256".into()),
        kid: Some("k".into()),
        n: None,
        e: None,
        x: None,
        crv: None,
        y: None,
    };
    let dummy_jwt = "aGVhZGVy.cGF5bG9hZA.c2ln";
    verify_rs256(dummy_jwt, &jwk).expect_err("refused");
}

#[test]
fn rs256_rejects_jwk_missing_components() {
    let jwk = Jwk {
        kty: "RSA".into(),
        alg: Some("RS256".into()),
        kid: Some("k".into()),
        n: None,
        e: Some("AQAB".into()),
        x: None,
        crv: None,
        y: None,
    };
    let dummy_jwt = "aGVhZGVy.cGF5bG9hZA.c2ln";
    verify_rs256(dummy_jwt, &jwk).expect_err("refused");
}

fn audience(value: serde_json::Value) -> hearth::identity::federation::IdpAudience {
    serde_json::from_value(value).expect("audience")
}
