use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{ClientId, Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    AuthorizationRequest, AuthorizationResponse, CodeChallengeMethod, CreateRealmRequest,
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityError,
    PushedAuthorizationRequest, RegisterClientRequest, ResponseMode,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const EPOCH_MICROS: i64 = 1_700_000_000 * 1_000_000;
const REDIRECT_URI: &str = "https://example.com/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const TEST_KID: &str = "jar-test-key-1";

struct TestEnv {
    engine: EmbeddedIdentityEngine,
    realm: RealmId,
    issuer: String,
    _dir: tempfile::TempDir,
}

fn setup() -> TestEnv {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    );
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(EPOCH_MICROS)));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    )) as Arc<dyn AuditEngine>;
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit,
    )
    .expect("engine");

    let realm_record = engine
        .create_realm(&CreateRealmRequest {
            name: format!("jar-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let realm = realm_record.id().clone();

    let issuer = format!("https://hearth.local/realms/{}", realm_record.name());

    TestEnv {
        engine,
        realm,
        issuer,
        _dir: dir,
    }
}

fn generate_ed25519() -> (Vec<u8>, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("from_pkcs8");
    let pub_bytes = pair.public_key().as_ref().to_vec();
    (pkcs8.as_ref().to_vec(), pub_bytes)
}

fn jwks_json(pub_bytes: &[u8]) -> String {
    let x = URL_SAFE_NO_PAD.encode(pub_bytes);
    format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"{TEST_KID}","x":"{x}"}}]}}"#
    )
}

fn sign_jar(
    pkcs8_bytes: &[u8],
    client_id: &str,
    issuer: &str,
    override_alg: Option<&str>,
    override_aud: Option<&str>,
    override_exp: Option<i64>,
    jti: Option<&str>,
    nbf: Option<i64>,
) -> String {
    let mut claims = jar_claims(client_id, issuer, jti);
    if let Some(aud) = override_aud {
        claims["aud"] = serde_json::Value::String(aud.to_string());
    }
    if let Some(exp) = override_exp {
        claims["exp"] = serde_json::Value::Number(exp.into());
    }
    if let Some(n) = nbf {
        claims["nbf"] = serde_json::Value::Number(n.into());
    }
    sign_jar_claims(pkcs8_bytes, override_alg.unwrap_or("EdDSA"), &claims)
}

fn jar_claims(client_id: &str, issuer: &str, jti: Option<&str>) -> serde_json::Value {
    let exp = EPOCH_MICROS / 1_000_000 + 3600;
    let iat = EPOCH_MICROS / 1_000_000;
    let pkce_challenge = {
        use data_encoding::BASE64URL_NOPAD;
        BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes())
                .as_ref(),
        )
    };
    let mut claims = serde_json::json!({
        "iss": client_id,
        "aud": issuer,
        "exp": exp,
        "iat": iat,
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "test-state-jar",
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256"
    });
    if let Some(j) = jti {
        claims["jti"] = serde_json::Value::String(j.to_string());
    }
    claims
}

fn sign_jar_claims(pkcs8_bytes: &[u8], alg: &str, claims: &serde_json::Value) -> String {
    let header = serde_json::json!({
        "alg": alg,
        "kid": TEST_KID
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("serialize header"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serialize claims"));
    let signing_input = format!("{header_b64}.{claims_b64}");

    let pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes).expect("from_pkcs8");
    let sig = pair.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

    format!("{signing_input}.{sig_b64}")
}

fn register_client_with_jwks(env: &TestEnv, jwks: &str) -> hearth::identity::OAuthClient {
    env.engine
        .register_client(
            &env.realm,
            &RegisterClientRequest {
                client_name: "JAR Test Client".to_string(),
                redirect_uris: vec![REDIRECT_URI.to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                jwks: Some(jwks.to_string()),
                ..Default::default()
            },
        )
        .expect("register client")
}

fn par_with_jar(client_id: hearth::core::ClientId, jar_jwt: String) -> PushedAuthorizationRequest {
    PushedAuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id,
        redirect_uri: REDIRECT_URI.to_string(),
        scope: "openid".to_string(),
        state: "outer-state-ignored".to_string(),
        resource: None,
        response_type: "code".to_string(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        request: Some(jar_jwt),
        response_mode: None,
        prompt: None,
        max_age: None,
        id_token_hint: None,
        login_hint: None,
    }
}

#[test]
fn jar_valid_signed_request_object_accepted() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("jti-valid-1"),
        None,
    );
    let req = par_with_jar(client_id, jar);

    let resp = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect("valid JAR must be accepted");

    assert!(
        resp.request_uri
            .starts_with("urn:ietf:params:oauth:request_uri:"),
        "request_uri must use the correct URN prefix"
    );
    assert_eq!(resp.expires_in, 90, "PAR TTL should be 90 s");
}

#[test]
fn jar_tampered_signature_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("jti-tampered-1"),
        None,
    );

    let parts: Vec<&str> = jar.split('.').collect();
    let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).expect("decode sig");
    let last = sig.last_mut().expect("non-empty sig");
    *last ^= 0xFF;
    let bad_sig = URL_SAFE_NO_PAD.encode(&sig);
    let tampered = format!("{}.{}.{}", parts[0], parts[1], bad_sig);

    drop(parts);

    let req = par_with_jar(client_id, tampered);
    let err = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect_err("tampered JAR must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar, got {err:?}"
    );
}

#[test]
fn jar_alg_none_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        Some("none"),
        None,
        None,
        Some("jti-none-1"),
        None,
    );
    let parts: Vec<&str> = jar.split('.').collect();
    let none_jwt = format!("{}.{}.", parts[0], parts[1]);

    let req = par_with_jar(client_id, none_jwt);
    let err = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect_err("alg:none JAR must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for alg:none, got {err:?}"
    );
}

#[test]
fn jar_wrong_aud_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        Some("https://attacker.example/"),
        None,
        Some("jti-wrong-aud-1"),
        None,
    );
    let req = par_with_jar(client_id, jar);

    let err = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect_err("wrong-aud JAR must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for wrong aud, got {err:?}"
    );
}

#[test]
fn jar_expired_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let past_exp = EPOCH_MICROS / 1_000_000 - 1;
    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        Some(past_exp),
        Some("jti-expired-1"),
        None,
    );
    let req = par_with_jar(client_id, jar);

    let err = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect_err("expired JAR must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for expired token, got {err:?}"
    );
}

#[test]
fn jar_missing_jti_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar(&pkcs8, &cid_str, &env.issuer, None, None, None, None, None);
    let req = par_with_jar(client_id, jar);

    let err = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect_err("JAR without jti must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for missing jti, got {err:?}"
    );
}

#[test]
fn jar_jti_replay_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar1 = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("replay-jti-1"),
        None,
    );
    let req1 = par_with_jar(client_id.clone(), jar1);
    env.engine
        .push_authorization_request(&env.realm, &req1)
        .expect("first JAR with this jti must be accepted");

    let jar2 = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("replay-jti-1"),
        None,
    );
    let req2 = par_with_jar(client_id, jar2);
    let err = env
        .engine
        .push_authorization_request(&env.realm, &req2)
        .expect_err("replayed jti must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for replayed jti, got {err:?}"
    );
}

#[test]
fn jar_jti_is_accepted_once_under_concurrency() {
    const RACERS: usize = 8;
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    for round in 0..5 {
        let jti = format!("concurrent-jti-{round}");
        let jar = sign_jar(
            &pkcs8,
            &cid_str,
            &env.issuer,
            None,
            None,
            None,
            Some(&jti),
            None,
        );
        let barrier = std::sync::Barrier::new(RACERS);
        let wins = std::thread::scope(|s| {
            let handles: Vec<_> = (0..RACERS)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        env.engine.verify_jar(&env.realm, &client_id, &jar).is_ok()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("racer"))
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(wins, 1, "round {round}: one jti, {wins} accepted");
    }
}

#[test]
fn jar_nbf_in_future_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let future_nbf = EPOCH_MICROS / 1_000_000 + 60;
    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("jti-nbf-1"),
        Some(future_nbf),
    );
    let req = par_with_jar(client_id, jar);

    let err = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect_err("JAR with future nbf must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for future nbf, got {err:?}"
    );
}

#[test]
fn jar_nbf_equal_to_now_accepted() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("jti-nbf-now-1"),
        Some(EPOCH_MICROS / 1_000_000),
    );
    env.engine
        .push_authorization_request(&env.realm, &par_with_jar(client_id, jar))
        .expect("JAR with nbf equal to now must be accepted");
}

#[test]
fn jar_aud_array_must_contain_the_issuer() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let push = |aud: serde_json::Value, jti: &str| {
        let mut claims = jar_claims(&cid_str, &env.issuer, Some(jti));
        claims["aud"] = aud;
        let jar = sign_jar_claims(&pkcs8, "EdDSA", &claims);
        env.engine
            .push_authorization_request(&env.realm, &par_with_jar(client_id.clone(), jar))
    };

    push(
        serde_json::json!(["https://other.example.com", env.issuer]),
        "jti-aud-array-1",
    )
    .expect("an aud array that contains the issuer must be accepted");
    let err = push(
        serde_json::json!(["https://other.example.com"]),
        "jti-aud-array-2",
    )
    .expect_err("an aud array without the issuer must be rejected");
    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for an aud array without the issuer, got {err:?}"
    );
}

#[test]
fn jar_wrong_crv_rejected() {
    let env = setup();
    let (_pkcs8, pub_bytes) = generate_ed25519();

    let x = URL_SAFE_NO_PAD.encode(&pub_bytes);
    let bad_crv_jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed448","alg":"EdDSA","kid":"{TEST_KID}","x":"{x}"}}]}}"#
    );
    let err = env
        .engine
        .register_client(
            &env.realm,
            &RegisterClientRequest {
                client_name: "JAR Test Client".to_string(),
                redirect_uris: vec![REDIRECT_URI.to_string()],
                grant_types: vec!["authorization_code".to_string()],
                jwks: Some(bad_crv_jwks),
                ..Default::default()
            },
        )
        .expect_err("an EdDSA JWK with crv=Ed448 must be refused");
    assert!(
        matches!(err, IdentityError::InvalidInput { ref reason } if reason.contains("jwks")),
        "expected an invalid-jwks refusal for crv=Ed448, got {err:?}"
    );
}

const ES256_KID: &str = "jar-test-ec-key";

fn generate_es256() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("es256 keygen");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .expect("es256 from_pkcs8");
    let pub_bytes = pair.public_key().as_ref().to_vec();
    assert_eq!(pub_bytes.len(), 65, "P-256 public key must be 65 bytes");
    assert_eq!(pub_bytes[0], 0x04, "must be uncompressed point");
    (
        pkcs8.as_ref().to_vec(),
        pub_bytes[1..33].to_vec(),
        pub_bytes[33..65].to_vec(),
    )
}

fn jwks_json_es256(x: &[u8], y: &[u8]) -> String {
    let xb64 = URL_SAFE_NO_PAD.encode(x);
    let yb64 = URL_SAFE_NO_PAD.encode(y);
    format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","alg":"ES256","kid":"{ES256_KID}","x":"{xb64}","y":"{yb64}"}}]}}"#
    )
}

fn sign_jar_es256(pkcs8_bytes: &[u8], client_id: &str, issuer: &str, jti: &str) -> String {
    use aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let rng = SystemRandom::new();
    let exp = EPOCH_MICROS / 1_000_000 + 3600;
    let iat = EPOCH_MICROS / 1_000_000;
    let pkce_challenge = {
        use data_encoding::BASE64URL_NOPAD;
        BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes())
                .as_ref(),
        )
    };
    let header = serde_json::json!({"alg": "ES256", "kid": ES256_KID});
    let claims = serde_json::json!({
        "iss": client_id, "aud": issuer, "exp": exp, "iat": iat, "jti": jti,
        "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT_URI,
        "scope": "openid", "state": "test-state-es256",
        "code_challenge": pkce_challenge, "code_challenge_method": "S256",
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let signing_input = format!("{h_b64}.{c_b64}");

    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_bytes)
        .expect("from_pkcs8");
    let sig = pair.sign(&rng, signing_input.as_bytes()).expect("sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

const RS256_KID: &str = "jar-test-rsa-key";

struct Rs256TestKey {
    pkcs8: Vec<u8>,
    n_b64: String,
    e_b64: String,
}

fn generate_rs256() -> Rs256TestKey {
    let keypair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("rsa keygen");
    let pkcs8 = keypair.serialize_der();
    let signer = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&pkcs8).expect("from_pkcs8");
    let (n_bytes, e_bytes) = pkcs1_public_key_components(signer.public_key().as_ref());
    Rs256TestKey {
        pkcs8,
        n_b64: URL_SAFE_NO_PAD.encode(&n_bytes),
        e_b64: URL_SAFE_NO_PAD.encode(&e_bytes),
    }
}

fn jwks_json_rs256(n_b64: &str, e_b64: &str) -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","alg":"RS256","kid":"{RS256_KID}","n":"{n_b64}","e":"{e_b64}"}}]}}"#
    )
}

fn sign_jar_rs256(pkcs8_bytes: &[u8], client_id: &str, issuer: &str, jti: &str) -> String {
    let rng = SystemRandom::new();
    let exp = EPOCH_MICROS / 1_000_000 + 3600;
    let iat = EPOCH_MICROS / 1_000_000;
    let pkce_challenge = {
        use data_encoding::BASE64URL_NOPAD;
        BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes())
                .as_ref(),
        )
    };
    let header = serde_json::json!({"alg": "RS256", "kid": RS256_KID});
    let claims = serde_json::json!({
        "iss": client_id, "aud": issuer, "exp": exp, "iat": iat, "jti": jti,
        "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT_URI,
        "scope": "openid", "state": "test-state-rs256",
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let signing_input = format!("{h_b64}.{c_b64}");

    let signer = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(pkcs8_bytes).expect("from_pkcs8");
    let mut sig = vec![0u8; signer.public_modulus_len()];
    signer
        .sign(
            &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            &rng,
            signing_input.as_bytes(),
            &mut sig,
        )
        .expect("rsa sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig))
}

fn pkcs1_public_key_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn take(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (t, rest) = input.split_first()?;
        if *t != tag {
            return None;
        }
        let (b0, rest) = rest.split_first()?;
        let (len, rest) = if *b0 & 0x80 == 0 {
            (usize::from(*b0), rest)
        } else {
            let n = usize::from(*b0 & 0x7F);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            let mut l: usize = 0;
            for b in &rest[..n] {
                l = (l << 8) | usize::from(*b);
            }
            (l, &rest[n..])
        };
        if rest.len() < len {
            return None;
        }
        Some((&rest[..len], &rest[len..]))
    }
    fn strip(b: &[u8]) -> &[u8] {
        match b.split_first() {
            Some((0x00, rest)) if !rest.is_empty() => rest,
            _ => b,
        }
    }
    let (body, _) = take(der, 0x30).unwrap();
    let (n_raw, rest) = take(body, 0x02).unwrap();
    let (e_raw, _) = take(rest, 0x02).unwrap();
    (strip(n_raw).to_vec(), strip(e_raw).to_vec())
}

const PS256_KID: &str = "jar-test-rsa-pss-key";

fn generate_ps256() -> Rs256TestKey {
    let keypair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("rsa keygen");
    let pkcs8 = keypair.serialize_der();
    let signer = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&pkcs8).expect("from_pkcs8");
    let (n_bytes, e_bytes) = pkcs1_public_key_components(signer.public_key().as_ref());
    Rs256TestKey {
        pkcs8,
        n_b64: URL_SAFE_NO_PAD.encode(&n_bytes),
        e_b64: URL_SAFE_NO_PAD.encode(&e_bytes),
    }
}

fn jwks_json_ps256(n_b64: &str, e_b64: &str) -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","alg":"PS256","kid":"{PS256_KID}","n":"{n_b64}","e":"{e_b64}"}}]}}"#
    )
}

fn sign_jar_ps256(pkcs8_bytes: &[u8], client_id: &str, issuer: &str, jti: &str) -> String {
    let rng = SystemRandom::new();
    let exp = EPOCH_MICROS / 1_000_000 + 3600;
    let iat = EPOCH_MICROS / 1_000_000;
    let pkce_challenge = {
        use data_encoding::BASE64URL_NOPAD;
        BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes())
                .as_ref(),
        )
    };
    let header = serde_json::json!({"alg": "PS256", "kid": PS256_KID});
    let claims = serde_json::json!({
        "iss": client_id, "aud": issuer, "exp": exp, "iat": iat, "jti": jti,
        "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT_URI,
        "scope": "openid", "state": "test-state-ps256",
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let signing_input = format!("{h_b64}.{c_b64}");

    let signer = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(pkcs8_bytes).expect("from_pkcs8");
    let mut sig = vec![0u8; signer.public_modulus_len()];
    signer
        .sign(
            &aws_lc_rs::signature::RSA_PSS_SHA256,
            &rng,
            signing_input.as_bytes(),
            &mut sig,
        )
        .expect("rsa-pss sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig))
}

fn create_test_user(env: &TestEnv) -> UserId {
    env.engine
        .create_user(
            &env.realm,
            &CreateUserRequest {
                email: format!("jar-direct-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "JAR Direct Test User".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create test user")
        .id()
        .clone()
}

fn authorize_direct_with_jar(
    env: &TestEnv,
    user_id: &UserId,
    client_id: &ClientId,
    jar_jwt: String,
) -> Result<AuthorizationResponse, IdentityError> {
    env.engine.issue_authorization_code(
        &env.realm,
        user_id,
        client_id,
        REDIRECT_URI,
        "openid",
        "outer-state-ignored",
        None,
        None,
        None,
        vec![],
        None,
        Some(jar_jwt),
    )
}

#[test]
fn jar_direct_authorize_eddsa_accepted() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("jti-direct-eddsa-1"),
        None,
    );
    let resp = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect("valid EdDSA JAR on direct path must succeed");

    assert!(
        !resp.code().is_empty(),
        "authorization code must be non-empty"
    );
    assert_eq!(
        resp.state(),
        "test-state-jar",
        "state must come from the JAR"
    );
}

#[test]
fn jar_direct_authorize_es256_accepted() {
    let env = setup();
    let (pkcs8, x, y) = generate_es256();
    let jwks = jwks_json_es256(&x, &y);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let jar = sign_jar_es256(&pkcs8, &cid_str, &env.issuer, "jti-direct-es256-1");
    let resp = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect("valid ES256 JAR on direct path must succeed");

    assert!(
        !resp.code().is_empty(),
        "authorization code must be non-empty"
    );
    assert_eq!(
        resp.state(),
        "test-state-es256",
        "state must come from the JAR"
    );
}

#[test]
fn jar_direct_authorize_rs256_accepted() {
    let env = setup();
    let rs256 = generate_rs256();
    let jwks = jwks_json_rs256(&rs256.n_b64, &rs256.e_b64);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let jar = sign_jar_rs256(&rs256.pkcs8, &cid_str, &env.issuer, "jti-direct-rs256-1");
    let resp = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect("valid RS256 JAR on direct path must succeed");

    assert!(
        !resp.code().is_empty(),
        "authorization code must be non-empty"
    );
    assert_eq!(
        resp.state(),
        "test-state-rs256",
        "state must come from the JAR"
    );
}

#[test]
fn jar_direct_alg_none_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        Some("none"),
        None,
        None,
        Some("jti-direct-none-1"),
        None,
    );
    let parts: Vec<&str> = jar.split('.').collect();
    let none_jwt = format!("{}.{}.", parts[0], parts[1]);

    let err = authorize_direct_with_jar(&env, &user_id, &client_id, none_jwt)
        .expect_err("alg:none on direct path must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for alg:none, got {err:?}"
    );
}

#[test]
fn jar_direct_expired_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let past_exp = EPOCH_MICROS / 1_000_000 - 1;
    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        Some(past_exp),
        Some("jti-direct-exp-1"),
        None,
    );
    let err = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect_err("expired JAR on direct path must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for expired token, got {err:?}"
    );
}

#[test]
fn jar_direct_client_id_mismatch_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let jwks = jwks_json(&pub_bytes);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let outer_cid = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let exp = EPOCH_MICROS / 1_000_000 + 3600;
    let iat = EPOCH_MICROS / 1_000_000;
    let pkce_challenge = {
        use data_encoding::BASE64URL_NOPAD;
        BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes())
                .as_ref(),
        )
    };
    let header = serde_json::json!({"alg": "EdDSA", "kid": TEST_KID});
    let claims = serde_json::json!({
        "iss": outer_cid,
        "aud": &env.issuer,
        "exp": exp, "iat": iat,
        "jti": "jti-direct-mismatch-1",
        "client_id": "client_that_does_not_match",
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "test-state-mismatch",
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
    });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let c_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let signing_input = format!("{h_b64}.{c_b64}");
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).expect("from_pkcs8");
    let sig = pair.sign(signing_input.as_bytes());
    let mismatch_jar = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));

    let err = authorize_direct_with_jar(&env, &user_id, &client_id, mismatch_jar)
        .expect_err("JAR client_id claim mismatch must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for client_id mismatch, got {err:?}"
    );
}

#[test]
fn jar_direct_missing_jwks_rejected() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = env
        .engine
        .register_client(
            &env.realm,
            &RegisterClientRequest {
                client_name: "No-JWKS Client".to_string(),
                redirect_uris: vec![REDIRECT_URI.to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                jwks: None,
                ..Default::default()
            },
        )
        .expect("register client");
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let _ = pub_bytes;
    let jar = sign_jar(
        &pkcs8,
        &cid_str,
        &env.issuer,
        None,
        None,
        None,
        Some("jti-direct-nojwks-1"),
        None,
    );
    let err = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect_err("JAR for client without JWKS must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for missing JWKS, got {err:?}"
    );
}

#[test]
fn jar_direct_authorize_ps256_accepted() {
    let env = setup();
    let ps256 = generate_ps256();
    let jwks = jwks_json_ps256(&ps256.n_b64, &ps256.e_b64);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let jar = sign_jar_ps256(&ps256.pkcs8, &cid_str, &env.issuer, "jti-direct-ps256-1");
    let resp = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect("valid PS256 JAR on direct path must succeed");

    assert!(
        !resp.code().is_empty(),
        "authorization code must be non-empty"
    );
    assert_eq!(
        resp.state(),
        "test-state-ps256",
        "state must come from the JAR"
    );
}

#[test]
fn jar_ps256_wrong_key_rejected() {
    let env = setup();
    let signing_key = generate_ps256();
    let registered_key = generate_ps256();
    let jwks = jwks_json_ps256(&registered_key.n_b64, &registered_key.e_b64);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();
    let user_id = create_test_user(&env);

    let jar = sign_jar_ps256(
        &signing_key.pkcs8,
        &cid_str,
        &env.issuer,
        "jti-ps256-wrong-1",
    );
    let err = authorize_direct_with_jar(&env, &user_id, &client_id, jar)
        .expect_err("PS256 JAR signed with wrong key must be rejected");

    assert!(
        matches!(err, IdentityError::InvalidJar { .. }),
        "expected InvalidJar for wrong PS256 key, got {err:?}"
    );
}

#[test]
fn jar_par_ps256_accepted() {
    let env = setup();
    let ps256 = generate_ps256();
    let jwks = jwks_json_ps256(&ps256.n_b64, &ps256.e_b64);
    let client = register_client_with_jwks(&env, &jwks);
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let jar = sign_jar_ps256(&ps256.pkcs8, &cid_str, &env.issuer, "jti-par-ps256-1");
    let req = par_with_jar(client_id, jar);

    let resp = env
        .engine
        .push_authorization_request(&env.realm, &req)
        .expect("valid PS256 JAR on PAR path must succeed");

    assert!(
        resp.request_uri
            .starts_with("urn:ietf:params:oauth:request_uri:"),
        "request_uri must use the correct URN prefix"
    );
    assert_eq!(resp.expires_in, 90, "PAR TTL should be 90 s");
}

fn sign_jar_with_redirect(
    pkcs8_bytes: &[u8],
    client_id: &str,
    issuer: &str,
    jti: &str,
    jar_redirect_uri: &str,
) -> String {
    sign_jar_with_claims(
        pkcs8_bytes,
        client_id,
        issuer,
        jti,
        &serde_json::json!({ "redirect_uri": jar_redirect_uri }),
    )
}

fn sign_jar_with_claims(
    pkcs8_bytes: &[u8],
    client_id: &str,
    issuer: &str,
    jti: &str,
    extra: &serde_json::Value,
) -> String {
    use data_encoding::BASE64URL_NOPAD;

    let header = serde_json::json!({ "alg": "EdDSA", "kid": TEST_KID });
    let pkce_challenge = BASE64URL_NOPAD.encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes()).as_ref(),
    );
    let mut claims = serde_json::json!({
        "iss": client_id,
        "aud": issuer,
        "exp": EPOCH_MICROS / 1_000_000 + 3600,
        "iat": EPOCH_MICROS / 1_000_000,
        "jti": jti,
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "state": "jar-state",
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
    });
    for (k, v) in extra.as_object().expect("extra claims object") {
        claims[k] = v.clone();
    }

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let signing_input = format!("{header_b64}.{claims_b64}");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes).expect("from_pkcs8");
    let sig_b64 = URL_SAFE_NO_PAD.encode(pair.sign(signing_input.as_bytes()).as_ref());
    format!("{signing_input}.{sig_b64}")
}

#[test]
fn authorization_response_reports_the_jar_redirect_uri_not_the_outer_one() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let client_id = client.client_id().clone();
    let cid_str = client_id.as_uuid().to_string();

    let user = env
        .engine
        .create_user(
            &env.realm,
            &CreateUserRequest {
                email: "jar-user@example.com".to_string(),
                display_name: "JAR User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    let jar = sign_jar_with_redirect(
        &pkcs8,
        &cid_str,
        &env.issuer,
        "jti-redirect-1",
        REDIRECT_URI,
    );

    const ATTACKER_URI: &str = "https://evil.example.com/steal";
    let req = AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client_id.clone(),
        redirect_uri: ATTACKER_URI.to_string(),
        scope: "openid".to_string(),
        state: "outer-state".to_string(),
        resource: None,
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: Some(jar),
    };

    let resp: AuthorizationResponse = env
        .engine
        .authorize(&env.realm, &req)
        .expect("a JAR naming a registered redirect_uri must authorize");

    assert_eq!(
        resp.redirect_uri(),
        REDIRECT_URI,
        "the response must name the JAR's validated redirect_uri"
    );
    assert_ne!(
        resp.redirect_uri(),
        ATTACKER_URI,
        "the unvalidated outer redirect_uri must never be the delivery target"
    );
    assert_eq!(resp.state(), "jar-state");
}

#[test]
fn authorization_response_reports_the_outer_redirect_uri_without_a_jar() {
    let env = setup();
    let (_pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let user = env
        .engine
        .create_user(
            &env.realm,
            &CreateUserRequest {
                email: "plain-user@example.com".to_string(),
                display_name: "Plain User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    use data_encoding::BASE64URL_NOPAD;
    let challenge = BASE64URL_NOPAD.encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, PKCE_VERIFIER.as_bytes()).as_ref(),
    );

    let req = AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client.client_id().clone(),
        redirect_uri: REDIRECT_URI.to_string(),
        scope: "openid".to_string(),
        state: "plain-state".to_string(),
        resource: None,
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: Some(challenge),
        code_challenge_method: Some(CodeChallengeMethod::S256),
        nonce: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: None,
    };

    let resp = env.engine.authorize(&env.realm, &req).expect("authorize");
    assert_eq!(resp.redirect_uri(), REDIRECT_URI);
}

fn jar_only_request(
    env: &TestEnv,
    client: &hearth::identity::OAuthClient,
    jar: String,
    email: &str,
) -> AuthorizationRequest {
    let user = env
        .engine
        .create_user(
            &env.realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "JAR response mode user".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    AuthorizationRequest {
        dpop_jkt: None,
        organization: None,
        client_id: client.client_id().clone(),
        redirect_uri: REDIRECT_URI.to_string(),
        scope: "openid".to_string(),
        state: "outer-state".to_string(),
        resource: None,
        response_type: "code".to_string(),
        user_id: user.id().clone(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        amr_values: Vec::new(),
        response_mode: None,
        request: Some(jar),
    }
}

#[test]
fn authorize_uses_the_jar_response_mode() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let cid = client.client_id().as_uuid().to_string();
    let jar = sign_jar_with_claims(
        &pkcs8,
        &cid,
        &env.issuer,
        "jti-response-mode-1",
        &serde_json::json!({ "response_mode": "fragment" }),
    );
    let req = jar_only_request(&env, &client, jar, "jar-rmode-1@example.com");

    let resp = env.engine.authorize(&env.realm, &req).expect("authorize");
    assert_eq!(
        resp.response_mode(),
        &ResponseMode::Fragment,
        "the JAR's response_mode decides how the code is delivered"
    );
}

#[test]
fn authorize_refuses_an_unsupported_jar_response_mode() {
    let env = setup();
    let (pkcs8, pub_bytes) = generate_ed25519();
    let client = register_client_with_jwks(&env, &jwks_json(&pub_bytes));
    let cid = client.client_id().as_uuid().to_string();
    for (i, mode) in ["query.jwt", "jwt", "form_post", "unknown_mode"]
        .iter()
        .enumerate()
    {
        let jar = sign_jar_with_claims(
            &pkcs8,
            &cid,
            &env.issuer,
            &format!("jti-response-mode-bad-{i}"),
            &serde_json::json!({ "response_mode": mode }),
        );
        let req = jar_only_request(
            &env,
            &client,
            jar,
            &format!("jar-rmode-bad-{i}@example.com"),
        );
        let result = env.engine.authorize(&env.realm, &req);
        assert!(
            matches!(result, Err(IdentityError::InvalidInput { .. })),
            "{mode}: an unsupported JAR response_mode must be refused; got {result:?}"
        );
    }
}
