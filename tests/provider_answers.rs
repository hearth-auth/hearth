use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, RsaEncoding, RsaKeyPair,
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, RSA_PKCS1_SHA256,
    RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hearth::core::{IdpId, RealmId, Timestamp};
use hearth::identity::federation::{
    ExternalIdentity, FederationSecret, GenericOidcConnector, IdpConfig, IdpConnector, IdpKind,
    StateBag, StubFederationTransport,
};
use hearth::identity::tokens::RsaSigningKey;
use hearth::identity::IdentityError;
use serde_json::{json, Value};

const NOW: i64 = 1_800_000_000;
const TOKEN: &str = "https://idp.example/token";
const JWKS: &str = "https://idp.example/jwks";
const USERINFO: &str = "https://idp.example/userinfo";

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

struct Signer {
    alg: &'static str,
    jwk: Value,
    sign: Sign,
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn eddsa() -> Signer {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key");
    Signer {
        alg: "EdDSA",
        jwk: json!({"kty": "OKP", "crv": "Ed25519", "kid": "k", "alg": "EdDSA",
                    "x": b64(key.public_key())}),
        sign: Box::new(move |message| key.sign(message).as_ref().to_vec()),
    }
}

fn ecdsa(alg: &'static str, crv: &str, algorithm: &'static EcdsaSigningAlgorithm) -> Signer {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).expect("key");
    let key = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref()).expect("key");
    let point = &key.public_key().as_ref()[1..];
    let (x, y) = point.split_at(point.len() / 2);
    let jwk = json!({"kty": "EC", "crv": crv, "kid": "k", "alg": alg, "x": b64(x), "y": b64(y)});
    let sign = move |message: &[u8]| key.sign(&rng, message).expect("sign").as_ref().to_vec();
    Signer {
        alg,
        jwk,
        sign: Box::new(sign),
    }
}

fn rsa(alg: &'static str, padding: &'static dyn RsaEncoding) -> Signer {
    static KEY: std::sync::LazyLock<(RsaKeyPair, Value)> = std::sync::LazyLock::new(|| {
        let made = RsaSigningKey::generate("idp", 1, Timestamp::from_micros(0)).expect("key");
        let jwk = made.to_jwk().expect("jwk");
        let key = RsaKeyPair::from_pkcs8(made.pkcs8_bytes()).expect("key");
        (
            key,
            json!({"kty": "RSA", "kid": "k", "n": jwk.n, "e": jwk.e}),
        )
    });
    let sign = move |message: &[u8]| {
        let mut signature = vec![0; KEY.0.public_modulus_len()];
        KEY.0
            .sign(padding, &SystemRandom::new(), message, &mut signature)
            .expect("sign");
        signature
    };
    Signer {
        alg,
        jwk: with(KEY.1.clone(), json!({ "alg": alg })),
        sign: Box::new(sign),
    }
}

impl Signer {
    fn token(&self, header: &Value, claims: &Value) -> String {
        let input = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        format!("{input}.{}", b64((self.sign)(input.as_bytes())))
    }
}

fn claims() -> Value {
    json!({"iss": "https://idp.example", "sub": "ann", "aud": "hearth", "nonce": "n",
           "iat": NOW, "exp": NOW + 300})
}

fn with(mut value: Value, more: Value) -> Value {
    let (Value::Object(map), Value::Object(more)) = (&mut value, more) else {
        panic!("objects")
    };
    map.extend(more);
    value
}

fn provider() -> IdpConfig {
    IdpConfig {
        id: IdpId::generate(),
        realm_id: RealmId::generate(),
        name: "corp".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Corp".to_string(),
        issuer: "https://idp.example".to_string(),
        authorization_endpoint: "https://idp.example/auth".to_string(),
        token_endpoint: TOKEN.to_string(),
        userinfo_endpoint: Some(USERINFO.to_string()),
        jwks_uri: Some(JWKS.to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "hearth".to_string(),
        client_secret: FederationSecret::new("s".to_string()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: 60,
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

fn exchange(
    config: IdpConfig,
    http: &Arc<StubFederationTransport>,
) -> Result<ExternalIdentity, IdentityError> {
    let state = StateBag {
        state_token: "st".to_string(),
        realm_id: config.realm_id.clone(),
        idp_id: config.id.clone(),
        nonce: "n".to_string(),
        pkce_verifier: "v".to_string(),
        return_to: "/".to_string(),
        expires_at: Timestamp::from_micros(i64::MAX),
        apple_user_json: None,
        fresh: None,
        replaces: None,
    };
    let http = Arc::clone(http) as Arc<_>;
    GenericOidcConnector::new(config, http, "https://hearth.example/cb".to_string()).exchange(
        "code",
        &state,
        Timestamp::from_micros(NOW * 1_000_000),
    )
}

fn answering(id_token: &str, keys: &[Value]) -> Arc<StubFederationTransport> {
    let http = StubFederationTransport::new();
    let tokens = json!({"id_token": id_token, "access_token": "at-1"});
    http.stub("POST", TOKEN, 200, tokens.to_string());
    http.stub("GET", JWKS, 200, json!({ "keys": keys }).to_string());
    Arc::new(http)
}

fn signed_answer(claims: &Value) -> Arc<StubFederationTransport> {
    let signer = eddsa();
    let header = json!({"alg": signer.alg, "kid": "k"});
    answering(&signer.token(&header, claims), &[signer.jwk])
}

fn complete_claims() -> Value {
    let person = json!({"email": "ann@corp.example", "email_verified": true, "name": "Ann Lee",
                        "given_name": "Ann", "family_name": "Lee"});
    with(claims(), person)
}

#[test]
fn an_id_token_with_any_standard_signature_is_accepted_and_a_changed_one_is_not() {
    let signers = [
        eddsa(),
        ecdsa("ES256", "P-256", &ECDSA_P256_SHA256_FIXED_SIGNING),
        ecdsa("ES384", "P-384", &ECDSA_P384_SHA384_FIXED_SIGNING),
        rsa("RS256", &RSA_PKCS1_SHA256),
        rsa("RS384", &RSA_PKCS1_SHA384),
        rsa("RS512", &RSA_PKCS1_SHA512),
        rsa("PS256", &RSA_PSS_SHA256),
        rsa("PS384", &RSA_PSS_SHA384),
        rsa("PS512", &RSA_PSS_SHA512),
    ];
    for signer in signers {
        let header = json!({"alg": signer.alg, "kid": "k"});
        let token = signer.token(&header, &complete_claims());
        let http = answering(&token, std::slice::from_ref(&signer.jwk));
        let who = exchange(provider(), &http).unwrap_or_else(|e| panic!("{}: {e}", signer.alg));
        assert_eq!(who.external_sub, "ann", "{}", signer.alg);

        let other = signer.token(&header, &with(complete_claims(), json!({"sub": "bob"})));
        let (signed, _) = token.rsplit_once('.').expect("signature");
        let (_, signature) = other.rsplit_once('.').expect("signature");
        let http = answering(&format!("{signed}.{signature}"), &[signer.jwk]);
        let refused = exchange(provider(), &http).expect_err(signer.alg);
        assert!(refused.to_string().contains("signature"), "{refused}");
    }
}

#[test]
fn a_token_whose_algorithm_does_not_fit_the_key_is_refused() {
    let key = rsa("RS256", &RSA_PKCS1_SHA256);
    for alg in ["none", "HS256", "PS256", "ES256", "EdDSA"] {
        let token = key.token(&json!({"alg": alg, "kid": "k"}), &complete_claims());
        let http = answering(&token, std::slice::from_ref(&key.jwk));
        let refused = exchange(provider(), &http).expect_err(alg);
        assert!(refused.to_string().contains(alg), "{alg}: {refused}");
    }
}

#[test]
fn a_token_without_a_key_id_uses_the_only_key_that_fits_its_algorithm() {
    let signer = eddsa();
    let token = signer.token(&json!({"alg": "EdDSA"}), &complete_claims());
    let other = rsa("RS256", &RSA_PKCS1_SHA256).jwk;
    let http = answering(&token, &[other.clone(), signer.jwk.clone()]);
    exchange(provider(), &http).expect("one key fits");

    let http = answering(&token, &[signer.jwk, eddsa().jwk]);
    let refused = exchange(provider(), &http).expect_err("two keys fit");
    assert!(refused.to_string().contains("key"), "{refused}");
}

#[test]
fn claims_that_the_id_token_leaves_out_come_from_userinfo() {
    let http = signed_answer(&claims());
    let person = json!({"sub": "ann", "email": "ann@corp.example", "email_verified": "true",
                        "name": "Ann Lee", "given_name": "Ann", "family_name": "Lee"});
    http.stub("GET", USERINFO, 200, person.to_string());

    let who = exchange(provider(), &http).expect("signed in");

    assert_eq!(who.email, "ann@corp.example");
    assert!(who.email_verified);
    assert_eq!(
        (who.display_name.as_str(), who.last_name.as_str()),
        ("Ann Lee", "Lee")
    );
    let call = http.recorded().pop().expect("a call");
    assert_eq!(call.url, USERINFO);
    let bearer = ("Authorization".to_string(), "Bearer at-1".to_string());
    assert!(call.headers.contains(&bearer), "{:?}", call.headers);
}

#[test]
fn a_mapped_claim_may_come_from_userinfo() {
    let mut config = provider();
    let mapping = ("email".to_string(), "upn".to_string());
    config.claim_mappings = BTreeMap::from([mapping]);
    let http = signed_answer(&complete_claims());
    let more = json!({"sub": "ann", "upn": "ann@staff.example"});
    http.stub("GET", USERINFO, 200, more.to_string());

    let who = exchange(config, &http).expect("signed in");

    assert_eq!(who.email, "ann@staff.example");
    assert!(!who.email_verified, "nobody vouched for the other address");
}

#[test]
fn userinfo_never_replaces_what_the_id_token_says() {
    let http = signed_answer(&with(claims(), json!({"email": "ann@corp.example"})));
    let other = json!({"sub": "ann", "email": "boss@corp.example", "email_verified": true,
                       "iss": "https://evil.example", "aud": "x", "nonce": "x", "exp": 1});
    http.stub("GET", USERINFO, 200, other.to_string());

    let who = exchange(provider(), &http).expect("signed in");

    assert_eq!(who.email, "ann@corp.example");
    assert!(!who.email_verified, "that word was about another address");

    let http = signed_answer(&with(claims(), json!({"email_verified": true})));
    let unproven = json!({"sub": "ann", "email": "boss@corp.example"});
    http.stub("GET", USERINFO, 200, unproven.to_string());
    let who = exchange(provider(), &http).expect("signed in");
    assert_eq!(who.email, "boss@corp.example");
    assert!(!who.email_verified, "that word was about no address");
}

#[test]
fn an_address_is_verified_only_by_the_answer_that_names_it() {
    let renamed = [("email", "mail"), ("email_verified", "mail_ok")];
    let flag = [("email_verified", "mail_ok")];
    let own = json!({"email": "ann@corp.example"});
    let cases = [
        (
            &flag[..],
            own.clone(),
            json!({"email": "boss@corp.example", "mail_ok": true}),
            false,
        ),
        (
            &renamed,
            json!({"mail": "ann@corp.example"}),
            json!({"mail": "boss@corp.example", "mail_ok": true}),
            false,
        ),
        (
            &renamed,
            own.clone(),
            json!({"email": "boss@corp.example", "mail_ok": true}),
            false,
        ),
        (
            &renamed,
            json!({"mail_ok": true}),
            json!({"mail": "ann@corp.example"}),
            false,
        ),
        (
            &renamed,
            json!({"email": "boss@corp.example", "email_verified": true, "mail": "ann@corp.example"}),
            json!({}),
            false,
        ),
        (&flag, own.clone(), json!({"mail_ok": true}), false),
        (
            &flag,
            own,
            json!({"email": "Ann@corp.example", "mail_ok": true}),
            true,
        ),
        (
            &renamed,
            json!({}),
            json!({"mail": "ann@corp.example", "mail_ok": true}),
            true,
        ),
    ];
    for (mappings, token, userinfo, verified) in cases {
        let mut config = provider();
        let mapping =
            |(field, source): &(&str, &str)| ((*field).to_string(), (*source).to_string());
        config.claim_mappings = mappings.iter().map(mapping).collect();
        let http = signed_answer(&with(claims(), token.clone()));
        let answer = with(json!({"sub": "ann"}), userinfo.clone());
        http.stub("GET", USERINFO, 200, answer.to_string());

        let who = exchange(config, &http).expect("signed in");

        assert_eq!(who.email, "ann@corp.example", "{token} {userinfo}");
        assert_eq!(who.email_verified, verified, "{token} {userinfo}");
    }
}

#[test]
fn an_id_token_with_every_claim_needs_no_userinfo_call() {
    let http = signed_answer(&complete_claims());
    exchange(provider(), &http).expect("signed in");
    assert!(http.recorded().iter().all(|call| call.url != USERINFO));
}

#[test]
fn a_userinfo_answer_about_somebody_else_or_an_error_is_not_used() {
    let ann_only = signed_answer(&claims());
    ann_only.stub(
        "GET",
        USERINFO,
        200,
        json!({"sub": "ann", "name": "Ann"}).to_string(),
    );
    assert_eq!(
        exchange(provider(), &ann_only).expect("in").display_name,
        "Ann"
    );

    let bob = json!({"email": "bob@corp.example", "email_verified": true, "name": "Bob"});
    let cases = [
        (200, with(bob.clone(), json!({"sub": "bob"})).to_string()),
        (200, bob.to_string()),
        (200, "<html>".to_string()),
        (403, with(bob, json!({"sub": "ann"})).to_string()),
    ];
    for (status, body) in cases {
        let http = signed_answer(&with(claims(), json!({"email": "ann@corp.example"})));
        http.stub("GET", USERINFO, status, body.clone());
        let who = exchange(provider(), &http).expect("the ID token is enough");
        assert_eq!(
            (who.external_sub.as_str(), who.email.as_str()),
            ("ann", "ann@corp.example"),
            "{body}"
        );
        assert!(!who.email_verified && who.display_name.is_empty(), "{body}");
    }
}

#[test]
fn a_sign_in_waits_for_userinfo_that_says_who_the_person_is() {
    let mapped = |field: &str, source: &str| {
        let mut config = provider();
        config.claim_mappings = BTreeMap::from([(field.to_string(), source.to_string())]);
        config
    };
    let answer = |status, body: &Value, token: &Value, config| {
        let http = signed_answer(token);
        http.stub("GET", USERINFO, status, body.to_string());
        exchange(config, &http)
    };
    let nobody = json!({"error": "temporarily_unavailable"});
    let bob = json!({"sub": "bob", "email": "bob@corp.example"});
    let cases = [
        (503, &nobody, claims(), provider()),
        (200, &bob, claims(), provider()),
        (503, &nobody, complete_claims(), mapped("sub", "employee")),
        (503, &nobody, complete_claims(), mapped("email", "upn")),
    ];
    for (status, body, token, config) in cases {
        let refused = answer(status, body, &token, config).expect_err("refused");
        assert!(
            matches!(refused, IdentityError::FederationUpstreamError { .. }),
            "{refused}"
        );
    }

    for (field, source) in [
        ("picture", "avatar"),
        ("name", "cn"),
        ("email_verified", "ok"),
    ] {
        let who = answer(503, &nobody, &complete_claims(), mapped(field, source));
        assert_eq!(who.expect(field).email, "ann@corp.example", "{field}");
    }

    let without = json!({"sub": "ann"});
    let refused = answer(200, &without, &complete_claims(), mapped("sub", "employee"))
        .expect_err("another identity than at the other sign-ins");
    assert!(refused.to_string().contains("employee"), "{refused}");
    let with_it = json!({"sub": "ann", "employee": "e-7"});
    let who = answer(200, &with_it, &complete_claims(), mapped("sub", "employee"));
    assert_eq!(who.expect("signed in").external_sub, "e-7");
}

#[test]
fn a_mapped_user_id_never_falls_back_to_the_plain_one() {
    let sign_in = |more: Value| {
        let mut config = provider();
        config.userinfo_endpoint = None;
        config.claim_mappings = BTreeMap::from([("sub".to_string(), "employee".to_string())]);
        exchange(config, &signed_answer(&with(complete_claims(), more)))
    };
    for lacks_it in [json!({}), json!({"employee": null})] {
        let refused = sign_in(lacks_it.clone()).expect_err("nobody is signed in");
        assert!(
            matches!(&refused, IdentityError::FederationTokenVerificationFailed { reason: "user_id", detail } if detail.contains("employee")),
            "{lacks_it}: {refused}"
        );
    }
    let who = sign_in(json!({"employee": "e-7"})).expect("signed in");
    assert_eq!(who.external_sub, "e-7");
}

#[test]
fn values_of_the_token_are_masked_in_the_error() {
    let change = json!({"iss": "https://boss@corp.example/\u{202e}x"});
    let http = signed_answer(&with(complete_claims(), change));
    let refused = exchange(provider(), &http)
        .expect_err("refused")
        .to_string();
    assert!(
        !refused.contains("boss@") && !refused.contains('\u{202e}'),
        "{refused}"
    );
}

#[test]
fn the_error_names_what_is_wrong_with_the_token() {
    let past = json!({"exp": NOW - 61});
    let future = json!({"nbf": NOW + 61});
    let cases = [
        (
            json!({"iss": "https://idp.example/"}),
            "https://idp.example/",
        ),
        (json!({"aud": "other-app"}), "hearth"),
        (json!({"aud": ["hearth", "x"], "azp": "x"}), "azp"),
        (past, "expired"),
        (future, "nbf"),
        (json!({"nonce": "x"}), "nonce"),
    ];
    for (change, said) in cases {
        let http = signed_answer(&with(complete_claims(), change.clone()));
        let refused = exchange(provider(), &http)
            .expect_err("refused")
            .to_string();
        assert!(refused.contains(said), "{change}: {refused}");
    }
    let signer = eddsa();
    let token = signer.token(&json!({"alg": "EdDSA", "kid": "new"}), &complete_claims());
    let refused = exchange(provider(), &answering(&token, &[signer.jwk])).expect_err("no key");
    assert!(refused.to_string().contains("new"), "{refused}");
}

#[test]
fn the_error_of_the_token_endpoint_is_passed_on_without_control_characters() {
    let secret_ended = json!({"error": "invalid_client",
                              "error_description": "client secret\n expired"});
    for status in [401, 200] {
        let http = Arc::new(StubFederationTransport::new());
        http.stub("POST", TOKEN, status, secret_ended.to_string());
        let refused = exchange(provider(), &http)
            .expect_err("refused")
            .to_string();
        assert!(refused.contains("invalid_client"), "{refused}");
        assert!(refused.contains("client secret expired"), "{refused:?}");
    }
}
