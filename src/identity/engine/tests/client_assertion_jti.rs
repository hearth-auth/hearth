use super::*;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::identity::oidc::UpdateClientRequest;
use crate::identity::tokens::{Audience, JwtAssertionClaims};

const ONE_SEC_MICROS: i64 = 1_000_000;

fn register_pkjwt(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
) -> (crate::core::ClientId, SigningKey) {
    let key = SigningKey::generate().expect("key");
    let client_id = engine
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("pkjwt-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                grant_types: vec!["client_credentials".to_string()],
                ..RegisterClientRequest::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone();
    engine
        .update_client(
            realm,
            &client_id,
            &UpdateClientRequest {
                assertion_public_key: Some(Some(URL_SAFE_NO_PAD.encode(key.public_key_bytes()))),
                ..Default::default()
            },
        )
        .expect("install assertion key");
    (client_id, key)
}

fn now_secs(clock: &FakeClock) -> i64 {
    clock.now().as_micros() / ONE_SEC_MICROS
}

fn sign(
    engine: &EmbeddedIdentityEngine,
    clock: &FakeClock,
    realm: &RealmId,
    client_id: &crate::core::ClientId,
    key: &SigningKey,
    jti: &str,
    ttl_secs: i64,
) -> (String, i64) {
    let now = now_secs(clock);
    let exp = now + ttl_secs;
    let jwt = key
        .issue_assertion_jwt(&JwtAssertionClaims {
            iss: client_id.as_uuid().to_string(),
            sub: client_id.as_uuid().to_string(),
            aud: Audience::single(engine.realm_issuer_url(realm)),
            exp,
            jti: Some(jti.to_string()),
            iat: Some(now),
            nbf: None,
        })
        .expect("sign assertion");
    (jwt, exp)
}

fn marker(engine: &EmbeddedIdentityEngine, realm: &RealmId, jti: &str) -> Option<Vec<u8>> {
    engine
        .storage
        .get(realm, &keys::encode_client_assertion_jti(jti))
        .expect("marker read")
}

fn assert_replay_refused(result: Result<(), IdentityError>, what: &str) {
    match result {
        Err(IdentityError::InvalidClientAssertion { reason }) => assert!(
            reason.contains("replay"),
            "{what}: must be refused as a replay, got reason {reason:?}"
        ),
        other => panic!("{what}: expected a replay refusal, got {other:?}"),
    }
}

#[test]
fn replayed_assertion_is_refused_within_its_lifetime() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let (jwt, _exp) = sign(&engine, &clock, &realm, &client_id, &key, "jti-replay", 60);

    engine
        .verify_client_assertion(&realm, &client_id, &jwt)
        .expect("first presentation must authenticate");

    assert_replay_refused(
        engine.verify_client_assertion(&realm, &client_id, &jwt),
        "immediate replay",
    );

    clock.advance(59 * ONE_SEC_MICROS);
    engine.sweep_expired(&realm).expect("sweep");
    assert_replay_refused(
        engine.verify_client_assertion(&realm, &client_id, &jwt),
        "replay one second before exp, after a sweep",
    );
}

#[test]
fn marker_records_assertion_exp_plus_clock_skew() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let (jwt, exp) = sign(&engine, &clock, &realm, &client_id, &key, "jti-shape", 120);

    engine
        .verify_client_assertion(&realm, &client_id, &jwt)
        .expect("authenticate");

    let stored = marker(&engine, &realm, "jti-shape").expect("marker must be written");
    assert_eq!(
        stored,
        (exp + CLOCK_SKEW_SECS).to_le_bytes().to_vec(),
        "marker must carry the assertion's exp + clock skew as an 8-byte LE i64"
    );
}

#[test]
fn sweep_reclaims_marker_once_the_assertion_can_no_longer_verify() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let (jwt, exp) = sign(&engine, &clock, &realm, &client_id, &key, "jti-swept", 60);

    engine
        .verify_client_assertion(&realm, &client_id, &jwt)
        .expect("authenticate");
    assert!(marker(&engine, &realm, "jti-swept").is_some());

    let target =
        (exp + CLOCK_SKEW_SECS) * ONE_SEC_MICROS + crate::identity::cleanup::EXPIRY_MARGIN_MICROS;
    clock.advance(target - clock.now().as_micros());

    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert!(
        marker(&engine, &realm, "jti-swept").is_none(),
        "an expired marker must be reclaimed by the periodic sweep"
    );
    assert_eq!(stats.client_assertion_jtis_deleted, 1, "stats: {stats:?}");

    match engine.verify_client_assertion(&realm, &client_id, &jwt) {
        Err(IdentityError::InvalidClientAssertion { reason }) => assert!(
            reason.contains("expired"),
            "the swept assertion must be refused as expired, got {reason:?}"
        ),
        other => panic!("swept assertion must not verify, got {other:?}"),
    }
}

#[test]
fn sweep_keeps_marker_inside_the_skew_window() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let (jwt, exp) = sign(&engine, &clock, &realm, &client_id, &key, "jti-kept", 60);
    let (other, _) = sign(&engine, &clock, &realm, &client_id, &key, "jti-other", 300);

    engine
        .verify_client_assertion(&realm, &client_id, &jwt)
        .expect("authenticate");
    engine
        .verify_client_assertion(&realm, &client_id, &other)
        .expect("authenticate other");

    let target = (exp + CLOCK_SKEW_SECS - 1) * ONE_SEC_MICROS;
    clock.advance(target - clock.now().as_micros());

    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.client_assertion_jtis_deleted, 0, "stats: {stats:?}");
    assert!(
        marker(&engine, &realm, "jti-kept").is_some(),
        "a marker inside the skew window must survive the sweep"
    );
    assert!(
        marker(&engine, &realm, "jti-other").is_some(),
        "a live marker must survive the sweep"
    );
    assert_replay_refused(
        engine.verify_client_assertion(&realm, &client_id, &other),
        "replay of the still-live assertion after a sweep",
    );
}

#[test]
fn an_assertion_used_in_one_way_cannot_be_used_in_the_other() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let refused = |result: Result<(), IdentityError>| {
        matches!(result, Err(IdentityError::JwtBearerAssertionInvalid { .. }))
    };

    let (jwt, exp) = sign(&engine, &clock, &realm, &client_id, &key, "jti-both", 60);
    engine
        .verify_client_assertion(&realm, &client_id, &jwt)
        .expect("authenticate");
    assert!(
        refused(engine.check_and_consume_jwt_bearer_jti(&realm, "jti-both", exp)),
        "an assertion that authenticated the client must not work as a grant"
    );

    let (jwt, exp) = sign(&engine, &clock, &realm, &client_id, &key, "jti-grant", 60);
    engine
        .check_and_consume_jwt_bearer_jti(&realm, "jti-grant", exp)
        .expect("grant");
    assert_replay_refused(
        engine.verify_client_assertion(&realm, &client_id, &jwt),
        "an assertion spent as a grant",
    );

    engine
        .storage
        .put(
            &realm,
            &keys::encode_jwt_bearer_jti("jti-old"),
            &exp.to_be_bytes(),
        )
        .expect("row of an earlier version");
    assert!(
        refused(engine.check_and_consume_jwt_bearer_jti(&realm, "jti-old", exp)),
        "an assertion spent before the update must stay spent"
    );
}

#[test]
fn an_assertion_counts_from_its_not_before_time() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let now = now_secs(&clock);
    let login = |jti: &str, nbf: i64| {
        let id = client_id.as_uuid().to_string();
        let assertion = key
            .issue_assertion_jwt(&JwtAssertionClaims {
                iss: id.clone(),
                sub: id,
                aud: Audience::single(engine.realm_issuer_url(&realm)),
                exp: now + 200,
                jti: Some(jti.to_string()),
                iat: Some(now),
                nbf: Some(nbf),
            })
            .expect("sign assertion");
        engine.verify_client_assertion(&realm, &client_id, &assertion)
    };

    login("in-the-past", now - 10).expect("valid already");
    login("clock-skew", now + CLOCK_SKEW_SECS).expect("within the clock tolerance");
    let refused = login("early", now + CLOCK_SKEW_SECS + 1).expect_err("not valid yet");
    assert!(
        matches!(&refused, IdentityError::InvalidClientAssertion { reason } if reason.contains("nbf")),
        "{refused:?}"
    );
}

#[test]
fn an_assertion_lives_five_minutes_at_most() {
    let (_dir, engine, clock) = setup_engine();
    clock.advance(1_800_000_000 * ONE_SEC_MICROS);
    let realm = create_test_realm(&engine);
    let (client_id, key) = register_pkjwt(&engine, &realm);
    let accepted = |jti: &str, ttl_secs: i64| {
        let (jwt, _) = sign(&engine, &clock, &realm, &client_id, &key, jti, ttl_secs);
        engine.verify_client_assertion(&realm, &client_id, &jwt)
    };
    accepted("five-minutes", 300).expect("five minutes");
    match accepted("longer", 301) {
        Err(IdentityError::InvalidClientAssertion { reason }) => {
            assert!(reason.contains("lifetime"), "{reason}");
        }
        other => panic!("a longer life must be refused: {other:?}"),
    }
}
