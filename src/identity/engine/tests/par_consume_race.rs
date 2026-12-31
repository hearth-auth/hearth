use super::*;

use std::sync::Barrier;

use crate::identity::oidc::{CodeChallengeMethod, PushedAuthorizationRequest};

const RACERS: usize = 8;

#[test]
fn a_par_request_uri_is_consumed_once_under_concurrency() {
    use base64::Engine as _;
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "par-racer".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone();
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        b"par-racer-verifier-0123456789abc",
    );
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref());

    for round in 0..5 {
        let pushed = engine
            .push_authorization_request(
                &realm,
                &PushedAuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: client.clone(),
                    redirect_uri: "https://app.example.com/cb".to_string(),
                    scope: "openid".to_string(),
                    state: "st".to_string(),
                    resource: None,
                    response_type: "code".to_string(),
                    code_challenge: Some(challenge.clone()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    request: None,
                    response_mode: None,
                    prompt: None,
                    max_age: None,
                    id_token_hint: None,
                    login_hint: None,
                },
            )
            .expect("push PAR");
        let barrier = Barrier::new(RACERS);
        let wins = std::thread::scope(|s| {
            let handles: Vec<_> = (0..RACERS)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        engine.consume_par(&realm, &pushed.request_uri).is_ok()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("racer"))
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(
            wins, 1,
            "round {round}: one request_uri, {wins} consumed it"
        );
    }
}

#[test]
fn a_consumed_par_marker_outlives_the_request_uri_then_is_swept() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine
        .register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "par-marker".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client")
        .client_id()
        .clone();
    let pushed = engine
        .push_authorization_request(
            &realm,
            &PushedAuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client,
                redirect_uri: "https://app.example.com/cb".to_string(),
                scope: "openid".to_string(),
                state: "st".to_string(),
                resource: None,
                response_type: "code".to_string(),
                code_challenge: Some("x".repeat(43)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                request: None,
                response_mode: None,
                prompt: None,
                max_age: None,
                id_token_hint: None,
                login_hint: None,
            },
        )
        .expect("push PAR");
    let stored = engine
        .consume_par(&realm, &pushed.request_uri)
        .expect("first consume");

    let id = pushed
        .request_uri
        .strip_prefix("urn:ietf:params:oauth:request_uri:")
        .expect("urn");
    let marker_key = keys::encode_consumed_par(id);
    let marker = engine
        .storage
        .get(&realm, &marker_key)
        .expect("get marker")
        .expect("consumption must leave a single-use marker");
    let marker_expiry = i64::from_le_bytes(marker.as_slice().try_into().expect("8-byte expiry"));
    let par_expiry_secs = stored.expires_at.as_micros() / 1_000_000;
    assert_eq!(
        marker_expiry,
        par_expiry_secs + crate::identity::engine::single_use::CONSUMED_MARKER_GRACE_SECS,
        "the marker lives for the request_uri's TTL plus the skew grace"
    );

    let now_secs = clock.now().as_micros() / 1_000_000;
    clock.advance((par_expiry_secs - now_secs + 1) * 1_000_000);
    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.consumed_markers_deleted, 0);
    assert!(engine
        .storage
        .get(&realm, &marker_key)
        .expect("get")
        .is_some());

    clock.advance(
        crate::identity::engine::single_use::CONSUMED_MARKER_GRACE_SECS * 1_000_000
            + crate::identity::cleanup::EXPIRY_MARGIN_MICROS,
    );
    let stats = engine.sweep_expired(&realm).expect("sweep");
    assert_eq!(stats.consumed_markers_deleted, 1);
    assert!(engine
        .storage
        .get(&realm, &marker_key)
        .expect("get")
        .is_none());
}
