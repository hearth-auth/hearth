use super::*;

#[test]
fn refresh_tokens_of_a_dpop_bound_family_requires_the_bound_key() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let client = register_test_client(&engine, &realm_id);
    let user = create_test_user(&engine, &realm_id);
    grant_openid_consent(&engine, &realm_id, &user, &client);
    let code = mint_test_code(&engine, &realm_id, &client, &user);
    let tokens = engine
        .exchange_authorization_code(
            &realm_id,
            &TokenExchangeRequest {
                dpop_jkt: Some("bound-key-thumbprint".to_string()),
                ..test_code_exchange(&client, &code)
            },
        )
        .expect("exchange");

    assert!(
        matches!(
            engine.refresh_tokens(
                &realm_id,
                tokens.refresh_token(),
                Some("another-key-thumbprint"),
                None
            ),
            Err(IdentityError::DPopBindingMismatch)
        ),
        "a refresh with another key must be refused"
    );
    engine
        .refresh_tokens(
            &realm_id,
            tokens.refresh_token(),
            Some("bound-key-thumbprint"),
            None,
        )
        .expect("a refresh with the bound key must succeed");
}

#[test]
fn check_and_record_dpop_jti_rejects_replay() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let now_secs = 1_700_000_000_i64;

    assert!(
        engine
            .check_and_record_dpop_jti(&realm, "jti-abc", now_secs)
            .is_ok(),
        "first use must succeed"
    );
    assert!(
        matches!(
            engine.check_and_record_dpop_jti(&realm, "jti-abc", now_secs),
            Err(crate::identity::error::IdentityError::DPopProofReplay)
        ),
        "second use of same jti must be rejected"
    );
}

#[test]
fn check_and_record_dpop_jti_allows_different_jtis() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let now_secs = 1_700_000_000_i64;

    assert!(engine
        .check_and_record_dpop_jti(&realm, "jti-1", now_secs)
        .is_ok());
    assert!(engine
        .check_and_record_dpop_jti(&realm, "jti-2", now_secs)
        .is_ok());
}

#[test]
fn check_and_record_dpop_jti_isolated_across_realms() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_a = create_test_realm(&engine);
    let realm_b = create_test_realm(&engine);
    let now_secs = 1_700_000_000_i64;

    assert!(engine
        .check_and_record_dpop_jti(&realm_a, "shared-jti", now_secs)
        .is_ok());
    assert!(
        engine
            .check_and_record_dpop_jti(&realm_b, "shared-jti", now_secs)
            .is_ok(),
        "same jti in different realm must be independent"
    );
}

#[test]
fn dpop_nonce_secret_does_not_outlive_the_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let before = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("load nonce secret");

    archive_test_realm(&engine, &realm);
    engine.delete_realm(&realm).expect("delete realm");

    assert!(
        engine
            .dpop_nonce_cache
            .lock()
            .expect("dpop_nonce_cache poisoned")
            .get(&realm)
            .is_none(),
        "the deleted realm's DPoP nonce HMAC key must not stay in memory"
    );

    engine
        .import_realm(
            &CreateRealmRequest {
                name: "dpop-restored".to_string(),
                config: None,
            },
            Some(realm.clone()),
            None,
            None,
        )
        .expect("re-import realm under its old ID");

    let after = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("load nonce secret again");
    assert_ne!(
        before, after,
        "a realm re-created under a deleted realm's ID must get a fresh \
         nonce secret, never the deleted realm's key"
    );
}

#[test]
fn get_realm_dpop_nonce_secret_is_stable_across_calls() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let secret1 = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("first call");
    let secret2 = engine
        .get_realm_dpop_nonce_secret(&realm)
        .expect("second call");
    assert_eq!(
        secret1, secret2,
        "same realm must always return the same secret"
    );
    assert_ne!(secret1, [0u8; 32], "secret must not be the zero key");
}

#[test]
fn get_realm_dpop_nonce_secret_differs_across_realms() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_a = create_test_realm(&engine);
    let realm_b = create_test_realm(&engine);

    let s_a = engine
        .get_realm_dpop_nonce_secret(&realm_a)
        .expect("realm_a");
    let s_b = engine
        .get_realm_dpop_nonce_secret(&realm_b)
        .expect("realm_b");
    assert_ne!(s_a, s_b, "each realm must get an independent nonce secret");
}

#[test]
fn get_realm_dpop_nonce_secret_refuses_an_unknown_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let unknown = RealmId::new(uuid::Uuid::new_v4());

    let err = engine.get_realm_dpop_nonce_secret(&unknown).err();

    assert!(
        matches!(err, Some(IdentityError::RealmNotFound)),
        "an unknown realm must be refused; got {err:?}"
    );
    assert!(
        engine
            .storage
            .get(&unknown, &keys::dpop_nonce_secret_key())
            .expect("storage get")
            .is_none(),
        "no nonce secret may be stored for an unknown realm"
    );
    assert!(
        !engine
            .dpop_nonce_cache
            .lock()
            .expect("dpop_nonce_cache poisoned")
            .contains_key(&unknown),
        "no nonce secret may be cached for an unknown realm"
    );
}

#[test]
fn check_and_record_dpop_jti_refuses_an_unknown_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let unknown = RealmId::new(uuid::Uuid::new_v4());
    let now = 1_700_000_000;

    let result = engine.check_and_record_dpop_jti(&unknown, "jti-1", now);

    assert!(
        matches!(result, Err(IdentityError::RealmNotFound)),
        "an unknown realm must be refused; got {result:?}"
    );
    assert!(
        engine
            .storage
            .get(&unknown, &keys::encode_dpop_jti("jti-1"))
            .expect("storage get")
            .is_none(),
        "no jti row may be stored for an unknown realm"
    );

    let realm = create_test_realm(&engine);
    engine
        .check_and_record_dpop_jti(&realm, "jti-1", now)
        .expect("a known realm records the jti");
    assert!(
        matches!(
            engine.check_and_record_dpop_jti(&realm, "jti-1", now),
            Err(IdentityError::DPopProofReplay)
        ),
        "a second use of the jti must be refused as a replay"
    );
}

#[test]
fn get_realm_dpop_nonce_secret_survives_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());

    let make_engine = |cfg: StorageConfig, ts: i64| {
        let storage = Arc::new(EmbeddedStorageEngine::open(cfg).expect("open storage"))
            as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(ts))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        EmbeddedIdentityEngine::new(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine")
    };

    let engine1 = make_engine(storage_cfg.clone(), 1_000_000);
    let realm = create_test_realm(&engine1);
    let secret1 = engine1
        .get_realm_dpop_nonce_secret(&realm)
        .expect("engine1 secret");
    assert_ne!(secret1, [0u8; 32], "secret must not be zero key");
    drop(engine1);

    let engine2 = make_engine(storage_cfg, 2_000_000);
    let secret2 = engine2
        .get_realm_dpop_nonce_secret(&realm)
        .expect("engine2 secret");

    assert_eq!(
        secret1, secret2,
        "nonce secret must survive a server restart"
    );
}

#[test]
fn a_proof_stays_used_until_it_can_no_longer_be_accepted() {
    use crate::identity::dpop::{DPOP_MAX_AGE_SECS, DPOP_MAX_CLOCK_SKEW_SECS};
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let now_secs = || clock.now().as_micros() / 1_000_000;
    engine
        .check_and_record_dpop_jti(&realm, "jti-ahead", now_secs())
        .expect("first use");

    clock.advance((DPOP_MAX_AGE_SECS + 2 * DPOP_MAX_CLOCK_SKEW_SECS - 1) * 1_000_000);
    engine.sweep_expired(&realm).expect("sweep");

    assert!(
        matches!(
            engine.check_and_record_dpop_jti(&realm, "jti-ahead", now_secs()),
            Err(IdentityError::DPopProofReplay)
        ),
        "a proof dated one clock skew ahead is still valid now, so it must still count as used"
    );
}

#[test]
fn a_long_proof_id_takes_no_more_room_than_a_short_one() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let long = "x".repeat(300_000);
    engine
        .check_and_record_dpop_jti(&realm, &long, 1_700_000_000)
        .expect("first use");
    assert!(
        matches!(
            engine.check_and_record_dpop_jti(&realm, &long, 1_700_000_000),
            Err(IdentityError::DPopProofReplay)
        ),
        "the replay of a long id is still refused"
    );

    let prefix = keys::dpop_jti_scan_prefix();
    let rows = engine
        .storage
        .scan_keys(&realm, &prefix, &keys::prefix_end(&prefix))
        .expect("scan");
    assert_eq!(rows.len(), 1);
    assert!(rows[0].len() < 100, "the key has {} bytes", rows[0].len());
}

#[test]
fn one_proof_is_accepted_once_by_requests_at_the_same_moment() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    for round in 0..50 {
        let jti = format!("jti-{round}");
        let accepted = std::thread::scope(|scope| {
            let uses: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        engine
                            .check_and_record_dpop_jti(&realm, &jti, 1_700_000_000)
                            .is_ok()
                    })
                })
                .collect();
            uses.into_iter()
                .map(|used| used.join().expect("thread"))
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(accepted, 1, "round {round}");
    }
}
