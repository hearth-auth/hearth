use super::*;

use crate::cluster::ReplicatedWriteObserver as _;

fn setup_engine_gated() -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<RotationGate>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let inner =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let gate = Arc::new(RotationGate::new());
    let storage = Arc::new(GatedStorage {
        inner,
        gate: Arc::clone(&gate),
    }) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    (dir, engine, gate)
}

#[test]
fn signing_key_cache_miss_racing_rotation_discards_stale_key() {
    let (_dir, engine, gate) = setup_engine_gated();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);

    let old_kid = engine
        .get_or_load_realm_signing_key(&realm)
        .expect("load active key")
        .key_id()
        .to_string();

    engine.realm_signing_keys.remove(&realm);
    gate.arm(keys::encode_realm_signing_key(&realm));

    let reader_engine = Arc::clone(&engine);
    let reader_realm = realm.clone();
    let reader = std::thread::spawn(move || {
        reader_engine
            .get_or_load_realm_signing_key(&reader_realm)
            .expect("reader load")
            .key_id()
            .to_string()
    });

    gate.wait_reached();
    engine
        .rotate_realm_signing_key(&realm, 3600)
        .expect("rotate");

    gate.release();
    let reader_kid = reader.join().expect("reader join");
    assert_eq!(
        reader_kid, old_kid,
        "reader returns the key it read, which was live at read time"
    );

    let cached_after = engine
        .realm_signing_keys
        .get(&realm)
        .map(|k| k.key_id().to_string());
    assert_ne!(
        cached_after.as_deref(),
        Some(old_kid.as_str()),
        "raced rotation must not leave the retired key cached as active"
    );

    let resolved = engine
        .get_or_load_realm_signing_key(&realm)
        .expect("post-rotation load")
        .key_id()
        .to_string();
    assert_ne!(
        resolved, old_kid,
        "post-rotation load must resolve the rotated key, not the retired one"
    );
}

#[test]
fn claims_cache_insert_with_stale_generation_is_discarded() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("issue tokens");
    clock.advance(1_000_000);
    let token = pair.access_token();
    let key = EmbeddedIdentityEngine::token_cache_hash(token).expect("token hash");

    let claims = Arc::new(
        engine
            .verify_token_signature_for_realm(&realm, token)
            .expect("verify under active key"),
    );
    let gen_before = engine.token_claims_cache_generation();

    engine.flush_token_claims_cache();

    engine.token_claims_cache_insert(key, &Arc::clone(&claims), gen_before);
    assert!(
        engine.token_claims_cache.get(&key).is_none(),
        "an insert carrying a pre-flush generation must be discarded"
    );

    let gen_now = engine.token_claims_cache_generation();
    engine.token_claims_cache_insert(key, &Arc::clone(&claims), gen_now);
    assert!(
        engine.token_claims_cache.get(&key).is_some(),
        "an insert carrying the current generation must be applied"
    );
}

#[test]
fn stale_insert_after_grace0_rotation_does_not_resurrect_token() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("issue tokens");
    clock.advance(1_000_000);
    let token = pair.access_token().to_string();
    let key = EmbeddedIdentityEngine::token_cache_hash(&token).expect("token hash");

    let gen_before = engine.token_claims_cache_generation();
    let claims = Arc::new(
        engine
            .verify_token_signature_for_realm(&realm, &token)
            .expect("verify under active key"),
    );

    engine
        .rotate_realm_signing_key(&realm, 0)
        .expect("grace-0 rotation");

    engine.token_claims_cache_insert(key, &Arc::clone(&claims), gen_before);

    clock.advance(1_000_000);

    let err = engine
        .validate_token(&realm, &token)
        .expect_err("token must be rejected after a grace-0 rotation");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken after grace-0 rotation, got {err:?}"
    );
    assert!(
        engine.token_claims_cache.get(&key).is_none(),
        "the stale insert must not have resurrected the token in the cache"
    );
}

#[test]
fn a_retired_signing_key_verifies_tokens_until_its_grace_deadline() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let token = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string();

    engine
        .rotate_realm_signing_key(&realm_id, 600)
        .expect("rotate with a 600 s grace period");
    engine
        .verify_token_signature_for_realm(&realm_id, &token)
        .expect("the retired key verifies inside its grace period");

    clock.advance(601 * 1_000_000);
    assert!(
        engine
            .verify_token_signature_for_realm(&realm_id, &token)
            .is_err(),
        "the retired key must not verify after its grace deadline"
    );
}

#[test]
fn global_jwks_publishes_eddsa_only() {
    let (_dir, engine, _clock) = setup_engine();
    let jwks = engine.jwks();
    assert!(!jwks.keys.is_empty(), "JWKS must not be empty");
    for key in &jwks.keys {
        assert_eq!(
            key.alg, "EdDSA",
            "JWKS must publish only algorithms Hearth signs with; found {}",
            key.alg
        );
        assert_eq!(key.kty, "OKP", "every published key must be OKP/Ed25519");
    }
}

#[test]
fn no_oidc_rsa_key_material_is_written_to_storage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    ))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let _ = engine.jwks();

    let prefix = keys::legacy_oidc_rsa_scan_prefix();
    let end = keys::prefix_end(&prefix);
    let rows = storage
        .scan(&keys::system_realm_id(), &prefix, &end)
        .expect("scan");
    assert!(
        rows.is_empty(),
        "no sys:oidc:rsa:* row may be written; found {} row(s)",
        rows.len()
    );
}

#[test]
fn a_retiring_key_read_before_an_emergency_rotation_is_not_kept() {
    let (_dir, engine, gate) = setup_engine_gated();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);
    engine
        .rotate_realm_signing_key(&realm, 3600)
        .expect("rotate with a grace period");
    engine.realm_retiring_keys.remove(&realm);
    gate.arm(keys::realm_retiring_key_scan_prefix(&realm));

    let reader = {
        let (engine, realm) = (Arc::clone(&engine), realm.clone());
        std::thread::spawn(move || {
            engine
                .get_or_load_realm_retiring_keys(&realm)
                .expect("keys")
                .len()
        })
    };
    gate.wait_reached();
    engine
        .rotate_realm_signing_key(&realm, 0)
        .expect("emergency rotation");
    gate.release();

    assert_eq!(reader.join().expect("reader"), 1, "the reader saw the key");
    assert_eq!(
        engine
            .get_or_load_realm_retiring_keys(&realm)
            .expect("keys")
            .len(),
        0,
        "a key that an emergency rotation ended must not come back from the cache"
    );
}

#[test]
fn a_retired_key_restored_by_another_node_during_a_read_is_not_missed() {
    let (_dir, engine, gate) = setup_engine_gated();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);
    engine
        .rotate_realm_signing_key(&realm, 3600)
        .expect("rotate with a grace period");
    let system = keys::system_realm_id();
    let prefix = keys::realm_retiring_key_scan_prefix(&realm);
    let rows = engine
        .storage
        .scan(&system, &prefix, &keys::prefix_end(&prefix))
        .expect("scan");
    let [row] = rows.as_slice() else {
        panic!("one retired key, found {}", rows.len())
    };
    engine.storage.delete(&system, &row.key).expect("delete");
    engine.realm_retiring_keys.remove(&realm);
    gate.arm(prefix);

    let reader = {
        let (engine, realm) = (Arc::clone(&engine), realm.clone());
        std::thread::spawn(move || {
            engine
                .get_or_load_realm_retiring_keys(&realm)
                .expect("keys")
                .len()
        })
    };
    gate.wait_reached();
    engine
        .storage
        .put(&system, &row.key, &row.value)
        .expect("restore the row");
    engine.on_replicated_put(&system, &row.key, &row.value);
    gate.release();

    assert_eq!(
        reader.join().expect("reader"),
        0,
        "the reader was too early"
    );
    assert_eq!(
        engine
            .get_or_load_realm_retiring_keys(&realm)
            .expect("keys")
            .len(),
        1,
        "the restored key must not stay unknown"
    );
}

#[test]
fn no_token_is_issued_when_the_realm_key_cannot_be_read() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");
    let row = keys::encode_realm_signing_key(&realm);
    let system = keys::system_realm_id();
    engine
        .storage
        .put(&system, &row, b"damaged")
        .expect("damage the row");
    engine.realm_signing_keys.remove(&realm);

    let damaged = engine.issue_tokens(&realm, user.id(), session.id());
    engine.storage.delete(&system, &row).expect("delete row");
    let missing = engine.issue_tokens(&realm, user.id(), session.id());

    assert!(
        damaged.is_err() && missing.is_err(),
        "a token signed with another key than the realm's is of no use to anyone"
    );
}

#[test]
fn claim_settings_that_cannot_be_read_are_an_error_not_the_defaults() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    engine
        .claim_profile_overrides(&realm)
        .expect("readable realm");
    engine
        .storage
        .put(
            &keys::system_realm_id(),
            &keys::encode_realm_id(&realm),
            b"damaged",
        )
        .expect("damage the row");
    assert!(
        matches!(
            engine.claim_profile_overrides(&realm),
            Err(IdentityError::Serialization { .. })
        ),
        "the default claims may hold what the realm leaves out"
    );
}
