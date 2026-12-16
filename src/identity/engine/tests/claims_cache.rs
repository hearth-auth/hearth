use super::*;

#[test]
fn token_claims_cache_populated_on_validate_token() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    assert!(
        engine.token_claims_cache.is_empty(),
        "token claims cache must be empty before first validate_token"
    );

    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("validate_token");

    let key = EmbeddedIdentityEngine::token_cache_hash(pair.access_token())
        .expect("token_cache_hash must succeed for a valid JWT");
    let cache = &engine.token_claims_cache;
    assert!(
        cache.contains_key(&key),
        "token claims must be in cache after validate_token"
    );
    assert_eq!(
        cache.get(&key).expect("key must be present").token_type,
        "access",
        "cached claims must be access token type"
    );
}

#[test]
fn token_claims_cache_hit_still_enforces_session_check() {
    let (_dir, engine, clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);
    let pair = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");

    engine
        .validate_token(&realm_id, pair.access_token())
        .expect("first validate_token must succeed");

    let key = EmbeddedIdentityEngine::token_cache_hash(pair.access_token())
        .expect("SHA-256 must produce a 32-byte key");
    assert!(
        engine.token_claims_cache.contains_key(&key),
        "token claims must be cached"
    );

    engine
        .revoke_session(&realm_id, session.id())
        .expect("revoke session");

    let err = engine
        .validate_token(&realm_id, pair.access_token())
        .expect_err("revoked session must reject token even with cached claims");
    assert!(
        matches!(err, IdentityError::InvalidToken),
        "expected InvalidToken, got {err:?}"
    );
}

fn setup_engine_with_claims_cache_max(
    max: usize,
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        token: TokenConfig {
            claims_cache_max: max,
            ..TokenConfig::default()
        },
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
    (dir, engine, clock)
}

#[test]
fn the_engine_shards_a_default_sized_claims_cache() {
    let (_dir, engine, _clock) = setup_engine_with_claims_cache_max(65_536);
    assert_eq!(engine.token_claims_cache.shard_count(), 64);
    assert_eq!(engine.token_claims_cache.shard_max(), 1_024);
}

#[test]
fn token_claims_cache_evicts_when_full_keeping_recent() {
    const MAX: usize = 4;
    let (_dir, engine, clock) = setup_engine_with_claims_cache_max(MAX);
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    let mut tokens = Vec::new();
    for _ in 0..MAX + 2 {
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("validate_token");
        tokens.push(pair.access_token().to_string());
    }

    assert!(
        engine.token_claims_cache.len() <= MAX,
        "cache must stay within its configured maximum"
    );

    let newest = tokens.last().expect("at least one token");
    let key = EmbeddedIdentityEngine::token_cache_hash(newest)
        .expect("SHA-256 must produce a 32-byte key");
    assert!(
        engine.token_claims_cache.contains_key(&key),
        "most-recently-validated token must be cached after eviction"
    );
}

#[test]
fn token_claims_cache_ttl_sweep_admits_fresh_after_expiry() {
    const MAX: usize = 4;
    let (_dir, engine, clock) = setup_engine_with_claims_cache_max(MAX);
    let realm_id = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm_id);
    let session = engine
        .create_session(&realm_id, user.id(), &SessionContext::default())
        .expect("create session");
    clock.advance(1_000_000);

    for _ in 0..MAX {
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("validate_token");
    }
    assert_eq!(
        engine.token_claims_cache.len(),
        MAX,
        "cache should be full before TTL expiry"
    );

    let ttl = engine.config.token.access_token_ttl_secs;
    clock.advance((ttl + 1) * 1_000_000);
    let fresh = engine
        .issue_tokens(&realm_id, user.id(), session.id())
        .expect("issue tokens");
    engine
        .validate_token(&realm_id, fresh.access_token())
        .expect("fresh token must validate after expiry");

    let key = EmbeddedIdentityEngine::token_cache_hash(fresh.access_token())
        .expect("SHA-256 must produce a 32-byte key");
    let cache = &engine.token_claims_cache;
    assert!(
        cache.contains_key(&key),
        "fresh token must land in cache after the TTL sweep evicts dead entries"
    );
    assert!(
        cache.len() <= MAX,
        "expired entries must be evicted, not accumulated"
    );
}
