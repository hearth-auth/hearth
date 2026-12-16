use super::*;

#[test]
fn advisory_lock_maps_do_not_grow_without_bound() {
    let (_dir, engine, _clock) = setup_engine();

    for i in 0..512 {
        let code_hash = format!("code-hash-{i}");
        let lock = engine.code_exchange_lock(&code_hash);
        let _guard = lock.lock().expect("code lock");
    }
    for i in 0..512 {
        let token_hash = format!("token-hash-{i}");
        let lock = engine.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token lock");
    }

    let codes = engine.code_exchange_locks.lock().expect("code map").len();
    let tokens = engine
        .token_redemption_locks
        .lock()
        .expect("token map")
        .len();

    assert_eq!(
        codes, 0,
        "every per-code advisory lock was released, so the map must be \
         empty; it held {codes} entries — one per code ever presented"
    );
    assert_eq!(
        tokens, 0,
        "every per-token advisory lock was released, so the map must be \
         empty; it held {tokens} entries — one per token ever presented"
    );
}

#[test]
fn advisory_lock_entry_survives_while_another_holder_exists() {
    let (_dir, engine, _clock) = setup_engine();

    let first = engine.code_exchange_lock("shared");
    let second = engine.code_exchange_lock("shared");
    assert!(
        std::ptr::eq(first.mutex(), second.mutex()),
        "two acquirers of the same code hash must serialize on one mutex"
    );
    assert_eq!(
        engine.code_exchange_locks.lock().expect("map").len(),
        1,
        "the entry must still be present while two holders exist"
    );

    drop(first);
    assert_eq!(
        engine.code_exchange_locks.lock().expect("map").len(),
        1,
        "the entry must survive while the second holder is still alive"
    );

    drop(second);
    assert_eq!(
        engine.code_exchange_locks.lock().expect("map").len(),
        0,
        "the last holder dropping must reclaim the entry"
    );
}

#[test]
fn per_family_approval_and_txn_lock_maps_do_not_grow_without_bound() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = RealmId::generate();

    for i in 0..512 {
        let lock = engine.grant_family_lock(&realm, &format!("fid-{i}"));
        let _guard = lock.lock().expect("family lock");
    }
    for i in 0..512 {
        let lock = engine.approval_request_lock(&format!("request-{i}"));
        let _guard = lock.lock().expect("approval lock");
    }
    for i in 0..512 {
        let lock = engine.txn_advisory_lock(&realm, &format!("txn-{i}"));
        let _guard = lock.lock().expect("txn lock");
    }

    let families = engine.grant_family_locks.lock().expect("map").len();
    let approvals = engine.approval_locks.lock().expect("map").len();
    let txns = engine.txn_locks.lock().expect("map").len();
    assert_eq!(
        (families, approvals, txns),
        (0, 0, 0),
        "every lock was released, so each map must be empty; they held \
         {families} family, {approvals} approval and {txns} txn entries — \
         one per key ever locked"
    );
}

#[test]
fn the_session_limit_lock_map_keeps_no_entry_after_the_lock_is_released() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("session-limit-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                max_concurrent_sessions: Some(2),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm);

    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("a session under the limit");

    assert!(
        engine
            .session_limit_locks
            .lock()
            .expect("session_limit_locks poisoned")
            .is_empty(),
        "the per-user session-limit lock must be reclaimed when its holder releases it"
    );
}
