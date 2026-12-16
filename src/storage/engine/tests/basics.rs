use super::*;

#[test]
fn engine_put_get_roundtrip() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();

    engine.put(&realm, b"key1", b"value1").expect("put");
    let val = engine.get(&realm, b"key1").expect("get");
    assert_eq!(val, Some(b"value1".to_vec()));
}

#[test]
fn engine_delete_removes_value() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();

    engine.put(&realm, b"key1", b"value1").expect("put");
    assert_eq!(
        engine.get(&realm, b"key1").expect("get"),
        Some(b"value1".to_vec())
    );

    engine.delete(&realm, b"key1").expect("delete");
    assert_eq!(engine.get(&realm, b"key1").expect("get"), None);
}

#[test]
fn engine_realm_isolation() {
    let (_dir, engine) = setup_engine();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    engine
        .put(&realm_a, b"shared_key", b"value-a")
        .expect("put a");
    engine
        .put(&realm_b, b"shared_key", b"value-b")
        .expect("put b");

    assert_eq!(
        engine.get(&realm_a, b"shared_key").expect("get a"),
        Some(b"value-a".to_vec())
    );
    assert_eq!(
        engine.get(&realm_b, b"shared_key").expect("get b"),
        Some(b"value-b".to_vec())
    );

    let realm_c = RealmId::generate();
    assert_eq!(engine.get(&realm_c, b"shared_key").expect("get c"), None);
}

#[test]
fn engine_wal_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        engine.put(&realm, b"durable1", b"val1").expect("put");
        engine.put(&realm, b"durable2", b"val2").expect("put");
        engine.delete(&realm, b"durable2").expect("delete");
    }

    {
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("reopen");

        assert_eq!(
            engine.get(&realm, b"durable1").expect("get"),
            Some(b"val1".to_vec()),
            "value should survive WAL recovery"
        );
        assert_eq!(
            engine.get(&realm, b"durable2").expect("get"),
            None,
            "deleted value should remain deleted after recovery"
        );
    }
}

#[test]
fn engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<EmbeddedStorageEngine>();
}

#[test]
fn dir_lock_second_open_fails_with_already_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config1 = StorageConfig::test_config(dir.path().to_path_buf());
    let engine1 = EmbeddedStorageEngine::open(config1).expect("first open should succeed");

    let config2 = StorageConfig::test_config(dir.path().to_path_buf());
    let err = EmbeddedStorageEngine::open(config2).expect_err("second open on same dir must fail");
    assert!(
        matches!(err, StorageError::AlreadyLocked { .. }),
        "expected AlreadyLocked, got: {err}"
    );

    drop(engine1);
    let config3 = StorageConfig::test_config(dir.path().to_path_buf());
    EmbeddedStorageEngine::open(config3).expect("open after drop of first engine should succeed");
}
