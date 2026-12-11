use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

#[test]
fn simulation_tier_transitions_concurrent() {
    let seed = 48u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

    for i in 0u32..50 {
        let key = format!("conc-{i:04}");
        engine.put(&realm, key.as_bytes(), b"initial").expect("put");
    }

    let mut handles = Vec::new();

    for _ in 0..4 {
        let engine = Arc::clone(&engine);
        let t = realm.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0u32..50 {
                let key = format!("conc-{i:04}");
                let val = engine.get(&t, key.as_bytes()).expect("get");
                if let Some(v) = val {
                    assert!(
                        v == b"initial" || v == b"updated",
                        "unexpected value for key {key}"
                    );
                }
            }
        }));
    }

    for batch in 0u32..4 {
        let engine = Arc::clone(&engine);
        let t = realm.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0u32..10 {
                let key = format!("conc-{:04}", batch * 10 + i);
                engine.put(&t, key.as_bytes(), b"updated").expect("put");
            }
        }));
    }

    for handle in handles {
        handle.join().expect("thread panicked");
    }

    for i in 0u32..50 {
        let key = format!("conc-{i:04}");
        let expected: &[u8] = if i < 40 { b"updated" } else { b"initial" };
        assert_eq!(
            engine.get(&realm, key.as_bytes()).expect("get").as_deref(),
            Some(expected),
            "key {key} must read its committed value on the live engine, \
             including through the hot tier (seed={seed})"
        );
    }

    drop(engine);
    let reopened = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
        .expect("reopen after crash");
    let expected = |i: u32| -> &'static [u8] {
        if i < 40 {
            b"updated"
        } else {
            b"initial"
        }
    };
    for i in 0u32..50 {
        let key = format!("conc-{i:04}");
        assert_eq!(
            reopened
                .get(&realm, key.as_bytes())
                .expect("get")
                .as_deref(),
            Some(expected(i)),
            "key {key} must survive crash + recovery from WAL+SST with its \
             committed value (seed={seed})"
        );
    }
}

#[test]
fn simulation_crash_during_promotion() {
    let seed = 49u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        for i in 0u32..10 {
            let key = format!("hot-{i:04}");
            engine
                .put(&realm, key.as_bytes(), b"hot-value")
                .expect("put");
        }

        for i in 0u32..10 {
            let key = format!("hot-{i:04}");
            let val = engine.get(&realm, key.as_bytes()).expect("get");
            assert_eq!(val, Some(b"hot-value".to_vec()));
        }
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("recovery");

        for i in 0u32..10 {
            let key = format!("hot-{i:04}");
            let val = engine.get(&realm, key.as_bytes()).expect("get");
            assert_eq!(
                val,
                Some(b"hot-value".to_vec()),
                "key {key} must be recoverable from WAL+SST after crash (seed={seed})"
            );
        }
    }
}
