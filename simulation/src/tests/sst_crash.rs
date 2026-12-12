use std::io::Write;

use hearth::core::RealmId;
use hearth::storage::error::StorageError;
use hearth::storage::{CompactionConfig, EmbeddedStorageEngine, StorageConfig, StorageEngine};

const SST_TOTAL_HEADER_SIZE: usize = 88;

#[test]
fn simulation_crash_during_memtable_flush() {
    let seed = 45u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        engine.put(&realm, b"flush-key-1", b"val-1").expect("put");
        engine.put(&realm, b"flush-key-2", b"val-2").expect("put");
    }

    {
        let corrupt_sst_path = dir.path().join("000001.sst");
        let mut file = std::fs::File::create(&corrupt_sst_path).expect("create corrupt sst");
        file.write_all(b"HSST").expect("magic");
        file.write_all(&2u32.to_le_bytes()).expect("count");
        file.write_all(&[0xAA; 4]).expect("crc");
        file.write_all(&[0xDE; 76]).expect("enc header");
        file.write_all(&[0xAD; 16]).expect("bad data");
        file.sync_all().expect("sync");
    }

    {
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.allow_missing_keks = true;
        let engine = EmbeddedStorageEngine::open(config).expect("recovery");

        assert_eq!(
            engine.get(&realm, b"flush-key-1").expect("get"),
            Some(b"val-1".to_vec()),
            "data must survive crash during flush via WAL replay (seed={seed})"
        );
        assert_eq!(
            engine.get(&realm, b"flush-key-2").expect("get"),
            Some(b"val-2".to_vec()),
            "data must survive crash during flush via WAL replay (seed={seed})"
        );
    }
}

#[test]
fn simulation_crash_during_compaction() {
    let seed = 46u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        engine.put(&realm, b"key-a", b"val-a").expect("put");
        engine.put(&realm, b"key-b", b"val-b").expect("put");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("reopen");
        engine.put(&realm, b"key-c", b"val-c").expect("put");
        engine.put(&realm, b"key-d", b"val-d").expect("put");
    }

    {
        let compacted_path = dir.path().join("999999.sst");
        let mut file = std::fs::File::create(&compacted_path).expect("create");
        file.write_all(b"HSST").expect("magic");
        file.write_all(&4u32.to_le_bytes()).expect("count");
        file.write_all(&[0xAA; 4]).expect("crc");
        file.write_all(&[0xDE; 76]).expect("enc header");
        file.write_all(&[0xAD; 16]).expect("bad data");
        file.sync_all().expect("sync");
    }

    {
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.allow_missing_keks = true;
        let engine = EmbeddedStorageEngine::open(config).expect("recovery");
        assert_eq!(
            engine.get(&realm, b"key-a").expect("get"),
            Some(b"val-a".to_vec()),
            "data must survive crash during compaction (seed={seed})"
        );
        assert_eq!(
            engine.get(&realm, b"key-b").expect("get"),
            Some(b"val-b".to_vec()),
        );
        assert_eq!(
            engine.get(&realm, b"key-c").expect("get"),
            Some(b"val-c".to_vec()),
        );
        assert_eq!(
            engine.get(&realm, b"key-d").expect("get"),
            Some(b"val-d".to_vec()),
        );
    }
}

#[test]
fn simulation_power_loss() {
    let seed = 47u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        for i in 0u32..10 {
            let key = format!("power-{i:04}");
            let val = format!("val-{i:04}");
            engine
                .put(&realm, key.as_bytes(), val.as_bytes())
                .expect("put");
        }
    }

    {
        let wal_path = dir.path().join("hearth.wal");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal for corruption");
        file.write_all(b"POWER_LOSS_GARBAGE_PARTIAL_RECORD")
            .expect("corrupt wal tail");
        file.sync_all().expect("sync");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("recovery after power loss");

        for i in 0u32..10 {
            let key = format!("power-{i:04}");
            let expected = format!("val-{i:04}");
            let actual = engine.get(&realm, key.as_bytes()).expect("get");
            assert_eq!(
                actual,
                Some(expected.into_bytes()),
                "key {key} must survive power-loss recovery (seed={seed})"
            );
        }

        let recovered = engine
            .scan(&realm, b"", &[0xFFu8; 8])
            .expect("scan after recovery");
        assert_eq!(
            recovered.len(),
            10,
            "torn tail must be discarded, not decoded into phantom keys: got {} entries (seed={seed})",
            recovered.len()
        );
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("reopen after recovery");
        engine
            .put(&realm, b"post-recovery", b"must-survive")
            .expect("put after recovery");
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("second recovery");

        assert_eq!(
            engine
                .get(&realm, b"post-recovery")
                .expect("get post-recovery key"),
            Some(b"must-survive".to_vec()),
            "a write made after corrupt-tail recovery must survive the next \
             restart (seed={seed})"
        );

        for i in 0u32..10 {
            let key = format!("power-{i:04}");
            let expected = format!("val-{i:04}");
            assert_eq!(
                engine.get(&realm, key.as_bytes()).expect("get"),
                Some(expected.into_bytes()),
                "key {key} must survive the double fault (seed={seed})"
            );
        }

        let recovered = engine
            .scan(&realm, b"", &[0xFFu8; 8])
            .expect("scan after double fault");
        assert_eq!(
            recovered.len(),
            11,
            "expected the 10 committed keys plus the post-recovery key, got {} (seed={seed})",
            recovered.len()
        );
    }
}

#[test]
fn simulation_crash_kek_present_body_corruption_fails() {
    let seed = 48u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let mut config =
            StorageConfig::production(dir.path().to_path_buf(), 64 * 1024 * 1024, 50, 100);
        config.compaction = CompactionConfig {
            enabled: false,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: 0,
            merge_min: 4,
        };
        config.dev_mode = true;
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        for i in 0u32..30 {
            engine
                .put(
                    &realm,
                    format!("bc-{i:04}").as_bytes(),
                    format!("va-{i:04}").as_bytes(),
                )
                .expect("put");
        }
    }

    let ssts: Vec<std::path::PathBuf> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
        .collect();
    assert!(
        !ssts.is_empty(),
        "engine must have flushed at least one SST to disk (seed={seed})"
    );
    for path in &ssts {
        let mut bytes = std::fs::read(path).expect("read sst");
        assert!(
            bytes.len() > SST_TOTAL_HEADER_SIZE,
            "SST must have a ciphertext body past the header (seed={seed})"
        );
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(path, &bytes).expect("write corrupted sst");
    }

    let config = StorageConfig::dev(dir.path().to_path_buf());
    assert!(
        !config.allow_missing_keks,
        "dev config must reject missing/unreadable SSTs for this assertion (seed={seed})"
    );
    let result = EmbeddedStorageEngine::open(config);
    match result {
        Err(StorageError::Crypto { .. }) => {}
        Err(other) => panic!(
            "expected StorageError::Crypto from corrupt SST body, got {other:?} (seed={seed})"
        ),
        Ok(_) => panic!(
            "engine silently accepted a KEK-present SST with a corrupt body — \
             corruption detection is not load-bearing (seed={seed})"
        ),
    }
}
