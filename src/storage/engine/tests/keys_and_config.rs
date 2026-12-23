use super::*;

#[test]
fn engine_refuses_to_start_with_missing_keks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 50,
            },
            tiered_config: TieredConfig {
                hot_tier_capacity: 100,
                eviction_batch_size: 10,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
            clock: Arc::new(SystemClock),
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        for i in 0u32..5 {
            engine
                .put(&realm, format!("k-{i}").as_bytes(), b"v")
                .expect("put");
        }
    }

    std::fs::remove_file(dir.path().join("hearth.keys")).expect("remove keys");
    remove_wal_and_its_manifest_line(dir.path());

    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig::default(),
        tiered_config: TieredConfig::default(),
        allow_missing_keks: false,
        compaction: CompactionConfig::default(),
        dev_mode: true,
        block_cache_bytes: 4 * 1024 * 1024,
        clock: Arc::new(SystemClock),
    };
    let result = EmbeddedStorageEngine::open(config);
    assert!(
        matches!(result, Err(StorageError::Crypto { .. })),
        "expected StorageError::Crypto, got: {result:?}"
    );
}

fn remove_wal_and_its_manifest_line(dir: &std::path::Path) {
    std::fs::remove_file(dir.join("hearth.wal")).expect("remove wal");
    let manifest = dir.join("MANIFEST");
    let text = std::fs::read_to_string(&manifest).expect("read MANIFEST");
    let kept: String = text
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("wal "))
        .collect();
    assert_ne!(kept, text);
    std::fs::write(&manifest, kept).expect("write MANIFEST");
}

#[test]
fn engine_allow_missing_keks_silently_drops_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 50,
            },
            tiered_config: TieredConfig {
                hot_tier_capacity: 100,
                eviction_batch_size: 10,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
            clock: Arc::new(SystemClock),
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        for i in 0u32..5 {
            engine
                .put(&realm, format!("k-{i}").as_bytes(), b"v")
                .expect("put");
        }
    }

    std::fs::remove_file(dir.path().join("hearth.keys")).expect("remove keys");
    remove_wal_and_its_manifest_line(dir.path());

    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig::default(),
        tiered_config: TieredConfig::default(),
        allow_missing_keks: true,
        compaction: CompactionConfig::default(),
        dev_mode: true,
        block_cache_bytes: 4 * 1024 * 1024,
        clock: Arc::new(SystemClock),
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open with allow_missing_keks");
    for i in 0u32..5 {
        assert_eq!(
            engine
                .get(&realm, format!("k-{i}").as_bytes())
                .expect("get"),
            None,
            "SST-dropped key k-{i} should not be found"
        );
    }
}

#[test]
fn engine_data_is_encrypted_at_rest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let sentinel: &[u8] = b"HEARTH_ENCRYPTION_SENTINEL_XR7Q";

    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig {
            flush_threshold_bytes: 50,
        },
        tiered_config: TieredConfig::default(),
        allow_missing_keks: false,
        compaction: CompactionConfig::default(),
        dev_mode: true,
        block_cache_bytes: 4 * 1024 * 1024,
        clock: Arc::new(SystemClock),
    };

    {
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        for i in 0u32..5 {
            engine
                .put(&realm, format!("k-{i}").as_bytes(), sentinel)
                .expect("put");
        }
        assert_eq!(
            engine.get(&realm, b"k-0").expect("get"),
            Some(sentinel.to_vec()),
            "sentinel must be readable through the engine"
        );
    }

    let sst_files: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .collect();
    assert!(
        !sst_files.is_empty(),
        "expected at least one SST file after flush"
    );

    for entry in &sst_files {
        let raw = std::fs::read(entry.path()).expect("read sst");
        assert!(
            !raw.windows(sentinel.len()).any(|w| w == sentinel),
            "SST file {:?} contains plaintext sentinel — encryption-at-rest not working",
            entry.path()
        );
    }

    let wal_path = dir.path().join("hearth.wal");
    assert!(
        wal_path.exists(),
        "WAL file {wal_path:?} must exist so its encryption-at-rest is actually checked"
    );
    let raw = std::fs::read(&wal_path).expect("read wal");
    assert!(
        !raw.windows(sentinel.len()).any(|w| w == sentinel),
        "WAL file contains plaintext sentinel — WAL encryption-at-rest not working"
    );
}

#[test]
fn production_config_always_fsyncs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = StorageConfig::production(
        dir.path().to_path_buf(),
        64 * 1024 * 1024,
        4 * 1024 * 1024,
        1000,
    );
    assert_eq!(
        cfg.wal_config.sync_mode,
        SyncMode::EveryWrite,
        "production() must always use SyncMode::EveryWrite"
    );
}

#[test]
fn production_open_refuses_a_store_whose_only_key_is_the_host_key_file() {
    std::env::remove_var("HEARTH_MASTER_KEY");
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let _dev = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("dev open auto-generates the host key file");
    }
    assert!(
        dir.path().join("hearth.host_key").exists(),
        "fixture: the dev open must have written hearth.host_key"
    );

    let result = EmbeddedStorageEngine::open(StorageConfig::production(
        dir.path().to_path_buf(),
        64 * 1024 * 1024,
        4 * 1024 * 1024,
        1000,
    ));
    match result {
        Err(StorageError::Crypto { reason }) => assert!(
            reason.contains("HEARTH_MASTER_KEY"),
            "the refusal must name HEARTH_MASTER_KEY, got: {reason}"
        ),
        Err(other) => panic!("expected StorageError::Crypto, got: {other:?}"),
        Ok(_) => panic!("production open must not accept the hearth.host_key file"),
    }
}
