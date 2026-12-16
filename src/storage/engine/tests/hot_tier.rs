use super::*;

#[test]
fn engine_cold_promotes_to_hot() {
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

        for i in 0u32..10 {
            let key = format!("cold-{i:04}");
            engine
                .put(&realm, key.as_bytes(), b"cold-value")
                .expect("put");
        }
    }

    {
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig::default(),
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
        let engine = EmbeddedStorageEngine::open(config).expect("reopen");

        assert!(
            !engine.hot_tier.contains(&realm, b"cold-0000"),
            "hot tier should be empty on fresh open"
        );

        let val = engine.get(&realm, b"cold-0000").expect("cold read");
        assert_eq!(val, Some(b"cold-value".to_vec()));

        assert!(
            engine.hot_tier.contains(&realm, b"cold-0000"),
            "cold read should promote to hot tier"
        );

        let val2 = engine.get(&realm, b"cold-0000").expect("hot read");
        assert_eq!(val2, Some(b"cold-value".to_vec()));
    }
}

#[test]
fn dev_hot_tier_capacity_override_forces_misses_but_stays_correct() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.memtable_config = MemtableConfig {
        flush_threshold_bytes: 256,
    };
    config.set_hot_tier_capacity(16);
    assert_eq!(
        config.tiered_config.hot_tier_capacity, 16,
        "override must be reflected in the tiered config"
    );

    let engine = EmbeddedStorageEngine::open(config).expect("open");

    const N: u32 = 500;
    for i in 0..N {
        let key = format!("rec-{i:05}");
        let val = format!("val-{i:05}");
        engine
            .put(&realm, key.as_bytes(), val.as_bytes())
            .expect("put");
    }

    assert!(
        engine.hot_tier.len() <= 16,
        "hot tier ({}) must stay within the overridden capacity",
        engine.hot_tier.len()
    );

    for i in 0..N {
        let key = format!("rec-{i:05}");
        let expected = format!("val-{i:05}");
        let got = engine.get(&realm, key.as_bytes()).expect("get");
        assert_eq!(
            got,
            Some(expected.into_bytes()),
            "record {i} must survive a hot-tier miss"
        );
    }
}

#[test]
fn hot_tier_get_returns_shared_arc_no_extra_copy() {
    use crate::storage::tiered::{HotTier, TieredConfig};
    let tier = HotTier::new(TieredConfig {
        hot_tier_capacity: 10,
        eviction_batch_size: 10,
        promote_sample_rate: 1,
        per_realm_metrics: true,
    });
    let realm = RealmId::generate();
    tier.promote_now(&realm, b"key", b"data");

    let first = tier.get(&realm, b"key").expect("should be cached");
    let second = tier.get(&realm, b"key").expect("should still be cached");

    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "two successive gets should return the same Arc allocation"
    );
    assert_eq!(&*first, b"data" as &[u8]);
}
