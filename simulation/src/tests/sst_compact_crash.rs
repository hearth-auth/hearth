use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::{CompactionConfig, EmbeddedStorageEngine, StorageConfig, StorageEngine};

#[test]
fn simulation_compaction_leaked_files_after_crash() {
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
                    format!("cr-{i:04}").as_bytes(),
                    format!("va-{i:04}").as_bytes(),
                )
                .expect("put");
        }

        let sst_count = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert!(sst_count >= 2, "expected >=2 SSTs, got {sst_count}");

        let tmp_save = tempfile::tempdir().expect("tempdir for sst backups");
        for entry in std::fs::read_dir(dir.path()).expect("read_dir").flatten() {
            if entry.path().extension().is_some_and(|ext| ext == "sst") {
                let save_path = tmp_save.path().join(entry.file_name());
                std::fs::copy(entry.path(), &save_path).expect("copy sst backup");
            }
        }

        let compacted = engine.compact_ssts(2).expect("compact");
        assert!(compacted > 0, "compaction should have merged SSTs");

        for entry in std::fs::read_dir(tmp_save.path())
            .expect("read_dir")
            .flatten()
        {
            let restore_path = dir.path().join(entry.file_name());
            std::fs::copy(entry.path(), &restore_path).expect("restore old sst");
        }
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("reopen after leaked files");

        for i in 0u32..30 {
            let key = format!("cr-{i:04}");
            assert_eq!(
                engine.get(&realm, key.as_bytes()).expect("get"),
                Some(format!("va-{i:04}").into_bytes()),
                "key {key} must survive compaction crash with leaked SST files"
            );
        }
    }
}

#[test]
fn simulation_c4_partial_compaction_crash_resurrects_deleted_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let fault = Arc::new(crate::FaultFs::new());
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.set_memtable_flush_bytes(1);
        config.compaction = CompactionConfig {
            enabled: false,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: 0,
            merge_min: 2,
        };
        let engine = EmbeddedStorageEngine::open_with_fs(
            config,
            Arc::<crate::FaultFs>::clone(&fault) as Arc<dyn hearth::storage::fs::Fs>,
        )
        .expect("open engine");

        engine.put(&realm, b"doomed", b"secret").expect("put");

        engine.delete(&realm, b"doomed").expect("delete");

        assert_eq!(
            engine.get(&realm, b"doomed").expect("pre-compact get"),
            None,
            "key must be deleted before compaction"
        );

        fault.config.arm_rename_failure();
        let result = engine.compact_partial();
        assert!(
            result.is_err(),
            "compact_partial must propagate the injected rename error"
        );
    }

    let wal_path = dir.path().join("hearth.wal");
    std::fs::remove_file(&wal_path).expect("remove WAL to simulate post-rotation crash");

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("reopen after crash");

        assert_eq!(
            engine.get(&realm, b"doomed").expect("get after crash"),
            None,
            "deleted key must not resurface after crash between rename and unlink (C-4)"
        );
    }
}
