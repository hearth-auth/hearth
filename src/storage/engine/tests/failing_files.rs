use super::*;
use crate::cluster::test_fs::TestFs;

fn files_of(dir: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| entry.expect("entry").path())
        .map(|path| {
            let name = path.file_name().expect("name").to_string_lossy();
            (name.into_owned(), std::fs::read(&path).expect("read"))
        })
        .collect()
}

fn assert_io_error(opened: Result<EmbeddedStorageEngine, StorageError>, what: &str) {
    match opened {
        Err(StorageError::Io(e)) => {
            assert!(e.to_string().contains("os error 5"), "{what}: {e}");
        }
        Err(e) => panic!("{what}: the read error must reach the operator, got {e}"),
        Ok(_) => panic!("{what}: the store must not open"),
    }
}

#[test]
fn a_file_that_cannot_be_read_is_not_a_missing_file() {
    for (name, format) in [
        ("FORMAT", None),
        ("MANIFEST", None),
        ("hearth.wal", None),
        ("000001.sst", None),
        ("MANIFEST", Some("hearth-store-format 6\n")),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = || StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config()).expect("open");
        let realm = RealmId::generate();
        engine.put(&realm, b"k", b"v").expect("put");
        engine.flush_memtable().expect("flush");
        drop(engine);
        if let Some(format) = format {
            std::fs::write(dir.path().join("FORMAT"), format).expect("older format");
        }
        let before = files_of(dir.path());

        let fs = TestFs::new();
        fs.break_path(&dir.path().join(name));
        let what = format!("{name}, format {format:?}");
        assert_io_error(EmbeddedStorageEngine::open_with_fs(config(), fs), &what);
        assert_eq!(files_of(dir.path()), before, "{what}: a file was changed");
    }

    let (dir, engine) = setup_engine();
    engine.begin_snapshot_restore("s1").expect("begin");
    drop(engine);
    let config = || StorageConfig::test_config(dir.path().to_path_buf());
    let marker = dir.path().join(SNAPSHOT_RESTORE_MARKER);
    let fs = TestFs::new();
    let finish = |_: &EmbeddedStorageEngine, _: &str| {
        fs.break_path(&marker);
        Ok(())
    };
    let opened = EmbeddedStorageEngine::open_finishing_restore(config(), fs.clone(), &finish);
    assert_io_error(opened, "the marker of a restore that has just finished");

    std::fs::remove_file(marker).expect("remove");
    std::fs::remove_file(dir.path().join("MANIFEST")).expect("remove");
    let opened = EmbeddedStorageEngine::open(config());
    assert!(
        matches!(opened, Err(StorageError::StoreFilesMismatch { .. })),
        "a missing MANIFEST: {opened:?}"
    );
}

#[test]
fn a_failed_flush_is_reported_and_its_files_go_with_the_next_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = TestFs::new();
    let config = StorageConfig::test_config(dir.path().to_path_buf());
    let engine = EmbeddedStorageEngine::open_with_fs(config, fs.clone()).expect("open");
    let realm = RealmId::generate();
    let more_than_the_memtable = vec![7; 5000];

    for (broken, key) in [("000001.sst.staging", b"a"), ("MANIFEST.new", b"b")] {
        let path = dir.path().join(broken);
        fs.break_path(&path);
        engine
            .put(&realm, key, &more_than_the_memtable)
            .expect_err("the disk refuses the flush");
        fs.mend();
    }
    assert!(dir.path().join("000002.sst").exists(), "the flush wrote it");

    engine.flush_memtable().expect("flush");

    let ssts: Vec<String> = files_of(dir.path())
        .into_keys()
        .filter(|name| name.contains(".sst"))
        .collect();
    assert_eq!(ssts, ["000003.sst"]);
    let retired = engine
        .files
        .hold()
        .expect("manifest")
        .listing()
        .retired
        .clone();
    assert_eq!(retired, [0u64; 0], "nothing is left to delete");
    for key in [b"a", b"b"] {
        assert!(engine.get(&realm, key).expect("get").is_some());
    }
}

#[test]
fn the_manifest_lists_exactly_the_records_that_the_ssts_hold() {
    for sync_mode in [SyncMode::EveryWrite, SyncMode::None] {
        let dir = tempfile::tempdir().expect("tempdir");
        let open = |flush_bytes: usize| {
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
            config.wal_config.sync_mode = sync_mode.clone();
            config.memtable_config.flush_threshold_bytes = flush_bytes;
            EmbeddedStorageEngine::open(config).expect("open")
        };
        let flushed = |engine: &EmbeddedStorageEngine| {
            engine.files.hold().expect("manifest").listing().flushed
        };
        let realm = RealmId::generate();
        let put = |engine: &EmbeddedStorageEngine, n: u8| {
            for i in 0..n {
                engine.put(&realm, &[n, i], b"v").expect("put");
            }
        };

        let engine = open(1_000_000);
        put(&engine, 3);
        engine.flush_memtable().expect("flush");
        assert_eq!(flushed(&engine), 3, "{sync_mode:?}");
        drop(engine);

        let engine = open(1_000_000);
        put(&engine, 4);
        engine.flush_memtable().expect("flush");
        assert_eq!(flushed(&engine), 7, "{sync_mode:?}, after a restart");
        put(&engine, 5);
        drop(engine);

        let engine = open(1);
        assert_eq!(flushed(&engine), 12, "{sync_mode:?}, flushed by the replay");
        for (n, i) in [(3, 2), (4, 3), (5, 4)] {
            assert!(engine.get(&realm, &[n, i]).expect("get").is_some());
        }
    }
}

#[test]
fn a_flush_wakes_the_compaction_at_the_highest_count_of_ssts() {
    for (max_sst_count, wakes) in [(2, [false, true]), (0, [false, false])] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.compaction.max_sst_count = max_sst_count;
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let wake = engine.compaction_notify();
        let woken = wakes.map(|_| {
            engine.put(&RealmId::generate(), b"k", b"v").expect("put");
            engine.flush_memtable().expect("flush");
            std::pin::pin!(wake.notified()).enable()
        });
        assert_eq!(woken, wakes, "max_sst_count {max_sst_count}");
    }
}
