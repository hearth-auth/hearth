use super::*;

#[test]
fn flush_memtable_writes_the_buffer_out_to_an_sst() {
    let (dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine
        .put(&realm, b"shutdown-key", b"shutdown-value")
        .expect("put");

    let ssts_before = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count();

    engine.flush_memtable().expect("flush on shutdown");

    let ssts_after = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count();
    assert_eq!(
        ssts_after,
        ssts_before + 1,
        "flush_memtable must write one SST"
    );
    assert_eq!(
        engine.get(&realm, b"shutdown-key").expect("get"),
        Some(b"shutdown-value".to_vec()),
        "the flushed record must still read back"
    );
}

#[test]
fn torn_sst_body_write_does_not_brick_the_data_directory() {
    use crate::storage::fs::{Fs, FsFile, RealFs};
    use std::io;
    use std::path::{Path, PathBuf};

    struct TornSstFs;
    struct FailingFile;

    impl FsFile for FailingFile {
        fn write_all(&mut self, _buf: &[u8]) -> io::Result<()> {
            Err(io::Error::other("injected torn SST body write"))
        }
        fn read_to_end(&mut self, _buf: &mut Vec<u8>) -> io::Result<usize> {
            Err(io::Error::other("injected"))
        }
        fn sync_all(&self) -> io::Result<()> {
            Ok(())
        }
        fn seek(&mut self, _pos: io::SeekFrom) -> io::Result<u64> {
            Ok(0)
        }
        fn set_len(&self, _size: u64) -> io::Result<()> {
            Ok(())
        }
    }

    impl Fs for TornSstFs {
        fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
            RealFs.open_append(path)
        }
        fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
            let inner = RealFs.create(path)?;
            let is_sst = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".sst"));
            if is_sst {
                drop(inner);
                Ok(Box::new(FailingFile))
            } else {
                Ok(inner)
            }
        }
        fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
            RealFs.open_read(path)
        }
        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            RealFs.read(path)
        }
        fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
            RealFs.write(path, data)
        }
        fn create_dir_all(&self, path: &Path) -> io::Result<()> {
            RealFs.create_dir_all(path)
        }
        fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
            RealFs.read_dir(path)
        }
        fn remove_file(&self, path: &Path) -> io::Result<()> {
            RealFs.remove_file(path)
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            RealFs.rename(from, to)
        }
        fn sync_dir(&self, dir: &Path) -> io::Result<()> {
            RealFs.sync_dir(dir)
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open_with_fs(config, Arc::new(TornSstFs))
            .expect("open with fault fs");
        engine
            .put(&realm, b"survives", b"the-torn-write")
            .expect("put");
        engine
            .flush_memtable()
            .expect_err("the torn SST body write must surface as an error");
    }

    {
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config)
            .expect("a torn SST body write must not make the data directory unopenable");
        assert_eq!(
            engine.get(&realm, b"survives").expect("get"),
            Some(b"the-torn-write".to_vec()),
            "the acknowledged write must be recovered from the WAL"
        );
    }

    let leftover = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| {
            e.path()
                .extension()
                .is_some_and(|ext| ext == "tmp" || ext == "staging")
        })
        .count();
    assert_eq!(leftover, 0, "orphaned staging files must be swept at open");
}

#[test]
fn engine_memtable_flush_to_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig {
            flush_threshold_bytes: 100,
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

    for i in 0u32..20 {
        let key = format!("key-{i:04}");
        let val = format!("val-{i:04}");
        engine
            .put(&realm, key.as_bytes(), val.as_bytes())
            .expect("put");
    }

    let sst_count = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count();
    assert!(sst_count > 0, "flush should have created SST files");

    for i in 0u32..20 {
        let key = format!("key-{i:04}");
        let expected = format!("val-{i:04}");
        let actual = engine.get(&realm, key.as_bytes()).expect("get");
        assert_eq!(
            actual,
            Some(expected.into_bytes()),
            "key {key} should be readable after flush"
        );
    }
}

#[test]
fn concurrent_writes_during_flush_are_not_lost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig {
            flush_threshold_bytes: 256,
        },
        tiered_config: TieredConfig {
            hot_tier_capacity: 64,
            eviction_batch_size: 8,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        },
        allow_missing_keks: false,
        compaction: CompactionConfig::default(),
        dev_mode: true,
        block_cache_bytes: 4 * 1024 * 1024,
        clock: Arc::new(SystemClock),
    };
    let engine = std::sync::Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

    const THREADS: u32 = 4;
    const PER_THREAD: u32 = 800;

    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let engine = std::sync::Arc::clone(&engine);
            let realm = realm.clone();
            std::thread::spawn(move || {
                for i in 0..PER_THREAD {
                    let key = format!("t{t:02}-k{i:05}");
                    let val = format!("t{t:02}-v{i:05}");
                    engine
                        .put(&realm, key.as_bytes(), val.as_bytes())
                        .expect("put");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("writer thread panicked");
    }

    let mut lost = Vec::new();
    for t in 0..THREADS {
        for i in 0..PER_THREAD {
            let key = format!("t{t:02}-k{i:05}");
            let expected = format!("t{t:02}-v{i:05}");
            match engine.get(&realm, key.as_bytes()).expect("get") {
                Some(v) if v == expected.as_bytes() => {}
                _ => lost.push(key),
            }
        }
    }
    assert!(
        lost.is_empty(),
        "{} acknowledged writes were lost during concurrent flushes (e.g. {:?})",
        lost.len(),
        &lost[..lost.len().min(5)]
    );
}

#[test]
fn a_flush_for_a_full_memtable_skips_one_that_another_flush_emptied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let engine = EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
        .expect("open");

    engine
        .put(&realm, b"since", b"the other flush")
        .expect("put");
    assert!(!engine.active_memtable.should_flush());

    engine.flush_if_full().expect("flush_if_full");

    assert_eq!(
        count_sst_files(dir.path()),
        0,
        "a memtable below the threshold was flushed"
    );
    assert_eq!(
        engine.get(&realm, b"since").expect("get").as_deref(),
        Some(&b"the other flush"[..])
    );
}

#[test]
fn concurrent_writers_never_flush_a_memtable_below_the_threshold() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let config = StorageConfig::test_config(dir.path().to_path_buf());
    let threshold = config.memtable_config.flush_threshold_bytes;
    let engine = std::sync::Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

    const THREADS: u32 = 8;
    const PER_THREAD: u32 = 500;
    let value = [b'v'; 100];
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let engine = std::sync::Arc::clone(&engine);
            let realm = realm.clone();
            std::thread::spawn(move || {
                for i in 0..PER_THREAD {
                    let key = format!("t{t:02}-k{i:05}");
                    engine.put(&realm, key.as_bytes(), &value).expect("put");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("writer thread panicked");
    }

    let entry = 16 + "t00-k00000".len() + value.len();
    let min_entries = u32::try_from(threshold.div_ceil(entry)).expect("small");
    let readers = engine.sst_readers.load_full();
    assert!(
        readers.len() > 50,
        "expected many flushes, got {}",
        readers.len()
    );
    let small: Vec<u32> = readers
        .iter()
        .map(|r| r.entry_count())
        .filter(|&n| n < min_entries)
        .collect();
    assert!(
        small.is_empty(),
        "{} of {} SSTs hold fewer than {min_entries} entries: {small:?}",
        small.len(),
        readers.len()
    );
}

#[test]
fn wal_rotation_flushes_memtable_to_sst_before_truncating() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let big_val = vec![0xABu8; 512];

    {
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.wal_config.max_size = 4 * 1024;
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        for i in 0u32..16 {
            engine
                .put(&realm, format!("rot-key-{i:04}").as_bytes(), &big_val)
                .expect("put");
        }

        assert!(
            !engine.sst_readers.load().is_empty(),
            "WAL rotation must have triggered a memtable flush → at least one SST must exist"
        );
    }

    let reopened =
        EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
            .expect("reopen");
    for i in 0u32..16 {
        let got = reopened
            .get(&realm, format!("rot-key-{i:04}").as_bytes())
            .expect("get");
        assert_eq!(
            got.as_deref(),
            Some(big_val.as_slice()),
            "rot-key-{i:04} must survive WAL rotation + reopen (flushed, not truncated away)"
        );
    }
}

#[test]
fn a_write_past_the_early_flush_mark_flushes_and_shortens_the_log() {
    use crate::storage::wal::SyncMode;
    for sync_mode in [SyncMode::EveryWrite, SyncMode::None] {
        early_flush_before_rotation(&sync_mode);
    }
}

fn early_flush_before_rotation(sync_mode: &crate::storage::wal::SyncMode) {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let value = vec![0xABu8; 512];
    let max_size = 64 * 1024;
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.max_size = max_size;
    config.wal_config.sync_mode = sync_mode.clone();
    config.set_memtable_flush_bytes(64 * 1024 * 1024);
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let wal_len = || {
        std::fs::metadata(dir.path().join("hearth.wal"))
            .expect("wal")
            .len()
    };

    let mut i = 0u32;
    let mut longest = 0;
    while wal_len() >= longest {
        longest = wal_len();
        assert!(
            engine.sst_readers.load().is_empty(),
            "{sync_mode:?}: no flush before the mark"
        );
        assert!(
            longest <= max_size,
            "{sync_mode:?}: the log never got shorter"
        );
        engine
            .put(&realm, format!("k-{i:05}").as_bytes(), &value)
            .expect("put");
        i += 1;
    }

    assert!(
        longest > max_size / 2,
        "{sync_mode:?}: the flush came too early, at {longest} bytes"
    );
    assert_eq!(
        engine.sst_readers.load().len(),
        1,
        "{sync_mode:?}: a write past the early-flush mark must flush the memtable once"
    );
    drop(engine);
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.sync_mode = sync_mode.clone();
    let engine = EmbeddedStorageEngine::open(config).expect("reopen");
    for k in 0..i {
        assert_eq!(
            engine
                .get(&realm, format!("k-{k:05}").as_bytes())
                .expect("get")
                .as_deref(),
            Some(value.as_slice()),
            "{sync_mode:?}: row {k} of {i}"
        );
    }
}

#[test]
fn count_trigger_bounds_sst_count_with_early_and_rotation_flushes() {
    const TRIGGER: usize = 12;
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let value = vec![0xABu8; 200];
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.max_size = 256 * 1024;
    config.set_memtable_flush_bytes(64 * 1024);
    config.compaction = CompactionConfig {
        enabled: true,
        interval_secs: 0,
        min_sst_count: 3,
        max_sst_count: TRIGGER,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    let mut most = 0;
    for i in 0u32..20_000 {
        engine
            .put(&realm, format!("k-{i:06}").as_bytes(), &value)
            .expect("put");
        while engine.sst_readers.load().len() >= TRIGGER {
            if engine.compact_partial().expect("compact_partial") == 0 {
                break;
            }
        }
        most = most.max(engine.sst_readers.load().len());
    }

    let sizes: Vec<u32> = engine
        .sst_readers
        .load()
        .iter()
        .map(|r| r.entry_count())
        .collect();
    assert!(
        most <= TRIGGER,
        "the live SST count reached {most} (trigger {TRIGGER}); entries per SST, \
         newest first: {sizes:?}"
    );
    assert_eq!(
        engine.get(&realm, b"k-000000").expect("get").as_deref(),
        Some(value.as_slice())
    );
}

struct SstOpenFailFs {
    inner: RealFs,
    fail: Mutex<Option<std::path::PathBuf>>,
}

impl SstOpenFailFs {
    fn arm(&self, path: std::path::PathBuf) {
        *self.fail.lock().expect("fail slot") = Some(path);
    }

    fn disarm(&self) {
        *self.fail.lock().expect("fail slot") = None;
    }

    fn check(&self, path: &std::path::Path) -> std::io::Result<()> {
        if self.fail.lock().expect("fail slot").as_deref() == Some(path) {
            return Err(std::io::Error::other("injected SST open failure"));
        }
        Ok(())
    }
}

impl crate::storage::fs::Fs for SstOpenFailFs {
    fn open_append(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        self.inner.open_append(path)
    }

    fn create(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        self.inner.create(path)
    }

    fn open_read(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        self.check(path)?;
        self.inner.open_read(path)
    }

    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.check(path)?;
        self.inner.read(path)
    }

    fn read_prefix(&self, path: &std::path::Path, len: usize) -> std::io::Result<Vec<u8>> {
        self.check(path)?;
        self.inner.read_prefix(path, len)
    }

    fn map_readonly(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<crate::storage::fs::FileBacking> {
        self.check(path)?;
        self.inner.map_readonly(path)
    }

    fn write(&self, path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
        self.inner.write(path, data)
    }

    fn create_dir_all(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.inner.create_dir_all(path)
    }

    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
        self.inner.read_dir(path)
    }

    fn remove_file(&self, path: &std::path::Path) -> std::io::Result<()> {
        self.inner.remove_file(path)
    }

    fn rename(&self, from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }

    fn sync_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        self.inner.sync_dir(dir)
    }
}

#[test]
fn rotation_flush_that_cannot_open_its_sst_fails_and_keeps_deletes_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let fs = Arc::new(SstOpenFailFs {
        inner: RealFs,
        fail: Mutex::new(None),
    });
    let config = StorageConfig::test_config(dir.path().to_path_buf());
    let engine =
        EmbeddedStorageEngine::open_with_fs(config, Arc::clone(&fs) as Arc<dyn Fs>).expect("open");

    engine.put(&realm, b"doomed", b"secret").expect("put");
    engine.trigger_flush().expect("flush value");
    engine.delete(&realm, b"doomed").expect("delete");
    engine.trigger_flush().expect("flush tombstone");
    engine
        .put(&realm, b"pending", b"kept")
        .expect("put pending");
    let next_sst = engine
        .sst_readers
        .load_full()
        .first()
        .map(|r| dir.path().join(format!("{:06}.sst", r.sst_number() + 1)))
        .expect("the newest SST holds the tombstone");

    fs.arm(next_sst);
    let rotation = engine.wal.run_pre_rotate_fn();
    fs.disarm();

    assert_eq!(
        engine.get(&realm, b"doomed").expect("get"),
        None,
        "a rotation flush that could not open its SST published a reader list without \
         the tombstone's SST, and the deleted value came back"
    );
    assert!(
        matches!(rotation, Err(StorageError::Io(_))),
        "a rotation flush that cannot open its SST must fail, so the WAL segment is not \
         truncated"
    );
    assert_eq!(
        engine.get(&realm, b"pending").expect("get pending"),
        Some(b"kept".to_vec()),
        "the failed flush must fold its parked memtable back"
    );

    engine.compact_ssts(2).expect("compact");
    assert_eq!(engine.get(&realm, b"doomed").expect("get"), None);

    drop(engine);
    let reopened =
        EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
            .expect("reopen");
    assert_eq!(
        reopened.get(&realm, b"doomed").expect("get after reopen"),
        None,
        "the delete must survive a restart"
    );
    assert_eq!(
        reopened
            .get(&realm, b"pending")
            .expect("get pending after reopen"),
        Some(b"kept".to_vec()),
    );
}
