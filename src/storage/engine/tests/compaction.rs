use super::*;

#[test]
fn engine_compaction_reduces_sst_count_and_preserves_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 50;
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    for i in 0u32..50 {
        engine
            .put(
                &realm,
                format!("c-{i:04}").as_bytes(),
                format!("val-{i:04}").as_bytes(),
            )
            .expect("put");
    }

    let sst_before = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count();
    assert!(
        sst_before >= 2,
        "expected at least 2 SST files before compaction, got {sst_before}"
    );

    let compacted = engine.compact_ssts(2).expect("compact_ssts");
    assert_eq!(
        compacted, sst_before,
        "compacted count should match input SST count"
    );

    let sst_after = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count();
    assert_eq!(
        sst_after, 1,
        "after compaction there should be exactly 1 SST file, got {sst_after}"
    );

    for i in 0u32..50 {
        let key = format!("c-{i:04}");
        assert_eq!(
            engine.get(&realm, key.as_bytes()).expect("get"),
            Some(format!("val-{i:04}").into_bytes()),
            "key {key} should be accessible after compaction"
        );
    }
}

#[test]
fn engine_compaction_skips_when_below_min_sst_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    engine.put(&realm, b"a", b"val-a").expect("put");

    let compacted = engine.compact_ssts(5).expect("compact_ssts");
    assert_eq!(
        compacted, 0,
        "compaction should skip when SST count is below min_sst_count"
    );
}

#[test]
fn engine_compaction_succeeds_at_exact_min_sst_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 50;
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    for i in 0u32..30 {
        engine
            .put(
                &realm,
                format!("b-{i:04}").as_bytes(),
                format!("vb-{i:04}").as_bytes(),
            )
            .expect("put");
    }

    let sst_before = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .count();

    assert!(
        sst_before >= 2,
        "setup must flush ≥2 SSTs to exercise the exact-min_sst_count boundary, got {sst_before}"
    );

    let compacted = engine.compact_ssts(2).expect("compact_ssts");
    assert_eq!(
        compacted, sst_before,
        "compaction at exact min_sst_count boundary should compact every SST"
    );

    for i in 0u32..30 {
        let key = format!("b-{i:04}");
        assert_eq!(
            engine.get(&realm, key.as_bytes()).expect("get"),
            Some(format!("vb-{i:04}").into_bytes()),
            "value for {key} must survive compaction at the boundary"
        );
    }
}

#[test]
fn engine_compaction_removes_tombstones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 50;
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    for i in 0u32..20 {
        engine
            .put(
                &realm,
                format!("k-{i:04}").as_bytes(),
                format!("val-{i:04}").as_bytes(),
            )
            .expect("put");
    }
    for i in 0u32..10 {
        engine
            .delete(&realm, format!("k-{i:04}").as_bytes())
            .expect("delete");
    }

    engine.put(&realm, b"flush-a", b"x").expect("put");
    engine.put(&realm, b"flush-b", b"x").expect("put");

    let compacted = engine.compact_ssts(2).expect("compact");
    assert!(compacted > 0, "should have compacted at least 2 SSTs");

    let readers = engine.sst_readers.load();
    assert_eq!(readers.len(), 1, "should be 1 SST after compaction");
    for (_key, value) in readers[0].iter_all().expect("iter_all") {
        assert!(
            !matches!(value, MemtableValue::Tombstone),
            "compacted SST must contain zero tombstones"
        );
    }

    for i in 0u32..10 {
        assert_eq!(
            engine
                .get(&realm, format!("k-{i:04}").as_bytes())
                .expect("get"),
            None,
            "deleted key k-{i:04} must not be reachable after compaction"
        );
    }

    for i in 10u32..20 {
        assert_eq!(
            engine
                .get(&realm, format!("k-{i:04}").as_bytes())
                .expect("get"),
            Some(format!("val-{i:04}").into_bytes()),
        );
    }
}

struct UnlinkFailFs {
    inner: RealFs,
}

impl crate::storage::fs::Fs for UnlinkFailFs {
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
        self.inner.open_read(path)
    }

    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }

    fn map_readonly(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<crate::storage::fs::FileBacking> {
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
        if path.extension().is_some_and(|e| e == "sst") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected unlink failure",
            ));
        }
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
fn full_compaction_unlink_failure_keeps_deleted_key_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine =
        EmbeddedStorageEngine::open_with_fs(config, Arc::new(UnlinkFailFs { inner: RealFs }))
            .expect("open");

    engine
        .put(&realm, b"doomed", b"secret")
        .expect("put doomed");
    engine.trigger_flush().expect("flush 1");
    engine.delete(&realm, b"doomed").expect("delete doomed");
    engine.trigger_flush().expect("flush 2");
    engine.put(&realm, b"live", b"present").expect("put live");
    engine.trigger_flush().expect("flush 3");

    assert_eq!(
        engine.get(&realm, b"doomed").expect("get"),
        None,
        "doomed must read as deleted before compaction"
    );

    assert_eq!(
        engine.compact_ssts(2).expect("the merge is complete"),
        3,
        "MANIFEST names the output, so an input that cannot be unlinked is only a leftover"
    );

    assert_eq!(
        engine
            .get(&realm, b"doomed")
            .expect("get after failed compaction"),
        None,
        "a failed unlink must not resurrect the deleted key"
    );
    assert_eq!(
        engine.get(&realm, b"live").expect("get live"),
        Some(b"present".to_vec()),
        "live key must survive the failed compaction"
    );
    assert_doomed_stays_deleted_after_a_restart(engine, dir.path(), &realm);
}

fn assert_doomed_stays_deleted_after_a_restart(
    engine: EmbeddedStorageEngine,
    dir: &std::path::Path,
    realm: &RealmId,
) {
    assert!(
        count_sst_files(dir) > engine.sst_readers.load().len(),
        "precondition: a merged-away SST is still on the disk"
    );
    drop(engine);
    let engine =
        EmbeddedStorageEngine::open(StorageConfig::test_config(dir.to_path_buf())).expect("reopen");
    assert_eq!(engine.get(realm, b"doomed").expect("get"), None);
    assert_eq!(
        count_sst_files(dir),
        engine.sst_readers.load().len(),
        "the start removes the merged-away SSTs"
    );
}

#[test]
fn partial_compaction_unlink_failure_keeps_deleted_key_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.compaction = CompactionConfig {
        enabled: true,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 8,
        merge_min: 2,
    };
    let engine =
        EmbeddedStorageEngine::open_with_fs(config, Arc::new(UnlinkFailFs { inner: RealFs }))
            .expect("open");

    engine
        .put(&realm, b"doomed", b"secret")
        .expect("put doomed");
    engine.trigger_flush().expect("flush 1");
    engine.delete(&realm, b"doomed").expect("delete doomed");
    engine.trigger_flush().expect("flush 2");

    assert_eq!(
        engine.get(&realm, b"doomed").expect("get"),
        None,
        "doomed must read as deleted before compaction"
    );

    assert_eq!(
        engine.compact_partial().expect("the merge is complete"),
        2,
        "MANIFEST names the output, so an input that cannot be unlinked is only a leftover"
    );

    assert_eq!(
        engine
            .get(&realm, b"doomed")
            .expect("get after failed compaction"),
        None,
        "a failed unlink must not resurrect the deleted key in the partial path"
    );
    assert_doomed_stays_deleted_after_a_restart(engine, dir.path(), &realm);
}

struct FailAfterNthUnlinkFs {
    inner: RealFs,
    allow: std::sync::atomic::AtomicUsize,
}

impl crate::storage::fs::Fs for FailAfterNthUnlinkFs {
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
        self.inner.open_read(path)
    }

    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        self.inner.read(path)
    }

    fn map_readonly(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<crate::storage::fs::FileBacking> {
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
        if path.extension().is_some_and(|e| e == "sst") {
            let remaining = self.allow.load(std::sync::atomic::Ordering::SeqCst);
            if remaining == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected unlink failure after N successes",
                ));
            }
            self.allow
                .store(remaining - 1, std::sync::atomic::Ordering::SeqCst);
        }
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
fn full_compaction_partial_unlink_failure_keeps_deleted_key_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open_with_fs(
        config,
        Arc::new(FailAfterNthUnlinkFs {
            inner: RealFs,
            allow: std::sync::atomic::AtomicUsize::new(2),
        }),
    )
    .expect("open");

    engine
        .put(&realm, b"doomed", b"secret")
        .expect("put doomed");
    engine.trigger_flush().expect("flush 1");
    engine.delete(&realm, b"doomed").expect("delete doomed");
    engine.trigger_flush().expect("flush 2");
    engine.put(&realm, b"live", b"present").expect("put live");
    engine.trigger_flush().expect("flush 3");

    assert_eq!(
        engine.get(&realm, b"doomed").expect("get"),
        None,
        "doomed must read as deleted before compaction"
    );

    assert_eq!(
        engine.compact_ssts(2).expect("the merge is complete"),
        3,
        "MANIFEST names the output, so an input that cannot be unlinked is only a leftover"
    );

    assert_eq!(
        engine.get(&realm, b"doomed").expect("get after abort"),
        None,
        "in-memory reader set must keep the delete after a mid-loop abort"
    );

    engine.put(&realm, b"probe", b"x").expect("put probe");
    engine.trigger_flush().expect("flush probe");
    assert_eq!(
        engine.get(&realm, b"doomed").expect("get after reload"),
        None,
        "a partial unlink failure must not resurrect the deleted key on the next reload (HEA-1986)"
    );
    assert_eq!(
        engine.get(&realm, b"live").expect("get live after reload"),
        Some(b"present".to_vec()),
        "the live key must survive the aborted compaction"
    );
}

#[test]
fn partial_compaction_bounds_sst_count_and_preserves_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 50;
    config.compaction = CompactionConfig {
        enabled: true,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 8,
        merge_min: 3,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    let value = vec![b'x'; 80];

    engine
        .put(&realm, b"aaa-oldest-marker", b"oldest-value")
        .expect("put marker");
    engine
        .put(&realm, b"aaa-doomed", b"temp")
        .expect("put doomed");
    engine.delete(&realm, b"aaa-doomed").expect("delete doomed");

    const N: u32 = 300;
    let mut max_live: usize = 0;
    for i in 0..N {
        engine
            .put(&realm, format!("k-{i:04}").as_bytes(), &value)
            .expect("put");
        if count_sst_files(dir.path()) >= 8 {
            engine.compact_partial().expect("compact_partial");
        }
        max_live = max_live.max(count_sst_files(dir.path()));
    }

    assert!(
        max_live <= 24,
        "partial compaction must cap SST fan-out at a small constant, peaked at {max_live}"
    );

    loop {
        if engine.compact_partial().expect("drain compact_partial") == 0 {
            break;
        }
    }

    assert_eq!(
        engine
            .get(&realm, b"aaa-oldest-marker")
            .expect("get marker"),
        Some(b"oldest-value".to_vec()),
        "key in the oldest SST must survive partial compaction (no loss)"
    );
    for i in 0..N {
        assert_eq!(
            engine
                .get(&realm, format!("k-{i:04}").as_bytes())
                .expect("get"),
            Some(value.clone()),
            "k-{i:04} must survive partial compaction"
        );
    }
    assert_eq!(
        engine.get(&realm, b"aaa-doomed").expect("get doomed"),
        None,
        "partial compaction must not resurrect a deleted key"
    );
}

#[test]
fn partial_compaction_bounds_write_amplification_vs_full_merge() {
    fn write_amp(n: u32, size_tiered: bool) -> u32 {
        const TRIGGER: usize = 8;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 50;
        config.compaction = CompactionConfig {
            enabled: true,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: TRIGGER,
            merge_min: 4,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let realm = RealmId::generate();
        let value = vec![b'x'; 40];

        for i in 0..n {
            engine
                .put(&realm, format!("k-{i:05}").as_bytes(), &value)
                .expect("put");
            while count_sst_files(dir.path()) >= TRIGGER {
                let merged = if size_tiered {
                    engine.compact_partial().expect("compact_partial")
                } else {
                    engine.compact_ssts(2).expect("compact_ssts")
                };
                if merged == 0 {
                    break;
                }
            }
        }
        u32::try_from(engine.compaction_records_written()).expect("records written fit u32")
    }

    const N: u32 = 100;
    const N2: u32 = 200;

    let partial_small = write_amp(N, true);
    let partial_large = write_amp(N2, true);
    let full_small = write_amp(N, false);
    let full_large = write_amp(N2, false);

    let partial_amp_small = f64::from(partial_small) / f64::from(N);
    let partial_amp_large = f64::from(partial_large) / f64::from(N2);
    let full_amp_small = f64::from(full_small) / f64::from(N);
    let full_amp_large = f64::from(full_large) / f64::from(N2);

    assert!(
        full_amp_large >= full_amp_small * 1.5,
        "full-merge-on-trigger should show super-linear (quadratic) write amp: \
         amp(N)={full_amp_small:.2} amp(2N)={full_amp_large:.2}"
    );

    assert!(
        partial_amp_large <= partial_amp_small * 1.4,
        "size-tiered partial compaction must keep write amp ~flat (sub-quadratic): \
         amp(N)={partial_amp_small:.2} amp(2N)={partial_amp_large:.2}"
    );

    assert!(
        partial_large * 2 <= full_large,
        "size-tiered partial compaction should rewrite far fewer records than \
         full-merge-on-trigger at 2N: partial={partial_large} full={full_large}"
    );
}

#[test]
fn tier_run_counts_only_near_equal_ssts_and_takes_in_small_ones() {
    assert_eq!(select_tier_run(&[10; 5], 4), Some((0, 4)));
    let segment_newest_first = [30, 79, 293, 293, 293];
    let two_segments: Vec<u32> = segment_newest_first.repeat(2);
    assert_eq!(select_tier_run(&two_segments, 4), Some((2, 9)));
    assert_eq!(select_tier_run(&segment_newest_first, 4), None);
    assert_eq!(select_tier_run(&[100, 100, 100, 400, 400], 4), None);
    assert_eq!(select_tier_run(&[100, 100, 100, 100, 400], 4), Some((0, 3)));
    assert_eq!(
        select_tier_run(&[100, 100, 100, 400, 400, 400, 400], 4),
        Some((3, 6))
    );
    assert_eq!(select_tier_run(&[100, 10, 10, 10, 10], 4), Some((1, 4)));
    assert_eq!(select_tier_run(&[], 4), None);
}

#[test]
fn a_compaction_whose_rename_fails_leaves_no_temporary_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let engine = EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
        .expect("open");
    for value in [b"one", b"two"] {
        engine.put(&realm, b"key", value).expect("put");
        engine.trigger_flush().expect("flush");
    }
    std::fs::create_dir(dir.path().join("000003.sst")).expect("block the name of the output");

    engine
        .compact_ssts(2)
        .expect_err("the output cannot take its name");

    let left: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "tmp"))
        .collect();
    assert_eq!(left, Vec::<std::path::PathBuf>::new());
    assert_eq!(
        engine.get(&realm, b"key").expect("get"),
        Some(b"two".to_vec())
    );
}

#[test]
fn a_merge_looks_for_room_after_each_mebibyte_and_stops_without_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = usize::MAX;
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    let value = vec![7; 64 * 1024];
    for n in 0u32..48 {
        engine.put(&realm, &n.to_be_bytes(), &value).expect("put");
    }
    engine.flush_memtable().expect("flush");
    let run = engine.sst_readers.load_full().to_vec();
    assert_eq!(run.len(), 1);

    let refused = engine
        .files
        .merge(&run, false, &|| Err(StorageError::DiskFull));
    assert!(matches!(refused, Err(StorageError::DiskFull)));

    let looks = std::cell::Cell::new(0);
    let merged = engine.files.merge(&run, false, &|| {
        looks.set(looks.get() + 1);
        Ok(())
    });
    assert_eq!(merged.expect("merge"), 48);
    assert_eq!(looks.get(), 3, "looks while 3 MiB are merged");
}
