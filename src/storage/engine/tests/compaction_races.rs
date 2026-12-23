use super::*;

struct MergeGateFs {
    inner: RealFs,
    reached: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl crate::storage::fs::Fs for MergeGateFs {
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
        let is_merge_tmp = path.to_string_lossy().ends_with(".sst.tmp");
        if is_merge_tmp {
            if let Some(tx) = self.reached.lock().expect("reached lock").take() {
                let _ = tx.send(());
                let (lock, cv) = &*self.release;
                let mut released = lock.lock().expect("release lock");
                while !*released {
                    released = cv.wait(released).expect("release wait");
                }
            }
        }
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
fn compaction_merge_io_does_not_hold_flush_lock() {
    use std::sync::atomic::Ordering;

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

    let (reached_tx, reached_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let gate_fs = Arc::new(MergeGateFs {
        inner: RealFs,
        reached: Mutex::new(Some(reached_tx)),
        release: Arc::clone(&release),
    });

    let engine = Arc::new(EmbeddedStorageEngine::open_with_fs(config, gate_fs).expect("open"));

    let value = vec![b'x'; 80];
    for i in 0..8u32 {
        engine
            .put(&realm, format!("k-{i:04}").as_bytes(), &value)
            .expect("put");
    }
    assert!(
        count_sst_files(dir.path()) >= 3,
        "expected several SSTs to accumulate before compaction"
    );

    let merge_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let engine = Arc::clone(&engine);
        let merge_done = Arc::clone(&merge_done);
        std::thread::spawn(move || {
            let merged = engine.compact_partial().expect("compact_partial");
            merge_done.store(true, Ordering::SeqCst);
            merged
        })
    };

    reached_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("merge should reach the gated tmp write");

    assert!(
        !merge_done.load(Ordering::SeqCst),
        "merge must still be parked mid-write for this assertion to be meaningful"
    );
    {
        let guard = engine.files.manifest.try_lock();
        assert!(
            guard.is_ok(),
            "flush_lock must NOT be held during SST merge I/O (HEA-1931)"
        );
    }

    {
        let (lock, cv) = &*release;
        *lock.lock().expect("release lock") = true;
        cv.notify_all();
    }
    let merged = worker.join().expect("compaction thread");
    assert!(merged >= 3, "partial compaction should have merged the run");

    for i in 0..8u32 {
        assert_eq!(
            engine
                .get(&realm, format!("k-{i:04}").as_bytes())
                .expect("get"),
            Some(value.clone()),
            "k-{i:04} must survive off-lock compaction"
        );
    }
}

struct FlushGateFs {
    inner: RealFs,
    armed: Arc<std::sync::atomic::AtomicBool>,
    flush_reached: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    flush_release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    comp_reached: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
}

impl crate::storage::fs::Fs for FlushGateFs {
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
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            match path.extension().and_then(|e| e.to_str()) {
                Some("staging") => {
                    if let Some(tx) = self.flush_reached.lock().expect("flush_reached").take() {
                        let _ = tx.send(());
                        let (lock, cv) = &*self.flush_release;
                        let mut released = lock.lock().expect("flush_release lock");
                        while !*released {
                            released = cv.wait(released).expect("flush_release wait");
                        }
                    }
                }
                Some("tmp") => {
                    if let Some(tx) = self.comp_reached.lock().expect("comp_reached").take() {
                        let _ = tx.send(());
                    }
                }
                _ => {}
            }
        }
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
fn compact_ssts_cannot_invert_recency_against_concurrent_flush() {
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 64 * 1024 * 1024;
    config.compaction = CompactionConfig {
        enabled: true,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 2,
    };

    let flush_release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (flush_reached_tx, flush_reached_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (comp_reached_tx, comp_reached_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate_fs = Arc::new(FlushGateFs {
        inner: RealFs,
        armed: Arc::clone(&armed),
        flush_reached: Mutex::new(Some(flush_reached_tx)),
        flush_release: Arc::clone(&flush_release),
        comp_reached: Mutex::new(Some(comp_reached_tx)),
    });

    let engine = Arc::new(EmbeddedStorageEngine::open_with_fs(config, gate_fs).expect("open"));

    let target = b"target".as_slice();
    let old_value = vec![b'O'; 32];
    let new_value = vec![b'N'; 32];

    engine
        .put(&realm, target, &old_value)
        .expect("put old target");
    engine.trigger_flush().expect("flush sst0");
    engine.put(&realm, b"filler-1", &old_value).expect("put f1");
    engine.trigger_flush().expect("flush sst1");
    engine.put(&realm, b"filler-2", &old_value).expect("put f2");
    engine.trigger_flush().expect("flush sst2");
    assert!(
        count_sst_files(dir.path()) >= 3,
        "expected three older SSTs before the concurrent flush"
    );

    engine
        .put(&realm, target, &new_value)
        .expect("put new target");

    armed.store(true, Ordering::SeqCst);
    let flush_worker = {
        let engine = Arc::clone(&engine);
        std::thread::spawn(move || engine.trigger_flush().expect("concurrent flush"))
    };
    flush_reached_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("flush should reach the gated .sst create");

    let compact_worker = {
        let engine = Arc::clone(&engine);
        std::thread::spawn(move || engine.compact_ssts(2).expect("compact_ssts"))
    };

    comp_reached_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the merge of the older SSTs runs while the flush of newer rows is open");

    {
        let (lock, cv) = &*flush_release;
        *lock.lock().expect("release lock") = true;
        cv.notify_all();
    }
    flush_worker.join().expect("flush thread");
    let merged_inputs = compact_worker.join().expect("compact thread");

    assert!(
        merged_inputs >= 3,
        "compact_ssts must merge at least the three older SSTs \
         (merged {merged_inputs}); a vacuous 0-input compaction would make the \
         recency assertion below pass for the wrong reason"
    );

    assert_eq!(
        engine.get(&realm, target).expect("get target"),
        Some(new_value),
        "the concurrently flushed NEW value must not be shadowed by the \
         compaction merge of OLDER SSTs (HEA-1937 F1)"
    );
    drop(engine);
    let reopened =
        EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
            .expect("reopen");
    assert_eq!(
        reopened.get(&realm, target).expect("get target"),
        Some(vec![b'N'; 32])
    );
}
