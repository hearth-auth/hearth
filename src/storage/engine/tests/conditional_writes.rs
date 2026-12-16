use super::*;

#[test]
fn put_if_absent_first_writer_wins_single_thread() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();

    assert!(
        engine.put_if_absent(&realm, b"jti", b"1").expect("first"),
        "first put_if_absent should insert"
    );
    assert!(
        !engine.put_if_absent(&realm, b"jti", b"2").expect("second"),
        "second put_if_absent should observe the key and skip"
    );
    assert_eq!(
        engine.get(&realm, b"jti").expect("get"),
        Some(b"1".to_vec())
    );
}

#[test]
fn increment_u64_is_atomic_under_concurrency() {
    use std::sync::{Arc, Barrier};

    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();

    const THREADS: usize = 12;
    const PER_THREAD: usize = 25;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            let realm = realm.clone();
            std::thread::spawn(move || {
                barrier.wait();
                (0..PER_THREAD)
                    .map(|_| engine.increment_u64(&realm, b"ctr").expect("increment"))
                    .collect::<Vec<u64>>()
            })
        })
        .collect();
    let mut seen: Vec<u64> = handles
        .into_iter()
        .flat_map(|h| h.join().expect("join"))
        .collect();
    seen.sort_unstable();
    let expected: Vec<u64> = (1..=(THREADS * PER_THREAD) as u64).collect();
    assert_eq!(
        seen, expected,
        "every increment must return a distinct successor"
    );
    assert_eq!(
        engine.get(&realm, b"ctr").expect("get"),
        Some(((THREADS * PER_THREAD) as u64).to_le_bytes().to_vec()),
    );
}

#[test]
fn increment_u64_does_not_wait_for_the_put_if_absent_lock() {
    use std::sync::Arc;

    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let held = engine.put_if_absent_lock.lock().expect("lock");
    let (tx, rx) = std::sync::mpsc::channel();
    let incrementer = {
        let engine = Arc::clone(&engine);
        std::thread::spawn(move || {
            let _ = tx.send(engine.increment_u64(&realm, b"ctr").expect("increment"));
        })
    };
    let outcome = rx.recv_timeout(std::time::Duration::from_secs(5));
    drop(held);
    incrementer.join().expect("join");
    assert_eq!(
        outcome.ok(),
        Some(1),
        "increment_u64 waited on the put_if_absent lock"
    );
}

#[test]
fn increment_u64_refuses_a_corrupted_counter() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"ctr", b"xyz").expect("put");
    assert!(matches!(
        engine.increment_u64(&realm, b"ctr"),
        Err(StorageError::DeserializationFailed { .. })
    ));
    assert_eq!(
        engine.get(&realm, b"ctr").expect("get"),
        Some(b"xyz".to_vec())
    );
}

type Gate = Arc<(Mutex<bool>, std::sync::Condvar)>;
type Reached = Arc<Mutex<Option<std::sync::mpsc::SyncSender<()>>>>;

struct WalSyncGateFs {
    inner: RealFs,
    armed: Arc<std::sync::atomic::AtomicBool>,
    reached: Reached,
    release: Gate,
}
struct GatedFile {
    inner: Box<dyn crate::storage::fs::FsFile>,
    armed: Arc<std::sync::atomic::AtomicBool>,
    reached: Reached,
    release: Gate,
}
impl crate::storage::fs::FsFile for GatedFile {
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.inner.write_all(buf)
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
        self.inner.read_to_end(buf)
    }
    fn sync_all(&self) -> std::io::Result<()> {
        self.inner.sync_all()
    }
    fn sync_data(&self) -> std::io::Result<()> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some(tx) = self.reached.lock().expect("reached").take() {
                let _ = tx.send(());
                let (lock, cv) = &*self.release;
                let mut released = lock.lock().expect("release");
                while !*released {
                    released = cv.wait(released).expect("release wait");
                }
            }
        }
        self.inner.sync_data()
    }
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
    fn set_len(&self, size: u64) -> std::io::Result<()> {
        self.inner.set_len(size)
    }
}
impl crate::storage::fs::Fs for WalSyncGateFs {
    fn open_append(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        Ok(Box::new(GatedFile {
            inner: self.inner.open_append(path)?,
            armed: Arc::clone(&self.armed),
            reached: Arc::clone(&self.reached),
            release: Arc::clone(&self.release),
        }))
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
fn put_if_absent_waits_for_its_fsync_outside_the_lock() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Condvar;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let fs = Arc::new(WalSyncGateFs {
        inner: RealFs,
        armed: Arc::new(AtomicBool::new(false)),
        reached: Arc::new(Mutex::new(Some(tx))),
        release: Arc::new((Mutex::new(false), Condvar::new())),
    });
    let engine = Arc::new(
        EmbeddedStorageEngine::open_with_fs(config, Arc::clone(&fs) as Arc<dyn Fs>).expect("open"),
    );
    let realm = RealmId::generate();

    fs.armed.store(true, Ordering::SeqCst);
    let writer = {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        std::thread::spawn(move || engine.put_if_absent(&realm, b"spent", b"1"))
    };
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the write reached its fsync");

    let free = engine.put_if_absent_lock.try_lock().is_ok();

    let (lock, cv) = &*fs.release;
    *lock.lock().expect("release") = true;
    cv.notify_all();
    assert!(writer.join().expect("writer").expect("put_if_absent"));
    assert!(
        free,
        "put_if_absent held the engine-wide lock while it waited for its fsync"
    );
    assert!(
        !engine
            .put_if_absent(&realm, b"spent", b"2")
            .expect("second"),
        "a second claim of the same key must still lose"
    );
}

#[test]
fn put_if_absent_exactly_one_winner_under_concurrency() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();

    const N: usize = 16;
    let barrier = Arc::new(Barrier::new(N));
    let winners = Arc::new(AtomicUsize::new(0));

    let handles: Vec<_> = (0..N)
        .map(|i| {
            let engine = Arc::clone(&engine);
            let barrier = Arc::clone(&barrier);
            let winners = Arc::clone(&winners);
            let realm = realm.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let value = i.to_string();
                if engine
                    .put_if_absent(&realm, b"jti", value.as_bytes())
                    .expect("put_if_absent")
                {
                    winners.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("join");
    }

    assert_eq!(
        winners.load(Ordering::SeqCst),
        1,
        "exactly one concurrent put_if_absent must succeed"
    );
    assert!(
        engine.get(&realm, b"jti").expect("get").is_some(),
        "the winning write must be durable"
    );
}

#[test]
fn enqueue_batch_if_absent_writes_the_guard_and_entries_in_one_record() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let realm = RealmId::generate();
    let entries = vec![
        (b"family".to_vec(), b"rotated".to_vec()),
        (b"session".to_vec(), b"slid".to_vec()),
    ];
    {
        let engine = EmbeddedStorageEngine::open(config.clone()).expect("open");
        let (syncs, records) = (engine.wal_sync_count(), engine.wal_commit_profile().entries);
        let handle = engine
            .enqueue_batch_if_absent(&realm, b"claim", b"1", &entries)
            .expect("enqueue")
            .expect("the guard was absent");
        engine.await_batch_durable(handle).expect("durable");
        assert_eq!(engine.wal_sync_count() - syncs, 1, "one sync");
        assert_eq!(
            engine.wal_commit_profile().entries - records,
            1,
            "the guard and the entries are one WAL record"
        );
    }
    let engine = EmbeddedStorageEngine::open(config).expect("reopen");
    assert_eq!(
        engine.get(&realm, b"claim").expect("get"),
        Some(b"1".to_vec())
    );
    for (key, value) in &entries {
        assert_eq!(engine.get(&realm, key).expect("get").as_ref(), Some(value));
    }
}

#[test]
fn enqueue_batch_if_absent_writes_nothing_when_the_guard_is_present() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"claim", b"first").expect("put");

    let handle = engine
        .enqueue_batch_if_absent(
            &realm,
            b"claim",
            b"second",
            &[(b"rec".to_vec(), b"v".to_vec())],
        )
        .expect("enqueue");

    assert!(handle.is_none(), "a present guard writes nothing");
    assert_eq!(
        engine.get(&realm, b"claim").expect("get"),
        Some(b"first".to_vec())
    );
    assert_eq!(engine.get(&realm, b"rec").expect("get"), None);
}

#[test]
fn enqueue_batch_if_absent_exactly_one_winner_under_concurrency() {
    use std::sync::Barrier;

    const N: usize = 16;
    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let barrier = Arc::new(Barrier::new(N));
    let writers: Vec<_> = (0..N)
        .map(|i| {
            let (engine, barrier, realm) =
                (Arc::clone(&engine), Arc::clone(&barrier), realm.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let value = i.to_string().into_bytes();
                let handle = engine
                    .enqueue_batch_if_absent(
                        &realm,
                        b"claim",
                        b"1",
                        &[(b"rec".to_vec(), value.clone())],
                    )
                    .expect("enqueue")?;
                engine.await_batch_durable(handle).expect("durable");
                Some(value)
            })
        })
        .collect();
    let winners: Vec<Vec<u8>> = writers
        .into_iter()
        .filter_map(|w| w.join().expect("join"))
        .collect();

    assert_eq!(winners.len(), 1, "exactly one caller writes");
    assert_eq!(
        engine.get(&realm, b"rec").expect("get").as_ref(),
        winners.first()
    );
}
