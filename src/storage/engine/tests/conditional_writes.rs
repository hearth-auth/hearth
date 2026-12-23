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
fn increment_u64_keeps_a_conditional_write_that_lands_just_before_its_log_record() {
    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let once = std::sync::atomic::AtomicBool::new(true);
    let (inner, key_realm) = (Arc::downgrade(&engine), realm.clone());
    engine.set_pre_wal_hook(Arc::new(move || {
        if once.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let inner = inner.upgrade().expect("engine");
            assert!(inner
                .write_batch_if(
                    &key_realm,
                    &[Precondition::absent(b"ctr".to_vec())],
                    &[(b"ctr".to_vec(), 41_u64.to_le_bytes().to_vec())],
                    &[],
                )
                .expect("conditional write"));
        }
    }));

    assert_eq!(engine.increment_u64(&realm, b"ctr").expect("increment"), 42);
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

#[test]
fn write_batch_if_applies_puts_and_deletes_when_every_condition_holds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let realm = RealmId::generate();
    {
        let engine = EmbeddedStorageEngine::open(config.clone()).expect("open");
        engine.put(&realm, b"row", b"v1").expect("put");
        engine.put(&realm, b"index:old", b"id").expect("put");
        let (syncs, records) = (engine.wal_sync_count(), engine.wal_commit_profile().entries);
        assert!(engine
            .write_batch_if(
                &realm,
                &[
                    Precondition::unchanged(b"row".to_vec(), b"v1".to_vec()),
                    Precondition::absent(b"index:new".to_vec()),
                ],
                &[
                    (b"row".to_vec(), b"v2".to_vec()),
                    (b"index:new".to_vec(), b"id".to_vec()),
                ],
                &[b"index:old".to_vec()],
            )
            .expect("write_batch_if"));
        assert_eq!(engine.wal_sync_count() - syncs, 1, "one sync");
        assert_eq!(
            engine.wal_commit_profile().entries - records,
            1,
            "the puts and the deletes are one WAL record"
        );
    }
    let engine = EmbeddedStorageEngine::open(config).expect("reopen");
    let read = |key: &[u8]| engine.get(&realm, key).expect("get");
    assert_eq!(read(b"row"), Some(b"v2".to_vec()));
    assert_eq!(read(b"index:new"), Some(b"id".to_vec()));
    assert_eq!(read(b"index:old"), None);
}

#[test]
fn write_batch_if_writes_nothing_when_one_condition_fails() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"row", b"v2").expect("put");
    engine.put(&realm, b"other", b"x").expect("put");

    let holds = Precondition::unchanged(b"other".to_vec(), b"x".to_vec());
    for fails in [
        Precondition::unchanged(b"row".to_vec(), b"v1".to_vec()),
        Precondition::absent(b"row".to_vec()),
        Precondition::unchanged(b"missing".to_vec(), Vec::new()),
    ] {
        assert!(
            !engine
                .write_batch_if(
                    &realm,
                    &[holds.clone(), fails.clone()],
                    &[(b"row".to_vec(), b"mine".to_vec())],
                    &[b"other".to_vec()],
                )
                .expect("write_batch_if"),
            "{fails:?} does not hold"
        );
    }
    assert_eq!(
        engine.get(&realm, b"row").expect("get"),
        Some(b"v2".to_vec())
    );
    assert_eq!(
        engine.get(&realm, b"other").expect("get"),
        Some(b"x".to_vec())
    );
}

#[test]
fn write_batch_if_sees_a_plain_write_that_lands_just_before_its_log_record() {
    use std::sync::atomic::{AtomicBool, Ordering};

    for sync_mode in [SyncMode::EveryWrite, SyncMode::None] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.wal_config.sync_mode = sync_mode;
        let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
        let realm = RealmId::generate();
        engine.put(&realm, b"row", b"live").expect("put");

        let fired = Arc::new(AtomicBool::new(false));
        engine.set_pre_wal_hook({
            let (engine, realm, fired) =
                (Arc::downgrade(&engine), realm.clone(), Arc::clone(&fired));
            Arc::new(move || {
                if !fired.swap(true, Ordering::SeqCst) {
                    let engine = engine.upgrade().expect("engine");
                    engine.put(&realm, b"row", b"revoked").expect("plain put");
                }
            })
        });
        let written = engine
            .write_batch_if(
                &realm,
                &[Precondition::unchanged(b"row".to_vec(), b"live".to_vec())],
                &[(b"row".to_vec(), b"live, extended".to_vec())],
                &[],
            )
            .expect("write_batch_if");

        assert!(fired.load(Ordering::SeqCst), "the plain write ran");
        assert!(!written, "the row changed, so nothing may be written");
        assert_eq!(
            engine.get(&realm, b"row").expect("get"),
            Some(b"revoked".to_vec())
        );
    }
}

#[test]
fn write_batch_if_loses_no_update_under_concurrency() {
    use std::sync::Barrier;

    const THREADS: usize = 8;
    const PER_THREAD: usize = 25;
    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let barrier = Arc::new(Barrier::new(THREADS));
    let writers: Vec<_> = (0..THREADS)
        .map(|_| {
            let (engine, barrier, realm) =
                (Arc::clone(&engine), Arc::clone(&barrier), realm.clone());
            std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..PER_THREAD {
                    loop {
                        let seen = engine.get(&realm, b"ctr").expect("get");
                        let next = crate::storage::decode_u64_counter(seen.as_deref())
                            .expect("counter")
                            + 1;
                        let unchanged = Precondition {
                            key: b"ctr".to_vec(),
                            expected: seen,
                        };
                        if engine
                            .write_batch_if(
                                &realm,
                                &[unchanged],
                                &[(b"ctr".to_vec(), next.to_le_bytes().to_vec())],
                                &[],
                            )
                            .expect("write_batch_if")
                        {
                            break;
                        }
                    }
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("join");
    }
    assert_eq!(
        crate::storage::decode_u64_counter(engine.get(&realm, b"ctr").expect("get").as_deref())
            .expect("counter"),
        (THREADS * PER_THREAD) as u64
    );
}

#[test]
fn a_caller_that_stops_before_it_waits_does_not_block_the_others() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let engine = Arc::new(EmbeddedStorageEngine::open(config.clone()).expect("open"));
    let realm = RealmId::generate();
    let row = |key: &[u8]| [(key.to_vec(), b"1".to_vec())];

    let leads = engine
        .enqueue_batch(&realm, &row(b"stopped"))
        .expect("queued");
    let follows = engine
        .enqueue_batch(&realm, &row(b"waiting"))
        .expect("queued");
    assert!(leads.leads_commit() && !follows.leads_commit());
    let (done, results) = std::sync::mpsc::channel::<Result<(), StorageError>>();
    let in_time = || {
        results
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the write returns")
            .expect("the write succeeds");
    };
    let (other, waiter) = (Arc::clone(&engine), done.clone());
    let follower = std::thread::spawn(move || waiter.send(other.await_batch_durable(follows)));
    drop(leads);
    in_time();

    drop(
        engine
            .enqueue_batch(&realm, &row(b"stopped too"))
            .expect("queued"),
    );
    let (other, in_realm) = (Arc::clone(&engine), realm.clone());
    let writing = std::thread::spawn(move || done.send(other.put(&in_realm, b"next", b"1")));
    in_time();

    for thread in [follower, writing] {
        thread.join().expect("no panic").expect("the test listens");
    }
    drop(engine);
    let reopened = EmbeddedStorageEngine::open(config).expect("reopen");
    for key in [&b"stopped"[..], b"waiting", b"stopped too", b"next"] {
        assert!(
            reopened.get(&realm, key).expect("read").is_some(),
            "{key:?}"
        );
    }
}
