use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use super::*;
use crate::storage::fs::{Fs, FsFile, RealFs};

type SyncHook = Box<dyn Fn() + Send>;
type LogIsHeld = Box<dyn Fn() -> bool + Send>;

#[derive(Default)]
struct Syncs {
    count: AtomicU64,
    count_while_log_is_held: AtomicU64,
    log_is_held: Mutex<Option<LogIsHeld>>,
    log_sync_hook: Mutex<Option<SyncHook>>,
    log_copy_hook: Mutex<Option<SyncHook>>,
    log_copy_fails: AtomicBool,
}

impl Syncs {
    fn seen(&self) -> u64 {
        self.count.load(Ordering::SeqCst)
    }

    fn add(&self) {
        self.count.fetch_add(1, Ordering::SeqCst);
        let log_is_held = self.log_is_held.lock().expect("held");
        if log_is_held.as_ref().is_some_and(|is_held| is_held()) {
            self.count_while_log_is_held.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn seen_while_log_is_held(&self) -> u64 {
        self.count_while_log_is_held.load(Ordering::SeqCst)
    }
}

struct CountedFs(Arc<Syncs>);

struct CountedFile {
    inner: Box<dyn FsFile>,
    syncs: Arc<Syncs>,
    is_log_copy: bool,
}

impl FsFile for CountedFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.inner.read_to_end(buf)
    }
    fn sync_all(&self) -> io::Result<()> {
        self.syncs.add();
        self.inner.sync_all()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.syncs.add();
        if let Some(hook) = &*self.syncs.log_sync_hook.lock().expect("hook") {
            hook();
        }
        if self.is_log_copy && self.syncs.log_copy_fails.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected"));
        }
        self.inner.sync_data()
    }
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
    fn set_len(&self, size: u64) -> io::Result<()> {
        self.inner.set_len(size)
    }
}

impl CountedFs {
    fn counted(&self, inner: Box<dyn FsFile>, is_log_copy: bool) -> Box<dyn FsFile> {
        Box::new(CountedFile {
            inner,
            syncs: Arc::clone(&self.0),
            is_log_copy,
        })
    }
}

impl Fs for CountedFs {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        Ok(self.counted(RealFs.open_append(path)?, false))
    }
    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let is_log_copy = path.extension().is_some_and(|ext| ext == "wal-next");
        if is_log_copy {
            if let Some(hook) = &*self.0.log_copy_hook.lock().expect("hook") {
                hook();
            }
        }
        Ok(self.counted(RealFs.create(path)?, is_log_copy))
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
        self.0.add();
        RealFs.sync_dir(dir)
    }
}

fn counted_engine(wal_bytes: u64) -> (tempfile::TempDir, EmbeddedStorageEngine, Arc<Syncs>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.wal_config.max_size = wal_bytes;
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    config.set_memtable_flush_bytes(64 * 1024 * 1024);
    let syncs = Arc::new(Syncs::default());
    let fs = Arc::new(CountedFs(Arc::clone(&syncs)));
    let engine = EmbeddedStorageEngine::open_with_fs(config, fs).expect("open");
    (dir, engine, syncs)
}

#[test]
fn the_log_is_held_for_few_disk_syncs_while_it_rotates() {
    const MOST: u64 = 3;
    let (dir, engine, syncs) = counted_engine(64 * 1024);
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let log = Arc::downgrade(&engine);
    *syncs.log_is_held.lock().expect("held") = Some(Box::new(move || {
        log.upgrade().is_some_and(|engine| engine.wal.is_held())
    }));
    let wal_len = || {
        std::fs::metadata(dir.path().join("hearth.wal"))
            .expect("wal")
            .len()
    };

    let mut waits = Vec::new();
    for i in 0u32..600 {
        let (len, before) = (wal_len(), syncs.seen_while_log_is_held());
        engine
            .put(&realm, format!("k-{i:05}").as_bytes(), &[0xAB; 512])
            .expect("put");
        if wal_len() < len {
            waits.push(syncs.seen_while_log_is_held() - before);
        }
    }

    assert!(waits.len() >= 3, "the log rotated {} times", waits.len());
    assert!(
        waits.iter().all(|syncs| *syncs <= MOST),
        "no write can finish while the log is held; disk syncs per rotation: {waits:?}"
    );
}

#[test]
fn a_write_that_leads_a_group_commit_returns_after_its_own_sync() {
    const MOST: u64 = 2;
    let (_dir, engine, syncs) = counted_engine(64 * 1024 * 1024);
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let (busy, writers) = std::sync::mpsc::channel();
    {
        let (engine, realm) = (Arc::downgrade(&engine), realm.clone());
        let next = AtomicU64::new(0);
        *syncs.log_sync_hook.lock().expect("hook") = Some(Box::new(move || {
            let n = next.fetch_add(1, Ordering::SeqCst);
            let Some(engine) = engine.upgrade().filter(|_| n < 64) else {
                return;
            };
            let row = (format!("w-{n}").into_bytes(), b"v".to_vec());
            let handle = engine.enqueue_batch(&realm, &[row]).expect("enqueue");
            let waiting = std::thread::spawn(move || engine.await_batch_durable(handle));
            busy.send(waiting).expect("send");
        }));
    }

    let before = syncs.seen();
    engine.put(&realm, b"leader", b"v").expect("put");
    let waited = syncs.seen() - before;

    *syncs.log_sync_hook.lock().expect("hook") = None;
    for writer in writers {
        writer.join().expect("writer").expect("durable");
    }
    assert!(
        waited <= MOST,
        "the leading write waited for {waited} disk syncs, its own data was safe after the first"
    );
}

#[test]
fn a_missing_log_is_refused_after_a_swap_that_failed() {
    let (dir, engine, syncs) = counted_engine(64 * 1024);
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    let (log, during) = (Arc::downgrade(&engine), realm.clone());
    *syncs.log_copy_hook.lock().expect("hook") = Some(Box::new(move || {
        let engine = log.upgrade().expect("engine");
        engine.put(&during, b"meanwhile", b"v").expect("put");
    }));
    syncs.log_copy_fails.store(true, Ordering::SeqCst);

    for i in 0u32.. {
        assert!(i < 600, "the log was never shortened");
        engine
            .put(&realm, format!("k-{i:05}").as_bytes(), &[0xAB; 512])
            .expect("put");
        if engine.get(&realm, b"meanwhile").expect("get").is_some() {
            break;
        }
    }
    assert!(!engine.is_write_fenced());
    drop(engine);
    std::fs::remove_file(dir.path().join("hearth.wal")).expect("lose the log");

    let opened = EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()));
    let refused = opened.map(drop).expect_err("rows of the log are lost");
    assert!(
        refused.to_string().contains("hearth.wal is missing"),
        "{refused}"
    );
}
