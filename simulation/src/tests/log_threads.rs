use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::fs::{Fs, FsFile, RealFs};
use hearth::storage::wal::SyncMode;
use hearth::storage::{EmbeddedStorageEngine, StorageEngine};

use super::log_steps::{config, Fault, StepFs};
use crate::{FaultFs, Unsynced};

const THREADS: u32 = 6;
const KEYS: u32 = 3;

struct Rows {
    acked: Vec<AtomicU32>,
    tried: Vec<AtomicU32>,
}

impl Rows {
    fn new() -> Self {
        let zeros = || (0..THREADS * KEYS).map(|_| AtomicU32::new(0)).collect();
        Self {
            acked: zeros(),
            tried: zeros(),
        }
    }

    fn write(
        &self,
        engine: &dyn StorageEngine,
        realm: &RealmId,
        thread: u32,
        version: u32,
    ) -> bool {
        let slot = thread * KEYS + version % KEYS;
        self.tried[slot as usize].store(version, Ordering::SeqCst);
        let mut value = version.to_le_bytes().to_vec();
        value.resize(120, 7);
        let ok = engine
            .put(realm, format!("k{slot}").as_bytes(), &value)
            .is_ok();
        if ok {
            self.acked[slot as usize].store(version, Ordering::SeqCst);
        }
        ok
    }

    fn check(&self, dir: &Path, realm: &RealmId) -> Result<(), String> {
        for round in 0..2 {
            let engine = EmbeddedStorageEngine::open(config(dir, 4096, SyncMode::EveryWrite))
                .map_err(|e| format!("open {round}: {e}"))?;
            for slot in 0..THREADS * KEYS {
                let stored = engine
                    .get(realm, format!("k{slot}").as_bytes())
                    .map_err(|e| e.to_string())?
                    .map_or(0, |v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
                let acked = self.acked[slot as usize].load(Ordering::SeqCst);
                let tried = self.tried[slot as usize].load(Ordering::SeqCst);
                if stored < acked || stored > tried {
                    return Err(format!(
                        "k{slot}: stored {stored} acked {acked} tried {tried}"
                    ));
                }
            }
        }
        Ok(())
    }
}

fn threads_until_stopped(
    seed: u64,
    unsynced: Option<Unsynced>,
    sync_mode: SyncMode,
    one_step_fails: bool,
) -> Result<u64, String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let kill_at = 60 + crate::splitmix64(seed) % 1_500;
    let inner = unsynced.map_or_else(FaultFs::new, FaultFs::with_power_loss);
    inner.config.set_latency(0, 0, 100, 400, seed);
    let fail = one_step_fails.then(|| {
        let at = 30 + crate::splitmix64(seed + 1_000_000) % (kill_at - 30);
        let fault = if seed % 8 < 4 {
            Fault::Before
        } else {
            Fault::After
        };
        (at, fault)
    });
    let fs = StepFs::new(inner, kill_at, fail);
    let rows = Rows::new();
    {
        let engine = EmbeddedStorageEngine::open_with_fs(
            config(dir.path(), 4096, sync_mode),
            Arc::clone(&fs) as Arc<dyn Fs>,
        )
        .expect("open");
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let (engine, rows, realm, fs) = (&engine, &rows, &realm, &fs);
                scope.spawn(move || {
                    for version in 1..100_000 {
                        if !rows.write(engine, realm, thread, version)
                            && (engine.is_write_fenced() || fs.steps.dead.load(Ordering::SeqCst))
                        {
                            return;
                        }
                    }
                });
            }
        });
    }
    let swaps = fs
        .steps
        .names
        .lock()
        .expect("names")
        .iter()
        .filter(|s| s.contains("rename hearth.wal"))
        .count() as u64;
    if unsynced.is_some() {
        let after = tempfile::tempdir().expect("tempdir");
        fs.inner.disk_after_power_loss(after.path()).expect("disk");
        rows.check(after.path(), &realm)?;
    } else {
        rows.check(dir.path(), &realm)?;
    }
    Ok(swaps)
}

#[test]
fn writers_and_a_stop_at_a_random_step() {
    writers_and_a_stop(false);
}

#[test]
fn writers_a_failed_step_and_a_stop_at_a_random_step() {
    writers_and_a_stop(true);
}

fn writers_and_a_stop(one_step_fails: bool) {
    let mut faults = Vec::new();
    let mut swaps = 0;
    for seed in 0..80u64 {
        let (unsynced, mode) = match seed % 4 {
            0 => (Some(Unsynced::Lost), SyncMode::EveryWrite),
            1 => (Some(Unsynced::DeletionsKept), SyncMode::EveryWrite),
            2 => (None, SyncMode::EveryWrite),
            _ => (None, SyncMode::None),
        };
        match threads_until_stopped(seed, unsynced, mode, one_step_fails) {
            Ok(n) => swaps += n,
            Err(e) => faults.push(format!("seed {seed}: {e}")),
        }
    }
    assert!(faults.is_empty(), "{} faults: {faults:#?}", faults.len());
    assert!(swaps > 40, "{swaps}");
}

#[derive(Default)]
struct Swap {
    settle_fails: AtomicBool,
    next_manifest_fails: AtomicBool,
    staging_fails: AtomicBool,
    in_flight: AtomicBool,
    overlaps: AtomicU64,
    sst_sync_us: AtomicU64,
}

struct SwapFs(Arc<Swap>);

struct SwapFile(Box<dyn FsFile>, Arc<Swap>, bool);

impl FsFile for SwapFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.write_all(buf)
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.0.read_to_end(buf)
    }
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
    fn sync_all(&self) -> io::Result<()> {
        if self.2 {
            let latency = self.1.sst_sync_us.load(Ordering::SeqCst);
            crate::sleep_with_jitter(latency, 0, &AtomicU64::new(0));
        }
        Ok(())
    }
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
    fn set_len(&self, size: u64) -> io::Result<()> {
        self.0.set_len(size)
    }
}

fn ends_with(path: &Path, end: &str) -> bool {
    path.to_str().is_some_and(|p| p.ends_with(end))
}

impl SwapFs {
    fn wrap(&self, file: Box<dyn FsFile>, path: &Path) -> Box<dyn FsFile> {
        Box::new(SwapFile(file, Arc::clone(&self.0), ends_with(path, ".sst")))
    }
}

impl Fs for SwapFs {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        Ok(self.wrap(RealFs.open_append(path)?, path))
    }
    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        if ends_with(path, "hearth.wal-next") {
            if self.0.staging_fails.load(Ordering::SeqCst) {
                return Err(io::Error::from_raw_os_error(24));
            }
            if self.0.in_flight.swap(true, Ordering::SeqCst) {
                self.0.overlaps.fetch_add(1, Ordering::SeqCst);
            }
        }
        if ends_with(path, "MANIFEST.new")
            && self.0.next_manifest_fails.swap(false, Ordering::SeqCst)
        {
            return Err(io::Error::from_raw_os_error(24));
        }
        Ok(self.wrap(RealFs.create(path)?, path))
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
        RealFs.rename(from, to)?;
        if ends_with(from, "hearth.wal-next") {
            self.0.in_flight.store(false, Ordering::SeqCst);
            if self.0.settle_fails.load(Ordering::SeqCst) {
                self.0.next_manifest_fails.store(true, Ordering::SeqCst);
            }
        }
        Ok(())
    }
    fn sync_dir(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn two_swaps_of_the_log_never_overlap_after_failed_settles() {
    let swap = Arc::new(Swap::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let rows = Rows::new();
    let fenced;
    {
        let mut config = config(dir.path(), 4096, SyncMode::EveryWrite);
        config.compaction.max_sst_count = 0;
        let engine =
            EmbeddedStorageEngine::open_with_fs(config, Arc::new(SwapFs(Arc::clone(&swap))))
                .expect("open");
        swap.settle_fails.store(true, Ordering::SeqCst);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let (engine, rows, realm, swap) = (&engine, &rows, &realm, &swap);
                scope.spawn(move || {
                    let mut version = 0;
                    while std::time::Instant::now() < until
                        && swap.overlaps.load(Ordering::SeqCst) == 0
                        && !engine.is_write_fenced()
                    {
                        version += 1;
                        rows.write(engine, realm, thread, version);
                        if thread == 0 && version % 400 == 0 {
                            let _ = engine.compact_ssts(2);
                        }
                    }
                    for version in version + 1..version + 50 {
                        rows.write(engine, realm, thread, version);
                    }
                });
            }
        });
        fenced = engine.is_write_fenced();
    }
    let checked = rows.check(dir.path(), &realm);
    checked.expect("every acknowledged write is there");
    assert!(fenced, "a log that MANIFEST does not list takes no writes");
    assert_eq!(
        swap.overlaps.load(Ordering::SeqCst),
        0,
        "two threads wrote hearth.wal-next at the same time"
    );
}

#[test]
fn a_failed_swap_does_not_flush_again_on_each_write() {
    let swap = Arc::new(Swap::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let engine = EmbeddedStorageEngine::open_with_fs(
        config(dir.path(), 1 << 20, SyncMode::EveryWrite),
        Arc::new(SwapFs(Arc::clone(&swap))),
    )
    .expect("open");
    swap.staging_fails.store(true, Ordering::SeqCst);
    let ssts = || {
        std::fs::read_dir(dir.path())
            .expect("dir")
            .filter(|e| e.as_ref().is_ok_and(|e| ends_with(&e.path(), ".sst")))
            .count()
    };
    for i in 0..1_000u32 {
        engine
            .put(&realm, format!("k{i}").as_bytes(), &[7; 1_000])
            .expect("put");
    }
    let files = ssts();
    assert!(files < 10, "{files} SSTs: each write flushed the memtable");
}

#[test]
fn the_log_stays_near_its_limit_while_a_flush_is_slow() {
    const LIMIT: u64 = 256 << 10;
    let swap = Arc::new(Swap::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let engine = EmbeddedStorageEngine::open_with_fs(
        config(dir.path(), LIMIT, SyncMode::EveryWrite),
        Arc::new(SwapFs(Arc::clone(&swap))),
    )
    .expect("open");
    swap.sst_sync_us.store(1_000_000, Ordering::SeqCst);
    let longest = AtomicU64::new(0);
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (engine, realm, longest, dir) = (&engine, &realm, &longest, &dir);
            scope.spawn(move || {
                let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut i = 0u32;
                while std::time::Instant::now() < until {
                    i += 1;
                    let key = format!("k{thread}-{}", i % 50);
                    engine.put(realm, key.as_bytes(), &[7; 4_000]).expect("put");
                    let len =
                        std::fs::metadata(dir.path().join("hearth.wal")).map_or(0, |m| m.len());
                    longest.fetch_max(len, Ordering::SeqCst);
                }
            });
        }
    });
    let longest = longest.load(Ordering::SeqCst);
    assert!(
        longest <= 2 * LIMIT,
        "the log of at most {LIMIT} bytes grew to {longest}"
    );
}
