use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hearth::core::RealmId;
use hearth::storage::fs::{Fs, FsFile};
use hearth::storage::wal::{SyncMode, WalConfig};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::{FaultFs, Unsynced};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Fault {
    Before,
    After,
}

#[derive(Default)]
pub(super) struct Steps {
    pub(super) seen: AtomicU64,
    pub(super) fail: Mutex<Option<(u64, Fault)>>,
    kill_at: AtomicU64,
    pub(super) dead: AtomicBool,
    pub(super) names: Mutex<Vec<String>>,
}

impl Steps {
    fn step<T>(
        &self,
        what: &str,
        path: &Path,
        change: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let n = self.seen.fetch_add(1, Ordering::SeqCst);
        if self.dead.load(Ordering::SeqCst) || n >= self.kill_at.load(Ordering::SeqCst) {
            self.dead.store(true, Ordering::SeqCst);
            return Err(io::Error::other("killed"));
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("?");
        self.names
            .lock()
            .expect("names")
            .push(format!("{n} {what} {name}"));
        let fail = *self.fail.lock().expect("fail");
        match fail {
            Some((at, Fault::Before)) if at == n => Err(io::Error::other("injected, no effect")),
            Some((at, Fault::After)) if at == n => {
                change()?;
                Err(io::Error::other("injected, after the effect"))
            }
            _ => change(),
        }
    }
}

pub(super) struct StepFs {
    pub(super) inner: FaultFs,
    pub(super) steps: Arc<Steps>,
}

struct StepFile {
    inner: Box<dyn FsFile>,
    steps: Arc<Steps>,
    path: PathBuf,
}

impl StepFs {
    pub(super) fn new(inner: FaultFs, kill_at: u64, fail: Option<(u64, Fault)>) -> Arc<Self> {
        let steps = Steps {
            kill_at: AtomicU64::new(kill_at),
            fail: Mutex::new(fail),
            ..Steps::default()
        };
        Arc::new(Self {
            inner,
            steps: Arc::new(steps),
        })
    }

    fn wrap(&self, inner: Box<dyn FsFile>, path: &Path) -> Box<dyn FsFile> {
        Box::new(StepFile {
            inner,
            steps: Arc::clone(&self.steps),
            path: path.to_path_buf(),
        })
    }
}

impl FsFile for StepFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let Self { inner, steps, path } = self;
        steps.step("write", path, || inner.write_all(buf))
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.inner.read_to_end(buf)
    }
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
    fn sync_all(&self) -> io::Result<()> {
        self.steps
            .step("sync_all", &self.path, || self.inner.sync_all())
    }
    fn sync_data(&self) -> io::Result<()> {
        self.steps
            .step("sync_data", &self.path, || self.inner.sync_data())
    }
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
    fn set_len(&self, size: u64) -> io::Result<()> {
        self.steps
            .step("set_len", &self.path, || self.inner.set_len(size))
    }
}

impl Fs for StepFs {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let file = self
            .steps
            .step("open_append", path, || self.inner.open_append(path))?;
        Ok(self.wrap(file, path))
    }
    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let file = self
            .steps
            .step("create", path, || self.inner.create(path))?;
        Ok(self.wrap(file, path))
    }
    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.steps
            .step("open_read", path, || self.inner.open_read(path))
    }
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        self.steps
            .step("write_file", path, || self.inner.write(path, data))
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        self.inner.read_dir(path)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.steps
            .step("remove", path, || self.inner.remove_file(path))
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.steps
            .step("rename", to, || self.inner.rename(from, to))
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.steps
            .step("sync_dir", dir, || self.inner.sync_dir(dir))
    }
}

pub(super) fn config(dir: &Path, max_size: u64, sync_mode: SyncMode) -> StorageConfig {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.wal_config = WalConfig {
        max_size,
        sync_mode,
    };
    config
}

const KEYS: u32 = 5;

struct Run {
    acked: Vec<Option<u32>>,
    tried: Vec<u32>,
    fenced: bool,
    steps: Vec<String>,
}

fn write_rows(engine: &dyn StorageEngine, realm: &RealmId, from: u32, writes: u32, run: &mut Run) {
    for version in from..from + writes {
        let slot = (version % KEYS) as usize;
        run.tried[slot] = version;
        let mut value = version.to_le_bytes().to_vec();
        value.resize(200, 7);
        if engine
            .put(realm, format!("k{slot}").as_bytes(), &value)
            .is_ok()
        {
            run.acked[slot] = Some(version);
        }
    }
}

fn check(dir: &Path, realm: &RealmId, run: &mut Run, from: u32) -> Result<(), String> {
    for round in 0..3u32 {
        let engine = EmbeddedStorageEngine::open(config(dir, 2048, SyncMode::EveryWrite))
            .map_err(|e| format!("open {round}: {e}"))?;
        for slot in 0..KEYS as usize {
            let stored = engine
                .get(realm, format!("k{slot}").as_bytes())
                .map_err(|e| format!("get: {e}"))?
                .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
            if stored < run.acked[slot] || stored > Some(run.tried[slot]) {
                return Err(format!(
                    "round {round} k{slot}: stored {stored:?}, acked {:?}, tried {}",
                    run.acked[slot], run.tried[slot]
                ));
            }
        }
        write_rows(&engine, realm, from + round * 12, 12, run);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    PowerLoss(Unsynced),
    Kill(bool),
}

fn one(kill_at: u64, fail: Option<(u64, Fault)>, end: End) -> (Run, Result<(), String>) {
    const WRITES: u32 = 40;
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let inner = match end {
        End::PowerLoss(unsynced) => FaultFs::with_power_loss(unsynced),
        End::Kill(_) => FaultFs::new(),
    };
    let sync_mode = if end == End::Kill(false) {
        SyncMode::None
    } else {
        SyncMode::EveryWrite
    };
    let fs = StepFs::new(inner, kill_at, fail);
    let mut run = Run {
        acked: vec![None; KEYS as usize],
        tried: vec![0; KEYS as usize],
        fenced: false,
        steps: vec![],
    };
    let opened = EmbeddedStorageEngine::open_with_fs(
        config(dir.path(), 2048, sync_mode),
        Arc::clone(&fs) as Arc<dyn Fs>,
    );
    if let Ok(engine) = opened {
        write_rows(&engine, &realm, 0, WRITES, &mut run);
        run.fenced = engine.is_write_fenced();
    }
    run.steps = std::mem::take(&mut *fs.steps.names.lock().expect("names"));
    let checked = if let End::PowerLoss(_) = end {
        let after = tempfile::tempdir().expect("tempdir");
        fs.inner
            .disk_after_power_loss(after.path())
            .expect("power loss");
        check(after.path(), &realm, &mut run, WRITES)
    } else {
        check(dir.path(), &realm, &mut run, WRITES)
    };
    (run, checked)
}

fn all_steps(end: End) -> Vec<String> {
    let (run, checked) = one(u64::MAX, None, end);
    checked.expect("no fault");
    run.steps
}

fn a_stop_at_any_step_keeps_every_acknowledged_write(end: End) {
    let steps = all_steps(end);
    let swaps = steps.iter().filter(|s| s.contains("rename hearth.wal"));
    assert!(swaps.count() >= 2, "the log was not shortened: {steps:#?}");
    let faults: Vec<String> = (0..=steps.len() as u64)
        .filter_map(|kill_at| {
            let e = one(kill_at, None, end).1.err()?;
            Some(format!("kill at {kill_at}: {e}"))
        })
        .collect();
    assert!(faults.is_empty(), "{} faults: {:#?}", faults.len(), faults);
}

#[test]
fn a_power_cut_at_any_step_keeps_every_acknowledged_write() {
    a_stop_at_any_step_keeps_every_acknowledged_write(End::PowerLoss(Unsynced::DeletionsKept));
}

#[test]
fn a_kill_at_any_step_keeps_every_acknowledged_write() {
    a_stop_at_any_step_keeps_every_acknowledged_write(End::Kill(false));
}

#[test]
fn a_new_log_that_the_manifest_does_not_list_takes_no_writes() {
    let end = End::Kill(true);
    let steps = all_steps(end);
    let at = |from: usize, what: &str| {
        let found = steps[from..].iter().position(|s| s.contains(what));
        from + found.expect("the log is shortened")
    };
    let settle = at(at(0, "rename hearth.wal"), "create MANIFEST.new");
    let (run, checked) = one(u64::MAX, Some((settle as u64, Fault::Before)), end);
    assert!(run.fenced, "{:#?}", run.steps);
    checked.expect("the store opens with every acknowledged write");
}
