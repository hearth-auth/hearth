use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hearth::cluster::{ClusterEngine, ClusterStorageAdapter};
use hearth::core::RealmId;
use hearth::storage::fs::FileBacking;
use hearth::storage::{EmbeddedStorageEngine, Fs, FsFile, RealFs, StorageConfig, StorageEngine};

static SYNCS: AtomicU64 = AtomicU64::new(0);

struct DiskModel {
    sync_delay: Duration,
    bytes_per_second: f64,
    transfer: Mutex<()>,
}

impl DiskModel {
    fn sync(&self, bytes: u64) {
        SYNCS.fetch_add(1, Ordering::Relaxed);
        let kib = u32::try_from(bytes / 1024).unwrap_or(u32::MAX);
        if self.bytes_per_second > 0.0 {
            let _one_at_a_time = self.transfer.lock();
            thread::sleep(Duration::from_secs_f64(
                f64::from(kib) * 1024.0 / self.bytes_per_second,
            ));
        }
        if !self.sync_delay.is_zero() {
            thread::sleep(self.sync_delay);
        }
    }
}

struct Disk(Arc<DiskModel>);

struct DiskFile {
    inner: Box<dyn FsFile>,
    disk: Arc<DiskModel>,
    unsynced: AtomicU64,
}

impl FsFile for DiskFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.unsynced.fetch_add(buf.len() as u64, Ordering::Relaxed);
        self.inner.write_all(buf)
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.inner.read_to_end(buf)
    }
    fn sync_all(&self) -> io::Result<()> {
        self.disk.sync(self.unsynced.swap(0, Ordering::Relaxed));
        self.inner.sync_all()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.disk.sync(self.unsynced.swap(0, Ordering::Relaxed));
        self.inner.sync_data()
    }
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
    fn set_len(&self, size: u64) -> io::Result<()> {
        self.inner.set_len(size)
    }
}

impl Disk {
    fn slow(&self, inner: Box<dyn FsFile>) -> Box<dyn FsFile> {
        Box::new(DiskFile {
            inner,
            disk: Arc::clone(&self.0),
            unsynced: AtomicU64::new(0),
        })
    }
}

impl Fs for Disk {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        Ok(self.slow(RealFs.open_append(path)?))
    }
    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        Ok(self.slow(RealFs.create(path)?))
    }
    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        RealFs.open_read(path)
    }
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        RealFs.read(path)
    }
    fn read_prefix(&self, path: &Path, len: usize) -> io::Result<Vec<u8>> {
        RealFs.read_prefix(path, len)
    }
    fn map_readonly(&self, path: &Path) -> io::Result<FileBacking> {
        RealFs.map_readonly(path)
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
        self.0.sync(0);
        RealFs.sync_dir(dir)
    }
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

struct Answer {
    due: Duration,
    took: Duration,
    refused: bool,
}

fn millis(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn percentile(sorted: &[Duration], per_mille: usize) -> f64 {
    let last = sorted.len().saturating_sub(1);
    sorted
        .get((last * per_mille + 500) / 1000)
        .map_or(0.0, |d| millis(*d))
}

fn watch_rotations(log: &Path, start: Instant, end: Instant) -> Vec<Duration> {
    let (mut last, mut seen) = (0, Vec::new());
    while Instant::now() < end {
        let len = std::fs::metadata(log).map_or(0, |m| m.len());
        if len < last {
            seen.push(start.elapsed());
        }
        last = len;
        thread::sleep(Duration::from_micros(500));
    }
    seen
}

fn report(setting: &str, answers: &[Answer], rotations: &[Duration]) -> io::Result<()> {
    let mut took: Vec<Duration> = answers
        .iter()
        .filter(|a| !a.refused)
        .map(|a| a.took)
        .collect();
    took.sort();
    let refused = answers.iter().filter(|a| a.refused).count();
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{setting}: refused {refused} of {}, p50 {:.1} ms, p99 {:.1} ms, max {:.1} ms, {} log rotations, {} disk syncs",
        answers.len(),
        percentile(&took, 500),
        percentile(&took, 990),
        percentile(&took, 1000),
        rotations.len(),
        SYNCS.load(Ordering::Relaxed),
    )?;
    let mut burst: Option<(Duration, Duration, u32)> = None;
    let mut bursts = Vec::new();
    for a in answers.iter().filter(|a| a.refused) {
        match &mut burst {
            Some((_, last, n)) if a.due.saturating_sub(*last) < Duration::from_millis(500) => {
                *last = a.due;
                *n += 1;
            }
            other => bursts.extend(other.replace((a.due, a.due, 1))),
        }
    }
    bursts.extend(burst);
    for at in rotations {
        writeln!(out, "  log rotated at {:.3} s", at.as_secs_f64())?;
    }
    for (from, to, n) in bursts {
        writeln!(
            out,
            "  refused {n} from {:.3} s to {:.3} s",
            from.as_secs_f64(),
            to.as_secs_f64()
        )?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sync_delay = Duration::from_micros(env_or("FSYNC_DELAY_US", 3300));
    let disk_mb: f64 = env_or("DISK_MB_PER_S", 125.0);
    let rate: u32 = env_or("RATE", 1000);
    let seconds: u32 = env_or("SECS", 20);
    let row_bytes: usize = env_or("ROW_BYTES", 1024);
    let wal_mib: u64 = env_or("WAL_MIB", 64);
    let limit: usize = env_or("MAX_WRITES_IN_FLIGHT", 128);
    let tmp = tempfile::tempdir()?;
    let dir = std::env::var("DATA_DIR").map_or_else(|_| tmp.path().to_path_buf(), PathBuf::from);

    let mut config = StorageConfig::production(
        dir.clone(),
        wal_mib * 1024 * 1024,
        64 * 1024 * 1024,
        100_000,
    );
    config.dev_mode = true;
    let engine = Arc::new(EmbeddedStorageEngine::open_with_fs(
        config,
        Arc::new(Disk(Arc::new(DiskModel {
            sync_delay,
            bytes_per_second: disk_mb * 1e6,
            transfer: Mutex::new(()),
        }))),
    )?);
    let store = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
        Arc::new(ClusterEngine::single_node(Arc::clone(&engine))),
        limit,
    ));
    let realm = RealmId::generate();

    let (jobs, queue) = std::sync::mpsc::channel::<u32>();
    let queue = Arc::new(Mutex::new(queue));
    let answers = Arc::new(Mutex::new(Vec::new()));
    let start = Instant::now() + Duration::from_millis(50);
    let gap = Duration::from_secs(1) / rate;
    let workers: Vec<_> = (0..limit * 4)
        .map(|_| {
            let (queue, answers, store, realm) = (
                Arc::clone(&queue),
                Arc::clone(&answers),
                Arc::clone(&store),
                realm.clone(),
            );
            let value = vec![0xAB; row_bytes];
            thread::spawn(move || loop {
                let next = queue.lock().ok().and_then(|q| q.recv().ok());
                let Some(i) = next else { return };
                let due = gap * i;
                let refused = store
                    .put(&realm, format!("row-{i:09}").as_bytes(), &value)
                    .is_err();
                let took = (start + due).elapsed();
                if let Ok(mut answers) = answers.lock() {
                    answers.push(Answer { due, took, refused });
                }
            })
        })
        .collect();

    let rotations = {
        let (log, end) = (
            dir.join("hearth.wal"),
            start + Duration::from_secs(u64::from(seconds)),
        );
        thread::spawn(move || watch_rotations(&log, start, end))
    };
    for i in 0..rate * seconds {
        thread::sleep((start + gap * i).saturating_duration_since(Instant::now()));
        jobs.send(i)?;
    }
    drop(jobs);
    for worker in workers {
        worker.join().map_err(|_| "worker panicked")?;
    }
    let rotations = rotations.join().map_err(|_| "log watcher panicked")?;

    let mut answers = std::mem::take(&mut *answers.lock().map_err(|_| "answers")?);
    answers.sort_by_key(|a| a.due);
    let setting = format!(
        "{rate}/s, disk {disk_mb} MB/s, sync {} ms, limit {limit}, log {wal_mib} MiB",
        millis(sync_delay)
    );
    report(&setting, &answers, &rotations)?;
    Ok(())
}
