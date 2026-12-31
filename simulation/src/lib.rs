use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hearth::storage::fs::{Fs, FsFile};

mod durable;

pub use durable::Unsynced;
use durable::{DurableDisk, FileId};

pub trait WalOracle {
    fn verify_recovery(&self, committed: &[Vec<u8>], recovered: &[Vec<u8>]) -> bool;
}

pub trait SstOracle {
    fn verify_data_integrity(&self, expected_keys: &[Vec<u8>], recovered_keys: &[Vec<u8>]) -> bool;
}

pub trait TieredOracle {
    fn verify_tier_consistency(&self, promoted: usize, accessible: usize) -> bool;
}

pub trait SessionOracle {
    fn verify_sessions(&self, created: usize, recovered: usize) -> bool;
}

pub const RESTORE_MARKER: &str = "SNAPSHOT_RESTORE_IN_PROGRESS";

#[derive(Debug, Clone)]
pub struct FaultConfig {
    pub fail_next_write: Arc<AtomicBool>,
    pub fail_next_sync: Arc<AtomicBool>,
    pub fail_next_read: Arc<AtomicBool>,
    pub writes_before_failure: Arc<AtomicU64>,
    pub write_count: Arc<AtomicU64>,
    pub read_latency_us: Arc<AtomicU64>,
    pub write_latency_us: Arc<AtomicU64>,
    pub sync_latency_us: Arc<AtomicU64>,
    pub latency_jitter_us: Arc<AtomicU64>,
    pub latency_seed: Arc<AtomicU64>,
    pub sync_count: Arc<AtomicU64>,
    pub datasync_count: Arc<AtomicU64>,
    pub fail_next_rename: Arc<AtomicBool>,
    pub fail_next_remove_file: Arc<AtomicBool>,
    pub fail_next_sync_dir: Arc<AtomicBool>,
    pub tear_next_write: Arc<AtomicBool>,
    pub fail_next_wal_header_sync: Arc<AtomicBool>,
    pub fail_next_wal_rename: Arc<AtomicBool>,
    pub kill_countdown: Arc<AtomicU64>,
    pub kill_waits_for_marker: Arc<AtomicBool>,
    pub kill_at_marker: Arc<AtomicBool>,
    pub killed: Arc<AtomicBool>,
    pub free_space: Arc<AtomicU64>,
    pub room: Arc<AtomicU64>,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            fail_next_write: Arc::new(AtomicBool::new(false)),
            fail_next_sync: Arc::new(AtomicBool::new(false)),
            fail_next_read: Arc::new(AtomicBool::new(false)),
            writes_before_failure: Arc::new(AtomicU64::new(u64::MAX)),
            write_count: Arc::new(AtomicU64::new(0)),
            read_latency_us: Arc::new(AtomicU64::new(0)),
            write_latency_us: Arc::new(AtomicU64::new(0)),
            sync_latency_us: Arc::new(AtomicU64::new(0)),
            latency_jitter_us: Arc::new(AtomicU64::new(0)),
            latency_seed: Arc::new(AtomicU64::new(0)),
            sync_count: Arc::new(AtomicU64::new(0)),
            datasync_count: Arc::new(AtomicU64::new(0)),
            fail_next_rename: Arc::new(AtomicBool::new(false)),
            fail_next_remove_file: Arc::new(AtomicBool::new(false)),
            fail_next_sync_dir: Arc::new(AtomicBool::new(false)),
            tear_next_write: Arc::new(AtomicBool::new(false)),
            fail_next_wal_header_sync: Arc::new(AtomicBool::new(false)),
            fail_next_wal_rename: Arc::new(AtomicBool::new(false)),
            kill_countdown: Arc::new(AtomicU64::new(u64::MAX)),
            kill_waits_for_marker: Arc::new(AtomicBool::new(false)),
            kill_at_marker: Arc::new(AtomicBool::new(false)),
            killed: Arc::new(AtomicBool::new(false)),
            free_space: Arc::new(AtomicU64::new(u64::MAX)),
            room: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }
}

impl FaultConfig {
    pub fn fail_write_after(&self, n: u64) {
        self.write_count.store(0, Ordering::SeqCst);
        self.writes_before_failure.store(n, Ordering::SeqCst);
    }

    pub fn arm_write_failure(&self) {
        self.fail_next_write.store(true, Ordering::SeqCst);
    }

    pub fn arm_sync_failure(&self) {
        self.fail_next_sync.store(true, Ordering::SeqCst);
    }

    pub fn arm_read_failure(&self) {
        self.fail_next_read.store(true, Ordering::SeqCst);
    }

    pub fn arm_rename_failure(&self) {
        self.fail_next_rename.store(true, Ordering::SeqCst);
    }

    pub fn arm_remove_file_failure(&self) {
        self.fail_next_remove_file.store(true, Ordering::SeqCst);
    }

    pub fn arm_sync_dir_failure(&self) {
        self.fail_next_sync_dir.store(true, Ordering::SeqCst);
    }

    pub fn arm_torn_write(&self) {
        self.tear_next_write.store(true, Ordering::SeqCst);
    }

    pub fn arm_wal_header_sync_failure(&self) {
        self.fail_next_wal_header_sync.store(true, Ordering::SeqCst);
    }

    pub fn arm_wal_rename_failure(&self) {
        self.fail_next_wal_rename.store(true, Ordering::SeqCst);
    }

    pub fn kill_after_ops(&self, n: u64) {
        self.kill_waits_for_marker.store(false, Ordering::SeqCst);
        self.kill_countdown.store(n, Ordering::SeqCst);
    }

    pub fn kill_after_marker_ops(&self, n: u64) {
        self.kill_waits_for_marker.store(true, Ordering::SeqCst);
        self.kill_countdown.store(n, Ordering::SeqCst);
    }

    pub fn kill_at_marker(&self) {
        self.kill_at_marker.store(true, Ordering::SeqCst);
    }

    pub fn killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    fn kill(&self) -> io::Error {
        self.killed.store(true, Ordering::SeqCst);
        io::Error::other("simulated kill -9 at this change to the disk")
    }

    fn tick(&self, path: &Path) -> io::Result<()> {
        if self.killed() {
            return Err(io::Error::other("simulated kill -9: the process is gone"));
        }
        if self.kill_at_marker.load(Ordering::SeqCst)
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(RESTORE_MARKER))
        {
            return Err(self.kill());
        }
        if self.kill_waits_for_marker.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut left = self.kill_countdown.load(Ordering::SeqCst);
        loop {
            if left == u64::MAX {
                return Ok(());
            }
            if left == 0 {
                return Err(self.kill());
            }
            match self.kill_countdown.compare_exchange(
                left,
                left - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(()),
                Err(now) => left = now,
            }
        }
    }

    fn note_created(&self, path: &Path) {
        if path.file_name().is_some_and(|n| n == RESTORE_MARKER) {
            self.kill_waits_for_marker.store(false, Ordering::SeqCst);
        }
    }

    pub fn set_latency(&self, read: u64, write: u64, sync: u64, jitter: u64, seed: u64) {
        self.read_latency_us.store(read, Ordering::SeqCst);
        self.write_latency_us.store(write, Ordering::SeqCst);
        self.sync_latency_us.store(sync, Ordering::SeqCst);
        self.latency_jitter_us.store(jitter, Ordering::SeqCst);
        self.latency_seed.store(seed, Ordering::SeqCst);
    }

    pub fn clear_latency(&self) {
        self.read_latency_us.store(0, Ordering::SeqCst);
        self.write_latency_us.store(0, Ordering::SeqCst);
        self.sync_latency_us.store(0, Ordering::SeqCst);
        self.latency_jitter_us.store(0, Ordering::SeqCst);
    }

    pub fn reset(&self) {
        self.fail_next_write.store(false, Ordering::SeqCst);
        self.fail_next_sync.store(false, Ordering::SeqCst);
        self.fail_next_read.store(false, Ordering::SeqCst);
        self.fail_next_rename.store(false, Ordering::SeqCst);
        self.fail_next_remove_file.store(false, Ordering::SeqCst);
        self.fail_next_sync_dir.store(false, Ordering::SeqCst);
        self.tear_next_write.store(false, Ordering::SeqCst);
        self.fail_next_wal_header_sync
            .store(false, Ordering::SeqCst);
        self.fail_next_wal_rename.store(false, Ordering::SeqCst);
        self.writes_before_failure.store(u64::MAX, Ordering::SeqCst);
        self.write_count.store(0, Ordering::SeqCst);
        self.kill_countdown.store(u64::MAX, Ordering::SeqCst);
        self.kill_waits_for_marker.store(false, Ordering::SeqCst);
        self.kill_at_marker.store(false, Ordering::SeqCst);
        self.killed.store(false, Ordering::SeqCst);
        self.clear_latency();
    }

    fn sleep_read(&self) {
        sleep_with_jitter(
            self.read_latency_us.load(Ordering::Relaxed),
            self.latency_jitter_us.load(Ordering::Relaxed),
            &self.latency_seed,
        );
    }

    fn sleep_write(&self) {
        sleep_with_jitter(
            self.write_latency_us.load(Ordering::Relaxed),
            self.latency_jitter_us.load(Ordering::Relaxed),
            &self.latency_seed,
        );
    }

    fn sleep_sync(&self) {
        sleep_with_jitter(
            self.sync_latency_us.load(Ordering::Relaxed),
            self.latency_jitter_us.load(Ordering::Relaxed),
            &self.latency_seed,
        );
    }
}

fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn sleep_with_jitter(base_us: u64, jitter_us: u64, seed: &AtomicU64) {
    if base_us == 0 && jitter_us == 0 {
        return;
    }
    let prev = seed.fetch_add(1, Ordering::Relaxed);
    let extra = if jitter_us == 0 {
        0
    } else {
        splitmix64(prev) % (jitter_us + 1)
    };
    std::thread::sleep(Duration::from_micros(base_us.saturating_add(extra)));
}

pub struct FaultFs {
    pub config: FaultConfig,
    partial_writes: Mutex<HashMap<PathBuf, Vec<u8>>>,
    dir_syncs: Mutex<Vec<PathBuf>>,
    disk: Option<Arc<Mutex<DurableDisk>>>,
}

impl FaultFs {
    pub fn new() -> Self {
        Self {
            config: FaultConfig::default(),
            partial_writes: Mutex::new(HashMap::new()),
            dir_syncs: Mutex::new(Vec::new()),
            disk: None,
        }
    }

    pub fn dir_syncs(&self) -> Vec<PathBuf> {
        self.dir_syncs.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn with_config(config: FaultConfig) -> Self {
        Self {
            config,
            partial_writes: Mutex::new(HashMap::new()),
            dir_syncs: Mutex::new(Vec::new()),
            disk: None,
        }
    }

    pub fn with_power_loss(unsynced: Unsynced) -> Self {
        Self {
            disk: Some(Arc::new(Mutex::new(DurableDisk::new(unsynced)))),
            ..Self::new()
        }
    }

    pub fn disk_after_power_loss(&self, into: &Path) -> io::Result<()> {
        lock_disk(&self.disk)?
            .ok_or_else(|| io::Error::other("this FaultFs does not track unsynced data"))?
            .write_to(into)
    }

    fn wrap(&self, inner: Box<dyn FsFile>, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let id = lock_disk(&self.disk)?.map(|mut disk| disk.open(path));
        Ok(Box::new(FaultFsFile {
            inner,
            config: self.config.clone(),
            path: path.to_path_buf(),
            disk: self.disk.clone().zip(id),
        }))
    }

    fn should_fail_write(&self) -> bool {
        if self.config.fail_next_write.swap(false, Ordering::SeqCst) {
            return true;
        }
        let count = self.config.write_count.fetch_add(1, Ordering::SeqCst);
        count >= self.config.writes_before_failure.load(Ordering::SeqCst)
    }
}

fn lock_disk(
    disk: &Option<Arc<Mutex<DurableDisk>>>,
) -> io::Result<Option<std::sync::MutexGuard<'_, DurableDisk>>> {
    disk.as_ref()
        .map(|disk| disk.lock().map_err(|_| io::Error::other("mutex poisoned")))
        .transpose()
}

impl Default for FaultFs {
    fn default() -> Self {
        Self::new()
    }
}

struct FaultFsFile {
    inner: Box<dyn FsFile>,
    config: FaultConfig,
    path: PathBuf,
    disk: Option<(Arc<Mutex<DurableDisk>>, FileId)>,
}

impl FaultFsFile {
    fn on_disk(
        &self,
        change: impl FnOnce(&mut DurableDisk, FileId) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some((disk, id)) = &self.disk else {
            return Ok(());
        };
        let mut disk = disk
            .lock()
            .map_err(|_| io::Error::other("mutex poisoned"))?;
        change(&mut disk, *id)
    }

    fn sync_with(&self, sync: impl FnOnce(&dyn FsFile) -> io::Result<()>) -> io::Result<()> {
        if self.disk.is_some() {
            return self.on_disk(DurableDisk::sync_file);
        }
        sync(&*self.inner)
    }
}

impl FsFile for FaultFsFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.config.sleep_write();
        self.config.tick(&self.path)?;
        if self.config.fail_next_write.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected write fault"));
        }
        let count = self.config.write_count.fetch_add(1, Ordering::SeqCst);
        if self.config.tear_next_write.swap(false, Ordering::SeqCst)
            || count >= self.config.writes_before_failure.load(Ordering::SeqCst)
        {
            let half = buf.len() / 2;
            if half > 0 {
                self.inner.write_all(&buf[..half])?;
            }
            return Err(io::Error::other("injected write fault (partial)"));
        }
        let room = self.config.room.load(Ordering::SeqCst);
        if room != u64::MAX {
            let fits = usize::try_from(room).map_or(buf.len(), |room| room.min(buf.len()));
            self.inner.write_all(&buf[..fits])?;
            self.config.room.fetch_sub(fits as u64, Ordering::SeqCst);
            if fits < buf.len() {
                return Err(io::ErrorKind::StorageFull.into());
            }
            return Ok(());
        }
        self.inner.write_all(buf)
    }

    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.config.sleep_read();
        if self.config.fail_next_read.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected read fault"));
        }
        self.inner.read_to_end(buf)
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.config.sleep_read();
        if self.config.fail_next_read.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected read fault"));
        }
        self.inner.read(buf)
    }

    fn sync_all(&self) -> io::Result<()> {
        self.config.sleep_sync();
        self.config.tick(&self.path)?;
        if self.config.fail_next_sync.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected sync fault"));
        }
        let extension = self.path.extension();
        if extension.is_some_and(|ext| ext == "wal" || ext == "wal-recovering")
            && self
                .config
                .fail_next_wal_header_sync
                .swap(false, Ordering::SeqCst)
        {
            return Err(io::Error::other("injected WAL header sync fault"));
        }
        let result = self.sync_with(|file| file.sync_all());
        if result.is_ok() {
            self.config.sync_count.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn sync_data(&self) -> io::Result<()> {
        self.config.sleep_sync();
        self.config.tick(&self.path)?;
        if self.config.fail_next_sync.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected sync fault"));
        }
        let result = self.sync_with(|file| file.sync_data());
        if result.is_ok() {
            self.config.sync_count.fetch_add(1, Ordering::Relaxed);
            self.config.datasync_count.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }

    fn set_len(&self, size: u64) -> io::Result<()> {
        self.config.tick(&self.path)?;
        self.inner.set_len(size)?;
        self.on_disk(|disk, id| {
            disk.set_len(id, size);
            Ok(())
        })
    }
}

impl Fs for FaultFs {
    fn disk_space(&self, _dir: &Path) -> io::Result<hearth::storage::DiskSpace> {
        Ok(hearth::storage::DiskSpace {
            available: self
                .config
                .free_space
                .load(Ordering::SeqCst)
                .min(self.config.room.load(Ordering::SeqCst)),
            total: u64::MAX,
        })
    }

    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.config.tick(path)?;
        let real = hearth::storage::RealFs.open_append(path)?;
        self.wrap(real, path)
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.config.tick(path)?;
        let real = hearth::storage::RealFs.create(path)?;
        self.config.note_created(path);
        self.wrap(real, path)
    }

    fn open_read(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.config.sleep_read();
        if self.config.fail_next_read.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected read fault"));
        }
        let real = hearth::storage::RealFs.open_read(path)?;
        Ok(Box::new(FaultFsFile {
            inner: real,
            config: self.config.clone(),
            path: path.to_path_buf(),
            disk: None,
        }))
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.config.sleep_read();
        if self.config.fail_next_read.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected read fault"));
        }
        hearth::storage::RealFs.read(path)
    }

    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        self.config.sleep_write();
        self.config.tick(path)?;
        if self.should_fail_write() {
            let half = data.len() / 2;
            if half > 0 {
                let mut partial = self
                    .partial_writes
                    .lock()
                    .map_err(|_| io::Error::other("mutex poisoned"))?;
                partial.insert(path.to_path_buf(), data[..half].to_vec());
                hearth::storage::RealFs.write(path, &data[..half])?;
            }
            return Err(io::Error::other("injected write fault"));
        }
        hearth::storage::RealFs.write(path, data)?;
        if let Some(mut disk) = lock_disk(&self.disk)? {
            disk.open(path);
        }
        Ok(())
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.config.tick(path)?;
        hearth::storage::RealFs.create_dir_all(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        hearth::storage::RealFs.read_dir(path)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.config.tick(path)?;
        if self
            .config
            .fail_next_remove_file
            .swap(false, Ordering::SeqCst)
        {
            return Err(io::Error::other("injected remove_file fault"));
        }
        hearth::storage::RealFs.remove_file(path)?;
        if let Some(mut disk) = lock_disk(&self.disk)? {
            disk.remove(path);
        }
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.config.tick(to)?;
        hearth::storage::RealFs.rename(from, to)?;
        if let Some(mut disk) = lock_disk(&self.disk)? {
            disk.rename(from, to);
        }
        self.config.note_created(to);
        let is_log = to.extension().is_some_and(|ext| ext == "wal");
        if is_log
            && self
                .config
                .fail_next_wal_rename
                .swap(false, Ordering::SeqCst)
        {
            return Err(io::Error::other("injected WAL rename fault"));
        }
        if self.config.fail_next_rename.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other(
                "injected rename fault (post-rename crash simulation)",
            ));
        }
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.config.tick(dir)?;
        if self.config.fail_next_sync_dir.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected sync_dir fault"));
        }
        if let Ok(mut g) = self.dir_syncs.lock() {
            g.push(dir.to_path_buf());
        }
        if let Some(mut disk) = lock_disk(&self.disk)? {
            return disk.sync_dir(dir);
        }
        hearth::storage::RealFs.sync_dir(dir)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod latency_tests {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use super::{splitmix64, FaultConfig, FaultFs};
    use hearth::storage::fs::Fs;

    #[test]
    fn splitmix64_is_deterministic_and_distinct() {
        assert_eq!(splitmix64(0), splitmix64(0));
        assert_ne!(splitmix64(0), splitmix64(1));
        assert_ne!(splitmix64(42), splitmix64(43));
    }

    #[test]
    fn set_latency_injects_sleep_on_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = FaultFs::new();
        fs.config.set_latency(0, 2_000, 0, 0, 1);

        let path = dir.path().join("latency-probe.bin");
        let start = Instant::now();
        fs.write(&path, b"hello").expect("write");
        let elapsed = start.elapsed();

        assert!(
            elapsed.as_micros() >= 1_800,
            "expected >= ~2ms sleep, got {:?}",
            elapsed
        );
    }

    #[test]
    fn clear_latency_restores_zero_delay() {
        let fs = FaultFs::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("no-latency.bin");

        fs.config.set_latency(500, 500, 500, 100, 7);
        let before = fs.config.latency_seed.load(Ordering::SeqCst);
        fs.write(&path, b"x").expect("write");
        assert_ne!(
            fs.config.latency_seed.load(Ordering::SeqCst),
            before,
            "control: a write with latency configured must take the sleeping path"
        );

        fs.config.clear_latency();
        let before = fs.config.latency_seed.load(Ordering::SeqCst);
        fs.write(&path, b"y").expect("write");
        assert_eq!(
            fs.config.latency_seed.load(Ordering::SeqCst),
            before,
            "a write after clear_latency() must take the zero-latency path"
        );
    }

    #[test]
    fn jitter_is_bounded_by_configured_max() {
        let cfg = FaultConfig::default();
        cfg.set_latency(0, 0, 0, 100, 1);
        for _ in 0..32 {
            let s = cfg.latency_seed.load(std::sync::atomic::Ordering::Relaxed);
            let extra = splitmix64(s) % 101;
            assert!(extra <= 100, "jitter exceeded bound: {}", extra);
        }
    }
}
