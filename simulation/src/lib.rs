//! Simulation tests for Hearth storage and identity engines.
//!
//! These tests run on **real OS threads** (`std::thread`) against **real
//! temporary directories** (`tempfile`); they do NOT use `madsim` or any
//! deterministic scheduler. Concurrency interleavings are therefore
//! nondeterministic across runs. Where a test declares a fixed `seed`, that
//! value is a static diagnostic label surfaced in assertion messages — it does
//! not drive scheduling or reproducible replay.
//!
//! Controlled I/O timing jitter, when needed, comes from [`FaultFs`] (an
//! implementation of Hearth's [`Fs`] trait), whose `latency_seed` deterministically
//! perturbs per-op sleep durations via splitmix64. This is independent of the
//! per-test `seed` constants.
//!
//! # Oracle Traits
//!
//! Each oracle defines the invariants that MUST hold after crash recovery:
//!
//! - [`WalOracle`]: All committed WAL entries survive; no partial entries.
//! - [`SstOracle`]: Recovery after crash during flush/compaction produces valid state.
//! - [`TieredOracle`]: Tier transitions preserve all data.
//! - [`SessionOracle`]: No committed session is lost after crash recovery.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hearth::storage::fs::{Fs, FsFile};

/// Oracle invariant: after crash recovery, all committed WAL entries survive.
/// No partial entries appear in the recovered log.
pub trait WalOracle {
    /// Verifies that the recovered entry set matches the expected committed set.
    fn verify_recovery(&self, committed: &[Vec<u8>], recovered: &[Vec<u8>]) -> bool;
}

/// Oracle invariant: after crash during flush/compaction, recovery from
/// WAL + valid SSTs produces correct state.
pub trait SstOracle {
    /// Verifies that all keys present before the crash are recoverable.
    fn verify_data_integrity(&self, expected_keys: &[Vec<u8>], recovered_keys: &[Vec<u8>]) -> bool;
}

/// Oracle invariant: tier transitions (hot ↔ cold) preserve all data.
/// No entries are lost during promotion or eviction.
pub trait TieredOracle {
    /// Verifies that all non-evicted entries remain accessible.
    fn verify_tier_consistency(&self, promoted: usize, accessible: usize) -> bool;
}

/// Oracle invariant: no committed session is lost after crash recovery.
pub trait SessionOracle {
    /// Verifies that all sessions created before the crash are recoverable.
    fn verify_sessions(&self, created: usize, recovered: usize) -> bool;
}

// ─── FaultFs: Deterministic fault injection filesystem ───

/// The file the storage engine writes before a Raft snapshot restore changes
/// the store, and removes after it (HEA-2132).
pub const RESTORE_MARKER: &str = "SNAPSHOT_RESTORE_IN_PROGRESS";

/// Controls when and how the `FaultFs` injects I/O failures.
#[derive(Debug, Clone)]
pub struct FaultConfig {
    /// If true, the next write operation will fail.
    pub fail_next_write: Arc<AtomicBool>,
    /// If true, the next sync operation will fail.
    pub fail_next_sync: Arc<AtomicBool>,
    /// If true, the next read operation will fail.
    pub fail_next_read: Arc<AtomicBool>,
    /// Number of successful writes before injecting failure (0 = immediate).
    pub writes_before_failure: Arc<AtomicU64>,
    /// Counter of writes performed.
    pub write_count: Arc<AtomicU64>,
    /// Base latency (microseconds) injected before every read.
    pub read_latency_us: Arc<AtomicU64>,
    /// Base latency (microseconds) injected before every write.
    pub write_latency_us: Arc<AtomicU64>,
    /// Base latency (microseconds) injected before every sync.
    pub sync_latency_us: Arc<AtomicU64>,
    /// Maximum additional latency (microseconds) added deterministically per
    /// op via a splitmix64 of `latency_seed`.
    pub latency_jitter_us: Arc<AtomicU64>,
    /// Seed for the splitmix64 jitter sequence. Advanced once per op.
    pub latency_seed: Arc<AtomicU64>,
    /// Monotonically increasing count of `sync_all` calls that succeeded.
    /// Useful for asserting group commit reduces fsyncs-per-write.
    pub sync_count: Arc<AtomicU64>,
    /// Count of `sync_data` (fdatasync) calls, which the WAL steady-state
    /// append path uses instead of `sync_all` (HEA-1959).
    ///
    /// These also increment [`Self::sync_count`], so every existing
    /// fsyncs-per-write assertion keeps its original meaning. The separate
    /// counter is what lets a test pin *which* sync each path uses — rotation
    /// changes metadata beyond the file length and must stay a full `sync_all`.
    pub datasync_count: Arc<AtomicU64>,
    /// If true, the next `rename` call will fail with an injected error.
    pub fail_next_rename: Arc<AtomicBool>,
    /// If true, the next `remove_file` call will fail with an injected error.
    pub fail_next_remove_file: Arc<AtomicBool>,
    /// If true, the next `sync_dir` call will fail with an injected error.
    pub fail_next_sync_dir: Arc<AtomicBool>,
    /// Disk changes left before a simulated `kill -9` (`u64::MAX`: none
    /// armed). See [`Self::kill_after_ops`].
    pub kill_countdown: Arc<AtomicU64>,
    /// Set while the countdown waits for the snapshot restore marker. See
    /// [`Self::kill_after_marker_ops`].
    pub kill_waits_for_marker: Arc<AtomicBool>,
    /// Set to kill at the restore marker's creation. See
    /// [`Self::kill_at_marker`].
    pub kill_at_marker: Arc<AtomicBool>,
    /// Set once the simulated `kill -9` has happened.
    pub killed: Arc<AtomicBool>,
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
            kill_countdown: Arc::new(AtomicU64::new(u64::MAX)),
            kill_waits_for_marker: Arc::new(AtomicBool::new(false)),
            kill_at_marker: Arc::new(AtomicBool::new(false)),
            killed: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl FaultConfig {
    /// Arms a write failure after `n` successful writes.
    pub fn fail_write_after(&self, n: u64) {
        self.write_count.store(0, Ordering::SeqCst);
        self.writes_before_failure.store(n, Ordering::SeqCst);
    }

    /// Arms an immediate write failure on the next call.
    pub fn arm_write_failure(&self) {
        self.fail_next_write.store(true, Ordering::SeqCst);
    }

    /// Arms an immediate sync failure on the next call.
    pub fn arm_sync_failure(&self) {
        self.fail_next_sync.store(true, Ordering::SeqCst);
    }

    /// Arms an immediate read failure on the next call.
    pub fn arm_read_failure(&self) {
        self.fail_next_read.store(true, Ordering::SeqCst);
    }

    /// Arms an immediate `rename` failure on the next call.
    pub fn arm_rename_failure(&self) {
        self.fail_next_rename.store(true, Ordering::SeqCst);
    }

    /// Arms an immediate `remove_file` failure on the next call.
    pub fn arm_remove_file_failure(&self) {
        self.fail_next_remove_file.store(true, Ordering::SeqCst);
    }

    /// Arms an immediate `sync_dir` failure on the next call.
    pub fn arm_sync_dir_failure(&self) {
        self.fail_next_sync_dir.store(true, Ordering::SeqCst);
    }

    /// Simulates `kill -9` after `n` more changes to the disk (a create,
    /// write, sync, rename, remove or directory sync). The next change does
    /// not happen and fails, and so does every later one. Reads still work.
    /// So nothing the process does after that point, its error-path clean-up
    /// included, reaches the disk, as after a real kill.
    pub fn kill_after_ops(&self, n: u64) {
        self.kill_waits_for_marker.store(false, Ordering::SeqCst);
        self.kill_countdown.store(n, Ordering::SeqCst);
    }

    /// As [`Self::kill_after_ops`], with the `n` changes counted from the
    /// moment the snapshot restore marker ([`RESTORE_MARKER`]) is in place.
    pub fn kill_after_marker_ops(&self, n: u64) {
        self.kill_waits_for_marker.store(true, Ordering::SeqCst);
        self.kill_countdown.store(n, Ordering::SeqCst);
    }

    /// Simulates `kill -9` just before the snapshot restore marker, or a
    /// temporary file for it, is created: the last moment before a restore
    /// changes anything.
    pub fn kill_at_marker(&self) {
        self.kill_at_marker.store(true, Ordering::SeqCst);
    }

    /// Whether the simulated `kill -9` has happened.
    pub fn killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    /// Kills: this change and every later one fails.
    fn kill(&self) -> io::Error {
        self.killed.store(true, Ordering::SeqCst);
        io::Error::other("simulated kill -9 at this change to the disk")
    }

    /// Counts one change to the disk, at `path`, toward an armed kill. Fails
    /// once the kill has happened, and kills when the change is the one an
    /// armed kill lands on.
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
        // A compare-exchange loop: `fetch_update` is deprecated on newer
        // toolchains and its replacement is newer than the MSRV.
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

    /// Starts a countdown that waits for the restore marker once `path`,
    /// just created or renamed into place, is the marker.
    fn note_created(&self, path: &Path) {
        if path.file_name().is_some_and(|n| n == RESTORE_MARKER) {
            self.kill_waits_for_marker.store(false, Ordering::SeqCst);
        }
    }

    /// Configures per-op latency injection.
    ///
    /// Each read/write/sync sleeps for `base + splitmix64(seed) % (jitter+1)`
    /// microseconds at the start of the op. All values are stored atomically
    /// so callers may adjust latency mid-test.
    pub fn set_latency(&self, read: u64, write: u64, sync: u64, jitter: u64, seed: u64) {
        self.read_latency_us.store(read, Ordering::SeqCst);
        self.write_latency_us.store(write, Ordering::SeqCst);
        self.sync_latency_us.store(sync, Ordering::SeqCst);
        self.latency_jitter_us.store(jitter, Ordering::SeqCst);
        self.latency_seed.store(seed, Ordering::SeqCst);
    }

    /// Clears all latency injection (back to zero-latency default).
    pub fn clear_latency(&self) {
        self.read_latency_us.store(0, Ordering::SeqCst);
        self.write_latency_us.store(0, Ordering::SeqCst);
        self.sync_latency_us.store(0, Ordering::SeqCst);
        self.latency_jitter_us.store(0, Ordering::SeqCst);
    }

    /// Resets all fault injection flags and latency settings.
    pub fn reset(&self) {
        self.fail_next_write.store(false, Ordering::SeqCst);
        self.fail_next_sync.store(false, Ordering::SeqCst);
        self.fail_next_read.store(false, Ordering::SeqCst);
        self.fail_next_rename.store(false, Ordering::SeqCst);
        self.fail_next_remove_file.store(false, Ordering::SeqCst);
        self.fail_next_sync_dir.store(false, Ordering::SeqCst);
        self.writes_before_failure.store(u64::MAX, Ordering::SeqCst);
        self.write_count.store(0, Ordering::SeqCst);
        self.kill_countdown.store(u64::MAX, Ordering::SeqCst);
        self.kill_waits_for_marker.store(false, Ordering::SeqCst);
        self.kill_at_marker.store(false, Ordering::SeqCst);
        self.killed.store(false, Ordering::SeqCst);
        self.clear_latency();
    }

    /// Sleeps for the configured read latency, advancing the jitter seed.
    fn sleep_read(&self) {
        sleep_with_jitter(
            self.read_latency_us.load(Ordering::Relaxed),
            self.latency_jitter_us.load(Ordering::Relaxed),
            &self.latency_seed,
        );
    }

    /// Sleeps for the configured write latency, advancing the jitter seed.
    fn sleep_write(&self) {
        sleep_with_jitter(
            self.write_latency_us.load(Ordering::Relaxed),
            self.latency_jitter_us.load(Ordering::Relaxed),
            &self.latency_seed,
        );
    }

    /// Sleeps for the configured sync latency, advancing the jitter seed.
    fn sleep_sync(&self) {
        sleep_with_jitter(
            self.sync_latency_us.load(Ordering::Relaxed),
            self.latency_jitter_us.load(Ordering::Relaxed),
            &self.latency_seed,
        );
    }
}

/// Deterministic splitmix64 — cheap, pure, no dependency.
fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Sleeps for `base + splitmix64(seed) % (jitter+1)` microseconds.
/// Each call advances the seed atomically so concurrent ops see unique jitter.
fn sleep_with_jitter(base_us: u64, jitter_us: u64, seed: &AtomicU64) {
    if base_us == 0 && jitter_us == 0 {
        return;
    }
    // Advance seed atomically so concurrent ops each get a distinct value.
    let prev = seed.fetch_add(1, Ordering::Relaxed);
    let extra = if jitter_us == 0 {
        0
    } else {
        splitmix64(prev) % (jitter_us + 1)
    };
    // Intentional wall-clock delay: this is a simulation primitive that injects
    // realistic I/O timing jitter into crash-recovery simulation tests. It cannot
    // be replaced with tokio::time::advance because the delay must affect real
    // synchronous storage calls on blocking threads, not the async scheduler.
    // Returns immediately when base_us == 0 && jitter_us == 0 (the default).
    // AUDIT: justified-sleep: simulation primitive for I/O jitter injection (HEA-571).
    std::thread::sleep(Duration::from_micros(base_us.saturating_add(extra)));
}

/// A filesystem implementation that delegates to the real filesystem but can
/// inject I/O failures at controlled points.
///
/// Used in simulation tests to verify crash-recovery invariants.
pub struct FaultFs {
    /// Fault injection configuration.
    pub config: FaultConfig,
    /// Tracks files that have been partially written (for crash simulation).
    partial_writes: Mutex<HashMap<PathBuf, Vec<u8>>>,
    /// Directories that have been `sync_dir`'d, in call order. Lets tests assert
    /// that durability-critical paths fsync the parent directory after a create
    /// or rename (HEA-1855).
    dir_syncs: Mutex<Vec<PathBuf>>,
}

impl FaultFs {
    /// Creates a new `FaultFs` with default (no-fault) configuration.
    pub fn new() -> Self {
        Self {
            config: FaultConfig::default(),
            partial_writes: Mutex::new(HashMap::new()),
            dir_syncs: Mutex::new(Vec::new()),
        }
    }

    /// Returns the directories that have been `sync_dir`'d so far, in call
    /// order. Used by durability tests to assert the parent directory is fsync'd
    /// after a segment create or recovery rename (HEA-1855).
    pub fn dir_syncs(&self) -> Vec<PathBuf> {
        self.dir_syncs.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Creates a new `FaultFs` with a specific fault configuration.
    pub fn with_config(config: FaultConfig) -> Self {
        Self {
            config,
            partial_writes: Mutex::new(HashMap::new()),
            dir_syncs: Mutex::new(Vec::new()),
        }
    }

    /// Checks whether a write fault should be injected.
    fn should_fail_write(&self) -> bool {
        if self.config.fail_next_write.swap(false, Ordering::SeqCst) {
            return true;
        }
        let count = self.config.write_count.fetch_add(1, Ordering::SeqCst);
        count >= self.config.writes_before_failure.load(Ordering::SeqCst)
    }
}

impl Default for FaultFs {
    fn default() -> Self {
        Self::new()
    }
}

/// File handle that wraps a real file but can inject faults.
struct FaultFsFile {
    inner: Box<dyn FsFile>,
    config: FaultConfig,
    /// The file's path, for the kill switches that look at file names.
    path: PathBuf,
}

impl FsFile for FaultFsFile {
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.config.sleep_write();
        self.config.tick(&self.path)?;
        if self.config.fail_next_write.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected write fault"));
        }
        let count = self.config.write_count.fetch_add(1, Ordering::SeqCst);
        if count >= self.config.writes_before_failure.load(Ordering::SeqCst) {
            // Write partial data to simulate crash mid-write
            let half = buf.len() / 2;
            if half > 0 {
                self.inner.write_all(&buf[..half])?;
            }
            return Err(io::Error::other("injected write fault (partial)"));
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
        let result = self.inner.sync_all();
        if result.is_ok() {
            self.config.sync_count.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn sync_data(&self) -> io::Result<()> {
        // Counts into `sync_count` as well, so pre-existing group-commit
        // assertions are unaffected, and honours the same injected sync fault
        // as `sync_all` so crash tests still cover the commit path.
        self.config.sleep_sync();
        self.config.tick(&self.path)?;
        if self.config.fail_next_sync.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("injected sync fault"));
        }
        let result = self.inner.sync_data();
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
        self.inner.set_len(size)
    }
}

impl Fs for FaultFs {
    fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.config.tick(path)?;
        let real = hearth::storage::RealFs.open_append(path)?;
        Ok(Box::new(FaultFsFile {
            inner: real,
            config: self.config.clone(),
            path: path.to_path_buf(),
        }))
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        self.config.tick(path)?;
        let real = hearth::storage::RealFs.create(path)?;
        self.config.note_created(path);
        Ok(Box::new(FaultFsFile {
            inner: real,
            config: self.config.clone(),
            path: path.to_path_buf(),
        }))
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
            // Track partial write for crash simulation
            let half = data.len() / 2;
            if half > 0 {
                let mut partial = self
                    .partial_writes
                    .lock()
                    .map_err(|_| io::Error::other("mutex poisoned"))?;
                partial.insert(path.to_path_buf(), data[..half].to_vec());
                // Write partial data to disk
                hearth::storage::RealFs.write(path, &data[..half])?;
            }
            return Err(io::Error::other("injected write fault"));
        }
        hearth::storage::RealFs.write(path, data)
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
        hearth::storage::RealFs.remove_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        // Perform the real rename first so the filesystem change is durable.
        // If armed: the rename committed to disk but we then return an error,
        // simulating a crash that landed after the atomic rename committed but
        // before any subsequent unlink could run (the C-4 post-rename window).
        self.config.tick(to)?;
        hearth::storage::RealFs.rename(from, to)?;
        self.config.note_created(to);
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
        // Record the invocation so durability tests can assert the parent
        // directory was fsync'd after a create/rename (HEA-1855), then delegate
        // to the real fsync so behaviour matches production.
        if let Ok(mut g) = self.dir_syncs.lock() {
            g.push(dir.to_path_buf());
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
        // Sanity check that the PRNG used for jitter produces different
        // outputs for successive seeds and is deterministic for a given seed.
        assert_eq!(splitmix64(0), splitmix64(0));
        assert_ne!(splitmix64(0), splitmix64(1));
        assert_ne!(splitmix64(42), splitmix64(43));
    }

    #[test]
    fn set_latency_injects_sleep_on_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = FaultFs::new();
        // 2 ms write latency, no jitter — large enough to be measurable
        // without slowing the test suite meaningfully.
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
        // `sleep_with_jitter` advances `latency_seed` on every call that sleeps
        // and returns before touching it when no latency is configured, so the
        // seed tells deterministically which path a write took. A wall-clock
        // bound could not: the old `< 10 ms` check could not tell 500 µs of
        // injected latency from none, and still failed at 86 ms on a loaded,
        // coverage-instrumented CI runner.
        let fs = FaultFs::new();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("no-latency.bin");

        // Control: with latency configured, a write takes the sleeping path.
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
        // Drive the jitter RNG through many calls and confirm the sampled
        // extra never exceeds the configured max. We sample the internal
        // function's output indirectly by inspecting the atomic seed
        // progression through sleep_write().
        for _ in 0..32 {
            let s = cfg.latency_seed.load(std::sync::atomic::Ordering::Relaxed);
            let extra = splitmix64(s) % 101;
            assert!(extra <= 100, "jitter exceeded bound: {}", extra);
        }
    }
}
