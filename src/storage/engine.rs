//! Composed storage engine integrating WAL, memtable, SST, and hot tier.
//!
//! `EmbeddedStorageEngine` implements the `StorageEngine` trait by layering:
//! - **Read path**: hot tier → memtable → SST files (newest first)
//! - **Write path**: WAL position assigned *and* memtable insert + hot tier
//!   invalidate, in one critical section → WAL write + `fsync` (the
//!   acknowledgement)
//! - **Recovery**: WAL replay into fresh memtable on open
//!
//! ## Apply before acknowledge, in WAL order
//!
//! Every mutating operation applies its change to the memtable *before* it
//! waits for the WAL `fsync` that acknowledges it, and it applies it inside
//! the WAL critical section that assigns the record its position
//! ([`Wal::append_applying`], [`Wal::enqueue_entry`]). Two rules follow.
//!
//! **A record that is durable is never missing from the memtable.** The
//! reverse order — append, `fsync`, acknowledge, then apply — leaves a window
//! in which a record is durable and the memtable does not have it. WAL
//! rotation flushes the memtable and then truncates the segment, so a rotation
//! driven by a second writer inside that window flushes a memtable without the
//! record and then erases the record. The write was acknowledged and it is
//! gone (audit 2026-08-28 §3 B4, §4.11#1). Applying *before* taking a WAL
//! position was not enough either: `enqueue_batch` took its position first and
//! applied second, and a looping leader could commit and rotate past the
//! record in between (audit GA 2026-09-28 M2). No leader can drain a record
//! whose apply has not finished, because both happen under the same mutex.
//!
//! **The memtable applies writes in WAL order.** Replay rebuilds the memtable
//! in WAL order. When the apply and the WAL position were taken under
//! different locks, two writers to one key could reach the memtable in one
//! order and the WAL in the other: the node served one value until it
//! restarted and the other afterwards — a revoked session came back after a
//! crash (audit GA 2026-09-28 M1).
//!
//! ## A write that returns an error has an unknown outcome
//!
//! Between the memtable apply and the acknowledgement a value is readable
//! inside this process before it is durable. If the WAL write then fails, the
//! operation returns an error while its value stays readable, and it can
//! still become durable: a concurrent flush (a threshold flush driven by
//! another writer, or a rotation) may already have written it into an SST.
//! The caller must therefore treat an error as "outcome unknown", as with any
//! WAL-based store, not as "not written" (audit GA 2026-09-28 F10). A WAL
//! write fault fences the WAL, every later write is rejected, and the operator
//! must restart. Losing an acknowledged write is the worse failure, and it is
//! the one this order removes.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use fs2::FileExt as _;

use crate::core::{EpochCell, RealmId};
use crate::storage::encryption;
use crate::storage::error::StorageError;
use crate::storage::fs::{Fs, RealFs};
use crate::storage::key_count;
use crate::storage::key_merge::{self, KeyCursor};
use crate::storage::key_registry::KeyRegistry;
use crate::storage::memtable::{Memtable, MemtableConfig, MemtableKeyCursor, MemtableValue};
use crate::storage::sst::{self, SstReader, SstWriter};
use crate::storage::tiered::{HotTier, TieredConfig, PRODUCTION_PROMOTE_SAMPLE_RATE};
use crate::storage::wal::{
    BatchEntry, Wal, WalConfig, WalDurabilityHandle, WalEntry, WalOperation,
};
use crate::storage::{
    ScanEntry, StorageDurabilityHandle, StorageDurabilityHandleKind, StorageEngine,
};

/// Publishes the live SST file count to the observability gauge (HEA-1869).
///
/// Called off the hot path after every swap of the SST reader set (initial
/// open, memtable flush, WAL-rotation flush, compaction) so a scrape always
/// reflects the current cold-tier fan-out width.
/// Publishes the live SST readers' file count and heap
/// (`hearth_storage_sst_files`, `hearth_storage_sst_reader_bytes`).
#[allow(clippy::cast_precision_loss)] // counts and byte sizes far below 2^52
fn record_sst_readers(readers: &[Arc<SstReader>]) {
    let metrics = crate::metrics::metrics();
    metrics.storage_sst_files.set(readers.len() as f64);
    metrics
        .storage_sst_reader_bytes
        .set(readers.iter().map(|r| r.resident_bytes()).sum::<usize>() as f64);
}

/// Pending write-batch handle for the [`EmbeddedStorageEngine`] group-commit path.
///
/// Returned (wrapped in a [`StorageDurabilityHandle`]) by
/// [`EmbeddedStorageEngine::enqueue_batch`] when `SyncMode::EveryWrite` is active.
/// Passed back to [`EmbeddedStorageEngine::await_batch_durable`], which runs the
/// WAL leader loop (or waits as a follower) until the `fsync` succeeds.
///
/// The handle carries only the commit position. The batch's entries are applied
/// to the memtable at enqueue time, before the durability wait, so a durable
/// record is never missing from the memtable (audit 2026-08-28 §3 B4).
pub(crate) struct PendingBatchHandle {
    pub(crate) am_leader: bool,
    /// Position in the WAL commit stream this batch is waiting on.
    pub(crate) ticket: u64,
}

/// Name of the marker file written before a two-phase snapshot restore and
/// removed after it completes successfully (HEA-2132). It holds the id of the
/// snapshot being restored.
///
/// If this file is present when the engine opens, the previous process
/// stopped during a restore: the store may hold a mix of its old rows and the
/// snapshot's. [`EmbeddedStorageEngine::open`] refuses it with
/// [`StorageError::TornSnapshotRestore`] rather than serve mixed data.
/// [`EmbeddedStorageEngine::open_finishing_restore`] lets the caller finish
/// the restore first (#982).
const SNAPSHOT_RESTORE_MARKER: &str = "SNAPSHOT_RESTORE_IN_PROGRESS";

/// The marker is written under this name, synced, then renamed into place,
/// so it appears whole or not at all. The open's orphan sweep removes one a
/// crash left behind (its extension is `tmp`).
const SNAPSHOT_RESTORE_MARKER_TMP: &str = "SNAPSHOT_RESTORE_IN_PROGRESS.tmp";

/// Finishes a torn snapshot restore at start-up, for
/// [`EmbeddedStorageEngine::open_finishing_restore`].
///
/// It gets the opened engine and the snapshot id the marker names. It must
/// bring the store to that snapshot's state and remove the marker with
/// [`StorageEngine::complete_snapshot_restore`], or return why it cannot.
/// The storage layer cannot do it itself: the snapshot's rows are in a file
/// only the layer that received it can read.
pub type RestoreFinisher<'a> = &'a dyn Fn(&EmbeddedStorageEngine, &str) -> Result<(), String>;

/// Process-wide set of canonical data-directory paths currently held open.
///
/// Prevents two `EmbeddedStorageEngine` instances in the same process from
/// opening the same directory. Cross-process conflicts are caught by the OS
/// advisory lock (`LOCK` file via `flock`).
static OPEN_DIRS: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// RAII guard that removes `path` from [`OPEN_DIRS`] on drop.
struct DirLockGuard(PathBuf);

impl Drop for DirLockGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = OPEN_DIRS.lock() {
            set.remove(&self.0);
        }
    }
}

/// Configuration for the embedded storage engine.
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// Directory for WAL and SST files.
    pub data_dir: PathBuf,
    /// WAL configuration.
    pub wal_config: WalConfig,
    /// Memtable configuration.
    pub(crate) memtable_config: MemtableConfig,
    /// Hot tier configuration.
    pub(crate) tiered_config: TieredConfig,
    /// When true, missing KEKs during startup only log a warning
    /// instead of returning an error. Default: false.
    ///
    /// Operators can use this as an escape hatch to recover from a
    /// partly-corrupted `hearth.keys` file without recompiling.
    pub allow_missing_keks: bool,
    /// Background SST compaction configuration.
    pub compaction: CompactionConfig,
    /// When `true` (dev/test only), a missing `HEARTH_MASTER_KEY` falls back
    /// to `{data_dir}/hearth.host_key`, auto-generating it on first open. When
    /// `false` (production), the host key comes from `HEARTH_MASTER_KEY` only:
    /// startup fails if the variable is absent, and the file is never read.
    pub dev_mode: bool,
    /// Total byte budget for the process-wide decrypted-block cache shared by
    /// all v3/v4 SST readers (HEA-1914). Bounds decrypted cold-tier residency
    /// independent of corpus size. Default 256 MiB.
    pub block_cache_bytes: usize,
}

/// Default byte budget for the shared decrypted-block cache (256 MiB).
pub const DEFAULT_BLOCK_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Configuration for background SST compaction.
#[derive(Debug, Clone)]
pub struct CompactionConfig {
    /// Whether automatic background compaction is enabled.
    pub enabled: bool,
    /// Interval between periodic full-compaction sweeps in seconds. `0` disables
    /// the periodic sweep (the count trigger below can still run partial
    /// compactions).
    pub interval_secs: u64,
    /// Minimum number of SST files before a periodic **full** compaction runs.
    pub min_sst_count: usize,
    /// Count trigger for **partial** (size-tiered) compaction. When the number of
    /// live SST files reaches this value after a flush, a partial compaction is
    /// scheduled on the background task — merging only one size-tier's worth of
    /// SSTs, never the whole dataset. `0` disables the count trigger (the
    /// reversible default), leaving only the periodic full sweep.
    ///
    /// Bounds cold-read fan-out at roughly `merge_min * log(corpus)` without the
    /// quadratic write amplification a count-triggered *full* merge would incur
    /// (HEA-1885 / HEA-1881).
    pub max_sst_count: usize,
    /// Minimum number of same-size-tier SST files that must accumulate before a
    /// partial compaction merges them into one. Bounds per-tier fan-in (the
    /// size-tiered `min_threshold`). Values below 2 are clamped to 2.
    pub merge_min: usize,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 3600,
            min_sst_count: 3,
            // Count trigger ON by default (HEA-1931). It bounds cold-read SST
            // fan-out at ~`merge_min * log(corpus)` instead of Θ(corpus). Safe to
            // enable by default now that the merge I/O runs off `flush_lock`
            // (HEA-1931), so the count trigger no longer risks order-of-seconds
            // write stalls. `12` is the best fan-out/write-amp trade-off per
            // HEA-1905. Set to `0` to disable.
            max_sst_count: 12,
            merge_min: 4,
        }
    }
}

impl StorageConfig {
    /// Creates a development/test configuration with no fsync and moderate thresholds.
    ///
    /// Suitable for integration tests and `--dev` mode. Uses `SyncMode::None`
    /// for speed and reasonable defaults that exercise flush/eviction paths
    /// without excessive I/O.
    pub fn dev(data_dir: PathBuf) -> Self {
        use crate::storage::wal::SyncMode;
        Self {
            data_dir,
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig::default(),
            tiered_config: TieredConfig::default(),
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: DEFAULT_BLOCK_CACHE_BYTES,
        }
    }

    /// Creates a production storage configuration from operator-facing
    /// settings.
    ///
    /// WAL fsync is **always enabled** in production mode — this is a
    /// hard durability guarantee. Operators who need fsync disabled for
    /// benchmarking or development must use [`StorageConfig::dev`] or
    /// construct `WalConfig` directly with `SyncMode::None` and accept the
    /// durability loss explicitly.
    ///
    /// Wires the `[storage]` YAML section values into the internal
    /// `WalConfig`, `MemtableConfig`, and `TieredConfig`. Callers should
    /// pre-compute `hot_tier_capacity` — either from the explicit
    /// `hot_tier_capacity` YAML field or via
    /// [`crate::storage::auto_size::auto_size_hot_tier_capacity`].
    pub fn production(
        data_dir: PathBuf,
        wal_max_size_bytes: u64,
        memtable_flush_bytes: u64,
        hot_tier_capacity: usize,
    ) -> Self {
        use crate::storage::wal::SyncMode;
        Self {
            data_dir,
            wal_config: WalConfig {
                max_size: wal_max_size_bytes,
                sync_mode: SyncMode::EveryWrite,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: usize::try_from(memtable_flush_bytes).unwrap_or(usize::MAX),
            },
            tiered_config: TieredConfig {
                hot_tier_capacity,
                eviction_batch_size: 64,
                // Bound promote-path write-lock/clone churn under cold-read load
                // in production (HEA-1775). Dev/embedded keeps rate=1.
                promote_sample_rate: PRODUCTION_PROMOTE_SAMPLE_RATE,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: false,
            block_cache_bytes: DEFAULT_BLOCK_CACHE_BYTES,
        }
    }

    /// Overrides the hot-tier entry capacity on an already-built config.
    ///
    /// `--dev` mode builds storage via [`StorageConfig::dev`], which uses
    /// [`TieredConfig::default`] (100k entries). For most dev corpora the whole
    /// working set fits in that hot tier, so every lookup is a hot-tier hit and
    /// tail latency is corpus-size-independent. Corpus-scale lookup profiles
    /// (HEA-1800) call this to size the hot tier *below* the working set so a
    /// known fraction of lookups fall through to the cold/SST tier, exposing the
    /// real lookup-cost-vs-`n` curve. Production sizes capacity through
    /// [`StorageConfig::production`] instead.
    pub fn set_hot_tier_capacity(&mut self, capacity: usize) {
        self.tiered_config.hot_tier_capacity = capacity;
    }

    /// Turns the `realm`-labelled hot-tier counters on or off.
    ///
    /// The hot tier is one cache shared by every tenant, so the unlabelled
    /// eviction and promotion totals cannot say which realm the tier is
    /// holding or which realm is evicting the others (audit 2026-08-28
    /// §4.9#6). On (the default) each eviction and admitted promotion also
    /// increments `hearth_storage_hot_tier_evictions_by_realm_total` /
    /// `hearth_storage_hot_tier_promotions_by_realm_total`. The cardinality is
    /// one series per realm; `storage.hot_tier_per_realm_metrics: false` turns
    /// it off on a deployment with too many realms to pay for it.
    pub fn set_hot_tier_per_realm_metrics(&mut self, enabled: bool) {
        self.tiered_config.per_realm_metrics = enabled;
    }

    /// Overrides the memtable flush threshold (bytes) on an already-built config.
    ///
    /// Lowering this forces the memtable to flush to SST files sooner, which
    /// tests and cold-tier load profiles use to push records out of the
    /// memtable and onto the SST read path without writing a production-sized
    /// corpus. Production sizes this through [`StorageConfig::production`].
    pub fn set_memtable_flush_bytes(&mut self, bytes: usize) {
        self.memtable_config.flush_threshold_bytes = bytes;
    }

    /// Creates a test configuration with fast sync and small thresholds.
    #[cfg(test)]
    pub(crate) fn test_config(data_dir: PathBuf) -> Self {
        use crate::storage::wal::SyncMode;
        Self {
            data_dir,
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 4 * 1024, // 4 KiB for faster test flushes
            },
            tiered_config: TieredConfig {
                hot_tier_capacity: 100,
                eviction_batch_size: 10,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig {
                enabled: false,
                interval_secs: 0,
                min_sst_count: 2,
                max_sst_count: 0,
                merge_min: 4,
            },
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Embedded storage engine composing WAL, memtable, SST files, and hot tier.
pub struct EmbeddedStorageEngine {
    /// Write-ahead log for durability.
    wal: Wal,
    /// Active in-memory sorted store.
    ///
    /// Wrapped in `Arc` so the WAL's pre-rotate flush callback can share it
    /// without a circular ownership dependency at construction time.
    active_memtable: Arc<Memtable>,
    /// On-disk SST files, newest first.
    ///
    /// Wrapped in `Arc<EpochCell<...>>` for the same reason as `active_memtable`.
    /// Each reader is an `Arc` so that a rebuilt list shares the readers of the
    /// files that did not change, instead of opening them again (#445).
    sst_readers: Arc<EpochCell<Vec<Arc<SstReader>>>>,
    /// In-memory hot tier for frequently accessed data.
    hot_tier: HotTier,
    /// Base data directory.
    data_dir: PathBuf,
    /// Serializes flush operations.
    ///
    /// Wrapped in `Arc` so the WAL's pre-rotate flush callback can share it.
    flush_lock: Arc<Mutex<()>>,
    /// Serializes compaction operations against each other.
    ///
    /// Held for the *whole* of [`Self::compact_partial`] / [`Self::compact_ssts`]
    /// so two compactions never overlap (they would race on the shared SST file
    /// set and reader list). Crucially this is a *different* lock from
    /// [`Self::flush_lock`]: the O(tier-data) merge I/O runs while holding only
    /// this lock, so writers (which contend on `flush_lock`) are never stalled
    /// for the merge's duration — only for the brief metadata-only commit phase
    /// at the end (HEA-1931). Held before `flush_lock` in every path that takes
    /// both, so no lock-order inversion is possible.
    compaction_lock: Mutex<()>,
    /// Serializes [`put_if_absent`](StorageEngine::put_if_absent) so the
    /// existence check and the write are atomic against each other.
    ///
    /// The default trait implementation does a non-atomic `get` then `put`,
    /// leaving a TOCTOU window: two concurrent tasks can both observe the key
    /// as absent and both write. Holding this lock across the check and the
    /// enqueue closes that window (HEA-1767); the fsync wait happens after it
    /// is released (#442). Single-node mode only: in cluster mode a claim is a
    /// Raft `PutIfAbsent`, which the state machine applies with its own check
    /// and `write_batch`, never through this method.
    put_if_absent_lock: Mutex<()>,
    /// Serialises [`StorageEngine::increment_u64`]'s read-modify-write. Its
    /// own lock, not [`Self::put_if_absent_lock`]: the increment holds it
    /// across a WAL write and fsync, and sharing would queue every
    /// conditional put behind every control-epoch bump.
    counter_lock: Mutex<()>,
    /// Monotonically increasing SST file counter.
    ///
    /// Wrapped in `Arc` so the WAL's pre-rotate flush callback can share it.
    sst_counter: Arc<std::sync::atomic::AtomicU64>,
    /// Filesystem abstraction for fault injection in simulation tests.
    fs: Arc<dyn Fs>,
    /// Key registry for per-realm KEK management.
    key_registry: Arc<KeyRegistry>,
    /// System realm identifier used for file-level encryption.
    system_realm: RealmId,
    /// Compaction policy (periodic sweep + partial count trigger).
    compaction: CompactionConfig,
    /// Signalled by [`Self::flush_active`] when the live SST count reaches
    /// [`CompactionConfig::max_sst_count`], so the background task can run a
    /// partial compaction off the flush path. Never awaited on the hot path.
    compaction_notify: Arc<tokio::sync::Notify>,
    /// Cumulative count of records written *out* by compaction merges
    /// (`compact_partial` + `compact_ssts`), i.e. the write-amplification
    /// numerator. Off the hot path; incremented under `flush_lock` after each
    /// successful merge. Exposed via [`Self::compaction_records_written`] so the
    /// HEA-1881 write-amplification regression test can pin that size-tiered
    /// partial compaction stays `O(N log N)`, not the `O(N²)` a naive
    /// full-merge-on-trigger would incur. Not a Prometheus metric — kept purely
    /// internal to avoid the global-registry cross-test interference that
    /// process-wide counters suffer under parallel `nextest`.
    compaction_records_written: Arc<std::sync::atomic::AtomicU64>,
    /// Process-wide, byte-bounded cache of decrypted v3/v4 SST blocks, shared by
    /// every reader so decrypted cold-tier residency is `O(cache_cap)`, not
    /// `O(corpus)` (HEA-1914).
    block_cache: Arc<crate::storage::block_cache::BlockCache>,
    /// Whether an SST whose KEK is missing or whose DEK will not unwrap may be
    /// skipped instead of failing the operation.
    ///
    /// Carried from [`StorageConfig::allow_missing_keks`] so
    /// [`Self::reload_sst_readers`] applies the same policy start-up does.
    /// Without it the reload path skipped unconditionally, and a silently
    /// dropped SST makes the next partial compaction discard tombstones it must
    /// keep (B11, audit 2026-08-28 §3 B11, §4.21#2).
    allow_missing_keks: bool,
    /// Test-only hook fired inside a mutating operation immediately after the
    /// WAL has acknowledged the write as durable, and before the operation
    /// returns.
    ///
    /// A simulation test uses it to park one writer at exactly that point and
    /// drive a WAL rotation from another thread, which is the interleaving
    /// behind blocker B4 (audit 2026-08-28 §3 B4, §4.11#1).
    #[cfg(feature = "test-hooks")]
    post_ack_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only hook fired inside `get`'s fall-through path, after the
    /// authoritative memtable/SST read has resolved to data and immediately
    /// before the hot-tier fill.
    ///
    /// A simulation test uses it to park a reader at exactly that point and
    /// drive a `delete` from another thread, which is the fill/invalidation
    /// race behind audit 2026-08-28 §4.21#3.
    #[cfg(feature = "test-hooks")]
    pre_promote_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only hook fired inside `put`, `delete`, `put_batch` and
    /// `write_batch` immediately before the operation hands its record to the
    /// WAL.
    ///
    /// A simulation test parks one writer here while a second writer to the
    /// same key completes, which is the interleaving behind audit GA
    /// 2026-09-28 M1 (memtable order differing from WAL order). Unit tests
    /// park writers here to fill the write limit (#596).
    #[cfg(any(test, feature = "test-hooks"))]
    pre_wal_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only hook fired inside `enqueue_batch` immediately after the
    /// record is queued for group commit, before `enqueue_batch` returns.
    ///
    /// A simulation test parks a follower here while the group-commit leader
    /// makes its record durable and a rotation truncates the segment, which
    /// is the interleaving behind audit GA 2026-09-28 M2.
    #[cfg(feature = "test-hooks")]
    post_enqueue_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Process-local guard: removes `data_dir` from `OPEN_DIRS` on drop.
    ///
    /// Must be declared after all fields that use `data_dir` so it is dropped
    /// last (Rust drops fields in declaration order).
    _process_lock: DirLockGuard,
    /// OS-level exclusive advisory lock on `{data_dir}/LOCK`.
    ///
    /// Released by the kernel when this `File` is closed (i.e., on drop), so
    /// a `kill -9`'d process never leaves a stale lock.
    _dir_lock: std::fs::File,
}

impl EmbeddedStorageEngine {
    /// Opens the storage engine at the given directory.
    ///
    /// Creates the directory if needed, discovers existing SST files,
    /// opens the WAL, and replays it into a fresh memtable.
    pub fn open(config: StorageConfig) -> Result<Self, StorageError> {
        Self::open_with_fs(config, Arc::new(RealFs))
    }

    /// Opens the storage engine, and first finishes a snapshot restore that
    /// a stopped process left torn (#982).
    ///
    /// Without a restore marker this is [`Self::open_with_fs`]. With one, the
    /// engine is opened as usual and handed to `finish` with the marker's
    /// snapshot id. The engine is returned only once `finish` succeeded and
    /// the marker is gone.
    ///
    /// # Errors
    ///
    /// As [`Self::open_with_fs`], and [`StorageError::TornSnapshotRestore`]
    /// (with `finish_error` set) when `finish` fails or leaves the marker in
    /// place. The marker then stays, so every later open refuses the store
    /// too.
    pub fn open_finishing_restore(
        config: StorageConfig,
        fs: Arc<dyn Fs>,
        finish: RestoreFinisher<'_>,
    ) -> Result<Self, StorageError> {
        Self::open_inner(config, fs, Some(finish))
    }

    /// Opens the storage engine with a custom filesystem implementation.
    ///
    /// Used by the simulation crate to inject faults via a `FaultFs`.
    ///
    /// # Errors
    ///
    /// Any I/O, format or key error opening the store, and
    /// [`StorageError::TornSnapshotRestore`] when a snapshot restore marker
    /// is in place.
    pub fn open_with_fs(config: StorageConfig, fs: Arc<dyn Fs>) -> Result<Self, StorageError> {
        Self::open_inner(config, fs, None)
    }

    /// Opens the engine; with `finish`, finishes a torn snapshot restore
    /// before returning it.
    #[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
    fn open_inner(
        config: StorageConfig,
        fs: Arc<dyn Fs>,
        finish: Option<RestoreFinisher<'_>>,
    ) -> Result<Self, StorageError> {
        fs.create_dir_all(&config.data_dir)?;

        // Acquire process-local + OS-level exclusive lock before touching any files.
        // The process-local guard prevents two engines in this process from using
        // the same directory (flock is per-process on Linux, so it cannot catch
        // in-process conflicts). The OS flock catches cross-process conflicts and
        // is released automatically by the kernel on process exit or kill -9.
        let canonical_dir = config
            .data_dir
            .canonicalize()
            .unwrap_or_else(|_| config.data_dir.clone());
        {
            let mut dirs = OPEN_DIRS.lock().expect("OPEN_DIRS mutex poisoned");
            if !dirs.insert(canonical_dir.clone()) {
                return Err(StorageError::AlreadyLocked {
                    data_dir: config.data_dir.clone(),
                });
            }
        }
        // Inserted into OPEN_DIRS above; guard removes it on drop (including early returns below).
        let dir_lock_guard = DirLockGuard(canonical_dir);

        let lock_path = config.data_dir.join("LOCK");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(StorageError::Io)?;
        lock_file
            .try_lock_exclusive()
            .map_err(|_| StorageError::AlreadyLocked {
                data_dir: config.data_dir.clone(),
            })?;

        // Refuse to open a directory that contains a torn snapshot restore marker
        // (HEA-2132), unless the caller can finish the restore: then it is
        // finished once the engine is open (#982), below. We hold the exclusive
        // lock at this point, so no other process can be writing to the
        // directory concurrently.
        let marker_path = config.data_dir.join(SNAPSHOT_RESTORE_MARKER);
        let torn = match fs.read(&marker_path) {
            Ok(content) => {
                let snapshot_id = String::from_utf8(content).unwrap_or_default();
                let Some(finish) = finish else {
                    return Err(StorageError::TornSnapshotRestore {
                        marker_path,
                        snapshot_id,
                        finish_error: None,
                    });
                };
                Some((snapshot_id, finish))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(StorageError::Io(e)),
        };

        // #646: refuse a store that another on-disk layout wrote, before any
        // record, WAL frame or key is read.
        super::format::check_or_init(&config.data_dir, fs.as_ref())?;

        // Load key registry (host key from HEARTH_MASTER_KEY; dev: file/auto-gen)
        let key_registry = Arc::new(KeyRegistry::load_with_fs(
            &config.data_dir,
            Arc::clone(&fs),
            config.dev_mode,
        )?);

        // System realm: a fixed UUID used for file-level encryption keys.
        // Kept stable across restarts so SST/WAL files remain decryptable.
        let system_realm = RealmId::new(
            uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").map_err(|_| {
                StorageError::Crypto {
                    reason: "failed to parse system realm UUID".to_string(),
                }
            })?,
        );

        // Ensure the system realm has a KEK for file encryption
        key_registry.ensure_kek_for_realm(&system_realm)?;
        let system_kek = key_registry
            .get_kek_for_realm(&system_realm)
            .ok_or_else(|| StorageError::Crypto {
                reason: "failed to get system KEK".to_string(),
            })?;
        let system_kek_id = key_registry.kek_id_for_realm(&system_realm);

        // Open WAL with encryption
        let open_started = std::time::Instant::now();
        let wal_path = config.data_dir.join("hearth.wal");
        let mut wal = Wal::open_with_fs(
            &wal_path,
            config.wal_config,
            Arc::clone(&fs),
            &system_kek,
            system_kek_id,
        )?;
        let memtable = Memtable::new(config.memtable_config);

        let entries = wal.read_all()?;
        let wal_read = open_started.elapsed();

        // Sweep staging orphans before discovery. An interrupted SST write
        // strands a `*.staging` file (memtable flush) or a `*.tmp` file
        // (compaction merge); nothing ever references either — the rename
        // onto the live name is what publishes a file — so they are dead
        // bytes from a crash (audit 2026-08-28 §4.11#4). Removal failure is
        // logged, not fatal: a stale orphan is harmless to correctness.
        for p in fs.read_dir(&config.data_dir)? {
            if p.extension()
                .is_some_and(|ext| ext == "tmp" || ext == "staging")
            {
                match fs.remove_file(&p) {
                    Ok(()) => tracing::warn!(
                        path = %p.display(),
                        "removed orphaned staging file left by an interrupted write"
                    ),
                    Err(e) => tracing::warn!(
                        path = %p.display(),
                        error = %e,
                        "failed to remove orphaned staging file"
                    ),
                }
            }
        }

        // Discover existing SST files, sorted newest-first by filename
        let mut sst_paths: Vec<(PathBuf, u64)> = fs
            .read_dir(&config.data_dir)?
            .into_iter()
            .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
            .filter_map(|p| {
                let num = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
                Some((p, num))
            })
            .collect();
        sst_paths.sort_by_key(|(_, num)| std::cmp::Reverse(*num)); // newest first

        // Shared, byte-bounded decrypted-block cache for all v3/v4 SST readers.
        let block_cache = Arc::new(crate::storage::block_cache::BlockCache::new(
            config.block_cache_bytes,
        ));

        let mut sst_readers = Vec::new();
        let mut max_sst_num: u64 = 0;
        for (path, sst_num) in &sst_paths {
            // Read encryption header and extract KEK ID
            let (kek_id, enc_header) = sst::read_encryption_header(path, &*fs)?;
            // Look up the KEK from the registry by matching kek_id bytes to a realm
            let realm_for_kek = RealmId::new(uuid::Uuid::from_bytes(kek_id));
            let kek = if let Some(k) = key_registry.get_kek_for_realm(&realm_for_kek) {
                k
            } else if config.allow_missing_keks {
                tracing::warn!(
                    path = %path.display(),
                    realm = %realm_for_kek,
                    "SST file skipped: KEK not found in registry"
                );
                continue;
            } else {
                return Err(StorageError::Crypto {
                    reason: format!(
                        "SST {} references KEK for realm {} but no KEK is registered; refusing to start",
                        path.display(),
                        realm_for_kek
                    ),
                });
            };
            let dek = match encryption::unwrap_dek(&enc_header, &kek) {
                Ok(d) => d,
                Err(e) => {
                    if config.allow_missing_keks {
                        tracing::warn!(
                            path = %path.display(),
                            error = %e,
                            "SST file skipped: DEK unwrapping failed"
                        );
                        continue;
                    }
                    return Err(StorageError::Crypto {
                        reason: format!("SST {} DEK unwrapping failed: {}", path.display(), e),
                    });
                }
            };
            let reader =
                SstReader::open_with_fs(path, &*fs, *sst_num, &dek, Arc::clone(&block_cache))
                    .map_err(|e| StorageError::Crypto {
                        reason: format!("SST {} failed to open reader: {}", path.display(), e),
                    })?;
            max_sst_num = max_sst_num.max(*sst_num);
            sst_readers.push(Arc::new(reader));
        }

        let ssts_opened = open_started.elapsed();
        // Replay after SST discovery: a record that writes a counted key
        // looks up whether the key exists, and the SSTs are part of that
        // answer (#644). The result does not depend on whether an SST
        // already holds the record's effect (see `key_count`).
        {
            let replay_ssts = Arc::new(sst_readers.clone());
            let ssts = || Arc::clone(&replay_ssts);
            for entry in &entries {
                key_count::replay_counted(&memtable, &ssts, entry)?;
            }
        }
        // #888: the phases of a start, so a slow one shows in the log.
        tracing::info!(
            wal_records = entries.len(),
            sst_files = sst_readers.len(),
            wal_read_ms = wal_read.as_millis(),
            sst_open_ms = ssts_opened.saturating_sub(wal_read).as_millis(),
            wal_replay_ms = open_started
                .elapsed()
                .saturating_sub(ssts_opened)
                .as_millis(),
            "storage engine opened"
        );
        drop(entries);

        let hot_tier = HotTier::new(config.tiered_config);

        // Arc-wrap the shared state needed by both the engine and the WAL's
        // pre-rotate flush callback.
        let active_memtable = Arc::new(memtable);
        record_sst_readers(&sst_readers);
        let sst_readers = Arc::new(EpochCell::from_pointee(sst_readers));
        let flush_lock = Arc::new(Mutex::new(()));
        let sst_counter = Arc::new(std::sync::atomic::AtomicU64::new(max_sst_num + 1));

        // Inject a pre-rotate callback so the WAL flushes the memtable to SST
        // before truncating. Without this, a kill -9 between truncation and the
        // next regular flush would lose all writes since the last SST flush.
        {
            let cb_memtable = Arc::clone(&active_memtable);
            let cb_sst_readers = Arc::clone(&sst_readers);
            let cb_flush_lock = Arc::clone(&flush_lock);
            let cb_sst_counter = Arc::clone(&sst_counter);
            let cb_data_dir = config.data_dir.clone();
            let cb_key_registry = Arc::clone(&key_registry);
            let cb_system_realm = system_realm.clone();
            let cb_fs = Arc::clone(&fs);
            let cb_block_cache = Arc::clone(&block_cache);
            let cb_allow_missing_keks = config.allow_missing_keks;

            wal.set_pre_rotate_fn(move || {
                let Ok(_guard) = cb_flush_lock.lock() else {
                    return Err(StorageError::Io(std::io::Error::other(
                        "flush mutex poisoned",
                    )));
                };
                // Atomic freeze: snapshot + SST write/register + reset all happen
                // under the memtable write lock, so a write racing with this
                // rotation flush is never silently dropped.
                let flushed = cb_memtable.flush_streaming(|map| {
                    let sst_num = cb_sst_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let sst_path = cb_data_dir.join(format!("{sst_num:06}.sst"));
                    let system_kek = cb_key_registry
                        .get_kek_for_realm(&cb_system_realm)
                        .ok_or_else(|| StorageError::Crypto {
                            reason: "system KEK not found during WAL rotation flush".to_string(),
                        })?;
                    let system_kek_id = cb_key_registry.kek_id_for_realm(&cb_system_realm);
                    let dek = encryption::generate_dek()?;
                    let enc_header = encryption::wrap_dek(&dek, &system_kek, system_kek_id)?;
                    // Stream entries straight off the parked skiplist with no copy
                    // (HEA-1908): a crossbeam_skiplist Entry guard's key/value refs
                    // are only valid while the guard is alive, so push them into the
                    // writer's `sink` per entry rather than materialising the whole
                    // map into an owned Vec first. This callback is the easy-to-miss
                    // second flush path (it was missed in HEA-1937 F1).
                    SstWriter::write_sst_with_fs(
                        &sst_path,
                        |sink| {
                            for e in map.iter() {
                                sink(e.key(), e.value())?;
                            }
                            Ok(())
                        },
                        &*cb_fs,
                        sst_num,
                        &dek,
                        &enc_header,
                    )?;
                    // Rebuild the SST reader list, inserting the new file, under
                    // the same strict policy as `reload_sst_readers`. Skipping a
                    // file that cannot be opened published a partial list: a
                    // hidden tombstone's value came straight back, and the next
                    // compaction over that list made it permanent (audit GA
                    // 2026-09-28 B8). An error here fails the flush — its parked
                    // map is folded back — so `rotate_locked` aborts before it
                    // truncates the segment. A flush changes no existing file,
                    // so every open reader is kept.
                    let open = cb_sst_readers.load_full();
                    let rebuilt = load_sst_readers(
                        &*cb_fs,
                        &cb_data_dir,
                        &cb_key_registry,
                        &cb_block_cache,
                        cb_allow_missing_keks,
                        &open,
                    )?;
                    drop(open);
                    record_sst_readers(&rebuilt);
                    cb_sst_readers.store(Arc::new(rebuilt));
                    Ok(())
                })?;
                // As in `flush_active`: release a replaced reader list the
                // store above could not, rather than hold its mappings until the
                // next flush.
                cb_sst_readers.reclaim();
                if flushed {
                    // The flush freed the whole old memtable.
                    super::heap::release_free_heap();
                }
                Ok(())
            });
        }

        let engine = Self {
            wal,
            active_memtable,
            sst_readers,
            hot_tier,
            data_dir: config.data_dir,
            flush_lock,
            compaction_lock: Mutex::new(()),
            put_if_absent_lock: Mutex::new(()),
            counter_lock: Mutex::new(()),
            sst_counter,
            fs,
            key_registry,
            system_realm,
            compaction: config.compaction,
            compaction_notify: Arc::new(tokio::sync::Notify::new()),
            compaction_records_written: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            block_cache,
            allow_missing_keks: config.allow_missing_keks,
            #[cfg(feature = "test-hooks")]
            post_ack_hook: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            pre_promote_hook: Mutex::new(None),
            #[cfg(any(test, feature = "test-hooks"))]
            pre_wal_hook: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            post_enqueue_hook: Mutex::new(None),
            _process_lock: dir_lock_guard,
            _dir_lock: lock_file,
        };
        if let Some((snapshot_id, finish)) = torn {
            engine.finish_torn_restore(marker_path, snapshot_id, finish)?;
        }
        Ok(engine)
    }

    /// Runs `finish` on a torn restore of `snapshot_id`, then checks that it
    /// removed the marker at `marker_path` (#982).
    fn finish_torn_restore(
        &self,
        marker_path: PathBuf,
        snapshot_id: String,
        finish: RestoreFinisher<'_>,
    ) -> Result<(), StorageError> {
        tracing::warn!(
            snapshot_id = %snapshot_id,
            "a stopped process left a Raft snapshot restore torn; finishing it before the store opens"
        );
        let reason = match finish(self, &snapshot_id) {
            Err(reason) => reason,
            Ok(()) => match self.fs.read(&marker_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(StorageError::Io(e)),
                Ok(_) => "the restore returned with its marker still in place".to_string(),
            },
        };
        Err(StorageError::TornSnapshotRestore {
            marker_path,
            snapshot_id,
            finish_error: Some(reason),
        })
    }

    /// Installs the test-only post-acknowledgement hook.
    ///
    /// The hook runs on the writer's own thread inside `put`, `delete` and
    /// `put_batch`, after the WAL reports the record durable. Simulation tests
    /// use it to hold a writer at its acknowledgement point.
    #[cfg(feature = "test-hooks")]
    pub fn set_post_ack_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.post_ack_hook.lock() {
            *slot = Some(hook);
        }
    }

    /// Runs the post-acknowledgement hook, if one is installed.
    #[cfg(feature = "test-hooks")]
    fn run_post_ack_hook(&self) {
        let hook = self
            .post_ack_hook
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Installs the test-only pre-WAL hook (see the `pre_wal_hook` field).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_pre_wal_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.pre_wal_hook.lock() {
            *slot = Some(hook);
        }
    }

    /// Installs the test-only post-enqueue hook (see the `post_enqueue_hook`
    /// field).
    #[cfg(feature = "test-hooks")]
    pub fn set_post_enqueue_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.post_enqueue_hook.lock() {
            *slot = Some(hook);
        }
    }

    /// Runs the hook installed in `slot`, if any, outside the slot's lock.
    #[cfg(any(test, feature = "test-hooks"))]
    fn run_hook(slot: &Mutex<Option<Arc<dyn Fn() + Send + Sync>>>) {
        let hook = slot
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Installs the test-only pre-promotion hook.
    ///
    /// The hook runs on the reader's own thread inside `get`, after the
    /// memtable/SST read and before the hot-tier fill. Simulation tests use
    /// it to hold a reader inside the fill/invalidation race window.
    #[cfg(feature = "test-hooks")]
    pub fn set_pre_promote_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.pre_promote_hook.lock() {
            *slot = Some(hook);
        }
    }

    /// Runs the pre-promotion hook, if one is installed.
    #[cfg(feature = "test-hooks")]
    fn run_pre_promote_hook(&self) {
        let hook = self
            .pre_promote_hook
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Flushes the memtable after a write saw it at its flush threshold, unless
    /// it is below the threshold again once `flush_lock` is held.
    ///
    /// Every writer checks `should_flush()` before it takes the lock, and the
    /// writers of one WAL group commit are acknowledged together. When several
    /// saw the same full memtable, the first flushes it. The others must not
    /// then flush the few writes that reached the fresh memtable meanwhile: each
    /// would become a tiny SST, and tiny SSTs between the full ones keep the
    /// count-triggered partial compaction from finding a size tier to merge.
    fn flush_if_full(&self) -> Result<(), StorageError> {
        self.flush_active(true)
    }

    /// The flush checks after an acknowledged write: a memtable at its flush
    /// threshold, and the WAL segment's early-flush mark
    /// ([`Wal::claim_early_flush`], #836). Neither runs under the WAL file
    /// mutex.
    fn flush_after_write(&self) -> Result<(), StorageError> {
        if self.active_memtable.should_flush() {
            self.flush_if_full()?;
        }
        if self.wal.claim_early_flush() {
            if let Err(e) = self.trigger_flush() {
                self.wal.release_early_flush();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Flushes the memtable whatever its size: before a WAL rotation truncates
    /// the segment, every record in it must be in an SST.
    fn trigger_flush(&self) -> Result<(), StorageError> {
        self.flush_active(false)
    }

    /// Flushes the memtable to a new SST file and clears it.
    ///
    /// The in-memory swap (park the full map, install a fresh empty one) happens
    /// under the memtable's write lock; the SST write/registration then streams
    /// off the parked map *outside* that lock (see
    /// [`Memtable::flush_streaming`]). A `put`/`put_batch` racing with a flush is
    /// either captured in the SST or kept in the fresh map, never silently
    /// dropped, and stays readable from the parked map meanwhile — but writers
    /// are no longer blocked for the SST encrypt+`fsync`. The outer `flush_lock`
    /// still serializes flushes against each other so SST numbering can't collide
    /// and only one map is ever parked for flushing at a time.
    ///
    /// With `only_if_full`, the flush is skipped when the memtable is below its
    /// threshold once `flush_lock` is held (see [`Self::flush_if_full`]).
    fn flush_active(&self, only_if_full: bool) -> Result<(), StorageError> {
        let Ok(_guard) = self.flush_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "flush mutex poisoned",
            )));
        };
        if only_if_full && !self.active_memtable.should_flush() {
            return Ok(());
        }
        self.flush_holding_lock()
    }

    /// The body of [`Self::flush_active`]. Callers MUST hold `flush_lock`.
    fn flush_holding_lock(&self) -> Result<(), StorageError> {
        let flushed = self.active_memtable.flush_streaming(|map| {
            // Generate sequential SST filename
            let sst_num = self
                .sst_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sst_path = self.data_dir.join(format!("{sst_num:06}.sst"));

            // Generate per-file DEK and wrap with system realm KEK
            let system_kek = self
                .key_registry
                .get_kek_for_realm(&self.system_realm)
                .ok_or_else(|| StorageError::Crypto {
                    reason: "system KEK not found".to_string(),
                })?;
            let system_kek_id = self.key_registry.kek_id_for_realm(&self.system_realm);
            let dek = encryption::generate_dek()?;
            let enc_header = encryption::wrap_dek(&dek, &system_kek, system_kek_id)?;

            // Stream entries straight off the parked skiplist with no copy: each
            // crossbeam_skiplist Entry guard's key/value refs are only valid while
            // the guard is alive, so we push them into the writer's `sink` per
            // entry rather than materialising an owned Vec of the whole map first
            // (HEA-1908).
            SstWriter::write_sst_with_fs(
                &sst_path,
                |sink| {
                    for e in map.iter() {
                        sink(e.key(), e.value())?;
                    }
                    Ok(())
                },
                &*self.fs,
                sst_num,
                &dek,
                &enc_header,
            )?;

            // Rebuild the SST reader list from disk. This registers the new SST
            // *before* the memtable is emptied, so reads never miss a
            // just-flushed key. A flush changes no existing file, so every open
            // reader is kept and only the new file is opened.
            let open = self.sst_readers.load_full();
            let rebuilt_readers = self.reload_sst_readers(&open)?;
            drop(open);
            let live_count = rebuilt_readers.len();
            record_sst_readers(&rebuilt_readers);
            self.sst_readers.store(Arc::new(rebuilt_readers));

            // Count trigger (HEA-1885): once the live SST count reaches the
            // configured threshold, hand a *partial* (size-tiered) compaction to
            // the background task. The merge itself never runs here on the flush
            // path — `notify_one` is a cheap flag-set, safe outside a runtime.
            if self.compaction.max_sst_count > 0 && live_count >= self.compaction.max_sst_count {
                self.compaction_notify.notify_one();
            }

            Ok(())
        })?;

        // The reader list is written only by flushes and compactions. If a
        // thread was pinned when the list was replaced above, the old list — a
        // memory map per SST — would otherwise wait for the next flush to be
        // released; the memtable hand-off since then has driven the epoch on.
        self.sst_readers.reclaim();
        if flushed {
            // The flush freed the whole old memtable.
            super::heap::release_free_heap();
        }

        Ok(())
    }

    /// Rebuilds the newest-first reader list from every `*.sst` file in the data
    /// directory. A file that has a reader in `unchanged` keeps that reader; every
    /// other file is opened.
    ///
    /// `unchanged` MUST hold only readers whose file did not change since they
    /// were opened. `compact_partial` writes its output under the number of an
    /// existing file, so it leaves the readers of its run out.
    ///
    /// This is the single source of truth for materialising the in-memory reader
    /// Vec from on-disk state. Files are sorted by SST number descending so the
    /// resulting Vec order matches the recency order that recovery
    /// ([`Self::open_with_fs`]) reconstructs — the invariant reads rely on
    /// (newest wins).
    ///
    /// A file that cannot be opened is a hard error, under the same policy
    /// [`Self::open_with_fs`] applies at start-up: a missing KEK or a failed DEK
    /// unwrap is skipped only when the operator set `allow_missing_keks`, and an
    /// unreadable header or a failed reader open always fails.
    ///
    /// This function used to `warn!` and skip on all four paths regardless of
    /// that setting (B11, audit 2026-08-28 §3 B11, §4.21#2). A silently dropped
    /// SST does more than hide its own data: the reader list is what
    /// [`Self::compact_partial`] measures to decide `drop_tombstones`. If the
    /// genuinely-oldest SST is missing from the list, the next partial
    /// compaction concludes its run reaches the oldest SST and discards
    /// tombstones that still shadow values in that file, so those deletes come
    /// back. No crash and no restart is needed.
    ///
    /// Callers MUST hold `flush_lock` so the directory scan cannot race a flush
    /// writing a new file.
    fn reload_sst_readers(
        &self,
        unchanged: &[Arc<SstReader>],
    ) -> Result<Vec<Arc<SstReader>>, StorageError> {
        load_sst_readers(
            &*self.fs,
            &self.data_dir,
            &self.key_registry,
            &self.block_cache,
            self.allow_missing_keks,
            unchanged,
        )
    }

    /// Returns a handle the server wiring uses to await partial-compaction
    /// requests raised by the count trigger (HEA-1885). The background
    /// compaction task waits on this alongside its periodic timer.
    pub fn compaction_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.compaction_notify)
    }

    /// The data directory this engine was opened on.
    #[must_use]
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    /// Encrypted node-local files under this engine's system KEK, on its
    /// filesystem (cluster snapshots, `cluster-file-snapshots`).
    #[must_use]
    pub fn sealed_files(&self) -> crate::storage::SealedFiles {
        crate::storage::SealedFiles::new(
            Arc::clone(&self.fs),
            Arc::clone(&self.key_registry),
            self.system_realm.clone(),
        )
    }

    /// Cumulative number of records written out by compaction merges since the
    /// engine opened — the numerator of write amplification (HEA-1881 lever 1).
    ///
    /// Used by the write-amplification regression test to prove size-tiered
    /// partial compaction rewrites `O(N log N)` records under a bulk import
    /// rather than the `O(N²)` a naive full-merge-on-trigger would.
    #[cfg(test)]
    pub(crate) fn compaction_records_written(&self) -> u64 {
        self.compaction_records_written
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Engages the WAL write fence as a failed group commit would, so a test
    /// outside this module can check that a wrapper reports it.
    #[cfg(test)]
    pub(crate) fn engage_wal_fence_for_test(&self) {
        self.wal.engage_fence("test_fault");
    }

    /// Applies `puts`, then `deletes`, to the memtable in one write-lock
    /// hold, with the key-count changes that keep every kept count exact
    /// (#644).
    ///
    /// MUST run inside the WAL critical section, which orders all writes.
    fn apply_to_memtable(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        let ssts = || self.sst_readers.load_full();
        let changed =
            key_count::apply_counted(&self.active_memtable, &ssts, realm_id, puts, deletes)?;
        for key in &changed {
            self.hot_tier.invalidate(realm_id, key);
        }
        Ok(())
    }

    /// Puts `key` into the memtable with no WAL record and no change to the
    /// key counts, so a test can tell a kept count from a walked one (#644).
    #[cfg(test)]
    pub(crate) fn put_without_count_for_test(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) {
        self.active_memtable
            .put(realm_id, key, value)
            .expect("memtable put");
        self.hot_tier.invalidate(realm_id, key);
    }

    /// `(hot-tier entries, block-cache resident bytes)`, for tests that check
    /// a read path caches nothing (#445).
    #[cfg(test)]
    pub(crate) fn cache_footprint(&self) -> (usize, usize) {
        (self.hot_tier.len(), self.block_cache.resident_bytes())
    }

    /// Returns the cumulative number of WAL `sync_all` calls completed since
    /// this engine was opened.
    ///
    /// Dividing this by the number of write operations gives the
    /// fsyncs-per-write ratio under group commit.  Used by the
    /// saturation-throughput benchmark (`examples/saturation_throughput.rs`).
    pub fn wal_sync_count(&self) -> u64 {
        self.wal.sync_count()
    }

    /// Returns a snapshot of the WAL group-commit phase timings (HEA-1959).
    ///
    /// Lets the saturation benchmark decompose the commit cycle into its
    /// device-bound (`fsync`) and batch-size-scaling (encrypt/write/signal)
    /// components.
    pub fn wal_commit_profile(&self) -> crate::storage::wal::CommitProfileSnapshot {
        self.wal.commit_profile()
    }
}

/// Lists every `*.sst` file in `data_dir` into a newest-first reader list. A
/// file whose number has a reader in `unchanged` keeps that reader (#445). Every
/// other file is opened under the start-up policy: a missing KEK or a failed DEK
/// unwrap is skipped only when `allow_missing_keks` is set, and an unreadable
/// header or a failed reader open always fails.
///
/// `unchanged` MUST hold only readers whose file did not change since they were
/// opened: a reader is matched by file number alone.
///
/// Shared by [`EmbeddedStorageEngine::reload_sst_readers`] and the WAL-rotation
/// flush callback, so the two flush paths cannot drift apart again (audit GA
/// 2026-09-28 B8). Callers MUST hold `flush_lock`.
fn load_sst_readers(
    fs: &dyn Fs,
    data_dir: &std::path::Path,
    key_registry: &KeyRegistry,
    block_cache: &Arc<crate::storage::block_cache::BlockCache>,
    allow_missing_keks: bool,
    unchanged: &[Arc<SstReader>],
) -> Result<Vec<Arc<SstReader>>, StorageError> {
    let mut all_sst_paths: Vec<(PathBuf, u64)> = fs
        .read_dir(data_dir)?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
        .filter_map(|p| {
            let num = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
            Some((p, num))
        })
        .collect();
    all_sst_paths.sort_by_key(|(_, num)| std::cmp::Reverse(*num)); // newest first

    let mut readers = Vec::with_capacity(all_sst_paths.len());
    for (path, sst_num) in &all_sst_paths {
        if let Some(open) = unchanged.iter().find(|r| r.sst_number() == *sst_num) {
            readers.push(Arc::clone(open));
            continue;
        }
        let (kek_id, enc_header) = sst::read_encryption_header(path, fs)?;
        let realm_for_kek = RealmId::new(uuid::Uuid::from_bytes(kek_id));
        let kek = if let Some(k) = key_registry.get_kek_for_realm(&realm_for_kek) {
            k
        } else if allow_missing_keks {
            tracing::warn!(
                path = %path.display(),
                realm = %realm_for_kek,
                "SST file skipped: KEK not found in registry"
            );
            continue;
        } else {
            return Err(StorageError::Crypto {
                reason: format!(
                    "SST {} references KEK for realm {} but no KEK is registered; refusing \
                     to rebuild the reader set without it — a dropped SST makes the next \
                     partial compaction discard tombstones it must keep",
                    path.display(),
                    realm_for_kek
                ),
            });
        };
        let dek = match encryption::unwrap_dek(&enc_header, &kek) {
            Ok(d) => d,
            Err(e) => {
                if allow_missing_keks {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "SST file skipped: DEK unwrapping failed"
                    );
                    continue;
                }
                return Err(StorageError::Crypto {
                    reason: format!("SST {} DEK unwrapping failed: {}", path.display(), e),
                });
            }
        };
        let reader = SstReader::open_with_fs(path, fs, *sst_num, &dek, Arc::clone(block_cache))
            .map_err(|e| StorageError::Crypto {
                reason: format!("SST {} failed to open reader: {}", path.display(), e),
            })?;
        readers.push(Arc::new(reader));
    }
    Ok(readers)
}

impl EmbeddedStorageEngine {
    /// Compacts all current SST files into a single output SST.
    ///
    /// Returns the number of SSTs compacted (0 if the count is below
    /// `min_sst_count`). Writes to a temporary path and atomically
    /// renames for crash safety.
    ///
    /// Serializes against other compactions via the compaction lock, but holds
    /// `flush_lock` (which writers contend on) only for the brief commit phase —
    /// the merge I/O runs off it, so writers are not stalled for the merge's
    /// O(total-data) duration (HEA-1931). Callers in async contexts should wrap
    /// this in `spawn_blocking` to avoid blocking Tokio worker threads.
    ///
    /// # Crash Safety
    ///
    /// The compacted SST is written to a `.sst.tmp` path and atomically
    /// renamed to `{num:06}.sst`. A crash **before** the rename leaves the
    /// inputs intact and costs only the temp file.
    ///
    /// A crash **after** the rename but **before** the inputs are unlinked
    /// leaves old and new SSTs coexisting. For a key the output still carries,
    /// recovery resolves this correctly: the newer SST (higher number) wins.
    /// For a **deleted** key it does not. This is a full merge, so the output
    /// drops every tombstone; a surviving input still holds the pre-delete
    /// value, and no tombstone shadows it any more, so the delete is undone
    /// (§4.21#6). The inputs are therefore unlinked oldest-first — see the
    /// commit phase — so any partial prefix of unlinks leaves more tombstones
    /// than values, never a value ahead of its shadowing tombstone. A runtime
    /// unlink failure aborts the commit. A crash landing mid-unlink is bounded
    /// by the same ordering; closing that window durably needs a compaction
    /// manifest (HEA-1857).
    ///
    /// Leaked old files are otherwise harmless orphans, cleaned up by the next
    /// compaction.
    ///
    /// Each pass that merges files, or fails, is recorded in the
    /// `hearth_storage_compaction*` metrics (#648).
    pub fn compact_ssts(&self, min_sst_count: usize) -> Result<usize, StorageError> {
        let started = std::time::Instant::now();
        let result = self.compact_ssts_unrecorded(min_sst_count);
        crate::metrics::metrics().record_compaction(
            crate::metrics::CompactionKindLabel::Full,
            result.as_ref().map(|merged| *merged).map_err(|_| ()),
            started.elapsed(),
        );
        result
    }

    /// The body of [`Self::compact_ssts`], without the metrics.
    fn compact_ssts_unrecorded(&self, min_sst_count: usize) -> Result<usize, StorageError> {
        // Release any reader list an earlier flush or compaction replaced while
        // a reader was pinned, merge or no merge: every wake of the compaction
        // task passes here, so an idle engine does not keep merged-away files
        // mapped until its next write.
        self.sst_readers.reclaim();

        // Serialize against other compactions for the whole operation, but hold
        // `flush_lock` only for two brief phases — the snapshot+number allocation
        // and the commit. The O(total-data) merge I/O between them runs off
        // `flush_lock` so it never stalls writers (HEA-1931).
        let Ok(_compaction_guard) = self.compaction_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "compaction mutex poisoned",
            )));
        };

        // Snapshot the reader set and allocate the output number under `flush_lock`
        // so both are ordered against every flush (HEA-1937 F1). The `Arc` pins the
        // input readers' mmaps alive for the whole merge even if a later flush swaps
        // the list; flushes only *add* newer SSTs (higher numbers), never delete or
        // reorder the inputs we merge here, and `compaction_lock` guarantees no other
        // compaction can. Allocating `sst_num` here — while no flush can be
        // mid-`fetch_add` — guarantees every subsequent flush is numbered *above* the
        // merge output, so newest-first resolution never places the (older) merged
        // data ahead of a concurrently flushed SST. The lock is released before the
        // O(total-data) merge below. Lock order: `compaction_lock` → `flush_lock`.
        let (sst_readers, sst_num) = {
            let Ok(_alloc_guard) = self.flush_lock.lock() else {
                return Err(StorageError::Io(std::io::Error::other(
                    "flush mutex poisoned",
                )));
            };
            let readers = self.sst_readers.load_full();
            if readers.len() < min_sst_count {
                return Ok(0);
            }
            let sst_num = self
                .sst_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (readers, sst_num)
        };
        let input_count = sst_readers.len();

        // Collect old SST numbers for file deletion after successful compaction
        let old_sst_nums: Vec<u64> = sst_readers.iter().map(|r| r.sst_number()).collect();

        // Inputs in oldest-to-newest order (sst_readers is newest-first)
        let readers_oldest_first: Vec<&SstReader> =
            sst_readers.iter().rev().map(Arc::as_ref).collect();

        // DEK + encryption header (same pattern as flush_active)
        let system_kek = self
            .key_registry
            .get_kek_for_realm(&self.system_realm)
            .ok_or_else(|| StorageError::Crypto {
                reason: "system KEK not found".to_string(),
            })?;
        let system_kek_id = self.key_registry.kek_id_for_realm(&self.system_realm);
        let dek = encryption::generate_dek()?;
        let enc_header = encryption::wrap_dek(&dek, &system_kek, system_kek_id)?;

        let tmp_path = self.data_dir.join(format!("{sst_num:06}.sst.tmp"));
        let final_path = self.data_dir.join(format!("{sst_num:06}.sst"));

        // Write to temp path for crash safety — the expensive merge, OFF the
        // flush path.
        sst::compact_with_fs(
            &readers_oldest_first,
            &tmp_path,
            &*self.fs,
            sst_num,
            &dek,
            &enc_header,
        )?;

        // Release the input-reader snapshot before the commit phase (the reload
        // there lists the directory again); everything needed for the commit is
        // already captured by number.
        drop(sst_readers);

        // --- Commit phase: hold `flush_lock` only for these metadata ops ---
        let Ok(commit_guard) = self.flush_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "flush mutex poisoned",
            )));
        };

        // Atomic rename — crash-safe: partial writes leave a .tmp, not a corrupt .sst
        self.fs.rename(&tmp_path, &final_path)?;
        // Fsync the data directory so the rename (the new inode becoming the
        // canonical `.sst`) is durable. Without this a power loss before the
        // directory update commits could resolve the tmp/old entries on restart
        // (HEA-1855).
        self.fs.sync_dir(&self.data_dir)?;

        // Delete the merged-away input SSTs. A failure here is FATAL to the
        // commit. This is a full merge, so the output dropped every tombstone
        // (`compact_with_fs`); an input that survives still carries its pre-delete
        // value while the merged output no longer carries the shadowing tombstone,
        // so a lookup would fall through to the orphan and resurrect a deleted key
        // (HEA-1982). Rather than warn-and-continue — which then lets
        // `reload_sst_readers()` re-open the orphan — abort and leave the in-memory
        // reader set untouched, so the still-present inputs keep shadowing deleted
        // keys until a retry succeeds. Only the merged inputs are removed; any SST
        // a flush added *during* the merge (higher number, not in `old_sst_nums`)
        // is left untouched.
        //
        // Unlink OLDEST-first (`old_sst_nums` is newest-first, so iterate reversed):
        // a value-bearing SST is always removed *before* the newer tombstone that
        // shadows it. Any partial prefix of oldest-first unlinks — whether a mid-loop
        // error aborts the commit or a crash lands mid-loop — can only leave *more*
        // tombstones than values on disk, never a value orphaned ahead of its
        // shadowing tombstone, so the next reload can never resurrect a deleted key.
        // Newest-first would delete the tombstone first and reopen this exact bug on
        // a partial failure (HEA-1986). A `NotFound` means a prior aborted attempt
        // already removed this input; treat it as success so a retry converges.
        for old_num in old_sst_nums.iter().rev() {
            let old_path = self.data_dir.join(format!("{old_num:06}.sst"));
            match self.fs.remove_file(&old_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(StorageError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "compaction: failed to unlink merged-away SST {}: {e}; aborting \
                             commit to avoid resurrecting a deleted key (HEA-1982)",
                            old_path.display()
                        ),
                    )));
                }
            }
        }
        // Make the unlinks durable before the tombstone-free output becomes the
        // sole on-disk authority, shrinking the crash window in which a surviving
        // orphan could still be observed (HEA-1855 / HEA-1857).
        self.fs.sync_dir(&self.data_dir)?;

        // Rematerialise the reader list from disk rather than assuming the merged
        // output is the only live SST: a flush that landed while the merge ran
        // (off `flush_lock`) added a newer SST that MUST survive. Reload gives the
        // correct newest-first order (new flush > merged output > nothing), so no
        // just-flushed key is dropped. The output has a new number and the
        // inputs are gone, so the reload keeps the reader of every file left.
        let open = self.sst_readers.load_full();
        let rebuilt = self.reload_sst_readers(&open)?;
        drop(open);
        record_sst_readers(&rebuilt);
        if let Some(merged) = rebuilt.iter().find(|r| r.sst_number() == sst_num) {
            self.compaction_records_written.fetch_add(
                u64::from(merged.entry_count()),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        self.sst_readers.store(Arc::new(rebuilt));
        drop(commit_guard);
        #[cfg(test)]
        run_after_compaction_publish_hook();
        // As in `flush_active`: the list just replaced maps every input this
        // commit unlinked, so a reader pinned across the store above would
        // otherwise hold their disk space until the next write to the list.
        // Released after `flush_lock`, so no writer waits on the unmaps.
        self.sst_readers.reclaim();
        // The merge's buffers and the replaced readers' indexes are freed now.
        super::heap::release_free_heap();

        Ok(input_count)
    }

    /// Runs one **partial (size-tiered)** compaction, bounding cold-read SST
    /// fan-out without the quadratic write amplification of a full merge
    /// (HEA-1885, the CTO-required shape for HEA-1881 lever 1).
    ///
    /// Selects a single *contiguous, same-size-tier* run of at least
    /// [`CompactionConfig::merge_min`] SSTs (see [`select_partial_run`]) and
    /// merges only those into one output, leaving every other SST untouched.
    /// Returns the number of SSTs merged (0 if no tier has enough files yet).
    ///
    /// # Correctness — recency ordering
    ///
    /// Reads resolve by reader-Vec order (newest first) and recovery rebuilds
    /// that Vec by sorting files by SST number descending. To keep the two in
    /// lock-step, the merged output reuses the **highest number in the run** and
    /// its file path. Because the run is contiguous in the number-sorted Vec, no
    /// surviving SST has a number inside the run's band, so splicing the merged
    /// output in at that number preserves the strictly-descending invariant —
    /// across restarts as well as in memory.
    ///
    /// # Correctness — tombstones
    ///
    /// Tombstones are dropped only when the run reaches the *oldest* SST; a merge
    /// that leaves older SSTs live keeps tombstones so a delete cannot be
    /// resurrected from an un-merged older file.
    ///
    /// # Crash safety
    ///
    /// Same contract as [`Self::compact_ssts`]: the merge is written to a `.tmp`
    /// path and atomically renamed over the run's newest file; a crash before the
    /// rename leaves the original files intact. A *runtime* unlink failure on an
    /// older run member is fatal to the commit (see the commit phase), so a
    /// tombstone-dropping merge can never leave a surviving orphan behind a
    /// tombstone-free output. A crash landing between the rename and the unlinks
    /// can still leave such an orphan on disk; closing that window durably needs a
    /// compaction manifest (HEA-1857).
    ///
    /// Serializes against other compactions via the compaction lock; `flush_lock`
    /// (which writers contend on) is held only for the brief commit phase, never
    /// across the merge I/O (HEA-1931). Like [`Self::compact_ssts`], async callers
    /// should wrap it in `spawn_blocking`.
    ///
    /// Each pass that merges files, or fails, is recorded in the
    /// `hearth_storage_compaction*` metrics (#648).
    pub fn compact_partial(&self) -> Result<usize, StorageError> {
        let started = std::time::Instant::now();
        let result = self.compact_partial_unrecorded();
        crate::metrics::metrics().record_compaction(
            crate::metrics::CompactionKindLabel::Partial,
            result.as_ref().map(|merged| *merged).map_err(|_| ()),
            started.elapsed(),
        );
        result
    }

    /// The body of [`Self::compact_partial`], without the metrics.
    fn compact_partial_unrecorded(&self) -> Result<usize, StorageError> {
        // As in `compact_ssts`: release what earlier writes left retired.
        self.sst_readers.reclaim();

        let merge_min = self.compaction.merge_min.max(2);

        // Serialize against other compactions for the whole operation. `flush_lock`
        // is deliberately NOT taken here — the O(tier-data) merge I/O below runs
        // off it so writers are never stalled for the merge's duration, only for
        // the brief commit phase at the end (HEA-1931).
        let Ok(_compaction_guard) = self.compaction_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "compaction mutex poisoned",
            )));
        };

        // Snapshot + select the run. The `Arc` pins the input readers' mmaps
        // alive for the whole merge even if a concurrent flush swaps the list.
        // Concurrent flushes only add *newer* SSTs (prepended at the newest end),
        // never touch our run members nor add anything older, so `target_num`,
        // `other_nums`, and `drop_tombstones` (the run still being the oldest)
        // stay valid through the merge; `compaction_lock` keeps any other
        // compaction out.
        let sst_readers = self.sst_readers.load_full();
        let Some((start, end)) = select_partial_run(&sst_readers, merge_min) else {
            return Ok(0);
        };

        // `sst_readers` is newest-first; index `start` is the newest run member
        // (highest number) and `end` the oldest.
        //
        // B7: the merged output takes the run's OLDEST number, not its newest
        // (audit 2026-08-28 §3 B7, §4.11#2, §4.12#2, §4.21#1).
        //
        // It used to reuse the newest number, which meant the commit renamed the
        // merged file over the run's tombstone-bearing member and only then
        // unlinked the older, value-bearing members. A crash in that window left
        // the merged output (tombstones dropped) live above an untouched
        // value-bearing SST, so every key deleted in the run came back.
        //
        // Writing to the oldest slot is recency-correct because the run is
        // contiguous (`start..=end`): everything merged in is older than any SST
        // above the run and newer than any SST below it, so no non-member can
        // fall between them. It is also crash-safe in every window — the
        // tombstone-bearing newest member stays on disk until the values it
        // shadows are gone, and the merged output is durable before anything is
        // unlinked, so a failure cannot lose live data either.
        let run = &sst_readers[start..=end];
        let target_num = run[run.len() - 1].sst_number();
        let other_nums: Vec<u64> = run[..run.len() - 1]
            .iter()
            .map(|r| r.sst_number())
            .collect();
        let input_count = run.len();

        // Merge inputs oldest-to-newest (newest value wins, matching read order).
        let inputs_oldest_first: Vec<&SstReader> = run.iter().rev().map(Arc::as_ref).collect();

        // Tombstones may only be discarded when the oldest SST is part of the run;
        // otherwise an older, un-merged SST could resurrect a deleted key.
        let drop_tombstones = end == sst_readers.len() - 1;

        // DEK + encryption header (same pattern as `compact_ssts`).
        let system_kek = self
            .key_registry
            .get_kek_for_realm(&self.system_realm)
            .ok_or_else(|| StorageError::Crypto {
                reason: "system KEK not found".to_string(),
            })?;
        let system_kek_id = self.key_registry.kek_id_for_realm(&self.system_realm);
        let dek = encryption::generate_dek()?;
        let enc_header = encryption::wrap_dek(&dek, &system_kek, system_kek_id)?;

        let tmp_path = self
            .data_dir
            .join(format!("{target_num:06}.sst.partial.tmp"));
        let final_path = self.data_dir.join(format!("{target_num:06}.sst"));

        sst::compact_with_fs_opts(
            &inputs_oldest_first,
            &tmp_path,
            &*self.fs,
            target_num,
            &dek,
            &enc_header,
            drop_tombstones,
        )?;

        // Drop the snapshot before the commit phase (reload re-reads from
        // disk). Everything needed for the splice is already captured.
        drop(sst_readers);

        // --- Commit phase: hold `flush_lock` only for these metadata ops, so a
        // writer contends with compaction for the rename+fsync+reload, never for
        // the merge I/O above (HEA-1931). ---
        let Ok(commit_guard) = self.flush_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "flush mutex poisoned",
            )));
        };

        // Atomically install the merged output at the run's OLDEST number, then
        // fsync the directory so the rename is durable (HEA-1855).
        //
        // At this point every original run member is still on disk, and all of
        // them are newer than the merged output, so they shadow it. A crash here
        // therefore reads exactly as it did before the compaction started: the
        // run's tombstones are intact and no deleted key is visible. The merged
        // output is redundant until the unlinks below remove what shadows it,
        // which is what makes those unlinks safe to attempt.
        self.fs.rename(&tmp_path, &final_path)?;
        self.fs.sync_dir(&self.data_dir)?;

        // Delete the remaining run members — every member except the oldest,
        // whose number the merged output now occupies. A failure here is FATAL
        // to the commit: aborting leaves the merged output shadowed by the
        // surviving originals, which is a correct (if redundant) state that a
        // retry converges from. A `NotFound` means a prior aborted attempt
        // already removed the member; treat it as success.
        //
        // Unlink OLDEST-first (`other_nums` is newest-first, so iterate
        // reversed): a value-bearing member is always removed before the newer
        // tombstone that shadows it, so any partial prefix — mid-loop error or
        // crash — can only leave more tombstones than values on disk, never a
        // resurrectable orphan (HEA-1986). The run's newest member, which
        // carries the newest tombstones, is unlinked last of all.
        for old_num in other_nums.iter().rev() {
            let old_path = self.data_dir.join(format!("{old_num:06}.sst"));
            match self.fs.remove_file(&old_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(StorageError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "partial compaction: failed to unlink merged-in SST {}: {e}; \
                             aborting commit to avoid resurrecting a deleted key (HEA-1982)",
                            old_path.display()
                        ),
                    )));
                }
            }
        }
        // Make the unlinks durable before the merged output becomes the sole
        // authority for the run's key band (HEA-1855 / HEA-1857).
        self.fs.sync_dir(&self.data_dir)?;

        // Rematerialise the reader list from disk (newest-first). The merged file
        // now sits at `target_num`, the run's oldest slot — correct, because the
        // run was contiguous, so nothing outside it falls between the run's
        // oldest and newest members. The file at `target_num` changed, so no
        // reader of the run is kept: the output is opened.
        let unchanged: Vec<Arc<SstReader>> = self
            .sst_readers
            .load_full()
            .iter()
            .filter(|r| r.sst_number() != target_num && !other_nums.contains(&r.sst_number()))
            .cloned()
            .collect();
        let rebuilt = self.reload_sst_readers(&unchanged)?;
        drop(unchanged);
        record_sst_readers(&rebuilt);
        // Attribute the merged output's record count to write amplification. The
        // output took `target_num`, so it is the reader now sitting at that
        // number (see the recency-ordering contract above).
        if let Some(merged) = rebuilt.iter().find(|r| r.sst_number() == target_num) {
            self.compaction_records_written.fetch_add(
                u64::from(merged.entry_count()),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        self.sst_readers.store(Arc::new(rebuilt));
        drop(commit_guard);
        #[cfg(test)]
        run_after_compaction_publish_hook();
        // Release the replaced list, which maps the unlinked run members, as
        // `compact_ssts` does.
        self.sst_readers.reclaim();
        // The merge's buffers and the replaced readers' indexes are freed now.
        super::heap::release_free_heap();

        Ok(input_count)
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only hook a compaction runs on its own thread after publishing its
    /// rebuilt reader list and releasing `flush_lock`, and before releasing
    /// the list it replaced. A test sets it to let a reader it pinned across
    /// the publish go at exactly that point.
    static AFTER_COMPACTION_PUBLISH: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs the [`AFTER_COMPACTION_PUBLISH`] hook, if this thread set one.
#[cfg(test)]
fn run_after_compaction_publish_hook() {
    AFTER_COMPACTION_PUBLISH.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

/// Selects a contiguous run of same-size-tier SSTs to merge, or `None` if no tier
/// has accumulated `merge_min` files yet (HEA-1885).
///
/// `readers` is newest-first (index 0 = newest, highest number). The rule is
/// in [`select_tier_run`], which reads only the entry counts.
fn select_partial_run(readers: &[Arc<SstReader>], merge_min: usize) -> Option<(usize, usize)> {
    let counts: Vec<u32> = readers.iter().map(|r| r.entry_count()).collect();
    select_tier_run(&counts, merge_min)
}

/// The tier rule of [`select_partial_run`], over entry counts (a proxy for
/// on-disk size), newest first.
///
/// A "tier" is a contiguous span whose *counted* members are within
/// `SIZE_TIER_RATIO` of each other. An SST more than `SIZE_TIER_RATIO` times
/// smaller than the tier's smallest counted member joins the span but does
/// not count toward `merge_min`. Such small SSTs come from the early flush
/// and the rotation flush of each WAL segment (#836, #862): they sat between the
/// full-memtable flushes and broke every run before it reached `merge_min`.
/// A span never takes in a larger SST of another tier, so a merged SST is not
/// merged again with fresh flushes.
///
/// The first (newest) span with `merge_min` counted members is returned as an
/// inclusive `(start, end)` index range. A *contiguous* span guarantees the
/// merged output's number band contains no surviving SST, which the splice in
/// [`EmbeddedStorageEngine::compact_partial`] relies on for recovery-consistent
/// ordering.
fn select_tier_run(counts: &[u32], merge_min: usize) -> Option<(usize, usize)> {
    /// Size spread (max/min entry count) tolerated within one tier. A merged SST
    /// (~`merge_min`× the entries of a flush) sits in the next tier up, so it is
    /// never re-merged with fresh flushes — this is what keeps write
    /// amplification `O(log N)` instead of quadratic.
    const SIZE_TIER_RATIO: f64 = 2.0;

    let size = |k: usize| f64::from(counts[k].max(1));
    let n = counts.len();
    // A failed span restarts at the next SST, not after the span: a span that
    // starts at a small SST stops at the first larger one, and the small SSTs
    // a span took in can form a tier of their own. `n` is bounded by the count
    // trigger, so the quadratic scan is cheap.
    for i in 0..n {
        let (mut lo, mut hi, mut counted) = (size(i), size(i), 1usize);
        let mut j = i;
        while j + 1 < n {
            let next = size(j + 1);
            if next * SIZE_TIER_RATIO < lo {
                // Much smaller than the tier: in the span, not counted.
            } else if hi.max(next) / lo.min(next) <= SIZE_TIER_RATIO {
                lo = lo.min(next);
                hi = hi.max(next);
                counted += 1;
            } else {
                break;
            }
            j += 1;
        }
        if counted >= merge_min {
            return Some((i, j));
        }
    }
    None
}

impl StorageEngine for EmbeddedStorageEngine {
    fn is_write_fenced(&self) -> bool {
        self.wal.is_fenced()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let metrics = crate::metrics::metrics();

        // 1. Hot tier (lock-free, O(1))
        // HotTier::get returns Arc<[u8]> to avoid a heap clone inside the hot tier.
        // We convert to Vec<u8> here at the StorageEngine trait boundary.
        //
        // The ONLY instrumentation on the hot-tier-hit path is a single
        // lock-free atomic counter increment (HEA-1869). The hit is
        // intentionally *not* timed: an `Instant::now()` here would be a clock
        // read on the zero-syscall hot path and regress `bench-gate`. Hot-hit
        // latency is covered by the `storage_hot_tier` bench gate instead.
        if let Some(arc_val) = self.hot_tier.get(realm_id, key) {
            metrics.inc_get_hot_hit();
            return Ok(Some(arc_val.to_vec()));
        }

        // Fall-through path — off the hot path. Time it and attribute the
        // latency and SST-probe count to the tier that resolves the read.
        let started = std::time::Instant::now();

        // Open the fill window BEFORE the authoritative read. A delete or
        // update landing after this point bumps the invalidation epoch, and
        // the promote below discards the then-stale fill — otherwise the
        // pre-write value would be served for the life of the process
        // (audit 2026-08-28 §4.21#3).
        let fill = self.hot_tier.begin_fill(realm_id, key);

        // 2. Active memtable — O(log n) BTreeMap lookup.
        // `get_entry` distinguishes a tombstone from an absent key so we can
        // stop searching deeper layers on a delete. This MUST NOT fall back to
        // an `iter_realm` linear scan: at 500k entries in a single realm that
        // turned every point lookup (e.g. a user-detail page) into an O(N)
        // clone-and-scan — seconds per `get` (HEA-1614).
        match self.active_memtable.get_entry(realm_id, key) {
            Some(MemtableValue::Data(data)) => {
                // Promote to hot tier on memtable hit
                #[cfg(feature = "test-hooks")]
                self.run_pre_promote_hook();
                self.hot_tier.promote(fill, realm_id, key, &data);
                metrics.record_get_fallthrough("memtable_hit", started.elapsed(), 0);
                return Ok(Some(data));
            }
            Some(MemtableValue::Tombstone) => {
                // Key was deleted — stop searching deeper layers
                metrics.record_get_fallthrough("miss", started.elapsed(), 0);
                return Ok(None);
            }
            None => {}
        }

        // 3. SST files newest-to-oldest (binary search). An owned snapshot, not
        // a pinned `load()`: the probes below read mmapped blocks and can fault
        // to disk, and an epoch pin held across that would stall reclamation
        // for every `EpochCell` in the process.
        let sst_readers = self.sst_readers.load_full();
        let mut ssts_probed: u64 = 0;
        for reader in sst_readers.iter() {
            ssts_probed += 1;
            if let Some(value) = reader.get(realm_id, key)? {
                match value {
                    MemtableValue::Data(data) => {
                        // Cold hit — promote to hot tier
                        #[cfg(feature = "test-hooks")]
                        self.run_pre_promote_hook();
                        self.hot_tier.promote(fill, realm_id, key, &data);
                        metrics.record_get_fallthrough("sst_hit", started.elapsed(), ssts_probed);
                        return Ok(Some(data));
                    }
                    MemtableValue::Tombstone => {
                        // Tombstone in SST — stop searching older SSTs
                        metrics.record_get_fallthrough("miss", started.elapsed(), ssts_probed);
                        return Ok(None);
                    }
                }
            }
        }

        metrics.record_get_fallthrough("miss", started.elapsed(), ssts_probed);
        Ok(None)
    }

    /// A counted prefix reads its kept count in O(1) (#644); any other
    /// prefix walks its keys.
    fn count_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        cap: u64,
    ) -> Result<u64, StorageError> {
        if key_count::is_counted_prefix(prefix) {
            let stored = self.get_uncached(realm_id, &key_count::counter_key(prefix))?;
            let count = key_count::decode_count(stored.as_deref())?;
            return Ok(if cap == 0 { count } else { count.min(cap) });
        }
        super::paging::count_prefix(self, realm_id, prefix, cap)
    }

    fn get_uncached(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        // The layers `get` reads, newest first, with nothing promoted into the
        // hot tier and no SST block cached (#445). A hot-tier hit is still
        // the current value: writes invalidate the tier before they return.
        if let Some(value) = self.hot_tier.get(realm_id, key) {
            return Ok(Some(value.to_vec()));
        }
        match self.active_memtable.get_entry(realm_id, key) {
            Some(MemtableValue::Data(data)) => return Ok(Some(data)),
            Some(MemtableValue::Tombstone) => return Ok(None),
            None => {}
        }
        let sst_readers = self.sst_readers.load_full();
        for reader in sst_readers.iter() {
            match reader.get_uncached(realm_id, key)? {
                Some(MemtableValue::Data(data)) => return Ok(Some(data)),
                Some(MemtableValue::Tombstone) => return Ok(None),
                None => {}
            }
        }
        Ok(None)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        // Only the engine writes a key-count key (#644).
        if key_count::is_counter_key(key) {
            return Ok(());
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["put"])
            .start_timer();

        let entry = WalEntry {
            timestamp: crate::core::Timestamp::now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Put,
            key: key.to_vec(),
            value: value.to_vec(),
        };

        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

        // 1. Memtable insert + hot-tier invalidate, inside the WAL critical
        //    section that assigns the record its position and before the
        //    durability wait (module docs: "Apply before acknowledge, in WAL
        //    order"). 2. WAL write + fsync: the write is acknowledged only when
        //    this returns `Ok`.
        self.wal.append_applying(
            &entry,
            || {
                if key_count::counted_prefix_of(key).is_some() {
                    self.apply_to_memtable(realm_id, &[(key.to_vec(), value.to_vec())], &[])?;
                } else {
                    self.active_memtable.put(realm_id, key, value)?;
                }
                self.hot_tier.invalidate(realm_id, key);
                Ok(())
            },
            || self.trigger_flush(),
        )?;

        #[cfg(feature = "test-hooks")]
        self.run_post_ack_hook();

        // 4. Check flush threshold
        self.flush_after_write()?;

        Ok(())
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        // Only the engine writes a key-count key (#644).
        if key_count::is_counter_key(key) {
            return Ok(());
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["delete"])
            .start_timer();

        let entry = WalEntry {
            timestamp: crate::core::Timestamp::now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Delete,
            key: key.to_vec(),
            value: vec![],
        };

        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

        // Memtable tombstone + hot-tier invalidate in WAL order, before the
        // durability wait — same rule as `put`. A tombstone that is durable
        // but absent from the memtable, or that replays in a different order
        // than it applied, is a deletion that comes back.
        self.wal.append_applying(
            &entry,
            || {
                if key_count::counted_prefix_of(key).is_some() {
                    self.apply_to_memtable(realm_id, &[], &[key.to_vec()])?;
                } else {
                    self.active_memtable.delete(realm_id, key)?;
                }
                self.hot_tier.invalidate(realm_id, key);
                Ok(())
            },
            || self.trigger_flush(),
        )?;

        #[cfg(feature = "test-hooks")]
        self.run_post_ack_hook();

        // 4. Check flush threshold
        self.flush_after_write()?;

        Ok(())
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        // Trivial case: the caller supplied no work. Treat as a no-op so
        // higher layers don't need to guard against empty batches.
        if entries.is_empty() {
            return Ok(());
        }
        // Only the engine writes a key-count key (#644).
        if let Some((entries, _)) = key_count::without_counter_keys(entries, &[]) {
            return self.put_batch(realm_id, &entries);
        }

        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["put_batch"])
            .start_timer();

        // 1. Build and append a single WAL record containing all entries.
        //    The existing `[len][payload][crc32]` framing + `read_all()`'s
        //    "stop on bad CRC/truncation" recovery policy together give us
        //    all-or-nothing durability for free.
        let sub_entries: Vec<BatchEntry> = entries
            .iter()
            .map(|(k, v)| BatchEntry {
                operation: WalOperation::Put,
                key: k.clone(),
                value: v.clone(),
            })
            .collect();
        let payload = crate::storage::wal::encode_batch_payload(&sub_entries)?;
        let wal_entry = WalEntry {
            timestamp: crate::core::Timestamp::now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: payload,
        };
        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

        // 2. Apply all sub-entries to the in-memory state in WAL order and
        //    *before* the durability wait (module docs), under one memtable
        //    write-lock hold, then invalidate any cached reads. 3. WAL write +
        //    fsync — the batch is acknowledged here.
        self.wal.append_applying(
            &wal_entry,
            || {
                self.apply_to_memtable(realm_id, entries, &[])?;
                for (key, _value) in entries {
                    self.hot_tier.invalidate(realm_id, key);
                }
                Ok(())
            },
            || self.trigger_flush(),
        )?;

        #[cfg(feature = "test-hooks")]
        self.run_post_ack_hook();

        // 4. Single flush check at the tail — the batch may have pushed us
        //    over the threshold, but we don't need to check per-entry.
        self.flush_after_write()?;

        Ok(())
    }

    // ── Split-commit API (HEA-1948) ──────────────────────────────────────────

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        if entries.is_empty() {
            return Ok(StorageDurabilityHandle(
                StorageDurabilityHandleKind::Immediate,
            ));
        }
        // Only the engine writes a key-count key (#644).
        if let Some((entries, _)) = key_count::without_counter_keys(entries, &[]) {
            return self.enqueue_batch(realm_id, &entries);
        }

        let sub_entries: Vec<BatchEntry> = entries
            .iter()
            .map(|(k, v)| BatchEntry {
                operation: WalOperation::Put,
                key: k.clone(),
                value: v.clone(),
            })
            .collect();
        let payload = crate::storage::wal::encode_batch_payload(&sub_entries)?;
        let wal_entry = WalEntry {
            timestamp: crate::core::Timestamp::now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: payload,
        };

        // Apply to the memtable inside the enqueue's critical section, in both
        // sync modes, rather than after the fsync in `await_batch_durable`
        // (audit 2026-08-28 §3 B4, §4.11#1) — and not merely after the
        // enqueue either (audit GA 2026-09-28 M2).
        //
        // After the fsync was the widest instance of the defect: the entry
        // became durable when the group-commit leader fsync'd it, and only
        // became visible to a memtable flush once *this* thread was scheduled
        // again. A rotation in that gap flushed a memtable without the entry
        // and then truncated the segment holding it. Applying right after the
        // enqueue only narrowed that gap: a looping leader could still drain,
        // commit and rotate past the record first. Inside the critical section
        // no leader can drain the record before it is applied, and memtable
        // order equals WAL order by construction.
        let wal_handle = self.wal.enqueue_entry(
            &wal_entry,
            || {
                self.apply_to_memtable(realm_id, entries, &[])?;
                for (key, _) in entries {
                    self.hot_tier.invalidate(realm_id, key);
                }
                Ok(())
            },
            || self.trigger_flush(),
        )?;

        #[cfg(feature = "test-hooks")]
        Self::run_hook(&self.post_enqueue_hook);

        match wal_handle {
            WalDurabilityHandle::Immediate => {
                // SyncMode::None path: the record is already written.
                self.flush_after_write()?;
                Ok(StorageDurabilityHandle(
                    StorageDurabilityHandleKind::Immediate,
                ))
            }
            WalDurabilityHandle::Pending { am_leader, ticket } => {
                // EveryWrite path: the WAL entry is queued but not yet fsync'd.
                // `await_batch_durable` waits for the fsync; the memtable is
                // already up to date, so it has no apply left to do.
                Ok(StorageDurabilityHandle(
                    StorageDurabilityHandleKind::Pending(PendingBatchHandle { am_leader, ticket }),
                ))
            }
        }
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        let pending = match handle.0 {
            StorageDurabilityHandleKind::Immediate => return Ok(()),
            StorageDurabilityHandleKind::Pending(p) => p,
        };

        // Run the group-commit leader loop (or wait as a follower) until the
        // WAL entry is covered by a sync_all.
        let wal_result = self.wal.await_entry_durable(
            WalDurabilityHandle::Pending {
                am_leader: pending.am_leader,
                ticket: pending.ticket,
            },
            || self.trigger_flush(),
        );

        // The memtable was updated in `enqueue_batch`, before this wait: a
        // durable record must never be missing from the memtable, or a
        // concurrent rotation flushes without it and then truncates the segment
        // that holds it (audit 2026-08-28 §3 B4). Nothing to apply here; only
        // the threshold check remains, and it runs after durability so a flush
        // is never driven by an unacknowledged write.
        if wal_result.is_ok() {
            self.flush_after_write()?;
        }

        wal_result
    }

    // ── End split-commit API ──────────────────────────────────────────────────

    /// Atomic single-node check-and-write.
    ///
    /// The trait default performs a non-atomic `get` then `put`, which leaves a
    /// TOCTOU window: two concurrent tasks can both observe the key as absent
    /// and both proceed to write. This override serializes the check-and-write
    /// under [`put_if_absent_lock`](Self::put_if_absent_lock) so exactly one
    /// concurrent writer wins for a given key (HEA-1767).
    ///
    /// The lock covers the existence check and the enqueue, which applies the
    /// write to the memtable, so a racing caller's check sees it and loses.
    /// The fsync wait happens after the lock is released: holding it across
    /// the fsync made every refresh, replay marker and nonce in the process
    /// wait for the one before it to reach the disk (2026-10-08 AWS run:
    /// refresh capped at ~180/s with the CPU at ~30%). The caller still
    /// returns only once its write is durable. A racing caller can lose to a
    /// claim that is not yet durable; if that fsync fails the WAL fences, so
    /// the error fails closed.
    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        let Some(handle) = self.enqueue_batch_if_absent(realm_id, key, value, &[])? else {
            return Ok(false);
        };
        self.await_batch_durable(handle)?;
        Ok(true)
    }

    /// The guard check and the enqueue of the guard with `entries`, as one
    /// WAL record, under [`put_if_absent_lock`](Self::put_if_absent_lock), as
    /// [`Self::put_if_absent`] does (#890). The enqueue applies the record to
    /// the memtable, so a racing caller's check sees the guard and loses. The
    /// caller waits for the sync after the lock is released.
    fn enqueue_batch_if_absent(
        &self,
        realm_id: &RealmId,
        guard_key: &[u8],
        guard_value: &[u8],
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        let Ok(_guard) = self.put_if_absent_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "put_if_absent mutex poisoned",
            )));
        };
        if self.get(realm_id, guard_key)?.is_some() {
            return Ok(None);
        }
        let mut batch = Vec::with_capacity(entries.len() + 1);
        batch.push((guard_key.to_vec(), guard_value.to_vec()));
        batch.extend_from_slice(entries);
        self.enqueue_batch(realm_id, &batch).map(Some)
    }

    /// Atomic single-node increment: the read and the write happen under
    /// [`counter_lock`](Self::counter_lock), so concurrent callers never both
    /// write the same successor (see the trait documentation).
    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        let Ok(_guard) = self.counter_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "increment_u64 mutex poisoned",
            )));
        };
        let next =
            super::decode_u64_counter(self.get(realm_id, key)?.as_deref())?.saturating_add(1);
        self.put(realm_id, key, &next.to_le_bytes())?;
        Ok(next)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        // Trivial case: nothing to do.
        if puts.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        // Only the engine writes a key-count key (#644).
        if let Some((puts, deletes)) = key_count::without_counter_keys(puts, deletes) {
            return self.write_batch(realm_id, &puts, &deletes);
        }

        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["write_batch"])
            .start_timer();

        // 1. Build a single WAL batch record containing both puts and deletes.
        //    The existing `[len][payload][crc32]` framing + "stop on bad CRC"
        //    recovery policy gives all-or-nothing durability for the whole set.
        let mut sub_entries: Vec<BatchEntry> = Vec::with_capacity(puts.len() + deletes.len());
        for (k, v) in puts {
            sub_entries.push(BatchEntry {
                operation: WalOperation::Put,
                key: k.clone(),
                value: v.clone(),
            });
        }
        for k in deletes {
            sub_entries.push(BatchEntry {
                operation: WalOperation::Delete,
                key: k.clone(),
                value: Vec::new(),
            });
        }

        let payload = crate::storage::wal::encode_batch_payload(&sub_entries)?;
        let wal_entry = WalEntry {
            timestamp: crate::core::Timestamp::now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: payload,
        };
        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

        // 2. Apply puts, then deletes (tombstones), to in-memory state in WAL
        //    order and before the durability wait (module docs). 3. WAL write +
        //    fsync — the batch is acknowledged here.
        self.wal.append_applying(
            &wal_entry,
            || {
                // One memtable call for the whole batch, so a flush, and
                // with it a storage snapshot, never holds half of it (#643).
                self.apply_to_memtable(realm_id, puts, deletes)?;
                for (key, _value) in puts {
                    self.hot_tier.invalidate(realm_id, key);
                }
                for key in deletes {
                    self.hot_tier.invalidate(realm_id, key);
                }
                Ok(())
            },
            || self.trigger_flush(),
        )?;

        #[cfg(feature = "test-hooks")]
        self.run_post_ack_hook();

        // 5. Single flush check at the tail.
        self.flush_after_write()?;

        Ok(())
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        // `[start, end)` is only meaningful when `start <= end`. A reversed
        // window reaching an SST body panics and aborts the process
        // (audit §4.9#7), so refuse it at the boundary.
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["scan"])
            .start_timer();

        // The memtable FIRST, the SST list second. A flush registers its SST
        // before it clears the map it parked, so a key leaving the memtable is
        // in this snapshot or in any SST list loaded after it — never in
        // neither. Loaded the other way round, a flush that completed while
        // this scan read the SSTs left its keys in neither the stale SST list
        // nor the emptied memtable, and the scan dropped them. Sessions are
        // listed with a scan, so `revoke_all_user_sessions` skipped live ones
        // (`a_scan_never_misses_a_key_a_concurrent_flush_moves`).
        //
        // Only the window is read: copying the realm's every unflushed row
        // made a narrow scan as slow as all recent writes together
        // (`a_narrow_scan_does_not_slow_down_as_the_memtable_grows`).
        let memtable_entries = self.active_memtable.iter_realm_range(realm_id, start, end);

        // Merge results from memtable and all SST files.
        // Use a BTreeMap to deduplicate — memtable entries (newest) win.
        let mut merged: std::collections::BTreeMap<Vec<u8>, MemtableValue> =
            std::collections::BTreeMap::new();

        // SST files oldest-to-newest (reverse of storage order) so newer overwrites older
        let sst_readers = self.sst_readers.load_full();
        for reader in sst_readers.iter().rev() {
            let entries = reader.range_scan(realm_id, start, end)?;
            for (key, value) in entries {
                merged.insert(key, value);
            }
        }

        // Memtable entries (newest) overwrite SST entries. A key re-written
        // and flushed after the snapshot above keeps its snapshot value: the
        // value it had when this scan read the memtable.
        for (key, value) in memtable_entries {
            merged.insert(key, value);
        }

        // Filter out tombstones and build result
        let result = merged
            .into_iter()
            .filter_map(|(key, value)| match value {
                MemtableValue::Data(data) => Some(ScanEntry { key, value: data }),
                MemtableValue::Tombstone => None,
            })
            .collect();

        Ok(result)
    }

    /// Key-only scan — same merge as [`scan`] but stores only a `bool` (alive
    /// flag) instead of value bytes, then returns surviving keys.
    ///
    /// Avoids allocating value bytes entirely, which is the dominant memory cost
    /// for prefix scans on large realms (e.g. 500k users × 500 B/entry ≈ 250 MB
    /// saved per count query). Used by `count_prefix` and the first phase of
    /// `scan_prefix_paged`.
    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::storage::StorageError> {
        // Same reversed-window guard as `scan` (audit §4.9#7).
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["scan_keys"])
            .start_timer();

        // The memtable before the SST list, for the reason given in `scan`:
        // read after it, a concurrent flush can hide keys from this scan
        // (`a_key_scan_never_misses_a_key_a_concurrent_flush_moves`).
        let memtable_keys = self
            .active_memtable
            .iter_realm_range_keys(realm_id, start, end);

        // BTreeMap<key, is_alive>: true = Data, false = Tombstone.
        // Memtable entries (newest) overwrite SST entries as we insert in
        // oldest-to-newest order.
        let mut merged: std::collections::BTreeMap<Vec<u8>, bool> =
            std::collections::BTreeMap::new();

        let sst_readers = self.sst_readers.load_full();
        for reader in sst_readers.iter().rev() {
            for (key, alive) in reader.range_scan_keys(realm_id, start, end)? {
                merged.insert(key, alive);
            }
        }

        for (key, alive) in memtable_keys {
            merged.insert(key, alive);
        }

        Ok(merged
            .into_iter()
            .filter(|(_, alive)| *alive)
            .map(|(k, _)| k)
            .collect())
    }

    /// Streaming key walk: merges the memtable maps and the SSTs one key at a
    /// time, newest source first, so a walk over a million keys collects none
    /// of them. `count_prefix` and `scan_prefix_paged` run on it (#447).
    ///
    /// The memtable is loaded before the SST list, for the reason given in
    /// `scan`: a flush registers its SST before it drops the map it parked, so
    /// every key is in the maps held here or in the SSTs loaded after them.
    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<(), StorageError> {
        // Same reversed-window guard as `scan` (audit §4.9#7).
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["visit_keys"])
            .start_timer();

        let maps = self.active_memtable.maps();
        let sst_readers = self.sst_readers.load_full();

        // Newest first: the active map, the map being flushed, then the SSTs
        // (stored newest first).
        let mut cursors: Vec<Box<dyn KeyCursor + '_>> = Vec::with_capacity(2 + sst_readers.len());
        cursors.push(Box::new(MemtableKeyCursor::new(
            &maps.active,
            realm_id,
            start,
            end,
        )));
        if let Some(parked) = maps.parked.as_deref() {
            cursors.push(Box::new(MemtableKeyCursor::new(
                parked, realm_id, start, end,
            )));
        }
        for reader in sst_readers.iter() {
            cursors.push(Box::new(reader.key_cursor(realm_id, start, end)?));
        }
        key_merge::visit_merged(&mut cursors, visit)
    }

    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut crate::storage::EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        // Same reversed-window guard as `scan` (audit §4.9#7).
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["visit_entries"])
            .start_timer();

        let maps = self.active_memtable.maps();
        let sst_readers = self.sst_readers.load_full();

        // Newest first, as in `visit_keys`. The SST cursors bypass the block
        // cache: this walk reads each block once (#445).
        let mut cursors: Vec<Box<dyn KeyCursor + '_>> = Vec::with_capacity(2 + sst_readers.len());
        cursors.push(Box::new(MemtableKeyCursor::new(
            &maps.active,
            realm_id,
            start,
            end,
        )));
        if let Some(parked) = maps.parked.as_deref() {
            cursors.push(Box::new(MemtableKeyCursor::new(
                parked, realm_id, start, end,
            )));
        }
        for reader in sst_readers.iter() {
            cursors.push(Box::new(reader.uncached_cursor(realm_id, start, end)?));
        }
        key_merge::visit_merged_entries(&mut cursors, visit)
    }

    /// Enumerates all distinct realm IDs present in the engine.
    ///
    /// Collects realm IDs from both the memtable (active + any map being flushed
    /// to SST) and every live SST file, then returns the union.  Tombstone-only
    /// realms are included — [`StorageEngine::scan`] on an all-tombstone realm
    /// returns empty, making the Phase 1 delete a no-op for that realm.
    ///
    /// The memtable is walked entry by entry; it is bounded by the flush
    /// threshold and the WAL. Each SST is walked realm by realm: about one
    /// data block per realm, not every record (#888). Every start with
    /// `HEARTH_KEK` set calls this (the stored-key check of #649), so its
    /// cost must not grow with the number of records.
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        let mut realms = std::collections::BTreeSet::new();

        // Enumerate from the memtable (active map + map currently being flushed).
        for realm_id in self.active_memtable.list_realm_ids() {
            realms.insert(realm_id);
        }

        // Enumerate from every live SST file.
        let sst_readers = self.sst_readers.load_full();
        for reader in sst_readers.iter() {
            realms.extend(reader.realm_ids()?);
        }

        Ok(realms.into_iter().collect())
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        // Written aside and renamed into place, so a crash leaves the whole
        // marker or none: a start-up finishes the restore of the snapshot it
        // names (#982).
        let tmp_path = self.data_dir.join(SNAPSHOT_RESTORE_MARKER_TMP);
        let mut file = self.fs.create(&tmp_path)?;
        file.write_all(snapshot_id.as_bytes())?;
        file.sync_all()?;
        drop(file);
        self.fs
            .rename(&tmp_path, &self.data_dir.join(SNAPSHOT_RESTORE_MARKER))?;
        self.fs.sync_dir(&self.data_dir)?;
        Ok(())
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        let marker_path = self.data_dir.join(SNAPSHOT_RESTORE_MARKER);
        self.fs.remove_file(&marker_path)?;
        self.fs.sync_dir(&self.data_dir)?;
        Ok(())
    }

    /// Flushes the memtable and keeps the SST list of that moment (#643).
    ///
    /// The cut is the flush swap. Writes apply to the memtable under its
    /// write lock in WAL order, and the swap takes the same lock, so the
    /// flushed SST holds every write applied before the swap and none after
    /// it. A write batch applies in one hold of that lock, so the cut never
    /// splits it. `flush_lock` stays held until the list is loaded, so no
    /// other flush and no compaction commit can change the list in between.
    ///
    /// Writes wait only for the swap itself, as for any flush. The view then
    /// waits until the WAL makes every record applied before the cut durable,
    /// so it holds no write that a commit fault could still fail.
    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, StorageError> {
        let readers = {
            let Ok(_guard) = self.flush_lock.lock() else {
                return Err(StorageError::Io(std::io::Error::other(
                    "flush mutex poisoned",
                )));
            };
            self.flush_holding_lock()?;
            self.sst_readers.load_full()
        };
        self.wal.await_applied_durable(|| self.trigger_flush())?;
        Ok(Some(Arc::new(super::snapshot::SnapshotStorage::new(
            readers,
        ))))
    }

    fn flush_memtable(&self) -> Result<(), StorageError> {
        self.trigger_flush()
    }
}

impl std::fmt::Debug for EmbeddedStorageEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedStorageEngine")
            .field("data_dir", &self.data_dir)
            .field("hot_tier", &self.hot_tier)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RealmId;
    use crate::storage::wal::SyncMode;

    fn setup_engine() -> (tempfile::TempDir, EmbeddedStorageEngine) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        (dir, engine)
    }

    // ===== Step 7 Tests =====

    #[test]
    fn engine_put_get_roundtrip() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();

        engine.put(&realm, b"key1", b"value1").expect("put");
        let val = engine.get(&realm, b"key1").expect("get");
        assert_eq!(val, Some(b"value1".to_vec()));
    }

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
        // The original value must survive — the losing writer must not overwrite.
        assert_eq!(
            engine.get(&realm, b"jti").expect("get"),
            Some(b"1".to_vec())
        );
    }

    /// The shutdown path calls `flush_memtable`, so it must actually write the
    /// buffered records out to an SST rather than being a name with no effect
    /// (audit 2026-08-28 §3 B4, §4.11#1).
    #[test]
    fn flush_memtable_writes_the_buffer_out_to_an_sst() {
        let (dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine
            .put(&realm, b"shutdown-key", b"shutdown-value")
            .expect("put");

        let ssts_before = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();

        engine.flush_memtable().expect("flush on shutdown");

        let ssts_after = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert_eq!(
            ssts_after,
            ssts_before + 1,
            "flush_memtable must write one SST"
        );
        assert_eq!(
            engine.get(&realm, b"shutdown-key").expect("get"),
            Some(b"shutdown-value".to_vec()),
            "the flushed record must still read back"
        );
    }

    /// Audit 2026-08-28 §4.11#4: an interrupted SST body write left a short
    /// file at the live `NNNNNN.sst` name, and the next startup refused to
    /// open the whole data directory. The body is now staged at a `.tmp`
    /// sibling and renamed into place, so the torn bytes never occupy a live
    /// name, and the reopen recovers everything from the WAL.
    #[test]
    fn torn_sst_body_write_does_not_brick_the_data_directory() {
        use crate::storage::fs::{Fs, FsFile, RealFs};
        use std::io;
        use std::path::{Path, PathBuf};

        /// Fails every body write to a file whose name contains `.sst` —
        /// the torn-write shape: the file exists, its body never lands.
        struct TornSstFs;
        struct FailingFile;

        impl FsFile for FailingFile {
            fn write_all(&mut self, _buf: &[u8]) -> io::Result<()> {
                Err(io::Error::other("injected torn SST body write"))
            }
            fn read_to_end(&mut self, _buf: &mut Vec<u8>) -> io::Result<usize> {
                Err(io::Error::other("injected"))
            }
            fn sync_all(&self) -> io::Result<()> {
                Ok(())
            }
            fn seek(&mut self, _pos: io::SeekFrom) -> io::Result<u64> {
                Ok(0)
            }
            fn set_len(&self, _size: u64) -> io::Result<()> {
                Ok(())
            }
        }

        impl Fs for TornSstFs {
            fn open_append(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
                RealFs.open_append(path)
            }
            fn create(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
                let inner = RealFs.create(path)?;
                let is_sst = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".sst"));
                if is_sst {
                    drop(inner);
                    Ok(Box::new(FailingFile))
                } else {
                    Ok(inner)
                }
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
                RealFs.sync_dir(dir)
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Put through a torn-write filesystem, then tear the flush.
        {
            let config = StorageConfig::test_config(dir.path().to_path_buf());
            let engine = EmbeddedStorageEngine::open_with_fs(config, Arc::new(TornSstFs))
                .expect("open with fault fs");
            engine
                .put(&realm, b"survives", b"the-torn-write")
                .expect("put");
            engine
                .flush_memtable()
                .expect_err("the torn SST body write must surface as an error");
        }

        // The crash: reopen with the real filesystem. The torn bytes must not
        // occupy a live SST name, so the directory opens and the WAL replays.
        {
            let config = StorageConfig::test_config(dir.path().to_path_buf());
            let engine = EmbeddedStorageEngine::open(config)
                .expect("a torn SST body write must not make the data directory unopenable");
            assert_eq!(
                engine.get(&realm, b"survives").expect("get"),
                Some(b"the-torn-write".to_vec()),
                "the acknowledged write must be recovered from the WAL"
            );
        }

        // The staging orphan from the interrupted write is swept at open.
        let leftover = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| {
                e.path()
                    .extension()
                    .is_some_and(|ext| ext == "tmp" || ext == "staging")
            })
            .count();
        assert_eq!(leftover, 0, "orphaned staging files must be swept at open");
    }

    /// The live entries of `[start, end)` that `storage` reads with `scan`,
    /// `scan_keys`, `visit_keys` and `visit_entries`; the test fails if the
    /// four disagree.
    fn read_all_four_ways(
        storage: &dyn StorageEngine,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let scanned: Vec<(Vec<u8>, Vec<u8>)> = storage
            .scan(realm, start, end)
            .expect("scan")
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        let keys = storage.scan_keys(realm, start, end).expect("scan_keys");
        let mut visited_keys = Vec::new();
        storage
            .visit_keys(realm, start, end, &mut |k| {
                visited_keys.push(k.to_vec());
                std::ops::ControlFlow::Continue(())
            })
            .expect("visit_keys");
        let mut visited = Vec::new();
        storage
            .visit_entries(realm, start, end, &mut |k, v| {
                visited.push((k.to_vec(), v.to_vec()));
                std::ops::ControlFlow::Continue(())
            })
            .expect("visit_entries");
        let scanned_keys: Vec<Vec<u8>> = scanned.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys, scanned_keys, "scan_keys agrees with scan");
        assert_eq!(visited_keys, scanned_keys, "visit_keys agrees with scan");
        assert_eq!(visited, scanned, "visit_entries agrees with scan");
        scanned
    }

    fn sst_file_names(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    // #643: a backup reads a snapshot while writes continue. The snapshot
    // must hold the state of the moment it was taken — in the memtable and in
    // the SSTs — and none of the writes after it.
    #[test]
    fn a_snapshot_holds_its_moment_and_no_later_write() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine.put(&realm, b"k/flushed", b"sst").expect("put");
        engine.put(&realm, b"k/gone", b"sst").expect("put");
        engine.flush_memtable().expect("flush");
        engine.put(&realm, b"k/fresh", b"memtable").expect("put");
        engine.delete(&realm, b"k/gone").expect("delete");

        let snapshot = engine
            .read_snapshot()
            .expect("snapshot")
            .expect("the embedded engine makes snapshots");

        engine
            .put(&realm, b"k/flushed", b"later")
            .expect("later put");
        engine.put(&realm, b"k/new", b"later").expect("later put");
        engine.delete(&realm, b"k/fresh").expect("later delete");
        engine.put(&realm, b"k/gone", b"back").expect("later put");

        let expected = vec![
            (b"k/flushed".to_vec(), b"sst".to_vec()),
            (b"k/fresh".to_vec(), b"memtable".to_vec()),
        ];
        assert_eq!(
            read_all_four_ways(&*snapshot, &realm, b"k/", b"k0"),
            expected
        );
        assert_eq!(
            snapshot.get(&realm, b"k/flushed").expect("get"),
            Some(b"sst".to_vec())
        );
        assert_eq!(snapshot.get(&realm, b"k/gone").expect("get"), None);
        assert_eq!(snapshot.get(&realm, b"k/new").expect("get"), None);
        assert_eq!(snapshot.list_realms().expect("realms"), vec![realm.clone()]);

        // The live engine has every later write.
        assert_eq!(
            engine.get(&realm, b"k/flushed").expect("get"),
            Some(b"later".to_vec())
        );
        assert_eq!(engine.get(&realm, b"k/fresh").expect("get"), None);
    }

    #[test]
    fn a_snapshot_refuses_every_write() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine.put(&realm, b"k", b"v").expect("put");
        let snapshot = engine.read_snapshot().expect("snapshot").expect("some");

        assert!(matches!(
            snapshot.put(&realm, b"k", b"w"),
            Err(StorageError::ReadOnlySnapshot)
        ));
        assert!(matches!(
            snapshot.delete(&realm, b"k"),
            Err(StorageError::ReadOnlySnapshot)
        ));
        assert!(matches!(
            snapshot.write_batch(&realm, &[(b"k".to_vec(), b"w".to_vec())], &[]),
            Err(StorageError::ReadOnlySnapshot)
        ));
        assert!(!snapshot.accepts_writes());
        assert_eq!(
            snapshot.get(&realm, b"k").expect("get"),
            Some(b"v".to_vec())
        );
    }

    // #643: compaction replaces and removes SST files while a backup reads
    // its snapshot. The snapshot keeps the readers, and so the data, of the
    // files it was taken from.
    #[test]
    fn a_snapshot_reads_its_data_after_compaction_removes_its_files() {
        let (dir, engine) = setup_engine();
        let realm = RealmId::generate();
        for round in 0..3u8 {
            for i in 0..20u8 {
                engine.put(&realm, &[b'k', i], &[round, i]).expect("put");
            }
            engine.flush_memtable().expect("flush");
        }
        let snapshot = engine.read_snapshot().expect("snapshot").expect("some");
        let before = read_all_four_ways(&*snapshot, &realm, b"k", b"l");
        assert_eq!(before.len(), 20);
        let files_at_snapshot = sst_file_names(dir.path());

        for i in 0..20u8 {
            engine.put(&realm, &[b'k', i], b"rewritten").expect("put");
        }
        engine.flush_memtable().expect("flush");
        let compacted = engine.compact_ssts(2).expect("compact");
        assert!(compacted >= 2, "compaction merged the SSTs ({compacted})");
        let files_now = sst_file_names(dir.path());
        assert!(
            files_at_snapshot.iter().any(|f| !files_now.contains(f)),
            "precondition: compaction removed a file of the snapshot \
             ({files_at_snapshot:?} -> {files_now:?})"
        );

        assert_eq!(read_all_four_ways(&*snapshot, &realm, b"k", b"l"), before);
        assert_eq!(
            snapshot.get(&realm, &[b'k', 7]).expect("get"),
            Some(vec![2, 7])
        );
        assert_eq!(
            engine.get(&realm, &[b'k', 7]).expect("get"),
            Some(b"rewritten".to_vec())
        );
    }

    // #643: a write batch is one write. Each batch below moves a token from
    // one key to the other (a put and a delete), so every state that a batch
    // boundary allows holds exactly one of the two keys. A snapshot taken
    // while the batches run must hold exactly one, never both and never none.
    #[test]
    fn a_snapshot_never_holds_half_a_write_batch() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (_dir, engine) = setup_engine();
        let engine = Arc::new(engine);
        let realm = RealmId::generate();
        engine.put(&realm, b"t/a", b"0").expect("seed");
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (engine, realm, stop) = (Arc::clone(&engine), realm.clone(), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut n: u64 = 0;
                while !stop.load(Ordering::SeqCst) {
                    n += 1;
                    let (to, from): (&[u8], &[u8]) = if n % 2 == 1 {
                        (b"t/b", b"t/a")
                    } else {
                        (b"t/a", b"t/b")
                    };
                    engine
                        .write_batch(
                            &realm,
                            &[(to.to_vec(), n.to_le_bytes().to_vec())],
                            &[from.to_vec()],
                        )
                        .expect("batch");
                }
                n
            })
        };
        for _ in 0..200 {
            let snapshot = engine.read_snapshot().expect("snapshot").expect("some");
            let held = read_all_four_ways(&*snapshot, &realm, b"t/", b"t0");
            assert_eq!(
                held.len(),
                1,
                "a snapshot holds exactly one token key: {held:?}"
            );
        }
        stop.store(true, Ordering::SeqCst);
        let batches = writer.join().expect("writer");
        assert!(batches > 0, "the writer ran");
    }

    /// `increment_u64` hands every concurrent caller a distinct value and
    /// never loses an increment (the control-epoch bump depends on both).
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

    /// Counter increments do not share `put_if_absent`'s lock: every control
    /// write bumps the counter with a WAL write and fsync under its lock, and
    /// holding the conditional-put lock across that serialised every
    /// `put_if_absent` caller (replay markers, nonces, OTP single-use) behind
    /// control writes. Proven from the other side: an increment completes
    /// while the conditional-put lock is held.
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

    /// A counter that is not eight bytes is reported, never restarted at 1.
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

    /// Release gate for [`WalSyncGateFs`].
    type Gate = Arc<(Mutex<bool>, std::sync::Condvar)>;
    /// Signals that [`WalSyncGateFs`] parked a `sync_data`.
    type Reached = Arc<Mutex<Option<std::sync::mpsc::SyncSender<()>>>>;

    /// Parks the first WAL `sync_data` after arming until released.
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

    /// Every refresh spends its old token through `put_if_absent`, and so do
    /// replay markers, nonces and OTP single-use claims. The engine-wide lock
    /// was held across the `put`, fsync included, so every such write in the
    /// process waited for the one before it to reach the disk (2026-10-08 AWS
    /// run, ~1.9 ms per synced write: refresh capped at ~180/s, CPU ~30%).
    /// The lock must cover the check and the enqueue only.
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
            EmbeddedStorageEngine::open_with_fs(config, Arc::clone(&fs) as Arc<dyn Fs>)
                .expect("open"),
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

    // HEA-1767: the trait-default `put_if_absent` is a non-atomic get-then-put
    // with a TOCTOU window. `EmbeddedStorageEngine` overrides it to hold a lock
    // across the check-and-write. Under N concurrent tasks racing on the same
    // key, exactly one must win.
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

    /// #890: a single-use claim and the record it unlocks are ONE WAL record,
    /// so one sync makes both durable, and a crash keeps both or neither.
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

    /// #890: when the guard is present, nothing of the batch is written.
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

    /// #890: of concurrent callers with one guard, exactly one writes, and
    /// only its entries are stored.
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
    fn engine_delete_removes_value() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();

        engine.put(&realm, b"key1", b"value1").expect("put");
        assert_eq!(
            engine.get(&realm, b"key1").expect("get"),
            Some(b"value1".to_vec())
        );

        engine.delete(&realm, b"key1").expect("delete");
        assert_eq!(engine.get(&realm, b"key1").expect("get"), None);
    }

    #[test]
    fn engine_scan_returns_range() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();

        engine.put(&realm, b"apple", b"v-apple").expect("put");
        engine.put(&realm, b"banana", b"v-banana").expect("put");
        engine.put(&realm, b"cherry", b"v-cherry").expect("put");
        engine.put(&realm, b"date", b"v-date").expect("put");

        // Scan [banana, date) → banana, cherry
        let results = engine.scan(&realm, b"banana", b"date").expect("scan");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].key, b"banana");
        assert_eq!(results[0].value, b"v-banana");
        assert_eq!(results[1].key, b"cherry");
        assert_eq!(results[1].value, b"v-cherry");
    }

    #[test]
    fn engine_realm_isolation() {
        let (_dir, engine) = setup_engine();
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();

        engine
            .put(&realm_a, b"shared_key", b"value-a")
            .expect("put a");
        engine
            .put(&realm_b, b"shared_key", b"value-b")
            .expect("put b");

        assert_eq!(
            engine.get(&realm_a, b"shared_key").expect("get a"),
            Some(b"value-a".to_vec())
        );
        assert_eq!(
            engine.get(&realm_b, b"shared_key").expect("get b"),
            Some(b"value-b".to_vec())
        );

        // Realm C sees nothing
        let realm_c = RealmId::generate();
        assert_eq!(engine.get(&realm_c, b"shared_key").expect("get c"), None);
    }

    #[test]
    fn engine_wal_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Write data, then drop the engine (simulates crash)
        {
            let config = StorageConfig::test_config(dir.path().to_path_buf());
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            engine.put(&realm, b"durable1", b"val1").expect("put");
            engine.put(&realm, b"durable2", b"val2").expect("put");
            engine.delete(&realm, b"durable2").expect("delete");
        }

        // Re-open: WAL replay should recover state
        {
            let config = StorageConfig::test_config(dir.path().to_path_buf());
            let engine = EmbeddedStorageEngine::open(config).expect("reopen");

            assert_eq!(
                engine.get(&realm, b"durable1").expect("get"),
                Some(b"val1".to_vec()),
                "value should survive WAL recovery"
            );
            assert_eq!(
                engine.get(&realm, b"durable2").expect("get"),
                None,
                "deleted value should remain deleted after recovery"
            );
        }
    }

    #[test]
    fn engine_memtable_flush_to_sst() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Use very small flush threshold to trigger flush
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 100, // Very small — flush after ~2 entries
            },
            tiered_config: TieredConfig {
                hot_tier_capacity: 100,
                eviction_batch_size: 10,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        // Write enough data to trigger flush
        for i in 0u32..20 {
            let key = format!("key-{i:04}");
            let val = format!("val-{i:04}");
            engine
                .put(&realm, key.as_bytes(), val.as_bytes())
                .expect("put");
        }

        // Verify SST files were created
        let sst_count = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert!(sst_count > 0, "flush should have created SST files");

        // All data should still be readable (from memtable + SST)
        for i in 0u32..20 {
            let key = format!("key-{i:04}");
            let expected = format!("val-{i:04}");
            let actual = engine.get(&realm, key.as_bytes()).expect("get");
            assert_eq!(
                actual,
                Some(expected.into_bytes()),
                "key {key} should be readable after flush"
            );
        }
    }

    // Regression test for the flush/write data-loss race. With a tiny flush
    // threshold every few writes triggers a flush; multiple threads write
    // concurrently while those flushes run. EVERY acknowledged write must still
    // be readable. The old flush (lock-free `iter_all()` then a later `clear()`)
    // could drop a write that landed between the snapshot and the clear; the
    // streaming `flush_streaming` (park-then-stream) makes that impossible.
    #[test]
    fn concurrent_writes_during_flush_are_not_lost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 256, // flush every ~10 writes → constant flushing
            },
            tiered_config: TieredConfig {
                hot_tier_capacity: 64,
                eviction_batch_size: 8,
                promote_sample_rate: 1,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };
        let engine = std::sync::Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

        const THREADS: u32 = 4;
        const PER_THREAD: u32 = 800;

        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let engine = std::sync::Arc::clone(&engine);
                let realm = realm.clone();
                std::thread::spawn(move || {
                    for i in 0..PER_THREAD {
                        let key = format!("t{t:02}-k{i:05}");
                        let val = format!("t{t:02}-v{i:05}");
                        engine
                            .put(&realm, key.as_bytes(), val.as_bytes())
                            .expect("put");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("writer thread panicked");
        }

        // Every acknowledged write must survive the concurrent flushing.
        let mut lost = Vec::new();
        for t in 0..THREADS {
            for i in 0..PER_THREAD {
                let key = format!("t{t:02}-k{i:05}");
                let expected = format!("t{t:02}-v{i:05}");
                match engine.get(&realm, key.as_bytes()).expect("get") {
                    Some(v) if v == expected.as_bytes() => {}
                    _ => lost.push(key),
                }
            }
        }
        assert!(
            lost.is_empty(),
            "{} acknowledged writes were lost during concurrent flushes (e.g. {:?})",
            lost.len(),
            &lost[..lost.len().min(5)]
        );
    }

    /// #445 — a flush for a full memtable checks the threshold again once it
    /// holds `flush_lock`. A writer checks `should_flush()` before it takes the
    /// lock. When another writer's flush emptied the memtable in between, the few
    /// writes since then stay in the memtable instead of going to a tiny SST.
    #[test]
    fn a_flush_for_a_full_memtable_skips_one_that_another_flush_emptied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let engine =
            EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
                .expect("open");

        // A write that reached the fresh memtable after the other flush.
        engine
            .put(&realm, b"since", b"the other flush")
            .expect("put");
        assert!(!engine.active_memtable.should_flush());

        // The writer that saw the old memtable full now gets the lock.
        engine.flush_if_full().expect("flush_if_full");

        assert_eq!(
            count_sst_files(dir.path()),
            0,
            "a memtable below the threshold was flushed"
        );
        assert_eq!(
            engine.get(&realm, b"since").expect("get").as_deref(),
            Some(&b"the other flush"[..])
        );
    }

    /// #445 — writers that saw one full memtable flush it once. The writers of a
    /// WAL group commit are acknowledged together, and each checks
    /// `should_flush()` before it takes `flush_lock`. Every writer after the first
    /// then flushed the few writes that had reached the fresh memtable, into one
    /// tiny SST each. Tiny SSTs between the full ones break every size tier, so
    /// the count-triggered partial compaction never found a run to merge and the
    /// SST count grew until the periodic full compaction.
    #[test]
    fn concurrent_writers_never_flush_a_memtable_below_the_threshold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let threshold = config.memtable_config.flush_threshold_bytes;
        let engine = std::sync::Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

        const THREADS: u32 = 8;
        const PER_THREAD: u32 = 500;
        let value = [b'v'; 100];
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let engine = std::sync::Arc::clone(&engine);
                let realm = realm.clone();
                std::thread::spawn(move || {
                    for i in 0..PER_THREAD {
                        let key = format!("t{t:02}-k{i:05}");
                        engine.put(&realm, key.as_bytes(), &value).expect("put");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("writer thread panicked");
        }

        // Every key is unique, and the memtable counts 16 bytes plus the key and
        // the value for each entry, so a memtable at the threshold holds at
        // least this many entries.
        let entry = 16 + "t00-k00000".len() + value.len();
        let min_entries = u32::try_from(threshold.div_ceil(entry)).expect("small");
        let readers = engine.sst_readers.load_full();
        assert!(
            readers.len() > 50,
            "expected many flushes, got {}",
            readers.len()
        );
        let small: Vec<u32> = readers
            .iter()
            .map(|r| r.entry_count())
            .filter(|&n| n < min_entries)
            .collect();
        assert!(
            small.is_empty(),
            "{} of {} SSTs hold fewer than {min_entries} entries: {small:?}",
            small.len(),
            readers.len()
        );
    }

    /// Runs `scan` on three threads while the main thread writes a probe key
    /// and flushes it, over and over, and counts the scans that came back
    /// without a probe key acknowledged before they started.
    ///
    /// A flush parks the memtable's map, registers the SST it wrote, and only
    /// then clears the parked slot, so a key moving out of the memtable is
    /// always in the memtable or in the SST list. A reader sees it only if it
    /// looks at the memtable *first*: one that snapshots the SST list first
    /// and reads the memtable after a whole flush has gone by finds the key in
    /// neither. Filler flushed to an SST in the scanned range makes every scan
    /// spend long enough reading SSTs for a flush to land in between.
    ///
    /// Returns `(scans, misses)`.
    fn scans_racing_flushes<S>(scan: S) -> (usize, usize)
    where
        S: Fn(&EmbeddedStorageEngine, &RealmId) -> Vec<Vec<u8>> + Copy + Send + 'static,
    {
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

        const FLUSHES: u64 = 200;
        const FILLER: u32 = 2_000;
        const NONE_YET: u64 = u64::MAX;
        fn probe(i: u64) -> Vec<u8> {
            format!("k{i:05}").into_bytes()
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            // Large enough that only the test's own `flush_memtable` calls flush.
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 64 * 1024 * 1024,
            },
            tiered_config: TieredConfig::default(),
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };
        let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
        let realm = RealmId::generate();

        for n in 0..FILLER {
            engine
                .put(&realm, format!("f{n:05}").as_bytes(), b"filler")
                .expect("put filler");
        }
        engine.flush_memtable().expect("flush filler");

        let newest = Arc::new(AtomicU64::new(NONE_YET));
        let stop = Arc::new(AtomicBool::new(false));
        let scans = Arc::new(AtomicUsize::new(0));
        let misses = Arc::new(AtomicUsize::new(0));

        let scanners: Vec<_> = (0..3)
            .map(|_| {
                let engine = Arc::clone(&engine);
                let realm = realm.clone();
                let newest = Arc::clone(&newest);
                let stop = Arc::clone(&stop);
                let scans = Arc::clone(&scans);
                let misses = Arc::clone(&misses);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        // Every probe up to `i` was acknowledged before this
                        // load, so the scan below must return all of them.
                        let i = newest.load(Ordering::Acquire);
                        if i == NONE_YET {
                            std::hint::spin_loop();
                            continue;
                        }
                        let found: HashSet<Vec<u8>> = scan(&engine, &realm).into_iter().collect();
                        scans.fetch_add(1, Ordering::Relaxed);
                        if (0..=i).any(|j| !found.contains(&probe(j))) {
                            misses.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();

        for i in 0..FLUSHES {
            engine.put(&realm, &probe(i), b"probe").expect("put probe");
            newest.store(i, Ordering::Release);
            engine.flush_memtable().expect("flush");
        }
        stop.store(true, Ordering::Relaxed);
        for s in scanners {
            s.join().expect("scanner thread");
        }

        (
            scans.load(Ordering::Relaxed),
            misses.load(Ordering::Relaxed),
        )
    }

    /// `revoke_all_user_sessions` finds the sessions it revokes with a scan
    /// (`list_sessions_by_user`). A scan that drops the keys a concurrent
    /// flush is moving skips live sessions, and their tokens keep validating
    /// after a password change or a disable.
    #[test]
    fn a_narrow_scan_does_not_slow_down_as_the_memtable_grows() {
        // A scan used to copy every unflushed row of the realm before it
        // filtered to its window, so a one-key scan cost time in proportion to
        // all recent writes. Every sign-in does such scans. The ratio between
        // two store sizes, not a fixed time, keeps this independent of the
        // machine's speed: the copying scan measured well over 10×.
        use std::time::{Duration, Instant};

        fn engine_with_rows(rows: u32) -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
            // Keep every row in the memtable: the cost under test is there.
            config.memtable_config.flush_threshold_bytes = 1 << 30;
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            let realm = RealmId::generate();
            let filler: Vec<(Vec<u8>, Vec<u8>)> = (0..rows)
                .map(|i| (format!("user:{i:08}").into_bytes(), vec![0u8; 64]))
                .collect();
            for chunk in filler.chunks(1_000) {
                engine.put_batch(&realm, chunk).expect("put_batch");
            }
            engine
                .put(&realm, b"session:target", b"v")
                .expect("put target");
            (dir, engine, realm)
        }

        fn fastest_scan(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Duration {
            (0..20)
                .map(|_| {
                    let started = Instant::now();
                    let rows = engine.scan(realm, b"session:", b"session;").expect("scan");
                    let elapsed = started.elapsed();
                    assert_eq!(rows.len(), 1, "the window holds exactly one row");
                    elapsed
                })
                .min()
                .expect("samples")
        }

        let (_small_dir, small, small_realm) = engine_with_rows(1_000);
        let (_large_dir, large, large_realm) = engine_with_rows(100_000);
        let small_scan = fastest_scan(&small, &small_realm);
        let large_scan = fastest_scan(&large, &large_realm);
        let ratio = large_scan.as_secs_f64() / small_scan.as_secs_f64().max(1e-9);
        assert!(
            ratio < 10.0,
            "a one-row scan took {large_scan:?} with 100,000 unflushed rows and \
             {small_scan:?} with 1,000 ({ratio:.1}×): the scan reads outside its window"
        );
    }

    #[test]
    fn a_scan_never_misses_a_key_a_concurrent_flush_moves() {
        let (scans, misses) = scans_racing_flushes(|engine, realm| {
            engine
                .scan(realm, b"f", b"l")
                .expect("scan")
                .into_iter()
                .map(|entry| entry.key)
                .collect()
        });
        assert!(scans > 0, "no scan ran while the flushes did");
        assert_eq!(
            misses, 0,
            "{misses} of {scans} scans missed a key a concurrent flush was moving to an SST"
        );
    }

    /// The same guarantee for the key-only scan behind `count_prefix` and
    /// `scan_prefix_paged`.
    #[test]
    fn a_key_scan_never_misses_a_key_a_concurrent_flush_moves() {
        let (scans, misses) = scans_racing_flushes(|engine, realm| {
            engine.scan_keys(realm, b"f", b"l").expect("scan_keys")
        });
        assert!(scans > 0, "no key scan ran while the flushes did");
        assert_eq!(
            misses, 0,
            "{misses} of {scans} key scans missed a key a concurrent flush was moving to an SST"
        );
    }

    // Step 6 test #3: cold read promotes to hot tier (requires composed engine)
    #[test]
    fn engine_cold_promotes_to_hot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Write data and flush to SST (making it "cold")
        {
            let config = StorageConfig {
                data_dir: dir.path().to_path_buf(),
                wal_config: WalConfig {
                    max_size: 64 * 1024 * 1024,
                    sync_mode: SyncMode::None,
                },
                memtable_config: MemtableConfig {
                    flush_threshold_bytes: 50, // Very small
                },
                tiered_config: TieredConfig {
                    hot_tier_capacity: 100,
                    eviction_batch_size: 10,
                    promote_sample_rate: 1,
                    per_realm_metrics: true,
                },
                allow_missing_keks: false,
                compaction: CompactionConfig::default(),
                dev_mode: true,
                block_cache_bytes: 4 * 1024 * 1024,
            };
            let engine = EmbeddedStorageEngine::open(config).expect("open");

            // Write enough to trigger flush
            for i in 0u32..10 {
                let key = format!("cold-{i:04}");
                engine
                    .put(&realm, key.as_bytes(), b"cold-value")
                    .expect("put");
            }
        }

        // Re-open: data is in SST (cold), hot tier is empty
        {
            let config = StorageConfig {
                data_dir: dir.path().to_path_buf(),
                wal_config: WalConfig {
                    max_size: 64 * 1024 * 1024,
                    sync_mode: SyncMode::None,
                },
                memtable_config: MemtableConfig::default(),
                tiered_config: TieredConfig {
                    hot_tier_capacity: 100,
                    eviction_batch_size: 10,
                    promote_sample_rate: 1,
                    per_realm_metrics: true,
                },
                allow_missing_keks: false,
                compaction: CompactionConfig::default(),
                dev_mode: true,
                block_cache_bytes: 4 * 1024 * 1024,
            };
            let engine = EmbeddedStorageEngine::open(config).expect("reopen");

            // Hot tier should be empty initially
            assert!(
                !engine.hot_tier.contains(&realm, b"cold-0000"),
                "hot tier should be empty on fresh open"
            );

            // Read from cold (SST) — should promote to hot tier
            let val = engine.get(&realm, b"cold-0000").expect("cold read");
            assert_eq!(val, Some(b"cold-value".to_vec()));

            // Now it should be in the hot tier
            assert!(
                engine.hot_tier.contains(&realm, b"cold-0000"),
                "cold read should promote to hot tier"
            );

            // Second read should hit hot tier (faster path)
            let val2 = engine.get(&realm, b"cold-0000").expect("hot read");
            assert_eq!(val2, Some(b"cold-value".to_vec()));
        }
    }

    // HEA-1800: a corpus-scale load profile sizes the dev hot tier *below* the
    // working set via `set_hot_tier_capacity` so lookups spill to the cold/SST
    // tier. The override must take effect (bounded hot tier) while every record
    // still reads back correctly — the tier miss is a latency event, not a
    // correctness one.
    #[test]
    fn dev_hot_tier_capacity_override_forces_misses_but_stays_correct() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        // Force flushes so records leave the memtable, and cap the hot tier well
        // below the record count so most reads must miss it.
        config.memtable_config = MemtableConfig {
            flush_threshold_bytes: 256,
        };
        config.set_hot_tier_capacity(16);
        assert_eq!(
            config.tiered_config.hot_tier_capacity, 16,
            "override must be reflected in the tiered config"
        );

        let engine = EmbeddedStorageEngine::open(config).expect("open");

        const N: u32 = 500;
        for i in 0..N {
            let key = format!("rec-{i:05}");
            let val = format!("val-{i:05}");
            engine
                .put(&realm, key.as_bytes(), val.as_bytes())
                .expect("put");
        }

        // The hot tier can never hold more than its capacity, so a corpus this
        // much larger than the cap guarantees cold/SST misses on most keys.
        assert!(
            engine.hot_tier.len() <= 16,
            "hot tier ({}) must stay within the overridden capacity",
            engine.hot_tier.len()
        );

        // Every record still reads back correctly regardless of tier residency.
        for i in 0..N {
            let key = format!("rec-{i:05}");
            let expected = format!("val-{i:05}");
            let got = engine.get(&realm, key.as_bytes()).expect("get");
            assert_eq!(
                got,
                Some(expected.into_bytes()),
                "record {i} must survive a hot-tier miss"
            );
        }
    }

    #[test]
    fn engine_scan_merges_memtable_and_sst() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 100,
            },
            tiered_config: TieredConfig::default(),
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        // Write keys that will end up in SST (flush triggered by small threshold)
        engine.put(&realm, b"aaa", b"sst-val").expect("put");
        engine.put(&realm, b"bbb", b"sst-val").expect("put");
        engine.put(&realm, b"ccc", b"sst-val").expect("put");

        // These keys should be in memtable (written after last flush or still in memtable)
        engine.put(&realm, b"ddd", b"mem-val").expect("put");
        engine.put(&realm, b"eee", b"mem-val").expect("put");

        // The 100-byte flush threshold guarantees the first writes were flushed
        // to at least one SST while the tail stayed in the memtable, so a correct
        // scan must genuinely merge both layers rather than read a single tier.
        assert!(
            !engine.sst_readers.load().is_empty(),
            "flush threshold must have produced ≥1 SST so the scan actually spans layers"
        );

        // Scan the full range — should merge SST + memtable
        let results = engine.scan(&realm, b"aaa", b"fff").expect("scan");

        // Every one of the 5 keys must appear with its exact value, regardless of
        // which layer it lives in — a `>= 4` check silently tolerated a dropped key.
        let found: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = results
            .iter()
            .map(|r| (r.key.clone(), r.value.clone()))
            .collect();
        assert_eq!(
            found,
            [
                (b"aaa".to_vec(), b"sst-val".to_vec()),
                (b"bbb".to_vec(), b"sst-val".to_vec()),
                (b"ccc".to_vec(), b"sst-val".to_vec()),
                (b"ddd".to_vec(), b"mem-val".to_vec()),
                (b"eee".to_vec(), b"mem-val".to_vec()),
            ]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>(),
            "cross-layer scan must return all 5 keys with their exact values"
        );

        // Results should be sorted
        for window in results.windows(2) {
            assert!(
                window[0].key <= window[1].key,
                "scan results should be sorted: {:?} > {:?}",
                window[0].key,
                window[1].key
            );
        }
    }

    /// Compile-time guarantee (no runtime assertions by design): the engine must
    /// stay `Send + Sync` so it can be shared across Tokio worker threads behind
    /// an `Arc`. If a future field loses `Send`/`Sync`, this fails to *compile*,
    /// which is the enforcement point — a runtime assert could not catch it.
    #[test]
    fn engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<EmbeddedStorageEngine>();
    }

    #[test]
    fn engine_refuses_to_start_with_missing_keks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Build engine, flush data to create an SST file
        {
            let config = StorageConfig {
                data_dir: dir.path().to_path_buf(),
                wal_config: WalConfig {
                    max_size: 64 * 1024 * 1024,
                    sync_mode: SyncMode::None,
                },
                memtable_config: MemtableConfig {
                    flush_threshold_bytes: 50,
                },
                tiered_config: TieredConfig {
                    hot_tier_capacity: 100,
                    eviction_batch_size: 10,
                    promote_sample_rate: 1,
                    per_realm_metrics: true,
                },
                allow_missing_keks: false,
                compaction: CompactionConfig::default(),
                dev_mode: true,
                block_cache_bytes: 4 * 1024 * 1024,
            };
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            for i in 0u32..5 {
                engine
                    .put(&realm, format!("k-{i}").as_bytes(), b"v")
                    .expect("put");
            }
        }

        // Delete the key registry so KEKs are lost, and the WAL (which also
        // has a wrapped DEK that can't be unwrapped without the old KEK).
        std::fs::remove_file(dir.path().join("hearth.keys")).expect("remove keys");
        std::fs::remove_file(dir.path().join("hearth.wal")).expect("remove wal");

        // Reopen: SSTs reference a KEK that no longer exists, should fail
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig::default(),
            tiered_config: TieredConfig::default(),
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };
        let result = EmbeddedStorageEngine::open(config);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "expected StorageError::Crypto, got: {result:?}"
        );
    }

    #[test]
    fn engine_allow_missing_keks_silently_drops_sst() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Build engine, flush data to create an SST file
        {
            let config = StorageConfig {
                data_dir: dir.path().to_path_buf(),
                wal_config: WalConfig {
                    max_size: 64 * 1024 * 1024,
                    sync_mode: SyncMode::None,
                },
                memtable_config: MemtableConfig {
                    flush_threshold_bytes: 50,
                },
                tiered_config: TieredConfig {
                    hot_tier_capacity: 100,
                    eviction_batch_size: 10,
                    promote_sample_rate: 1,
                    per_realm_metrics: true,
                },
                allow_missing_keks: false,
                compaction: CompactionConfig::default(),
                dev_mode: true,
                block_cache_bytes: 4 * 1024 * 1024,
            };
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            for i in 0u32..5 {
                engine
                    .put(&realm, format!("k-{i}").as_bytes(), b"v")
                    .expect("put");
            }
        }

        // Remove key registry and WAL so SST DEKs can't be unwrapped
        std::fs::remove_file(dir.path().join("hearth.keys")).expect("remove keys");
        std::fs::remove_file(dir.path().join("hearth.wal")).expect("remove wal");

        // Reopen with allow_missing_keks: SST is silently dropped, open succeeds
        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig::default(),
            tiered_config: TieredConfig::default(),
            allow_missing_keks: true,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open with allow_missing_keks");
        // Data that was only in the SST is no longer reachable
        for i in 0u32..5 {
            assert_eq!(
                engine
                    .get(&realm, format!("k-{i}").as_bytes())
                    .expect("get"),
                None,
                "SST-dropped key k-{i} should not be found"
            );
        }
    }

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

        // The 30 puts above (values ~5 bytes) at a 50-byte flush threshold must
        // reliably produce at least `min_sst_count` SSTs, otherwise the boundary
        // this test exists to cover is never reached — assert it unconditionally
        // rather than silently no-op'ing the whole body behind an `if`.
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

        // Extra writes to force flushes (push tombstones into SSTs)
        engine.put(&realm, b"flush-a", b"x").expect("put");
        engine.put(&realm, b"flush-b", b"x").expect("put");

        let compacted = engine.compact_ssts(2).expect("compact");
        assert!(compacted > 0, "should have compacted at least 2 SSTs");

        // Compacted SST must have zero tombstones
        let readers = engine.sst_readers.load();
        assert_eq!(readers.len(), 1, "should be 1 SST after compaction");
        for (_key, value) in readers[0].iter_all().expect("iter_all") {
            assert!(
                !matches!(value, MemtableValue::Tombstone),
                "compacted SST must contain zero tombstones"
            );
        }

        // Deleted keys must be unreachable
        for i in 0u32..10 {
            assert_eq!(
                engine
                    .get(&realm, format!("k-{i:04}").as_bytes())
                    .expect("get"),
                None,
                "deleted key k-{i:04} must not be reachable after compaction"
            );
        }

        // Live keys must still be reachable
        for i in 10u32..20 {
            assert_eq!(
                engine
                    .get(&realm, format!("k-{i:04}").as_bytes())
                    .expect("get"),
                Some(format!("val-{i:04}").into_bytes()),
            );
        }
    }

    /// A [`Fs`] decorator that makes every `*.sst` `remove_file` fail with
    /// `PermissionDenied`, emulating a compaction unlink that cannot retire a
    /// merged-away input SST (a full disk, a read-only mount, or a crash landing
    /// between the rename and the unlinks). Every other operation delegates
    /// straight to [`RealFs`], so real files, mmaps, and fsyncs behave exactly as
    /// in production. Used to prove a failed unlink cannot resurrect a deleted key
    /// (HEA-1982).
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

    /// HEA-1982 — a **full** compaction that cannot unlink a merged-away input SST
    /// MUST NOT resurrect a deleted key. The full merge drops tombstones, so if the
    /// old value-bearing SST survives while the merged output no longer carries the
    /// tombstone, a lookup falls through to the orphan and the deleted key comes
    /// back. The unlink failure must instead abort the commit and leave the
    /// tombstone-bearing reader set in place.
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

        // doomed=value in the oldest SST, its tombstone in a newer SST, plus a live
        // key so the merge has real content and there are >= 2 SSTs to compact.
        engine
            .put(&realm, b"doomed", b"secret")
            .expect("put doomed");
        engine.trigger_flush().expect("flush 1");
        engine.delete(&realm, b"doomed").expect("delete doomed");
        engine.trigger_flush().expect("flush 2");
        engine.put(&realm, b"live", b"present").expect("put live");
        engine.trigger_flush().expect("flush 3");

        // Baseline: the delete is visible before compaction.
        assert_eq!(
            engine.get(&realm, b"doomed").expect("get"),
            None,
            "doomed must read as deleted before compaction"
        );

        // The compaction merges + drops tombstones, then fails to unlink the old
        // inputs. That failure MUST be fatal to the commit.
        let err = engine.compact_ssts(2);
        assert!(
            err.is_err(),
            "compaction must fail the commit when an input SST cannot be unlinked"
        );

        // The deleted key must STAY deleted — no resurrection from the un-unlinked
        // value-bearing input SST.
        assert_eq!(
            engine
                .get(&realm, b"doomed")
                .expect("get after failed compaction"),
            None,
            "a failed unlink must not resurrect the deleted key"
        );
        // The live key must still be reachable.
        assert_eq!(
            engine.get(&realm, b"live").expect("get live"),
            Some(b"present".to_vec()),
            "live key must survive the failed compaction"
        );
    }

    /// HEA-1982 — the same guarantee for the **partial** (size-tiered) path. When
    /// the selected run reaches the oldest SST the merge drops tombstones; a
    /// surviving older run member would then resurrect a deleted key. Two same-size
    /// SSTs (value, then tombstone) form a `merge_min = 2` run that reaches the
    /// oldest, and the older member's unlink is injected to fail.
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

        // SST0 (oldest): doomed=value. SST1 (newest): doomed=tombstone. Both hold a
        // single entry, so they share a size tier and form one mergeable run whose
        // end is the oldest SST => the merge drops the tombstone.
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

        let err = engine.compact_partial();
        assert!(
            err.is_err(),
            "partial compaction must fail the commit when a run member cannot be unlinked"
        );

        assert_eq!(
            engine
                .get(&realm, b"doomed")
                .expect("get after failed compaction"),
            None,
            "a failed unlink must not resurrect the deleted key in the partial path"
        );
    }

    /// A [`Fs`] decorator that allows the first `allow` `*.sst` `remove_file`
    /// calls, then fails every subsequent one with `PermissionDenied`. Emulates a
    /// disk that begins failing *partway* through the compaction unlink loop
    /// (ENOSPC, EIO, a read-only remount) — the case a whole-loop failure never
    /// exercises. Every other op delegates to [`RealFs`]. Used to prove the
    /// oldest-first unlink order cannot resurrect a deleted key on a partial unlink
    /// failure (HEA-1986).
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
                // Allow the first `allow` `.sst` unlinks, then fail every one after.
                // Compaction unlinks serialize under the flush lock, so a plain
                // load / conditional store is race-free here.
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

    /// HEA-1986 — a **partial** unlink failure (disk starts failing *mid-loop*)
    /// MUST NOT resurrect a deleted key. With the pre-fix newest-first unlink order
    /// the loop removes the newer tombstone-bearing SST first; if the failure then
    /// lands on the older value-bearing SST, the tombstone-free merged output plus
    /// the surviving value SST resurrect the deleted key on the next on-disk reload.
    /// The oldest-first order removes each value SST *before* its shadowing
    /// tombstone, so any partial prefix of unlinks leaves only extra tombstones —
    /// never a resurrectable orphan.
    ///
    /// Three same-size SSTs form a full merge that drops tombstones: SST0 (oldest)
    /// = `doomed` value, SST1 = `doomed` tombstone, SST2 (newest) = `live`. The FS
    /// allows two `.sst` unlinks then fails the third, so the loop aborts partway.
    /// A subsequent flush calls `reload_sst_readers()` (see [`Self::trigger_flush`]),
    /// rebuilding the in-memory set from what actually survived on disk — the true
    /// resurrection test. (Reopening the engine would replay the delete from the WAL
    /// and mask the on-disk bug, so this must observe the reload without a restart.)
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

        // Merges + drops tombstones, unlinks two inputs, then the third unlink
        // fails and aborts the commit.
        let err = engine.compact_ssts(2);
        assert!(
            err.is_err(),
            "compaction must fail the commit when an input SST unlink fails mid-loop"
        );

        // In-memory (pinned pre-commit readers) must still read the delete.
        assert_eq!(
            engine.get(&realm, b"doomed").expect("get after abort"),
            None,
            "in-memory reader set must keep the delete after a mid-loop abort"
        );

        // Force a fresh reload from disk WITHOUT a restart: a flush rebuilds the
        // reader Vec from the surviving files. Under the pre-fix newest-first order
        // the tombstone SST was unlinked before the value SST that outlived the
        // abort, so the tombstone-free merged output plus the surviving value SST
        // resurrect `doomed` here. Oldest-first keeps it deleted.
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

    /// Counts `*.sst` files (ignoring `.tmp`) in a data directory.
    fn count_sst_files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count()
    }

    /// HEA-1885 — count-triggered PARTIAL (size-tiered) compaction must bound the
    /// live SST fan-out at a small constant while preserving every key, including
    /// one flushed into the *oldest* SST, and must never resurrect a deleted key.
    #[test]
    fn partial_compaction_bounds_sst_count_and_preserves_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // Tiny flush threshold + large values => roughly one SST per put, so an
        // uncapped run of 300 inserts would leave ~300 SSTs on disk.
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 50;
        config.compaction = CompactionConfig {
            enabled: true,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: 8, // count trigger
            merge_min: 3,     // per-tier fan-in
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        let value = vec![b'x'; 80];

        // Marker written first so it lands in the very oldest SST.
        engine
            .put(&realm, b"aaa-oldest-marker", b"oldest-value")
            .expect("put marker");
        // A key we will delete early, then keep writing past — its tombstone must
        // never be shadowed away by a partial merge that leaves older SSTs live.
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
            // Emulate the background hand-off deterministically: whenever the live
            // SST count reaches the trigger, run one partial compaction.
            if count_sst_files(dir.path()) >= 8 {
                engine.compact_partial().expect("compact_partial");
            }
            max_live = max_live.max(count_sst_files(dir.path()));
        }

        // The cap: fan-out is bounded by O(merge_min * log(N)), a small constant —
        // NOT the ~300 an uncapped run would produce.
        assert!(
            max_live <= 24,
            "partial compaction must cap SST fan-out at a small constant, peaked at {max_live}"
        );

        // Drain remaining partial merges.
        loop {
            if engine.compact_partial().expect("drain compact_partial") == 0 {
                break;
            }
        }

        // No key may be lost, including the one in the oldest SST.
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
        // The deleted key must stay deleted (no resurrection from older SSTs).
        assert_eq!(
            engine.get(&realm, b"aaa-doomed").expect("get doomed"),
            None,
            "partial compaction must not resurrect a deleted key"
        );
    }

    /// HEA-1881 lever 1, **mandatory AC** — the count trigger MUST carry a
    /// write-amplification debounce. This pins that size-tiered *partial*
    /// compaction rewrites `O(N log N)` records under a sustained bulk import,
    /// NOT the `O(N²)` that a naive "full-merge whenever count crosses the
    /// threshold" trigger would incur (the quadratic case the CTO flagged as
    /// non-optional to prevent).
    ///
    /// Method: run the identical bulk-import workload twice at two corpus sizes,
    /// once servicing the count trigger with `compact_partial` (the shipped
    /// size-tiered path) and once with `compact_ssts` (a full merge — the
    /// strawman). We read the cumulative records-written counter for each and
    /// compare the *shape* of the growth, not brittle absolute constants:
    ///
    /// * a full merge on every trigger rewrites the whole live set each time, so
    ///   its per-record write cost grows with `N` — the quadratic signature;
    /// * the size-tiered path re-merges a run only once per size tier, so its
    ///   per-record write cost grows only `~log N` — effectively flat here.
    // Record counts here are < 10_000, so u64->f64 is exact; the ratios are the
    // whole point of the test.
    #[allow(clippy::cast_precision_loss, clippy::similar_names)]
    #[test]
    fn partial_compaction_bounds_write_amplification_vs_full_merge() {
        // Runs a bulk import of `n` puts with the periodic sweep disabled,
        // servicing the count trigger deterministically (emulating the
        // background hand-off) with either the size-tiered partial path or a
        // full merge. Returns records written out by compaction (write-amp
        // numerator).
        fn write_amp(n: u32, size_tiered: bool) -> u64 {
            const TRIGGER: usize = 8;

            let dir = tempfile::tempdir().expect("tempdir");
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
            // ~one SST per put so the corpus is dominated by SST fan-out.
            config.memtable_config.flush_threshold_bytes = 50;
            config.compaction = CompactionConfig {
                enabled: true,
                interval_secs: 0, // periodic sweep OFF — we drive compaction by hand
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
                // Drain to below the trigger, exactly as the background task
                // would when notified that live count crossed `max_sst_count`.
                while count_sst_files(dir.path()) >= TRIGGER {
                    let merged = if size_tiered {
                        engine.compact_partial().expect("compact_partial")
                    } else {
                        // Strawman: full merge of every live SST on each trigger.
                        engine.compact_ssts(2).expect("compact_ssts")
                    };
                    if merged == 0 {
                        break;
                    }
                }
            }
            engine.compaction_records_written()
        }

        const N: u32 = 100;
        const N2: u32 = 200;

        let partial_n = write_amp(N, true);
        let partial_2n = write_amp(N2, true);
        let full_n = write_amp(N, false);
        let full_2n = write_amp(N2, false);

        // Per-record write amplification (records rewritten per record ingested).
        let partial_amp_n = partial_n as f64 / f64::from(N);
        let partial_amp_2n = partial_2n as f64 / f64::from(N2);
        let full_amp_n = full_n as f64 / f64::from(N);
        let full_amp_2n = full_2n as f64 / f64::from(N2);

        // The full-merge strawman must exhibit the quadratic signature: doubling
        // the corpus meaningfully increases per-record write cost.
        assert!(
            full_amp_2n >= full_amp_n * 1.5,
            "full-merge-on-trigger should show super-linear (quadratic) write amp: \
             amp(N)={full_amp_n:.2} amp(2N)={full_amp_2n:.2}"
        );

        // The size-tiered path must NOT: per-record write cost stays ~flat
        // (grows only ~log N) as the corpus doubles. This is the debounce.
        assert!(
            partial_amp_2n <= partial_amp_n * 1.4,
            "size-tiered partial compaction must keep write amp ~flat (sub-quadratic): \
             amp(N)={partial_amp_n:.2} amp(2N)={partial_amp_2n:.2}"
        );

        // And in absolute terms the debounce rewrites far fewer records than the
        // full merge at the larger corpus.
        assert!(
            partial_2n * 2 <= full_2n,
            "size-tiered partial compaction should rewrite far fewer records than \
             full-merge-on-trigger at 2N: partial={partial_2n} full={full_2n}"
        );
    }

    /// A [`Fs`] decorator that blocks the first `create` of a `*.tmp` path
    /// (i.e. a compaction merge's temporary output) until the test releases it,
    /// signalling the moment the block is reached. Every other operation is a
    /// straight delegation to the wrapped [`RealFs`], so real files, mmaps, and
    /// fsyncs behave exactly as in production.
    ///
    /// Used to prove that `flush_lock` is *not* held while merge I/O runs
    /// (HEA-1931): while the merge is parked inside `create`, a concurrent flush
    /// must still be able to acquire `flush_lock`.
    struct MergeGateFs {
        inner: RealFs,
        /// Fires once, when the gated `*.tmp` create is first entered.
        reached: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
        /// Set to `true` (with a notify) by the test to let the merge proceed.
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
            // The compaction merge streams to a `*.tmp` target. A memtable
            // flush stages at `*.sst.staging` (audit §4.11#4) and must NOT be
            // gated, or the setup puts would park here forever.
            let is_merge_tmp = path.extension().is_some_and(|e| e == "tmp");
            if is_merge_tmp {
                // Signal once, then park until the test releases the gate.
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

    /// HEA-1931 — merge I/O MUST run off `flush_lock`, so a partial compaction
    /// cannot stall writers for the O(tier-data) duration of the merge.
    ///
    /// We gate the compaction's `*.tmp` merge write inside a decorator `Fs`, run
    /// `compact_partial` on a worker thread, and — while the merge is parked
    /// mid-write — assert the *main* thread can still acquire `flush_lock`. Before
    /// the fix, `compact_partial` held `flush_lock` across the whole merge, so the
    /// `try_lock` here would fail; after it, the lock is free during merge I/O.
    #[test]
    fn compaction_merge_io_does_not_hold_flush_lock() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // ~one SST per put so a short run accumulates a mergeable same-size tier.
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

        // Write enough distinct SSTs to form a merge run.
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

        // Run the partial compaction on a worker; it will park inside the gated
        // merge write until we release it.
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

        // Wait until the merge is genuinely mid-write (parked inside `create`).
        reached_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("merge should reach the gated tmp write");

        // The merge has NOT yet been released, so it is actively "doing" merge
        // I/O. `flush_lock` must be free right now.
        assert!(
            !merge_done.load(Ordering::SeqCst),
            "merge must still be parked mid-write for this assertion to be meaningful"
        );
        {
            let guard = engine.flush_lock.try_lock();
            assert!(
                guard.is_ok(),
                "flush_lock must NOT be held during SST merge I/O (HEA-1931)"
            );
        }

        // Release the merge and let it commit.
        {
            let (lock, cv) = &*release;
            *lock.lock().expect("release lock") = true;
            cv.notify_all();
        }
        let merged = worker.join().expect("compaction thread");
        assert!(merged >= 3, "partial compaction should have merged the run");

        // Data survives the off-lock merge.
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

    /// A [`Fs`] decorator for the HEA-1937 F1 regression test. Once *armed*, it:
    ///
    /// * parks the first flush `*.sst` create (a direct write by `trigger_flush`,
    ///   distinguished from compaction output by its non-`tmp` extension),
    ///   signalling `flush_reached` and holding until the test releases it — this
    ///   keeps the flush parked *while it holds `flush_lock`*, and
    /// * signals `comp_reached` (without parking) when a compaction merge's
    ///   `*.tmp` create is entered, so the test can observe whether `compact_ssts`
    ///   reached its merge while a flush was still parked.
    ///
    /// Pre-arm creates delegate straight through, so building the initial SSTs is
    /// unaffected. Every non-`create` op is a plain delegation to [`RealFs`].
    struct FlushGateFs {
        inner: RealFs,
        armed: Arc<std::sync::atomic::AtomicBool>,
        /// Fires once when the armed flush `*.sst.staging` create is entered.
        flush_reached: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
        /// Set to `true` (with notify) by the test to release the parked flush.
        flush_release: Arc<(Mutex<bool>, std::sync::Condvar)>,
        /// Fires once when a compaction merge `*.tmp.tmp` create is entered.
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
                    // Flush stages `NNNNNN.sst.staging` (audit §4.11#4) — park
                    // it (while it holds `flush_lock`) until the test releases
                    // the gate.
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
                    // Compaction merge writes `NNNNNN.sst.tmp` — signal only, so the
                    // test learns the merge got past its snapshot.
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

    /// HEA-1937 F1 — `compact_ssts` must snapshot its reader set and allocate its
    /// output number *under `flush_lock`*, so its merge output can never be
    /// numbered *below* a concurrently flushed SST (which would invert recency and
    /// permanently shadow the just-flushed value).
    ///
    /// Scenario: a key's OLD value lives in an early SST; a flush writing the key's
    /// NEW value is parked mid-`create` (holding `flush_lock`); `compact_ssts` runs
    /// concurrently. Before the fix, `compact_ssts` snapshotted the stale reader
    /// set (missing the new SST) yet took a *higher* number, so after commit the
    /// merged OLD data shadowed the NEW SST and `get()` returned the OLD value.
    /// After the fix, `compact_ssts` blocks on `flush_lock` at snapshot time, so it
    /// sees the new SST and numbers its output above it — NEW wins.
    #[test]
    fn compact_ssts_cannot_invert_recency_against_concurrent_flush() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        // High flush threshold so puts stay in the memtable until we flush
        // explicitly — we drive SST creation by hand for full ordering control.
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 64 * 1024 * 1024;
        config.compaction = CompactionConfig {
            enabled: true,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: 0, // no auto-compaction; the test drives compact_ssts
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

        // Build three older SSTs (0,1,2). SST 0 holds target=OLD; the others carry
        // distinct filler so each flush produces a non-empty file.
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

        // Stage the NEW value in the memtable; it will become the concurrently
        // flushed SST that compaction must not shadow.
        engine
            .put(&realm, target, &new_value)
            .expect("put new target");

        // Arm the gate and run the flush of the NEW value on a worker: it takes
        // `flush_lock`, allocates its number, then parks inside the `.sst` create.
        armed.store(true, Ordering::SeqCst);
        let flush_worker = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || engine.trigger_flush().expect("concurrent flush"))
        };
        flush_reached_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("flush should reach the gated .sst create");

        // With the flush parked (still holding `flush_lock`), run compact_ssts.
        let compact_worker = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || engine.compact_ssts(2).expect("compact_ssts"))
        };

        // If compaction reaches its merge `.tmp` while the flush is still parked, it
        // snapshotted the stale reader set (the pre-fix bug). The fixed code blocks
        // at snapshot on `flush_lock` and cannot reach the merge until we release the
        // flush, so this receive MUST time out. Asserting the timeout pins the
        // *mechanism* (compaction parked at snapshot), not just the final outcome, so
        // the test stays red under any future refactor that reintroduces the stale
        // snapshot by a different route while keeping numbering correct.
        assert!(
            comp_reached_rx
                .recv_timeout(std::time::Duration::from_millis(500))
                .is_err(),
            "compact_ssts reached its merge while a flush held flush_lock — \
             snapshot/alloc is not ordered against flushes (HEA-1937 F1)"
        );

        // Release the parked flush so both operations complete.
        {
            let (lock, cv) = &*flush_release;
            *lock.lock().expect("release lock") = true;
            cv.notify_all();
        }
        flush_worker.join().expect("flush thread");
        let merged_inputs = compact_worker.join().expect("compact thread");

        // The merge must actually have consumed the older SSTs. Without this, an
        // `Ok(0)` early return (e.g. a future refactor that skips the merge) would
        // leave the OLD SST unmerged and let the final recency check pass for a
        // reason unrelated to what is under test (docs/dev/TESTING.md anti-pattern class B).
        assert!(
            merged_inputs >= 3,
            "compact_ssts must merge at least the three older SSTs \
             (merged {merged_inputs}); a vacuous 0-input compaction would make the \
             recency assertion below pass for the wrong reason"
        );

        // The NEW value flushed concurrently must win — recency was not inverted.
        assert_eq!(
            engine.get(&realm, target).expect("get target"),
            Some(new_value),
            "the concurrently flushed NEW value must not be shadowed by the \
             compaction merge of OLDER SSTs (HEA-1937 F1)"
        );
    }

    /// Encryption-at-rest: raw SST and WAL bytes must not contain plaintext.
    ///
    /// Writes a recognizable sentinel value, forces a flush to produce an SST
    /// file, then reads the raw on-disk bytes to confirm the sentinel does not
    /// appear in plaintext. Also checks the WAL file. The engine must still be
    /// able to retrieve the value through the normal read path (proving the
    /// data is encrypted, not lost).
    #[test]
    fn engine_data_is_encrypted_at_rest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let sentinel: &[u8] = b"HEARTH_ENCRYPTION_SENTINEL_XR7Q";

        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 50,
            },
            tiered_config: TieredConfig::default(),
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
        };

        {
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            for i in 0u32..5 {
                engine
                    .put(&realm, format!("k-{i}").as_bytes(), sentinel)
                    .expect("put");
            }
            // Engine must still be able to read back the value.
            assert_eq!(
                engine.get(&realm, b"k-0").expect("get"),
                Some(sentinel.to_vec()),
                "sentinel must be readable through the engine"
            );
        }

        // At least one SST file must exist after flush.
        let sst_files: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .collect();
        assert!(
            !sst_files.is_empty(),
            "expected at least one SST file after flush"
        );

        // Raw SST bytes must not contain the sentinel in plaintext.
        for entry in &sst_files {
            let raw = std::fs::read(entry.path()).expect("read sst");
            assert!(
                !raw.windows(sentinel.len()).any(|w| w == sentinel),
                "SST file {:?} contains plaintext sentinel — encryption-at-rest not working",
                entry.path()
            );
        }

        // Raw WAL bytes must not contain the sentinel in plaintext. The WAL is
        // always created on open, so require its presence — an `if exists` guard
        // silently skipped the check if the on-disk name ever drifted.
        let wal_path = dir.path().join("hearth.wal");
        assert!(
            wal_path.exists(),
            "WAL file {wal_path:?} must exist so its encryption-at-rest is actually checked"
        );
        let raw = std::fs::read(&wal_path).expect("read wal");
        assert!(
            !raw.windows(sentinel.len()).any(|w| w == sentinel),
            "WAL file contains plaintext sentinel — WAL encryption-at-rest not working"
        );
    }

    // ── F3 regression: production() must always fsync ─────────────────────────

    /// `StorageConfig::production()` must unconditionally use `SyncMode::EveryWrite`.
    /// Before HEA-1180, the constructor accepted a `fsync: bool` that could silently
    /// disable WAL durability in production.
    #[test]
    fn production_config_always_fsyncs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = StorageConfig::production(
            dir.path().to_path_buf(),
            64 * 1024 * 1024,
            4 * 1024 * 1024,
            1000,
        );
        assert_eq!(
            cfg.wal_config.sync_mode,
            SyncMode::EveryWrite,
            "production() must always use SyncMode::EveryWrite"
        );
    }

    // ── G1: a production open never reads `hearth.host_key` ──────────────────

    /// A store first opened in dev mode carries an auto-generated
    /// `hearth.host_key`. Opening it with the production config (what `serve`
    /// and every one-shot CLI command use) and no `HEARTH_MASTER_KEY` must
    /// refuse, naming the variable, instead of reading that file.
    #[test]
    fn production_open_refuses_a_store_whose_only_key_is_the_host_key_file() {
        std::env::remove_var("HEARTH_MASTER_KEY");
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let _dev = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("dev open auto-generates the host key file");
        }
        assert!(
            dir.path().join("hearth.host_key").exists(),
            "fixture: the dev open must have written hearth.host_key"
        );

        let result = EmbeddedStorageEngine::open(StorageConfig::production(
            dir.path().to_path_buf(),
            64 * 1024 * 1024,
            4 * 1024 * 1024,
            1000,
        ));
        match result {
            Err(StorageError::Crypto { reason }) => assert!(
                reason.contains("HEARTH_MASTER_KEY"),
                "the refusal must name HEARTH_MASTER_KEY, got: {reason}"
            ),
            Err(other) => panic!("expected StorageError::Crypto, got: {other:?}"),
            Ok(_) => panic!("production open must not accept the hearth.host_key file"),
        }
    }

    // ── F2 regression: hot-tier get must be zero-alloc ───────────────────────

    /// Verifies that `HotTier::get` returns `Arc<[u8]>` and that the Arc is the
    /// same allocation as the one stored in the tier (pointer equality, not just
    /// value equality), confirming no extra copy was made on cache hit.
    #[test]
    fn hot_tier_get_returns_shared_arc_no_extra_copy() {
        use crate::storage::tiered::{HotTier, TieredConfig};
        let tier = HotTier::new(TieredConfig {
            hot_tier_capacity: 10,
            eviction_batch_size: 10,
            promote_sample_rate: 1,
            per_realm_metrics: true,
        });
        let realm = RealmId::generate();
        tier.promote_now(&realm, b"key", b"data");

        let first = tier.get(&realm, b"key").expect("should be cached");
        let second = tier.get(&realm, b"key").expect("should still be cached");

        // Arc::ptr_eq checks that both point to the same backing allocation.
        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "two successive gets should return the same Arc allocation"
        );
        assert_eq!(&*first, b"data" as &[u8]);
    }

    // ── F1 regression: WAL rotation must flush memtable before truncating ─────

    /// After WAL rotation, all data that was in the memtable must be readable
    /// from the SST layer. Before HEA-1180 the WAL was truncated without flushing,
    /// so a simulated kill after rotation would lose those writes.
    ///
    /// To make the crash-loss claim load-bearing (the original test only read
    /// back through the live engine, where memtable-resident keys would answer
    /// regardless of whether the flush happened), the engine is dropped and
    /// re-opened from the same directory before the final reads. A key that was
    /// truncated out of the rotated WAL without first being flushed to an SST
    /// would be unrecoverable after reopen.
    #[test]
    fn wal_rotation_flushes_memtable_to_sst_before_truncating() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        // Values are 512 bytes each.
        let big_val = vec![0xABu8; 512];

        {
            // Use a tiny WAL (4 KiB) so rotation triggers quickly.
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
            config.wal_config.max_size = 4 * 1024;
            let engine = EmbeddedStorageEngine::open(config).expect("open");

            // Write enough data to force WAL rotation.
            for i in 0u32..16 {
                engine
                    .put(&realm, format!("rot-key-{i:04}").as_bytes(), &big_val)
                    .expect("put");
            }

            // After rotation the pre_rotate_fn must have produced at least one SST.
            assert!(
                !engine.sst_readers.load().is_empty(),
                "WAL rotation must have triggered a memtable flush → at least one SST must exist"
            );
        }

        // Reopen from disk (simulates a restart): pre-rotation keys must be
        // recoverable from SSTs and post-rotation keys from the new WAL segment.
        let reopened =
            EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
                .expect("reopen");
        for i in 0u32..16 {
            let got = reopened
                .get(&realm, format!("rot-key-{i:04}").as_bytes())
                .expect("get");
            assert_eq!(
                got.as_deref(),
                Some(big_val.as_slice()),
                "rot-key-{i:04} must survive WAL rotation + reopen (flushed, not truncated away)"
            );
        }
    }

    /// #836: the flush that a WAL rotation needs ran in full under the WAL
    /// file lock, so every writer waited for one SST write (120-270 ms in
    /// the #647 soak). A write that takes the segment past its early-flush
    /// mark (1/32 of the segment before its end) flushes the memtable outside
    /// the lock, so the flush at the rotation writes only the last part.
    #[test]
    fn a_write_past_the_early_flush_mark_flushes_before_the_rotation() {
        use crate::storage::wal::SyncMode;
        for sync_mode in [SyncMode::EveryWrite, SyncMode::None] {
            early_flush_before_rotation(sync_mode);
        }
    }

    fn early_flush_before_rotation(sync_mode: crate::storage::wal::SyncMode) {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let value = vec![0xABu8; 512];
        let max_size = 64 * 1024;
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.wal_config.max_size = max_size;
        config.wal_config.sync_mode = sync_mode.clone();
        // Only a rotation or the early flush may flush in this test.
        config.set_memtable_flush_bytes(64 * 1024 * 1024);
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let wal_len = || {
            std::fs::metadata(dir.path().join("hearth.wal"))
                .expect("wal")
                .len()
        };

        let mut i = 0u32;
        while wal_len() < max_size - max_size / 64 {
            assert!(
                wal_len() >= max_size - max_size / 32 || engine.sst_readers.load().is_empty(),
                "{sync_mode:?}: no flush before the mark"
            );
            engine
                .put(&realm, format!("k-{i:05}").as_bytes(), &value)
                .expect("put");
            i += 1;
        }

        assert!(
            wal_len() > max_size / 2,
            "{sync_mode:?}: the segment has not rotated yet ({} bytes)",
            wal_len()
        );
        assert!(
            !engine.sst_readers.load().is_empty(),
            "{sync_mode:?}: a write past the early-flush mark must flush the memtable \
             before the rotation"
        );
        assert_eq!(
            engine.get(&realm, b"k-00000").expect("get").as_deref(),
            Some(value.as_slice())
        );
    }

    /// The tier rule over entry counts (newest first), for the shapes the
    /// count trigger meets.
    #[test]
    fn tier_run_counts_only_near_equal_ssts_and_takes_in_small_ones() {
        // Equal flushes: the whole span, as before.
        assert_eq!(select_tier_run(&[10; 5], 4), Some((0, 4)));
        // Per WAL segment, oldest first: three full flushes, the early flush,
        // the rotation flush (the shape the #647 round saw).
        let segment_newest_first = [30, 79, 293, 293, 293];
        let two_segments: Vec<u32> = segment_newest_first.repeat(2);
        assert_eq!(select_tier_run(&two_segments, 4), Some((2, 9)));
        assert_eq!(select_tier_run(&segment_newest_first, 4), None);
        // A merged SST is not merged again with fresh flushes until its own
        // tier has `merge_min` members.
        assert_eq!(select_tier_run(&[100, 100, 100, 400, 400], 4), None);
        assert_eq!(select_tier_run(&[100, 100, 100, 100, 400], 4), Some((0, 3)));
        assert_eq!(
            select_tier_run(&[100, 100, 100, 400, 400, 400, 400], 4),
            Some((3, 6))
        );
        // Small SSTs that a failed span took in still form their own tier.
        assert_eq!(select_tier_run(&[100, 10, 10, 10, 10], 4), Some((1, 4)));
        assert_eq!(select_tier_run(&[], 4), None);
    }

    /// #862, v4.12.0 load round (#647): with the early flush of #836, each WAL
    /// segment ends with a large SST (the early flush) and a small one (the
    /// rotation flush). The count trigger fired, but the size-tier selection
    /// found no run of `merge_min` SSTs of near-equal size, so no partial
    /// compaction ran and the SST count grew until the periodic sweep.
    /// The defaults set the segment to 4 memtables (256 MiB, 64 MiB); this
    /// test keeps that ratio at a small scale.
    #[test]
    fn count_trigger_bounds_sst_count_with_early_and_rotation_flushes() {
        const TRIGGER: usize = 12;
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let value = vec![0xABu8; 200];
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.wal_config.max_size = 256 * 1024;
        config.set_memtable_flush_bytes(64 * 1024);
        config.compaction = CompactionConfig {
            enabled: true,
            interval_secs: 0, // no periodic sweep: only the count trigger
            min_sst_count: 3,
            max_sst_count: TRIGGER,
            merge_min: 4,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        let mut most = 0;
        for i in 0u32..20_000 {
            engine
                .put(&realm, format!("k-{i:06}").as_bytes(), &value)
                .expect("put");
            // Service the count trigger as the background task does.
            while engine.sst_readers.load().len() >= TRIGGER {
                if engine.compact_partial().expect("compact_partial") == 0 {
                    break;
                }
            }
            most = most.max(engine.sst_readers.load().len());
        }

        let sizes: Vec<u32> = engine
            .sst_readers
            .load()
            .iter()
            .map(|r| r.entry_count())
            .collect();
        assert!(
            most <= TRIGGER,
            "the live SST count reached {most} (trigger {TRIGGER}); entries per SST, \
             newest first: {sizes:?}"
        );
        assert_eq!(
            engine.get(&realm, b"k-000000").expect("get").as_deref(),
            Some(value.as_slice())
        );
    }

    /// A [`Fs`] decorator that fails every read of one armed SST path —
    /// header, whole-file read and memory map — emulating a transient
    /// `EMFILE`/`EIO`/`ENOMEM` while that file is reopened. Everything else
    /// delegates to [`RealFs`].
    struct SstOpenFailFs {
        inner: RealFs,
        fail: Mutex<Option<std::path::PathBuf>>,
    }

    impl SstOpenFailFs {
        fn arm(&self, path: std::path::PathBuf) {
            *self.fail.lock().expect("fail slot") = Some(path);
        }

        fn disarm(&self) {
            *self.fail.lock().expect("fail slot") = None;
        }

        fn check(&self, path: &std::path::Path) -> std::io::Result<()> {
            if self.fail.lock().expect("fail slot").as_deref() == Some(path) {
                return Err(std::io::Error::other("injected SST open failure"));
            }
            Ok(())
        }
    }

    impl crate::storage::fs::Fs for SstOpenFailFs {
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
            self.check(path)?;
            self.inner.open_read(path)
        }

        fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
            self.check(path)?;
            self.inner.read(path)
        }

        fn read_prefix(&self, path: &std::path::Path, len: usize) -> std::io::Result<Vec<u8>> {
            self.check(path)?;
            self.inner.read_prefix(path, len)
        }

        fn map_readonly(
            &self,
            path: &std::path::Path,
        ) -> std::io::Result<crate::storage::fs::FileBacking> {
            self.check(path)?;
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

    /// Audit GA 2026-09-28 B8: the WAL-rotation flush rebuilt the SST reader
    /// list with `continue` on every header/KEK/DEK/open error and published
    /// the partial list. One transient open failure hid an SST — and when that
    /// SST held a tombstone, the deleted value underneath came straight back,
    /// then a compaction over the partial list made the resurrection
    /// permanent. The rotation flush must apply the same strict policy as
    /// `reload_sst_readers`: fail (so the rotation aborts before truncating)
    /// and leave the published reader list untouched.
    ///
    /// A flush keeps the readers of the files it has open (#445), so the file
    /// it must open is the one it wrote; the open of that file fails here.
    #[test]
    fn rotation_flush_that_cannot_open_its_sst_fails_and_keeps_deletes_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let fs = Arc::new(SstOpenFailFs {
            inner: RealFs,
            fail: Mutex::new(None),
        });
        let config = StorageConfig::test_config(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open_with_fs(config, Arc::clone(&fs) as Arc<dyn Fs>)
            .expect("open");

        // doomed=value in the oldest SST, its tombstone in the next one, and a
        // pending write in the memtable for the rotation flush to carry.
        engine.put(&realm, b"doomed", b"secret").expect("put");
        engine.trigger_flush().expect("flush value");
        engine.delete(&realm, b"doomed").expect("delete");
        engine.trigger_flush().expect("flush tombstone");
        engine
            .put(&realm, b"pending", b"kept")
            .expect("put pending");
        let next_sst = engine
            .sst_readers
            .load_full()
            .first()
            .map(|r| dir.path().join(format!("{:06}.sst", r.sst_number() + 1)))
            .expect("the newest SST holds the tombstone");

        fs.arm(next_sst);
        let rotation = engine.wal.run_pre_rotate_fn();
        fs.disarm();

        assert_eq!(
            engine.get(&realm, b"doomed").expect("get"),
            None,
            "a rotation flush that could not open its SST published a reader list without \
             the tombstone's SST, and the deleted value came back"
        );
        assert!(
            matches!(rotation, Err(StorageError::Io(_))),
            "a rotation flush that cannot open its SST must fail, so the WAL segment is not \
             truncated"
        );
        assert_eq!(
            engine.get(&realm, b"pending").expect("get pending"),
            Some(b"kept".to_vec()),
            "the failed flush must fold its parked memtable back"
        );

        // A compaction over the live list must not make anything permanent.
        engine.compact_ssts(2).expect("compact");
        assert_eq!(engine.get(&realm, b"doomed").expect("get"), None);

        drop(engine);
        let reopened =
            EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
                .expect("reopen");
        assert_eq!(
            reopened.get(&realm, b"doomed").expect("get after reopen"),
            None,
            "the delete must survive a restart"
        );
        assert_eq!(
            reopened
                .get(&realm, b"pending")
                .expect("get pending after reopen"),
            Some(b"kept".to_vec()),
        );
    }

    /// Audit §4.9#7: a reversed window must be refused at the engine boundary,
    /// so it never reaches an SST body. `[start, end)` is only meaningful when
    /// `start <= end`; equal bounds stay legal and return nothing.
    #[test]
    fn scan_refuses_a_reversed_window() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine.put(&realm, b"usr:alice", b"a").expect("put");
        engine.put(&realm, b"usr:bob", b"b").expect("put");

        let err = engine
            .scan(&realm, b"usr:z", b"usr:a")
            .expect_err("reversed window must be refused");
        assert!(
            matches!(err, StorageError::InvalidRange),
            "expected InvalidRange, got: {err:?}"
        );
        let err = engine
            .scan_keys(&realm, b"usr:z", b"usr:a")
            .expect_err("reversed window must be refused");
        assert!(
            matches!(err, StorageError::InvalidRange),
            "expected InvalidRange, got: {err:?}"
        );

        assert_eq!(
            engine
                .scan(&realm, b"usr:a", b"usr:a")
                .expect("equal bounds are legal"),
            [] as [crate::storage::ScanEntry; 0]
        );
    }

    // ===== scan_keys tests (HEA-1622) =====

    #[test]
    fn scan_keys_returns_only_keys() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine
            .put(&realm, b"usr:alice", b"large-value-bytes")
            .expect("put");
        engine
            .put(&realm, b"usr:bob", b"another-large-value")
            .expect("put");
        let end = crate::storage::prefix_scan_end(b"usr:");
        let mut keys = engine.scan_keys(&realm, b"usr:", &end).expect("scan_keys");
        keys.sort();
        assert_eq!(keys, vec![b"usr:alice".to_vec(), b"usr:bob".to_vec()]);
    }

    #[test]
    fn scan_keys_excludes_tombstones() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine.put(&realm, b"usr:alice", b"val").expect("put");
        engine.put(&realm, b"usr:bob", b"val").expect("put");
        engine.delete(&realm, b"usr:bob").expect("delete");
        let end = crate::storage::prefix_scan_end(b"usr:");
        let keys = engine.scan_keys(&realm, b"usr:", &end).expect("scan_keys");
        assert_eq!(keys, vec![b"usr:alice".to_vec()]);
    }

    #[test]
    fn scan_keys_realm_isolation() {
        let (_dir, engine) = setup_engine();
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();
        engine.put(&realm_a, b"usr:a", b"v").expect("put a");
        engine.put(&realm_b, b"usr:x", b"v").expect("put b");
        engine.put(&realm_b, b"usr:y", b"v").expect("put b2");
        let end = crate::storage::prefix_scan_end(b"usr:");
        let keys_a = engine
            .scan_keys(&realm_a, b"usr:", &end)
            .expect("scan_keys");
        assert_eq!(keys_a, vec![b"usr:a".to_vec()]);
    }

    #[test]
    fn scan_keys_empty_prefix_returns_empty() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine.put(&realm, b"usr:x", b"v").expect("put");
        // Empty start==end means no range → empty
        let keys = engine.scan_keys(&realm, b"", b"").expect("scan_keys");
        assert_eq!(keys, [] as [std::vec::Vec<u8>; 0]);
    }

    // ===== visit_keys: the streaming key walk (#447) =====

    fn visited_keys(
        engine: &EmbeddedStorageEngine,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        engine
            .visit_keys(realm, start, end, &mut |key| {
                out.push(key.to_vec());
                std::ops::ControlFlow::Continue(())
            })
            .expect("visit_keys");
        out
    }

    /// Puts, rewrites and deletes spread over many SSTs (4 KiB flushes), a
    /// memtable on top and a neighbouring realm: the walk sees exactly the
    /// live keys, in order, as `scan_keys` and a model map do.
    #[test]
    fn visit_keys_walks_the_live_keys_across_ssts_and_the_memtable() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        let neighbour = RealmId::generate();
        let mut model = std::collections::BTreeSet::new();
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        for step in 0..3_000_u32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = format!("usr:{:04}", state % 600).into_bytes();
            if state.is_multiple_of(4) {
                engine.delete(&realm, &key).expect("delete");
                model.remove(&key);
            } else {
                engine.put(&realm, &key, &step.to_le_bytes()).expect("put");
                model.insert(key.clone());
            }
            engine.put(&neighbour, &key, b"other realm").expect("put");
        }
        assert!(
            engine.sst_readers.load_full().len() > 2,
            "precondition: the keys are spread over several SSTs"
        );

        let walked = visited_keys(&engine, &realm, b"usr:", b"usr;");
        assert_eq!(walked, model.iter().cloned().collect::<Vec<_>>());
        assert_eq!(
            walked,
            engine
                .scan_keys(&realm, b"usr:", b"usr;")
                .expect("scan_keys")
        );

        // A window inside the prefix starts and stops mid-SST.
        let inner = visited_keys(&engine, &realm, b"usr:0100", b"usr:0200");
        let expected: Vec<Vec<u8>> = model
            .range(b"usr:0100".to_vec()..b"usr:0200".to_vec())
            .cloned()
            .collect();
        assert_eq!(inner, expected);
    }

    #[test]
    fn visit_keys_stops_when_the_visitor_breaks() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr", 500);
        let mut seen = 0;
        engine
            .visit_keys(&realm, b"usr:", b"usr;", &mut |_| {
                seen += 1;
                if seen == 7 {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .expect("visit_keys");
        assert_eq!(seen, 7);
    }

    #[test]
    fn visit_keys_refuses_a_reversed_window() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr", 50);
        let err = engine
            .visit_keys(&realm, b"usr:z", b"usr:a", &mut |_| {
                std::ops::ControlFlow::Continue(())
            })
            .expect_err("a reversed window is an error, not a panic");
        assert!(matches!(err, StorageError::InvalidRange), "{err:?}");
    }

    // ===== visit_entries tests (#445) =====

    /// Walks `[start, end)` with `visit_entries`, collecting what it saw.
    fn visited_entries(
        engine: &EmbeddedStorageEngine,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        engine
            .visit_entries(realm, start, end, &mut |key, value| {
                out.push((key.to_vec(), value.to_vec()));
                std::ops::ControlFlow::Continue(())
            })
            .expect("visit_entries");
        out
    }

    /// Puts, rewrites and deletes spread over many SSTs (4 KiB flushes), a
    /// memtable on top and a neighbouring realm: the walk sees exactly the
    /// live entries, in order, each with its newest value, as `scan` and a
    /// model map do.
    #[test]
    fn visit_entries_walks_the_live_entries_across_ssts_and_the_memtable() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        let neighbour = RealmId::generate();
        let mut model = std::collections::BTreeMap::new();
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        for step in 0..3_000_u32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = format!("usr:{:04}", state % 600).into_bytes();
            if state.is_multiple_of(4) {
                engine.delete(&realm, &key).expect("delete");
                model.remove(&key);
            } else {
                let value = step.to_le_bytes().to_vec();
                engine.put(&realm, &key, &value).expect("put");
                model.insert(key.clone(), value);
            }
            engine.put(&neighbour, &key, b"other realm").expect("put");
        }
        assert!(
            engine.sst_readers.load_full().len() > 2,
            "precondition: the entries are spread over several SSTs"
        );

        let walked = visited_entries(&engine, &realm, b"usr:", b"usr;");
        assert_eq!(
            walked,
            model
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>()
        );
        let scanned: Vec<(Vec<u8>, Vec<u8>)> = engine
            .scan(&realm, b"usr:", b"usr;")
            .expect("scan")
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(walked, scanned);

        // A window inside the prefix starts and stops mid-SST.
        let inner = visited_entries(&engine, &realm, b"usr:0100", b"usr:0200");
        let expected: Vec<(Vec<u8>, Vec<u8>)> = model
            .range(b"usr:0100".to_vec()..b"usr:0200".to_vec())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(inner, expected);
    }

    /// A walk reads each block once and is done with it — the cleanup sweep's
    /// pattern. Caching those blocks would fill the shared block cache with
    /// rows nobody reads again and evict the query path's working set.
    #[test]
    fn visit_entries_leaves_the_block_cache_alone() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr", 2_000);
        engine.flush_memtable().expect("flush");
        assert!(
            !engine.sst_readers.load_full().is_empty(),
            "precondition: the entries are in SSTs"
        );
        let before = engine.block_cache.resident_bytes();

        let walked = visited_entries(&engine, &realm, b"usr:", b"usr;");

        assert_eq!(walked.len(), 2_000, "the walk read every entry");
        assert_eq!(
            engine.block_cache.resident_bytes(),
            before,
            "the walk cached none of the blocks it read"
        );
    }

    #[test]
    fn visit_entries_stops_when_the_visitor_breaks() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr", 500);
        let mut seen = 0;
        engine
            .visit_entries(&realm, b"usr:", b"usr;", &mut |_, _| {
                seen += 1;
                if seen == 7 {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .expect("visit_entries");
        assert_eq!(seen, 7);
    }

    #[test]
    fn visit_entries_refuses_a_reversed_window() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr", 50);
        let err = engine
            .visit_entries(&realm, b"usr:z", b"usr:a", &mut |_, _| {
                std::ops::ControlFlow::Continue(())
            })
            .expect_err("a reversed window is an error, not a panic");
        assert!(matches!(err, StorageError::InvalidRange), "{err:?}");
    }

    /// A background walk reads a row once (#445): `get_uncached` answers what
    /// `get` answers — memtable overlay, tombstones and absent keys included —
    /// but leaves the hot tier and the block cache as they were.
    #[test]
    fn get_uncached_answers_like_get_and_caches_nothing() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "fam", 2_000);
        engine.flush_memtable().expect("flush");
        engine.delete(&realm, b"fam:00007").expect("delete");
        engine.put(&realm, b"fam:00009", b"new").expect("put");
        let before = engine.cache_footprint();

        let expected: [(&[u8], Option<&[u8]>); 6] = [
            (b"fam:00001", Some(b"v")),
            (b"fam:01999", Some(b"v")),
            (b"fam:00007", None),
            (b"fam:00009", Some(b"new")),
            (b"fam:zzzzz", None),
            (b"other", None),
        ];
        for (key, value) in expected {
            assert_eq!(
                engine.get_uncached(&realm, key).expect("get_uncached"),
                value.map(<[u8]>::to_vec),
                "{}",
                String::from_utf8_lossy(key)
            );
        }
        assert_eq!(
            engine.cache_footprint(),
            before,
            "(hot-tier entries, block-cache bytes): nothing was cached"
        );
        for (key, _) in expected {
            assert_eq!(
                engine.get_uncached(&realm, key).expect("get_uncached"),
                engine.get(&realm, key).expect("get"),
            );
        }
    }

    // ===== count_prefix / scan_prefix_paged tests (HEA-1616) =====

    fn put_prefixed(engine: &EmbeddedStorageEngine, realm: &RealmId, prefix: &str, n: usize) {
        for i in 0..n {
            let key = format!("{prefix}:{i:05}");
            engine
                .put(realm, key.as_bytes(), b"v")
                .expect("put in put_prefixed");
        }
    }

    #[test]
    fn count_prefix_zero_when_empty() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        let count = engine.count_prefix(&realm, b"usr:", 10_000).expect("count");
        assert_eq!(count, 0);
    }

    #[test]
    fn count_prefix_exact_count() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 7);
        let count = engine.count_prefix(&realm, b"usr:", 10_000).expect("count");
        assert_eq!(count, 7);
    }

    #[test]
    fn count_prefix_caps_at_cap() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        // Insert 20 items but cap at 10 — count must be capped.
        put_prefixed(&engine, &realm, "usr:", 20);
        let count = engine.count_prefix(&realm, b"usr:", 10).expect("count");
        assert_eq!(count, 10);
    }

    #[test]
    fn count_prefix_cap_boundary_exact() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 10);
        // Exactly cap many items — count must equal cap.
        let count = engine.count_prefix(&realm, b"usr:", 10).expect("count");
        assert_eq!(count, 10);
    }

    #[test]
    fn count_prefix_realm_isolation() {
        let (_dir, engine) = setup_engine();
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();
        put_prefixed(&engine, &realm_a, "usr:", 5);
        put_prefixed(&engine, &realm_b, "usr:", 99);
        // realm_a's count must not be affected by realm_b's data.
        let count = engine
            .count_prefix(&realm_a, b"usr:", 10_000)
            .expect("count");
        assert_eq!(count, 5);
    }

    #[test]
    fn scan_prefix_paged_offset_zero() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 15);
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 0, 5, 10_000)
            .expect("paged scan");
        assert_eq!(total, 15);
        assert_eq!(window.len(), 5);
    }

    #[test]
    fn scan_prefix_paged_offset_mid() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 15);
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 10, 5, 10_000)
            .expect("paged scan");
        assert_eq!(total, 15);
        assert_eq!(window.len(), 5);
    }

    #[test]
    fn scan_prefix_paged_offset_past_end() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 5);
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 100, 10, 10_000)
            .expect("paged scan");
        assert_eq!(total, 5, "total still reflects full count");
        assert!(window.is_empty(), "past-end offset returns no items");
    }

    #[test]
    fn scan_prefix_paged_last_page_partial() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 7);
        // Offset 5, limit 10 — only 2 items remain.
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 5, 10, 10_000)
            .expect("paged scan");
        assert_eq!(total, 7);
        assert_eq!(window.len(), 2);
    }

    #[test]
    fn scan_prefix_paged_empty_store() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 0, 10, 10_000)
            .expect("paged scan on empty store");
        assert_eq!(total, 0);
        assert_eq!(window, [] as [crate::storage::ScanEntry; 0]);
    }

    #[test]
    fn scan_prefix_paged_realm_isolation() {
        let (_dir, engine) = setup_engine();
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();
        put_prefixed(&engine, &realm_a, "usr:", 3);
        put_prefixed(&engine, &realm_b, "usr:", 50);
        let (window, total) = engine
            .scan_prefix_paged(&realm_a, b"usr:", 0, 100, 10_000)
            .expect("paged scan");
        assert_eq!(total, 3);
        assert_eq!(window.len(), 3);
    }

    #[test]
    fn scan_prefix_paged_total_is_capped() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 20);
        let cap = 10;
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 0, 5, cap)
            .expect("paged scan");
        assert_eq!(total, cap, "total must be capped at cap value");
        assert_eq!(window.len(), 5);
    }

    // ===== HEA-1622: two-phase paged scan (key-only count + bounded value scan) =====

    #[test]
    fn scan_prefix_paged_window_carries_values() {
        // Values must be present in the window even with the two-phase approach.
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        for i in 0..10u32 {
            let key = format!("usr:{i:04}");
            let val = format!("val-{i}");
            engine
                .put(&realm, key.as_bytes(), val.as_bytes())
                .expect("put");
        }
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 3, 4, 0)
            .expect("paged scan");
        assert_eq!(total, 10);
        assert_eq!(window.len(), 4);
        // Key ordering must be preserved and values must match keys.
        assert_eq!(window[0].key, b"usr:0003");
        assert_eq!(window[0].value, b"val-3");
        assert_eq!(window[3].key, b"usr:0006");
        assert_eq!(window[3].value, b"val-6");
    }

    #[test]
    fn scan_prefix_paged_last_window_bounded_correctly() {
        // Last page: window touches the end — win_end falls back to prefix_end.
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        for i in 0..7u32 {
            engine
                .put(&realm, format!("usr:{i:04}").as_bytes(), b"v")
                .expect("put");
        }
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 5, 10, 0)
            .expect("paged scan");
        assert_eq!(total, 7);
        assert_eq!(window.len(), 2);
        assert_eq!(window[0].key, b"usr:0005");
        assert_eq!(window[1].key, b"usr:0006");
    }

    // ===== HEA-1614: cap == 0 means "no ceiling" (exact total) =====

    #[test]
    fn count_prefix_cap_zero_means_uncapped() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 12);
        // `cap == 0` must report the exact count, not `min(12, 0) == 0`.
        let count = engine.count_prefix(&realm, b"usr:", 0).expect("count");
        assert_eq!(count, 12);
    }

    // ===== Directory-lock tests =====

    #[test]
    fn dir_lock_second_open_fails_with_already_locked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config1 = StorageConfig::test_config(dir.path().to_path_buf());
        let engine1 = EmbeddedStorageEngine::open(config1).expect("first open should succeed");

        // Second open on the same dir must fail.
        let config2 = StorageConfig::test_config(dir.path().to_path_buf());
        let err =
            EmbeddedStorageEngine::open(config2).expect_err("second open on same dir must fail");
        assert!(
            matches!(err, StorageError::AlreadyLocked { .. }),
            "expected AlreadyLocked, got: {err}"
        );

        // After the first engine is dropped the directory is unlocked.
        drop(engine1);
        let config3 = StorageConfig::test_config(dir.path().to_path_buf());
        EmbeddedStorageEngine::open(config3)
            .expect("open after drop of first engine should succeed");
    }

    #[test]
    fn scan_prefix_paged_cap_zero_reports_exact_total_above_default() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        // More than DEFAULT_COUNT_CAP (10_000) rows. `cap == 0` must NOT
        // truncate the reported total to 10_000 — the admin UI needs the true
        // count to page through the whole realm (HEA-1614 large-scale seeder).
        let n = 10_050usize;
        let puts: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
            .map(|i| (format!("usr:{i:06}").into_bytes(), b"v".to_vec()))
            .collect();
        engine
            .write_batch(&realm, &puts, &[])
            .expect("batch insert");
        let (window, total) = engine
            .scan_prefix_paged(&realm, b"usr:", 0, 25, 0)
            .expect("paged scan");
        assert_eq!(
            total, n as u64,
            "cap=0 must report the true total, not the 10k cap"
        );
        assert_eq!(window.len(), 25);
    }

    // ── list_realms (HEA-2131) ────────────────────────────────────────────────

    #[test]
    fn list_realms_empty_engine_returns_empty() {
        let (_dir, engine) = setup_engine();
        let realms = engine.list_realms().expect("list_realms");
        assert!(realms.is_empty(), "fresh engine must report no realms");
    }

    #[test]
    fn list_realms_returns_written_realms() {
        let (_dir, engine) = setup_engine();
        let r1 = RealmId::generate();
        let r2 = RealmId::generate();

        engine.put(&r1, b"k1", b"v1").expect("put r1");
        engine.put(&r2, b"k2", b"v2").expect("put r2");

        let mut realms = engine.list_realms().expect("list_realms");
        realms.sort();
        let mut expected = vec![r1.clone(), r2.clone()];
        expected.sort();
        assert_eq!(
            realms, expected,
            "list_realms must include all written realms"
        );
    }

    #[test]
    fn list_realms_includes_tombstone_only_realms() {
        // A realm where all keys are deleted still appears: scan on it returns empty
        // (correct), so Phase 1 of snapshot install calls write_batch with an empty
        // delete list (a no-op). The important invariant is it does NOT panic.
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        engine.put(&realm, b"k", b"v").expect("put");
        engine.delete(&realm, b"k").expect("delete");

        let realms = engine.list_realms().expect("list_realms");
        assert!(
            realms.contains(&realm),
            "a tombstone-only realm must still appear in list_realms"
        );
    }

    #[test]
    fn list_realms_sees_data_in_sst_after_flush() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Small flush threshold so writing a few entries triggers an SST flush.
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 1; // flush immediately
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        let r1 = RealmId::generate();
        let r2 = RealmId::generate();
        engine.put(&r1, b"k1", b"v1").expect("put r1");
        engine.put(&r2, b"k2", b"v2").expect("put r2");

        let mut realms = engine.list_realms().expect("list_realms after sst flush");
        realms.sort();
        let mut expected = vec![r1.clone(), r2.clone()];
        expected.sort();
        assert_eq!(
            realms, expected,
            "list_realms must include realms whose data flushed to SST files"
        );
    }

    /// Writes one realm of 4,000 rows, which spans many data blocks, and
    /// three realms of one row (one of them a tombstone only), flushes them
    /// to an SST, and returns every realm, sorted.
    fn write_one_big_and_three_small_realms(engine: &EmbeddedStorageEngine) -> Vec<RealmId> {
        let big = RealmId::new(uuid::Uuid::from_bytes([0x40; 16]));
        let small = [
            RealmId::new(uuid::Uuid::from_bytes([0x10; 16])),
            RealmId::new(uuid::Uuid::from_bytes([0x80; 16])),
            RealmId::new(uuid::Uuid::from_bytes([0xff; 16])),
        ];
        let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..4_000_u32)
            .map(|i| (format!("user:{i:08}").into_bytes(), vec![b'x'; 200]))
            .collect();
        engine.put_batch(&big, &rows).expect("put the big realm");
        for realm in &small {
            engine.put(realm, b"k", b"v").expect("put a small realm");
        }
        engine
            .delete(&small[2], b"k")
            .expect("tombstone-only realm");
        engine.flush_memtable().expect("flush");

        // The fixture spans many blocks: a walk of the big realm reads them all.
        let before = sst::data_block_reads();
        let end = keys_end(b"user:");
        assert_eq!(
            engine.scan(&big, b"user:", &end).expect("scan").len(),
            4_000
        );
        let realm_blocks = sst::data_block_reads() - before;
        assert!(
            realm_blocks >= 100,
            "the big realm should span many data blocks, read {realm_blocks}"
        );

        let mut expected = vec![big];
        expected.extend(small);
        expected.sort();
        expected
    }

    /// Asserts that `storage.list_realms()` names `expected` and reads at
    /// most two data blocks per realm.
    fn assert_list_realms_reads_one_block_per_realm(
        storage: &dyn StorageEngine,
        expected: &[RealmId],
    ) {
        let before = sst::data_block_reads();
        let mut realms = storage.list_realms().expect("list_realms");
        let reads = sst::data_block_reads() - before;
        realms.sort();
        assert_eq!(realms, expected, "every realm in the SST, and only those");
        assert!(
            reads <= 2 * expected.len() as u64,
            "list_realms read {reads} data blocks for {} realms",
            expected.len()
        );
    }

    /// #888: `list_realms` runs at every start with `HEARTH_KEK` set (the
    /// stored-key check). It read and decoded every record of every SST, so
    /// a start took time and heap in proportion to the store: 14 s and
    /// 2.6 GB of heap at 3M users. It must read about one data block per
    /// realm in each SST, not the realm's whole key range.
    #[test]
    fn list_realms_reads_one_block_per_realm_not_every_record() {
        let (_dir, engine) = setup_engine();
        let expected = write_one_big_and_three_small_realms(&engine);
        assert_list_realms_reads_one_block_per_realm(&engine, &expected);
    }

    /// #888: an online backup lists the realms of its read snapshot, which
    /// read every record of every SST the same way.
    #[test]
    fn snapshot_list_realms_reads_one_block_per_realm_not_every_record() {
        let (_dir, engine) = setup_engine();
        let expected = write_one_big_and_three_small_realms(&engine);
        let snapshot = engine
            .read_snapshot()
            .expect("snapshot")
            .expect("the embedded engine makes snapshots");
        assert_list_realms_reads_one_block_per_realm(&*snapshot, &expected);
    }

    /// The exclusive end of the keys that start with `prefix`.
    fn keys_end(prefix: &[u8]) -> Vec<u8> {
        let mut end = prefix.to_vec();
        if let Some(last) = end.last_mut() {
            *last += 1;
        }
        end
    }

    // ===== Releasing replaced SST reader lists =====

    /// Which compaction entry point a reclamation test drives.
    #[derive(Clone, Copy)]
    enum Compaction {
        /// `compact_ssts`, the periodic full merge.
        Full,
        /// `compact_partial`, the count-triggered size-tiered merge.
        Partial,
    }

    impl Compaction {
        /// Runs one compaction of this kind, returning how many SSTs it merged.
        fn run(self, engine: &EmbeddedStorageEngine) -> usize {
            match self {
                Self::Full => engine.compact_ssts(2).expect("compact_ssts"),
                Self::Partial => engine.compact_partial().expect("compact_partial"),
            }
        }
    }

    /// An engine holding `ssts` equally sized SSTs, one flush each, that only
    /// compacts when a test asks it to. Both compaction kinds merge all of
    /// them: the full merge needs two, and they form one size tier of at
    /// least `merge_min` = 2.
    fn engine_with_ssts(ssts: usize) -> (tempfile::TempDir, EmbeddedStorageEngine) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 1 << 20;
        config.compaction = CompactionConfig {
            enabled: false,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: 0,
            merge_min: 2,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let realm = RealmId::generate();
        for i in 0..ssts {
            engine
                .put(&realm, format!("key-{i}").as_bytes(), b"value")
                .expect("put");
            engine.flush_memtable().expect("flush");
        }
        assert_eq!(count_sst_files(dir.path()), ssts, "one SST per flush");
        (dir, engine)
    }

    /// How many memory maps this process still holds of SST files under
    /// `dir` that have been unlinked: the disk space a replaced reader list
    /// keeps allocated for as long as it lives.
    #[cfg(target_os = "linux")]
    fn unlinked_sst_maps(dir: &std::path::Path) -> usize {
        let dir = dir.canonicalize().expect("canonical data dir");
        let dir = dir.to_string_lossy();
        std::fs::read_to_string("/proc/self/maps")
            .expect("read /proc/self/maps")
            .lines()
            .filter(|line| {
                line.contains(dir.as_ref()) && line.contains(".sst") && line.ends_with("(deleted)")
            })
            .count()
    }

    /// A compaction replaces the reader list with one over its merged output,
    /// and the list it replaces maps every file it just unlinked. A reader
    /// pinned across that write stops the write releasing it, so the
    /// compaction must release it again before returning, once the reader
    /// has let go — as a flush does — rather than hold the unlinked files'
    /// disk space until the next write to the list.
    ///
    /// Exact when nothing else in the process pins, which nextest's
    /// process-per-test model provides. The reader thread outlives the
    /// compaction because a thread's exit pins it once more, to hand its
    /// deferred work to the collector, which could refuse the epoch advances
    /// the release needs.
    fn assert_compaction_releases_the_list_it_replaced(kind: Compaction) {
        use std::sync::mpsc;

        let (dir, engine) = engine_with_ssts(3);
        let engine = Arc::new(engine);

        let (pinned_tx, pinned_rx) = mpsc::channel();
        let (unpin_tx, unpin_rx) = mpsc::channel::<()>();
        let (unpinned_tx, unpinned_rx) = mpsc::channel();
        let (exit_tx, exit_rx) = mpsc::channel::<()>();
        let reader = std::thread::spawn({
            let engine = Arc::clone(&engine);
            move || {
                let pinned = engine.sst_readers.load();
                pinned_tx
                    .send(pinned.len())
                    .expect("compactor is listening");
                unpin_rx.recv().expect("compactor releases the reader");
                drop(pinned);
                unpinned_tx.send(()).expect("compactor is listening");
                exit_rx.recv().expect("compactor lets the reader exit");
            }
        });
        assert_eq!(pinned_rx.recv().expect("reader pinned"), 3);

        let data_dir = dir.path().to_path_buf();
        AFTER_COMPACTION_PUBLISH.with_borrow_mut(|hook| {
            *hook = Some(Box::new(move || {
                // The merged-away files are unlinked, and the replaced list,
                // held back by the pinned reader, still maps them.
                #[cfg(target_os = "linux")]
                assert!(
                    unlinked_sst_maps(&data_dir) > 0,
                    "precondition: the replaced list maps the unlinked inputs"
                );
                #[cfg(not(target_os = "linux"))]
                let _ = &data_dir;
                unpin_tx.send(()).expect("reader is waiting");
                unpinned_rx.recv().expect("reader unpinned");
            }));
        });
        let merged = kind.run(&engine);
        AFTER_COMPACTION_PUBLISH.with_borrow_mut(Option::take);

        assert_eq!(merged, 3, "the compaction merged every SST");
        assert_eq!(
            engine.sst_readers.retired_len(),
            0,
            "the reader-list cell still holds the list the compaction replaced"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            unlinked_sst_maps(dir.path()),
            0,
            "the compaction returned still mapping the SSTs it unlinked"
        );

        exit_tx.send(()).expect("reader is waiting to exit");
        reader.join().expect("reader thread");
    }

    /// `hearth_storage_sst_reader_bytes` is the heap the live SST readers
    /// hold. Flushes and compactions set it, so it follows the reader list
    /// (#445).
    #[test]
    #[allow(clippy::cast_precision_loss)] // test sizes are far below 2^52
    fn the_sst_reader_bytes_gauge_follows_the_live_reader_list() {
        let (_dir, engine) = engine_with_ssts(3);
        let live = |engine: &EmbeddedStorageEngine| {
            engine
                .sst_readers
                .load()
                .iter()
                .map(|r| r.resident_bytes())
                .sum::<usize>() as f64
        };
        let gauge = || crate::metrics::metrics().storage_sst_reader_bytes.get();

        let flushed = live(&engine);
        assert!(
            flushed > 0.0,
            "each SST holds a Bloom filter and a block index"
        );
        assert!(
            (gauge() - flushed).abs() < f64::EPSILON,
            "after the flushes"
        );

        assert_eq!(engine.compact_ssts(2).expect("compact"), 3);
        let compacted = live(&engine);
        assert!(
            (compacted - flushed).abs() > f64::EPSILON,
            "one merged SST replaced three"
        );
        assert!(
            (gauge() - compacted).abs() < f64::EPSILON,
            "after the compaction: gauge {}, readers {compacted}",
            gauge()
        );
    }

    #[test]
    fn compact_ssts_releases_the_reader_list_it_replaced_even_if_a_reader_held_it() {
        assert_compaction_releases_the_list_it_replaced(Compaction::Full);
    }

    #[test]
    fn compact_partial_releases_the_reader_list_it_replaced_even_if_a_reader_held_it() {
        assert_compaction_releases_the_list_it_replaced(Compaction::Partial);
    }

    /// A reader still pinned when a write's own release ran leaves the list
    /// that write replaced retired, and the list is written only by flushes
    /// and compactions. Every compaction wake — the periodic sweep and the
    /// count trigger, including one with nothing to merge — must release it,
    /// so an idle engine does not hold merged-away files mapped until its
    /// next write.
    fn assert_a_compaction_wake_releases_a_list_left_retired(kind: Compaction) {
        let (dir, engine) = engine_with_ssts(3);

        // Pinned on this thread across the whole compaction, so neither its
        // write nor anything it runs afterwards can release what it replaced.
        let pinned = engine.sst_readers.load();
        assert_eq!(
            kind.run(&engine),
            3,
            "the first compaction merged every SST"
        );
        drop(pinned);
        assert_eq!(
            engine.sst_readers.retired_len(),
            1,
            "precondition: the pinned reader kept the replaced list retired"
        );
        #[cfg(target_os = "linux")]
        assert!(
            unlinked_sst_maps(dir.path()) > 0,
            "precondition: the retired list maps the unlinked inputs"
        );

        assert_eq!(kind.run(&engine), 0, "one SST left: nothing to merge");
        assert_eq!(
            engine.sst_readers.retired_len(),
            0,
            "a compaction wake left a replaced reader list retired"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            unlinked_sst_maps(dir.path()),
            0,
            "a compaction wake left unlinked SSTs mapped"
        );
        #[cfg(not(target_os = "linux"))]
        let _ = &dir;
    }

    #[test]
    fn a_compact_ssts_wake_releases_a_reader_list_left_retired() {
        assert_a_compaction_wake_releases_a_list_left_retired(Compaction::Full);
    }

    #[test]
    fn a_compact_partial_wake_releases_a_reader_list_left_retired() {
        assert_a_compaction_wake_releases_a_list_left_retired(Compaction::Partial);
    }

    // ===== Keeping the readers of files already open (#445) =====

    /// `(SST number, reader id)` of each reader in the published list, newest
    /// first. Every open of a file gets a new reader id.
    fn open_readers(engine: &EmbeddedStorageEngine) -> Vec<(u64, Option<u64>)> {
        engine
            .sst_readers
            .load_full()
            .iter()
            .map(|r| (r.sst_number(), r.reader_id()))
            .collect()
    }

    /// #445: a flush rebuilt the reader list by opening every SST file again.
    /// Each flush built a new copy of every file's block index and Bloom
    /// filter, and the block cache lost every block it held, because blocks
    /// are keyed by reader. A flush must keep the readers it has and open only
    /// the file it wrote.
    #[test]
    fn a_flush_keeps_the_readers_of_files_already_open() {
        let (_dir, engine) = engine_with_ssts(2);
        let before = open_readers(&engine);

        engine
            .put(&RealmId::generate(), b"next", b"value")
            .expect("put");
        engine.flush_memtable().expect("flush");

        let after = open_readers(&engine);
        assert_eq!(after.len(), 3, "the flush added one SST");
        assert_eq!(
            after[1..],
            before[..],
            "a flush opened a file again that it already had open"
        );
    }

    /// The same for the flush a WAL rotation runs, the second flush path.
    #[test]
    fn a_rotation_flush_keeps_the_readers_of_files_already_open() {
        let (_dir, engine) = engine_with_ssts(2);
        let before = open_readers(&engine);

        engine
            .put(&RealmId::generate(), b"next", b"value")
            .expect("put");
        engine.wal.run_pre_rotate_fn().expect("rotation flush");

        let after = open_readers(&engine);
        assert_eq!(after.len(), 3, "the rotation flush added one SST");
        assert_eq!(
            after[1..],
            before[..],
            "a rotation flush opened a file again that it already had open"
        );
    }

    /// A partial compaction writes its output under the number of the run's
    /// oldest member, so the file behind that number changes. It must open
    /// that file, and keep the readers of the files outside the run.
    #[test]
    fn a_partial_compaction_opens_its_output_and_keeps_the_readers_outside_its_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 1 << 20;
        config.compaction = CompactionConfig {
            enabled: false,
            interval_secs: 0,
            min_sst_count: 2,
            max_sst_count: 0,
            merge_min: 2,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let realm = RealmId::generate();
        // The oldest SST holds 16 rows: a size tier of its own.
        for i in 0..16 {
            engine
                .put(&realm, format!("big-{i:02}").as_bytes(), b"value")
                .expect("put");
        }
        engine.flush_memtable().expect("flush");
        // Two SSTs of one row each: the run that the compaction merges.
        for key in [b"small-1", b"small-2"] {
            engine.put(&realm, key, b"value").expect("put");
            engine.flush_memtable().expect("flush");
        }
        let before = open_readers(&engine);

        assert_eq!(
            engine.compact_partial().expect("compact_partial"),
            2,
            "the two small SSTs form the run"
        );

        let after = open_readers(&engine);
        assert_eq!(after.len(), 2, "the run became one SST");
        assert_eq!(
            after[1], before[2],
            "a partial compaction opened a file again that is outside its run"
        );
        assert_eq!(
            after[0].0, before[1].0,
            "precondition: the output takes the number of the run's oldest member"
        );
        assert_ne!(
            after[0].1, before[1].1,
            "the compaction kept the reader of a file that it replaced"
        );
        let readers = engine.sst_readers.load_full();
        for key in [b"small-1", b"small-2"] {
            assert!(
                readers[0].get(&realm, key).expect("get").is_some(),
                "the reader at the output's number must read the output"
            );
        }
    }
}
