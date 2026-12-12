use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use fs2::FileExt as _;

use crate::core::{Clock, EpochCell, RealmId, SystemClock};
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

#[allow(clippy::cast_precision_loss)]
fn record_sst_readers(readers: &[Arc<SstReader>]) {
    let metrics = crate::metrics::metrics();
    metrics.storage_sst_files.set(readers.len() as f64);
    metrics
        .storage_sst_reader_bytes
        .set(readers.iter().map(|r| r.resident_bytes()).sum::<usize>() as f64);
}

pub(crate) struct PendingBatchHandle {
    pub(crate) am_leader: bool,
    pub(crate) ticket: u64,
}

const SNAPSHOT_RESTORE_MARKER: &str = "SNAPSHOT_RESTORE_IN_PROGRESS";

const SNAPSHOT_RESTORE_MARKER_TMP: &str = "SNAPSHOT_RESTORE_IN_PROGRESS.tmp";

pub type RestoreFinisher<'a> = &'a dyn Fn(&EmbeddedStorageEngine, &str) -> Result<(), String>;

static OPEN_DIRS: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

struct DirLockGuard(PathBuf);

impl Drop for DirLockGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = OPEN_DIRS.lock() {
            set.remove(&self.0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub wal_config: WalConfig,
    pub(crate) memtable_config: MemtableConfig,
    pub(crate) tiered_config: TieredConfig,
    pub allow_missing_keks: bool,
    pub compaction: CompactionConfig,
    pub dev_mode: bool,
    pub block_cache_bytes: usize,
    pub clock: Arc<dyn Clock>,
}

pub const DEFAULT_BLOCK_CACHE_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CompactionConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub min_sst_count: usize,
    pub max_sst_count: usize,
    pub merge_min: usize,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 3600,
            min_sst_count: 3,
            max_sst_count: 12,
            merge_min: 4,
        }
    }
}

impl StorageConfig {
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
            clock: Arc::new(SystemClock),
        }
    }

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
                promote_sample_rate: PRODUCTION_PROMOTE_SAMPLE_RATE,
                per_realm_metrics: true,
            },
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: false,
            block_cache_bytes: DEFAULT_BLOCK_CACHE_BYTES,
            clock: Arc::new(SystemClock),
        }
    }

    pub fn set_hot_tier_capacity(&mut self, capacity: usize) {
        self.tiered_config.hot_tier_capacity = capacity;
    }

    pub fn set_hot_tier_per_realm_metrics(&mut self, enabled: bool) {
        self.tiered_config.per_realm_metrics = enabled;
    }

    pub fn set_memtable_flush_bytes(&mut self, bytes: usize) {
        self.memtable_config.flush_threshold_bytes = bytes;
    }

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
                flush_threshold_bytes: 4 * 1024,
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
            clock: Arc::new(SystemClock),
        }
    }
}

pub struct EmbeddedStorageEngine {
    wal: Wal,
    active_memtable: Arc<Memtable>,
    sst_readers: Arc<EpochCell<Vec<Arc<SstReader>>>>,
    hot_tier: HotTier,
    data_dir: PathBuf,
    flush_lock: Arc<Mutex<()>>,
    compaction_lock: Mutex<()>,
    put_if_absent_lock: Mutex<()>,
    counter_lock: Mutex<()>,
    sst_counter: Arc<std::sync::atomic::AtomicU64>,
    fs: Arc<dyn Fs>,
    key_registry: Arc<KeyRegistry>,
    system_realm: RealmId,
    compaction: CompactionConfig,
    compaction_notify: Arc<tokio::sync::Notify>,
    compaction_records_written: Arc<std::sync::atomic::AtomicU64>,
    block_cache: Arc<crate::storage::block_cache::BlockCache>,
    allow_missing_keks: bool,
    clock: Arc<dyn Clock>,
    #[cfg(feature = "test-hooks")]
    post_ack_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(feature = "test-hooks")]
    pre_promote_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(any(test, feature = "test-hooks"))]
    pre_wal_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(feature = "test-hooks")]
    post_enqueue_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    _process_lock: DirLockGuard,
    _dir_lock: std::fs::File,
}

impl EmbeddedStorageEngine {
    pub fn open(config: StorageConfig) -> Result<Self, StorageError> {
        Self::open_with_fs(config, Arc::new(RealFs))
    }

    pub fn open_finishing_restore(
        config: StorageConfig,
        fs: Arc<dyn Fs>,
        finish: RestoreFinisher<'_>,
    ) -> Result<Self, StorageError> {
        Self::open_inner(config, fs, Some(finish))
    }

    pub fn open_with_fs(config: StorageConfig, fs: Arc<dyn Fs>) -> Result<Self, StorageError> {
        Self::open_inner(config, fs, None)
    }

    #[allow(clippy::too_many_lines)]
    fn open_inner(
        config: StorageConfig,
        fs: Arc<dyn Fs>,
        finish: Option<RestoreFinisher<'_>>,
    ) -> Result<Self, StorageError> {
        fs.create_dir_all(&config.data_dir)?;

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

        super::format::check_or_init(&config.data_dir, fs.as_ref())?;

        let key_registry = Arc::new(KeyRegistry::load_with_fs(
            &config.data_dir,
            Arc::clone(&fs),
            config.dev_mode,
        )?);

        let system_realm = RealmId::new(
            uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").map_err(|_| {
                StorageError::Crypto {
                    reason: "failed to parse system realm UUID".to_string(),
                }
            })?,
        );

        key_registry.ensure_kek_for_realm(&system_realm)?;
        let system_kek = key_registry
            .get_kek_for_realm(&system_realm)
            .ok_or_else(|| StorageError::Crypto {
                reason: "failed to get system KEK".to_string(),
            })?;
        let system_kek_id = key_registry.kek_id_for_realm(&system_realm);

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

        let mut sst_paths: Vec<(PathBuf, u64)> = fs
            .read_dir(&config.data_dir)?
            .into_iter()
            .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
            .filter_map(|p| {
                let num = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
                Some((p, num))
            })
            .collect();
        sst_paths.sort_by_key(|(_, num)| std::cmp::Reverse(*num));

        let block_cache = Arc::new(crate::storage::block_cache::BlockCache::new(
            config.block_cache_bytes,
        ));

        let mut sst_readers = Vec::new();
        let mut max_sst_num: u64 = 0;
        for (path, sst_num) in &sst_paths {
            let (kek_id, enc_header) = sst::read_encryption_header(path, &*fs)?;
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
        {
            let replay_ssts = Arc::new(sst_readers.clone());
            let ssts = || Arc::clone(&replay_ssts);
            for entry in &entries {
                key_count::replay_counted(&memtable, &ssts, entry)?;
            }
        }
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

        let active_memtable = Arc::new(memtable);
        record_sst_readers(&sst_readers);
        let sst_readers = Arc::new(EpochCell::from_pointee(sst_readers));
        let flush_lock = Arc::new(Mutex::new(()));
        let sst_counter = Arc::new(std::sync::atomic::AtomicU64::new(max_sst_num + 1));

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
                cb_sst_readers.reclaim();
                if flushed {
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
            clock: config.clock,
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

    #[cfg(feature = "test-hooks")]
    pub fn set_post_ack_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.post_ack_hook.lock() {
            *slot = Some(hook);
        }
    }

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

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_pre_wal_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.pre_wal_hook.lock() {
            *slot = Some(hook);
        }
    }

    #[cfg(feature = "test-hooks")]
    pub fn set_post_enqueue_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.post_enqueue_hook.lock() {
            *slot = Some(hook);
        }
    }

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

    #[cfg(feature = "test-hooks")]
    pub fn set_pre_promote_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut slot) = self.pre_promote_hook.lock() {
            *slot = Some(hook);
        }
    }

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

    fn flush_if_full(&self) -> Result<(), StorageError> {
        self.flush_active(true)
    }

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

    fn trigger_flush(&self) -> Result<(), StorageError> {
        self.flush_active(false)
    }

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

    fn flush_holding_lock(&self) -> Result<(), StorageError> {
        let flushed = self.active_memtable.flush_streaming(|map| {
            let sst_num = self
                .sst_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sst_path = self.data_dir.join(format!("{sst_num:06}.sst"));

            let system_kek = self
                .key_registry
                .get_kek_for_realm(&self.system_realm)
                .ok_or_else(|| StorageError::Crypto {
                    reason: "system KEK not found".to_string(),
                })?;
            let system_kek_id = self.key_registry.kek_id_for_realm(&self.system_realm);
            let dek = encryption::generate_dek()?;
            let enc_header = encryption::wrap_dek(&dek, &system_kek, system_kek_id)?;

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

            let open = self.sst_readers.load_full();
            let rebuilt_readers = self.reload_sst_readers(&open)?;
            drop(open);
            let live_count = rebuilt_readers.len();
            record_sst_readers(&rebuilt_readers);
            self.sst_readers.store(Arc::new(rebuilt_readers));

            if self.compaction.max_sst_count > 0 && live_count >= self.compaction.max_sst_count {
                self.compaction_notify.notify_one();
            }

            Ok(())
        })?;

        self.sst_readers.reclaim();
        if flushed {
            super::heap::release_free_heap();
        }

        Ok(())
    }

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

    pub fn compaction_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.compaction_notify)
    }

    #[must_use]
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    #[must_use]
    pub fn sealed_files(&self) -> crate::storage::SealedFiles {
        crate::storage::SealedFiles::new(
            Arc::clone(&self.fs),
            Arc::clone(&self.key_registry),
            self.system_realm.clone(),
        )
    }

    #[cfg(test)]
    pub(crate) fn compaction_records_written(&self) -> u64 {
        self.compaction_records_written
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn engage_wal_fence_for_test(&self) {
        self.wal.engage_fence("test_fault");
    }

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

    #[cfg(test)]
    pub(crate) fn put_without_count_for_test(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) {
        self.active_memtable
            .put(realm_id, key, value)
            .expect("memtable put");
        self.hot_tier.invalidate(realm_id, key);
    }

    #[cfg(test)]
    pub(crate) fn cache_footprint(&self) -> (usize, usize) {
        (self.hot_tier.len(), self.block_cache.resident_bytes())
    }

    pub fn wal_sync_count(&self) -> u64 {
        self.wal.sync_count()
    }

    pub fn wal_commit_profile(&self) -> crate::storage::wal::CommitProfileSnapshot {
        self.wal.commit_profile()
    }
}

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
    all_sst_paths.sort_by_key(|(_, num)| std::cmp::Reverse(*num));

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
    pub fn compact_ssts(&self, min_sst_count: usize) -> Result<usize, StorageError> {
        let started = std::time::Instant::now();
        let result = self.compact_ssts_unrecorded(min_sst_count);
        crate::metrics::metrics().record_compaction(
            crate::metrics::CompactionKindLabel::Full,
            result.as_ref().map(|merged| *merged).map_err(|_| ()),
            started.elapsed(),
            self.clock.now(),
        );
        result
    }

    fn compact_ssts_unrecorded(&self, min_sst_count: usize) -> Result<usize, StorageError> {
        self.sst_readers.reclaim();

        let Ok(_compaction_guard) = self.compaction_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "compaction mutex poisoned",
            )));
        };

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

        let old_sst_nums: Vec<u64> = sst_readers.iter().map(|r| r.sst_number()).collect();

        let readers_oldest_first: Vec<&SstReader> =
            sst_readers.iter().rev().map(Arc::as_ref).collect();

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

        sst::compact_with_fs(
            &readers_oldest_first,
            &tmp_path,
            &*self.fs,
            sst_num,
            &dek,
            &enc_header,
        )?;

        drop(sst_readers);

        let Ok(commit_guard) = self.flush_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "flush mutex poisoned",
            )));
        };

        self.fs.rename(&tmp_path, &final_path)?;
        self.fs.sync_dir(&self.data_dir)?;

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
        self.fs.sync_dir(&self.data_dir)?;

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
        self.sst_readers.reclaim();
        super::heap::release_free_heap();

        Ok(input_count)
    }

    pub fn compact_partial(&self) -> Result<usize, StorageError> {
        let started = std::time::Instant::now();
        let result = self.compact_partial_unrecorded();
        crate::metrics::metrics().record_compaction(
            crate::metrics::CompactionKindLabel::Partial,
            result.as_ref().map(|merged| *merged).map_err(|_| ()),
            started.elapsed(),
            self.clock.now(),
        );
        result
    }

    fn compact_partial_unrecorded(&self) -> Result<usize, StorageError> {
        self.sst_readers.reclaim();

        let merge_min = self.compaction.merge_min.max(2);

        let Ok(_compaction_guard) = self.compaction_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "compaction mutex poisoned",
            )));
        };

        let sst_readers = self.sst_readers.load_full();
        let Some((start, end)) = select_partial_run(&sst_readers, merge_min) else {
            return Ok(0);
        };

        let run = &sst_readers[start..=end];
        let target_num = run[run.len() - 1].sst_number();
        let other_nums: Vec<u64> = run[..run.len() - 1]
            .iter()
            .map(|r| r.sst_number())
            .collect();
        let input_count = run.len();

        let inputs_oldest_first: Vec<&SstReader> = run.iter().rev().map(Arc::as_ref).collect();

        let drop_tombstones = end == sst_readers.len() - 1;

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

        drop(sst_readers);

        let Ok(commit_guard) = self.flush_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "flush mutex poisoned",
            )));
        };

        self.fs.rename(&tmp_path, &final_path)?;
        self.fs.sync_dir(&self.data_dir)?;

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
        self.fs.sync_dir(&self.data_dir)?;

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
        self.sst_readers.reclaim();
        super::heap::release_free_heap();

        Ok(input_count)
    }
}

#[cfg(test)]
thread_local! {
    static AFTER_COMPACTION_PUBLISH: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_after_compaction_publish_hook() {
    AFTER_COMPACTION_PUBLISH.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

fn select_partial_run(readers: &[Arc<SstReader>], merge_min: usize) -> Option<(usize, usize)> {
    let counts: Vec<u32> = readers.iter().map(|r| r.entry_count()).collect();
    select_tier_run(&counts, merge_min)
}

fn select_tier_run(counts: &[u32], merge_min: usize) -> Option<(usize, usize)> {
    const SIZE_TIER_RATIO: f64 = 2.0;

    let size = |k: usize| f64::from(counts[k].max(1));
    let n = counts.len();
    for i in 0..n {
        let (mut lo, mut hi, mut counted) = (size(i), size(i), 1usize);
        let mut j = i;
        while j + 1 < n {
            let next = size(j + 1);
            if next * SIZE_TIER_RATIO < lo {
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

        if let Some(arc_val) = self.hot_tier.get(realm_id, key) {
            metrics.inc_get_hot_hit();
            return Ok(Some(arc_val.to_vec()));
        }

        let started = std::time::Instant::now();

        let fill = self.hot_tier.begin_fill(realm_id, key);

        match self.active_memtable.get_entry(realm_id, key) {
            Some(MemtableValue::Data(data)) => {
                #[cfg(feature = "test-hooks")]
                self.run_pre_promote_hook();
                self.hot_tier.promote(fill, realm_id, key, &data);
                metrics.record_get_fallthrough("memtable_hit", started.elapsed(), 0);
                return Ok(Some(data));
            }
            Some(MemtableValue::Tombstone) => {
                metrics.record_get_fallthrough("miss", started.elapsed(), 0);
                return Ok(None);
            }
            None => {}
        }

        let sst_readers = self.sst_readers.load_full();
        let mut ssts_probed: u64 = 0;
        for reader in sst_readers.iter() {
            ssts_probed += 1;
            if let Some(value) = reader.get(realm_id, key)? {
                match value {
                    MemtableValue::Data(data) => {
                        #[cfg(feature = "test-hooks")]
                        self.run_pre_promote_hook();
                        self.hot_tier.promote(fill, realm_id, key, &data);
                        metrics.record_get_fallthrough("sst_hit", started.elapsed(), ssts_probed);
                        return Ok(Some(data));
                    }
                    MemtableValue::Tombstone => {
                        metrics.record_get_fallthrough("miss", started.elapsed(), ssts_probed);
                        return Ok(None);
                    }
                }
            }
        }

        metrics.record_get_fallthrough("miss", started.elapsed(), ssts_probed);
        Ok(None)
    }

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
        if key_count::is_counter_key(key) {
            return Ok(());
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["put"])
            .start_timer();

        let entry = WalEntry {
            timestamp: self.clock.now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Put,
            key: key.to_vec(),
            value: value.to_vec(),
        };

        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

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

        self.flush_after_write()?;

        Ok(())
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        if key_count::is_counter_key(key) {
            return Ok(());
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["delete"])
            .start_timer();

        let entry = WalEntry {
            timestamp: self.clock.now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Delete,
            key: key.to_vec(),
            value: vec![],
        };

        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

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

        self.flush_after_write()?;

        Ok(())
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        if let Some((entries, _)) = key_count::without_counter_keys(entries, &[]) {
            return self.put_batch(realm_id, &entries);
        }

        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["put_batch"])
            .start_timer();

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
            timestamp: self.clock.now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: payload,
        };
        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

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

        self.flush_after_write()?;

        Ok(())
    }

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
            timestamp: self.clock.now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: payload,
        };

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
                self.flush_after_write()?;
                Ok(StorageDurabilityHandle(
                    StorageDurabilityHandleKind::Immediate,
                ))
            }
            WalDurabilityHandle::Pending { am_leader, ticket } => Ok(StorageDurabilityHandle(
                StorageDurabilityHandleKind::Pending(PendingBatchHandle { am_leader, ticket }),
            )),
        }
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        let pending = match handle.0 {
            StorageDurabilityHandleKind::Immediate => return Ok(()),
            StorageDurabilityHandleKind::Pending(p) => p,
        };

        let wal_result = self.wal.await_entry_durable(
            WalDurabilityHandle::Pending {
                am_leader: pending.am_leader,
                ticket: pending.ticket,
            },
            || self.trigger_flush(),
        );

        if wal_result.is_ok() {
            self.flush_after_write()?;
        }

        wal_result
    }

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
        if puts.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        if let Some((puts, deletes)) = key_count::without_counter_keys(puts, deletes) {
            return self.write_batch(realm_id, &puts, &deletes);
        }

        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["write_batch"])
            .start_timer();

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
            timestamp: self.clock.now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: payload,
        };
        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

        self.wal.append_applying(
            &wal_entry,
            || {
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

        self.flush_after_write()?;

        Ok(())
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["scan"])
            .start_timer();

        let memtable_entries = self.active_memtable.iter_realm_range(realm_id, start, end);

        let mut merged: std::collections::BTreeMap<Vec<u8>, MemtableValue> =
            std::collections::BTreeMap::new();

        let sst_readers = self.sst_readers.load_full();
        for reader in sst_readers.iter().rev() {
            let entries = reader.range_scan(realm_id, start, end)?;
            for (key, value) in entries {
                merged.insert(key, value);
            }
        }

        for (key, value) in memtable_entries {
            merged.insert(key, value);
        }

        let result = merged
            .into_iter()
            .filter_map(|(key, value)| match value {
                MemtableValue::Data(data) => Some(ScanEntry { key, value: data }),
                MemtableValue::Tombstone => None,
            })
            .collect();

        Ok(result)
    }

    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::storage::StorageError> {
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["scan_keys"])
            .start_timer();

        let memtable_keys = self
            .active_memtable
            .iter_realm_range_keys(realm_id, start, end);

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

    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<(), StorageError> {
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["visit_keys"])
            .start_timer();

        let maps = self.active_memtable.maps();
        let sst_readers = self.sst_readers.load_full();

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
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let _timer = crate::metrics::metrics()
            .storage_operation_duration_seconds
            .with_label_values(&["visit_entries"])
            .start_timer();

        let maps = self.active_memtable.maps();
        let sst_readers = self.sst_readers.load_full();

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

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        let mut realms = std::collections::BTreeSet::new();

        for realm_id in self.active_memtable.list_realm_ids() {
            realms.insert(realm_id);
        }

        let sst_readers = self.sst_readers.load_full();
        for reader in sst_readers.iter() {
            realms.extend(reader.realm_ids()?);
        }

        Ok(realms.into_iter().collect())
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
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
        assert_eq!(
            engine.get(&realm, b"jti").expect("get"),
            Some(b"1".to_vec())
        );
    }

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

    #[test]
    fn torn_sst_body_write_does_not_brick_the_data_directory() {
        use crate::storage::fs::{Fs, FsFile, RealFs};
        use std::io;
        use std::path::{Path, PathBuf};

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

        let realm_c = RealmId::generate();
        assert_eq!(engine.get(&realm_c, b"shared_key").expect("get c"), None);
    }

    #[test]
    fn engine_wal_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        {
            let config = StorageConfig::test_config(dir.path().to_path_buf());
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            engine.put(&realm, b"durable1", b"val1").expect("put");
            engine.put(&realm, b"durable2", b"val2").expect("put");
            engine.delete(&realm, b"durable2").expect("delete");
        }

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

        let config = StorageConfig {
            data_dir: dir.path().to_path_buf(),
            wal_config: WalConfig {
                max_size: 64 * 1024 * 1024,
                sync_mode: SyncMode::None,
            },
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 100,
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
            clock: Arc::new(SystemClock),
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        for i in 0u32..20 {
            let key = format!("key-{i:04}");
            let val = format!("val-{i:04}");
            engine
                .put(&realm, key.as_bytes(), val.as_bytes())
                .expect("put");
        }

        let sst_count = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert!(sst_count > 0, "flush should have created SST files");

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
                flush_threshold_bytes: 256,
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
            clock: Arc::new(SystemClock),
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

    #[test]
    fn a_flush_for_a_full_memtable_skips_one_that_another_flush_emptied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let engine =
            EmbeddedStorageEngine::open(StorageConfig::test_config(dir.path().to_path_buf()))
                .expect("open");

        engine
            .put(&realm, b"since", b"the other flush")
            .expect("put");
        assert!(!engine.active_memtable.should_flush());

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
            memtable_config: MemtableConfig {
                flush_threshold_bytes: 64 * 1024 * 1024,
            },
            tiered_config: TieredConfig::default(),
            allow_missing_keks: false,
            compaction: CompactionConfig::default(),
            dev_mode: true,
            block_cache_bytes: 4 * 1024 * 1024,
            clock: Arc::new(SystemClock),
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

    #[test]
    fn a_narrow_scan_does_not_slow_down_as_the_memtable_grows() {
        use std::time::{Duration, Instant};

        fn engine_with_rows(rows: u32) -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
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

    #[test]
    fn engine_cold_promotes_to_hot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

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
                clock: Arc::new(SystemClock),
            };
            let engine = EmbeddedStorageEngine::open(config).expect("open");

            for i in 0u32..10 {
                let key = format!("cold-{i:04}");
                engine
                    .put(&realm, key.as_bytes(), b"cold-value")
                    .expect("put");
            }
        }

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
                clock: Arc::new(SystemClock),
            };
            let engine = EmbeddedStorageEngine::open(config).expect("reopen");

            assert!(
                !engine.hot_tier.contains(&realm, b"cold-0000"),
                "hot tier should be empty on fresh open"
            );

            let val = engine.get(&realm, b"cold-0000").expect("cold read");
            assert_eq!(val, Some(b"cold-value".to_vec()));

            assert!(
                engine.hot_tier.contains(&realm, b"cold-0000"),
                "cold read should promote to hot tier"
            );

            let val2 = engine.get(&realm, b"cold-0000").expect("hot read");
            assert_eq!(val2, Some(b"cold-value".to_vec()));
        }
    }

    #[test]
    fn dev_hot_tier_capacity_override_forces_misses_but_stays_correct() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

        let mut config = StorageConfig::dev(dir.path().to_path_buf());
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

        assert!(
            engine.hot_tier.len() <= 16,
            "hot tier ({}) must stay within the overridden capacity",
            engine.hot_tier.len()
        );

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
            clock: Arc::new(SystemClock),
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        engine.put(&realm, b"aaa", b"sst-val").expect("put");
        engine.put(&realm, b"bbb", b"sst-val").expect("put");
        engine.put(&realm, b"ccc", b"sst-val").expect("put");

        engine.put(&realm, b"ddd", b"mem-val").expect("put");
        engine.put(&realm, b"eee", b"mem-val").expect("put");

        assert!(
            !engine.sst_readers.load().is_empty(),
            "flush threshold must have produced ≥1 SST so the scan actually spans layers"
        );

        let results = engine.scan(&realm, b"aaa", b"fff").expect("scan");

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

        for window in results.windows(2) {
            assert!(
                window[0].key <= window[1].key,
                "scan results should be sorted: {:?} > {:?}",
                window[0].key,
                window[1].key
            );
        }
    }

    #[test]
    fn engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<EmbeddedStorageEngine>();
    }

    #[test]
    fn engine_refuses_to_start_with_missing_keks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();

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
                clock: Arc::new(SystemClock),
            };
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            for i in 0u32..5 {
                engine
                    .put(&realm, format!("k-{i}").as_bytes(), b"v")
                    .expect("put");
            }
        }

        std::fs::remove_file(dir.path().join("hearth.keys")).expect("remove keys");
        std::fs::remove_file(dir.path().join("hearth.wal")).expect("remove wal");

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
            clock: Arc::new(SystemClock),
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
                clock: Arc::new(SystemClock),
            };
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            for i in 0u32..5 {
                engine
                    .put(&realm, format!("k-{i}").as_bytes(), b"v")
                    .expect("put");
            }
        }

        std::fs::remove_file(dir.path().join("hearth.keys")).expect("remove keys");
        std::fs::remove_file(dir.path().join("hearth.wal")).expect("remove wal");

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
            clock: Arc::new(SystemClock),
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open with allow_missing_keks");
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

        engine.put(&realm, b"flush-a", b"x").expect("put");
        engine.put(&realm, b"flush-b", b"x").expect("put");

        let compacted = engine.compact_ssts(2).expect("compact");
        assert!(compacted > 0, "should have compacted at least 2 SSTs");

        let readers = engine.sst_readers.load();
        assert_eq!(readers.len(), 1, "should be 1 SST after compaction");
        for (_key, value) in readers[0].iter_all().expect("iter_all") {
            assert!(
                !matches!(value, MemtableValue::Tombstone),
                "compacted SST must contain zero tombstones"
            );
        }

        for i in 0u32..10 {
            assert_eq!(
                engine
                    .get(&realm, format!("k-{i:04}").as_bytes())
                    .expect("get"),
                None,
                "deleted key k-{i:04} must not be reachable after compaction"
            );
        }

        for i in 10u32..20 {
            assert_eq!(
                engine
                    .get(&realm, format!("k-{i:04}").as_bytes())
                    .expect("get"),
                Some(format!("val-{i:04}").into_bytes()),
            );
        }
    }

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

        let err = engine.compact_ssts(2);
        assert!(
            err.is_err(),
            "compaction must fail the commit when an input SST cannot be unlinked"
        );

        assert_eq!(
            engine
                .get(&realm, b"doomed")
                .expect("get after failed compaction"),
            None,
            "a failed unlink must not resurrect the deleted key"
        );
        assert_eq!(
            engine.get(&realm, b"live").expect("get live"),
            Some(b"present".to_vec()),
            "live key must survive the failed compaction"
        );
    }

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

        let err = engine.compact_ssts(2);
        assert!(
            err.is_err(),
            "compaction must fail the commit when an input SST unlink fails mid-loop"
        );

        assert_eq!(
            engine.get(&realm, b"doomed").expect("get after abort"),
            None,
            "in-memory reader set must keep the delete after a mid-loop abort"
        );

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

    fn count_sst_files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count()
    }

    #[test]
    fn partial_compaction_bounds_sst_count_and_preserves_keys() {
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
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        let value = vec![b'x'; 80];

        engine
            .put(&realm, b"aaa-oldest-marker", b"oldest-value")
            .expect("put marker");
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
            if count_sst_files(dir.path()) >= 8 {
                engine.compact_partial().expect("compact_partial");
            }
            max_live = max_live.max(count_sst_files(dir.path()));
        }

        assert!(
            max_live <= 24,
            "partial compaction must cap SST fan-out at a small constant, peaked at {max_live}"
        );

        loop {
            if engine.compact_partial().expect("drain compact_partial") == 0 {
                break;
            }
        }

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
        assert_eq!(
            engine.get(&realm, b"aaa-doomed").expect("get doomed"),
            None,
            "partial compaction must not resurrect a deleted key"
        );
    }

    #[allow(clippy::cast_precision_loss, clippy::similar_names)]
    #[test]
    fn partial_compaction_bounds_write_amplification_vs_full_merge() {
        fn write_amp(n: u32, size_tiered: bool) -> u64 {
            const TRIGGER: usize = 8;

            let dir = tempfile::tempdir().expect("tempdir");
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
            config.memtable_config.flush_threshold_bytes = 50;
            config.compaction = CompactionConfig {
                enabled: true,
                interval_secs: 0,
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
                while count_sst_files(dir.path()) >= TRIGGER {
                    let merged = if size_tiered {
                        engine.compact_partial().expect("compact_partial")
                    } else {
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

        let partial_amp_n = partial_n as f64 / f64::from(N);
        let partial_amp_2n = partial_2n as f64 / f64::from(N2);
        let full_amp_n = full_n as f64 / f64::from(N);
        let full_amp_2n = full_2n as f64 / f64::from(N2);

        assert!(
            full_amp_2n >= full_amp_n * 1.5,
            "full-merge-on-trigger should show super-linear (quadratic) write amp: \
             amp(N)={full_amp_n:.2} amp(2N)={full_amp_2n:.2}"
        );

        assert!(
            partial_amp_2n <= partial_amp_n * 1.4,
            "size-tiered partial compaction must keep write amp ~flat (sub-quadratic): \
             amp(N)={partial_amp_n:.2} amp(2N)={partial_amp_2n:.2}"
        );

        assert!(
            partial_2n * 2 <= full_2n,
            "size-tiered partial compaction should rewrite far fewer records than \
             full-merge-on-trigger at 2N: partial={partial_2n} full={full_2n}"
        );
    }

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
            let is_merge_tmp = path.extension().is_some_and(|e| e == "tmp");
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
            let guard = engine.flush_lock.try_lock();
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

        assert!(
            comp_reached_rx
                .recv_timeout(std::time::Duration::from_millis(500))
                .is_err(),
            "compact_ssts reached its merge while a flush held flush_lock — \
             snapshot/alloc is not ordered against flushes (HEA-1937 F1)"
        );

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
    }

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
            clock: Arc::new(SystemClock),
        };

        {
            let engine = EmbeddedStorageEngine::open(config).expect("open");
            for i in 0u32..5 {
                engine
                    .put(&realm, format!("k-{i}").as_bytes(), sentinel)
                    .expect("put");
            }
            assert_eq!(
                engine.get(&realm, b"k-0").expect("get"),
                Some(sentinel.to_vec()),
                "sentinel must be readable through the engine"
            );
        }

        let sst_files: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .collect();
        assert!(
            !sst_files.is_empty(),
            "expected at least one SST file after flush"
        );

        for entry in &sst_files {
            let raw = std::fs::read(entry.path()).expect("read sst");
            assert!(
                !raw.windows(sentinel.len()).any(|w| w == sentinel),
                "SST file {:?} contains plaintext sentinel — encryption-at-rest not working",
                entry.path()
            );
        }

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

        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "two successive gets should return the same Arc allocation"
        );
        assert_eq!(&*first, b"data" as &[u8]);
    }

    #[test]
    fn wal_rotation_flushes_memtable_to_sst_before_truncating() {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let big_val = vec![0xABu8; 512];

        {
            let mut config = StorageConfig::test_config(dir.path().to_path_buf());
            config.wal_config.max_size = 4 * 1024;
            let engine = EmbeddedStorageEngine::open(config).expect("open");

            for i in 0u32..16 {
                engine
                    .put(&realm, format!("rot-key-{i:04}").as_bytes(), &big_val)
                    .expect("put");
            }

            assert!(
                !engine.sst_readers.load().is_empty(),
                "WAL rotation must have triggered a memtable flush → at least one SST must exist"
            );
        }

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

    #[test]
    fn tier_run_counts_only_near_equal_ssts_and_takes_in_small_ones() {
        assert_eq!(select_tier_run(&[10; 5], 4), Some((0, 4)));
        let segment_newest_first = [30, 79, 293, 293, 293];
        let two_segments: Vec<u32> = segment_newest_first.repeat(2);
        assert_eq!(select_tier_run(&two_segments, 4), Some((2, 9)));
        assert_eq!(select_tier_run(&segment_newest_first, 4), None);
        assert_eq!(select_tier_run(&[100, 100, 100, 400, 400], 4), None);
        assert_eq!(select_tier_run(&[100, 100, 100, 100, 400], 4), Some((0, 3)));
        assert_eq!(
            select_tier_run(&[100, 100, 100, 400, 400, 400, 400], 4),
            Some((3, 6))
        );
        assert_eq!(select_tier_run(&[100, 10, 10, 10, 10], 4), Some((1, 4)));
        assert_eq!(select_tier_run(&[], 4), None);
    }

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
            interval_secs: 0,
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
        let keys = engine.scan_keys(&realm, b"", b"").expect("scan_keys");
        assert_eq!(keys, [] as [std::vec::Vec<u8>; 0]);
    }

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

        let inner = visited_entries(&engine, &realm, b"usr:0100", b"usr:0200");
        let expected: Vec<(Vec<u8>, Vec<u8>)> = model
            .range(b"usr:0100".to_vec()..b"usr:0200".to_vec())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(inner, expected);
    }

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
        put_prefixed(&engine, &realm, "usr:", 20);
        let count = engine.count_prefix(&realm, b"usr:", 10).expect("count");
        assert_eq!(count, 10);
    }

    #[test]
    fn count_prefix_cap_boundary_exact() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 10);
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

    #[test]
    fn scan_prefix_paged_window_carries_values() {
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
        assert_eq!(window[0].key, b"usr:0003");
        assert_eq!(window[0].value, b"val-3");
        assert_eq!(window[3].key, b"usr:0006");
        assert_eq!(window[3].value, b"val-6");
    }

    #[test]
    fn scan_prefix_paged_last_window_bounded_correctly() {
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

    #[test]
    fn count_prefix_cap_zero_means_uncapped() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
        put_prefixed(&engine, &realm, "usr:", 12);
        let count = engine.count_prefix(&realm, b"usr:", 0).expect("count");
        assert_eq!(count, 12);
    }

    #[test]
    fn dir_lock_second_open_fails_with_already_locked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config1 = StorageConfig::test_config(dir.path().to_path_buf());
        let engine1 = EmbeddedStorageEngine::open(config1).expect("first open should succeed");

        let config2 = StorageConfig::test_config(dir.path().to_path_buf());
        let err =
            EmbeddedStorageEngine::open(config2).expect_err("second open on same dir must fail");
        assert!(
            matches!(err, StorageError::AlreadyLocked { .. }),
            "expected AlreadyLocked, got: {err}"
        );

        drop(engine1);
        let config3 = StorageConfig::test_config(dir.path().to_path_buf());
        EmbeddedStorageEngine::open(config3)
            .expect("open after drop of first engine should succeed");
    }

    #[test]
    fn scan_prefix_paged_cap_zero_reports_exact_total_above_default() {
        let (_dir, engine) = setup_engine();
        let realm = RealmId::generate();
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
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 1;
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

    #[test]
    fn list_realms_reads_one_block_per_realm_not_every_record() {
        let (_dir, engine) = setup_engine();
        let expected = write_one_big_and_three_small_realms(&engine);
        assert_list_realms_reads_one_block_per_realm(&engine, &expected);
    }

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

    fn keys_end(prefix: &[u8]) -> Vec<u8> {
        let mut end = prefix.to_vec();
        if let Some(last) = end.last_mut() {
            *last += 1;
        }
        end
    }

    #[derive(Clone, Copy)]
    enum Compaction {
        Full,
        Partial,
    }

    impl Compaction {
        fn run(self, engine: &EmbeddedStorageEngine) -> usize {
            match self {
                Self::Full => engine.compact_ssts(2).expect("compact_ssts"),
                Self::Partial => engine.compact_partial().expect("compact_partial"),
            }
        }
    }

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

    #[test]
    #[allow(clippy::cast_precision_loss)]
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

    fn assert_a_compaction_wake_releases_a_list_left_retired(kind: Compaction) {
        let (dir, engine) = engine_with_ssts(3);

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

    fn open_readers(engine: &EmbeddedStorageEngine) -> Vec<(u64, Option<u64>)> {
        engine
            .sst_readers
            .load_full()
            .iter()
            .map(|r| (r.sst_number(), r.reader_id()))
            .collect()
    }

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
        for i in 0..16 {
            engine
                .put(&realm, format!("big-{i:02}").as_bytes(), b"value")
                .expect("put");
        }
        engine.flush_memtable().expect("flush");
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
