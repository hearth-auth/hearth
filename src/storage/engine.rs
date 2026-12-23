use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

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
    Precondition, ScanEntry, StorageDurabilityHandle, StorageDurabilityHandleKind, StorageEngine,
};

fn record_sst_readers(readers: &[Arc<SstReader>]) {
    let metrics = crate::metrics::metrics();
    metrics
        .storage_sst_files
        .set(crate::metrics::gauge_value(readers.len()));
    metrics
        .storage_sst_reader_bytes
        .set(crate::metrics::gauge_value(
            readers.iter().map(|r| r.resident_bytes()).sum::<usize>(),
        ));
}

pub(crate) struct PendingBatchHandle {
    pub(crate) am_leader: bool,
    pub(crate) ticket: u64,
}

const SNAPSHOT_RESTORE_MARKER: &str = "SNAPSHOT_RESTORE_IN_PROGRESS";

const SNAPSHOT_RESTORE_MARKER_TMP: &str = "SNAPSHOT_RESTORE_IN_PROGRESS.tmp";

pub type RestoreFinisher<'a> = &'a dyn Fn(&EmbeddedStorageEngine, &str) -> Result<(), String>;

mod compaction;
mod open;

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
                promote_sample_rate: PRODUCTION_PROMOTE_SAMPLE_RATE,
                ..TieredConfig::default()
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

    fn open_inner(
        config: StorageConfig,
        fs: Arc<dyn Fs>,
        finish: Option<RestoreFinisher<'_>>,
    ) -> Result<Self, StorageError> {
        let (dir_lock_guard, lock_file) = open::lock_data_dir(&config.data_dir, fs.as_ref())?;

        let marker_path = config.data_dir.join(SNAPSHOT_RESTORE_MARKER);
        let torn = open::torn_restore(&marker_path, fs.as_ref(), finish)?;

        super::format::check_or_init(&config.data_dir, fs.as_ref())?;

        let key_registry = Arc::new(KeyRegistry::load_with_fs(
            &config.data_dir,
            Arc::clone(&fs),
            config.dev_mode,
        )?);

        let (system_realm, system_kek, system_kek_id) = open::system_kek(&key_registry)?;

        let open_started = std::time::Instant::now();
        let wal_path = config.data_dir.join("hearth.wal");
        let mut wal = Wal::open_with_fs(
            &wal_path,
            config.wal_config,
            &*fs,
            &system_kek,
            system_kek_id,
        )?;
        let memtable = Memtable::new(config.memtable_config);

        let entries = wal.read_all()?;
        let wal_read = open_started.elapsed();

        open::remove_orphaned_staging_files(fs.as_ref(), &config.data_dir)?;
        let sst_paths = open::sst_paths(fs.as_ref(), &config.data_dir)?;

        let block_cache = Arc::new(crate::storage::block_cache::BlockCache::new(
            config.block_cache_bytes,
        ));

        let (sst_readers, max_sst_num) = open::open_sst_readers(
            &sst_paths,
            fs.as_ref(),
            &key_registry,
            &block_cache,
            config.allow_missing_keks,
        )?;

        let ssts_opened = open_started.elapsed();
        open::replay_wal(&memtable, &sst_readers, &entries)?;
        open::log_opened(&entries, &sst_readers, open_started, wal_read, ssts_opened);
        drop(entries);

        let hot_tier = HotTier::new(config.tiered_config);

        let active_memtable = Arc::new(memtable);
        record_sst_readers(&sst_readers);
        let sst_readers = Arc::new(EpochCell::from_pointee(sst_readers));
        let flush_lock = Arc::new(Mutex::new(()));
        let sst_counter = Arc::new(std::sync::atomic::AtomicU64::new(max_sst_num + 1));

        let rotation = open::RotationFlush {
            memtable: Arc::clone(&active_memtable),
            sst_readers: Arc::clone(&sst_readers),
            flush_lock: Arc::clone(&flush_lock),
            sst_counter: Arc::clone(&sst_counter),
            data_dir: config.data_dir.clone(),
            key_registry: Arc::clone(&key_registry),
            system_realm: system_realm.clone(),
            fs: Arc::clone(&fs),
            block_cache: Arc::clone(&block_cache),
            allow_missing_keks: config.allow_missing_keks,
        };
        wal.set_pre_rotate_fn(move || rotation.run());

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
            let system_kek_id = KeyRegistry::kek_id_for_realm(&self.system_realm);
            let dek = encryption::generate_dek()?;
            let enc_header = encryption::wrap_dek(&dek, &system_kek, system_kek_id)?;

            SstWriter::write_sst_with_fs(
                &sst_path,
                |sink| {
                    for e in map {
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

    fn enqueue_applying(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
        check: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<StorageDurabilityHandle, StorageError> {
        if let Some((puts, deletes)) = key_count::without_counter_keys(puts, deletes) {
            return self.enqueue_applying(realm_id, &puts, &deletes, check);
        }

        let wal_entry = self.batch_entry(realm_id, puts, deletes)?;
        let wal_handle = self.wal.enqueue_entry(
            &wal_entry,
            || {
                check()?;
                self.apply_to_memtable(realm_id, puts, deletes)?;
                for key in puts.iter().map(|(key, _)| key).chain(deletes) {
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

    fn enqueue_checked(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        let mut unmet = false;
        let enqueued = self.enqueue_applying(realm_id, puts, deletes, || {
            for condition in conditions {
                let stored = self.get_uncached(realm_id, &condition.key)?;
                if !condition.holds(stored.as_deref()) {
                    unmet = true;
                    return Err(StorageError::Io(std::io::Error::other(
                        "a precondition of the batch does not hold",
                    )));
                }
            }
            Ok(())
        });
        if unmet {
            return Ok(None);
        }
        enqueued.map(Some)
    }

    fn batch_entry(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<WalEntry, StorageError> {
        let puts = puts.iter().map(|(key, value)| BatchEntry {
            operation: WalOperation::Put,
            key: key.clone(),
            value: value.clone(),
        });
        let deletes = deletes.iter().map(|key| BatchEntry {
            operation: WalOperation::Delete,
            key: key.clone(),
            value: Vec::new(),
        });
        let sub_entries: Vec<BatchEntry> = puts.chain(deletes).collect();
        Ok(WalEntry {
            timestamp: self.clock.now(),
            realm_id: realm_id.clone(),
            operation: WalOperation::Batch,
            key: Vec::new(),
            value: crate::storage::wal::encode_batch_payload(&sub_entries)?,
        })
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
        let Some(kek) = key_registry.get_kek_for_realm(&realm_for_kek) else {
            if allow_missing_keks {
                tracing::warn!(
                    path = %path.display(),
                    realm = %realm_for_kek,
                    "SST file skipped: KEK not found in registry"
                );
                continue;
            }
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
        let mut ssts_probed: u32 = 0;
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

        let wal_entry = self.batch_entry(realm_id, entries, &[])?;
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
        self.enqueue_write_batch(realm_id, entries, &[])
    }

    fn enqueue_write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        if puts.is_empty() && deletes.is_empty() {
            return Ok(StorageDurabilityHandle(
                StorageDurabilityHandleKind::Immediate,
            ));
        }
        self.enqueue_applying(realm_id, puts, deletes, || Ok(()))
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        let pending = match handle.0 {
            StorageDurabilityHandleKind::Immediate => return Ok(()),
            StorageDurabilityHandleKind::Pending(p) => p,
        };

        let wal_result = self.wal.await_entry_durable(
            &WalDurabilityHandle::Pending {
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

    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        let Ok(_guard) = self.put_if_absent_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "put_if_absent mutex poisoned",
            )));
        };
        #[cfg(any(test, feature = "test-hooks"))]
        Self::run_hook(&self.pre_wal_hook);

        self.enqueue_checked(realm_id, conditions, puts, deletes)
    }

    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        let Ok(_guard) = self.counter_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "increment_u64 mutex poisoned",
            )));
        };
        loop {
            let expected = self.get_uncached(realm_id, key)?;
            let next = super::decode_u64_counter(expected.as_deref())?.saturating_add(1);
            #[cfg(any(test, feature = "test-hooks"))]
            Self::run_hook(&self.pre_wal_hook);
            let condition = Precondition {
                key: key.to_vec(),
                expected,
            };
            let row = (key.to_vec(), next.to_le_bytes().to_vec());
            if let Some(handle) = self.enqueue_checked(realm_id, &[condition], &[row], &[])? {
                self.await_batch_durable(handle)?;
                return Ok(next);
            }
        }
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

        let wal_entry = self.batch_entry(realm_id, puts, deletes)?;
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
mod tests;
