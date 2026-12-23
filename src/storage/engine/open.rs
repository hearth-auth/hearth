use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fs2::FileExt as _;

use crate::core::{EpochCell, RealmId};
use crate::storage::block_cache::BlockCache;
use crate::storage::encryption::{self, KekId, KeyEncryptionKey};
use crate::storage::error::StorageError;
use crate::storage::fs::Fs;
use crate::storage::key_count;
use crate::storage::key_registry::KeyRegistry;
use crate::storage::memtable::Memtable;
use crate::storage::sst::{self, SstReader, SstWriter};
use crate::storage::wal::WalEntry;

use super::{load_sst_readers, record_sst_readers, DirLockGuard, RestoreFinisher, OPEN_DIRS};

pub(super) fn lock_data_dir(
    data_dir: &Path,
    fs: &dyn Fs,
) -> Result<(DirLockGuard, std::fs::File), StorageError> {
    fs.create_dir_all(data_dir)?;

    let canonical_dir = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    {
        let mut dirs = OPEN_DIRS.lock().expect("OPEN_DIRS mutex poisoned");
        if !dirs.insert(canonical_dir.clone()) {
            return Err(StorageError::AlreadyLocked {
                data_dir: data_dir.to_path_buf(),
            });
        }
    }
    let dir_lock_guard = DirLockGuard(canonical_dir);

    let lock_path = data_dir.join("LOCK");
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(StorageError::Io)?;
    lock_file
        .try_lock_exclusive()
        .map_err(|_| StorageError::AlreadyLocked {
            data_dir: data_dir.to_path_buf(),
        })?;
    Ok((dir_lock_guard, lock_file))
}

pub(super) fn torn_restore<'f>(
    marker_path: &Path,
    fs: &dyn Fs,
    finish: Option<RestoreFinisher<'f>>,
) -> Result<Option<(String, RestoreFinisher<'f>)>, StorageError> {
    let torn = match fs.read(marker_path) {
        Ok(content) => {
            let snapshot_id = String::from_utf8(content).unwrap_or_default();
            let Some(finish) = finish else {
                return Err(StorageError::TornSnapshotRestore {
                    marker_path: marker_path.to_path_buf(),
                    snapshot_id,
                    finish_error: None,
                });
            };
            Some((snapshot_id, finish))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(StorageError::Io(e)),
    };
    Ok(torn)
}

pub(super) fn system_kek(
    key_registry: &KeyRegistry,
) -> Result<(RealmId, KeyEncryptionKey, KekId), StorageError> {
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
    let system_kek_id = KeyRegistry::kek_id_for_realm(&system_realm);
    Ok((system_realm, system_kek, system_kek_id))
}

pub(super) fn remove_orphaned_staging_files(
    fs: &dyn Fs,
    data_dir: &Path,
) -> Result<(), StorageError> {
    for p in fs.read_dir(data_dir)? {
        if p.extension()
            .is_some_and(|ext| ext == "tmp" || ext == "staging" || ext == "wal-recovering")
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
    Ok(())
}

pub(super) fn sst_paths(fs: &dyn Fs, data_dir: &Path) -> Result<Vec<(PathBuf, u64)>, StorageError> {
    let mut sst_paths: Vec<(PathBuf, u64)> = fs
        .read_dir(data_dir)?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
        .filter_map(|p| {
            let num = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
            Some((p, num))
        })
        .collect();
    sst_paths.sort_by_key(|(_, num)| std::cmp::Reverse(*num));
    Ok(sst_paths)
}

pub(super) fn open_sst_readers(
    sst_paths: &[(PathBuf, u64)],
    fs: &dyn Fs,
    key_registry: &KeyRegistry,
    block_cache: &Arc<BlockCache>,
    allow_missing_keks: bool,
) -> Result<(Vec<Arc<SstReader>>, u64), StorageError> {
    let mut sst_readers = Vec::new();
    let mut max_sst_num: u64 = 0;
    for (path, sst_num) in sst_paths {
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
                    "SST {} references KEK for realm {} but no KEK is registered; refusing to start",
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
        max_sst_num = max_sst_num.max(*sst_num);
        sst_readers.push(Arc::new(reader));
    }
    Ok((sst_readers, max_sst_num))
}

pub(super) fn replay_wal(
    memtable: &Memtable,
    sst_readers: &[Arc<SstReader>],
    entries: &[WalEntry],
) -> Result<(), StorageError> {
    let replay_ssts = Arc::new(sst_readers.to_vec());
    let ssts = || Arc::clone(&replay_ssts);
    for entry in entries {
        key_count::replay_counted(memtable, &ssts, entry)?;
    }
    Ok(())
}

pub(super) fn log_opened(
    entries: &[WalEntry],
    sst_readers: &[Arc<SstReader>],
    open_started: std::time::Instant,
    wal_read: std::time::Duration,
    ssts_opened: std::time::Duration,
) {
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
}

pub(super) struct RotationFlush {
    pub(super) memtable: Arc<Memtable>,
    pub(super) sst_readers: Arc<EpochCell<Vec<Arc<SstReader>>>>,
    pub(super) flush_lock: Arc<Mutex<()>>,
    pub(super) sst_counter: Arc<std::sync::atomic::AtomicU64>,
    pub(super) data_dir: PathBuf,
    pub(super) key_registry: Arc<KeyRegistry>,
    pub(super) system_realm: RealmId,
    pub(super) fs: Arc<dyn Fs>,
    pub(super) block_cache: Arc<BlockCache>,
    pub(super) allow_missing_keks: bool,
}

impl RotationFlush {
    pub(super) fn run(&self) -> Result<(), StorageError> {
        let Ok(_guard) = self.flush_lock.lock() else {
            return Err(StorageError::Io(std::io::Error::other(
                "flush mutex poisoned",
            )));
        };
        let flushed = self.memtable.flush_streaming(|map| {
            let sst_num = self
                .sst_counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sst_path = self.data_dir.join(format!("{sst_num:06}.sst"));
            let system_kek = self
                .key_registry
                .get_kek_for_realm(&self.system_realm)
                .ok_or_else(|| StorageError::Crypto {
                    reason: "system KEK not found during WAL rotation flush".to_string(),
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
            let rebuilt = load_sst_readers(
                &*self.fs,
                &self.data_dir,
                &self.key_registry,
                &self.block_cache,
                self.allow_missing_keks,
                &open,
            )?;
            drop(open);
            record_sst_readers(&rebuilt);
            self.sst_readers.store(Arc::new(rebuilt));
            Ok(())
        })?;
        self.sst_readers.reclaim();
        if flushed {
            crate::storage::heap::release_free_heap();
        }
        Ok(())
    }
}
