use std::path::Path;
use std::sync::Arc;

use fs2::FileExt as _;

use crate::core::{RealmId, COUNTED_KEY_PREFIXES};
use crate::storage::block_cache::BlockCache;
use crate::storage::encryption::{self, KekId, KeyEncryptionKey};
use crate::storage::error::StorageError;
use crate::storage::format::{self, StoreFormat};
use crate::storage::fs::Fs;
use crate::storage::key_count;
use crate::storage::key_registry::KeyRegistry;
use crate::storage::manifest::{sst_path, FileId, ListedSst, Listing, Manifest, Segment};
use crate::storage::sst::{self, SstReader};
use crate::storage::wal::{segment, Wal};
use crate::storage::{paging, StorageEngine as _};

use super::files::SstFiles;
use super::{DirLockGuard, EmbeddedStorageEngine, RestoreFinisher, OPEN_DIRS};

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

pub(super) fn sst_numbers(fs: &dyn Fs, data_dir: &Path) -> Result<Vec<u64>, StorageError> {
    let mut numbers: Vec<u64> = fs
        .read_dir(data_dir)?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
        .filter_map(|p| p.file_stem()?.to_str()?.parse::<u64>().ok())
        .collect();
    numbers.sort_unstable_by_key(|number| std::cmp::Reverse(*number));
    Ok(numbers)
}

pub(super) fn listing_of_format_6(data_dir: &Path, fs: &dyn Fs) -> Result<Listing, StorageError> {
    let mut ssts = Vec::new();
    for number in sst_numbers(fs, data_dir)? {
        let (_, header) = sst::read_encryption_header(&sst_path(data_dir, number), fs)?;
        ssts.push(ListedSst {
            number,
            id: FileId::of(&header),
        });
    }
    Ok(Listing {
        ssts,
        wal: segment::id_on_disk(&data_dir.join("hearth.wal"), fs)?
            .map(|id| Segment { id, first: 0 }),
        ..Listing::default()
    })
}

pub(super) fn next_sst_number(
    listing: &Listing,
    fs: &dyn Fs,
    data_dir: &Path,
) -> Result<u64, StorageError> {
    let on_disk = sst_numbers(fs, data_dir)?;
    for number in &on_disk {
        if !listing.ssts.iter().any(|s| s.number == *number) && !listing.retired.contains(number) {
            tracing::warn!(
                path = %sst_path(data_dir, *number).display(),
                "this SST is not in MANIFEST, so the store does not read it"
            );
        }
    }
    let listed = listing.ssts.iter().map(|s| s.number);
    let highest = listed.chain(on_disk).max().unwrap_or(0);
    Ok(highest + 1)
}

pub(super) fn open_sst_readers(
    manifest: &Manifest,
    data_dir: &Path,
    fs: &dyn Fs,
    key_registry: &KeyRegistry,
    block_cache: &Arc<BlockCache>,
    allow_missing_keks: bool,
) -> Result<Vec<Arc<SstReader>>, StorageError> {
    let mut sst_readers = Vec::new();
    for ListedSst { number, id } in &manifest.listing().ssts {
        let path = &sst_path(data_dir, *number);
        let (kek_id, enc_header) = match sst::read_encryption_header(path, fs) {
            Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(manifest.mismatch(format!("{number:06}.sst is missing")));
            }
            header => header?,
        };
        if FileId::of(&enc_header) != *id {
            return Err(manifest.mismatch(format!(
                "{number:06}.sst is another file than the one in MANIFEST"
            )));
        }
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
        let reader = SstReader::open_with_fs(path, fs, *number, &dek, Arc::clone(block_cache))
            .map_err(|e| StorageError::Crypto {
                reason: format!("SST {} failed to open reader: {}", path.display(), e),
            })?;
        sst_readers.push(Arc::new(reader));
    }
    Ok(sst_readers)
}

pub(super) fn replay_wal(wal: &Wal, files: &SstFiles) -> Result<usize, StorageError> {
    let Listing {
        flushed, uncounted, ..
    } = *files.lock()?.listing();
    let ssts = || files.readers.load_full();
    let mut replayed = 0;
    wal.replay(&*files.fs, flushed, &mut |position, entry| {
        if uncounted {
            files.memtable.apply_wal_entry(entry)?;
        } else {
            key_count::replay_counted(&files.memtable, &ssts, entry)?;
        }
        replayed += 1;
        if files.memtable.should_flush() {
            files.flush(&mut *files.lock()?, |memtable| {
                Ok((position + 1, memtable.park()?))
            })?;
        }
        Ok(())
    })?;
    Ok(replayed)
}

impl EmbeddedStorageEngine {
    pub(super) fn count_rows_of_an_upgraded_store(&self) -> Result<(), StorageError> {
        if !self.files.lock()?.listing().uncounted {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let realms = self.list_realms()?;
        for realm_id in &realms {
            for prefix in COUNTED_KEY_PREFIXES {
                let key = key_count::counter_key(prefix);
                let count = paging::count_prefix(self, realm_id, prefix, 0)?;
                if count > 0 {
                    self.active_memtable
                        .put(realm_id, &key, &count.to_le_bytes())?;
                } else if self.get_uncached(realm_id, &key)?.is_some() {
                    self.active_memtable.delete(realm_id, &key)?;
                }
            }
        }
        self.flush_memtable()?;
        let mut manifest = self.files.lock()?;
        let counted = Listing {
            uncounted: false,
            ..manifest.listing().clone()
        };
        manifest.commit(counted)?;
        tracing::info!(
            realms = realms.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "counted the users and sessions of a store from an older release"
        );
        Ok(())
    }
}

pub(super) fn log_opened(
    wal_records: usize,
    sst_files: usize,
    open_started: std::time::Instant,
    wal_read: std::time::Duration,
    ssts_opened: std::time::Duration,
) {
    tracing::info!(
        wal_records,
        sst_files,
        wal_read_ms = wal_read.as_millis(),
        sst_open_ms = ssts_opened.saturating_sub(wal_read).as_millis(),
        wal_replay_ms = open_started
            .elapsed()
            .saturating_sub(ssts_opened)
            .as_millis(),
        "storage engine opened"
    );
}

pub(super) fn manifest(
    store_format: StoreFormat,
    data_dir: &Path,
    fs: &Arc<dyn Fs>,
) -> Result<Manifest, StorageError> {
    if store_format == StoreFormat::Previous {
        let listing = Listing {
            uncounted: true,
            ..listing_of_format_6(data_dir, &**fs)?
        };
        if listing.wal.is_none() && !listing.ssts.is_empty() {
            tracing::warn!(
                data_dir = %data_dir.display(),
                "hearth.wal is missing or has no complete header: the writes since the last \
                 flush are lost if it held any"
            );
        }
        Manifest::write_for_upgrade(data_dir, &**fs, &listing)?;
        format::write_format(data_dir, &**fs)?;
        tracing::warn!(
            data_dir = %data_dir.display(),
            ssts = ?listing.ssts.iter().map(|s| s.number).collect::<Vec<_>>(),
            "data directory brought to the current store format with the SSTs it holds now; \
             the old format keeps no list of files, so a file that was already missing or \
             left over cannot be noticed"
        );
    }
    Manifest::load(data_dir, Arc::clone(fs))
}
