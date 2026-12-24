use crate::core::LockOrRefuse;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::core::{EpochCell, RealmId};
use crate::storage::block_cache::BlockCache;
use crate::storage::encryption::{self, DataEncryptionKey, EncryptionHeader};
use crate::storage::error::StorageError;
use crate::storage::fs::Fs;
use crate::storage::key_registry::KeyRegistry;
use crate::storage::manifest::{sst_path, FileId, ListedSst, Manifest};
use crate::storage::memtable::{Memtable, MemtableMap, MemtableValue};
use crate::storage::sst::{self, KMergeIter, SstReader, SstWriter};

use super::{open, record_sst_readers, StorageConfig};

pub(super) struct SstFiles {
    pub(super) memtable: Arc<Memtable>,
    pub(super) readers: Arc<EpochCell<Vec<Arc<SstReader>>>>,
    pub(super) manifest: Arc<Mutex<Manifest>>,
    pub(super) next_number: AtomicU64,
    pub(super) data_dir: PathBuf,
    pub(super) key_registry: Arc<KeyRegistry>,
    pub(super) system_realm: RealmId,
    pub(super) fs: Arc<dyn Fs>,
    pub(super) block_cache: Arc<BlockCache>,
    pub(super) skipped_ssts: AtomicBool,
}

impl SstFiles {
    pub(super) fn open(
        manifest: Arc<Mutex<Manifest>>,
        config: &StorageConfig,
        fs: Arc<dyn Fs>,
        key_registry: Arc<KeyRegistry>,
        system_realm: RealmId,
    ) -> Result<Self, StorageError> {
        let files = Self {
            memtable: Arc::new(Memtable::new(config.memtable_config.clone())),
            readers: Arc::new(EpochCell::from_pointee(Vec::new())),
            manifest,
            next_number: AtomicU64::new(1),
            data_dir: config.data_dir.clone(),
            key_registry,
            system_realm,
            fs,
            block_cache: Arc::new(BlockCache::new(config.block_cache_bytes)),
            skipped_ssts: AtomicBool::new(false),
        };
        let mut manifest = files.hold()?;
        let readers = open::open_sst_readers(
            &manifest,
            &files.data_dir,
            &*files.fs,
            &files.key_registry,
            &files.block_cache,
            config.allow_missing_keks,
        )?;
        let next = open::next_sst_number(manifest.listing(), &*files.fs, &files.data_dir)?;
        files.next_number.store(next, Ordering::Relaxed);
        files.skipped_ssts.store(
            readers.len() < manifest.listing().ssts.len(),
            Ordering::Relaxed,
        );
        files.publish(readers);
        manifest.delete_retired();
        drop(manifest);
        Ok(files)
    }

    pub(super) fn hold(&self) -> Result<MutexGuard<'_, Manifest>, StorageError> {
        self.manifest.lock_or_refuse().map_err(StorageError::from)
    }

    pub(super) fn is_half_written(&self) -> bool {
        self.manifest.is_poisoned()
    }

    fn new_key(&self) -> Result<(DataEncryptionKey, EncryptionHeader), StorageError> {
        let system_kek = self
            .key_registry
            .get_kek_for_realm(&self.system_realm)
            .ok_or_else(|| StorageError::Crypto {
                reason: "system KEK not found".to_string(),
            })?;
        let dek = encryption::generate_dek()?;
        let header = encryption::wrap_dek(
            &dek,
            &system_kek,
            KeyRegistry::kek_id_for_realm(&self.system_realm),
        )?;
        Ok((dek, header))
    }

    fn open_new(
        &self,
        path: &Path,
        number: u64,
        dek: &DataEncryptionKey,
    ) -> Result<Arc<SstReader>, StorageError> {
        SstReader::open_with_fs(path, &*self.fs, number, dek, Arc::clone(&self.block_cache))
            .map(Arc::new)
    }

    pub(super) fn flush(
        &self,
        manifest: &mut Manifest,
        park: impl FnOnce(&Memtable) -> Result<(u64, Option<Arc<MemtableMap>>), StorageError>,
    ) -> Result<(), StorageError> {
        let (covered, parked) = park(&self.memtable)?;
        let Some(parked) = parked else {
            return Ok(());
        };
        self.memtable.finish_flush(parked, |map| {
            let number = self.next_number.fetch_add(1, Ordering::Relaxed);
            let written = self.write_flushed(manifest, number, covered, map);
            if written.is_err() {
                manifest.retire(number);
            }
            written
        })?;
        self.readers.reclaim();
        crate::storage::heap::release_free_heap();
        Ok(())
    }

    fn write_flushed(
        &self,
        manifest: &mut Manifest,
        number: u64,
        covered: u64,
        map: &MemtableMap,
    ) -> Result<(), StorageError> {
        let path = sst_path(&self.data_dir, number);
        let (dek, header) = self.new_key()?;
        SstWriter::write_sst_with_fs(
            &path,
            |sink| {
                for e in map {
                    sink(e.key(), &e.value().load())?;
                }
                Ok(())
            },
            &*self.fs,
            number,
            &dek,
            &header,
        )?;
        let reader = self.open_new(&path, number, &dek)?;

        let mut next = manifest.listing().clone();
        next.flushed = next.flushed.max(covered);
        next.ssts.insert(
            0,
            ListedSst {
                number,
                id: FileId::of(&header),
            },
        );
        manifest.commit(next)?;

        let mut readers = self.readers.load_full().to_vec();
        readers.insert(0, reader);
        self.publish(readers);
        manifest.delete_retired();
        Ok(())
    }

    pub(super) fn bytes_of(&self, run: &[Arc<SstReader>]) -> Result<u64, StorageError> {
        let mut bytes = 0;
        for reader in run {
            let path = sst_path(&self.data_dir, reader.sst_number());
            bytes += std::fs::metadata(path)?.len();
        }
        Ok(bytes)
    }

    pub(super) fn merge(
        &self,
        run: &[Arc<SstReader>],
        drop_tombstones: bool,
        room: &dyn Fn() -> Result<(), StorageError>,
    ) -> Result<u32, StorageError> {
        const BYTES_BETWEEN_LOOKS: usize = 1024 * 1024;

        let number = self.next_number.fetch_add(1, Ordering::Relaxed);
        let tmp_path = sst_path(&self.data_dir, number).with_extension("sst.tmp");
        let (dek, header) = self.new_key()?;
        let oldest_first: Vec<&SstReader> = run.iter().rev().map(Arc::as_ref).collect();
        let mut bytes = 0;
        let entries = KMergeIter::new(&oldest_first).map(|entry| {
            let (key, value) = entry?;
            bytes += key.key().len();
            if let MemtableValue::Data(data) = &value {
                bytes += data.len();
            }
            if bytes >= BYTES_BETWEEN_LOOKS {
                bytes = 0;
                room()?;
            }
            Ok((key, value))
        });
        SstWriter::write_sst_streaming_with_fs(
            &tmp_path,
            entries,
            drop_tombstones,
            &*self.fs,
            number,
            &dek,
            &header,
        )?;

        let mut manifest = self.hold()?;
        let merged = self.replace_run(&mut manifest, run, number, &tmp_path, &dek, &header);
        if merged.is_err() {
            manifest.retire(number);
            sst::remove_failed_output(&*self.fs, &tmp_path);
        }
        merged
    }

    fn replace_run(
        &self,
        manifest: &mut Manifest,
        run: &[Arc<SstReader>],
        number: u64,
        tmp_path: &Path,
        dek: &DataEncryptionKey,
        header: &EncryptionHeader,
    ) -> Result<u32, StorageError> {
        let inputs: Vec<u64> = run.iter().map(|r| r.sst_number()).collect();
        let path = sst_path(&self.data_dir, number);
        self.fs.rename(tmp_path, &path)?;
        self.fs.sync_dir(&self.data_dir)?;
        let reader = self.open_new(&path, number, dek)?;
        let written = reader.entry_count();

        let mut next = manifest.listing().clone();
        let Some(at) = next.ssts.iter().position(|s| s.number == inputs[0]) else {
            return Err(manifest.mismatch(format!("{:06}.sst is not listed", inputs[0])));
        };
        next.ssts.retain(|s| !inputs.contains(&s.number));
        next.ssts.insert(
            at,
            ListedSst {
                number,
                id: FileId::of(header),
            },
        );
        next.retired.extend(&inputs);
        manifest.commit(next)?;

        let mut readers = self.readers.load_full().to_vec();
        readers.retain(|r| !inputs.contains(&r.sst_number()));
        readers.insert(at, reader);
        self.publish(readers);
        manifest.delete_retired();
        Ok(written)
    }

    fn publish(&self, readers: Vec<Arc<SstReader>>) {
        record_sst_readers(&readers);
        self.readers.store(Arc::new(readers));
    }
}
