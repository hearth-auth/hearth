use std::sync::Arc;

use crate::storage::encryption;
use crate::storage::error::StorageError;
use crate::storage::key_registry::KeyRegistry;
use crate::storage::sst::{self, SstReader};

use super::{record_sst_readers, EmbeddedStorageEngine};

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
        let system_kek_id = KeyRegistry::kek_id_for_realm(&self.system_realm);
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
        crate::storage::heap::release_free_heap();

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
        let system_kek_id = KeyRegistry::kek_id_for_realm(&self.system_realm);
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
        crate::storage::heap::release_free_heap();

        Ok(input_count)
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static AFTER_COMPACTION_PUBLISH: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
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

pub(super) fn select_tier_run(counts: &[u32], merge_min: usize) -> Option<(usize, usize)> {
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
