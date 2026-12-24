use crate::core::LockUnpoisoned;
use std::sync::Arc;

use crate::storage::error::StorageError;
use crate::storage::sst::SstReader;

use super::EmbeddedStorageEngine;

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

        let _compaction_guard = self.compaction_lock.lock_unpoisoned();

        let needs_an_old_key = self.an_sst_needs_an_old_key()?;
        let sst_readers = self.sst_readers.load_full();
        let to_merge =
            !sst_readers.is_empty() && (needs_an_old_key || sst_readers.len() >= min_sst_count);
        let merged = if to_merge {
            let last = sst_readers.len() - 1;
            self.merge_run(sst_readers, 0..=last)?
        } else {
            0
        };
        self.drop_unused_keys()?;
        Ok(merged)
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

        let _compaction_guard = self.compaction_lock.lock_unpoisoned();

        let sst_readers = self.sst_readers.load_full();
        let Some((start, end)) = select_partial_run(&sst_readers, merge_min) else {
            return Ok(0);
        };

        self.merge_run(sst_readers, start..=end)
    }

    fn merge_run(
        &self,
        sst_readers: Arc<Vec<Arc<SstReader>>>,
        run: std::ops::RangeInclusive<usize>,
    ) -> Result<usize, StorageError> {
        if self
            .files
            .skipped_ssts
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            tracing::warn!("no compaction: storage.allow_missing_keks left SST files unread");
            return Ok(0);
        }
        let last = sst_readers.len() - 1;
        let drop_tombstones = *run.end() == last;
        let inputs = sst_readers[run].to_vec();
        drop(sst_readers);

        let input_bytes = self.files.bytes_of(&inputs)?;
        let room = |bytes| {
            let free = self
                .disk_reserve
                .has_room_for_a_merge(bytes, &*self.fs, &self.data_dir)?;
            free.then_some(()).ok_or(StorageError::DiskFull)
        };
        let merged = room(input_bytes)
            .and_then(|()| self.files.merge(&inputs, drop_tombstones, &|| room(0)));
        self.disk_reserve
            .note_merge(!matches!(merged, Err(StorageError::DiskFull)), input_bytes);
        let written = merged?;
        self.compaction_records_written
            .fetch_add(u64::from(written), std::sync::atomic::Ordering::Relaxed);
        let merged = inputs.len();
        drop(inputs);
        #[cfg(test)]
        run_after_compaction_publish_hook();
        self.sst_readers.reclaim();
        crate::storage::heap::release_free_heap();

        Ok(merged)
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
