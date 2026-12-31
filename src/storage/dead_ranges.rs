use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use crate::core::{LockUnpoisoned, RealmId};
use crate::storage::key_merge::Walk;
use crate::storage::sst::SstReader;

#[cfg(test)]
thread_local! {
    pub(crate) static MEANWHILE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn meanwhile() {
    if let Some(run) = MEANWHILE.take() {
        run();
    }
}

const DEAD_ROWS_WORTH_A_NOTE: u64 = 1_024;

const MAX_NOTED_RANGES: usize = 256;

type KeyRange = (RealmId, Vec<u8>, Vec<u8>);

type Files = Arc<Vec<Weak<SstReader>>>;

#[derive(Default)]
pub(crate) struct DeadRanges {
    oldest_files_without_a_live_row: Mutex<HashMap<KeyRange, Files>>,
}

pub(crate) fn files_to_read(dead: Option<&Files>, files: &[Arc<SstReader>]) -> usize {
    dead.and_then(|dead| {
        let newer = files.len().checked_sub(dead.len())?;
        let same = files[newer..]
            .iter()
            .zip(dead.iter())
            .all(|(file, dead)| std::ptr::eq(Arc::as_ptr(file), dead.as_ptr()));
        same.then_some(newer)
    })
    .unwrap_or(files.len())
}

impl DeadRanges {
    pub(crate) fn noted(&self, range: &KeyRange) -> Option<Files> {
        let noted = self.oldest_files_without_a_live_row.lock_unpoisoned();
        noted.get(range).cloned()
    }

    pub(crate) fn note(
        &self,
        range: KeyRange,
        walk: &Walk,
        memtables: usize,
        files: &[Arc<SstReader>],
    ) {
        if !walk.finished || walk.dead < DEAD_ROWS_WORTH_A_NOTE {
            return;
        }
        let first_dead = walk
            .oldest_live_source
            .map_or(0, |source| (source + 1).saturating_sub(memtables));
        let dead: Vec<_> = files[first_dead..].iter().map(Arc::downgrade).collect();
        if dead.is_empty() {
            return;
        }
        let mut noted = self.oldest_files_without_a_live_row.lock_unpoisoned();
        if noted.len() >= MAX_NOTED_RANGES {
            noted.clear();
        }
        noted.insert(range, Arc::new(dead));
    }
}
