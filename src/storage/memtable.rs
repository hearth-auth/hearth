use crate::core::LockOrRefuse;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crossbeam_skiplist::map::Entry;
use crossbeam_skiplist::SkipMap;

use crate::core::{EpochCell, EpochCellOption, RealmId};
use crate::metrics::MemtableStateLabel;
use crate::storage::error::StorageError;
use crate::storage::key_merge::KeyCursor;
use crate::storage::wal::{WalEntry, WalOperation};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CompositeKey {
    realm_id: RealmId,
    key: Vec<u8>,
}

impl CompositeKey {
    pub(crate) fn new(realm_id: RealmId, key: Vec<u8>) -> Self {
        Self { realm_id, key }
    }

    pub(crate) fn realm_id(&self) -> &RealmId {
        &self.realm_id
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemtableValue {
    Data(Vec<u8>),
    Tombstone,
}

#[derive(Debug, Clone)]
pub(crate) struct MemtableConfig {
    pub flush_threshold_bytes: usize,
}

impl Default for MemtableConfig {
    fn default() -> Self {
        Self {
            flush_threshold_bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Default)]
struct PublishedSize {
    active: (usize, usize),
    flushing: (usize, usize),
}

impl PublishedSize {
    fn set(&mut self, state: MemtableStateLabel, entries: usize, bytes: usize) {
        let slot = match state {
            MemtableStateLabel::Active => &mut self.active,
            MemtableStateLabel::Flushing => &mut self.flushing,
        };
        crate::metrics::metrics().adjust_memtable_size(
            state,
            crate::metrics::gauge_value(entries) - crate::metrics::gauge_value(slot.0),
            crate::metrics::gauge_value(bytes) - crate::metrics::gauge_value(slot.1),
        );
        *slot = (entries, bytes);
    }
}

pub(crate) struct Memtable {
    data: EpochCell<MemtableMap>,
    flushing: EpochCellOption<MemtableMap>,
    write_lock: Mutex<PublishedSize>,
    approximate_size: AtomicUsize,
    config: MemtableConfig,
}

impl Memtable {
    pub(crate) fn new(config: MemtableConfig) -> Self {
        Self {
            data: EpochCell::from_pointee(SkipMap::new()),
            flushing: EpochCellOption::empty(),
            write_lock: Mutex::new(PublishedSize::default()),
            approximate_size: AtomicUsize::new(0),
            config,
        }
    }

    pub(crate) fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StorageError> {
        let composite = CompositeKey {
            realm_id: realm_id.clone(),
            key: key.to_vec(),
        };
        let new_value = MemtableValue::Data(value.to_vec());

        let mut published = self.write_lock.lock_or_refuse()?;

        let map = self.data.load_full();

        let new_entry_size = Self::entry_size(key, &new_value);
        let old_entry_size = Self::write_row(&map, composite, new_value);

        self.update_size(old_entry_size, new_entry_size);
        published.set(
            MemtableStateLabel::Active,
            map.len(),
            self.approximate_size(),
        );

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn panic_under_its_lock(&self) {
        crate::core::panic_under(&self.write_lock);
    }

    pub(crate) fn is_half_written(&self) -> bool {
        self.write_lock.is_poisoned()
    }

    pub(crate) fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.apply_batch(realm_id, entries, &[])
    }

    pub(crate) fn apply_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        if entries.is_empty() && deletes.is_empty() {
            return Ok(());
        }

        let mut published = self.write_lock.lock_or_refuse()?;

        let map = self.data.load_full();

        let mut old_total: usize = 0;
        let mut new_total: usize = 0;
        for (key, value) in entries {
            let composite = CompositeKey {
                realm_id: realm_id.clone(),
                key: key.clone(),
            };
            let new_value = MemtableValue::Data(value.clone());

            new_total += Self::entry_size(key, &new_value);
            old_total += Self::write_row(&map, composite, new_value);
        }
        for key in deletes {
            let composite = CompositeKey {
                realm_id: realm_id.clone(),
                key: key.clone(),
            };
            let new_value = MemtableValue::Tombstone;

            new_total += Self::entry_size(key, &new_value);
            old_total += Self::write_row(&map, composite, new_value);
        }

        self.update_size(old_total, new_total);
        published.set(
            MemtableStateLabel::Active,
            map.len(),
            self.approximate_size(),
        );

        Ok(())
    }

    fn write_row(map: &MemtableMap, key: CompositeKey, value: MemtableValue) -> usize {
        if let Some(entry) = map.get(&key) {
            let old_size = Self::entry_size(key.key(), &entry.value().load());
            // INVARIANT: a key that is in the map is never inserted again. `SkipMap::insert` takes
            // the old entry out before it links the new one, and a reader in between would go on
            // to an older version of the row. The caller holds `write_lock`.
            entry.value().store(Arc::new(value));
            return old_size;
        }
        map.insert(key, EpochCell::from_pointee(value));
        0
    }

    pub(crate) fn park(&self) -> Result<Option<Arc<MemtableMap>>, StorageError> {
        let mut published = self.write_lock.lock_or_refuse()?;

        let current = self.data.load_full();
        if current.is_empty() {
            return Ok(None);
        }

        self.flushing.store(Some(Arc::clone(&current)));
        self.data.store(Arc::new(SkipMap::new()));
        let parked_bytes = self.approximate_size.swap(0, Ordering::Relaxed);
        published.set(MemtableStateLabel::Active, 0, 0);
        published.set(MemtableStateLabel::Flushing, current.len(), parked_bytes);
        Ok(Some(current))
    }

    pub(crate) fn finish_flush<F>(
        &self,
        parked: Arc<MemtableMap>,
        write_sst: F,
    ) -> Result<(), StorageError>
    where
        F: FnOnce(&MemtableMap) -> Result<(), StorageError>,
    {
        let outcome = write_sst(&parked);
        if outcome.is_ok() {
            #[cfg(test)]
            crate::storage::dead_ranges::meanwhile();
            self.flushing.store(None);
            if let Ok(mut published) = self.write_lock.lock_or_refuse() {
                published.set(MemtableStateLabel::Flushing, 0, 0);
            }
        } else {
            self.reabsorb(&parked)?;
            self.flushing.store(None);
        }
        drop(parked);
        self.data.reclaim();
        self.flushing.reclaim();
        outcome
    }

    #[cfg(test)]
    pub(crate) fn flush_streaming<F>(&self, write_sst: F) -> Result<bool, StorageError>
    where
        F: FnOnce(&MemtableMap) -> Result<(), StorageError>,
    {
        let Some(parked) = self.park()? else {
            return Ok(false);
        };
        self.finish_flush(parked, write_sst).map(|()| true)
    }

    fn reabsorb(&self, parked: &MemtableMap) -> Result<(), StorageError> {
        let mut published = self.write_lock.lock_or_refuse()?;

        let active = self.data.load_full();
        let mut restored: usize = 0;
        for entry in parked {
            if active.get(entry.key()).is_none() {
                let value = MemtableValue::clone(&entry.value().load());
                restored += Self::entry_size(entry.key().key(), &value);
                Self::write_row(&active, entry.key().clone(), value);
            }
        }
        self.approximate_size.fetch_add(restored, Ordering::Relaxed);
        published.set(
            MemtableStateLabel::Active,
            active.len(),
            self.approximate_size(),
        );
        published.set(MemtableStateLabel::Flushing, 0, 0);
        Ok(())
    }

    pub(crate) fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        let composite = CompositeKey {
            realm_id: realm_id.clone(),
            key: key.to_vec(),
        };
        let new_value = MemtableValue::Tombstone;

        let mut published = self.write_lock.lock_or_refuse()?;

        let map = self.data.load_full();

        let new_entry_size = Self::entry_size(key, &new_value);
        let old_entry_size = Self::write_row(&map, composite, new_value);

        self.update_size(old_entry_size, new_entry_size);
        published.set(
            MemtableStateLabel::Active,
            map.len(),
            self.approximate_size(),
        );

        Ok(())
    }

    pub(crate) fn get_entry(&self, realm_id: &RealmId, key: &[u8]) -> Option<MemtableValue> {
        let composite = CompositeKey {
            realm_id: realm_id.clone(),
            key: key.to_vec(),
        };
        // INVARIANT: both maps are loaded before the first lookup. A failed flush puts the
        // parked rows back into the active map and then clears the parked one, so a lookup
        // between the two loads could miss a row in both.
        let active = self.data.load();
        let parked = self.flushing.load();
        active
            .get(&composite)
            .or_else(|| parked.as_ref()?.get(&composite))
            .map(|e| MemtableValue::clone(&e.value().load()))
    }

    pub(crate) fn should_flush(&self) -> bool {
        self.approximate_size.load(Ordering::Relaxed) >= self.config.flush_threshold_bytes
    }

    pub(crate) fn approximate_size(&self) -> usize {
        self.approximate_size.load(Ordering::Relaxed)
    }

    pub(crate) fn iter_realm_range(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, MemtableValue)> {
        let active = self.data.load_full();
        let flushing = self.flushing.load_full();
        let Some(parked) = flushing.as_ref() else {
            return Self::scan_realm_range(&active, realm_id, start, end);
        };
        let mut merged: BTreeMap<Vec<u8>, MemtableValue> = BTreeMap::new();
        for (k, v) in Self::scan_realm_range(parked, realm_id, start, end) {
            merged.insert(k, v);
        }
        for (k, v) in Self::scan_realm_range(&active, realm_id, start, end) {
            merged.insert(k, v);
        }
        merged.into_iter().collect()
    }

    fn scan_realm_range(
        map: &MemtableMap,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, MemtableValue)> {
        let start_key = CompositeKey {
            realm_id: realm_id.clone(),
            key: start.to_vec(),
        };
        entries_from(map, &start_key)
            .take_while(|entry| {
                entry.key().realm_id == *realm_id && entry.key().key.as_slice() < end
            })
            .map(|entry| {
                let value = MemtableValue::clone(&entry.value().load());
                (entry.key().key.clone(), value)
            })
            .collect()
    }

    pub(crate) fn iter_realm_range_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, bool)> {
        let active = self.data.load_full();
        let flushing = self.flushing.load_full();
        let Some(parked) = flushing.as_ref() else {
            return Self::scan_realm_range_keys(&active, realm_id, start, end);
        };
        let mut merged: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
        for (k, alive) in Self::scan_realm_range_keys(parked, realm_id, start, end) {
            merged.insert(k, alive);
        }
        for (k, alive) in Self::scan_realm_range_keys(&active, realm_id, start, end) {
            merged.insert(k, alive);
        }
        merged.into_iter().collect()
    }

    fn scan_realm_range_keys(
        map: &MemtableMap,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Vec<(Vec<u8>, bool)> {
        let start_key = CompositeKey {
            realm_id: realm_id.clone(),
            key: start.to_vec(),
        };
        entries_from(map, &start_key)
            .take_while(|entry| {
                entry.key().realm_id == *realm_id && entry.key().key.as_slice() < end
            })
            .map(|entry| {
                (
                    entry.key().key.clone(),
                    matches!(*entry.value().load(), MemtableValue::Data(_)),
                )
            })
            .collect()
    }

    pub(crate) fn maps(&self) -> MemtableMaps {
        let active = self.data.load_full();
        let parked = self.flushing.load_full();
        MemtableMaps { active, parked }
    }

    pub(crate) fn list_realm_ids(&self) -> BTreeSet<RealmId> {
        let mut realms = BTreeSet::new();
        let maps = self.maps();
        for entry in maps.active.iter() {
            realms.insert(entry.key().realm_id().clone());
        }
        if let Some(parked) = maps.parked.as_ref() {
            for entry in parked.iter() {
                realms.insert(entry.key().realm_id().clone());
            }
        }
        realms
    }

    pub(crate) fn apply_wal_entry(&self, entry: &WalEntry) -> Result<(), StorageError> {
        match entry.operation {
            WalOperation::Put => self.put(&entry.realm_id, &entry.key, &entry.value),
            WalOperation::Delete => self.delete(&entry.realm_id, &entry.key),
            WalOperation::Batch => {
                let sub_entries = crate::storage::wal::decode_batch_payload(&entry.value)?;
                let mut put_run: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                for sub in &sub_entries {
                    match sub.operation {
                        WalOperation::Put => {
                            put_run.push((sub.key.clone(), sub.value.clone()));
                        }
                        WalOperation::Delete => {
                            if !put_run.is_empty() {
                                self.put_batch(&entry.realm_id, &put_run)?;
                                put_run.clear();
                            }
                            self.delete(&entry.realm_id, &sub.key)?;
                        }
                        WalOperation::Batch => {
                            return Err(StorageError::DeserializationFailed {
                                reason: "nested batch in WAL replay".to_string(),
                            });
                        }
                    }
                }
                if !put_run.is_empty() {
                    self.put_batch(&entry.realm_id, &put_run)?;
                }
                Ok(())
            }
        }
    }

    fn entry_size(key: &[u8], value: &MemtableValue) -> usize {
        16 + key.len()
            + match value {
                MemtableValue::Data(v) => v.len(),
                MemtableValue::Tombstone => 0,
            }
    }

    fn update_size(&self, old_size: usize, new_size: usize) {
        if new_size >= old_size {
            self.approximate_size
                .fetch_add(new_size - old_size, Ordering::Relaxed);
        } else {
            self.approximate_size
                .fetch_sub(old_size - new_size, Ordering::Relaxed);
        }
    }
}

pub(crate) type MemtableMap = SkipMap<CompositeKey, EpochCell<MemtableValue>>;
type MemtableEntry<'a> = Entry<'a, CompositeKey, EpochCell<MemtableValue>>;

fn entries_from<'a>(
    map: &'a MemtableMap,
    start: &CompositeKey,
) -> impl Iterator<Item = MemtableEntry<'a>> {
    std::iter::successors(map.lower_bound(Bound::Included(start)), Entry::next)
}

pub(crate) struct MemtableMaps {
    pub(crate) active: Arc<MemtableMap>,
    pub(crate) parked: Option<Arc<MemtableMap>>,
}

pub(crate) struct MemtableKeyCursor<'a> {
    current: Option<(MemtableEntry<'a>, Arc<MemtableValue>)>,
    end: CompositeKey,
}

impl<'a> MemtableKeyCursor<'a> {
    pub(crate) fn new(map: &'a MemtableMap, realm_id: &RealmId, start: &[u8], end: &[u8]) -> Self {
        let start = CompositeKey::new(realm_id.clone(), start.to_vec());
        let end = CompositeKey::new(realm_id.clone(), end.to_vec());
        let mut cursor = Self { current: None, end };
        cursor.move_to(map.lower_bound(Bound::Included(&start)));
        cursor
    }

    fn move_to(&mut self, entry: Option<MemtableEntry<'a>>) {
        self.current = entry.filter(|entry| *entry.key() < self.end).map(|entry| {
            let value = entry.value().load_full();
            (entry, value)
        });
    }
}

impl KeyCursor for MemtableKeyCursor<'_> {
    fn current(&self) -> Option<(&[u8], bool)> {
        self.current
            .as_ref()
            .map(|(entry, value)| (entry.key().key(), matches!(**value, MemtableValue::Data(_))))
    }

    fn value(&self) -> Option<&[u8]> {
        match self.current.as_ref()?.1.as_ref() {
            MemtableValue::Data(data) => Some(data),
            MemtableValue::Tombstone => None,
        }
    }

    fn advance(&mut self) -> Result<(), StorageError> {
        let next = self.current.take().and_then(|(entry, _)| entry.next());
        self.move_to(next);
        Ok(())
    }
}

impl Drop for Memtable {
    fn drop(&mut self) {
        let published = self
            .write_lock
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        published.set(MemtableStateLabel::Active, 0, 0);
        published.set(MemtableStateLabel::Flushing, 0, 0);
    }
}

impl std::fmt::Debug for Memtable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Memtable")
            .field(
                "approximate_size",
                &self.approximate_size.load(Ordering::Relaxed),
            )
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
