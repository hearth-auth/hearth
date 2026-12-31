use std::ops::ControlFlow;
use std::sync::Arc;

use crate::core::RealmId;
use crate::storage::key_merge::{self, KeyCursor};
use crate::storage::memtable::MemtableValue;
use crate::storage::sst::SstReader;
use crate::storage::{EntryVisitor, ScanEntry, StorageEngine, StorageError};

pub(crate) struct SnapshotStorage {
    readers: Arc<Vec<Arc<SstReader>>>,
}

impl SnapshotStorage {
    pub(crate) fn new(readers: Arc<Vec<Arc<SstReader>>>) -> Self {
        Self { readers }
    }

    fn cursors(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Box<dyn KeyCursor + '_>>, StorageError> {
        if start > end {
            return Err(StorageError::InvalidRange);
        }
        let mut cursors: Vec<Box<dyn KeyCursor + '_>> = Vec::new();
        for reader in self.readers.iter() {
            cursors.push(Box::new(reader.uncached_cursor(realm_id, start, end)?));
        }
        Ok(cursors)
    }
}

impl StorageEngine for SnapshotStorage {
    fn write_window(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        for reader in self.readers.iter() {
            match reader.get_uncached(realm_id, key)? {
                Some(MemtableValue::Data(data)) => return Ok(Some(data)),
                Some(MemtableValue::Tombstone) => return Ok(None),
                None => {}
            }
        }
        Ok(None)
    }

    fn put(&self, _realm_id: &RealmId, _key: &[u8], _value: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnlySnapshot)
    }

    fn delete(&self, _realm_id: &RealmId, _key: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnlySnapshot)
    }

    fn accepts_writes(&self) -> bool {
        false
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        let mut entries = Vec::new();
        self.visit_entries(realm_id, start, end, &mut |key, value| {
            entries.push(ScanEntry {
                key: key.to_vec(),
                value: value.to_vec(),
            });
            ControlFlow::Continue(())
        })?;
        Ok(entries)
    }

    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let mut keys = Vec::new();
        self.visit_keys(realm_id, start, end, &mut |key| {
            keys.push(key.to_vec());
            ControlFlow::Continue(())
        })?;
        Ok(keys)
    }

    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), StorageError> {
        let mut cursors = self.cursors(realm_id, start, end)?;
        key_merge::visit_merged(&mut cursors, visit).map(drop)
    }

    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        let mut cursors = self.cursors(realm_id, start, end)?;
        key_merge::visit_merged_entries(&mut cursors, visit).map(drop)
    }

    fn write_batch(
        &self,
        _realm_id: &RealmId,
        _puts: &[(Vec<u8>, Vec<u8>)],
        _deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        Err(StorageError::ReadOnlySnapshot)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        let mut realms = std::collections::BTreeSet::new();
        for reader in self.readers.iter() {
            realms.extend(reader.realm_ids()?);
        }
        Ok(realms.into_iter().collect())
    }

    fn begin_snapshot_restore(&self, _snapshot_id: &str) -> Result<(), StorageError> {
        Err(StorageError::ReadOnlySnapshot)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        Err(StorageError::ReadOnlySnapshot)
    }

    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, StorageError> {
        Ok(Some(Arc::new(Self::new(Arc::clone(&self.readers)))))
    }
}
