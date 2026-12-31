pub mod auto_size;
pub(crate) mod block_cache;
mod compaction_worker;
mod conditional;
mod counter;
mod dead_ranges;
mod disk_reserve;
mod durability;
pub mod encryption;
mod engine;
pub mod error;
pub mod format;
pub mod fs;
mod heap;
#[cfg(kani)]
mod kani_support;
pub mod kek;
mod key_count;
mod key_merge;
pub(crate) mod key_registry;
mod manifest;
pub(crate) mod memtable;
pub mod migrations;
mod paging;
mod scan;
mod sealed_file;
mod snapshot;
pub(crate) mod sst;
mod tiered;
pub mod wal;
pub(crate) mod write_pipeline;
mod write_trace;

pub use compaction_worker::CompactionWorker;
pub(crate) use conditional::existing_or_created;
pub use conditional::{InTimeWrite, LeaderChain, Precondition, RowWrite};
pub use counter::decode_u64_counter;
pub use disk_reserve::{ending_access, DiskSpace, EndingAccess};
pub(crate) use disk_reserve::{is_ending_access, takes_away, with_ending_access};
pub use durability::StorageDurabilityHandle;
pub(crate) use durability::StorageDurabilityHandleKind;
pub use engine::{CompactionConfig, EmbeddedStorageEngine, RestoreFinisher, StorageConfig};
pub use error::{ClusterUnavailableCause, RetryClass, StorageError};
pub use fs::{Fs, FsFile, RealFs};
pub use key_merge::EntryVisitor;
pub use scan::{prefix_scan_end, ScanEntry};
pub use sealed_file::{
    SealedFiles, SealedReader, SealedWriter, CHUNK_LEN as SEALED_CHUNK_LEN, RAFT_SNAPSHOT_DIR,
};
pub(crate) use write_trace::RepeatMark;
pub(crate) use write_trace::VainWait;
pub use write_trace::WriteTrace;

use crate::core::LockUnpoisoned;
use crate::core::RealmId;

pub trait StorageEngine: Send + Sync {
    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    fn get_uncached(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError>;

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError>;

    fn accepts_writes(&self) -> bool {
        true
    }

    fn serves_reads(&self) -> Result<(), StorageError> {
        Ok(())
    }

    fn write_window(&self) -> std::time::Duration;

    fn put_node_local(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StorageError> {
        self.put(realm_id, key, value)
    }

    fn delete_node_local(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError>;

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        for (key, value) in entries {
            self.put(realm_id, key, value)?;
        }
        Ok(())
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.put_batch(realm_id, entries)?;
        Ok(StorageDurabilityHandle(
            StorageDurabilityHandleKind::Immediate,
        ))
    }

    fn enqueue_write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.write_batch(realm_id, puts, deletes)?;
        Ok(StorageDurabilityHandle(
            StorageDurabilityHandleKind::Immediate,
        ))
    }

    fn chain_on_leader(
        &self,
        realm_id: &RealmId,
        event: &[u8],
        rows: RowWrite<'_>,
    ) -> Result<LeaderChain, StorageError> {
        let _ = (realm_id, event, rows);
        Ok(LeaderChain::NoCluster)
    }

    fn enqueue_audit_batch(
        &self,
        realm_id: &RealmId,
        head: &Precondition,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.enqueue_write_batch_if(realm_id, std::slice::from_ref(head), entries, &[])
    }

    fn await_batch_durable(&self, _handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        Ok(())
    }

    fn await_writes_so_far(&self) -> Result<(), StorageError> {
        Ok(())
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        if self.get(realm_id, key)?.is_some() {
            return Ok(false);
        }
        self.put(realm_id, key, value)?;
        Ok(true)
    }

    fn enqueue_batch_if_absent(
        &self,
        realm_id: &RealmId,
        guard_key: &[u8],
        guard_value: &[u8],
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        if !self.put_if_absent(realm_id, guard_key, guard_value)? {
            return Ok(None);
        }
        self.enqueue_batch(realm_id, entries).map(Some)
    }

    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        for condition in conditions {
            if !condition.holds(self.get(realm_id, &condition.key)?.as_deref()) {
                return Ok(None);
            }
        }
        self.write_batch(realm_id, puts, deletes)?;
        Ok(Some(StorageDurabilityHandle(
            StorageDurabilityHandleKind::Immediate,
        )))
    }

    fn write_batch_in_time(
        &self,
        realm_id: &RealmId,
        rows: RowWrite<'_>,
        in_time: &(dyn Fn() -> bool + Sync),
    ) -> Result<InTimeWrite, StorageError> {
        if !in_time() {
            return Ok(InTimeWrite::TooLate);
        }
        let written = self.write_batch_if(realm_id, rows.conditions, rows.puts, rows.deletes)?;
        Ok(if written {
            InTimeWrite::Written
        } else {
            InTimeWrite::ConditionUnmet
        })
    }

    fn write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, StorageError> {
        let Some(handle) = self.enqueue_write_batch_if(realm_id, conditions, puts, deletes)? else {
            return Ok(false);
        };
        self.await_batch_durable(handle)?;
        Ok(true)
    }

    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        static DEFAULT_INCREMENT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = DEFAULT_INCREMENT_LOCK.lock_unpoisoned();
        let next = decode_u64_counter(self.get(realm_id, key)?.as_deref())?.saturating_add(1);
        self.put(realm_id, key, &next.to_le_bytes())?;
        Ok(next)
    }

    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let entries = self.scan(realm_id, start, end)?;
        Ok(entries.into_iter().map(|e| e.key).collect())
    }

    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<(), StorageError> {
        paging::visit_collected_keys(self, realm_id, start, end, visit)
    }

    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        for entry in self.scan(realm_id, start, end)? {
            if visit(&entry.key, &entry.value).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn count_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        cap: u64,
    ) -> Result<u64, StorageError> {
        paging::count_prefix(self, realm_id, prefix, cap)
    }

    fn scan_prefix_paged(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        offset: u64,
        limit: u32,
        cap: u64,
    ) -> Result<(Vec<ScanEntry>, u64), StorageError> {
        paging::scan_prefix_paged(self, realm_id, prefix, offset, limit, cap)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        for (key, value) in puts {
            self.put(realm_id, key, value)?;
        }
        for key in deletes {
            self.delete(realm_id, key)?;
        }
        Ok(())
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError>;

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError>;

    fn complete_snapshot_restore(&self) -> Result<(), StorageError>;

    fn read_snapshot(&self) -> Result<Option<std::sync::Arc<dyn StorageEngine>>, StorageError> {
        Ok(None)
    }

    fn is_write_fenced(&self) -> bool {
        false
    }

    fn is_disk_full(&self) -> bool {
        false
    }

    fn is_a_quarter_of_the_disk_reserve_used(&self) -> bool {
        false
    }

    fn flush_memtable(&self) -> Result<(), StorageError> {
        Ok(())
    }
}
