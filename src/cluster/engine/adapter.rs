use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::cluster::types::AuditedWrite;
use crate::core::RealmId;
use crate::storage::{
    EmbeddedStorageEngine, FirstWrite, InTimeWrite, LeaderChain, Precondition, RowWrite, ScanEntry,
    StorageDurabilityHandle, StorageDurabilityHandleKind, StorageEngine, WriteTrace,
};

use super::{ClusterEngine, ClusterError, DEFAULT_MAX_WRITES_IN_FLIGHT};

const ALREADY_DURABLE: StorageDurabilityHandle =
    StorageDurabilityHandle(StorageDurabilityHandleKind::Immediate);

pub struct ClusterStorageAdapter {
    engine: Arc<ClusterEngine>,
    pub(super) writes_in_flight: AtomicUsize,
    max_writes_in_flight: usize,
}

impl ClusterStorageAdapter {
    pub fn new(engine: Arc<ClusterEngine>) -> Self {
        Self::with_max_writes_in_flight(engine, DEFAULT_MAX_WRITES_IN_FLIGHT)
    }

    pub fn with_max_writes_in_flight(engine: Arc<ClusterEngine>, max: usize) -> Self {
        let max = max.max(1);
        crate::metrics::metrics()
            .storage_write_permits
            .set(crate::metrics::gauge_value(max));
        Self {
            engine,
            writes_in_flight: AtomicUsize::new(0),
            max_writes_in_flight: max,
        }
    }

    pub(super) fn try_start_write(&self, ceiling: usize) -> Option<WriteInFlight<'_>> {
        let mut current = self.writes_in_flight.load(Ordering::SeqCst);
        while current < ceiling {
            match self.writes_in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(WriteInFlight::counted(&self.writes_in_flight)),
                Err(actual) => current = actual,
            }
        }
        None
    }

    pub(super) fn audit_write_ceiling(&self) -> usize {
        self.max_writes_in_flight.saturating_mul(2)
    }

    fn single_node_write<T: Answered>(
        &self,
        stores: bool,
        write: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Option<Result<T, crate::storage::StorageError>> {
        self.single_node_write_below(self.max_writes_in_flight, stores, write)
    }

    fn single_node_write_below<T: Answered>(
        &self,
        ceiling: usize,
        stores: bool,
        write: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Option<Result<T, crate::storage::StorageError>> {
        if self.engine.raft.is_some() {
            return None;
        }
        if let Err(e) = self.refuse_if_disk_full(stores) {
            return Some(Err(e));
        }
        let Some(_in_flight) = self.try_start_write(ceiling) else {
            crate::metrics::metrics().storage_writes_shed_total.inc();
            return Some(Err(WriteTrace::unavailable(
                crate::storage::ClusterUnavailableCause::WriteLimit,
                format!(
                    "{ceiling} single-node writes already in progress (storage.max_writes_in_flight)"
                ),
            )));
        };
        let written = tokio::task::block_in_place(|| write(&self.engine.inner));
        if written.as_ref().is_ok_and(Answered::has_written) {
            WriteTrace::note_write();
        }
        Some(written)
    }

    fn marked_write(
        &self,
        stores: bool,
        realm_id: &RealmId,
        rows: RowWrite<'_>,
    ) -> Option<Result<bool, crate::storage::StorageError>> {
        if rows.puts.is_empty() && rows.deletes.is_empty() {
            return None;
        }
        let first = match WriteTrace::take_first_write(realm_id) {
            Ok(first) => first?,
            Err(overtaken) => return Some(Err(overtaken)),
        };
        let written = self.first_write(&first, stores, realm_id, rows);
        let may_be_written = matches!(
            written,
            Ok(true) | Err(crate::storage::StorageError::ClusterWriteOutcomeUnknown { .. })
        );
        if !may_be_written {
            first.not_written();
        }
        Some(written)
    }

    fn first_write(
        &self,
        first: &FirstWrite,
        stores: bool,
        realm_id: &RealmId,
        rows: RowWrite<'_>,
    ) -> Result<bool, crate::storage::StorageError> {
        let mark = first.repeat_mark.as_ref();
        let unmarked = mark.map(|key| Precondition::absent(key.clone()));
        let now = || self.engine.leader_timestamp_now().to_be_bytes().to_vec();
        let conditions = [rows.conditions, &first.checked, unmarked.as_slice()].concat();
        let puts = [rows.puts, mark.map(|key| (key.clone(), now())).as_slice()].concat();
        let on_one_node = self.single_node_write(stores, |inner| {
            inner.write_batch_if(realm_id, &conditions, &puts, rows.deletes)
        });
        let written = on_one_node.unwrap_or_else(|| {
            write_answer(tokio::task::block_in_place(|| {
                self.engine.runtime().block_on(self.engine.write_batch_if(
                    realm_id,
                    &conditions,
                    &puts,
                    rows.deletes,
                ))
            }))
        })?;
        if written {
            return Ok(true);
        }
        let row_now = |key: &[u8]| self.engine.inner.get_uncached(realm_id, key);
        if let Some(key) = mark {
            let only_the_mark = rows.conditions.is_empty() && first.checked.is_empty();
            if only_the_mark || row_now(key)?.is_some() {
                return Err(crate::storage::StorageError::RequestRepeated);
            }
        }
        for row in &first.checked {
            if rows.conditions.is_empty() || row_now(&row.key)? != row.expected {
                return Err(first.overtaken());
            }
        }
        Ok(false)
    }

    fn refuse_if_disk_full(&self, stores: bool) -> Result<(), crate::storage::StorageError> {
        if stores && !crate::storage::is_ending_access() {
            return self.engine.inner.refuse_if_disk_full();
        }
        Ok(())
    }

    fn point_read<T>(
        &self,
        read: impl FnOnce(&EmbeddedStorageEngine) -> Result<T, crate::storage::StorageError>,
    ) -> Result<T, crate::storage::StorageError> {
        if self.engine.raft.is_none() {
            return self
                .engine
                .read_inline(read)
                .map_err(cluster_to_storage_err);
        }
        tokio::task::block_in_place(|| self.engine.read_inline(read))
            .map_err(cluster_to_storage_err)
    }
}

pub(super) struct WriteInFlight<'a>(&'a AtomicUsize);

impl<'a> WriteInFlight<'a> {
    fn counted(count: &'a AtomicUsize) -> Self {
        crate::metrics::metrics().storage_writes_in_flight.inc();
        Self(count)
    }
}

impl Drop for WriteInFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
        crate::metrics::metrics().storage_writes_in_flight.dec();
    }
}
pub fn is_not_leader(err: &crate::storage::StorageError) -> bool {
    matches!(
        err,
        crate::storage::StorageError::ClusterUnavailable {
            cause: crate::storage::ClusterUnavailableCause::NoLeader,
            ..
        }
    )
}

pub(super) trait Answered {
    fn has_written(&self) -> bool {
        true
    }
}

impl Answered for () {}
impl Answered for u64 {}
impl Answered for StorageDurabilityHandle {}

impl Answered for bool {
    fn has_written(&self) -> bool {
        *self
    }
}

impl Answered for Option<StorageDurabilityHandle> {
    fn has_written(&self) -> bool {
        self.is_some()
    }
}

impl Answered for InTimeWrite {
    fn has_written(&self) -> bool {
        matches!(self, Self::Written)
    }
}

impl Answered for LeaderChain {
    fn has_written(&self) -> bool {
        matches!(self, Self::Written(_))
    }
}

pub(super) fn write_answer<T: Answered>(
    answer: Result<T, ClusterError>,
) -> Result<T, crate::storage::StorageError> {
    if answer.as_ref().is_ok_and(Answered::has_written) {
        WriteTrace::note_write();
    }
    answer.map_err(cluster_to_storage_err)
}

pub(crate) fn cluster_to_storage_err(e: ClusterError) -> crate::storage::StorageError {
    use crate::storage::{ClusterUnavailableCause as Cause, StorageError};
    let unavailable =
        |cause, e: &ClusterError| WriteTrace::unavailable(cause, format!("raft: {e}"));
    match e {
        ClusterError::Storage(se) => se,
        ClusterError::NotLeader { .. } => unavailable(Cause::NoLeader, &e),
        ClusterError::LeaderBusy { .. } => unavailable(Cause::LeaderBusy, &e),
        ClusterError::ReadsFenced { cause, .. } => unavailable(cause, &e),
        ClusterError::WriteTimeout { .. }
        | ClusterError::ForwardOutcomeUnknown { .. }
        | ClusterError::NotAppliedLocally { .. }
        | ClusterError::CutOffFromLog
        | ClusterError::StoppedDuringWrite { .. }
        | ClusterError::MembershipOutcomeUnknown { .. } => {
            WriteTrace::note_write();
            StorageError::ClusterWriteOutcomeUnknown {
                reason: format!("raft: {e}"),
            }
        }
        e @ (ClusterError::CommandTooLarge { .. }
        | ClusterError::ForwardRejected { .. }
        | ClusterError::AlreadyInitialized(_)
        | ClusterError::NotTheInitialiser { .. }
        | ClusterError::JoinsExisting
        | ClusterError::PeerDataDiffers { .. }
        | ClusterError::PeersHaveACluster { .. }
        | ClusterError::LostItsStore { .. }
        | ClusterError::StepDownInProgress
        | ClusterError::MembershipRefused(_)) => {
            StorageError::Io(std::io::Error::other(format!("raft: {e}")))
        }
        ClusterError::Raft(msg) => StorageError::Io(std::io::Error::other(format!("raft: {msg}"))),
    }
}

impl StorageEngine for ClusterStorageAdapter {
    fn accepts_writes(&self) -> bool {
        self.engine.accepts_writes()
    }

    fn serves_reads(&self) -> Result<(), crate::storage::StorageError> {
        if self.engine.reads_ok() {
            Ok(())
        } else {
            Err(cluster_to_storage_err(self.engine.reads_fenced()))
        }
    }

    fn write_window(&self) -> std::time::Duration {
        self.engine.write_window()
    }

    fn put_node_local(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.refuse_if_disk_full(true)?;
        self.engine.inner.put(realm_id, key, value)
    }

    fn delete_node_local(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.engine.inner.delete(realm_id, key)
    }

    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.point_read(|inner| inner.get(realm_id, key))
    }

    fn get_uncached(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.point_read(|inner| inner.get_uncached(realm_id, key))
    }

    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        let rows = RowWrite {
            puts: &[(key.to_vec(), value.to_vec())],
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(true, realm_id, rows) {
            return done.map(drop);
        }
        if let Some(done) = self.single_node_write(true, |inner| inner.put(realm_id, key, value)) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        let value = value.to_vec();
        write_answer(tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(async move { engine.put(&realm_id, &key, &value).await })
        }))
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        let rows = RowWrite {
            deletes: &[key.to_vec()],
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(false, realm_id, rows) {
            return done.map(drop);
        }
        if let Some(done) = self.single_node_write(false, |inner| inner.delete(realm_id, key)) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        write_answer(tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(async move { engine.delete(&realm_id, &key).await })
        }))
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.scan(realm_id, start, end))
        })
        .map_err(cluster_to_storage_err)
    }

    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.scan_keys(realm_id, start, end))
        })
        .map_err(cluster_to_storage_err)
    }

    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<(), crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.visit_keys(realm_id, start, end, visit))
        })
        .map_err(cluster_to_storage_err)
    }

    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut crate::storage::EntryVisitor<'_>,
    ) -> Result<(), crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.visit_entries(realm_id, start, end, visit))
        })
        .map_err(cluster_to_storage_err)
    }

    fn count_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        cap: u64,
    ) -> Result<u64, crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.count_prefix(realm_id, prefix, cap))
        })
        .map_err(cluster_to_storage_err)
    }

    fn scan_prefix_paged(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        offset: u64,
        limit: u32,
        cap: u64,
    ) -> Result<(Vec<ScanEntry>, u64), crate::storage::StorageError> {
        tokio::task::block_in_place(|| {
            self.engine
                .read_inline(|inner| inner.scan_prefix_paged(realm_id, prefix, offset, limit, cap))
        })
        .map_err(cluster_to_storage_err)
    }

    fn is_write_fenced(&self) -> bool {
        self.engine.inner.is_write_fenced()
    }

    fn is_disk_full(&self) -> bool {
        self.engine.inner.is_disk_full()
    }

    fn is_a_quarter_of_the_disk_reserve_used(&self) -> bool {
        self.engine.inner.is_a_quarter_of_the_disk_reserve_used()
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        let rows = RowWrite {
            puts: entries,
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(true, realm_id, rows) {
            return done.map(drop);
        }
        if let Some(done) = self.single_node_write(true, |inner| inner.put_batch(realm_id, entries))
        {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let entries = entries.to_vec();
        write_answer(tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(async move { engine.put_batch(&realm_id, &entries).await })
        }))
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, crate::storage::StorageError> {
        let rows = RowWrite {
            puts: entries,
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(true, realm_id, rows) {
            return done.map(|_| ALREADY_DURABLE);
        }
        if let Some(done) =
            self.single_node_write(true, |inner| inner.enqueue_batch(realm_id, entries))
        {
            return done;
        }
        self.put_batch(realm_id, entries)?;
        Ok(ALREADY_DURABLE)
    }

    fn enqueue_write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<StorageDurabilityHandle, crate::storage::StorageError> {
        let rows = RowWrite {
            puts,
            deletes,
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(!puts.is_empty(), realm_id, rows) {
            return done.map(|_| ALREADY_DURABLE);
        }
        if let Some(done) = self.single_node_write(!puts.is_empty(), |inner| {
            inner.enqueue_write_batch(realm_id, puts, deletes)
        }) {
            return done;
        }
        self.write_batch(realm_id, puts, deletes)?;
        Ok(ALREADY_DURABLE)
    }

    fn chain_on_leader(
        &self,
        realm_id: &RealmId,
        event: &[u8],
        rows: RowWrite<'_>,
    ) -> Result<LeaderChain, crate::storage::StorageError> {
        if self.engine.raft.is_none() {
            return Ok(LeaderChain::NoCluster);
        }
        let write = AuditedWrite {
            realm: realm_id.clone(),
            event: event.to_vec(),
            conditions: rows.conditions.to_vec(),
            puts: rows.puts.to_vec(),
            deletes: rows.deletes.to_vec(),
            ends_access: crate::storage::is_ending_access(),
        };
        let chained = tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(self.engine.chain_on_leader(&write))
        });
        write_answer(chained)
    }

    fn enqueue_audit_batch(
        &self,
        realm_id: &RealmId,
        head: &Precondition,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, crate::storage::StorageError> {
        if let Some(done) =
            self.single_node_write_below(self.audit_write_ceiling(), true, |inner| {
                inner.enqueue_audit_batch(realm_id, head, entries)
            })
        {
            return done;
        }
        self.enqueue_write_batch_if(realm_id, std::slice::from_ref(head), entries, &[])
    }

    fn await_batch_durable(
        &self,
        handle: StorageDurabilityHandle,
    ) -> Result<(), crate::storage::StorageError> {
        let _in_flight = self.engine.raft.is_none().then(|| {
            self.writes_in_flight.fetch_add(1, Ordering::SeqCst);
            WriteInFlight::counted(&self.writes_in_flight)
        });
        tokio::task::block_in_place(|| self.engine.inner.await_batch_durable(handle))
    }

    fn await_writes_so_far(&self) -> Result<(), crate::storage::StorageError> {
        if self.engine.raft.is_some() {
            return Ok(());
        }
        tokio::task::block_in_place(|| self.engine.inner.await_writes_so_far())
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        let rows = RowWrite {
            puts,
            deletes,
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(!puts.is_empty(), realm_id, rows) {
            return done.map(drop);
        }
        if let Some(done) = self.single_node_write(!puts.is_empty(), |inner| {
            inner.write_batch(realm_id, puts, deletes)
        }) {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let puts = puts.to_vec();
        let deletes = deletes.to_vec();
        write_answer(tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(async move { engine.write_batch(&realm_id, &puts, &deletes).await })
        }))
    }

    fn read_snapshot(
        &self,
    ) -> Result<Option<Arc<dyn StorageEngine>>, crate::storage::StorageError> {
        self.engine.read_snapshot()
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        let rows = RowWrite {
            conditions: &[Precondition::absent(key.to_vec())],
            puts: &[(key.to_vec(), value.to_vec())],
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(true, realm_id, rows) {
            return done;
        }
        if let Some(done) =
            self.single_node_write(true, |inner| inner.put_if_absent(realm_id, key, value))
        {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        let value = value.to_vec();
        write_answer(tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(async move { engine.put_if_absent(&realm_id, &key, &value).await })
        }))
    }

    fn enqueue_batch_if_absent(
        &self,
        realm_id: &RealmId,
        guard_key: &[u8],
        guard_value: &[u8],
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, crate::storage::StorageError> {
        let guarded = [&[(guard_key.to_vec(), guard_value.to_vec())], entries].concat();
        let rows = RowWrite {
            conditions: &[Precondition::absent(guard_key.to_vec())],
            puts: &guarded,
            ..RowWrite::default()
        };
        if let Some(done) = self.marked_write(true, realm_id, rows) {
            return done.map(|written| written.then_some(ALREADY_DURABLE));
        }
        if let Some(done) = self.single_node_write(true, |inner| {
            inner.enqueue_batch_if_absent(realm_id, guard_key, guard_value, entries)
        }) {
            return done;
        }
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
    ) -> Result<Option<StorageDurabilityHandle>, crate::storage::StorageError> {
        let rows = RowWrite {
            conditions,
            puts,
            deletes,
        };
        if let Some(done) = self.marked_write(!puts.is_empty(), realm_id, rows) {
            return done.map(|written| written.then_some(ALREADY_DURABLE));
        }
        if let Some(done) = self.single_node_write(!puts.is_empty(), |inner| {
            inner.enqueue_write_batch_if(realm_id, conditions, puts, deletes)
        }) {
            return done;
        }
        let answer = tokio::task::block_in_place(|| {
            self.engine.runtime().block_on(
                self.engine
                    .write_batch_if(realm_id, conditions, puts, deletes),
            )
        });
        let written = if puts.is_empty() && deletes.is_empty() {
            answer.map_err(|e| match e {
                ClusterError::Storage(e) => e,
                e => WriteTrace::unavailable(
                    crate::storage::ClusterUnavailableCause::NoLeader,
                    format!("raft: {e}"),
                ),
            })
        } else {
            write_answer(answer)
        }?;
        Ok(written.then_some(ALREADY_DURABLE))
    }

    fn write_batch_in_time(
        &self,
        realm_id: &RealmId,
        rows: RowWrite<'_>,
        in_time: &(dyn Fn() -> bool + Sync),
    ) -> Result<InTimeWrite, crate::storage::StorageError> {
        write_answer(tokio::task::block_in_place(|| {
            let write = self.engine.write_batch_in_time(realm_id, rows, in_time);
            self.engine.runtime().block_on(write)
        }))
    }

    fn increment_u64(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<u64, crate::storage::StorageError> {
        if let Some(done) = self.single_node_write(true, |inner| inner.increment_u64(realm_id, key))
        {
            return done;
        }
        let engine = Arc::clone(&self.engine);
        let realm_id = realm_id.clone();
        let key = key.to_vec();
        write_answer(tokio::task::block_in_place(|| {
            self.engine
                .runtime()
                .block_on(async move { engine.increment_u64(&realm_id, &key).await })
        }))
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, crate::storage::StorageError> {
        self.engine.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.engine.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.engine.complete_snapshot_restore()
    }

    fn flush_memtable(&self) -> Result<(), crate::storage::StorageError> {
        self.engine.flush_memtable()
    }
}
