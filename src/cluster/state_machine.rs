use crate::core::LockUnpoisoned;
use std::collections::{BTreeSet, HashMap};
use std::io::{BufReader, Read};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

use openraft::storage::RaftSnapshotBuilder;
use openraft::storage::RaftStateMachine;
use openraft::{
    EntryPayload, LogId, Snapshot, SnapshotMeta, StorageError, StorageIOError, StoredMembership,
};
use serde::Serialize;
use tokio::task::spawn_blocking;
use tracing::{debug, info, instrument};

use crate::cluster::read_gate::ReadGate;
use crate::cluster::snapshot_file::{remove_file_off_runtime, SnapshotFile};
use crate::cluster::snapshot_store::{Part, SnapshotStore, StoredSnapshot};
use crate::cluster::snapshot_stream::{Record, StreamReader, StreamWriter};
use crate::cluster::types::{HearthLogResponse, HearthNode, HearthRaftConfig, RaftCommand};
use crate::cluster::ReplicatedWriteObserver;
use crate::core::{encode_realm_id, is_node_local_key, RealmId, SwapCell};
use crate::storage::{
    EmbeddedStorageEngine, Precondition, StorageDurabilityHandle, StorageEngine, SEALED_CHUNK_LEN,
};

fn io_write_err(e: impl std::error::Error + Send + Sync + 'static) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::write(&e),
    }
}

fn io_read_err(e: impl std::error::Error + Send + Sync + 'static) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::read(&e),
    }
}

fn to_write_err<E: std::error::Error + Send + Sync + 'static>(e: E) -> StorageError<u64> {
    io_write_err(e)
}

fn to_read_err<E: std::error::Error + Send + Sync + 'static>(e: E) -> StorageError<u64> {
    io_read_err(e)
}

#[derive(Default)]
struct NewestMarkers(std::sync::Mutex<HashMap<RealmId, u64>>);

impl NewestMarkers {
    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<RealmId, u64>> {
        self.0.lock_unpoisoned()
    }

    fn take_older(
        &self,
        engine: &dyn StorageEngine,
        realm: &RealmId,
        marker: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::storage::StorageError> {
        let newest = self.locked().remove(realm);
        match newest.map(conditional_marker_key) {
            Some(older) if older != marker => Ok(vec![older]),
            _ => engine.scan_keys(realm, SM_CONDITIONAL_PREFIX, marker),
        }
    }
}

struct ObservedWrite {
    realm: RealmId,
    puts: Vec<Row>,
    deletes: Vec<Vec<u8>>,
}

struct Unsynced {
    engine: Arc<dyn StorageEngine>,
    written: std::sync::Mutex<UnsyncedWrites>,
}

#[derive(Default)]
struct UnsyncedWrites {
    handles: Vec<StorageDurabilityHandle>,
    bytes: usize,
}

impl Unsynced {
    fn new(engine: Arc<dyn StorageEngine>) -> Self {
        Self {
            engine,
            written: std::sync::Mutex::default(),
        }
    }

    fn write(
        &self,
        realm: &RealmId,
        puts: &[Row],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        let handle = self.engine.enqueue_write_batch(realm, puts, deletes)?;
        let mut written = self.written.lock_unpoisoned();
        written.handles.push(handle);
        written.bytes += puts.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
        Ok(())
    }

    fn is_full(&self) -> bool {
        let written = self.written.lock_unpoisoned();
        written.handles.len() >= UNSYNCED_WRITES || written.bytes >= UNSYNCED_BYTES
    }

    fn sync(&self) -> Result<(), crate::storage::StorageError> {
        let mut handles = std::mem::take(&mut *self.written.lock_unpoisoned()).handles;
        if let Some(leads) = handles
            .iter()
            .position(StorageDurabilityHandle::leads_commit)
        {
            self.engine
                .await_batch_durable(handles.swap_remove(leads))?;
        }
        for handle in handles {
            self.engine.await_batch_durable(handle)?;
        }
        Ok(())
    }
}

type SnapshotSlot = Arc<std::sync::Mutex<Option<Arc<StoredSnapshot>>>>;

fn snapshot_slot_get(slot: &SnapshotSlot) -> Option<Arc<StoredSnapshot>> {
    slot.lock_unpoisoned().clone()
}

fn snapshot_slot_offer(slot: &SnapshotSlot, snap: Arc<StoredSnapshot>) {
    let loser;
    {
        let mut guard = slot.lock_unpoisoned();
        let newer = guard
            .as_ref()
            .is_none_or(|cur| cur.meta.last_log_id <= snap.meta.last_log_id);
        loser = if newer {
            guard.replace(snap)
        } else {
            Some(snap)
        };
    }
    if let Some(old) = &loser {
        old.retire();
    }
}

fn open_for_send(
    store: &SnapshotStore,
    snap: &StoredSnapshot,
) -> Result<Snapshot<HearthRaftConfig>, StorageError<u64>> {
    let file = SnapshotFile::open(store.files(), snap.path()).map_err(io_read_err)?;
    Ok(Snapshot {
        meta: snap.meta.clone(),
        snapshot: Box::new(file),
    })
}

fn join_err(e: &tokio::task::JoinError) -> StorageError<u64> {
    io_write_err(std::io::Error::other(e.to_string()))
}

pub struct HearthSnapshotBuilder {
    view: Result<Arc<dyn StorageEngine>, String>,
    last_applied: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, HearthNode>,
    current: SnapshotSlot,
    store: SnapshotStore,
}

impl RaftSnapshotBuilder<HearthRaftConfig> for HearthSnapshotBuilder {
    #[instrument(skip(self), name = "snapshot_build")]
    async fn build_snapshot(&mut self) -> Result<Snapshot<HearthRaftConfig>, StorageError<u64>> {
        let view = self
            .view
            .clone()
            .map_err(|e| io_read_err(std::io::Error::other(e)))?;
        let meta = SnapshotMeta {
            last_log_id: self.last_applied,
            last_membership: self.last_membership.clone(),
            snapshot_id: format!(
                "snap-{}-{}",
                self.last_applied.as_ref().map_or(0, |id| id.index),
                uuid::Uuid::new_v4()
            ),
        };
        let store = self.store.clone();
        let current = Arc::clone(&self.current);
        let build_meta = meta.clone();
        let (snapshot, realms, rows) = spawn_blocking(move || {
            let (stored, realms, rows) = write_snapshot(view.as_ref(), &store, build_meta)?;
            let snapshot = open_for_send(&store, &stored)?;
            snapshot_slot_offer(&current, stored);
            Ok::<_, StorageError<u64>>((snapshot, realms, rows))
        })
        .await
        .map_err(|e| join_err(&e))??;

        info!(
            snapshot_id = %meta.snapshot_id,
            realms,
            rows,
            "snapshot built"
        );
        Ok(snapshot)
    }
}

fn write_snapshot(
    view: &dyn StorageEngine,
    store: &SnapshotStore,
    meta: SnapshotMeta<u64, HearthNode>,
) -> Result<(Arc<StoredSnapshot>, u64, u64), StorageError<u64>> {
    let part = store.new_part(Part::Build);
    let written = (|| {
        let writer = store.files().create(&part).map_err(io_write_err)?;
        let mut stream = StreamWriter::new(writer, &meta).map_err(io_write_err)?;
        let (mut realms, mut rows) = (0u64, 0u64);
        for realm in view.list_realms().map_err(io_read_err)? {
            let mut started = false;
            let mut failed = None;
            view.visit_entries(&realm, &[], &[0xFF; 256], &mut |key, value| {
                if is_state_machine_meta_key(key) || is_node_local_key(key) {
                    return ControlFlow::Continue(());
                }
                let row = if started {
                    stream.row(key, value)
                } else {
                    started = true;
                    stream
                        .begin_realm(&realm)
                        .and_then(|()| stream.row(key, value))
                };
                match row {
                    Ok(()) => {
                        rows += 1;
                        ControlFlow::Continue(())
                    }
                    Err(e) => {
                        failed = Some(e);
                        ControlFlow::Break(())
                    }
                }
            })
            .map_err(io_read_err)?;
            if let Some(e) = failed {
                return Err(io_write_err(e));
            }
            realms += u64::from(started);
        }
        stream
            .finish()
            .and_then(crate::storage::SealedWriter::finish)
            .map_err(io_write_err)?;
        Ok((realms, rows))
    })();
    match written {
        Ok((realms, rows)) => {
            let stored = store.keep(&part, meta).map_err(io_write_err)?;
            Ok((stored, realms, rows))
        }
        Err(e) => {
            store.discard(&part);
            Err(e)
        }
    }
}

#[derive(Debug)]
pub struct RetiredNodes(SwapCell<BTreeSet<u64>>);

impl RetiredNodes {
    fn new(ids: BTreeSet<u64>) -> Self {
        Self(SwapCell::from_pointee(ids))
    }

    #[must_use]
    pub fn load(&self) -> Arc<BTreeSet<u64>> {
        self.0.load()
    }

    fn store(&self, ids: BTreeSet<u64>) {
        self.0.store(Arc::new(ids));
    }
}

#[derive(Clone, Default)]
pub struct ObserverSlot(Arc<OnceLock<Weak<dyn ReplicatedWriteObserver>>>);

impl ObserverSlot {
    #[must_use]
    pub fn set(&self, observer: &Arc<dyn ReplicatedWriteObserver>) -> bool {
        self.0.set(Arc::downgrade(observer)).is_ok()
    }

    #[must_use]
    pub fn get(&self) -> Option<Arc<dyn ReplicatedWriteObserver>> {
        self.0.get().and_then(Weak::upgrade)
    }
}

pub struct HearthStateMachine {
    engine: Arc<dyn StorageEngine>,
    last_applied: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, HearthNode>,
    current_snapshot: SnapshotSlot,
    store: SnapshotStore,
    observer: ObserverSlot,
    read_gate: Option<Arc<ReadGate>>,
    retired: Arc<RetiredNodes>,
    alive: Arc<()>,
    newest_markers: Arc<NewestMarkers>,
    unsynced: Arc<Unsynced>,
    not_observed: Vec<ObservedWrite>,
}

impl HearthStateMachine {
    pub fn new(engine: Arc<EmbeddedStorageEngine>) -> Result<Self, StorageError<u64>> {
        Self::with_observer_slot(engine, ObserverSlot::default())
    }

    pub fn with_observer_slot(
        engine: Arc<EmbeddedStorageEngine>,
        observer: ObserverSlot,
    ) -> Result<Self, StorageError<u64>> {
        let store =
            SnapshotStore::open(engine.sealed_files(), engine.data_dir()).map_err(io_read_err)?;
        let engine: Arc<dyn StorageEngine> = engine;
        let (last_applied, last_membership) = load_applied_state(engine.as_ref())?;
        let retired = load_retired(engine.as_ref())?;
        let current = store.recover(last_applied).map_err(io_read_err)?;
        let unsynced = Arc::new(Unsynced::new(Arc::clone(&engine)));
        Ok(Self {
            engine,
            last_applied,
            last_membership,
            current_snapshot: Arc::new(std::sync::Mutex::new(current.map(Arc::new))),
            store,
            observer,
            read_gate: None,
            retired: Arc::new(RetiredNodes::new(retired)),
            alive: Arc::new(()),
            newest_markers: Arc::default(),
            unsynced,
            not_observed: Vec::new(),
        })
    }

    pub fn open(
        engine: Arc<EmbeddedStorageEngine>,
        observer: ObserverSlot,
        last_purged: Option<LogId<u64>>,
    ) -> Result<Self, StorageError<u64>> {
        if let Some(purged) = last_purged {
            let (applied, _) = load_applied_state(engine.as_ref())?;
            if applied < Some(purged) {
                finish_install_behind_log(&engine, purged)?;
            }
        }
        Self::with_observer_slot(engine, observer)
    }

    #[must_use]
    pub fn retired_nodes(&self) -> Arc<RetiredNodes> {
        Arc::clone(&self.retired)
    }

    pub(crate) fn alive(&self) -> Weak<()> {
        Arc::downgrade(&self.alive)
    }

    #[must_use]
    pub(crate) fn with_read_gate(mut self, gate: Arc<ReadGate>) -> Self {
        if let Some(applied) = self.last_applied {
            gate.note_applied(applied.index);
        }
        self.read_gate = Some(gate);
        self
    }

    fn note_applied(&self) {
        if let (Some(gate), Some(applied)) = (&self.read_gate, self.last_applied) {
            gate.note_applied(applied.index);
        }
    }

    #[must_use]
    pub fn has_no_applied_state(&self) -> bool {
        self.last_applied.is_none()
    }
}

impl RaftStateMachine<HearthRaftConfig> for HearthStateMachine {
    type SnapshotBuilder = HearthSnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, HearthNode>), StorageError<u64>> {
        Ok((self.last_applied, self.last_membership.clone()))
    }

    #[instrument(skip(self, entries), name = "sm_apply")]
    async fn apply<I>(&mut self, entries: I) -> Result<Vec<HearthLogResponse>, StorageError<u64>>
    where
        I: IntoIterator<Item = openraft::Entry<HearthRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        let mut responses = Vec::with_capacity(entries.len());
        let start = Instant::now();
        let count = entries.len();

        for entry in entries {
            if self.unsynced.is_full() {
                self.sync().await?;
            }
            let applied_row = encode_row(&entry.log_id)?;
            let response = match &entry.payload {
                EntryPayload::Blank => {
                    self.write_meta_rows(vec![(SM_APPLIED_KEY.to_vec(), applied_row)])
                        .await?;
                    HearthLogResponse::default()
                }

                EntryPayload::Normal(cmd) => {
                    self.apply_command(entry.log_id.index, applied_row, cmd.clone())
                        .await?
                }

                EntryPayload::Membership(membership) => {
                    let stored = StoredMembership::new(Some(entry.log_id), membership.clone());
                    self.write_meta_rows(vec![
                        (SM_APPLIED_KEY.to_vec(), applied_row),
                        (SM_MEMBERSHIP_KEY.to_vec(), encode_row(&stored)?),
                    ])
                    .await?;
                    self.last_membership = stored;
                    debug!(log_id = ?entry.log_id, "membership change applied");
                    HearthLogResponse::default()
                }
            };
            self.last_applied = Some(entry.log_id);

            responses.push(response);
        }
        self.sync().await?;
        self.note_applied();

        let elapsed = start.elapsed();
        if count > 0 {
            let applied = u128::from(u64::try_from(count).unwrap_or(u64::MAX));
            let entries_per_sec = applied * 1_000_000 / elapsed.as_micros().max(1);
            debug!(
                entries = count,
                elapsed_ms = elapsed.as_millis(),
                entries_per_sec,
                "state machine apply complete"
            );
        }

        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        let engine = Arc::clone(&self.engine);
        let view = match spawn_blocking(move || engine.read_snapshot()).await {
            Ok(Ok(Some(view))) => Ok(view),
            Ok(Ok(None)) => Err("the storage engine cannot make a point-in-time view".to_string()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        HearthSnapshotBuilder {
            view,
            last_applied: self.last_applied,
            last_membership: self.last_membership.clone(),
            current: Arc::clone(&self.current_snapshot),
            store: self.store.clone(),
        }
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<SnapshotFile>, StorageError<u64>> {
        let store = self.store.clone();
        let file = spawn_blocking(move || {
            SnapshotFile::create(store.files(), &store.new_part(Part::Receive))
        })
        .await
        .map_err(|e| join_err(&e))?
        .map_err(io_write_err)?;
        Ok(Box::new(file))
    }

    #[instrument(skip(self, snapshot), name = "sm_install_snapshot")]
    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, HearthNode>,
        snapshot: Box<SnapshotFile>,
    ) -> Result<(), StorageError<u64>> {
        let (part, summary) = snapshot.take_received().map_err(io_read_err)?;
        self.newest_markers.locked().clear();
        let mut unkept = UnkeptFile::new(&self.store, &part);
        if summary.meta != *meta {
            return Err(io_read_err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the received snapshot's META does not match the install request",
            )));
        }

        if let Some(gate) = &self.read_gate {
            gate.begin_install();
        }
        let files = self.store.files().clone();
        let restore_from = part.clone();
        let stream = spawn_blocking(move || open_stream(&files, &restore_from))
            .await
            .map_err(|e| join_err(&e))??;
        unkept.kept();
        let engine = Arc::clone(&self.engine);
        let store = self.store.clone();
        let kept_meta = meta.clone();
        let (stored, retired) = spawn_blocking(move || {
            engine
                .begin_snapshot_restore(&kept_meta.snapshot_id)
                .map_err(to_write_err)?;
            let stored = restore_and_keep(engine.as_ref(), &store, stream, &part, kept_meta)?;
            Ok::<_, StorageError<u64>>((stored, load_retired(engine.as_ref())?))
        })
        .await
        .map_err(|e| join_err(&e))??;
        self.retired.store(retired);

        if let Some(obs) = self.observer.get() {
            let engine = Arc::clone(&self.engine);
            spawn_blocking(move || obs.on_replicated_reset(engine.as_ref()))
                .await
                .map_err(|e| join_err(&e))?
                .map_err(|e| io_write_err(std::io::Error::other(e)))?;
        }

        self.last_applied = meta.last_log_id;
        self.last_membership = meta.last_membership.clone();
        self.note_applied();
        if let Some(gate) = &self.read_gate {
            gate.end_install();
        }

        snapshot_slot_offer(&self.current_snapshot, stored);

        info!(
            snapshot_id = %meta.snapshot_id,
            realms = summary.realms,
            rows = summary.rows,
            "snapshot installed"
        );

        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<HearthRaftConfig>>, StorageError<u64>> {
        let Some(snap) = snapshot_slot_get(&self.current_snapshot) else {
            return Ok(None);
        };
        let store = self.store.clone();
        spawn_blocking(move || open_for_send(&store, &snap).map(Some))
            .await
            .map_err(|e| join_err(&e))?
    }
}

struct UnkeptFile {
    store: SnapshotStore,
    path: Option<PathBuf>,
}

impl UnkeptFile {
    fn new(store: &SnapshotStore, path: &Path) -> Self {
        Self {
            store: store.clone(),
            path: Some(path.to_path_buf()),
        }
    }

    fn kept(&mut self) {
        self.path = None;
    }
}

impl Drop for UnkeptFile {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            remove_file_off_runtime(self.store.files().fs(), path);
        }
    }
}

impl HearthStateMachine {
    async fn write_meta_rows(
        &self,
        rows: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), StorageError<u64>> {
        let unsynced = Arc::clone(&self.unsynced);
        spawn_blocking(move || {
            unsynced
                .write(&meta_realm(), &rows, &[])
                .map_err(to_write_err)
        })
        .await
        .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))?
    }

    async fn sync(&mut self) -> Result<(), StorageError<u64>> {
        let unsynced = Arc::clone(&self.unsynced);
        spawn_blocking(move || unsynced.sync().map_err(to_write_err))
            .await
            .map_err(|e| join_err(&e))??;
        let written = std::mem::take(&mut self.not_observed);
        let Some(observer) = self.observer.get() else {
            return Ok(());
        };
        for ObservedWrite {
            realm,
            puts,
            deletes,
        } in &written
        {
            for (key, value) in puts {
                observer.on_replicated_put(realm, key, value);
            }
            for key in deletes {
                observer.on_replicated_delete(realm, key);
            }
        }
        Ok(())
    }

    async fn apply_command(
        &mut self,
        log_index: u64,
        applied_row: Vec<u8>,
        cmd: RaftCommand,
    ) -> Result<HearthLogResponse, StorageError<u64>> {
        let (realm, conditions, puts, deletes) = match cmd {
            RaftCommand::Put {
                leader_timestamp: _,
                realm,
                key,
                value,
            } => (realm, Vec::new(), vec![(key, value)], Vec::new()),
            RaftCommand::Delete {
                leader_timestamp: _,
                realm,
                key,
            } => (realm, Vec::new(), Vec::new(), vec![key]),
            RaftCommand::Batch {
                leader_timestamp: _,
                realm,
                entries,
            } => (realm, Vec::new(), entries, Vec::new()),
            RaftCommand::WriteBatch {
                leader_timestamp: _,
                realm,
                puts,
                deletes,
            } => (realm, Vec::new(), puts, deletes),
            RaftCommand::WriteBatchIf {
                leader_timestamp: _,
                realm,
                conditions,
                puts,
                deletes,
            } => (realm, conditions, puts, deletes),
            RaftCommand::PutIfAbsent {
                leader_timestamp: _,
                realm,
                key,
                value,
            } => (
                realm,
                vec![Precondition::absent(key.clone())],
                vec![(key, value)],
                Vec::new(),
            ),
            RaftCommand::IncrementU64 {
                leader_timestamp: _,
                realm,
                key,
            } => {
                return self
                    .apply_increment(log_index, applied_row, realm, key)
                    .await
            }
            RaftCommand::RetireNode {
                leader_timestamp: _,
                node_id,
            } => return self.apply_retire(applied_row, node_id).await,
        };

        let batch = AppliedBatch {
            log_index,
            applied_row,
            realm: realm.clone(),
            conditions,
            puts: puts.clone(),
            deletes: deletes.clone(),
        };
        let (unsynced, newest_markers) =
            (Arc::clone(&self.unsynced), Arc::clone(&self.newest_markers));
        let success = spawn_blocking(move || batch.store(&unsynced, &newest_markers))
            .await
            .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))?
            .map_err(to_write_err)?;
        if success {
            self.not_observed.push(ObservedWrite {
                realm,
                puts,
                deletes,
            });
        }
        Ok(HearthLogResponse {
            success,
            payload: Vec::new(),
        })
    }

    async fn apply_retire(
        &self,
        applied_row: Vec<u8>,
        node_id: u64,
    ) -> Result<HearthLogResponse, StorageError<u64>> {
        let mut retired = BTreeSet::clone(&self.retired.load());
        retired.insert(node_id);
        self.write_meta_rows(vec![
            (SM_APPLIED_KEY.to_vec(), applied_row),
            (SM_RETIRED_KEY.to_vec(), encode_row(&retired)?),
        ])
        .await?;
        self.retired.store(retired);
        info!(node_id, "node ID retired");
        Ok(HearthLogResponse::default())
    }

    async fn apply_increment(
        &mut self,
        log_index: u64,
        applied_row: Vec<u8>,
        realm: RealmId,
        key: Vec<u8>,
    ) -> Result<HearthLogResponse, StorageError<u64>> {
        let unsynced = Arc::clone(&self.unsynced);
        let (e_realm, e_key) = (realm.clone(), key.clone());
        let outcome = spawn_blocking(move || {
            increment_once(&unsynced, &e_realm, &e_key, log_index, applied_row)
                .map_err(to_write_err)
        })
        .await
        .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))??;
        let (value, written) = match outcome {
            Increment::Repaired { value, reason } => {
                tracing::error!(
                    realm = %realm,
                    reason = %reason,
                    repaired_to = value,
                    "a replicated counter did not decode; repaired it to the entry's log index"
                );
                (value, true)
            }
            Increment::Applied(next) => (next, true),
            Increment::Replayed(current) => (current, false),
        };
        let value = value.to_le_bytes();
        if written {
            self.not_observed.push(ObservedWrite {
                realm,
                puts: vec![(key, value.to_vec())],
                deletes: Vec::new(),
            });
        }
        Ok(HearthLogResponse {
            success: true,
            payload: value.to_vec(),
        })
    }
}

type Row = (Vec<u8>, Vec<u8>);

type AppliedState = (Option<LogId<u64>>, StoredMembership<u64, HearthNode>);

const SM_APPLIED_KEY: &[u8] = b"\0raft:sm:applied";

const SM_MEMBERSHIP_KEY: &[u8] = b"\0raft:sm:membership";

const SM_RETIRED_KEY: &[u8] = b"\0raft:retired";

const SM_CONDITIONAL_PREFIX: &[u8] = b"\0raft:cond:";

struct AppliedBatch {
    log_index: u64,
    applied_row: Vec<u8>,
    realm: RealmId,
    conditions: Vec<Precondition>,
    puts: Vec<(Vec<u8>, Vec<u8>)>,
    deletes: Vec<Vec<u8>>,
}

impl AppliedBatch {
    fn store(
        self,
        unsynced: &Unsynced,
        newest_markers: &NewestMarkers,
    ) -> Result<bool, crate::storage::StorageError> {
        let engine = unsynced.engine.as_ref();
        let realm = &self.realm;
        let conditional = !self.conditions.is_empty();
        let marker = conditional_marker_key(self.log_index);
        let applied = (SM_APPLIED_KEY.to_vec(), self.applied_row);
        let replayed = conditional && engine.get(realm, &marker)?.is_some();
        for condition in self.conditions.iter().filter(|_| !replayed) {
            if !condition.holds(engine.get(realm, &condition.key)?.as_deref()) {
                unsynced.write(realm, &[applied], &[])?;
                return Ok(false);
            }
        }
        let moved = moved_sidecars(
            engine,
            realm,
            self.puts.iter().map(|(k, _)| k).chain(&self.deletes),
            self.log_index,
        )?;
        let mut rows = self.puts;
        let mut stale = self.deletes;
        if conditional {
            stale.extend(newest_markers.take_older(engine, realm, &marker)?);
            rows.push((marker, Vec::new()));
        }
        rows.extend(moved);
        rows.push(applied);
        unsynced.write(realm, &rows, &stale)?;
        if conditional {
            newest_markers.locked().insert(self.realm, self.log_index);
        }
        Ok(true)
    }
}

fn conditional_marker_key(log_index: u64) -> Vec<u8> {
    [SM_CONDITIONAL_PREFIX, &log_index.to_be_bytes()].concat()
}

fn meta_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn is_state_machine_meta_key(key: &[u8]) -> bool {
    key == SM_APPLIED_KEY || key == SM_MEMBERSHIP_KEY
}

fn encode_row<T: Serialize>(value: &T) -> Result<Vec<u8>, StorageError<u64>> {
    serde_json::to_vec(value).map_err(|e| io_write_err(std::io::Error::other(e.to_string())))
}

fn load_applied_state(engine: &dyn StorageEngine) -> Result<AppliedState, StorageError<u64>> {
    let decode = |bytes: &[u8]| -> Result<LogId<u64>, StorageError<u64>> {
        serde_json::from_slice(bytes).map_err(|e| io_read_err(std::io::Error::other(e.to_string())))
    };
    let mut last_applied: Option<LogId<u64>> = None;
    for realm in engine.list_realms().map_err(io_read_err)? {
        if let Some(bytes) = engine.get(&realm, SM_APPLIED_KEY).map_err(io_read_err)? {
            last_applied = last_applied.max(Some(decode(&bytes)?));
        }
    }
    let membership = match engine
        .get(&meta_realm(), SM_MEMBERSHIP_KEY)
        .map_err(io_read_err)?
    {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| io_read_err(std::io::Error::other(e.to_string())))?,
        None => StoredMembership::default(),
    };
    Ok((last_applied, membership))
}

fn load_retired(engine: &dyn StorageEngine) -> Result<BTreeSet<u64>, StorageError<u64>> {
    match engine
        .get(&meta_realm(), SM_RETIRED_KEY)
        .map_err(io_read_err)?
    {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| io_read_err(std::io::Error::other(e.to_string()))),
        None => Ok(BTreeSet::new()),
    }
}

const APPLIED_INDEX_SUFFIX: &[u8] = b"\0raft:applied-index";

fn applied_index_key(key: &[u8]) -> Vec<u8> {
    let mut marker = Vec::with_capacity(key.len() + APPLIED_INDEX_SUFFIX.len());
    marker.extend_from_slice(key);
    marker.extend_from_slice(APPLIED_INDEX_SUFFIX);
    marker
}

fn moved_sidecars<'k>(
    engine: &dyn StorageEngine,
    realm: &RealmId,
    keys: impl Iterator<Item = &'k Vec<u8>>,
    log_index: u64,
) -> Result<Vec<Row>, crate::storage::StorageError> {
    let mut moved = Vec::new();
    for key in keys {
        if key.ends_with(APPLIED_INDEX_SUFFIX) || is_state_machine_meta_key(key) {
            continue;
        }
        let marker = applied_index_key(key);
        if engine.get(realm, &marker)?.is_some() {
            moved.push((marker, log_index.to_le_bytes().to_vec()));
        }
    }
    Ok(moved)
}

#[derive(Debug, PartialEq, Eq)]
enum Increment {
    Applied(u64),
    Replayed(u64),
    Repaired { value: u64, reason: String },
}

fn increment_once(
    unsynced: &Unsynced,
    realm: &RealmId,
    key: &[u8],
    log_index: u64,
    applied_row: Vec<u8>,
) -> Result<Increment, crate::storage::StorageError> {
    let engine = unsynced.engine.as_ref();
    let marker = applied_index_key(key);
    let applied = (SM_APPLIED_KEY.to_vec(), applied_row);
    let (current, last_index) = match (
        crate::storage::decode_u64_counter(engine.get(realm, key)?.as_deref()),
        crate::storage::decode_u64_counter(engine.get(realm, &marker)?.as_deref()),
    ) {
        (Ok(current), Ok(last_index)) => (current, last_index),
        (Err(e), _) | (_, Err(e)) => {
            unsynced.write(
                realm,
                &[
                    (key.to_vec(), log_index.to_le_bytes().to_vec()),
                    (marker, log_index.to_le_bytes().to_vec()),
                    applied,
                ],
                &[],
            )?;
            return Ok(Increment::Repaired {
                value: log_index,
                reason: e.to_string(),
            });
        }
    };
    if last_index >= log_index {
        unsynced.write(realm, &[applied], &[])?;
        return Ok(Increment::Replayed(current));
    }
    let next = current.saturating_add(1);
    unsynced.write(
        realm,
        &[
            (key.to_vec(), next.to_le_bytes().to_vec()),
            (marker, log_index.to_le_bytes().to_vec()),
            applied,
        ],
        &[],
    )?;
    Ok(Increment::Applied(next))
}

const UNSYNCED_WRITES: usize = 512;
const UNSYNCED_BYTES: usize = 8 * 1024 * 1024;

const RESTORE_BATCH_ROWS: usize = 4096;
const RESTORE_BATCH_BYTES: usize = 4 * 1024 * 1024;

fn open_stream(
    files: &crate::storage::SealedFiles,
    path: &Path,
) -> Result<StreamReader<impl Read>, StorageError<u64>> {
    let reader = files.open(path).map_err(io_read_err)?;
    StreamReader::new(BufReader::with_capacity(SEALED_CHUNK_LEN, reader)).map_err(to_read_err)
}

fn clear_realm(
    engine: &dyn StorageEngine,
    realm: &RealmId,
    keeps: fn(&[u8]) -> bool,
) -> Result<(), StorageError<u64>> {
    let mut start = Vec::new();
    loop {
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut bytes = 0;
        engine
            .visit_keys(realm, &start, &[0xFF; 256], &mut |key| {
                if keeps(key) {
                    return ControlFlow::Continue(());
                }
                bytes += key.len();
                keys.push(key.to_vec());
                if keys.len() >= RESTORE_BATCH_ROWS || bytes >= RESTORE_BATCH_BYTES {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .map_err(to_write_err)?;
        let Some(last) = keys.last() else {
            return Ok(());
        };
        let full = keys.len() >= RESTORE_BATCH_ROWS || bytes >= RESTORE_BATCH_BYTES;
        start.clone_from(last);
        start.push(0);
        engine
            .write_batch(realm, &[], &keys)
            .map_err(to_write_err)?;
        if !full {
            return Ok(());
        }
    }
}

fn put_rows(
    engine: &dyn StorageEngine,
    realm: Option<&RealmId>,
    rows: &mut Vec<(Vec<u8>, Vec<u8>)>,
    bytes: &mut usize,
) -> Result<(), StorageError<u64>> {
    if let Some(realm) = realm {
        if !rows.is_empty() {
            engine.put_batch(realm, rows).map_err(to_write_err)?;
        }
    }
    rows.clear();
    *bytes = 0;
    Ok(())
}

fn is_a_realm(engine: &dyn StorageEngine, realm: &RealmId) -> Result<bool, StorageError<u64>> {
    if *realm == meta_realm() {
        return Ok(true);
    }
    let record = engine.get_uncached(&RealmId::system(), &encode_realm_id(realm));
    Ok(record.map_err(to_write_err)?.is_some())
}

fn restore_snapshot_in_place<R: Read>(
    engine: &dyn StorageEngine,
    mut stream: StreamReader<R>,
    meta_rows: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), StorageError<u64>> {
    let mut on_disk_realms = engine.list_realms().map_err(to_write_err)?;
    for realm_id in &on_disk_realms {
        clear_realm(engine, realm_id, is_node_local_key)?;
    }

    let mut realm: Option<RealmId> = None;
    let mut rows = Vec::new();
    let mut bytes = 0;
    while let Some(record) = stream.next_record().map_err(to_read_err)? {
        match record {
            Record::Realm(next) => {
                put_rows(engine, realm.as_ref(), &mut rows, &mut bytes)?;
                on_disk_realms.retain(|on_disk| *on_disk != next);
                realm = Some(next);
            }
            Record::Row(key, _) if is_node_local_key(&key) => {}
            Record::Row(key, value) => {
                bytes += key.len() + value.len();
                rows.push((key, value));
                if rows.len() >= RESTORE_BATCH_ROWS || bytes >= RESTORE_BATCH_BYTES {
                    put_rows(engine, realm.as_ref(), &mut rows, &mut bytes)?;
                }
            }
        }
    }
    put_rows(engine, realm.as_ref(), &mut rows, &mut bytes)?;
    for absent in &on_disk_realms {
        if !is_a_realm(engine, absent)? {
            clear_realm(engine, absent, |_| false)?;
        }
    }
    engine
        .write_batch(&meta_realm(), meta_rows, &[])
        .map_err(to_write_err)?;
    Ok(())
}

fn restore_and_keep<R: Read>(
    engine: &dyn StorageEngine,
    store: &SnapshotStore,
    stream: StreamReader<R>,
    path: &Path,
    meta: SnapshotMeta<u64, HearthNode>,
) -> Result<Arc<StoredSnapshot>, StorageError<u64>> {
    let mut meta_rows = vec![(
        SM_MEMBERSHIP_KEY.to_vec(),
        encode_row(&meta.last_membership)?,
    )];
    if let Some(last) = &meta.last_log_id {
        meta_rows.push((SM_APPLIED_KEY.to_vec(), encode_row(last)?));
    }
    restore_snapshot_in_place(engine, stream, &meta_rows)?;
    let stored = store.keep(path, meta).map_err(io_write_err)?;
    engine.complete_snapshot_restore().map_err(to_write_err)?;
    Ok(stored)
}

fn finish_install_from_file(
    engine: &dyn StorageEngine,
    store: &SnapshotStore,
    path: &Path,
    meta: SnapshotMeta<u64, HearthNode>,
    torn: bool,
) -> Result<(), StorageError<u64>> {
    let stream = open_stream(store.files(), path)?;
    if !torn {
        engine
            .begin_snapshot_restore(&meta.snapshot_id)
            .map_err(to_write_err)?;
    }
    let snapshot_id = meta.snapshot_id.clone();
    let last = meta.last_log_id;
    restore_and_keep(engine, store, stream, path, meta)?;
    info!(
        snapshot_id = %snapshot_id,
        last_log_index = last.map(|l| l.index),
        "finished a snapshot install that a stopped process left unfinished"
    );
    Ok(())
}

fn finish_torn_install(engine: &EmbeddedStorageEngine, snapshot_id: &str) -> Result<(), String> {
    let store = SnapshotStore::open(engine.sealed_files(), engine.data_dir())
        .map_err(|e| format!("the snapshot directory does not open: {e}"))?;
    let found = store
        .find(|m| m.snapshot_id == snapshot_id)
        .map_err(|e| format!("the snapshot directory cannot be read: {e}"))?;
    let Some((path, meta)) = found else {
        return Err(format!(
            "no whole file of snapshot {snapshot_id} is in {}/",
            engine
                .data_dir()
                .join(crate::cluster::snapshot_store::DIR_NAME)
                .display()
        ));
    };
    finish_install_from_file(engine, &store, &path, meta, true)
        .map_err(|e| format!("the restore from {} failed: {e}", path.display()))
}

fn finish_install_behind_log(
    engine: &EmbeddedStorageEngine,
    purged: LogId<u64>,
) -> Result<(), StorageError<u64>> {
    let store =
        SnapshotStore::open(engine.sealed_files(), engine.data_dir()).map_err(io_read_err)?;
    let found = store
        .find(|m| m.last_log_id == Some(purged))
        .map_err(io_read_err)?;
    let Some((path, meta)) = found else {
        return Ok(());
    };
    info!(
        purged_index = purged.index,
        "the Raft log is purged past the applied state: finishing the snapshot install it was \
         purged for"
    );
    finish_install_from_file(engine, &store, &path, meta, false)
}

pub fn open_storage(
    config: crate::storage::StorageConfig,
    fs: Arc<dyn crate::storage::Fs>,
) -> Result<EmbeddedStorageEngine, crate::storage::StorageError> {
    EmbeddedStorageEngine::open_finishing_restore(config, fs, &finish_torn_install)
}

#[cfg(test)]
#[path = "state_machine_install_fence.rs"]
mod install_fence_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod restart_tests;
