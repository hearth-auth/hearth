use std::collections::BTreeSet;
use std::io::{BufReader, Read};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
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
use crate::core::{RealmId, SwapCell};
use crate::storage::{EmbeddedStorageEngine, StorageEngine, SEALED_CHUNK_LEN};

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

type SnapshotSlot = Arc<std::sync::Mutex<Option<Arc<StoredSnapshot>>>>;

fn snapshot_slot_get(slot: &SnapshotSlot) -> Option<Arc<StoredSnapshot>> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn snapshot_slot_offer(slot: &SnapshotSlot, snap: Arc<StoredSnapshot>) {
    let loser;
    {
        let mut guard = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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

fn join_err(e: tokio::task::JoinError) -> StorageError<u64> {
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
        .map_err(join_err)??;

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
                if is_state_machine_meta_key(key) {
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

pub struct HearthStateMachine {
    engine: Arc<dyn StorageEngine>,
    last_applied: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, HearthNode>,
    current_snapshot: SnapshotSlot,
    store: SnapshotStore,
    observer: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>>,
    read_gate: Option<Arc<ReadGate>>,
    retired: Arc<RetiredNodes>,
}

impl HearthStateMachine {
    pub fn new(engine: Arc<EmbeddedStorageEngine>) -> Result<Self, StorageError<u64>> {
        Self::with_observer_slot(engine, Arc::new(OnceLock::new()))
    }

    pub fn with_observer_slot(
        engine: Arc<EmbeddedStorageEngine>,
        observer: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>>,
    ) -> Result<Self, StorageError<u64>> {
        let store =
            SnapshotStore::open(engine.sealed_files(), engine.data_dir()).map_err(io_read_err)?;
        let engine: Arc<dyn StorageEngine> = engine;
        let (last_applied, last_membership) = load_applied_state(engine.as_ref())?;
        let retired = load_retired(engine.as_ref())?;
        let current = store.recover(last_applied).map_err(io_read_err)?;
        Ok(Self {
            engine,
            last_applied,
            last_membership,
            current_snapshot: Arc::new(std::sync::Mutex::new(current.map(Arc::new))),
            store,
            observer,
            read_gate: None,
            retired: Arc::new(RetiredNodes::new(retired)),
        })
    }

    pub fn open(
        engine: Arc<EmbeddedStorageEngine>,
        observer: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>>,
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
    #[allow(clippy::cast_precision_loss)]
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
        self.note_applied();

        let elapsed = start.elapsed();
        if count > 0 {
            let throughput = count as f64 / elapsed.as_secs_f64();
            info!(
                entries = count,
                elapsed_ms = elapsed.as_millis(),
                entries_per_sec = throughput as u64,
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
        .map_err(join_err)?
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
            .map_err(join_err)??;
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
        .map_err(join_err)??;
        self.retired.store(retired);

        if let Some(obs) = self.observer.get() {
            let obs = Arc::clone(obs);
            let engine = Arc::clone(&self.engine);
            spawn_blocking(move || obs.on_replicated_reset(engine.as_ref()))
                .await
                .map_err(join_err)?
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
            .map_err(join_err)?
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
        let engine = Arc::clone(&self.engine);
        spawn_blocking(move || {
            engine
                .write_batch(&meta_realm(), &rows, &[])
                .map_err(to_write_err)
        })
        .await
        .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))?
    }

    async fn apply_command(
        &mut self,
        log_index: u64,
        applied_row: Vec<u8>,
        cmd: RaftCommand,
    ) -> Result<HearthLogResponse, StorageError<u64>> {
        let engine = Arc::clone(&self.engine);

        let (realm, puts, deletes) = match cmd {
            RaftCommand::Put {
                leader_timestamp: _,
                realm,
                key,
                value,
            } => (realm, vec![(key, value)], Vec::new()),
            RaftCommand::Delete {
                leader_timestamp: _,
                realm,
                key,
            } => (realm, Vec::new(), vec![key]),
            RaftCommand::Batch {
                leader_timestamp: _,
                realm,
                entries,
            } => (realm, entries, Vec::new()),
            RaftCommand::WriteBatch {
                leader_timestamp: _,
                realm,
                puts,
                deletes,
            } => (realm, puts, deletes),
            RaftCommand::PutIfAbsent {
                leader_timestamp: _,
                realm,
                key,
                value,
            } => {
                return self
                    .apply_put_if_absent(log_index, applied_row, realm, key, value)
                    .await
            }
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

        let (e_realm, e_puts, e_deletes) = (realm.clone(), puts.clone(), deletes.clone());
        spawn_blocking(move || {
            let moved = moved_sidecars(
                engine.as_ref(),
                &e_realm,
                e_puts.iter().map(|(k, _)| k).chain(&e_deletes),
                log_index,
            )?;
            let mut rows = e_puts;
            rows.extend(moved);
            rows.push((SM_APPLIED_KEY.to_vec(), applied_row));
            engine.write_batch(&e_realm, &rows, &e_deletes)
        })
        .await
        .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))?
        .map_err(to_write_err)?;
        if let Some(obs) = self.observer.get() {
            for (key, value) in &puts {
                obs.on_replicated_put(&realm, key, value);
            }
            for key in &deletes {
                obs.on_replicated_delete(&realm, key);
            }
        }
        Ok(HearthLogResponse::default())
    }

    async fn apply_put_if_absent(
        &mut self,
        log_index: u64,
        applied_row: Vec<u8>,
        realm: RealmId,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<HearthLogResponse, StorageError<u64>> {
        let engine = Arc::clone(&self.engine);
        let (e_realm, e_key, e_value) = (realm.clone(), key.clone(), value.clone());
        let success = spawn_blocking(move || {
            let absent = engine.get(&e_realm, &e_key)?.is_none();
            let mut rows = Vec::with_capacity(3);
            if absent {
                rows.extend(moved_sidecars(
                    engine.as_ref(),
                    &e_realm,
                    std::iter::once(&e_key),
                    log_index,
                )?);
                rows.push((e_key, e_value));
            }
            rows.push((SM_APPLIED_KEY.to_vec(), applied_row));
            engine.write_batch(&e_realm, &rows, &[])?;
            Ok::<bool, crate::storage::StorageError>(absent)
        })
        .await
        .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))?
        .map_err(to_write_err)?;
        if success {
            if let Some(obs) = self.observer.get() {
                obs.on_replicated_put(&realm, &key, &value);
            }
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
        let engine = Arc::clone(&self.engine);
        let (e_realm, e_key) = (realm.clone(), key.clone());
        let outcome = spawn_blocking(move || {
            increment_once(engine.as_ref(), &e_realm, &e_key, log_index, applied_row)
                .map_err(to_write_err)
        })
        .await
        .map_err(|e| io_write_err(std::io::Error::other(e.to_string())))??;
        let value = match outcome {
            Increment::Repaired { value, reason } => {
                tracing::error!(
                    realm = %realm,
                    reason = %reason,
                    repaired_to = value,
                    "a replicated counter did not decode; repaired it to the entry's log index"
                );
                let bytes = value.to_le_bytes();
                if let Some(obs) = self.observer.get() {
                    obs.on_replicated_put(&realm, &key, &bytes);
                }
                bytes
            }
            Increment::Applied(next) => {
                let value = next.to_le_bytes();
                if let Some(obs) = self.observer.get() {
                    obs.on_replicated_put(&realm, &key, &value);
                }
                value
            }
            Increment::Replayed(current) => current.to_le_bytes(),
        };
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
    engine: &dyn StorageEngine,
    realm: &RealmId,
    key: &[u8],
    log_index: u64,
    applied_row: Vec<u8>,
) -> Result<Increment, crate::storage::StorageError> {
    let marker = applied_index_key(key);
    let applied = (SM_APPLIED_KEY.to_vec(), applied_row);
    let (current, last_index) = match (
        crate::storage::decode_u64_counter(engine.get(realm, key)?.as_deref()),
        crate::storage::decode_u64_counter(engine.get(realm, &marker)?.as_deref()),
    ) {
        (Ok(current), Ok(last_index)) => (current, last_index),
        (Err(e), _) | (_, Err(e)) => {
            engine.write_batch(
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
        engine.write_batch(realm, &[applied], &[])?;
        return Ok(Increment::Replayed(current));
    }
    let next = current.saturating_add(1);
    engine.write_batch(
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

const RESTORE_BATCH_ROWS: usize = 4096;
const RESTORE_BATCH_BYTES: usize = 4 * 1024 * 1024;

fn open_stream(
    files: &crate::storage::SealedFiles,
    path: &Path,
) -> Result<StreamReader<impl Read>, StorageError<u64>> {
    let reader = files.open(path).map_err(io_read_err)?;
    StreamReader::new(BufReader::with_capacity(SEALED_CHUNK_LEN, reader)).map_err(to_read_err)
}

fn clear_realm(engine: &dyn StorageEngine, realm: &RealmId) -> Result<(), StorageError<u64>> {
    let mut start = Vec::new();
    loop {
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut bytes = 0;
        engine
            .visit_keys(realm, &start, &[0xFF; 256], &mut |key| {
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

fn restore_snapshot_in_place<R: Read>(
    engine: &dyn StorageEngine,
    mut stream: StreamReader<R>,
    meta_rows: &[(Vec<u8>, Vec<u8>)],
) -> Result<(), StorageError<u64>> {
    let on_disk_realms = engine.list_realms().map_err(to_write_err)?;
    for realm_id in &on_disk_realms {
        clear_realm(engine, realm_id)?;
    }

    let mut realm: Option<RealmId> = None;
    let mut rows = Vec::new();
    let mut bytes = 0;
    while let Some(record) = stream.next_record().map_err(to_read_err)? {
        match record {
            Record::Realm(next) => {
                put_rows(engine, realm.as_ref(), &mut rows, &mut bytes)?;
                realm = Some(next);
            }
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
mod tests {
    use super::*;

    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId};
    use tempfile::tempdir;
    use uuid::Uuid;

    use crate::cluster::types::RaftCommand;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageError};

    fn make_realm() -> RealmId {
        RealmId::new(Uuid::new_v4())
    }

    fn make_log_id(index: u64) -> LogId<u64> {
        LogId::new(CommittedLeaderId::new(1, 0), index)
    }

    fn make_put_entry(
        index: u64,
        realm: RealmId,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::Put {
                leader_timestamp: 0,
                realm,
                key,
                value,
            }),
        }
    }

    fn make_delete_entry(index: u64, realm: RealmId, key: Vec<u8>) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::Delete {
                leader_timestamp: 0,
                realm,
                key,
            }),
        }
    }

    fn make_batch_entry(
        index: u64,
        realm: RealmId,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::Batch {
                leader_timestamp: 0,
                realm,
                entries,
            }),
        }
    }

    fn make_write_batch_entry(
        index: u64,
        realm: RealmId,
        puts: Vec<(Vec<u8>, Vec<u8>)>,
        deletes: Vec<Vec<u8>>,
    ) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::WriteBatch {
                leader_timestamp: 0,
                realm,
                puts,
                deletes,
            }),
        }
    }

    fn open_sm(dir: &std::path::Path) -> HearthStateMachine {
        let config = StorageConfig::dev(dir.to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open engine");
        HearthStateMachine::new(Arc::new(engine)).expect("state machine")
    }

    #[allow(clippy::unwrap_used)]
    pub(super) async fn transfer(
        to: &mut HearthStateMachine,
        snap: Snapshot<HearthRaftConfig>,
    ) -> Snapshot<HearthRaftConfig> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
        let mut from = snap.snapshot;
        from.seek(std::io::SeekFrom::Start(0)).await.unwrap();
        let mut received = to.begin_receiving_snapshot().await.unwrap();
        let mut buf = Vec::with_capacity(4 << 20);
        loop {
            buf.clear();
            while buf.len() < buf.capacity() {
                if from.read_buf(&mut buf).await.unwrap() == 0 {
                    break;
                }
            }
            if buf.is_empty() {
                break;
            }
            received.write_all(&buf).await.unwrap();
        }
        received.shutdown().await.unwrap();
        Snapshot {
            meta: snap.meta,
            snapshot: received,
        }
    }

    async fn install_received(
        to: &mut HearthStateMachine,
        snap: Snapshot<HearthRaftConfig>,
    ) -> Result<(), openraft::StorageError<u64>> {
        to.install_snapshot(&snap.meta, snap.snapshot).await
    }

    pub(super) async fn install(
        to: &mut HearthStateMachine,
        snap: Snapshot<HearthRaftConfig>,
    ) -> Result<(), openraft::StorageError<u64>> {
        let snap = transfer(to, snap).await;
        to.install_snapshot(&snap.meta, snap.snapshot).await
    }

    #[allow(clippy::unwrap_used)]
    pub(super) async fn snapshot_bytes(file: &mut SnapshotFile) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        file.seek(std::io::SeekFrom::Start(0)).await.unwrap();
        let mut out = Vec::new();
        file.read_to_end(&mut out).await.unwrap();
        out
    }

    #[allow(clippy::unwrap_used)]
    pub(super) async fn snapshot_rows(file: &mut SnapshotFile) -> Vec<(RealmId, Vec<u8>, Vec<u8>)> {
        let bytes = snapshot_bytes(file).await;
        let mut stream = StreamReader::new(&bytes[..]).unwrap();
        let mut realm = None;
        let mut rows = Vec::new();
        while let Some(record) = stream.next_record().unwrap() {
            match record {
                Record::Realm(r) => realm = Some(r),
                Record::Row(k, v) => rows.push((realm.clone().unwrap(), k, v)),
            }
        }
        rows
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn an_apply_completes_a_contact_waiting_for_its_commit_index() {
        let dir = tempdir().unwrap();
        let gate = Arc::new(ReadGate::new(500));
        let mut sm = open_sm(dir.path()).with_read_gate(Arc::clone(&gate));
        let blank = |index: u64| Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Blank,
        };
        let now = gate.now_ms();
        gate.record_contact_once_applied(now, Some(2));
        sm.apply([blank(1)]).await.unwrap();
        assert!(!gate.allows_at(now), "index 2 is not applied yet");
        sm.apply([blank(2)]).await.unwrap();
        assert!(gate.allows_at(now), "applied: the contact counts");
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn write_batch_command_applies_puts_and_deletes_together() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();

        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"old".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        sm.apply([make_write_batch_entry(
            2,
            realm.clone(),
            vec![(b"new".to_vec(), b"v2".to_vec())],
            vec![b"old".to_vec()],
        )])
        .await
        .unwrap();

        assert_eq!(sm.engine.get(&realm, b"new").unwrap(), Some(b"v2".to_vec()));
        assert_eq!(sm.engine.get(&realm, b"old").unwrap(), None);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn increment_command_returns_successive_values() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();
        let incr = |index: u64| Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
                leader_timestamp: 0,
                realm: realm.clone(),
                key: b"ctr".to_vec(),
            }),
        };

        let responses = sm.apply([incr(1), incr(2)]).await.unwrap();
        let values: Vec<u64> = responses
            .iter()
            .map(|r| crate::storage::decode_u64_counter(Some(&r.payload)).unwrap())
            .collect();
        assert_eq!(values, vec![1, 2]);
        assert_eq!(
            sm.engine.get(&realm, b"ctr").unwrap(),
            Some(2_u64.to_le_bytes().to_vec())
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn an_undecodable_counter_is_repaired_to_the_entry_index() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();
        let incr = |index: u64, key: &[u8]| Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
                leader_timestamp: 0,
                realm: realm.clone(),
                key: key.to_vec(),
            }),
        };
        let value = |r: &HearthLogResponse| crate::storage::decode_u64_counter(Some(&r.payload));
        sm.engine.put(&realm, b"ctr", b"bad").unwrap();
        sm.engine.put(&realm, b"ok", &3_u64.to_le_bytes()).unwrap();
        sm.engine
            .put(&realm, &applied_index_key(b"ok"), b"bad")
            .unwrap();

        let responses = sm
            .apply([
                incr(10, b"ctr"),
                incr(11, b"ok"),
                make_put_entry(12, realm.clone(), b"k".to_vec(), b"v".to_vec()),
                incr(13, b"ctr"),
            ])
            .await
            .expect("a corrupted counter must not fail the state machine");
        assert!(responses[0].success, "the corrupted counter is repaired");
        assert_eq!(
            value(&responses[0]).unwrap(),
            10,
            "repaired to the entry's index"
        );
        assert!(responses[1].success, "a corrupted sidecar is repaired too");
        assert_eq!(value(&responses[1]).unwrap(), 11);
        assert_eq!(
            value(&responses[3]).unwrap(),
            11,
            "the repaired counter increments normally afterwards"
        );
        assert_eq!(
            crate::storage::decode_u64_counter(
                sm.engine
                    .get(&realm, &applied_index_key(b"ctr"))
                    .unwrap()
                    .as_deref()
            )
            .unwrap(),
            13
        );
        assert_eq!(
            sm.engine.get(&realm, b"k").unwrap(),
            Some(b"v".to_vec()),
            "later entries still apply"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_replayed_increment_is_not_counted_twice() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let realm = make_realm();
        let incr = |index: u64| Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
                leader_timestamp: 0,
                realm: realm.clone(),
                key: b"ctr".to_vec(),
            }),
        };

        let mut sm = open_sm(&data);
        sm.apply([incr(1), incr(2)]).await.unwrap();
        drop(sm);

        let mut sm = open_sm(&data);
        sm.apply([incr(1), incr(2)]).await.unwrap();
        let fresh = sm.apply([incr(3)]).await.unwrap();

        assert_eq!(
            crate::storage::decode_u64_counter(Some(&fresh[0].payload)).unwrap(),
            3,
            "the first new increment after a replay returns 3"
        );
        assert_eq!(
            crate::storage::decode_u64_counter(sm.engine.get(&realm, b"ctr").unwrap().as_deref())
                .unwrap(),
            3,
            "three increments were committed; replaying two of them must not add two more"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn put_command_stores_value() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();

        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();

        let got = sm.engine.get(&realm, b"k").unwrap();
        assert_eq!(got, Some(b"v".to_vec()));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn delete_command_removes_value() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();

        sm.apply([
            make_put_entry(1, realm.clone(), b"k".to_vec(), b"v".to_vec()),
            make_delete_entry(2, realm.clone(), b"k".to_vec()),
        ])
        .await
        .unwrap();

        let got = sm.engine.get(&realm, b"k").unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn batch_command_writes_all_pairs() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();
        let pairs = vec![
            (b"a".to_vec(), b"1".to_vec()),
            (b"b".to_vec(), b"2".to_vec()),
            (b"c".to_vec(), b"3".to_vec()),
        ];

        sm.apply([make_batch_entry(1, realm.clone(), pairs.clone())])
            .await
            .unwrap();

        for (k, v) in &pairs {
            let got = sm.engine.get(&realm, k).unwrap();
            assert_eq!(got.as_deref(), Some(v.as_slice()));
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn last_applied_tracks_log_index() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        let realm = make_realm();

        assert!(sm.applied_state().await.unwrap().0.is_none());

        sm.apply([
            make_put_entry(1, realm.clone(), b"x".to_vec(), b"y".to_vec()),
            make_put_entry(5, realm.clone(), b"a".to_vec(), b"b".to_vec()),
        ])
        .await
        .unwrap();

        let (last, _) = sm.applied_state().await.unwrap();
        assert_eq!(last.unwrap().index, 5);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_install_leaves_an_exact_user_count() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let realm = make_realm();
        let user = |name: &str| {
            let mut key = crate::core::USER_RECORD_KEY_PREFIX.to_vec();
            key.extend_from_slice(name.as_bytes());
            key
        };

        let snapshot = {
            let mut sm_a = open_sm(&dir_a.path().join("data"));
            sm_a.apply([make_batch_entry(
                1,
                realm.clone(),
                vec![
                    (user("a"), b"1".to_vec()),
                    (user("b"), b"1".to_vec()),
                    (user("c"), b"1".to_vec()),
                ],
            )])
            .await
            .unwrap();
            let mut builder = sm_a.get_snapshot_builder().await;
            builder.build_snapshot().await.unwrap()
        };

        let mut sm_b = open_sm(&dir_b.path().join("data"));
        sm_b.apply([make_batch_entry(
            1,
            realm.clone(),
            vec![(user("a"), b"old".to_vec()), (user("z"), b"old".to_vec())],
        )])
        .await
        .unwrap();
        install(&mut sm_b, snapshot).await.unwrap();

        let prefix = crate::core::USER_RECORD_KEY_PREFIX;
        let walked = sm_b
            .engine
            .scan_keys(&realm, prefix, &crate::storage::prefix_scan_end(prefix))
            .unwrap()
            .len() as u64;
        assert_eq!(walked, 3);
        assert_eq!(sm_b.engine.count_prefix(&realm, prefix, 0).unwrap(), 3);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_roundtrip_identical_keyspace() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();

        let data_dir_a = dir_a.path().join("data");
        let data_dir_b = dir_b.path().join("data");

        let snapshot = {
            let mut sm_a = open_sm(&data_dir_a);
            let realm = make_realm();

            sm_a.apply([
                make_put_entry(1, realm.clone(), b"foo".to_vec(), b"bar".to_vec()),
                make_put_entry(2, realm.clone(), b"hello".to_vec(), b"world".to_vec()),
                make_batch_entry(
                    3,
                    realm.clone(),
                    vec![
                        (b"a".to_vec(), b"1".to_vec()),
                        (b"b".to_vec(), b"2".to_vec()),
                    ],
                ),
            ])
            .await
            .unwrap();

            let mut builder = sm_a.get_snapshot_builder().await;
            builder.build_snapshot().await.unwrap()
        };

        let mut sm_b = open_sm(&data_dir_b);
        install(&mut sm_b, snapshot).await.unwrap();

        let installed_realms: Vec<_> = sm_b
            .engine
            .list_realms()
            .unwrap()
            .into_iter()
            .filter(|r| *r != meta_realm())
            .collect();
        assert_eq!(installed_realms.len(), 1);
        let realm_id = installed_realms[0].clone();

        let check_pairs: &[(&[u8], &[u8])] = &[
            (b"foo", b"bar"),
            (b"hello", b"world"),
            (b"a", b"1"),
            (b"b", b"2"),
        ];
        for (k, v) in check_pairs {
            let got = sm_b.engine.get(&realm_id, k).unwrap();
            assert_eq!(
                got.as_deref(),
                Some(*v),
                "key {:?} mismatch after snapshot install",
                k
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn get_current_snapshot_none_initially() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        assert!(sm.get_current_snapshot().await.unwrap().is_none());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn get_current_snapshot_returns_after_build_and_install() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let mut sm = open_sm(&data_dir);
        let realm = make_realm();

        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();

        let mut builder = sm.get_snapshot_builder().await;
        let snap = builder.build_snapshot().await.unwrap();

        install(&mut sm, snap).await.unwrap();
        assert!(sm.get_current_snapshot().await.unwrap().is_some());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn get_current_snapshot_returns_the_snapshot_this_node_built() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(dir.path().join("data").as_path());
        sm.apply([make_put_entry(
            1,
            make_realm(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();

        let built = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();

        let current = sm
            .get_current_snapshot()
            .await
            .unwrap()
            .expect("the snapshot this node built must be served to followers");
        assert_eq!(current.meta.snapshot_id, built.meta.snapshot_id);
        let (mut current, mut built) = (current.snapshot, built.snapshot);
        assert_eq!(
            snapshot_bytes(&mut current).await,
            snapshot_bytes(&mut built).await
        );
    }

    #[allow(clippy::unwrap_used)]
    fn keys_of(sm: &HearthStateMachine, realm: &RealmId) -> Vec<Vec<u8>> {
        sm.engine
            .scan(realm, &[], &[0xFF; 256])
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .filter(|k| !is_state_machine_meta_key(k))
            .collect()
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_snapshot_holds_the_state_at_its_index_only() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(&dir.path().join("a"));
        let realm = make_realm();
        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"k1".to_vec(),
            b"v1".to_vec(),
        )])
        .await
        .unwrap();
        let mut builder = sm.get_snapshot_builder().await;
        sm.apply([make_put_entry(
            2,
            realm.clone(),
            b"k2".to_vec(),
            b"v2".to_vec(),
        )])
        .await
        .unwrap();
        let snap = builder.build_snapshot().await.unwrap();
        assert_eq!(snap.meta.last_log_id, Some(make_log_id(1)));

        let mut sm_b = open_sm(&dir.path().join("b"));
        install(&mut sm_b, snap).await.unwrap();
        assert_eq!(keys_of(&sm_b, &realm), vec![b"k1".to_vec()]);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_snapshot_survives_a_restart() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let built = {
            let mut sm = open_sm(&data);
            sm.apply([make_put_entry(
                1,
                make_realm(),
                b"k".to_vec(),
                b"v".to_vec(),
            )])
            .await
            .unwrap();
            let mut built = sm
                .get_snapshot_builder()
                .await
                .build_snapshot()
                .await
                .unwrap();
            snapshot_bytes(&mut built.snapshot).await
        };
        let mut sm = open_sm(&data);
        let mut current = sm
            .get_current_snapshot()
            .await
            .unwrap()
            .expect("the snapshot is served again after a restart");
        assert_eq!(current.meta.last_log_id, Some(make_log_id(1)));
        assert_eq!(snapshot_bytes(&mut current.snapshot).await, built);
        let files: Vec<_> = std::fs::read_dir(data.join(super::super::snapshot_store::DIR_NAME))
            .unwrap()
            .collect();
        assert_eq!(files.len(), 1, "one snapshot file is kept");
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn an_installed_snapshot_survives_a_restart() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(&dir.path().join("a"));
        sm.apply([make_put_entry(
            4,
            make_realm(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        let snap = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let follower = dir.path().join("b");
        {
            let mut sm_b = open_sm(&follower);
            install(&mut sm_b, snap).await.unwrap();
        }
        let mut sm_b = open_sm(&follower);
        let current = sm_b.get_current_snapshot().await.unwrap().unwrap();
        assert_eq!(current.meta.last_log_id, Some(make_log_id(4)));
    }

    fn put_if_absent_entry(index: u64, realm: RealmId, key: &[u8]) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: make_log_id(index),
            payload: EntryPayload::Normal(RaftCommand::PutIfAbsent {
                leader_timestamp: 0,
                realm,
                key: key.to_vec(),
                value: b"claimed".to_vec(),
            }),
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_conditional_write_after_the_snapshot_point_answers_alike() {
        let dir = tempdir().unwrap();
        let mut leader = open_sm(&dir.path().join("a"));
        let realm = make_realm();
        leader
            .apply([make_put_entry(
                1,
                realm.clone(),
                b"k".to_vec(),
                b"v".to_vec(),
            )])
            .await
            .unwrap();
        let mut builder = leader.get_snapshot_builder().await;
        let on_leader = leader
            .apply([put_if_absent_entry(2, realm.clone(), b"claim")])
            .await
            .unwrap();
        let snap = builder.build_snapshot().await.unwrap();

        let mut follower = open_sm(&dir.path().join("b"));
        install(&mut follower, snap).await.unwrap();
        let on_follower = follower
            .apply([put_if_absent_entry(2, realm.clone(), b"claim")])
            .await
            .unwrap();
        assert!(on_leader[0].success, "the claim is new on the leader");
        assert_eq!(on_follower[0].success, on_leader[0].success);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_files_hold_no_plaintext() {
        const MARKER: &[u8] = b"PLAINTEXT-MARKER-5c1f";
        let dir = tempdir().unwrap();
        let mut sm = open_sm(&dir.path().join("a"));
        let realm = make_realm();
        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"k".to_vec(),
            MARKER.repeat(64),
        )])
        .await
        .unwrap();
        let snap = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let mut sm_b = open_sm(&dir.path().join("b"));
        install(&mut sm_b, snap).await.unwrap();

        for node in ["a", "b"] {
            let snaps = dir
                .path()
                .join(node)
                .join(super::super::snapshot_store::DIR_NAME);
            let files: Vec<_> = std::fs::read_dir(&snaps)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            assert_eq!(files.len(), 1, "{node}: one snapshot file");
            let name = files[0].file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("snap-"), "{node}: {name}");
            let raw = std::fs::read(&files[0]).unwrap();
            for needle in [MARKER, b"HRSNAP01".as_slice()] {
                assert!(
                    !raw.windows(needle.len()).any(|w| w == needle),
                    "{node}: {} found in {name}",
                    String::from_utf8_lossy(needle)
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_corrupted_transfer_is_refused_and_can_be_sent_again() {
        use tokio::io::AsyncWriteExt;
        let dir = tempdir().unwrap();
        let mut leader = open_sm(&dir.path().join("a"));
        let realm = make_realm();
        leader
            .apply([make_put_entry(
                1,
                realm.clone(),
                b"new".to_vec(),
                vec![3u8; 9000],
            )])
            .await
            .unwrap();
        let mut snap = leader
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let bytes = snapshot_bytes(&mut snap.snapshot).await;

        let follower_dir = dir.path().join("b");
        let mut follower = open_sm(&follower_dir);
        follower
            .apply([make_put_entry(
                1,
                realm.clone(),
                b"old".to_vec(),
                b"v".to_vec(),
            )])
            .await
            .unwrap();
        let mut corrupt = bytes.clone();
        let mid = corrupt.len() / 2;
        corrupt[mid] ^= 0x40;
        let mut received = follower.begin_receiving_snapshot().await.unwrap();
        received.write_all(&corrupt).await.unwrap();
        assert!(
            received.shutdown().await.is_err(),
            "the changed byte is caught"
        );
        drop(received);
        assert_eq!(keys_of(&follower, &realm), vec![b"old".to_vec()]);
        let snaps = follower_dir.join(super::super::snapshot_store::DIR_NAME);
        assert!(
            crate::cluster::test_fs::eventually(|| std::fs::read_dir(&snaps).unwrap().count() == 0)
                .await,
            "the refused file is removed"
        );

        install(&mut follower, snap).await.unwrap();
        assert_eq!(keys_of(&follower, &realm), vec![b"new".to_vec()]);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_failed_install_leaves_no_received_file() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(&dir.path().join("a"));
        let realm = make_realm();
        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"new".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        let snap = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();

        let follower = dir.path().join("b");
        let snaps = follower.join(super::super::snapshot_store::DIR_NAME);
        let mut sm_b = open_sm(&follower);
        let snap = transfer(&mut sm_b, snap).await;
        let recv: Vec<_> = std::fs::read_dir(&snaps)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(recv.len(), 1);
        let mut raw = std::fs::read(&recv[0]).unwrap();
        raw[100] ^= 1;
        std::fs::write(&recv[0], raw).unwrap();

        assert!(install_received(&mut sm_b, snap).await.is_err());
        assert_eq!(keys_of(&sm_b, &realm), Vec::<Vec<u8>>::new());
        assert!(
            crate::cluster::test_fs::eventually(|| std::fs::read_dir(&snaps).unwrap().count() == 0)
                .await,
            "the received file is removed"
        );
    }

    #[allow(clippy::unwrap_used)]
    async fn leader_snapshot(
        dir: &std::path::Path,
        realm: &RealmId,
    ) -> (HearthStateMachine, Snapshot<HearthRaftConfig>) {
        let mut sm = open_sm(dir);
        let rows = (0..100u32)
            .map(|i| (format!("new-{i:03}").into_bytes(), b"v".to_vec()))
            .collect();
        sm.apply([make_batch_entry(1, realm.clone(), rows)])
            .await
            .unwrap();
        let snap = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        (sm, snap)
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_restore_cut_short_is_finished_by_the_next_start() {
        let dir = tempdir().unwrap();
        let realm = make_realm();
        let (_leader, snap) = leader_snapshot(&dir.path().join("a"), &realm).await;
        let meta = snap.meta.clone();

        let follower = dir.path().join("b");
        let fs = crate::cluster::test_fs::TestFs::new();
        let engine = Arc::new(
            EmbeddedStorageEngine::open_with_fs(
                StorageConfig::dev(follower.clone()),
                Arc::clone(&fs) as Arc<dyn crate::storage::Fs>,
            )
            .unwrap(),
        );
        let mut sm_b = HearthStateMachine::new(Arc::clone(&engine)).unwrap();
        let snap = transfer(&mut sm_b, snap).await;
        fs.set_space(256);
        assert!(install_received(&mut sm_b, snap).await.is_err());
        assert_ne!(fs.refused_writes(), 0, "the restore ran out of space");
        drop(sm_b);
        drop(engine);
        let marker = follower.join("SNAPSHOT_RESTORE_IN_PROGRESS");
        assert!(marker.exists(), "the store is torn");

        let engine = open_storage(
            StorageConfig::dev(follower.clone()),
            Arc::new(crate::storage::RealFs),
        )
        .expect("the start finishes the install");
        assert!(!marker.exists());
        let mut sm_b = HearthStateMachine::new(Arc::new(engine)).unwrap();
        assert_eq!(sm_b.applied_state().await.unwrap().0, meta.last_log_id);
        assert_eq!(keys_of(&sm_b, &realm).len(), 100);
        let current = sm_b.get_current_snapshot().await.unwrap();
        assert_eq!(
            current.map(|s| s.meta),
            Some(meta),
            "the received file is this node's snapshot now"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_start_behind_the_purged_log_finishes_the_install() {
        let dir = tempdir().unwrap();
        let realm = make_realm();
        let (_leader, snap) = leader_snapshot(&dir.path().join("a"), &realm).await;
        let meta = snap.meta.clone();

        let follower = dir.path().join("b");
        let mut sm_b = open_sm(&follower);
        let received = transfer(&mut sm_b, snap).await;
        let (part, _) = received.snapshot.take_received().unwrap();
        drop(sm_b);
        assert!(part.exists());

        let engine = Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(follower)).unwrap());
        let mut sm_b =
            HearthStateMachine::open(engine, Arc::new(OnceLock::new()), meta.last_log_id).unwrap();
        assert_eq!(sm_b.applied_state().await.unwrap().0, meta.last_log_id);
        assert_eq!(keys_of(&sm_b, &realm).len(), 100);
        let current = sm_b.get_current_snapshot().await.unwrap();
        assert_eq!(current.map(|s| s.meta), Some(meta));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_received_snapshot_with_another_meta_changes_nothing() {
        let dir = tempdir().unwrap();
        let mut sm = open_sm(&dir.path().join("a"));
        let realm = make_realm();
        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"new".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        let snap = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();

        let mut sm_b = open_sm(&dir.path().join("b"));
        sm_b.apply([make_put_entry(
            1,
            realm.clone(),
            b"old".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        let snap = transfer(&mut sm_b, snap).await;
        let mut other = snap.meta.clone();
        other.last_log_id = Some(make_log_id(99));
        assert!(sm_b.install_snapshot(&other, snap.snapshot).await.is_err());
        assert_eq!(keys_of(&sm_b, &realm), vec![b"old".to_vec()]);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn an_install_across_many_batches_leaves_exactly_the_snapshot() {
        let dir = tempdir().unwrap();
        let realm = make_realm();
        let rows = |prefix: &str, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> {
            (0..n)
                .map(|i| (format!("{prefix}{i:06}").into_bytes(), vec![7u8; 40]))
                .collect()
        };
        let mut sm = open_sm(&dir.path().join("a"));
        let mut expected: Vec<Vec<u8>> = Vec::new();
        for batch in rows("lead:", 3 * RESTORE_BATCH_ROWS + 5).chunks(1000) {
            sm.engine.put_batch(&realm, batch).unwrap();
            expected.extend(batch.iter().map(|(k, _)| k.clone()));
        }
        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"zz".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();
        expected.push(b"zz".to_vec());
        let snap = sm
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();

        let mut sm_b = open_sm(&dir.path().join("b"));
        for batch in rows("stale:", 2 * RESTORE_BATCH_ROWS + 9).chunks(1000) {
            sm_b.engine.put_batch(&realm, batch).unwrap();
        }
        install(&mut sm_b, snap).await.unwrap();
        assert_eq!(keys_of(&sm_b, &realm), expected);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_build_includes_realm_this_node_never_applied() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let realm = make_realm();

        let config = StorageConfig::dev(dir_a.path().join("data"));
        let leader_engine: Arc<EmbeddedStorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
        leader_engine.put(&realm, b"survives", b"restart").unwrap();

        let mut sm_a = HearthStateMachine::new(Arc::clone(&leader_engine)).expect("state machine");

        let mut builder = sm_a.get_snapshot_builder().await;
        let snapshot = builder.build_snapshot().await.unwrap();

        let mut sm_b = open_sm(dir_b.path().join("data").as_path());
        install(&mut sm_b, snapshot).await.unwrap();

        assert_eq!(
            sm_b.engine.get(&realm, b"survives").unwrap(),
            Some(b"restart".to_vec()),
            "a realm on the leader's disk must reach the follower; a build that \
             enumerates known_realms omits it and install then deletes it everywhere"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_install_clears_ondisk_realms_absent_from_snapshot() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let realm = make_realm();

        let snap = {
            let dir_a = tempdir().unwrap();
            let mut sm_a = open_sm(dir_a.path().join("data").as_path());
            sm_a.apply([make_put_entry(
                1,
                realm.clone(),
                b"keep".to_vec(),
                b"keep_val".to_vec(),
            )])
            .await
            .unwrap();
            let mut builder = sm_a.get_snapshot_builder().await;
            builder.build_snapshot().await.unwrap()
        };

        let config = StorageConfig::dev(data_dir.clone());
        let inner: Arc<EmbeddedStorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
        inner.put(&realm, b"stale", b"stale_val").unwrap();

        let mut sm = HearthStateMachine::new(Arc::clone(&inner)).expect("state machine");
        assert_eq!(
            sm.last_applied, None,
            "precondition: fresh state machine has applied nothing"
        );
        assert_eq!(
            inner.get(&realm, b"stale").unwrap(),
            Some(b"stale_val".to_vec()),
            "precondition: the stale key is on disk before the install"
        );

        install(&mut sm, snap).await.unwrap();

        assert_eq!(
            inner.get(&realm, b"keep").unwrap(),
            Some(b"keep_val".to_vec()),
            "snapshot data must be present after install"
        );
        assert_eq!(
            inner.get(&realm, b"stale").unwrap(),
            None,
            "a key absent from the installed snapshot must not survive the install; \
             the follower has diverged from the leader"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_install_clears_realm_never_applied_by_this_node() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let realm_stale = make_realm();
        let realm_snap = make_realm();

        let snap = {
            let dir_a = tempdir().unwrap();
            let mut sm_a = open_sm(dir_a.path().join("data").as_path());
            sm_a.apply([make_put_entry(
                1,
                realm_snap.clone(),
                b"snap_key".to_vec(),
                b"snap_val".to_vec(),
            )])
            .await
            .unwrap();
            let mut builder = sm_a.get_snapshot_builder().await;
            builder.build_snapshot().await.unwrap()
        };

        let config = StorageConfig::dev(data_dir.clone());
        let inner: Arc<EmbeddedStorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
        inner.put(&realm_stale, b"stale_key", b"stale_val").unwrap();

        let mut sm = HearthStateMachine::new(Arc::clone(&inner)).expect("state machine");
        assert_eq!(
            sm.last_applied, None,
            "precondition: no prior applies on this state machine"
        );

        install(&mut sm, snap).await.unwrap();

        assert_eq!(
            inner.get(&realm_stale, b"stale_key").unwrap(),
            None,
            "a realm never applied by this node must not survive snapshot install when \
             it is absent from the incoming snapshot"
        );
        assert_eq!(
            inner.get(&realm_snap, b"snap_key").unwrap(),
            Some(b"snap_val".to_vec()),
            "snapshot data must be present after install"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn snapshot_install_visible_through_original_arc() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let config = StorageConfig::dev(data_dir.clone());
        let inner: Arc<EmbeddedStorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));

        let mut sm = HearthStateMachine::new(Arc::clone(&inner)).expect("state machine");
        let realm = make_realm();

        let snap = {
            let dir_a = tempdir().unwrap();
            let mut sm_a = open_sm(dir_a.path().join("data").as_path());
            sm_a.apply([make_put_entry(
                1,
                realm.clone(),
                b"snap_key".to_vec(),
                b"snap_val".to_vec(),
            )])
            .await
            .unwrap();
            let mut builder = sm_a.get_snapshot_builder().await;
            builder.build_snapshot().await.unwrap()
        };

        install(&mut sm, snap).await.unwrap();

        let via_inner = inner.get(&realm, b"snap_key").unwrap();
        assert_eq!(
            via_inner,
            Some(b"snap_val".to_vec()),
            "reads through the original engine Arc must observe post-install snapshot data"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn data_dir_lock_held_after_snapshot_install() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let mut sm = open_sm(&data_dir);
        let realm = make_realm();

        sm.apply([make_put_entry(
            1,
            realm.clone(),
            b"k".to_vec(),
            b"v".to_vec(),
        )])
        .await
        .unwrap();

        let mut builder = sm.get_snapshot_builder().await;
        let snap = builder.build_snapshot().await.unwrap();

        install(&mut sm, snap).await.unwrap();

        let result = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone()));
        assert!(
            matches!(result, Err(StorageError::AlreadyLocked { .. })),
            "data_dir must remain exclusively locked after snapshot install; got: {result:?}"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn concurrent_reads_during_snapshot_build() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let mut sm = open_sm(&data_dir);
        let realm = make_realm();
        let pairs: Vec<_> = (0u8..20).map(|i| (vec![i], vec![i * 2])).collect();

        sm.apply([make_batch_entry(1, realm.clone(), pairs.clone())])
            .await
            .unwrap();

        let engine_for_reader = Arc::clone(&sm.engine);
        let realm_for_reader = realm.clone();

        let read_handle = tokio::spawn(async move {
            pairs
                .iter()
                .map(|(k, _)| engine_for_reader.get(&realm_for_reader, k).unwrap())
                .collect::<Vec<_>>()
        });

        let mut builder = sm.get_snapshot_builder().await;
        let snap = builder.build_snapshot().await.unwrap();

        let observed = read_handle.await.unwrap();
        for (i, got) in observed.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let expected = (i as u8) * 2;
            assert_eq!(
                got.as_deref(),
                Some([expected].as_slice()),
                "concurrent read of key {i} during snapshot build must return its committed value",
            );
        }

        let mut file = snap.snapshot;
        assert_eq!(snapshot_rows(&mut file).await.len(), 20);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    #[allow(clippy::too_many_lines)]
    async fn applied_revjti_put_reaches_follower_projection() {
        use crate::audit::{AuditEngine, EmbeddedAuditEngine};
        use crate::core::{Clock, FakeClock, Timestamp};
        use crate::identity::prelude::*;
        use crate::identity::{
            decode_claims_unverified, ClientCredentialsRequest, CreateRealmRequest,
            CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, RegisterClientRequest,
        };
        use crate::rbac::RbacEngine as _;

        let dir = tempdir().unwrap();
        let embedded = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().join("data"))).unwrap(),
        );
        let storage: Arc<dyn StorageEngine> = Arc::clone(&embedded) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let mk_identity = || {
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ));
            EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
                identity_config.clone(),
                audit as Arc<dyn AuditEngine>,
            )
            .expect("identity engine")
        };

        let leader = mk_identity();
        let realm = leader
            .create_realm(&CreateRealmRequest {
                name: "revjti-cluster-realm".to_string(),
                config: None,
            })
            .expect("create realm");
        let realm_id = realm.id().clone();
        crate::rbac::EmbeddedRbacEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .reconcile_scopes(
            &realm_id,
            &[crate::rbac::ScopeSpec {
                name: "read".to_string(),
                permissions: Some(Vec::new()),
            }],
        )
        .expect("declare scope");
        let secret = "revjti-secret-abcdefgh!";
        let client = leader
            .register_client(
                &realm_id,
                &RegisterClientRequest {
                    client_name: "M2M".to_string(),
                    redirect_uris: vec![],
                    client_secret: Some(secret.to_string()),
                    grant_types: vec!["client_credentials".to_string()],
                    require_consent: false,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register client");
        let response = leader
            .client_credentials_token(
                &realm_id,
                &ClientCredentialsRequest {
                    client_id: client.client_id().clone(),
                    client_secret: Some(secret.to_string()),
                    scope: Some("read".to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("client credentials token");
        let token = response.access_token().to_string();
        let claims = decode_claims_unverified(&token).expect("decode");
        let jti = claims.jti.clone().expect("sessionless token carries jti");

        let follower = Arc::new(mk_identity());
        assert!(
            follower.validate_token(&realm_id, &token).is_ok(),
            "sanity: the follower must accept the token before revocation"
        );

        let observer_slot: Arc<OnceLock<Arc<dyn ReplicatedWriteObserver>>> =
            Arc::new(OnceLock::new());
        let mut sm = HearthStateMachine::with_observer_slot(
            Arc::clone(&embedded),
            Arc::clone(&observer_slot),
        )
        .expect("state machine");
        observer_slot
            .set(Arc::clone(&follower) as Arc<dyn ReplicatedWriteObserver>)
            .ok();
        let revjti_key = crate::identity::keys::encode_revoked_jti(&jti);
        sm.apply([make_put_entry(
            1,
            realm_id.clone(),
            revjti_key,
            claims.exp.to_le_bytes().to_vec(),
        )])
        .await
        .unwrap();

        let after = follower.validate_token(&realm_id, &token);
        assert!(
            after.is_err(),
            "a token revoked via a replicated write must be refused by the follower \
             without a restart (§4.16#5), got: {after:?}"
        );
    }
}

#[cfg(test)]
mod restart_tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::{BTreeMap, BTreeSet};

    use openraft::storage::{RaftLogStorage, StorageHelper};
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Membership};
    use tempfile::tempdir;

    use super::tests::install;
    use super::*;
    use crate::cluster::log_store::HearthLogStore;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    fn log_id(index: u64) -> LogId<u64> {
        LogId::new(CommittedLeaderId::new(1, 1), index)
    }

    fn put(index: u64, realm: &RealmId, key: &[u8], value: &[u8]) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: log_id(index),
            payload: EntryPayload::Normal(RaftCommand::Put {
                leader_timestamp: 0,
                realm: realm.clone(),
                key: key.to_vec(),
                value: value.to_vec(),
            }),
        }
    }

    fn incr(index: u64, realm: &RealmId, key: &[u8]) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: log_id(index),
            payload: EntryPayload::Normal(RaftCommand::IncrementU64 {
                leader_timestamp: 0,
                realm: realm.clone(),
                key: key.to_vec(),
            }),
        }
    }

    fn retire(index: u64, node_id: u64) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: log_id(index),
            payload: EntryPayload::Normal(RaftCommand::RetireNode {
                leader_timestamp: 0,
                node_id,
            }),
        }
    }

    fn membership(index: u64) -> Entry<HearthRaftConfig> {
        let nodes = BTreeMap::from([(
            1_u64,
            HearthNode {
                addr: "node-1".to_string(),
            },
        )]);
        Entry {
            log_id: log_id(index),
            payload: EntryPayload::Membership(Membership::new(
                vec![BTreeSet::from([1_u64])],
                nodes,
            )),
        }
    }

    fn engine(dir: &std::path::Path) -> Arc<EmbeddedStorageEngine> {
        Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(dir.join("data"))).unwrap())
    }

    async fn first_life(
        dir: &std::path::Path,
        entries: Vec<Entry<HearthRaftConfig>>,
        purge_to: Option<u64>,
    ) {
        let mut log = HearthLogStore::open(&dir.join("raft.db")).unwrap();
        log.append_for_test(&entries);
        let last = entries.last().unwrap().log_id;
        log.save_committed(Some(last)).await.unwrap();
        let mut sm = HearthStateMachine::new(engine(dir)).unwrap();
        sm.apply(entries).await.unwrap();
        if let Some(index) = purge_to {
            log.purge(log_id(index)).await.unwrap();
        }
    }

    async fn restart(dir: &std::path::Path) -> (HearthStateMachine, Option<LogId<u64>>) {
        let mut log = HearthLogStore::open(&dir.join("raft.db")).unwrap();
        let mut sm = HearthStateMachine::new(engine(dir)).unwrap();
        let state = StorageHelper::new(&mut log, &mut sm)
            .get_initial_state()
            .await
            .expect("a node must restart after its log was purged");
        (sm, state.committed)
    }

    #[tokio::test]
    async fn a_node_restarts_after_its_log_was_purged() {
        let dir = tempdir().unwrap();
        let realm = RealmId::new(uuid::Uuid::new_v4());
        let mut entries = vec![membership(0)];
        for i in 1..10_u64 {
            entries.push(put(i, &realm, format!("k{i}").as_bytes(), b"v"));
        }
        first_life(dir.path(), entries, Some(5)).await;

        let (mut sm, applied) = restart(dir.path()).await;
        assert_eq!(
            applied.map(|l| l.index),
            Some(9),
            "resumes at the committed index"
        );
        let (last, stored_membership) = sm.applied_state().await.unwrap();
        assert_eq!(last, Some(log_id(9)));
        assert_eq!(
            stored_membership.log_id().map(|l| l.index),
            Some(0),
            "the applied membership survives the restart"
        );
        assert_eq!(sm.engine.get(&realm, b"k9").unwrap(), Some(b"v".to_vec()));
    }

    #[tokio::test]
    async fn a_restart_does_not_replay_applied_entries() {
        let dir = tempdir().unwrap();
        let realm = RealmId::new(uuid::Uuid::new_v4());
        first_life(
            dir.path(),
            vec![
                membership(0),
                put(1, &realm, b"epoch", &7_u64.to_le_bytes()),
                incr(2, &realm, b"epoch"),
                incr(3, &realm, b"epoch"),
            ],
            None,
        )
        .await;
        let (sm, applied) = restart(dir.path()).await;
        assert_eq!(applied.map(|l| l.index), Some(3));
        assert_eq!(
            crate::storage::decode_u64_counter(sm.engine.get(&realm, b"epoch").unwrap().as_deref())
                .unwrap(),
            9
        );
    }

    #[tokio::test]
    async fn a_reapplied_put_on_a_counter_moves_its_sidecar() {
        let dir = tempdir().unwrap();
        let realm = RealmId::new(uuid::Uuid::new_v4());
        let mut sm = HearthStateMachine::new(engine(dir.path())).unwrap();
        let entries = || {
            vec![
                put(1, &realm, b"epoch", &7_u64.to_le_bytes()),
                incr(2, &realm, b"epoch"),
                incr(3, &realm, b"epoch"),
            ]
        };
        sm.apply(entries()).await.unwrap();
        sm.apply(entries()).await.unwrap();
        assert_eq!(
            crate::storage::decode_u64_counter(sm.engine.get(&realm, b"epoch").unwrap().as_deref())
                .unwrap(),
            9,
            "re-applying the same three entries converges on the same counter"
        );
    }

    #[tokio::test]
    async fn a_snapshot_install_persists_the_applied_state() {
        let leader_dir = tempdir().unwrap();
        let realm = RealmId::new(uuid::Uuid::new_v4());
        let mut leader = HearthStateMachine::new(engine(leader_dir.path())).unwrap();
        leader
            .apply(vec![
                membership(0),
                put(1, &realm, b"k", b"v"),
                put(2, &realm, b"k2", b"v"),
            ])
            .await
            .unwrap();
        let snapshot = leader
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let mut snapshot = snapshot;
        let rows = super::tests::snapshot_rows(&mut snapshot.snapshot).await;
        assert!(
            rows.iter().all(|(_, k, _)| !is_state_machine_meta_key(k)),
            "the applied-state rows are node-local, not snapshot data"
        );

        let dir = tempdir().unwrap();
        {
            let mut follower = HearthStateMachine::new(engine(dir.path())).unwrap();
            install(&mut follower, snapshot).await.unwrap();
        }
        let mut follower = HearthStateMachine::new(engine(dir.path())).unwrap();
        let (last, stored_membership) = follower.applied_state().await.unwrap();
        assert_eq!(last, Some(log_id(2)));
        assert_eq!(stored_membership.log_id().map(|l| l.index), Some(0));
    }

    #[tokio::test]
    async fn a_retired_node_id_survives_a_snapshot_install_and_a_restart() {
        let leader_dir = tempdir().unwrap();
        let realm = RealmId::new(uuid::Uuid::new_v4());
        let entries = vec![
            membership(0),
            retire(1, 4),
            put(2, &realm, b"k", b"v"),
            retire(3, 5),
            retire(4, 4),
        ];
        first_life(leader_dir.path(), entries, Some(4)).await;
        let (mut leader, applied) = restart(leader_dir.path()).await;
        assert_eq!(applied.map(|l| l.index), Some(4));
        assert_eq!(
            *leader.retired_nodes().load(),
            BTreeSet::from([4, 5]),
            "the set survives a restart; retiring 4 again changes nothing"
        );

        let mut snapshot = leader
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let rows = super::tests::snapshot_rows(&mut snapshot.snapshot).await;
        assert!(
            rows.iter()
                .any(|(r, k, _)| *r == meta_realm() && k == SM_RETIRED_KEY),
            "the snapshot carries the set"
        );

        let dir = tempdir().unwrap();
        {
            let mut follower = HearthStateMachine::new(engine(dir.path())).unwrap();
            let retired = follower.retired_nodes();
            assert!(retired.load().is_empty());
            install(&mut follower, snapshot).await.unwrap();
            assert_eq!(
                *retired.load(),
                BTreeSet::from([4, 5]),
                "the install replaces the set the engine holds"
            );
        }
        let follower = HearthStateMachine::new(engine(dir.path())).unwrap();
        assert_eq!(
            *follower.retired_nodes().load(),
            BTreeSet::from([4, 5]),
            "the installed set survives a restart"
        );
    }
}
