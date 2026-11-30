//! Raft log persistence via `redb`.
//!
//! [`HearthLogStore`] implements openraft's [`RaftLogStorage`] trait, providing
//! durable storage for the Raft log and vote state.  Two redb tables are used:
//!
//! - `raft_log` — key: `u64` log index, value: JSON-serialised
//!   `Entry<HearthRaftConfig>`.
//! - `raft_meta` — key: `&str`, value: `Vec<u8>` for vote, last-purged pointer,
//!   the optional committed pointer, and the cluster ID ([`ClusterIdentity`]).

use std::fmt::Debug;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{Entry, LogId, StorageError, StorageIOError, Vote};
use redb::{Database, ReadableTable, TableDefinition};
use tokio::sync::Notify;
use tracing::{debug, trace};

use crate::cluster::types::{ClusterId, HearthRaftConfig};

// ── Table definitions ─────────────────────────────────────────────────────────

const LOG_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_log");
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_meta");

const KEY_VOTE: &str = "vote";
const KEY_LAST_PURGED: &str = "last_purged";
const KEY_COMMITTED: &str = "committed";
const KEY_CLUSTER_ID: &str = "cluster_id";
const KEY_REMOVED: &str = "removed";

// ── Error helpers ─────────────────────────────────────────────────────────────

fn io_err(e: impl std::error::Error + Send + Sync + 'static) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::write(&e),
    }
}

fn read_err(e: impl std::error::Error + Send + Sync + 'static) -> StorageError<u64> {
    StorageError::IO {
        source: StorageIOError::read(&e),
    }
}

// ── HearthLogStoreInner ───────────────────────────────────────────────────────

/// Shared inner state; wrapped in `Arc<Mutex<…>>` so both the store and the
/// detached [`HearthLogReader`] can reference the same redb handle.
struct Inner {
    db: Database,
}

impl Inner {
    fn open(path: &Path) -> Result<Self, redb::DatabaseError> {
        let db = Database::create(path)?;
        // Eagerly create tables so subsequent transactions never encounter
        // `TableDoesNotExist`.
        let txn = db.begin_write().map_err(|e| {
            redb::DatabaseError::Storage(redb::StorageError::Io(std::io::Error::other(
                e.to_string(),
            )))
        })?;
        {
            txn.open_table(LOG_TABLE).map_err(|e| {
                redb::DatabaseError::Storage(redb::StorageError::Io(std::io::Error::other(
                    e.to_string(),
                )))
            })?;
            txn.open_table(META_TABLE).map_err(|e| {
                redb::DatabaseError::Storage(redb::StorageError::Io(std::io::Error::other(
                    e.to_string(),
                )))
            })?;
        }
        txn.commit().map_err(|e| {
            redb::DatabaseError::Storage(redb::StorageError::Io(std::io::Error::other(
                e.to_string(),
            )))
        })?;
        Ok(Self { db })
    }

    // ── meta helpers ──────────────────────────────────────────────────────────

    fn write_meta(&self, key: &str, value: &[u8]) -> Result<(), StorageError<u64>> {
        let txn = self
            .db
            .begin_write()
            .map_err(|e| io_err(redb::Error::from(e)))?;
        {
            let mut table = txn
                .open_table(META_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            table.insert(key, value).map_err(|e| {
                io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
            })?;
        }
        txn.commit().map_err(|e| io_err(redb::Error::from(e)))?;
        Ok(())
    }

    fn read_meta(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError<u64>> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| read_err(redb::Error::from(e)))?;
        let table = txn
            .open_table(META_TABLE)
            .map_err(|e| read_err(redb::Error::from(e)))?;
        let val = table
            .get(key)
            .map_err(|e| read_err(redb::StorageError::Io(std::io::Error::other(e.to_string()))))?;
        Ok(val.map(|v| v.value().to_vec()))
    }

    // ── log helpers ───────────────────────────────────────────────────────────

    fn read_entries_range<RB>(
        &self,
        range: RB,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>>
    where
        RB: RangeBounds<u64> + Clone + Debug,
    {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| read_err(redb::Error::from(e)))?;
        let table = txn
            .open_table(LOG_TABLE)
            .map_err(|e| read_err(redb::Error::from(e)))?;
        let mut entries = Vec::new();
        for result in table
            .range(range.clone())
            .map_err(|e| read_err(redb::StorageError::Io(std::io::Error::other(e.to_string()))))?
        {
            let (_, v) = result.map_err(|e| {
                read_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
            })?;
            let entry: Entry<HearthRaftConfig> =
                serde_json::from_slice(v.value()).map_err(|e| read_err(e))?;
            entries.push(entry);
        }
        trace!(count = entries.len(), range = ?range, "read log entries");
        Ok(entries)
    }

    fn last_log_id(&self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| read_err(redb::Error::from(e)))?;
        let table = txn
            .open_table(LOG_TABLE)
            .map_err(|e| read_err(redb::Error::from(e)))?;
        if let Some(result) = table
            .last()
            .map_err(|e| read_err(redb::StorageError::Io(std::io::Error::other(e.to_string()))))?
        {
            let (_, v) = result;
            let entry: Entry<HearthRaftConfig> =
                serde_json::from_slice(v.value()).map_err(|e| read_err(e))?;
            return Ok(Some(entry.log_id));
        }
        Ok(None)
    }

    fn last_purged_log_id(&self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        match self.read_meta(KEY_LAST_PURGED)? {
            None => Ok(None),
            Some(bytes) => {
                let id = serde_json::from_slice(&bytes).map_err(|e| read_err(e))?;
                Ok(Some(id))
            }
        }
    }
}

// ── HearthLogStore ────────────────────────────────────────────────────────────

/// Raft log store backed by `redb`.
///
/// Implements both [`RaftLogStorage`] and [`RaftLogReader`] for
/// [`HearthRaftConfig`].  Use [`HearthLogStore::open`] to create an instance
/// from a filesystem path.
pub struct HearthLogStore {
    inner: Arc<Mutex<Inner>>,
}

impl HearthLogStore {
    /// Open (or create) the redb database at `path`.
    ///
    /// Creates the `raft_log` and `raft_meta` tables if they do not yet exist.
    pub fn open(path: &Path) -> Result<Self, redb::DatabaseError> {
        let inner = Inner::open(path)?;
        debug!(path = %path.display(), "HearthLogStore opened");
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// Test helper: writes `entries` straight into the log table, bypassing
    /// the `append` callback plumbing.
    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(crate) fn append_for_test(&self, entries: &[openraft::Entry<HearthRaftConfig>]) {
        let inner = self.inner.lock().unwrap();
        let txn = inner.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(LOG_TABLE).unwrap();
            for entry in entries {
                let bytes = serde_json::to_vec(entry).unwrap();
                table.insert(entry.log_id.index, bytes.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    /// This node's cluster ID, as `raft.db` holds it (see [`ClusterIdentity`]).
    /// The handle shares the store's database, so take it before the store
    /// moves into `Raft::new`.
    ///
    /// # Errors
    ///
    /// The stored cluster ID cannot be read.
    pub fn cluster_identity(&self) -> Result<Arc<ClusterIdentity>, StorageError<u64>> {
        let identity = ClusterIdentity {
            slot: OnceLock::new(),
            store: Some(Arc::clone(&self.inner)),
            expected: AtomicBool::new(false),
            held: Notify::new(),
        };
        if let Some(id) = identity.persisted()? {
            let _ = identity.slot.set(id);
        }
        Ok(Arc::new(identity))
    }
}

// ── ClusterIdentity ───────────────────────────────────────────────────────────

/// This node's cluster ID (`cluster-membership-changes` design decision 5).
///
/// Set once, never changed: the node that initialises a cluster generates
/// it before `initialize()`, and every other node adopts the first one a
/// leader sends it. Both write it to `raft.db` (meta key `cluster_id`)
/// before they act on it, so a restart keeps it.
///
/// A node that a leader has offered an ID but that holds none yet forwards
/// no write ([`Self::await_forwardable`], #961): the leader would refuse it.
pub struct ClusterIdentity {
    slot: OnceLock<ClusterId>,
    /// `None` for [`Self::in_memory`], which persists nothing.
    store: Option<Arc<Mutex<Inner>>>,
    /// Set once a leader has offered this node a cluster ID
    /// ([`Self::expect`]): its cluster has one, so this node will adopt it.
    expected: AtomicBool,
    /// Wakes [`Self::await_forwardable`] once `slot` is set.
    held: Notify,
}

impl ClusterIdentity {
    /// An identity that holds `id` (or none yet) and is not backed by
    /// `raft.db`: [`Self::adopt`] keeps an ID in memory only. For tests and
    /// tools that speak to peers without being a node.
    #[must_use]
    pub fn in_memory(id: Option<ClusterId>) -> Arc<Self> {
        let slot = OnceLock::new();
        if let Some(id) = id {
            let _ = slot.set(id);
        }
        Arc::new(Self {
            slot,
            store: None,
            expected: AtomicBool::new(false),
            held: Notify::new(),
        })
    }

    /// The cluster ID, or `None` while this node has none.
    #[must_use]
    pub fn get(&self) -> Option<ClusterId> {
        self.slot.get().copied()
    }

    /// The cluster ID `raft.db` holds now, read from disk.
    ///
    /// # Errors
    ///
    /// `raft.db` cannot be read, or holds a value that is not a UUID.
    pub fn persisted(&self) -> Result<Option<ClusterId>, StorageError<u64>> {
        let Some(store) = &self.store else {
            return Ok(self.get());
        };
        let inner = store
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        inner
            .read_meta(KEY_CLUSTER_ID)?
            .map(decode_cluster_id)
            .transpose()
    }

    /// Makes `id` this node's cluster ID unless it has one already, and
    /// returns the one it holds afterwards. The write is durable (redb
    /// commits with an fsync) before this returns.
    ///
    /// # Errors
    ///
    /// `raft.db` cannot be read or written.
    pub async fn adopt(&self, id: ClusterId) -> Result<ClusterId, StorageError<u64>> {
        if let Some(current) = self.get() {
            return Ok(current);
        }
        let Some(store) = self.store.clone() else {
            return Ok(self.hold(id));
        };
        let held = tokio::task::spawn_blocking(move || -> Result<ClusterId, StorageError<u64>> {
            let inner = store
                .lock()
                .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
            // Read and write under one lock: two RPCs racing to adopt
            // different IDs keep the first.
            if let Some(held) = inner.read_meta(KEY_CLUSTER_ID)? {
                return decode_cluster_id(held);
            }
            inner.write_meta(KEY_CLUSTER_ID, id.as_uuid().as_bytes())?;
            Ok(id)
        })
        .await
        .map_err(|e| io_err(std::io::Error::other(e.to_string())))??;
        Ok(self.hold(held))
    }

    /// Makes `id` the cluster ID held in memory unless one is, wakes every
    /// [`Self::await_forwardable`], and returns the one held.
    fn hold(&self, id: ClusterId) -> ClusterId {
        let held = *self.slot.get_or_init(|| id);
        self.held.notify_waiters();
        held
    }

    /// Records that a leader RPC which passed the peer identity checks
    /// offered this node a cluster ID. The peer server calls it before Raft
    /// sees the RPC, and adopts the ID only once Raft has accepted it, so
    /// Raft can name this leader before the ID is held (#961).
    pub(crate) fn expect(&self) {
        self.expected.store(true, Ordering::Release);
    }

    /// Whether this node may forward a write to its leader: it holds a
    /// cluster ID, or no leader has offered it one (a cluster an older
    /// release formed has none, and its leader accepts a write without one).
    fn forwardable(&self) -> bool {
        self.get().is_some() || !self.expected.load(Ordering::Acquire)
    }

    /// Waits until this node may forward a write ([`Self::forwardable`]),
    /// or until `deadline`. Returns whether it may.
    ///
    /// A leader that holds a cluster ID refuses a forwarded write that
    /// carries none (`WRONG_CLUSTER`), so a node that was offered one and
    /// has not adopted it yet has no leader to forward to.
    pub(crate) async fn await_forwardable(&self, deadline: tokio::time::Instant) -> bool {
        loop {
            let held = self.held.notified();
            tokio::pin!(held);
            // Registered before the check: an adoption between the check
            // and the wait still wakes it.
            held.as_mut().enable();
            if self.forwardable() {
                return true;
            }
            if tokio::time::timeout_at(deadline, held).await.is_err() {
                return self.forwardable();
            }
        }
    }
}

fn decode_cluster_id(bytes: Vec<u8>) -> Result<ClusterId, StorageError<u64>> {
    uuid::Uuid::from_slice(&bytes)
        .map(ClusterId::new)
        .map_err(|e| read_err(e))
}

// ── HearthLogReader ───────────────────────────────────────────────────────────

/// A lightweight read handle that shares the `Inner` database reference.
///
/// Returned by [`RaftLogStorage::get_log_reader`]; openraft uses one per
/// replication task.
#[derive(Clone)]
pub struct HearthLogReader {
    inner: Arc<Mutex<Inner>>,
}

impl RaftLogReader<HearthRaftConfig> for HearthLogReader {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>>
    where
        RB: RangeBounds<u64> + Clone + Debug + Send,
    {
        let inner = self
            .inner
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        inner.read_entries_range(range)
    }
}

// RaftLogReader is also required on the store itself (openraft blanket requirement).
impl RaftLogReader<HearthRaftConfig> for HearthLogStore {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>>
    where
        RB: RangeBounds<u64> + Clone + Debug + Send,
    {
        let inner = self
            .inner
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        inner.read_entries_range(range)
    }
}

// ── RemovedMark ───────────────────────────────────────────────────────────────

/// Whether this node was removed from its cluster
/// (`cluster-membership-changes` design decision 6), in `raft.db` (meta key
/// `removed`), so a restart keeps it. Taken from the store before
/// `Raft::new` consumes it; shares its database. Never cleared: a removed
/// node's data directory must not be reused.
#[derive(Clone)]
pub(crate) struct RemovedMark {
    store: Arc<Mutex<Inner>>,
}

impl RemovedMark {
    /// Whether `raft.db` holds the mark. Blocking I/O.
    ///
    /// # Errors
    ///
    /// `raft.db` cannot be read.
    pub(crate) fn is_set(&self) -> Result<bool, StorageError<u64>> {
        let inner = self
            .store
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        Ok(inner.read_meta(KEY_REMOVED)?.is_some())
    }

    /// Writes the mark to `raft.db`. Durable on return: redb commits with an
    /// fsync. Blocking I/O.
    ///
    /// # Errors
    ///
    /// `raft.db` cannot be written.
    pub(crate) fn set(&self) -> Result<(), StorageError<u64>> {
        let inner = self
            .store
            .lock()
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        inner.write_meta(KEY_REMOVED, &[1])
    }
}

impl HearthLogStore {
    /// This node's [`RemovedMark`].
    pub(crate) fn removed_mark(&self) -> RemovedMark {
        RemovedMark {
            store: Arc::clone(&self.inner),
        }
    }
}

// ── RaftLogStorage impl ───────────────────────────────────────────────────────

impl RaftLogStorage<HearthRaftConfig> for HearthLogStore {
    type LogReader = HearthLogReader;

    async fn get_log_state(&mut self) -> Result<LogState<HearthRaftConfig>, StorageError<u64>> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        let last_purged_log_id = inner.last_purged_log_id()?;
        let last_log_id = inner.last_log_id()?;
        // If the log is empty, last_log_id falls back to last_purged_log_id.
        let last_log_id = last_log_id.or(last_purged_log_id);
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        HearthLogReader {
            inner: Arc::clone(&self.inner),
        }
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let bytes = serde_json::to_vec(vote).map_err(|e| io_err(e))?;
        let inner = self
            .inner
            .lock()
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        inner.write_meta(KEY_VOTE, &bytes)?;
        debug!(?vote, "vote persisted");
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        match inner.read_meta(KEY_VOTE)? {
            None => Ok(None),
            Some(bytes) => {
                let vote = serde_json::from_slice(&bytes).map_err(|e| read_err(e))?;
                Ok(Some(vote))
            }
        }
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        match committed {
            None => {
                // Store an empty marker so restarts can distinguish "never set" from None.
                inner.write_meta(KEY_COMMITTED, b"null")?;
            }
            Some(ref id) => {
                let bytes = serde_json::to_vec(id).map_err(|e| io_err(e))?;
                inner.write_meta(KEY_COMMITTED, &bytes)?;
            }
        }
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| read_err(std::io::Error::other(e.to_string())))?;
        match inner.read_meta(KEY_COMMITTED)? {
            None => Ok(None),
            Some(bytes) if bytes == b"null" => Ok(None),
            Some(bytes) => {
                let id = serde_json::from_slice(&bytes).map_err(|e| read_err(e))?;
                Ok(Some(id))
            }
        }
    }

    /// Append entries to the log and signal durability via `callback`.
    ///
    /// redb commits synchronously, so the callback is fired before this method
    /// returns.  Entries are serialised as JSON and stored under their log index.
    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<HearthRaftConfig>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<HearthRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        let inner = self
            .inner
            .lock()
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        let txn = inner
            .db
            .begin_write()
            .map_err(|e| io_err(redb::Error::from(e)))?;
        {
            let mut table = txn
                .open_table(LOG_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            for entry in entries {
                let index = entry.log_id.index;
                let bytes = serde_json::to_vec(&entry).map_err(|e| io_err(e))?;
                table.insert(index, bytes.as_slice()).map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
                trace!(index, "appended log entry");
            }
        }
        txn.commit().map_err(|e| io_err(redb::Error::from(e)))?;
        // redb commits are synchronous — signal durability immediately.
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    /// Truncate the log starting at `log_id.index`, inclusive.
    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        let txn = inner
            .db
            .begin_write()
            .map_err(|e| io_err(redb::Error::from(e)))?;
        {
            let mut table = txn
                .open_table(LOG_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            // Collect keys to remove to avoid borrow conflicts.
            let to_remove: Vec<u64> = table
                .range(log_id.index..)
                .map_err(|e| io_err(redb::StorageError::Io(std::io::Error::other(e.to_string()))))?
                .map(|r| r.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()
                .map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
            for key in &to_remove {
                table.remove(key).map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
            }
            debug!(
                from = log_id.index,
                removed = to_remove.len(),
                "log truncated"
            );
        }
        txn.commit().map_err(|e| io_err(redb::Error::from(e)))?;
        Ok(())
    }

    /// Purge (compact) log entries up to and including `log_id`.
    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let inner = self
            .inner
            .lock()
            .map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        let txn = inner
            .db
            .begin_write()
            .map_err(|e| io_err(redb::Error::from(e)))?;
        {
            let mut table = txn
                .open_table(LOG_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            let to_remove: Vec<u64> = table
                .range(..=log_id.index)
                .map_err(|e| io_err(redb::StorageError::Io(std::io::Error::other(e.to_string()))))?
                .map(|r| r.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()
                .map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
            for key in &to_remove {
                table.remove(key).map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
            }
            debug!(upto = log_id.index, removed = to_remove.len(), "log purged");
        }
        // Persist the new last-purged pointer before committing the deletions.
        {
            let mut table = txn
                .open_table(META_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            let bytes = serde_json::to_vec(&log_id).map_err(|e| io_err(e))?;
            table
                .insert(KEY_LAST_PURGED, bytes.as_slice())
                .map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
        }
        txn.commit().map_err(|e| io_err(redb::Error::from(e)))?;
        Ok(())
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    use openraft::{Entry, EntryPayload, LogId, Vote};
    use tempfile::tempdir;

    use crate::cluster::types::HearthRaftConfig;

    fn make_entry(term: u64, index: u64) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(term, 0), index),
            payload: EntryPayload::Blank,
        }
    }

    fn open_store(path: &Path) -> HearthLogStore {
        HearthLogStore::open(path).expect("open store")
    }

    /// Exercises the redb-backed read path (`try_get_log_entries` over a range)
    /// against directly-committed rows.
    ///
    /// NOTE: this does NOT drive `RaftLogStorage::append` — that trait method
    /// requires a `LogFlushed` callback whose constructor is `pub(crate)` in
    /// openraft and thus cannot be built outside the running Raft engine, so the
    /// helper writes rows through redb directly. The real `append` implementation
    /// (including its flush-callback signalling) is covered end-to-end by the
    /// 3-node consensus test in `tests/cluster_grpc_loopback.rs`.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn read_range_returns_committed_entries_in_order() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());

        let entries = vec![make_entry(1, 1), make_entry(1, 2), make_entry(1, 3)];
        append_entries_with_signal(&mut store, entries).await;

        let got = store.try_get_log_entries(1u64..=3u64).await.unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].log_id.index, 1);
        assert_eq!(got[1].log_id.index, 2);
        assert_eq!(got[2].log_id.index, 3);
    }

    /// A removed node stays removed after a restart
    /// (`cluster-membership-changes` design decision 6): the mark is in
    /// `raft.db`, and a store that never had it reads none.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_removed_mark_survives_a_reopen() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("raft.db");
        {
            let store = open_store(&db_path);
            let mark = store.removed_mark();
            assert!(!mark.is_set().unwrap(), "a new store holds no mark");
            mark.set().unwrap();
            assert!(mark.is_set().unwrap());
        }
        let store = open_store(&db_path);
        assert!(
            store.removed_mark().is_set().unwrap(),
            "the mark is read back after a reopen"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn vote_persistence_survives_reopen() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("raft.db");

        let vote = Vote::new(5, 42);
        {
            let mut store = open_store(&db_path);
            store.save_vote(&vote).await.unwrap();
        }
        {
            let mut store = open_store(&db_path);
            let loaded = store.read_vote().await.unwrap();
            assert_eq!(loaded, Some(vote));
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn truncate_removes_entries_from_index() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        append_entries_with_signal(
            &mut store,
            vec![make_entry(1, 1), make_entry(1, 2), make_entry(1, 3)],
        )
        .await;

        store
            .truncate(LogId::new(openraft::CommittedLeaderId::new(1, 0), 2))
            .await
            .unwrap();

        let got = store.try_get_log_entries(1u64..=3u64).await.unwrap();
        assert_eq!(got.len(), 1, "only index 1 should remain");
        assert_eq!(got[0].log_id.index, 1);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn purge_updates_last_purged_state() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        append_entries_with_signal(
            &mut store,
            vec![make_entry(1, 1), make_entry(1, 2), make_entry(1, 3)],
        )
        .await;

        store
            .purge(LogId::new(openraft::CommittedLeaderId::new(1, 0), 2))
            .await
            .unwrap();

        let state = store.get_log_state().await.unwrap();
        let purged = state.last_purged_log_id.expect("purged pointer set");
        assert_eq!(purged.index, 2);

        // Entries 1 and 2 must be gone.
        let got = store.try_get_log_entries(1u64..=3u64).await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].log_id.index, 3);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn get_log_state_empty_store() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        let state = store.get_log_state().await.unwrap();
        assert!(state.last_purged_log_id.is_none());
        assert!(state.last_log_id.is_none());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn committed_roundtrip() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        assert!(store.read_committed().await.unwrap().is_none());

        let id = LogId::new(openraft::CommittedLeaderId::new(2, 1), 10);
        store.save_committed(Some(id)).await.unwrap();
        assert_eq!(store.read_committed().await.unwrap(), Some(id));

        store.save_committed(None).await.unwrap();
        assert!(store.read_committed().await.unwrap().is_none());
    }

    /// Helper: append entries and block until the flush callback fires.
    #[allow(clippy::unwrap_used)]
    async fn append_entries_with_signal(
        store: &mut HearthLogStore,
        entries: Vec<Entry<HearthRaftConfig>>,
    ) {
        // Inner redb write is synchronous; bypass trait to test raw storage.
        let inner = store.inner.lock().unwrap();
        let txn = inner.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(LOG_TABLE).unwrap();
            for entry in &entries {
                let bytes = serde_json::to_vec(entry).unwrap();
                table.insert(entry.log_id.index, bytes.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    // ── Forwarding before the cluster ID (#961) ──────────────────────────────

    const A: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xA));

    /// A node no leader offered a cluster ID forwards at once, with or
    /// without one: a cluster an older release formed has none.
    #[tokio::test(start_paused = true)]
    async fn a_node_no_leader_offered_an_id_may_forward_at_once() {
        let soon = tokio::time::Instant::now();
        for held in [None, Some(A)] {
            let identity = ClusterIdentity::in_memory(held);
            assert!(identity.await_forwardable(soon).await, "{held:?}");
        }
    }

    /// #961: a node a leader offered a cluster ID forwards nothing until it
    /// holds one, and is woken by the adoption.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_node_offered_an_id_waits_until_it_holds_one() {
        let dir = tempdir().unwrap();
        let store = open_store(dir.path().join("raft.db").as_path());
        let identity = store.cluster_identity().unwrap();
        identity.expect();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);

        let waiter = {
            let identity = Arc::clone(&identity);
            tokio::spawn(async move { identity.await_forwardable(deadline).await })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "forwardable without a cluster ID");
        identity.adopt(A).await.unwrap();

        assert!(waiter.await.unwrap(), "not forwardable once adopted");
        assert!(
            tokio::time::Instant::now() < deadline,
            "woken by the deadline, not by the adoption"
        );
    }

    /// The wait ends at its deadline when no cluster ID arrives.
    #[tokio::test(start_paused = true)]
    async fn a_node_offered_an_id_that_never_arrives_may_not_forward() {
        let identity = ClusterIdentity::in_memory(None);
        identity.expect();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);

        assert!(!identity.await_forwardable(deadline).await);
        assert_eq!(tokio::time::Instant::now(), deadline);
    }
}
