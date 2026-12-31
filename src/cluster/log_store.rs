use crate::core::LockOrRefuse;
use std::fmt::Debug;
use std::ops::RangeBounds;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{Entry, LogId, StorageError, StorageIOError, Vote};
use redb::ReadableTable;
use tokio::sync::Notify;
use tracing::{debug, trace};

use crate::cluster::log_file::{self, LogFile, DATA_KEY_TABLE, LOG_TABLE, META_TABLE};
use crate::cluster::types::{ClusterId, HearthRaftConfig, StoreDigest};
use crate::storage::SealedFiles;

const KEY_VOTE: &str = "vote";
const KEY_LAST_PURGED: &str = "last_purged";
const KEY_COMMITTED: &str = "committed";
const KEY_CLUSTER_ID: &str = "cluster_id";
const KEY_FORMED_FROM: &str = "formed_from";
const KEY_NO_CLUSTER: &str = "started_beside_no_cluster";
const KEY_REMOVED: &str = "removed";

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

type Inner = LogFile;

impl Inner {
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

    fn read_entries_range<RB>(
        &self,
        range: RB,
        most_bytes: usize,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>>
    where
        RB: RangeBounds<u64> + Clone + Debug,
    {
        let mut bytes = 0;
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
            let (index, v) = result.map_err(|e| {
                read_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
            })?;
            let entry = self.read_entry(index.value(), v.value())?;
            entries.push(entry);
            bytes += v.value().len();
            if bytes >= most_bytes {
                break;
            }
        }
        trace!(count = entries.len(), range = ?range, "read log entries");
        Ok(entries)
    }

    fn read_entry(
        &self,
        index: u64,
        row: &[u8],
    ) -> Result<Entry<HearthRaftConfig>, StorageError<u64>> {
        let plain = self.seal.open(index, row).map_err(read_err)?;
        serde_json::from_slice(&plain).map_err(read_err)
    }

    fn append(
        &mut self,
        entries: impl IntoIterator<Item = Entry<HearthRaftConfig>>,
    ) -> Result<(), StorageError<u64>> {
        let written = self.write_entries(entries);
        if written.is_err() {
            self.seal.forget_current_key();
        }
        written
    }

    fn write_entries(
        &mut self,
        entries: impl IntoIterator<Item = Entry<HearthRaftConfig>>,
    ) -> Result<(), StorageError<u64>> {
        let txn = self
            .db
            .begin_write()
            .map_err(|e| io_err(redb::Error::from(e)))?;
        {
            let mut table = txn
                .open_table(LOG_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            let mut keys = txn
                .open_table(DATA_KEY_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            self.seal.begin(&table, &mut keys).map_err(io_err)?;
            for entry in entries {
                let index = entry.log_id.index;
                let plain = serde_json::to_vec(&entry).map_err(io_err)?;
                let row = self.seal.seal(index, plain).map_err(io_err)?;
                table.insert(index, row.as_slice()).map_err(|e| {
                    io_err(redb::StorageError::Io(std::io::Error::other(e.to_string())))
                })?;
                trace!(index, "appended log entry");
            }
        }
        txn.commit().map_err(|e| io_err(redb::Error::from(e)))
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
            let (index, v) = result;
            let entry = self.read_entry(index.value(), v.value())?;
            return Ok(Some(entry.log_id));
        }
        Ok(None)
    }

    fn last_purged_log_id(&self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        match self.read_meta(KEY_LAST_PURGED)? {
            None => Ok(None),
            Some(bytes) => {
                let id = serde_json::from_slice(&bytes).map_err(read_err)?;
                Ok(Some(id))
            }
        }
    }
}

pub struct HearthLogStore {
    inner: Arc<Mutex<Inner>>,
    cuts: Arc<AtomicU64>,
}

impl HearthLogStore {
    pub fn open(path: &Path, files: &SealedFiles) -> Result<Self, crate::storage::StorageError> {
        let inner = log_file::open(path, files)?;
        debug!(path = %path.display(), "HearthLogStore opened");
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            cuts: Arc::default(),
        })
    }

    pub(crate) fn cuts(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.cuts)
    }

    #[cfg(test)]
    pub(crate) fn append_for_test(&self, entries: &[openraft::Entry<HearthRaftConfig>]) {
        self.inner.lock().unwrap().append(entries.to_vec()).unwrap();
    }

    #[cfg(test)]
    pub(crate) fn forget_data_key_for_test(&self) {
        self.inner.lock().unwrap().seal.forget_current_key();
    }

    pub fn cluster_identity(&self) -> Result<Arc<ClusterIdentity>, StorageError<u64>> {
        let identity = ClusterIdentity {
            slot: OnceLock::new(),
            formed_from: OnceLock::new(),
            started_with: OnceLock::new(),
            store: Some(Arc::clone(&self.inner)),
            expected: AtomicBool::new(false),
            held: Notify::new(),
        };
        if let Some(id) = identity.persisted()? {
            let _ = identity.slot.set(id);
            if let Some(digest) = identity.persisted_store()? {
                let _ = identity.formed_from.set(digest);
            }
        }
        Ok(Arc::new(identity))
    }
}

pub struct ClusterIdentity {
    slot: OnceLock<ClusterId>,
    formed_from: OnceLock<StoreDigest>,
    started_with: OnceLock<(StoreDigest, bool)>,
    store: Option<Arc<Mutex<Inner>>>,
    expected: AtomicBool,
    held: Notify,
}

impl ClusterIdentity {
    pub(crate) fn log_is_half_written(&self) -> bool {
        self.store.as_ref().is_some_and(|store| store.is_poisoned())
    }

    #[cfg(test)]
    pub(crate) fn panic_under_the_log_lock(&self) {
        crate::core::panic_under(self.store.as_ref().expect("a clustered node has a log"));
    }

    #[must_use]
    pub fn in_memory(id: Option<ClusterId>) -> Arc<Self> {
        let slot = OnceLock::new();
        if let Some(id) = id {
            let _ = slot.set(id);
        }
        Arc::new(Self {
            slot,
            formed_from: OnceLock::new(),
            started_with: OnceLock::new(),
            store: None,
            expected: AtomicBool::new(false),
            held: Notify::new(),
        })
    }

    #[must_use]
    pub fn get(&self) -> Option<ClusterId> {
        self.slot.get().copied()
    }

    pub(crate) fn started_with(&self, digest: StoreDigest, empty: bool) {
        let _ = self.started_with.set((digest, empty));
    }

    pub(crate) fn store_digest(&self) -> Option<StoreDigest> {
        let started_with = || self.started_with.get().map(|(digest, _)| digest);
        self.formed_from.get().or_else(started_with).copied()
    }

    pub(crate) fn unshared_data(&self) -> Option<StoreDigest> {
        if self.get().is_some() {
            return None;
        }
        self.started_with
            .get()
            .filter(|(_, empty)| !empty)
            .map(|(digest, _)| *digest)
    }

    pub(crate) async fn started_beside_no_cluster(&self) -> Result<bool, StorageError<u64>> {
        self.on_store(|inner| Ok(inner.read_meta(KEY_NO_CLUSTER)?.is_some()))
            .await
    }

    pub(crate) async fn note_no_cluster(&self) -> Result<(), StorageError<u64>> {
        self.on_store(|inner| inner.write_meta(KEY_NO_CLUSTER, &[1]).map(|()| true))
            .await
            .map(|_| ())
    }

    async fn on_store(
        &self,
        run: impl FnOnce(&Inner) -> Result<bool, StorageError<u64>> + Send + 'static,
    ) -> Result<bool, StorageError<u64>> {
        let Some(store) = self.store.clone() else {
            return Ok(false);
        };
        tokio::task::spawn_blocking(move || {
            let inner = store.lock_or_refuse().map_err(io_err)?;
            run(&inner)
        })
        .await
        .map_err(|e| io_err(std::io::Error::other(e.to_string())))?
    }

    fn persisted_store(&self) -> Result<Option<StoreDigest>, StorageError<u64>> {
        let Some(store) = &self.store else {
            return Ok(None);
        };
        let inner = store.lock_or_refuse().map_err(read_err)?;
        inner
            .read_meta(KEY_FORMED_FROM)?
            .map(|bytes| StoreDigest::try_from(bytes.as_slice()).map_err(read_err))
            .transpose()
    }

    pub fn persisted(&self) -> Result<Option<ClusterId>, StorageError<u64>> {
        let Some(store) = &self.store else {
            return Ok(self.get());
        };
        let inner = store.lock_or_refuse().map_err(read_err)?;
        inner
            .read_meta(KEY_CLUSTER_ID)?
            .map(|bytes| decode_cluster_id(&bytes))
            .transpose()
    }

    pub async fn adopt(
        &self,
        id: ClusterId,
        formed_from: Option<StoreDigest>,
    ) -> Result<ClusterId, StorageError<u64>> {
        if let Some(current) = self.get() {
            return Ok(current);
        }
        let Some(store) = self.store.clone() else {
            return Ok(self.hold(id, formed_from));
        };
        let held = tokio::task::spawn_blocking(move || -> Result<ClusterId, StorageError<u64>> {
            let inner = store.lock_or_refuse().map_err(io_err)?;
            if let Some(held) = inner.read_meta(KEY_CLUSTER_ID)? {
                return decode_cluster_id(&held);
            }
            if let Some(digest) = formed_from {
                inner.write_meta(KEY_FORMED_FROM, &digest)?;
            }
            inner.write_meta(KEY_CLUSTER_ID, id.as_uuid().as_bytes())?;
            Ok(id)
        })
        .await
        .map_err(|e| io_err(std::io::Error::other(e.to_string())))??;
        Ok(self.hold(held, formed_from))
    }

    fn hold(&self, id: ClusterId, formed_from: Option<StoreDigest>) -> ClusterId {
        if let Some(digest) = formed_from {
            let _ = self.formed_from.set(digest);
        }
        let held = *self.slot.get_or_init(|| id);
        self.held.notify_waiters();
        held
    }

    pub(crate) fn expect(&self) {
        self.expected.store(true, Ordering::Release);
    }

    pub(crate) fn forwardable(&self) -> bool {
        self.get().is_some() || !self.expected.load(Ordering::Acquire)
    }

    pub(crate) async fn await_forwardable(&self, deadline: tokio::time::Instant) -> bool {
        loop {
            let held = self.held.notified();
            tokio::pin!(held);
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

fn decode_cluster_id(bytes: &[u8]) -> Result<ClusterId, StorageError<u64>> {
    uuid::Uuid::from_slice(bytes)
        .map(ClusterId::new)
        .map_err(read_err)
}

#[derive(Clone)]
pub struct HearthLogReader {
    inner: Arc<Mutex<Inner>>,
}

const REPLICATED_AT_ONCE_BYTES: usize = 8 * 1024 * 1024;

impl RaftLogReader<HearthRaftConfig> for HearthLogReader {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>>
    where
        RB: RangeBounds<u64> + Clone + Debug + Send,
    {
        let inner = self.inner.lock_or_refuse().map_err(read_err)?;
        inner.read_entries_range(range, usize::MAX)
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(read_err)?;
        inner.read_entries_range(start..end, REPLICATED_AT_ONCE_BYTES)
    }
}

impl RaftLogReader<HearthRaftConfig> for HearthLogStore {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<HearthRaftConfig>>, StorageError<u64>>
    where
        RB: RangeBounds<u64> + Clone + Debug + Send,
    {
        let inner = self.inner.lock_or_refuse().map_err(read_err)?;
        inner.read_entries_range(range, usize::MAX)
    }
}

#[derive(Clone)]
pub(crate) struct RemovedMark {
    store: Arc<Mutex<Inner>>,
}

impl RemovedMark {
    pub(crate) fn is_set(&self) -> Result<bool, StorageError<u64>> {
        let inner = self.store.lock_or_refuse().map_err(read_err)?;
        Ok(inner.read_meta(KEY_REMOVED)?.is_some())
    }

    pub(crate) fn set(&self) -> Result<(), StorageError<u64>> {
        let inner = self.store.lock_or_refuse().map_err(io_err)?;
        inner.write_meta(KEY_REMOVED, &[1])
    }
}

impl HearthLogStore {
    pub(crate) fn removed_mark(&self) -> RemovedMark {
        RemovedMark {
            store: Arc::clone(&self.inner),
        }
    }
}

impl RaftLogStorage<HearthRaftConfig> for HearthLogStore {
    type LogReader = HearthLogReader;

    async fn get_log_state(&mut self) -> Result<LogState<HearthRaftConfig>, StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(read_err)?;
        let last_purged_log_id = inner.last_purged_log_id()?;
        let last_log_id = inner.last_log_id()?;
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
        let bytes = serde_json::to_vec(vote).map_err(io_err)?;
        let inner = self.inner.lock_or_refuse().map_err(io_err)?;
        inner.write_meta(KEY_VOTE, &bytes)?;
        debug!(?vote, "vote persisted");
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(read_err)?;
        match inner.read_meta(KEY_VOTE)? {
            None => Ok(None),
            Some(bytes) => {
                let vote = serde_json::from_slice(&bytes).map_err(read_err)?;
                Ok(Some(vote))
            }
        }
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(io_err)?;
        match committed {
            None => {
                inner.write_meta(KEY_COMMITTED, b"null")?;
            }
            Some(ref id) => {
                let bytes = serde_json::to_vec(id).map_err(io_err)?;
                inner.write_meta(KEY_COMMITTED, &bytes)?;
            }
        }
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(read_err)?;
        match inner.read_meta(KEY_COMMITTED)? {
            None => Ok(None),
            Some(bytes) if bytes == b"null" => Ok(None),
            Some(bytes) => {
                let id = serde_json::from_slice(&bytes).map_err(read_err)?;
                Ok(Some(id))
            }
        }
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<HearthRaftConfig>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<HearthRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        let mut inner = self.inner.lock_or_refuse().map_err(io_err)?;
        inner.append(entries)?;
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(io_err)?;
        let txn = inner
            .db
            .begin_write()
            .map_err(|e| io_err(redb::Error::from(e)))?;
        {
            let mut table = txn
                .open_table(LOG_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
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
        self.cuts.fetch_add(1, Ordering::SeqCst);
        txn.commit().map_err(|e| io_err(redb::Error::from(e)))?;
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let inner = self.inner.lock_or_refuse().map_err(io_err)?;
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
        {
            let mut table = txn
                .open_table(META_TABLE)
                .map_err(|e| io_err(redb::Error::from(e)))?;
            let bytes = serde_json::to_vec(&log_id).map_err(io_err)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    use openraft::{Entry, EntryPayload, LogId, Vote};
    use tempfile::tempdir;

    use crate::cluster::types::{HearthRaftConfig, RaftCommand};
    use crate::core::RealmId;

    fn make_entry(term: u64, index: u64) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(term, 0), index),
            payload: EntryPayload::Blank,
        }
    }

    fn open_store(path: &Path) -> HearthLogStore {
        HearthLogStore::open(path, &SealedFiles::for_tests(path.parent().unwrap()))
            .expect("open store")
    }

    #[tokio::test]
    async fn read_range_returns_committed_entries_in_order() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());

        let entries = vec![make_entry(1, 1), make_entry(1, 2), make_entry(1, 3)];
        append_entries_with_signal(&mut store, &entries);

        let got = store.try_get_log_entries(1u64..=3u64).await.unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].log_id.index, 1);
        assert_eq!(got[1].log_id.index, 2);
        assert_eq!(got[2].log_id.index, 3);
    }

    #[tokio::test]
    async fn a_follower_is_sent_large_entries_without_a_read_of_the_whole_backlog() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        let large = |index| Entry {
            payload: EntryPayload::Normal(RaftCommand::Put {
                leader_timestamp: 0,
                realm: RealmId::new(uuid::Uuid::nil()),
                key: vec![1],
                value: vec![200; 1024 * 1024],
            }),
            ..make_entry(1, index)
        };
        let mut entries: Vec<_> = (1..=4).map(|index| make_entry(1, index)).collect();
        entries.extend((5..=20).map(large));
        append_entries_with_signal(&mut store, &entries);

        let mut reader = store.get_log_reader().await;
        let sent = |read: Vec<Entry<_>>| read.iter().map(|e| e.log_id.index).collect::<Vec<_>>();
        let small = reader.limited_get_log_entries(1, 5).await.unwrap();
        assert_eq!(sent(small), [1, 2, 3, 4]);
        let some = sent(reader.limited_get_log_entries(5, 21).await.unwrap());
        assert!((1..8).contains(&some.len()), "read {some:?} of 16 entries");
        assert_eq!(some[0], 5);
        assert_eq!(reader.try_get_log_entries(5..21).await.unwrap().len(), 16);
    }

    #[test]
    fn a_store_whose_creation_was_cut_off_is_created_again() {
        let dir = tempdir().unwrap();
        let (path, unfinished) = (dir.path().join("raft.db"), dir.path().join("raft.db.new"));
        std::fs::write(&unfinished, [0; 4096]).unwrap();

        drop(open_store(&path));

        assert!(path.exists());
        assert!(!unfinished.exists(), "the unfinished file was replaced");
        drop(open_store(&path));
    }

    #[test]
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
    async fn truncate_removes_entries_from_index() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        append_entries_with_signal(
            &mut store,
            &[make_entry(1, 1), make_entry(1, 2), make_entry(1, 3)],
        );
        let cuts = store.cuts();

        store
            .truncate(LogId::new(openraft::CommittedLeaderId::new(1, 0), 2))
            .await
            .unwrap();

        assert_eq!(cuts.load(Ordering::SeqCst), 1);

        let got = store.try_get_log_entries(1u64..=3u64).await.unwrap();
        assert_eq!(got.len(), 1, "only index 1 should remain");
        assert_eq!(got[0].log_id.index, 1);
    }

    #[tokio::test]
    async fn purge_updates_last_purged_state() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        append_entries_with_signal(
            &mut store,
            &[make_entry(1, 1), make_entry(1, 2), make_entry(1, 3)],
        );

        store
            .purge(LogId::new(openraft::CommittedLeaderId::new(1, 0), 2))
            .await
            .unwrap();

        let state = store.get_log_state().await.unwrap();
        let purged = state.last_purged_log_id.expect("purged pointer set");
        assert_eq!(purged.index, 2);

        let got = store.try_get_log_entries(1u64..=3u64).await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].log_id.index, 3);
    }

    #[tokio::test]
    async fn get_log_state_empty_store() {
        let dir = tempdir().unwrap();
        let mut store = open_store(dir.path().join("raft.db").as_path());
        let state = store.get_log_state().await.unwrap();
        assert!(state.last_purged_log_id.is_none());
        assert!(state.last_log_id.is_none());
    }

    #[tokio::test]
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

    fn append_entries_with_signal(store: &mut HearthLogStore, entries: &[Entry<HearthRaftConfig>]) {
        store.append_for_test(entries);
    }

    const A: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xA));

    #[tokio::test(start_paused = true)]
    async fn a_node_no_leader_offered_an_id_may_forward_at_once() {
        let soon = tokio::time::Instant::now();
        for held in [None, Some(A)] {
            let identity = ClusterIdentity::in_memory(held);
            assert!(identity.await_forwardable(soon).await, "{held:?}");
        }
    }

    #[tokio::test]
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
        identity.adopt(A, Some([7; 32])).await.unwrap();

        assert!(waiter.await.unwrap(), "not forwardable once adopted");
        assert_eq!(
            store.cluster_identity().unwrap().store_digest(),
            Some([7; 32]),
            "a restarted node still knows what its cluster was formed from"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "woken by the deadline, not by the adoption"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_offered_an_id_that_never_arrives_may_not_forward() {
        let identity = ClusterIdentity::in_memory(None);
        identity.expect();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);

        assert!(!identity.await_forwardable(deadline).await);
        assert_eq!(tokio::time::Instant::now(), deadline);
    }
}
