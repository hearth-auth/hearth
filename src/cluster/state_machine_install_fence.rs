use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use openraft::storage::{RaftSnapshotBuilder as _, RaftStateMachine as _};
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Snapshot};
use tempfile::tempdir;
use uuid::Uuid;

use super::{HearthStateMachine, ObserverSlot, Unsynced};
use crate::cluster::read_gate::{ReadGate, Refusal};
use crate::cluster::types::{HearthRaftConfig, RaftCommand};
use crate::cluster::ReplicatedWriteObserver;
use crate::core::RealmId;
use crate::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageDurabilityHandle, StorageEngine,
    StorageError,
};

struct PhaseStorage {
    inner: Arc<dyn StorageEngine>,
    gate: Arc<ReadGate>,
    seen_between_phases: Mutex<Vec<bool>>,
    fail_phase_two: AtomicBool,
    scans: AtomicUsize,
}

impl StorageEngine for PhaseStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.scans.fetch_add(1, Ordering::SeqCst);
        self.inner.scan(realm_id, start, end)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.seen_between_phases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.gate.allows());
        if self.fail_phase_two.load(Ordering::SeqCst) {
            return Err(StorageError::Io(std::io::Error::other("phase 2 fails")));
        }
        self.inner.put_batch(realm_id, entries)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        self.inner.put_if_absent(realm_id, key, value)
    }

    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        self.inner.increment_u64(realm_id, key)
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.inner.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct ResetObserver {
    gate: Arc<ReadGate>,
    seen_at_reset: Mutex<Vec<bool>>,
    read_at_reset: Mutex<Vec<Option<Vec<u8>>>>,
    fail: AtomicBool,
}

impl ReplicatedWriteObserver for ResetObserver {
    fn on_replicated_put(&self, _: &RealmId, _: &[u8], _: &[u8]) {}
    fn on_replicated_delete(&self, _: &RealmId, _: &[u8]) {}
    fn on_replicated_reset(
        &self,
        store: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.seen_at_reset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.gate.allows());
        let read = store.get(&RealmId::new(Uuid::from_u128(7)), b"new")?;
        self.read_at_reset
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(read);
        if self.fail.load(Ordering::SeqCst) {
            return Err("rebuild fails".into());
        }
        Ok(())
    }
    fn on_leadership_acquired(&self) {}
}

struct Fixture {
    dirs: [tempfile::TempDir; 2],
    gate: Arc<ReadGate>,
    storage: Arc<PhaseStorage>,
    observer: Arc<ResetObserver>,
    sm: HearthStateMachine,
}

async fn fixture() -> Fixture {
    let dir = tempdir().expect("tempdir");
    let gate = Arc::new(ReadGate::new(60_000));
    let engine = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    );
    let observer = Arc::new(ResetObserver {
        gate: Arc::clone(&gate),
        seen_at_reset: Mutex::new(Vec::new()),
        read_at_reset: Mutex::new(Vec::new()),
        fail: AtomicBool::new(false),
    });
    let slot = ObserverSlot::default();
    assert!(slot.set(&(Arc::clone(&observer) as Arc<dyn ReplicatedWriteObserver>)));
    let mut sm = HearthStateMachine::with_observer_slot(engine, slot)
        .expect("state machine")
        .with_read_gate(Arc::clone(&gate));
    let storage = Arc::new(PhaseStorage {
        inner: Arc::clone(&sm.engine),
        gate: Arc::clone(&gate),
        seen_between_phases: Mutex::new(Vec::new()),
        fail_phase_two: AtomicBool::new(false),
        scans: AtomicUsize::new(0),
    });
    sm.engine = Arc::clone(&storage) as Arc<dyn StorageEngine>;
    sm.unsynced = Arc::new(Unsynced::new(Arc::clone(&sm.engine)));
    sm.apply([put_entry(1, b"old")]).await.expect("apply");
    gate.record_contact_at(gate.now_ms());
    assert!(gate.allows(), "precondition: the follower is in contact");
    let source = tempdir().expect("tempdir");
    Fixture {
        dirs: [dir, source],
        gate,
        storage,
        observer,
        sm,
    }
}

fn put_entry(index: u64, key: &[u8]) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 0), index),
        payload: EntryPayload::Normal(RaftCommand::Put {
            leader_timestamp: 0,
            realm: RealmId::new(Uuid::from_u128(7)),
            key: key.to_vec(),
            value: b"v".to_vec(),
        }),
    }
}

async fn snapshot_from(dir: &std::path::Path) -> Snapshot<HearthRaftConfig> {
    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("open");
    let mut source = HearthStateMachine::new(Arc::new(engine)).expect("state machine");
    source
        .apply([claim_entry(8), put_entry(9, b"new")])
        .await
        .expect("apply");
    source
        .get_snapshot_builder()
        .await
        .build_snapshot()
        .await
        .expect("snapshot")
}

fn seen(log: &Mutex<Vec<bool>>) -> Vec<bool> {
    log.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

#[tokio::test]
async fn an_install_fences_reads_until_a_contact_after_it() {
    let mut f = fixture().await;
    let snap = snapshot_from(f.dirs[1].path()).await;
    f.gate.record_contact_once_applied(f.gate.now_ms(), Some(9));

    let snap = super::tests::transfer(&mut f.sm, snap).await;
    f.sm.install_snapshot(&snap.meta, snap.snapshot)
        .await
        .expect("install");

    assert_eq!(seen(&f.storage.seen_between_phases), [false]);
    assert_eq!(seen(&f.observer.seen_at_reset), [false]);
    assert_eq!(
        *f.observer
            .read_at_reset
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        [Some(b"v".to_vec())],
        "the rebuild reads the installed snapshot through the gate it closed"
    );
    assert!(!f.gate.allows(), "the end of an install opens nothing");
    assert_eq!(
        f.gate.refusal_at(f.gate.now_ms()),
        Some(Refusal::NotInContact)
    );
    f.gate.record_contact_once_applied(f.gate.now_ms(), Some(9));
    assert!(f.gate.allows(), "a contact after the install reopens it");
}

#[tokio::test]
async fn a_failed_install_leaves_the_gate_closed() {
    let mut f = fixture().await;
    let snap = snapshot_from(f.dirs[1].path()).await;
    let snap = super::tests::transfer(&mut f.sm, snap).await;
    f.storage.fail_phase_two.store(true, Ordering::SeqCst);

    let result = f.sm.install_snapshot(&snap.meta, snap.snapshot).await;

    assert!(
        result.is_err_and(|e| e.to_string().contains("phase 2 fails")),
        "the stub fails Phase 2"
    );
    f.gate.record_contact_at(f.gate.now_ms());
    assert!(!f.gate.allows(), "no contact reopens a failed install");
    assert_eq!(
        f.gate.refusal_at(f.gate.now_ms()),
        Some(Refusal::InstallingSnapshot)
    );
}

#[tokio::test]
async fn a_failed_cache_rebuild_fails_the_install_and_leaves_the_gate_closed() {
    let mut f = fixture().await;
    let snap = snapshot_from(f.dirs[1].path()).await;
    let snap = super::tests::transfer(&mut f.sm, snap).await;
    f.observer.fail.store(true, Ordering::SeqCst);

    let result = f.sm.install_snapshot(&snap.meta, snap.snapshot).await;

    assert!(
        result.is_err_and(|e| e.to_string().contains("rebuild fails")),
        "a failed rebuild fails the install"
    );
    f.gate.record_contact_at(f.gate.now_ms());
    assert!(!f.gate.allows(), "no contact reopens it");
    assert_eq!(
        f.gate.refusal_at(f.gate.now_ms()),
        Some(Refusal::InstallingSnapshot)
    );
}

fn claim_entry(index: u64) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 0), index),
        payload: EntryPayload::Normal(RaftCommand::PutIfAbsent {
            leader_timestamp: 0,
            realm: RealmId::new(Uuid::from_u128(7)),
            key: format!("claim:{index}").into_bytes(),
            value: b"v".to_vec(),
        }),
    }
}

impl Fixture {
    async fn claim_reading_older_markers(&mut self, index: u64) -> usize {
        let before = self.storage.scans.load(Ordering::SeqCst);
        let answers = self.sm.apply([claim_entry(index)]).await.expect("apply");
        assert!(answers[0].success);
        self.storage.scans.load(Ordering::SeqCst) - before
    }

    fn marker_rows(&self) -> usize {
        let realm = RealmId::new(Uuid::from_u128(7));
        self.sm
            .engine
            .scan_keys(&realm, b"\0raft:cond:", b"\0raft:cond;")
            .expect("markers")
            .len()
    }
}

#[tokio::test]
async fn a_conditional_entry_does_not_read_the_older_markers_again() {
    let mut f = fixture().await;

    f.claim_reading_older_markers(2).await;
    for index in 3..200 {
        assert_eq!(f.claim_reading_older_markers(index).await, 0, "{index}");
    }
    assert_eq!(f.marker_rows(), 1);

    let snap = snapshot_from(f.dirs[1].path()).await;
    let snap = super::tests::transfer(&mut f.sm, snap).await;
    f.sm.install_snapshot(&snap.meta, snap.snapshot)
        .await
        .expect("install");
    assert_eq!(f.claim_reading_older_markers(200).await, 1);
    assert_eq!(f.claim_reading_older_markers(201).await, 0);
    assert_eq!(f.marker_rows(), 1, "the marker of the snapshot is gone");
}

#[tokio::test]
async fn a_restarted_node_removes_the_marker_it_left_behind() {
    let mut f = fixture().await;
    f.claim_reading_older_markers(2).await;

    f.sm.newest_markers = Arc::default();

    assert_eq!(f.claim_reading_older_markers(3).await, 1);
    assert_eq!(f.claim_reading_older_markers(4).await, 0);
    assert_eq!(f.marker_rows(), 1);
}
