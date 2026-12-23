use super::*;
use crate::core::{FakeClock, RealmId, Timestamp};
use crate::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageDurabilityHandle, StorageError,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

struct ParkingStorage {
    inner: Arc<dyn StorageEngine>,
    armed: AtomicBool,
    parked: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
    enqueues_before_failure: Mutex<Option<usize>>,
}

impl ParkingStorage {
    fn spend_budget(&self) -> Result<(), StorageError> {
        match self
            .enqueues_before_failure
            .lock()
            .expect("budget")
            .as_mut()
        {
            Some(0) => {
                return Err(StorageError::Io(std::io::Error::other(
                    "injected enqueue failure",
                )))
            }
            Some(n) => *n -= 1,
            None => {}
        }
        Ok(())
    }
}

impl StorageEngine for ParkingStorage {
    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.spend_budget()?;
        self.inner
            .enqueue_write_batch_if(realm_id, conditions, puts, deletes)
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
        self.inner.scan(realm_id, start, end)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.inner.put_batch(realm_id, entries)
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.spend_budget()?;
        self.inner.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            if let Some(parked) = self.parked.lock().expect("parked").take() {
                let _ = parked.send(());
            }
            if let Some(release) = self.release.lock().expect("release").take() {
                let _ = release.recv_timeout(Duration::from_secs(30));
            }
        }
        self.inner.await_batch_durable(handle)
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

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(realm_id, puts, deletes)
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

fn archived(realm_id: &RealmId, from: i64, n: usize) -> Vec<AuditEvent> {
    (0..n)
        .map(|i| AuditEvent {
            id: AuditEventId::generate(),
            realm_id: realm_id.clone(),
            actor: "archived".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: format!("u{i}"),
            timestamp: Timestamp::from_micros(from + i64::try_from(i).expect("index fits i64")),
            metadata: None,
            integrity_hash: "source-chain-hash".to_string(),
        })
        .collect()
}

fn live_event(realm_id: &RealmId) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "live".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "live".to_string(),
        metadata: None,
    }
}

fn live_write_during_import(prime_live_chain: bool) {
    let dir = tempfile::tempdir().expect("temp dir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let (parked_tx, parked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let storage = Arc::new(ParkingStorage {
        inner,
        armed: AtomicBool::new(false),
        parked: Mutex::new(Some(parked_tx)),
        release: Mutex::new(Some(release_rx)),
        enqueues_before_failure: Mutex::new(None),
    });
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(9_000_000)));
    let engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let realm_id = RealmId::generate();
    if prime_live_chain {
        engine.append(&live_event(&realm_id)).expect("prime");
    }
    let events = archived(&realm_id, 1_000, IMPORT_CHUNK * 2 + 7);

    storage.armed.store(true, Ordering::SeqCst);
    let importer = {
        let engine = Arc::clone(&engine);
        let realm_id = realm_id.clone();
        let events = events.clone();
        std::thread::spawn(move || engine.import_events(&realm_id, &events))
    };
    parked_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the import reaches its first chunk's fsync");

    let (done_tx, done_rx) = mpsc::channel();
    {
        let engine = Arc::clone(&engine);
        let realm_id = realm_id.clone();
        std::thread::spawn(move || {
            let _ = done_tx.send(engine.append(&live_event(&realm_id)).map(|_| ()));
        });
    }
    let live = done_rx.recv_timeout(Duration::from_secs(10));
    let _ = release_tx.send(());
    let live = live.expect("a live audit write completes while an import is in progress");
    live.expect("the live append succeeds");

    let outcome = importer
        .join()
        .expect("importer thread")
        .expect("the import completes");
    assert_eq!(outcome.imported, events.len() as u64);
    assert_eq!(outcome.duplicates, 0);
    assert!(
        engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"),
        "prime {prime_live_chain}: the chain verifies with a live write between chunks"
    );
    let stored = engine
        .query(&AuditQuery::for_realm(realm_id.clone()))
        .expect("query");
    assert_eq!(
        stored.len(),
        events.len() + 1 + usize::from(prime_live_chain),
        "every imported event and every live write is stored"
    );

    engine.append(&live_event(&realm_id)).expect("after");
    let again = engine.import_events(&realm_id, &events).expect("re-import");
    assert_eq!((again.imported, again.duplicates), (0, events.len() as u64));
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn a_failed_later_chunk_still_records_the_chain_anchor() {
    let dir = tempfile::tempdir().expect("temp dir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let storage = Arc::new(ParkingStorage {
        inner,
        armed: AtomicBool::new(false),
        parked: Mutex::new(None),
        release: Mutex::new(None),
        enqueues_before_failure: Mutex::new(Some(1)),
    });
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(9_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();
    assert!(
        !engine.chain_was_established(&realm_id).expect("anchor"),
        "precondition: no chain yet"
    );
    let events = archived(&realm_id, 1_000, IMPORT_CHUNK + 3);
    engine
        .import_events(&realm_id, &events)
        .expect_err("the second chunk fails");
    *storage.enqueues_before_failure.lock().expect("budget") = None;
    assert_eq!(
        engine
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query")
            .len(),
        IMPORT_CHUNK,
        "precondition: the first chunk is durable"
    );
    assert!(
        engine.chain_was_established(&realm_id).expect("anchor"),
        "the anchor records the chain the first chunk started"
    );
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}

#[test]
fn a_live_audit_write_is_not_blocked_by_an_import_into_a_live_chain() {
    live_write_during_import(true);
}

#[test]
fn a_live_audit_write_is_not_blocked_by_an_import_into_an_empty_chain() {
    live_write_during_import(false);
}
