use std::path::PathBuf;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::Duration;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::storage::{
    EmbeddedStorageEngine, Precondition, ScanEntry, StorageConfig, StorageDurabilityHandle,
    StorageEngine, StorageError,
};

fn prod_storage(tmp: &tempfile::TempDir) -> Arc<EmbeddedStorageEngine> {
    let mut config = StorageConfig::production(
        PathBuf::from(tmp.path()),
        256 * 1024 * 1024,
        8 * 1024 * 1024,
        4_096,
    );
    config.dev_mode = true;
    Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"))
}

fn make_request(realm_id: RealmId, i: usize) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id,
        actor: format!("actor-{i}"),
        action: AuditAction::UserCreated,
        resource_type: "test".to_string(),
        resource_id: format!("res-{i}"),
        metadata: None,
    }
}

struct SyncsTogether {
    inner: Arc<EmbeddedStorageEngine>,
    queued: Mutex<usize>,
    arrived: Condvar,
    together: usize,
}

impl SyncsTogether {
    fn wait_for_the_others(&self) {
        let mut queued = self.queued.lock().expect("queued");
        *queued += 1;
        self.arrived.notify_all();
        let (queued, _) = self
            .arrived
            .wait_timeout_while(queued, Duration::from_secs(10), |n| *n < self.together)
            .expect("queued");
        assert!(
            *queued >= self.together,
            "{} of {} appends queued: an append holds the chain while it waits for its sync",
            *queued,
            self.together
        );
    }
}

impl StorageEngine for SyncsTogether {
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
        self.inner.scan(realm_id, start, end)
    }

    fn enqueue_audit_batch(
        &self,
        realm_id: &RealmId,
        head: &Precondition,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.inner.enqueue_audit_batch(realm_id, head, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.wait_for_the_others();
        self.inner.await_batch_durable(handle)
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

#[test]
fn appends_that_wait_together_share_one_fsync() {
    const N: usize = 8;

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = prod_storage(&tmp);
    let clock = || Arc::new(SystemClock) as Arc<dyn Clock>;
    let realm = RealmId::generate();
    let plain = Arc::clone(&storage) as Arc<dyn StorageEngine>;
    EmbeddedAuditEngine::new(plain, clock())
        .append(&make_request(realm.clone(), 0))
        .expect("first append");

    let held = SyncsTogether {
        inner: Arc::clone(&storage),
        queued: Mutex::new(0),
        arrived: Condvar::new(),
        together: N,
    };
    let audit = EmbeddedAuditEngine::new(Arc::new(held), clock());
    let before = storage.wal_sync_count();
    std::thread::scope(|scope| {
        for n in 1..=N {
            let (audit, realm) = (&audit, realm.clone());
            scope.spawn(move || audit.append(&make_request(realm, n)).expect("append"));
        }
    });

    assert_eq!(
        storage.wal_sync_count() - before,
        1,
        "fsyncs for {N} appends"
    );
    assert!(audit.verify_integrity(&realm, None, None).expect("verify"));
}

#[test]
fn concurrent_appends_preserve_chain_integrity() {
    const M: usize = 16;

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(PathBuf::from(tmp.path())))
            .expect("open storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(Arc::clone(&storage), clock));

    let realm = RealmId::generate();
    audit
        .append(&make_request(realm.clone(), 0))
        .expect("warm-up append");

    let start_barrier = Arc::new(Barrier::new(M));

    let handles: Vec<_> = (0..M)
        .map(|i| {
            let audit = Arc::clone(&audit);
            let realm = realm.clone();
            let b = Arc::clone(&start_barrier);
            std::thread::spawn(move || {
                b.wait();
                audit.append(&make_request(realm, i + 1)).expect("append")
            })
        })
        .collect();

    let events: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread panicked"))
        .collect();

    assert_eq!(events.len(), M, "all {M} appends must succeed");

    let valid = audit
        .verify_integrity(&realm, None, None)
        .expect("verify_integrity must not fail");

    assert!(
        valid,
        "audit chain must pass integrity verification after {M} concurrent appends. \
         A false result means the prev_hash sequence was corrupted — the optimistic \
         cache update or enqueue ordering is incorrect (HEA-1948)."
    );

    let all = audit
        .query(&AuditQuery::for_realm(realm.clone()))
        .expect("query all events");
    assert_eq!(
        all.len(),
        M + 1,
        "expected {} events in the audit log, found {}",
        M + 1,
        all.len()
    );
}
