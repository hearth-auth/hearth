use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::*;
use crate::core::FakeClock;
use crate::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, Precondition, StorageConfig,
    StorageDurabilityHandle, StorageError,
};

struct LimitFullStorage {
    inner: Arc<dyn StorageEngine>,
    full: AtomicBool,
}

impl LimitFullStorage {
    fn check(&self) -> Result<(), StorageError> {
        if self.full.load(Ordering::SeqCst) {
            Err(refused())
        } else {
            Ok(())
        }
    }
}

fn refused() -> StorageError {
    StorageError::ClusterUnavailable {
        cause: ClusterUnavailableCause::WriteLimit,
        reason: "write limit full".to_string(),
    }
}

impl StorageEngine for LimitFullStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }
    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.check()?;
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.check()?;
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
        self.check()?;
        self.inner.put_batch(realm_id, entries)
    }
    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.check()?;
        self.inner.enqueue_batch(realm_id, entries)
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

#[test]
fn an_append_uses_the_audit_batch_that_the_write_limit_admits() {
    let dir = tempfile::tempdir().expect("temp dir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let storage = Arc::new(LimitFullStorage {
        inner,
        full: AtomicBool::new(false),
    });
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::new(FakeClock::new(Timestamp::from_micros(9_000_000))) as Arc<dyn Clock>,
    );
    let realm_id = RealmId::generate();
    let refresh = |session: &str| CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "user:u-1".to_string(),
        action: AuditAction::TokenRefreshed,
        resource_type: "session".to_string(),
        resource_id: session.to_string(),
        metadata: None,
    };
    engine.append(&refresh("s-0")).expect("first event");
    storage.full.store(true, Ordering::SeqCst);

    let appended = engine.append(&refresh("s-1"));

    let event = appended.expect("an audit append must not be refused at the write limit");
    assert_eq!(event.resource_id, "s-1");
    assert_eq!(engine.count_events(&realm_id).expect("count"), 2);
}
