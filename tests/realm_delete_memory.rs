use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, RealmStatus,
    UpdateRealmRequest,
};
use hearth::storage::{
    EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageEngine, StorageError,
};

const ROWS: usize = 1_000;
const CHUNK: usize = 100;
const BACKGROUND_ABOVE: usize = 300;

struct WholeRealmReadRefused {
    inner: EmbeddedStorageEngine,
    longest_walk: AtomicUsize,
}

impl WholeRealmReadRefused {
    fn refuse_whole_realm(start: &[u8]) -> Result<(), StorageError> {
        if start.is_empty() {
            return Err(StorageError::Io(std::io::Error::other(
                "a read that collects the whole realm",
            )));
        }
        Ok(())
    }
}

impl StorageEngine for WholeRealmReadRefused {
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
        Self::refuse_whole_realm(start)?;
        self.inner.scan(realm_id, start, end)
    }

    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), StorageError> {
        let mut walked = 0;
        self.inner.visit_keys(realm_id, start, end, &mut |key| {
            walked += 1;
            visit(key)
        })?;
        self.longest_walk.fetch_max(walked, Ordering::SeqCst);
        Ok(())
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
fn deleting_a_realm_reads_it_in_chunks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage = Arc::new(WholeRealmReadRefused {
        inner: EmbeddedStorageEngine::open(config).expect("storage"),
        longest_walk: AtomicUsize::new(0),
    });
    let shared: Arc<dyn StorageEngine> = Arc::clone(&storage) as _;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&shared),
        Arc::clone(&clock),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        cascade_chunk_size: CHUNK,
        cascade_background_threshold: BACKGROUND_ABOVE,
        ..IdentityConfig::default()
    };
    let engine = EmbeddedIdentityEngine::new(shared, clock, config, audit).expect("engine");
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("realm")
        .id()
        .clone();
    for row in 0..ROWS {
        let key = format!("test:{row:05}");
        storage.put(&realm, key.as_bytes(), b"value").expect("put");
    }
    let archive = UpdateRealmRequest {
        status: Some(RealmStatus::Archived),
        ..UpdateRealmRequest::default()
    };
    engine.update_realm(&realm, &archive).expect("archive");

    storage.longest_walk.store(0, Ordering::SeqCst);
    engine.delete_realm(&realm).expect("delete");

    let left = storage
        .inner
        .scan_keys(&realm, &[], &[0xFF; 256])
        .expect("scan");
    assert_eq!(left, Vec::<Vec<u8>>::new());
    let longest = storage.longest_walk.load(Ordering::SeqCst);
    assert!(
        (CHUNK..=BACKGROUND_ABOVE + 1).contains(&longest),
        "one walk read {longest} keys"
    );
}
