use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::storage::{ScanEntry, StorageDurabilityHandle, StorageError};

fn is_epoch_row(key: &[u8]) -> bool {
    key == keys::encode_control_epoch().as_slice() || key.starts_with(b"realm:keygen:")
}

struct EpochReadCountingStorage {
    inner: Arc<dyn StorageEngine>,
    epoch_reads: AtomicUsize,
}

impl EpochReadCountingStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            epoch_reads: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.epoch_reads.store(0, Ordering::SeqCst);
    }

    fn epoch_reads(&self) -> usize {
        self.epoch_reads.load(Ordering::SeqCst)
    }
}

impl StorageEngine for EpochReadCountingStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        if is_epoch_row(key) {
            self.epoch_reads.fetch_add(1, Ordering::SeqCst);
        }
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

fn engine_over(storage: &Arc<dyn StorageEngine>, clock: &Arc<FakeClock>) -> EmbeddedIdentityEngine {
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    EmbeddedIdentityEngine::new(
        Arc::clone(storage),
        Arc::clone(clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub))
}

fn seed_token(engine: &EmbeddedIdentityEngine) -> (RealmId, String) {
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("epoch-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "epoch@example.com".to_string(),
                display_name: "Epoch User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("issue tokens");

    (realm, pair.access_token().to_string())
}

#[test]
fn the_epoch_rows_are_not_read_on_every_validation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let counting = Arc::new(EpochReadCountingStorage::new(inner));
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);

    let (realm, token) = seed_token(&engine);

    engine
        .validate_token(&realm, &token)
        .expect("warm validate");

    counting.reset();
    for _ in 0..64 {
        engine.validate_token(&realm, &token).expect("validate");
    }

    assert_eq!(
        counting.epoch_reads(),
        0,
        "validate_token read an epoch row {} times across 64 warm calls inside \
         one debounce window; the hot path must perform no storage read",
        counting.epoch_reads()
    );
}

#[test]
fn a_control_asserted_on_another_node_binds_within_one_debounce_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let validator = engine_over(&storage, &clock);
    let other_node = engine_over(&storage, &clock);

    let (realm, token) = seed_token(&validator);
    validator
        .validate_token(&realm, &token)
        .expect("warm validate");

    other_node
        .update_realm(
            &realm,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Suspended),
                ..Default::default()
            },
        )
        .expect("suspend the realm from the other node");

    let stale = validator
        .validate_token(&realm, &token)
        .expect("inside the debounce window the suspend is not yet observed");
    assert_eq!(
        stale.tid.parse::<RealmId>().expect("tid parses"),
        realm,
        "the stale validation returned claims for a different realm"
    );

    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut bound = false;
    while std::time::Instant::now() < deadline {
        if matches!(
            validator.validate_token(&realm, &token),
            Err(IdentityError::RealmSuspended)
        ) {
            bound = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        bound,
        "past the debounce window the validator still honoured a realm that \
         another node suspended"
    );
}

struct TwoRealms {
    dir: tempfile::TempDir,
    validator: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
    busy: (RealmId, String),
    quiet: (RealmId, String),
}

fn two_realms_and_a_rotation_elsewhere() -> TwoRealms {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let validator = engine_over(&storage, &clock);
    let other_node = engine_over(&storage, &clock);

    let busy = seed_token(&validator);
    let quiet = std::iter::repeat_with(|| seed_token(&validator))
        .take(16)
        .find(|q| realm_epoch_window(&q.0) != realm_epoch_window(&busy.0))
        .expect("a realm in a different debounce window");
    validator.validate_token(&busy.0, &busy.1).expect("warm A");
    validator
        .validate_token(&quiet.0, &quiet.1)
        .expect("warm B");

    other_node
        .rotate_realm_signing_key(&quiet.0, 0)
        .expect("rotate B's key on the other node");
    TwoRealms {
        dir,
        validator,
        clock,
        busy,
        quiet,
    }
}

#[test]
fn a_busy_realm_does_not_starve_a_quiet_realms_key_epoch_reconciliation() {
    let TwoRealms {
        dir: _dir,
        validator,
        clock,
        busy,
        quiet,
    } = two_realms_and_a_rotation_elsewhere();

    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    validator
        .validate_token(&busy.0, &busy.1)
        .expect("A is unaffected by B's rotation");

    let after = validator.validate_token(&quiet.0, &quiet.1);
    assert!(
        matches!(after, Err(IdentityError::InvalidToken)),
        "past the debounce window a token signed by realm B's revoked key was still \
         accepted, because realm A's request had claimed the only reconciliation slot \
         (error: {:?})",
        after.as_ref().err()
    );
}

#[test]
fn a_replicated_key_epoch_row_invalidates_the_realms_keys_at_once() {
    use crate::cluster::ReplicatedWriteObserver as _;

    let TwoRealms {
        dir: _dir,
        validator,
        quiet,
        ..
    } = two_realms_and_a_rotation_elsewhere();
    let sys_realm = keys::system_realm_id();
    let row = keys::encode_realm_key_epoch(&quiet.0);
    let value = validator
        .storage
        .get(&sys_realm, &row)
        .expect("read the epoch row")
        .expect("the rotation wrote the epoch row");

    validator.on_replicated_put(&sys_realm, &row, &value);

    let after = validator.validate_token(&quiet.0, &quiet.1);
    assert!(
        matches!(after, Err(IdentityError::InvalidToken)),
        "inside the debounce window, after the replicated key-epoch row was observed, a \
         token signed by the revoked key was still accepted (error: {:?})",
        after.as_ref().err()
    );
}
