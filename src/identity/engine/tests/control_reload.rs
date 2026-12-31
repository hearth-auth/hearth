use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cluster::ReplicatedWriteObserver;
use crate::storage::{ScanEntry, StorageDurabilityHandle, StorageError};

const CONVERGE: Duration = Duration::from_secs(10);

struct FaultStorage {
    inner: Arc<dyn StorageEngine>,
    fail_scans: AtomicBool,
    fence_scans: std::sync::Mutex<Option<crate::storage::ClusterUnavailableCause>>,
    fail_increments: AtomicBool,
    not_leader_increments: AtomicBool,
    hold_increments: AtomicBool,
    panic_increments: AtomicUsize,
    increment_attempts: AtomicUsize,
    failed_scans: AtomicUsize,
    writes: AtomicUsize,
    on_increment: std::sync::Mutex<Option<IncrementHook>>,
}

type IncrementHook = Arc<dyn Fn(u64) + Send + Sync>;

impl FaultStorage {
    fn over(inner: Arc<dyn StorageEngine>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_scans: AtomicBool::new(false),
            fence_scans: std::sync::Mutex::new(None),
            fail_increments: AtomicBool::new(false),
            not_leader_increments: AtomicBool::new(false),
            hold_increments: AtomicBool::new(false),
            panic_increments: AtomicUsize::new(0),
            increment_attempts: AtomicUsize::new(0),
            failed_scans: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            on_increment: std::sync::Mutex::new(None),
        })
    }

    fn wrote(&self) {
        self.writes.fetch_add(1, Ordering::SeqCst);
    }
}

impl StorageEngine for FaultStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.wrote();
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.wrote();
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        if self.fail_scans.load(Ordering::SeqCst) {
            self.failed_scans.fetch_add(1, Ordering::SeqCst);
            return Err(StorageError::Io(std::io::Error::other(
                "injected scan failure",
            )));
        }
        let fence = *self
            .fence_scans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cause) = fence {
            self.failed_scans.fetch_add(1, Ordering::SeqCst);
            return Err(StorageError::ClusterUnavailable {
                cause,
                reason: "injected read fence".to_string(),
            });
        }
        self.inner.scan(realm_id, start, end)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.wrote();
        self.inner.put_batch(realm_id, entries)
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.wrote();
        self.inner.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        self.wrote();
        self.inner.put_if_absent(realm_id, key, value)
    }

    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        self.increment_attempts.fetch_add(1, Ordering::SeqCst);
        while self.hold_increments.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut owed = self.panic_increments.load(Ordering::SeqCst);
        let inject_panic = loop {
            if owed == 0 {
                break false;
            }
            match self.panic_increments.compare_exchange_weak(
                owed,
                owed - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break true,
                Err(actual) => owed = actual,
            }
        };
        assert!(!inject_panic, "injected panic in increment_u64");
        if self.not_leader_increments.load(Ordering::SeqCst) {
            return Err(crate::cluster::engine::cluster_to_storage_err(
                crate::cluster::ClusterError::NotLeader {
                    leader_addr: "unknown".to_string(),
                },
            ));
        }
        if self.fail_increments.load(Ordering::SeqCst) {
            return Err(StorageError::Io(std::io::Error::other(
                "injected increment failure (e.g. a leader change between two proposals)",
            )));
        }
        self.wrote();
        let next = self.inner.increment_u64(realm_id, key)?;
        let hook = self.on_increment.lock().expect("hook lock").clone();
        if let Some(hook) = hook {
            hook(next);
        }
        Ok(next)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.wrote();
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

fn open_storage(dir: &tempfile::TempDir) -> Arc<dyn StorageEngine> {
    Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>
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
            name: format!("reload-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "reload@example.com".to_string(),
                display_name: "Reload".to_string(),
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

fn suspend(engine: &EmbeddedIdentityEngine, realm: &RealmId) {
    engine
        .update_realm(
            realm,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Suspended),
                ..Default::default()
            },
        )
        .expect("suspend the realm");
}

fn binds_suspension(engine: &EmbeddedIdentityEngine, realm: &RealmId, token: &str) -> bool {
    let deadline = Instant::now() + CONVERGE;
    while Instant::now() < deadline {
        if matches!(
            engine.validate_token(realm, token),
            Err(IdentityError::RealmSuspended)
        ) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

fn stop_background_reloader(engine: &mut EmbeddedIdentityEngine) {
    engine.control.shutdown();
    for worker in std::mem::take(&mut engine.control_worker) {
        worker.join().expect("control reloader thread");
    }
}

#[test]
fn validation_on_a_moved_epoch_takes_no_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = Arc::new(engine_over(&storage, &clock));
    let (realm, token) = seed_token(&engine);
    engine.validate_token(&realm, &token).expect("warm");

    storage
        .increment_u64(&keys::system_realm_id(), &keys::encode_control_epoch())
        .expect("bump the persisted epoch");
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);

    let wakes_before = engine.control.wakes_for_test();
    let reload_guard = engine.control.lock_reload_for_test();
    let guard = engine.control.lock_writers_for_test();
    let (tx, rx) = mpsc::channel();
    let validator = {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        std::thread::spawn(move || {
            let outcome = engine.validate_token(&realm, &token).map(|_| ());
            let _ = tx.send(outcome);
        })
    };
    let outcome = rx.recv_timeout(Duration::from_secs(5));
    drop(guard);
    drop(reload_guard);
    validator.join().expect("validator thread");
    assert!(
        matches!(outcome, Ok(Ok(()))),
        "validate_token did not complete while the control writer/reloader lock was held: \
         {outcome:?}"
    );
    assert_eq!(
        engine.control.wakes_for_test() - wakes_before,
        1,
        "the validation must have taken the moved-epoch branch (signalled the reloader)"
    );
}

#[test]
fn a_failed_reload_does_not_consume_the_epoch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let validator_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let other_node = engine_over(&shared, &clock);
    let (realm, token) = seed_token(&other_node);
    let validator = engine_over(&validator_storage, &clock);
    validator.validate_token(&realm, &token).expect("warm");

    fault.fail_scans.store(true, Ordering::SeqCst);
    suspend(&other_node, &realm);
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    let _ = validator.validate_token(&realm, &token);
    let deadline = Instant::now() + CONVERGE;
    while fault.failed_scans.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        fault.failed_scans.load(Ordering::SeqCst) > 0,
        "the reload never ran into the injected scan failure, so this test proves nothing"
    );

    fault.fail_scans.store(false, Ordering::SeqCst);
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    assert!(
        binds_suspension(&validator, &realm, &token),
        "after one failed reload the validator never enforced a suspension asserted on another \
         node: the failed reload consumed the epoch"
    );
}

#[test]
fn a_reload_refused_by_the_read_gate_is_retried_without_backoff() {
    use crate::storage::ClusterUnavailableCause as Cause;
    for cause in [Cause::NotInContact, Cause::InstallingSnapshot] {
        reload_after_a_read_fence(cause);
    }
}

fn reload_after_a_read_fence(cause: crate::storage::ClusterUnavailableCause) {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let validator_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let other_node = engine_over(&shared, &clock);
    let (realm, token) = seed_token(&other_node);
    let validator = engine_over(&validator_storage, &clock);
    validator.validate_token(&realm, &token).expect("warm");

    *fault
        .fence_scans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cause);
    suspend(&other_node, &realm);
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    let _ = validator.validate_token(&realm, &token);
    let deadline = Instant::now() + CONVERGE;
    while fault.failed_scans.load(Ordering::SeqCst) < 6 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        fault.failed_scans.load(Ordering::SeqCst) >= 6,
        "the reloader stopped retrying while the read gate refused it ({cause:?})"
    );

    *fault
        .fence_scans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let reopened = Instant::now();
    assert!(
        binds_suspension(&validator, &realm, &token),
        "the suspension never bound after the read gate reopened"
    );
    let waited = reopened.elapsed();
    assert!(
        waited < Duration::from_millis(1_500),
        "the suspension bound {waited:?} after the read gate reopened: the reloader backed off \
         while the gate refused it ({cause:?})"
    );
}

#[test]
fn a_snapshot_install_rebuilds_the_control_caches_before_the_gate_reopens() {
    use crate::storage::ClusterUnavailableCause as Cause;

    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let validator_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let other_node = engine_over(&shared, &clock);
    let (realm, token) = seed_token(&other_node);
    let mut validator = engine_over(&validator_storage, &clock);
    stop_background_reloader(&mut validator);
    validator.validate_token(&realm, &token).expect("warm");

    *fault
        .fence_scans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Cause::InstallingSnapshot);
    suspend(&other_node, &realm);
    shared
        .put(
            &keys::system_realm_id(),
            &keys::encode_control_epoch(),
            &validator.control.applied_epoch().to_le_bytes(),
        )
        .expect("snapshot-installed epoch");
    validator
        .on_replicated_reset(shared.as_ref())
        .expect("rebuild from the local engine");

    *fault
        .fence_scans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    let first = validator.validate_token(&realm, &token);
    assert!(
        matches!(first, Err(IdentityError::RealmSuspended)),
        "the first check after the install accepted a token of a realm the snapshot suspended: \
         {:?}",
        first.map(|_| "accepted")
    );
}

#[test]
fn a_replicated_revocation_is_projected_without_any_storage_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fault = FaultStorage::over(open_storage(&dir));
    let storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let exp: i64 = 10_000;

    let before = fault.writes.load(Ordering::SeqCst);
    engine.on_replicated_put(
        &realm,
        &keys::encode_revoked_jti("replicated-jti"),
        &exp.to_le_bytes(),
    );
    let writes = fault.writes.load(Ordering::SeqCst) - before;

    assert_eq!(
        writes, 0,
        "projecting a replicated revocation wrote to storage {writes} time(s); on a cluster \
         leader that write is a Raft proposal made from inside the state machine's own apply"
    );
    assert!(
        engine
            .revoked_jti_cache
            .contains_key(format!("{}:replicated-jti", realm.as_uuid()).as_str()),
        "the replicated revocation must still reach the projection"
    );
}

#[test]
fn system_realm_controls_survive_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let sys = keys::system_realm_id();
    let exp: i64 = 10_000;
    {
        let storage = open_storage(&dir);
        let engine = engine_over(&storage, &clock);
        storage
            .put(
                &sys,
                &keys::encode_revoked_jti("sys-jti"),
                &exp.to_le_bytes(),
            )
            .expect("revocation row");
        engine.insert_revoked_jti_cache(&sys, "sys-jti", exp);
        engine
            .add_blocked_dpop_jkt(&sys, "sys-jkt")
            .expect("block a DPoP key in the system realm");
    }

    let storage = open_storage(&dir);
    let restarted = engine_over(&storage, &clock);
    assert!(
        restarted
            .revoked_jti_cache
            .contains_key(format!("{}:sys-jti", sys.as_uuid()).as_str()),
        "a JTI revoked in the system realm was dropped by the restart's reload"
    );
    assert!(
        restarted.blocked_dpop_jkt_cache.contains_key("sys-jkt"),
        "a DPoP key blocked in the system realm was dropped by the restart's reload"
    );
}

struct HeldReload {
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
}

fn hold_reloads(engine: &EmbeddedIdentityEngine) -> HeldReload {
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let entered_tx = std::sync::Mutex::new(entered_tx);
    let release_rx = std::sync::Mutex::new(release_rx);
    engine.control.set_scan_hook(Some(Arc::new(move || {
        let _ = entered_tx.lock().expect("hook lock").send(());
        let _ = release_rx
            .lock()
            .expect("hook lock")
            .recv_timeout(Duration::from_secs(30));
    })));
    HeldReload { entered, release }
}

fn start_background_reload(
    engine: &EmbeddedIdentityEngine,
    storage: &Arc<dyn StorageEngine>,
    clock: &FakeClock,
    realm: &RealmId,
    token: &str,
) {
    storage
        .increment_u64(&keys::system_realm_id(), &keys::encode_control_epoch())
        .expect("bump the persisted epoch");
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    let _ = engine.validate_token(realm, token);
}

#[test]
fn validations_complete_while_a_reload_is_held_mid_flight() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);
    let (realm, token) = seed_token(&engine);
    engine.validate_token(&realm, &token).expect("warm");

    let held = hold_reloads(&engine);
    start_background_reload(&engine, &storage, &clock, &realm, &token);
    held.entered
        .recv_timeout(CONVERGE)
        .expect("the background reload never started");

    let wakes_before = engine.control.wakes_for_test();
    let started = Instant::now();
    for _ in 0..200 {
        storage
            .increment_u64(&keys::system_realm_id(), &keys::encode_control_epoch())
            .expect("bump the persisted epoch");
        clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
        engine
            .validate_token(&realm, &token)
            .expect("a validation during an in-flight reload");
    }
    let elapsed = started.elapsed();
    let signalled = engine.control.wakes_for_test() - wakes_before;
    drop(held.release);
    assert!(
        elapsed < Duration::from_secs(2),
        "200 validations took {elapsed:?} while a reload was held mid-flight"
    );
    assert_eq!(
        signalled, 200,
        "every validation must have seen a moved epoch and signalled the reloader, or the loop \
         never exercised the branch that could wait on the reload"
    );
}

#[test]
fn writes_racing_a_reload_swap_are_not_lost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);
    let (realm, token) = seed_token(&engine);
    engine.validate_token(&realm, &token).expect("warm");
    let exp: i64 = 10_000;

    let deleted_key = keys::encode_revoked_jti("deleted-later");
    storage
        .put(&realm, &deleted_key, &exp.to_le_bytes())
        .expect("row");
    engine.on_replicated_put(&realm, &deleted_key, &exp.to_le_bytes());

    let held = hold_reloads(&engine);
    start_background_reload(&engine, &storage, &clock, &realm, &token);
    held.entered
        .recv_timeout(CONVERGE)
        .expect("the background reload never started");

    storage
        .put(
            &realm,
            &keys::encode_revoked_jti("revoked-mid-reload"),
            &exp.to_le_bytes(),
        )
        .expect("row");
    engine.insert_revoked_jti_cache(&realm, "revoked-mid-reload", exp);
    engine
        .add_blocked_dpop_jkt(&realm, "jkt-mid-reload")
        .expect("block");
    storage.delete(&realm, &deleted_key).expect("delete row");
    engine.on_replicated_delete(&realm, &deleted_key);

    let reloaded_from = engine.control.applied_epoch();
    drop(held.release);
    let deadline = Instant::now() + CONVERGE;
    while engine.control.applied_epoch() == reloaded_from && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    engine.control.set_scan_hook(None);

    let key = |jti: &str| format!("{}:{jti}", realm.as_uuid());
    assert!(
        engine
            .revoked_jti_cache
            .contains_key(key("revoked-mid-reload").as_str()),
        "a revocation applied during the reload was overwritten by its swap"
    );
    assert!(
        engine.blocked_dpop_jkt_cache.contains_key("jkt-mid-reload"),
        "a DPoP block applied during the reload was overwritten by its swap"
    );
    assert!(
        !engine
            .revoked_jti_cache
            .contains_key(key("deleted-later").as_str()),
        "a replicated delete applied during the reload was undone by its swap"
    );
}

#[test]
fn a_control_after_a_snapshot_lowered_the_epoch_still_binds() {
    use crate::cluster::ReplicatedWriteObserver as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let node = engine_over(&storage, &clock);
    let (realm, token) = seed_token(&node);
    node.validate_token(&realm, &token).expect("warm");

    let sys = keys::system_realm_id();
    let epoch_key = keys::encode_control_epoch();
    for _ in 0..10 {
        storage.increment_u64(&sys, &epoch_key).expect("bump");
    }
    node.control.reload().expect("reload at the high epoch");
    let high = node.control.applied_epoch();

    storage
        .put(&sys, &epoch_key, &(high - 5).to_le_bytes())
        .expect("snapshot-installed epoch");
    node.on_replicated_reset(storage.as_ref())
        .expect("rebuild after the reset");

    let other_node = engine_over(&storage, &clock);
    suspend(&other_node, &realm);
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    assert!(
        binds_suspension(&node, &realm, &token),
        "a suspension asserted after a snapshot lowered the control epoch never bound here"
    );
}

#[test]
fn only_a_signal_that_raises_the_target_wakes_the_reloader() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);
    let plane = &engine.control;
    let target = plane.applied_epoch() + 5;

    let before = plane.wakes_for_test();
    plane.signal(target);
    plane.signal(target);
    plane.signal(target - 1);
    assert_eq!(
        plane.wakes_for_test() - before,
        1,
        "repeating or lowering a signalled epoch must not wake the reloader again"
    );
    plane.signal(target + 1);
    assert_eq!(
        plane.wakes_for_test() - before,
        2,
        "a higher epoch wakes it"
    );
}

#[test]
fn a_node_does_not_reload_for_its_own_control() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fault = FaultStorage::over(open_storage(&dir));
    let storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);

    let reloads = Arc::new(AtomicUsize::new(0));
    {
        let reloads = Arc::clone(&reloads);
        engine.control.set_scan_hook(Some(Arc::new(move || {
            reloads.fetch_add(1, Ordering::SeqCst);
        })));
    }
    {
        let plane = Arc::downgrade(&engine.control);
        *fault.on_increment.lock().expect("hook lock") = Some(Arc::new(move |epoch| {
            if let Some(plane) = plane.upgrade() {
                plane.signal(epoch);
            }
            std::thread::sleep(Duration::from_millis(50));
        }));
    }

    engine.bump_control_epoch();
    let bumped = engine.control.applied_epoch();
    std::thread::sleep(Duration::from_millis(400));

    assert_eq!(
        reloads.load(Ordering::SeqCst),
        0,
        "the node reloaded its control caches for a control it applied itself"
    );
    assert_eq!(engine.control.applied_epoch(), bumped);
}

#[test]
fn parked_local_epochs_stay_bounded_without_a_reloader() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let plane = control::ControlPlane::new(storage, control::ControlCaches::new(65_536));
    for epoch in (2..20_000_u64).step_by(2) {
        plane.apply(None, Some(epoch));
    }
    assert!(
        plane.parked_local_epochs_for_test() <= control::MAX_PARKED_LOCAL_EPOCHS,
        "parked local epochs grew to {}",
        plane.parked_local_epochs_for_test()
    );
}

#[test]
fn deleting_a_user_on_another_node_ends_its_sessions_here() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let node = engine_over(&storage, &clock);
    let other_node = engine_over(&storage, &clock);
    let (realm, token) = seed_token(&node);
    let claims = node.validate_token(&realm, &token).expect("warm the cache");
    let user = UserId::new(
        uuid::Uuid::parse_str(claims.sub.strip_prefix("user_").unwrap_or(&claims.sub))
            .expect("user id in sub"),
    );

    other_node
        .delete_user(&realm, &user)
        .expect("delete the user");
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);

    let deadline = Instant::now() + CONVERGE;
    let mut still_valid = true;
    while Instant::now() < deadline {
        if node.validate_token(&realm, &token).is_err() {
            still_valid = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !still_valid,
        "a node that had the session cached kept accepting a deleted user's token"
    );
}

#[test]
fn a_failed_epoch_reread_after_a_reset_requeues_the_reset() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let mut node = engine_over(&storage, &clock);
    stop_background_reloader(&mut node);
    let sys = keys::system_realm_id();
    let epoch_key = keys::encode_control_epoch();
    storage.increment_u64(&sys, &epoch_key).expect("bump");

    let corrupting = Arc::clone(&storage);
    let (sys_h, key_h) = (sys.clone(), epoch_key.clone());
    node.control.set_scan_hook(Some(Arc::new(move || {
        corrupting.put(&sys_h, &key_h, b"bad").expect("corrupt");
    })));
    assert!(!node.control.reset_reload_queued_for_test());
    let _ = node.control.reload_after_reset(storage.as_ref());
    node.control.set_scan_hook(None);
    assert!(
        node.control.reset_reload_queued_for_test(),
        "a failed epoch re-read after a reset must queue another reset reload"
    );
}

#[test]
fn a_failed_epoch_bump_is_retried_until_other_nodes_bind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let faulty_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let validator = engine_over(&shared, &clock);
    let (realm, token) = seed_token(&validator);
    let asserting_node = engine_over(&faulty_storage, &clock);
    validator.validate_token(&realm, &token).expect("warm");

    fault.fail_increments.store(true, Ordering::SeqCst);
    suspend(&asserting_node, &realm);
    assert_eq!(
        asserting_node.control.owed_bumps(),
        2,
        "the failed bumps, for the realm and for its sessions, must be recorded as owed"
    );

    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    validator
        .validate_token(&realm, &token)
        .expect("precondition: without the bump the other node has not reloaded");

    fault.fail_increments.store(false, Ordering::SeqCst);
    let deadline = Instant::now() + CONVERGE;
    let mut bound = false;
    while Instant::now() < deadline {
        clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
        if matches!(
            validator.validate_token(&realm, &token),
            Err(IdentityError::RealmSuspended)
        ) {
            bound = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        bound,
        "a suspension whose epoch bump failed never bound on another node after the fault \
         cleared: the owed bump was not retried"
    );
    while asserting_node.control.owed_bumps() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        asserting_node.control.owed_bumps(),
        0,
        "a successful retry pays the owed bump"
    );
}

#[test]
fn a_bump_refused_as_not_leader_is_retried_until_it_is_made() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let faulty_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let cut_off = engine_over(&faulty_storage, &clock);
    let (realm, token) = seed_token(&cut_off);
    let other = engine_over(&shared, &clock);
    other.validate_token(&realm, &token).expect("warm");

    fault.not_leader_increments.store(true, Ordering::SeqCst);
    suspend(&cut_off, &realm);
    let refused = fault.increment_attempts.load(Ordering::SeqCst);
    let deadline = Instant::now() + CONVERGE;
    while fault.increment_attempts.load(Ordering::SeqCst) < refused + 2 {
        assert!(Instant::now() < deadline, "the refused bump is not retried");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(
        cut_off.control.owed_bumps(),
        0,
        "a node that cannot reach a healthy leader still owes its bump: no election follows"
    );

    fault.not_leader_increments.store(false, Ordering::SeqCst);
    while cut_off.control.owed_bumps() != 0 {
        assert!(Instant::now() < deadline, "the owed bump is never paid");
        std::thread::sleep(Duration::from_millis(10));
    }
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    other.sync_control_epoch();
    assert!(binds_suspension(&other, &realm, &token));
}

#[test]
fn a_row_whose_bump_never_comes_binds_on_every_node() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let faulty_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let dying = engine_over(&faulty_storage, &clock);
    let other = engine_over(&shared, &clock);

    let (realm, token) = seed_token(&dying);
    let deadline = Instant::now() + CONVERGE;
    other.validate_token(&realm, &token).expect("known");
    while other.control.applied_epoch() < dying.control.applied_epoch() {
        assert!(Instant::now() < deadline, "the first reload never ends");
        std::thread::sleep(Duration::from_millis(10));
    }
    let claims = other.validate_token(&realm, &token).expect("warm");
    let session = SessionId::new(claims.sid.parse().expect("a session id"));
    fault.fail_increments.store(true, Ordering::SeqCst);
    dying.revoke_session(&realm, &session).expect("revoked");
    other.validate_token(&realm, &token).expect("not known yet");
    other.on_replicated_delete(&realm, &keys::encode_live_session(&session));
    let deadline = Instant::now() + CONVERGE;
    while other.validate_token(&realm, &token).is_ok() {
        assert!(Instant::now() < deadline, "the ended session lives on");
        std::thread::sleep(Duration::from_millis(10));
    }

    let (realm, token) = seed_token(&dying);
    other.validate_token(&realm, &token).expect("warm");
    suspend(&dying, &realm);
    let row = keys::encode_realm_id(&realm);
    other.on_replicated_put(&keys::system_realm_id(), &row, b"");
    assert!(binds_suspension(&other, &realm, &token));

    let (realm, _token) = seed_token(&dying);
    dying.block_dpop_jkt(&realm, "a-key").expect("block");
    let row = keys::encode_blocked_dpop_jkt("a-key");
    let is_blocked = || other.blocked_dpop_jkt_cache.contains_key("a-key");
    assert!(!is_blocked(), "not known yet");
    other.on_replicated_put(&realm, &row, b"");
    let deadline = Instant::now() + CONVERGE;
    while !is_blocked() {
        assert!(Instant::now() < deadline, "the blocked key stays allowed");
        std::thread::sleep(Duration::from_millis(10));
    }
    dying.unblock_dpop_jkt(&realm, "a-key").expect("unblock");
    other.on_replicated_delete(&realm, &row);
    while is_blocked() {
        assert!(Instant::now() < deadline, "the key stays blocked");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_retired_key_that_another_node_restores_is_known_here() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (node, other) = (engine_over(&shared, &clock), engine_over(&shared, &clock));
    let (realm, _token) = seed_token(&node);
    assert_eq!(
        other
            .get_or_load_realm_retiring_keys(&realm)
            .expect("keys")
            .len(),
        0
    );
    node.rotate_realm_signing_key(&realm, 3_600)
        .expect("rotate");
    let rows = keys::realm_retiring_key_scan_prefix(&realm);
    let system = keys::system_realm_id();
    let stored = shared.scan_keys(&system, &rows, &keys::prefix_end(&rows));
    for row in stored.expect("scan") {
        other.on_replicated_put(&system, &row, b"");
    }
    assert_eq!(
        other
            .get_or_load_realm_retiring_keys(&realm)
            .expect("keys")
            .len(),
        1
    );
}

#[test]
fn a_suspension_is_announced_again_after_its_last_session_has_ended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let node = engine_over(&storage, &clock);
    let (realm, _token) = seed_token(&node);

    let live_at_the_last_bump = Arc::new(AtomicUsize::new(usize::MAX));
    let (seen, store, of) = (live_at_the_last_bump.clone(), shared.clone(), realm.clone());
    *fault.on_increment.lock().expect("hook lock") = Some(Arc::new(move |_| {
        let prefix = keys::live_session_scan_prefix();
        let live = store.scan(&of, &prefix, &keys::prefix_end(&prefix));
        seen.store(live.expect("scan").len(), Ordering::SeqCst);
    }));
    suspend(&node, &realm);
    assert_eq!(live_at_the_last_bump.load(Ordering::SeqCst), 0);
}

#[test]
fn a_page_of_users_is_complete_when_two_nodes_served_the_pages() {
    second_page_from_another_node(false);
}

#[test]
fn a_page_of_users_is_complete_after_a_snapshot_brought_the_users() {
    second_page_from_another_node(true);
}

fn second_page_from_another_node(by_snapshot: bool) {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let (node, other) = (engine_over(&shared, &clock), engine_over(&shared, &clock));
    let (realm, _token) = seed_token(&node);
    let create = |n: usize| {
        let user = CreateUserRequest {
            email: format!("page-{n}@example.com"),
            display_name: "Page".to_string(),
            ..Default::default()
        };
        node.create_user(&realm, &user).expect("create user");
        if !by_snapshot {
            let row = keys::encode_user_email(&user.email);
            other.on_replicated_put(&realm, &row, b"");
        }
    };
    let page = |engine: &EmbeddedIdentityEngine, position| -> Vec<UserId> {
        let page = engine.list_users_at_position(&realm, position, 5);
        page.expect("page")
            .items
            .iter()
            .map(|u| u.id().clone())
            .collect()
    };
    (0..8).for_each(create);
    page(&other, 0);
    (8..40).for_each(create);
    if by_snapshot {
        let installed = other.on_replicated_reset(shared.as_ref());
        installed.expect("the caches follow the snapshot");
    }

    let everybody = node
        .list_users_at_position(&realm, 0, 100)
        .expect("all")
        .items;
    let expected: Vec<UserId> = everybody.iter().map(|u| u.id().clone()).collect();
    let served = [page(&node, 0), page(&other, 5)].concat();
    assert_eq!(served, expected[..10], "a user is missing or listed twice");
}

#[test]
fn becoming_leader_bumps_the_epoch_once_and_every_node_reloads() {
    use crate::cluster::ReplicatedWriteObserver as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let faulty_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let old_leader = engine_over(&faulty_storage, &clock);
    let (realm, token) = seed_token(&old_leader);
    let bystander = engine_over(&shared, &clock);
    let new_leader = engine_over(&shared, &clock);
    for node in [&bystander, &new_leader] {
        node.validate_token(&realm, &token).expect("warm");
    }
    fault.fail_increments.store(true, Ordering::SeqCst);
    suspend(&old_leader, &realm);
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    for node in [&bystander, &new_leader] {
        node.validate_token(&realm, &token)
            .expect("precondition: the failed bump left the other nodes unaware");
    }

    let sys = keys::system_realm_id();
    let epoch_key = keys::encode_control_epoch();
    let read_epoch = || {
        crate::storage::decode_u64_counter(shared.get(&sys, &epoch_key).expect("get").as_deref())
            .expect("epoch")
    };
    let before = read_epoch();
    new_leader.on_leadership_acquired();

    for (name, node) in [("bystander", &bystander), ("new leader", &new_leader)] {
        let deadline = Instant::now() + CONVERGE;
        let mut bound = false;
        while Instant::now() < deadline {
            clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
            if matches!(
                node.validate_token(&realm, &token),
                Err(IdentityError::RealmSuspended)
            ) {
                bound = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            bound,
            "the {name} never bound a control committed under the previous leader: \
             becoming leader must bump the control epoch"
        );
    }
    assert_eq!(
        read_epoch(),
        before + 1,
        "one leadership acquisition is one epoch bump"
    );
}

#[test]
fn a_panicking_election_bump_is_retried_not_lost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let faulty_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let node = engine_over(&faulty_storage, &clock);

    let sys = keys::system_realm_id();
    let epoch_key = keys::encode_control_epoch();
    let read_epoch = || {
        crate::storage::decode_u64_counter(shared.get(&sys, &epoch_key).expect("get").as_deref())
            .unwrap_or(0)
    };
    let before = read_epoch();
    fault.panic_increments.store(1, Ordering::SeqCst);
    node.on_leadership_acquired();

    let deadline = Instant::now() + CONVERGE;
    while read_epoch() == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        fault.increment_attempts.load(Ordering::SeqCst) >= 2,
        "the panicking attempt must be followed by a retry"
    );
    assert_eq!(
        read_epoch(),
        before + 1,
        "an election bump whose first attempt panicked must still be made, exactly once"
    );
}

#[test]
fn a_blocked_bump_retry_does_not_hold_up_reloads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let fault = FaultStorage::over(Arc::clone(&shared));
    let faulty_storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let other = engine_over(&shared, &clock);
    let (realm, token) = seed_token(&other);
    let node = engine_over(&faulty_storage, &clock);
    struct Release(Arc<FaultStorage>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.hold_increments.store(false, Ordering::SeqCst);
        }
    }
    let _release = Release(Arc::clone(&fault));
    node.validate_token(&realm, &token).expect("warm");

    let (own_realm, _) = seed_token(&node);
    fault.fail_increments.store(true, Ordering::SeqCst);
    suspend(&node, &own_realm);
    fault.fail_increments.store(false, Ordering::SeqCst);
    let attempts = fault.increment_attempts.load(Ordering::SeqCst);
    fault.hold_increments.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + CONVERGE;
    while fault.increment_attempts.load(Ordering::SeqCst) == attempts {
        assert!(Instant::now() < deadline, "the owed bump was never retried");
        std::thread::sleep(Duration::from_millis(5));
    }

    suspend(&other, &realm);
    clock.advance(EPOCH_SYNC_INTERVAL_MICROS + 1);
    assert!(
        binds_suspension(&node, &realm, &token),
        "a bump retry blocked in storage stopped this node reloading for a control \
         asserted elsewhere"
    );
}

#[test]
fn the_owed_gauge_sums_every_engine_and_forgets_a_dropped_one() {
    let owed_gauge = || crate::metrics::metrics().control_epoch_bumps_owed.get();
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = open_storage(&dir);
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let fault_a = FaultStorage::over(Arc::clone(&shared));
    let fault_b = FaultStorage::over(Arc::clone(&shared));
    let a = engine_over(&(Arc::clone(&fault_a) as Arc<dyn StorageEngine>), &clock);
    let b = engine_over(&(Arc::clone(&fault_b) as Arc<dyn StorageEngine>), &clock);
    let (realm_a, _) = seed_token(&a);
    let (realm_b, _) = seed_token(&b);
    fault_a.fail_increments.store(true, Ordering::SeqCst);
    fault_b.fail_increments.store(true, Ordering::SeqCst);
    suspend(&a, &realm_a);
    suspend(&b, &realm_b);
    let owed = a.control.owed_bumps() + b.control.owed_bumps();
    assert!(owed >= 2, "precondition: both engines owe");
    assert_eq!(
        owed_gauge(),
        crate::metrics::gauge_value(owed),
        "the gauge is the sum over engines"
    );
    let b_owed = b.control.owed_bumps();
    drop(b);
    assert_eq!(
        owed_gauge(),
        crate::metrics::gauge_value(owed - b_owed),
        "a dropped engine's owed bumps leave the gauge"
    );
}

#[test]
fn retiring_keys_come_back_after_a_failed_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fault = FaultStorage::over(open_storage(&dir));
    let storage = Arc::clone(&fault) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&storage, &clock);
    let (realm, token) = seed_token(&engine);
    engine
        .ensure_realm_id_token_rsa_key(&realm)
        .expect("RS256 key");
    engine
        .rotate_realm_signing_key(&realm, 3600)
        .expect("rotate with a grace period");
    engine.realm_retiring_keys.remove(&realm);
    engine.realm_id_token_rsa_retiring_keys.remove(&realm);

    fault.fail_scans.store(true, Ordering::SeqCst);
    let refused = engine.validate_token(&realm, &token);
    assert!(
        matches!(refused, Err(IdentityError::Storage(_))),
        "an unread key list is not the same as a wrong token: {refused:?}"
    );
    assert!(matches!(
        engine.get_or_load_realm_id_token_rsa_retiring_keys(&realm),
        Err(IdentityError::Storage(_))
    ));

    fault.fail_scans.store(false, Ordering::SeqCst);
    engine
        .validate_token(&realm, &token)
        .expect("the old key counts again once the storage answers");
    assert_eq!(
        engine
            .get_or_load_realm_id_token_rsa_retiring_keys(&realm)
            .expect("RS256 list")
            .len(),
        1
    );
}
