use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::core::PageRequest;
use crate::storage::{Precondition, ScanEntry, StorageDurabilityHandle, StorageError};

#[derive(Default)]
struct Arms {
    get: Option<Vec<u8>>,
    before_write: Option<Vec<u8>>,
    after_write: Option<Vec<u8>>,
    durable: bool,
}

fn take_if_written(arm: &mut Option<Vec<u8>>, entries: &[(Vec<u8>, Vec<u8>)]) -> bool {
    arm.take_if(|key| entries.iter().any(|(k, _)| k == key))
        .is_some()
}

struct ParkingStorage {
    inner: Arc<dyn StorageEngine>,
    arms: Mutex<Arms>,
    parked: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
    refuses_conditional: AtomicBool,
}

impl ParkingStorage {
    fn park(&self) {
        if let Some(parked) = self.parked.lock().expect("parked").take() {
            let _ = parked.send(());
        }
        if let Some(release) = self.release.lock().expect("release").take() {
            let _ = release.recv_timeout(Duration::from_secs(30));
        }
    }

    fn parking_around<T>(
        &self,
        entries: &[(Vec<u8>, Vec<u8>)],
        write: impl FnOnce() -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let before = take_if_written(&mut self.arms.lock().expect("arms").before_write, entries);
        if before {
            self.park();
        }
        let result = write();
        let after = take_if_written(&mut self.arms.lock().expect("arms").after_write, entries);
        if after {
            self.park();
        }
        result
    }

    fn arm(&self, arms: Arms) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (parked_tx, parked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *self.parked.lock().expect("parked") = Some(parked_tx);
        *self.release.lock().expect("release") = Some(release_rx);
        *self.arms.lock().expect("arms") = arms;
        (parked_rx, release_tx)
    }
}

impl StorageEngine for ParkingStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let value = self.inner.get(realm_id, key);
        let hit = {
            let mut arms = self.arms.lock().expect("arms");
            if arms.get.as_deref() == Some(key) {
                arms.get = None;
                true
            } else {
                false
            }
        };
        if hit {
            self.park();
        }
        value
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
        self.parking_around(entries, || self.inner.put_batch(realm_id, entries))
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.inner.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        let result = self.inner.await_batch_durable(handle);
        let hit = {
            let mut arms = self.arms.lock().expect("arms");
            std::mem::take(&mut arms.durable)
        };
        if hit {
            self.park();
        }
        result
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        self.inner.put_if_absent(realm_id, key, value)
    }

    fn enqueue_batch_if_absent(
        &self,
        realm_id: &RealmId,
        guard_key: &[u8],
        guard_value: &[u8],
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.parking_around(entries, || {
            self.inner
                .enqueue_batch_if_absent(realm_id, guard_key, guard_value, entries)
        })
    }

    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        if self.refuses_conditional.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.parking_around(puts, || {
            self.inner
                .enqueue_write_batch_if(realm_id, conditions, puts, deletes)
        })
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

struct Fixture {
    _dir: tempfile::TempDir,
    storage: Arc<ParkingStorage>,
    clock: Arc<FakeClock>,
    engine: Arc<EmbeddedIdentityEngine>,
    realm: RealmId,
    user: UserId,
}

fn engine_over(
    storage: &Arc<ParkingStorage>,
    clock: &Arc<FakeClock>,
) -> Arc<EmbeddedIdentityEngine> {
    let storage = Arc::clone(storage) as Arc<dyn StorageEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    Arc::new(
        EmbeddedIdentityEngine::new(
            storage,
            Arc::clone(clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine")
        .with_hibp_transport(Arc::new(NeverPwnedStub)),
    )
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let parking = Arc::new(ParkingStorage {
        inner,
        arms: Mutex::new(Arms::default()),
        parked: Mutex::new(None),
        release: Mutex::new(None),
        refuses_conditional: AtomicBool::new(false),
    });
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = engine_over(&parking, &clock);
    let realm = create_test_realm(&engine);
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "race@example.com".to_string(),
                display_name: "Race".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("user")
        .id()
        .clone();
    Fixture {
        _dir: dir,
        storage: parking,
        clock,
        engine,
        realm,
        user,
    }
}

fn revoke_in_background(
    f: &Fixture,
    session: &SessionId,
    grace: Duration,
) -> std::thread::JoinHandle<Result<(), IdentityError>> {
    let (done_tx, done_rx) = mpsc::channel();
    let handle = {
        let engine = Arc::clone(&f.engine);
        let realm = f.realm.clone();
        let session = session.clone();
        std::thread::spawn(move || {
            let result = engine.revoke_session(&realm, &session);
            let _ = done_tx.send(());
            result
        })
    };
    let _ = done_rx.recv_timeout(grace);
    handle
}

fn assert_revoked_everywhere(f: &Fixture, session: &SessionId, what: &str) {
    let now = f.engine.clock.now();
    let stored = f
        .engine
        .load_session_raw(&f.realm, session)
        .expect("load")
        .expect("the row exists");
    assert!(
        !stored.is_valid(now),
        "{what}: the stored session row is live again after revoke_session returned Ok"
    );
    let served = f
        .engine
        .get_session(&f.realm, session)
        .expect("get_session");
    assert!(
        served.is_none(),
        "{what}: storage says revoked but the node still serves the session from its cache"
    );
}

#[test]
fn a_revocation_racing_a_refresh_read_modify_write_is_not_undone() {
    let f = fixture();
    let session = f
        .engine
        .create_session(&f.realm, &f.user, &SessionContext::default())
        .expect("session");

    let (parked, release) = f.storage.arm(Arms {
        get: Some(keys::encode_session_id(session.id())),
        ..Arms::default()
    });
    let refresher = {
        let engine = Arc::clone(&f.engine);
        let realm = f.realm.clone();
        let id = session.id().clone();
        std::thread::spawn(move || engine.refresh_session(&realm, &id).map(|_| ()))
    };
    parked
        .recv_timeout(Duration::from_secs(10))
        .expect("the refresh never read the session row");

    let revoker = revoke_in_background(&f, session.id(), Duration::from_millis(500));
    release.send(()).expect("release the refresh");
    let _ = refresher.join().expect("refresher");
    revoker.join().expect("revoker").expect("revoke_session");

    assert_revoked_everywhere(&f, session.id(), "refresh read → revoke → refresh write");
}

#[test]
fn a_revocation_between_a_refresh_write_and_its_cache_insert_is_not_undone() {
    let f = fixture();
    let session = f
        .engine
        .create_session(&f.realm, &f.user, &SessionContext::default())
        .expect("session");

    let (parked, release) = f.storage.arm(Arms {
        after_write: Some(keys::encode_session_id(session.id())),
        ..Arms::default()
    });
    let refresher = {
        let engine = Arc::clone(&f.engine);
        let realm = f.realm.clone();
        let id = session.id().clone();
        std::thread::spawn(move || engine.refresh_session(&realm, &id).map(|_| ()))
    };
    parked
        .recv_timeout(Duration::from_secs(10))
        .expect("the refresh never wrote the session row");

    let revoker = revoke_in_background(&f, session.id(), Duration::from_millis(500));
    release.send(()).expect("release the refresh");
    let _ = refresher.join().expect("refresher");
    revoker.join().expect("revoker").expect("revoke_session");

    assert_revoked_everywhere(&f, session.id(), "refresh write → revoke → cache insert");
}

#[test]
fn a_revocation_between_a_session_create_and_its_cache_insert_is_not_undone() {
    let f = fixture();

    let (parked, release) = f.storage.arm(Arms {
        durable: true,
        ..Arms::default()
    });
    let creator = {
        let engine = Arc::clone(&f.engine);
        let realm = f.realm.clone();
        let user = f.user.clone();
        std::thread::spawn(move || engine.create_session(&realm, &user, &SessionContext::default()))
    };
    parked
        .recv_timeout(Duration::from_secs(10))
        .expect("the session was never written");

    let written = f
        .engine
        .list_sessions_by_user(&f.realm, &f.user, &PageRequest::new(0, 10))
        .expect("list sessions");
    let id = written
        .items
        .first()
        .expect("the parked creation has written its row")
        .id()
        .clone();
    let revoker = revoke_in_background(&f, &id, Duration::from_millis(500));
    release.send(()).expect("release the creation");
    let created = creator.join().expect("creator").expect("create_session");
    assert_eq!(created.id(), &id);
    revoker.join().expect("revoker").expect("revoke_session");

    assert_revoked_everywhere(&f, &id, "create write → revoke → cache insert");
}

fn session_with_tokens(f: &Fixture) -> (SessionId, TokenPair) {
    let session = f
        .engine
        .create_session(&f.realm, &f.user, &SessionContext::default())
        .expect("session");
    let pair = f
        .engine
        .issue_tokens(&f.realm, &f.user, session.id())
        .expect("tokens");
    f.clock.advance(1_000_000);
    (session.id().clone(), pair)
}

fn rotate_while(
    f: &Fixture,
    session: &SessionId,
    pair: &TokenPair,
    act: impl FnOnce(),
) -> Result<TokenPair, IdentityError> {
    let (parked, release) = f.storage.arm(Arms {
        before_write: Some(keys::encode_session_id(session)),
        ..Arms::default()
    });
    let refresher = {
        let engine = Arc::clone(&f.engine);
        let realm = f.realm.clone();
        let token = pair.refresh_token().to_string();
        std::thread::spawn(move || engine.refresh_tokens(&realm, &token, None, None))
    };
    parked
        .recv_timeout(Duration::from_secs(10))
        .expect("the refresh never reached its write");
    act();
    release.send(()).expect("release the refresh");
    refresher.join().expect("refresher")
}

fn rotate_while_ended_by(
    f: &Fixture,
    session: &SessionId,
    pair: &TokenPair,
    end: impl FnOnce(&EmbeddedIdentityEngine) + Send + 'static,
) -> Result<TokenPair, IdentityError> {
    let mut ender = None;
    let refreshed = rotate_while(f, session, pair, || {
        let engine = Arc::clone(&f.engine);
        ender = Some(std::thread::spawn(move || end(&engine)));
        let give_up = std::time::Instant::now() + Duration::from_secs(10);
        while f
            .engine
            .load_session_raw(&f.realm, session)
            .expect("load")
            .is_some_and(|stored| stored.is_valid(f.engine.clock.now()))
        {
            assert!(
                std::time::Instant::now() < give_up,
                "the session row never ended"
            );
            std::thread::yield_now();
        }
    });
    ender.expect("started").join().expect("ender");
    refreshed
}

fn set_realm_status(engine: &EmbeddedIdentityEngine, realm: &RealmId, status: RealmStatus) {
    engine
        .update_realm(
            realm,
            &UpdateRealmRequest {
                status: Some(status),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("realm status change");
}

fn assert_refresh_found_no_session(result: &Result<TokenPair, IdentityError>, what: &str) {
    assert!(
        matches!(result, Err(IdentityError::InvalidGrant { .. })),
        "{what}: the refresh that was under way still answered {:?}",
        result.as_ref().map(|_| "a token pair")
    );
}

#[test]
fn a_revocation_on_another_node_during_a_refresh_is_not_undone() {
    let f = fixture();
    let (session, pair) = session_with_tokens(&f);
    let other_node = engine_over(&f.storage, &f.clock);

    let refreshed = rotate_while(&f, &session, &pair, || {
        other_node
            .revoke_session(&f.realm, &session)
            .expect("revoke_session");
    });

    assert_refresh_found_no_session(&refreshed, "revoke on another node");
    assert_revoked_everywhere(
        &f,
        &session,
        "refresh read → revoke elsewhere → refresh write",
    );
}

#[test]
fn a_revocation_on_another_node_during_a_session_slide_is_not_undone() {
    let f = fixture();
    let (session, _pair) = session_with_tokens(&f);
    let other_node = engine_over(&f.storage, &f.clock);

    let (parked, release) = f.storage.arm(Arms {
        before_write: Some(keys::encode_session_id(&session)),
        ..Arms::default()
    });
    let refresher = {
        let engine = Arc::clone(&f.engine);
        let realm = f.realm.clone();
        let id = session.clone();
        std::thread::spawn(move || engine.refresh_session(&realm, &id).map(|_| ()))
    };
    parked
        .recv_timeout(Duration::from_secs(10))
        .expect("the slide never reached its write");
    other_node
        .revoke_session(&f.realm, &session)
        .expect("revoke_session");
    release.send(()).expect("release the slide");

    assert!(matches!(
        refresher.join().expect("refresher"),
        Err(IdentityError::SessionNotFound)
    ));
    assert_revoked_everywhere(&f, &session, "slide read → revoke elsewhere → slide write");
}

#[test]
fn suspending_the_realm_during_a_refresh_ends_the_session() {
    let f = fixture();
    let (session, pair) = session_with_tokens(&f);
    let other_node = engine_over(&f.storage, &f.clock);
    let refreshed = rotate_while(&f, &session, &pair, || {
        set_realm_status(&other_node, &f.realm, RealmStatus::Suspended);
    });
    set_realm_status(&f.engine, &f.realm, RealmStatus::Active);

    assert_refresh_found_no_session(&refreshed, "suspend");
    assert_revoked_everywhere(&f, &session, "refresh read → suspend → refresh write");
}

#[test]
fn deleting_the_user_during_a_refresh_ends_the_session() {
    let f = fixture();
    let (session, pair) = session_with_tokens(&f);

    let (realm, user) = (f.realm.clone(), f.user.clone());
    let refreshed = rotate_while_ended_by(&f, &session, &pair, move |engine| {
        engine.delete_user(&realm, &user).expect("delete user");
    });

    assert_refresh_found_no_session(&refreshed, "delete user");
    assert!(
        f.engine
            .load_session_raw(&f.realm, &session)
            .expect("load")
            .is_none(),
        "the refresh wrote the deleted user's session back"
    );
    assert!(f
        .engine
        .get_session(&f.realm, &session)
        .expect("get_session")
        .is_none());
}

#[test]
fn a_session_slide_on_another_node_does_not_make_a_refresh_look_like_a_replay() {
    let f = fixture();
    let (session, pair) = session_with_tokens(&f);
    let other_node = engine_over(&f.storage, &f.clock);

    let rotated = rotate_while(&f, &session, &pair, || {
        f.clock.advance(1_000_000);
        other_node
            .refresh_session(&f.realm, &session)
            .expect("slide");
    })
    .expect("the refresh reads the session again and succeeds");

    f.engine
        .refresh_tokens(&f.realm, rotated.refresh_token(), None, None)
        .expect("the rotated token is the family's current one");
}

#[test]
fn one_token_presented_on_two_nodes_at_once_is_redeemed_once() {
    let f = fixture();
    let (session, pair) = session_with_tokens(&f);
    let other_node = engine_over(&f.storage, &f.clock);

    let second = rotate_while(&f, &session, &pair, || {
        other_node
            .refresh_tokens(&f.realm, pair.refresh_token(), None, None)
            .expect("the first node to write wins");
    });

    assert!(
        matches!(second, Err(IdentityError::TokenRevoked)),
        "the token was redeemed twice: {:?}",
        second.map(|_| "a token pair")
    );
}

#[test]
fn extending_a_session_ends_when_the_node_keeps_reading_an_old_row() {
    let f = fixture();
    let (session, _pair) = session_with_tokens(&f);
    f.storage.refuses_conditional.store(true, Ordering::SeqCst);

    let extended = f.engine.refresh_session(&f.realm, &session);

    assert!(matches!(extended, Err(IdentityError::Storage(_))));
}
