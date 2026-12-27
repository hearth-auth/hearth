use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

use super::search_index_merge::{assert_index_matches_records, merge_all, outbox_users, rename};
use crate::identity::search_index as si;
use crate::storage::{Precondition, StorageError};

const MOST_BYTES_PER_WRITE: usize = 256 * 1024;

type BeforeWrite = Box<dyn Fn(usize) -> Result<(), StorageError> + Send + Sync>;

struct IndexWrites {
    inner: Arc<dyn StorageEngine>,
    sizes: std::sync::Mutex<Vec<usize>>,
    before: std::sync::Mutex<Option<BeforeWrite>>,
}

impl IndexWrites {
    fn note(&self, puts: &[(Vec<u8>, Vec<u8>)], deletes: &[Vec<u8>]) -> Result<(), StorageError> {
        let index = |key: &[u8]| {
            [si::POSTING_PREFIX, si::FORWARD_PREFIX, si::DOC_PREFIX]
                .iter()
                .any(|prefix| key.starts_with(prefix))
        };
        let done = |key: &[u8]| index(key) || key.starts_with(si::OUTBOX_PREFIX);
        if !puts.iter().any(|(key, _)| index(key)) && !deletes.iter().any(|key| done(key)) {
            return Ok(());
        }
        let size = puts.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
            + deletes.iter().map(Vec::len).sum::<usize>();
        let count = {
            let mut sizes = self.sizes.lock().expect("sizes");
            sizes.push(size);
            sizes.len()
        };
        match &*self.before.lock().expect("before") {
            Some(before) => before(count),
            None => Ok(()),
        }
    }
}

impl StorageEngine for IndexWrites {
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
    ) -> Result<Vec<crate::storage::ScanEntry>, StorageError> {
        self.inner.scan(realm_id, start, end)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.inner.put_batch(realm_id, entries)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.note(puts, deletes)?;
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, StorageError> {
        self.note(puts, deletes)?;
        self.inner
            .write_batch_if(realm_id, conditions, puts, deletes)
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

struct Rig {
    _dir: tempfile::TempDir,
    writes: Arc<IndexWrites>,
    merger: EmbeddedIdentityEngine,
    other: Arc<EmbeddedIdentityEngine>,
    realm: RealmId,
    users: Vec<User>,
}

fn engine_on(storage: &Arc<dyn StorageEngine>) -> EmbeddedIdentityEngine {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let audit = EmbeddedAuditEngine::new(Arc::clone(storage), Arc::clone(&clock));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    EmbeddedIdentityEngine::new(Arc::clone(storage), clock, config, Arc::new(audit))
        .expect("engine")
        .with_hibp_transport(Arc::new(NeverPwnedStub))
}

fn long_name(seed: usize) -> String {
    let mut x = seed as u64 + 1;
    let letter = |_| {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        char::from(b'a' + u8::try_from((x >> 33) % 26).expect("letter"))
    };
    (0..240).map(letter).collect()
}

fn rig(count: usize) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    );
    let writes = Arc::new(IndexWrites {
        inner: Arc::clone(&inner),
        sizes: std::sync::Mutex::new(Vec::new()),
        before: std::sync::Mutex::new(None),
    });
    let merger = engine_on(&(Arc::clone(&writes) as Arc<dyn StorageEngine>));
    let realm = create_test_realm(&merger);
    let other = Arc::new(engine_on(&inner));
    let users = (0..count)
        .map(|i| {
            let request = CreateUserRequest {
                email: format!("user{i}@example.com"),
                display_name: long_name(i),
                ..Default::default()
            };
            merger.create_user(&realm, &request).expect("create user")
        })
        .collect();
    Rig {
        _dir: dir,
        writes,
        merger,
        other,
        realm,
        users,
    }
}

fn rig_with_changes() -> Rig {
    let mut rig = rig(40);
    merge_all(&rig.other, &rig.realm, 1_024);
    for (i, user) in rig.users.iter_mut().enumerate().take(30) {
        rename(&rig.merger, &rig.realm, user, &long_name(1_000 + i));
        *user = rig
            .merger
            .get_user(&rig.realm, user.id())
            .expect("get")
            .expect("user");
    }
    for user in rig.users.drain(35..) {
        rig.merger
            .delete_user(&rig.realm, user.id())
            .expect("delete");
    }
    for i in 40..60 {
        let request = CreateUserRequest {
            email: format!("user{i}@example.com"),
            display_name: long_name(i),
            ..Default::default()
        };
        let user = rig.merger.create_user(&rig.realm, &request);
        rig.users.push(user.expect("create user"));
    }
    rig
}

fn assert_every_user_is_found(engine: &EmbeddedIdentityEngine, rig: &Rig, when: &str) {
    for user in &rig.users {
        let page = engine
            .search_users(
                &rig.realm,
                &user.display_name()[100..130],
                &crate::core::PageRequest::new(0, 50),
                None,
                crate::identity::search::SortDir::Asc,
            )
            .expect("search");
        let found: Vec<&str> = page.items.iter().map(User::email).collect();
        assert_eq!(found, [user.email()], "{when}");
    }
}

#[test]
fn no_write_of_a_large_merge_is_larger_than_the_limit() {
    let rig = rig(120);

    assert_eq!(
        rig.merger
            .merge_search_outbox(&rig.realm, 1_024)
            .expect("merge"),
        120
    );

    let sizes = rig.writes.sizes.lock().expect("sizes").clone();
    let total: usize = sizes.iter().sum();
    assert!(total > 2 * MOST_BYTES_PER_WRITE, "{total} bytes: too few");
    assert!(
        sizes.iter().all(|size| *size <= MOST_BYTES_PER_WRITE),
        "{sizes:?}"
    );
    assert_index_matches_records(&rig.merger, &rig.realm);
}

#[test]
fn a_small_merge_is_one_write() {
    let rig = rig(3);
    merge_all(&rig.merger, &rig.realm, 1_024);
    assert_eq!(rig.writes.sizes.lock().expect("sizes").len(), 1);
}

#[test]
fn a_merge_that_stops_after_any_write_loses_no_name_and_the_next_one_completes_it() {
    let mut stops = 0;
    for allowed in 0.. {
        let rig = rig_with_changes();
        *rig.writes.before.lock().expect("before") = Some(Box::new(move |count| {
            if count > allowed {
                return Err(StorageError::Io(std::io::Error::other("stopped")));
            }
            Ok(())
        }));
        let merged = rig.merger.merge_search_outbox(&rig.realm, 1_024);
        let when = format!("stopped after {allowed} writes");
        assert_every_user_is_found(&rig.other, &rig, &when);
        merge_all(&rig.other, &rig.realm, 7);
        assert_eq!(outbox_users(&rig.other, &rig.realm), [], "{when}");
        assert_index_matches_records(&rig.other, &rig.realm);
        assert_every_user_is_found(&rig.other, &rig, &when);
        if merged.is_ok() {
            break;
        }
        stops += 1;
    }
    assert!(stops > 2, "the merge had only {stops} writes");
}

#[test]
fn a_second_merger_between_any_two_writes_does_not_damage_the_index() {
    for at in 1.. {
        let rig = rig_with_changes();
        let (other, realm) = (Arc::clone(&rig.other), rig.realm.clone());
        let changed = rig.users[at % 30].clone();
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        *rig.writes.before.lock().expect("before") = Some(Box::new(move |count| {
            if count == at {
                counted.fetch_add(1, Ordering::SeqCst);
                rename(&other, &realm, &changed, &long_name(5_000));
                merge_all(&other, &realm, 9);
            }
            Ok(())
        }));
        rig.merger
            .merge_search_outbox(&rig.realm, 1_024)
            .expect("merge");
        merge_all(&rig.other, &rig.realm, 1_024);
        assert_index_matches_records(&rig.other, &rig.realm);
        if runs.load(Ordering::SeqCst) == 0 {
            assert!(at > 3, "the merge had only {at} writes");
            break;
        }
    }
}
