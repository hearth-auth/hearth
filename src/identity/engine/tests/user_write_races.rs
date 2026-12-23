use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::identity::engine::users::NewUser;
use crate::identity::RequiredAction;
use crate::storage::{Precondition, ScanEntry, StorageDurabilityHandle, StorageError};

type AfterRead = (Vec<u8>, Box<dyn FnOnce() + Send>);

struct HookedStorage {
    inner: Arc<dyn StorageEngine>,
    after_read: Mutex<Option<AfterRead>>,
    fail_batch: AtomicBool,
    lose_answer: AtomicBool,
}

impl HookedStorage {
    fn fail_if_armed(&self) -> Result<(), StorageError> {
        if self.fail_batch.swap(false, Ordering::SeqCst) {
            return Err(StorageError::Io(std::io::Error::other(
                "test: the batch write failed",
            )));
        }
        Ok(())
    }
}

impl StorageEngine for HookedStorage {
    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let value = self.inner.get(realm_id, key);
        let hook = self
            .after_read
            .lock()
            .expect("after_read")
            .take_if(|(armed, _)| armed == key);
        if let Some((_, act)) = hook {
            act();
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

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.fail_if_armed()?;
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.fail_if_armed()?;
        let written = self
            .inner
            .enqueue_write_batch_if(realm_id, conditions, puts, deletes);
        if self.lose_answer.swap(false, Ordering::SeqCst) {
            return Err(StorageError::Io(std::io::Error::other(
                "test: the answer was lost",
            )));
        }
        written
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

pub(super) struct Fixture {
    _dir: tempfile::TempDir,
    storage: Arc<HookedStorage>,
    pub(super) clock: Arc<FakeClock>,
    pub(super) engine: Arc<EmbeddedIdentityEngine>,
    pub(super) realm: RealmId,
}

const OLD: &str = "old@example.com";
const NEW: &str = "new@example.com";

impl Fixture {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(HookedStorage {
            inner: Arc::new(
                EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                    .expect("open"),
            ),
            after_read: Mutex::new(None),
            fail_batch: AtomicBool::new(false),
            lose_answer: AtomicBool::new(false),
        });
        let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = Arc::new(
            EmbeddedIdentityEngine::new(
                shared,
                Arc::clone(&clock) as Arc<dyn Clock>,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            )
            .expect("engine")
            .with_hibp_transport(Arc::new(NeverPwnedStub)),
        );
        let realm = create_test_realm(&engine);
        Self {
            _dir: dir,
            storage,
            clock,
            engine,
            realm,
        }
    }

    pub(super) fn after_reading(
        &self,
        key: Vec<u8>,
        act: impl FnOnce(&EmbeddedIdentityEngine, &RealmId) + Send + 'static,
    ) {
        let (engine, realm) = (Arc::clone(&self.engine), self.realm.clone());
        *self.storage.after_read.lock().expect("after_read") =
            Some((key, Box::new(move || act(&engine, &realm))));
    }

    pub(super) fn assert_hook_ran(&self) {
        assert!(
            self.storage
                .after_read
                .lock()
                .expect("after_read")
                .is_none(),
            "the test never reached the read it waits for"
        );
    }

    pub(super) fn create(&self, email: &str) -> Result<User, IdentityError> {
        create_with_email(&self.engine, &self.realm, email)
    }

    fn update(&self, user: &UserId, request: &UpdateUserRequest) -> Result<User, IdentityError> {
        self.engine.update_user(&self.realm, user, request)
    }

    fn found_by(&self, email: &str) -> Option<UserId> {
        self.engine
            .get_user_by_email(&self.realm, email)
            .expect("lookup by email")
            .map(|user| user.id().clone())
    }

    pub(super) fn stored(&self, user: &UserId) -> Option<User> {
        self.engine.get_user(&self.realm, user).expect("get user")
    }
}

fn create_with_email(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    email: &str,
) -> Result<User, IdentityError> {
    engine.create_user(
        realm,
        &CreateUserRequest {
            email: email.to_string(),
            display_name: "Someone".to_string(),
            ..CreateUserRequest::default()
        },
    )
}

fn new_email(email: &str) -> UpdateUserRequest {
    UpdateUserRequest {
        email: Some(email.to_string()),
        ..UpdateUserRequest::default()
    }
}

fn disable(engine: &EmbeddedIdentityEngine, realm: &RealmId, user: &UserId) {
    engine
        .update_user(
            realm,
            user,
            &UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("disable");
}

#[test]
fn a_refused_update_leaves_the_email_address_where_it_was() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();

    let refused = f.update(
        &user,
        &UpdateUserRequest {
            display_name: Some(String::new()),
            ..new_email(NEW)
        },
    );
    assert!(matches!(refused, Err(IdentityError::InvalidInput { .. })));

    assert_eq!(f.found_by(OLD).as_ref(), Some(&user));
    assert_eq!(f.found_by(NEW), None);
    f.update(&user, &new_email(NEW))
        .expect("the corrected update succeeds");
    assert_eq!(f.found_by(OLD), None);
    assert_eq!(f.found_by(NEW).as_ref(), Some(&user));
}

#[test]
fn an_email_change_that_failed_to_store_changes_nothing_and_can_be_repeated() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();

    f.storage.fail_batch.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.update(&user, &new_email(NEW)),
        Err(IdentityError::Storage(_))
    ));

    assert_eq!(f.found_by(OLD).as_ref(), Some(&user));
    assert_eq!(f.found_by(NEW), None);
    f.update(&user, &new_email(NEW)).expect("repeat");
    assert_eq!(f.found_by(NEW).as_ref(), Some(&user));
}

#[test]
fn an_address_that_already_points_at_the_same_user_can_be_taken() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    f.storage
        .put(
            &f.realm,
            &keys::encode_user_email(NEW),
            &keys::encode_user_id_value(&user),
        )
        .expect("leftover index row");

    f.update(&user, &new_email(NEW))
        .expect("the address is the user's own");
    assert_eq!(f.found_by(NEW).as_ref(), Some(&user));
    assert_eq!(f.found_by(OLD), None);
}

#[test]
fn disabling_a_user_during_another_update_is_kept() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        disable(engine, realm, &target);
    });

    let updated = f
        .update(
            &user,
            &UpdateUserRequest {
                display_name: Some("Renamed".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("rename");

    f.assert_hook_ran();
    assert_eq!(updated.status(), UserStatus::Disabled);
    let stored = f.stored(&user).expect("stored");
    assert_eq!(stored.status(), UserStatus::Disabled);
    assert_eq!(stored.display_name(), "Renamed");
}

#[test]
fn disabling_a_user_during_an_email_verification_is_kept() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    f.update(
        &user,
        &UpdateUserRequest {
            status: Some(UserStatus::PendingVerification),
            ..UpdateUserRequest::default()
        },
    )
    .expect("pending");
    let token = f
        .engine
        .issue_email_verification_token(&f.realm, &user)
        .expect("token");
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        disable(engine, realm, &target);
    });

    f.engine
        .verify_email_token_from(
            &f.realm,
            &token,
            crate::identity::VerificationOrigin::Elsewhere,
        )
        .expect("verify");

    f.assert_hook_ran();
    let stored = f.stored(&user).expect("stored");
    assert_eq!(stored.status(), UserStatus::Disabled);
    assert!(stored.email_verified());
}

#[test]
fn an_update_does_not_bring_a_deleted_user_back() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine.delete_user(realm, &target).expect("delete");
    });

    let updated = f.update(&user, &new_email(NEW));

    f.assert_hook_ran();
    assert!(matches!(updated, Err(IdentityError::UserNotFound)));
    assert!(f.stored(&user).is_none());
    assert_eq!(f.found_by(NEW), None);
    assert!(f
        .storage
        .get(&f.realm, &keys::encode_user_email(NEW))
        .expect("read index")
        .is_none());
}

#[test]
fn an_email_change_during_a_deletion_leaves_no_address_behind() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine
            .update_user(realm, &target, &new_email(NEW))
            .expect("change");
    });

    f.engine.delete_user(&f.realm, &user).expect("delete");

    f.assert_hook_ran();
    assert!(f.stored(&user).is_none());
    for email in [OLD, NEW] {
        assert!(
            f.storage
                .get(&f.realm, &keys::encode_user_email(email))
                .expect("read index")
                .is_none(),
            "{email} still points at the deleted user"
        );
    }
}

#[test]
fn one_address_registered_twice_at_once_makes_one_user() {
    let f = Fixture::new();
    f.after_reading(keys::encode_user_email(NEW), |engine, realm| {
        create_with_email(engine, realm, NEW).expect("the first to write wins");
    });

    let second = f.create(NEW);

    f.assert_hook_ran();
    assert!(matches!(second, Err(IdentityError::DuplicateEmail)));
    let users = f
        .engine
        .list_users(&f.realm, &crate::core::PageRequest::new(0, 10))
        .expect("list");
    assert_eq!(users.items.len(), 1);
}

#[test]
fn an_address_taken_by_a_new_user_during_an_email_change_is_refused() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    f.after_reading(keys::encode_user_email(NEW), |engine, realm| {
        create_with_email(engine, realm, NEW).expect("the first to write wins");
    });

    let changed = f.update(&user, &new_email(NEW));

    f.assert_hook_ran();
    assert!(matches!(changed, Err(IdentityError::DuplicateEmail)));
    assert_eq!(f.found_by(OLD).as_ref(), Some(&user));
    assert!(f.found_by(NEW).is_some_and(|owner| owner != user));
}

fn import_request(email: &str) -> ImportUserRequest {
    ImportUserRequest {
        id: None,
        email: email.to_string(),
        display_name: "Imported".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        status: UserStatus::Active,
        credential: None,
        attributes: BTreeMap::new(),
        restored: None,
    }
}

#[test]
fn an_import_does_not_take_an_address_that_was_registered_meanwhile() {
    let single = |f: &Fixture| f.engine.import_user(&f.realm, &import_request(NEW));
    let bulk = |f: &Fixture| {
        f.engine
            .import_users(&f.realm, &[import_request(NEW)])
            .remove(0)
    };
    for import in [
        &single as &dyn Fn(&Fixture) -> Result<User, IdentityError>,
        &bulk,
    ] {
        let f = Fixture::new();
        f.after_reading(keys::encode_user_email(NEW), |engine, realm| {
            create_with_email(engine, realm, NEW).expect("the first to write wins");
        });
        let imported = import(&f);
        f.assert_hook_ran();
        assert!(matches!(imported, Err(IdentityError::DuplicateEmail)));
    }
}

#[test]
fn deleting_a_user_keeps_an_address_that_belongs_to_another() {
    let f = Fixture::new();
    let gone = f.create(OLD).expect("user").id().clone();
    let survivor = f.create(NEW).expect("user").id().clone();
    f.storage
        .put(
            &f.realm,
            &keys::encode_user_email(OLD),
            &keys::encode_user_id_value(&survivor),
        )
        .expect("two records share one address");

    f.engine.delete_user(&f.realm, &gone).expect("delete");

    assert_eq!(f.found_by(OLD), Some(survivor));
}

#[test]
fn a_required_action_added_during_another_addition_is_kept() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let add = |action| UpdateUserRequest {
        add_required_actions: vec![action],
        ..UpdateUserRequest::default()
    };
    let (target, password) = (user.clone(), add(RequiredAction::UpdatePassword));
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine
            .update_user(realm, &target, &password)
            .expect("the first addition");
    });

    f.update(&user, &add(RequiredAction::VerifyEmail))
        .expect("the second addition");

    f.assert_hook_ran();
    let stored = f.stored(&user).expect("stored");
    assert_eq!(
        stored.required_actions(),
        [RequiredAction::UpdatePassword, RequiredAction::VerifyEmail]
    );
    f.update(
        &user,
        &UpdateUserRequest {
            remove_required_actions: vec![RequiredAction::VerifyEmail],
            ..UpdateUserRequest::default()
        },
    )
    .expect("removal");
    let stored = f.stored(&user).expect("stored");
    assert_eq!(stored.required_actions(), [RequiredAction::UpdatePassword]);
}

#[test]
fn an_address_reserved_while_a_user_is_created_is_refused() {
    let f = Fixture::new();
    f.after_reading(keys::encode_email_reserved(NEW), |engine, realm| {
        let gone = create_with_email(engine, realm, NEW).expect("short-lived user");
        engine.delete_user(realm, gone.id()).expect("delete");
    });

    let created = f.create(NEW);

    f.assert_hook_ran();
    assert!(matches!(created, Err(IdentityError::EmailReserved)));
    assert_eq!(f.found_by(NEW), None);
}

#[test]
fn a_user_cannot_be_moved_to_a_reserved_address() {
    let f = Fixture::new();
    let gone = f.create(NEW).expect("user").id().clone();
    f.engine.delete_user(&f.realm, &gone).expect("delete");
    let user = f.create(OLD).expect("user").id().clone();

    let moved = f.update(&user, &new_email(NEW));

    assert!(matches!(moved, Err(IdentityError::EmailReserved)));
    assert_eq!(f.found_by(OLD), Some(user));
}

#[test]
fn an_address_change_that_is_repeated_ends_the_sessions() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let open = || {
        f.engine
            .create_session(&f.realm, &user, &SessionContext::default())
            .expect("session")
            .id()
            .clone()
    };
    let alive = |session| {
        f.engine
            .get_session(&f.realm, session)
            .expect("get session")
            .is_some()
    };
    let before = open();
    f.storage.lose_answer.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.update(&user, &new_email(NEW)),
        Err(IdentityError::Storage(_))
    ));

    f.update(&user, &new_email(NEW)).expect("repeat");
    assert!(!alive(&before));

    let after = open();
    f.update(&user, &new_email(NEW)).expect("no change");
    assert!(alive(&after));
}

#[test]
fn a_first_provider_sign_in_that_loses_to_another_leaves_no_second_account() {
    let idp = crate::core::IdpId::generate();
    let by_subject = keys::encode_federation_ext_key(&idp, "ext-1");
    let provision = move |engine: &EmbeddedIdentityEngine, realm: &RealmId, email: &str| {
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: "Person".to_string(),
            ..CreateUserRequest::default()
        };
        let new = NewUser {
            provider: Some((&idp, "ext-1")),
            ..NewUser::with_status(UserStatus::Active)
        };
        engine.create_user_record(realm, &request, &new, None)
    };
    let f = Fixture::new();
    let winner = provision.clone();
    f.after_reading(by_subject, move |engine, realm| {
        winner(engine, realm, OLD).expect("the first sign-in");
    });

    let loser = provision(&f.engine, &f.realm, NEW);

    f.assert_hook_ran();
    assert!(
        matches!(loser, Err(IdentityError::FederationAlreadyLinked)),
        "{loser:?}"
    );
    assert_eq!(f.found_by(NEW), None);
    assert!(f.found_by(OLD).is_some());
}

#[test]
fn a_sign_in_that_finds_the_account_of_another_first_sign_in_finds_its_link_too() {
    use crate::identity::federation::{
        ExternalIdentity, FederationOutcome, FederationService, StubFederationTransport,
    };

    let idp = crate::core::IdpId::generate();
    let f = Fixture::new();
    let winner = idp.clone();
    f.after_reading(
        keys::encode_federation_ext_key(&idp, "ext-1"),
        move |engine, realm| {
            let request = CreateUserRequest {
                email: OLD.to_string(),
                display_name: "Person".to_string(),
                ..CreateUserRequest::default()
            };
            let new = NewUser {
                provider: Some((&winner, "ext-1")),
                ..NewUser::with_status(UserStatus::Active)
            };
            engine
                .create_user_record(realm, &request, &new, None)
                .expect("the first sign-in");
        },
    );
    let engine: Arc<dyn crate::identity::IdentityEngine> = f.engine.clone();
    let service = FederationService::new(
        &crate::identity::IdentityFacade::new(engine),
        Arc::new(StubFederationTransport::new()),
        String::new(),
    );

    let outcome = service
        .resolve_identity(
            &f.realm,
            ExternalIdentity {
                idp_id: idp,
                external_sub: "ext-1".to_string(),
                email: OLD.to_string(),
                email_verified: true,
                display_name: String::new(),
                first_name: String::new(),
                last_name: String::new(),
                picture_url: None,
            },
            crate::identity::federation::LinkMode::Confirm,
            f.clock.now(),
        )
        .expect("resolve");

    f.assert_hook_ran();
    assert!(
        matches!(outcome, FederationOutcome::ExistingUser(_)),
        "{outcome:?}"
    );
}
