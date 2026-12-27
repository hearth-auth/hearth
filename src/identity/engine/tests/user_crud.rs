use super::*;

#[test]
fn create_user_with_required_fields_succeeds() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let request = CreateUserRequest {
        email: "Alice@Example.COM".to_string(),
        display_name: "Alice Smith".to_string(),
        ..Default::default()
    };

    let user = engine.create_user(&realm, &request).expect("create");

    assert_eq!(user.email(), "alice@example.com");
    assert_eq!(user.display_name(), "Alice Smith");
    assert_eq!(user.status(), UserStatus::Active);
    assert_eq!(user.created_at(), Timestamp::from_micros(1_000_000));
    assert_eq!(user.updated_at(), Timestamp::from_micros(1_000_000));
}

#[test]
fn create_user_generates_unique_id() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let user1 = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let user2 = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bob@example.com".to_string(),
                display_name: "Bob".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    assert_ne!(user1.id(), user2.id());
}

#[test]
fn read_user_by_id_returns_correct_record() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let fetched = engine
        .get_user(&realm, created.id())
        .expect("get")
        .expect("should exist");

    assert_eq!(fetched, created);
}

#[test]
fn read_user_by_email_returns_correct_record() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let fetched = engine
        .get_user_by_email(&realm, "Alice@Example.COM")
        .expect("get")
        .expect("should exist");

    assert_eq!(fetched, created);
}

#[test]
fn read_nonexistent_user_returns_none() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let result = engine.get_user(&realm, &UserId::generate()).expect("get");
    assert!(result.is_none());
}

#[test]
fn read_nonexistent_email_returns_none() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let result = engine
        .get_user_by_email(&realm, "nobody@example.com")
        .expect("get");
    assert!(result.is_none());
}

#[test]
fn update_user_persists_changes() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    clock.advance(1_000_000);

    let updated = engine
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                display_name: Some("Alice Smith".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    assert_eq!(updated.display_name(), "Alice Smith");
    assert_eq!(updated.email(), "alice@example.com");
    assert_eq!(updated.created_at(), created.created_at());
    assert!(updated.updated_at() > created.updated_at());

    let fetched = engine
        .get_user(&realm, created.id())
        .expect("get")
        .expect("should exist");
    assert_eq!(fetched, updated);
}

#[test]
fn update_user_email_swaps_index() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "old@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    clock.advance(1_000_000);

    engine
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                email: Some("new@example.com".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    let old_lookup = engine
        .get_user_by_email(&realm, "old@example.com")
        .expect("get");
    assert!(old_lookup.is_none());

    let new_lookup = engine
        .get_user_by_email(&realm, "new@example.com")
        .expect("get")
        .expect("should exist");
    assert_eq!(new_lookup.id(), created.id());
}

#[test]
fn update_user_status() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let updated = engine
        .update_user(
            &realm,
            created.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("update");

    assert_eq!(updated.status(), UserStatus::Disabled);
}

#[test]
fn disabling_user_revokes_all_sessions() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "disable-test@example.com".to_string(),
                display_name: "Disable Test".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session 1");
    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session 2");

    let page_all = crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT);

    let before = engine
        .list_sessions_by_user(&realm, user.id(), &page_all)
        .expect("list before");
    assert_eq!(
        before.items.len(),
        2,
        "expected 2 active sessions before disable"
    );

    engine
        .update_user(
            &realm,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..UpdateUserRequest::default()
            },
        )
        .expect("disable user");

    let after = engine
        .list_sessions_by_user(&realm, user.id(), &page_all)
        .expect("list after");
    assert_eq!(
        after.items.len(),
        2,
        "both session records must still be in index"
    );
    assert!(
        after
            .items
            .iter()
            .all(crate::identity::types::session::Session::is_revoked),
        "all sessions must be revoked immediately when user is disabled"
    );
}

#[test]
fn update_nonexistent_user_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .update_user(&realm, &UserId::generate(), &UpdateUserRequest::default())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn delete_user_removes_record() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    engine.delete_user(&realm, created.id()).expect("delete");

    let by_id = engine.get_user(&realm, created.id()).expect("get");
    assert!(by_id.is_none());

    let by_email = engine
        .get_user_by_email(&realm, "alice@example.com")
        .expect("get");
    assert!(by_email.is_none());
}

#[test]
fn delete_nonexistent_user_returns_not_found() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .delete_user(&realm, &UserId::generate())
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn delete_user_frees_email() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let created = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    engine.delete_user(&realm, created.id()).expect("delete");

    clock.advance(91 * 24 * 60 * 60 * 1_000_000);

    let new_user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice 2".to_string(),
                ..Default::default()
            },
        )
        .expect("create should succeed after reservation expires");

    assert_ne!(new_user.id(), created.id());
}

#[test]
fn duplicate_email_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("first create");

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice 2".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn duplicate_email_case_insensitive() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "Alice@Example.COM".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Other".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn duplicate_email_on_update_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create alice");

    let bob = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bob@example.com".to_string(),
                display_name: "Bob".to_string(),
                ..Default::default()
            },
        )
        .expect("create bob");

    let err = engine
        .update_user(
            &realm,
            bob.id(),
            &UpdateUserRequest {
                email: Some("alice@example.com".to_string()),
                ..UpdateUserRequest::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn null_bytes_in_email_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice\0@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn null_bytes_in_display_name_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice\0Smith".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn unicode_normalization_deduplicates_emails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "caf\u{0065}\u{0301}@example.com".to_string(),
                display_name: "User 1".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "caf\u{00E9}@example.com".to_string(),
                display_name: "User 2".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::DuplicateEmail));
}

#[test]
fn oversized_email_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let long_email = format!("{}@example.com", "a".repeat(250));
    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: long_email,
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn oversized_display_name_rejected() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let err = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "A".repeat(257),
                ..Default::default()
            },
        )
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidInput { .. }));
}

#[test]
fn cross_realm_isolation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_a = create_test_realm(&engine);
    let realm_b = create_test_realm(&engine);

    let alice = engine
        .create_user(
            &realm_a,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create");

    let alice_b = engine
        .create_user(
            &realm_b,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice B".to_string(),
                ..Default::default()
            },
        )
        .expect("create in different realm should succeed");

    assert_ne!(alice.id(), alice_b.id());

    let not_found = engine.get_user(&realm_b, alice.id()).expect("get");
    assert!(not_found.is_none());
}

#[test]
fn engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<EmbeddedIdentityEngine>();
}

#[test]
fn delete_user_sweeps_rows_orphaned_by_a_fault_mid_cascade() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, &user_id, &pw)
        .expect("set password");

    engine
        .storage
        .delete(&realm, &keys::encode_user_id(&user_id))
        .expect("delete primary record");

    let err = engine
        .delete_user(&realm, &user_id)
        .expect_err("the primary record is already gone");
    assert!(
        matches!(err, IdentityError::UserNotFound),
        "the user is absent, so the call still reports UserNotFound"
    );

    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_credential_key(&user_id))
            .expect("get credential")
            .is_none(),
        "the credential must not stay orphaned"
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_user_email(user.email()))
            .expect("get email index")
            .is_none(),
        "the email index must not stay orphaned"
    );
}

#[test]
fn a_retried_delete_user_removes_the_required_action_generation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();
    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, &user_id, &pw)
        .expect("set password");
    engine
        .bump_ra_generation(&realm, &user_id)
        .expect("a revocation bumped the generation");
    assert!(engine.ra_generation(&realm, &user_id).expect("read") > 0);

    engine
        .storage
        .delete(&realm, &keys::encode_user_id(&user_id))
        .expect("delete primary record");
    assert!(matches!(
        engine.delete_user(&realm, &user_id),
        Err(IdentityError::UserNotFound)
    ));

    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_ra_generation(&user_id))
            .expect("get ra generation")
            .is_none(),
        "the retry must not leave the required-action generation behind"
    );
}

#[test]
fn a_retried_delete_user_whose_only_leftover_is_the_generation_removes_it() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();
    engine.delete_user(&realm, &user_id).expect("delete");
    engine
        .storage
        .put(
            &realm,
            &keys::encode_ra_generation(&user_id),
            &3u64.to_le_bytes(),
        )
        .expect("a raced revocation re-creates the generation");

    assert!(matches!(
        engine.delete_user(&realm, &user_id),
        Err(IdentityError::UserNotFound)
    ));
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_ra_generation(&user_id))
            .expect("get ra generation")
            .is_none(),
        "the generation must not outlive the user"
    );
}

#[test]
fn revoking_a_deleted_users_sessions_does_not_recreate_the_generation() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();
    engine.delete_user(&realm, &user_id).expect("delete");

    engine
        .revoke_all_user_sessions(&realm, &user_id, None)
        .expect("revoking nobody's sessions is not an error");
    let stranger = UserId::new(uuid::Uuid::new_v4());
    engine
        .revoke_all_user_sessions(&realm, &stranger, None)
        .expect("revoking nobody's sessions is not an error");

    for id in [&user_id, &stranger] {
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_ra_generation(id))
                .expect("get ra generation")
                .is_none(),
            "no generation row for a user that does not exist"
        );
    }
    let live = create_test_user(&engine, &realm);
    let before = engine.ra_generation(&realm, live.id()).expect("read");
    engine
        .revoke_all_user_sessions(&realm, live.id(), None)
        .expect("revoke");
    assert_eq!(
        engine.ra_generation(&realm, live.id()).expect("read"),
        before + 1
    );
}

#[test]
fn delete_user_keeps_the_primary_record_until_the_cascade_finishes() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let user_id = user.id().clone();

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, &user_id, &pw)
        .expect("set password");

    engine.delete_user(&realm, &user_id).expect("delete");

    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_user_id(&user_id))
            .expect("get primary")
            .is_none(),
        "primary record must be gone"
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_user_email(user.email()))
            .expect("get email index")
            .is_none(),
        "email index must be gone"
    );
    assert!(
        matches!(
            engine.delete_user(&realm, &user_id),
            Err(IdentityError::UserNotFound)
        ),
        "a repeat delete reports the user absent"
    );
}

#[test]
fn delete_user_cascades_credential() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("valid-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    engine.delete_user(&realm, user.id()).expect("delete");

    let pw_check = CleartextPassword::from_string("valid-password1".to_string());
    let err = engine
        .verify_password(&realm, user.id(), &pw_check)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));
}

#[test]
fn delete_user_cascades_sessions() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let s1 = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session 1");
    let s2 = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session 2");

    assert!(engine.get_session(&realm, s1.id()).expect("get").is_some());
    assert!(engine.get_session(&realm, s2.id()).expect("get").is_some());

    engine.delete_user(&realm, user.id()).expect("delete");

    assert!(engine.get_session(&realm, s1.id()).expect("get").is_none());
    assert!(engine.get_session(&realm, s2.id()).expect("get").is_none());
}

struct PutOpCountingStorage {
    inner: Arc<dyn StorageEngine>,
    puts: std::sync::atomic::AtomicUsize,
    batches: std::sync::atomic::AtomicUsize,
}

impl PutOpCountingStorage {
    fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            puts: std::sync::atomic::AtomicUsize::new(0),
            batches: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn reset(&self) {
        self.puts.store(0, std::sync::atomic::Ordering::SeqCst);
        self.batches.store(0, std::sync::atomic::Ordering::SeqCst);
    }
    fn puts(&self) -> usize {
        self.puts.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn batches(&self) -> usize {
        self.batches.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl StorageEngine for PutOpCountingStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.inner.get(realm_id, key)
    }
    fn put(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), crate::storage::StorageError> {
        self.inner.delete(realm_id, key)
    }
    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.inner.scan(realm_id, start, end)
    }
    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        self.batches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put_batch(realm_id, entries)
    }
    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        self.inner.put_if_absent(realm_id, key, value)
    }
    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        self.batches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(
        &self,
        snapshot_id: &str,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn hea1896_create_user_batches_user_key_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let counting = Arc::new(PutOpCountingStorage::new(inner));
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));

    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: format!("test-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig::default()),
        })
        .expect("create realm")
        .id()
        .clone();

    counting.reset();

    engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "batch@example.com".to_string(),
                display_name: "Batch User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    assert_eq!(
        counting.puts(),
        0,
        "create_user must not issue individual put() calls for its user \
         keys — each put deep-clones the whole memtable (HEA-1896); it must \
         use put_batch instead"
    );
    assert!(
        counting.batches() >= 2,
        "create_user must persist its user keys in one batch, and its audit event in another"
    );
}

#[test]
fn bulk_disable_users_disables_each_user() {
    let (_dir, engine, _clock) = setup_engine();
    let realm_id = create_test_realm(&engine);
    let users = [
        create_test_user(&engine, &realm_id),
        create_test_user(&engine, &realm_id),
    ];
    let ids: Vec<UserId> = users.iter().map(|u| u.id().clone()).collect();

    let results = engine
        .bulk_disable_users(&realm_id, &ids)
        .expect("bulk disable");
    assert_eq!(results.len(), 2);
    for (index, (result, id)) in results.iter().zip(&ids).enumerate() {
        assert_eq!(result.index, index);
        assert!(result.result.is_ok(), "user {index}: {:?}", result.result);
        let user = engine
            .get_user(&realm_id, id)
            .expect("get user")
            .expect("user exists");
        assert_eq!(user.status(), UserStatus::Disabled);
    }
}

#[test]
fn new_user_has_empty_required_actions_when_realm_has_no_defaults() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "ra_none@example.com".to_string(),
                display_name: "RA None".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    assert!(
        user.required_actions().is_empty(),
        "user created under a realm with no defaults must have no required actions"
    );
}

#[test]
fn new_user_inherits_realm_default_required_actions() {
    use crate::identity::RequiredAction;
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("ra-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                default_required_actions: vec![
                    RequiredAction::VerifyEmail,
                    RequiredAction::UpdatePassword,
                ],
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let user = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ra_user@example.com".to_string(),
                display_name: "RA User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    assert_eq!(
        user.required_actions(),
        &[RequiredAction::VerifyEmail, RequiredAction::UpdatePassword],
        "user must inherit realm's default_required_actions"
    );
}

#[test]
fn required_actions_survive_storage_round_trip() {
    use crate::identity::RequiredAction;
    let (_dir, engine, _clock) = setup_engine();

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("ra-rt-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                default_required_actions: vec![RequiredAction::VerifyEmail],
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let created = engine
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "ra_rt@example.com".to_string(),
                display_name: "RA RT".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");

    let fetched = engine
        .get_user(realm.id(), created.id())
        .expect("get user")
        .expect("user exists");

    assert_eq!(
        fetched.required_actions(),
        &[RequiredAction::VerifyEmail],
        "required_actions must survive the storage round-trip"
    );
}
