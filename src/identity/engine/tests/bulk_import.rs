use super::*;
use crate::audit::{Actor, AuditContext};
use crate::identity::engine::bulk_import::{ImportSlot, IMPORT_PIPELINE_DEPTH};

fn durable_engine() -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    Arc<EmbeddedStorageEngine>,
    Arc<EmbeddedAuditEngine>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        clock as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");
    (dir, engine, storage, audit)
}

pub(super) fn import_request(email: &str) -> ImportUserRequest {
    ImportUserRequest {
        id: None,
        email: email.to_string(),
        display_name: "Bulk User".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        status: UserStatus::Active,
        credential: None,
        attributes: std::collections::BTreeMap::new(),
        restored: None,
    }
}

#[test]
fn a_bulk_import_commits_many_users_with_each_fsync() {
    let (_dir, engine, storage, audit) = durable_engine();
    let realm = create_test_realm(&engine);
    let n = 300;
    let mut requests: Vec<ImportUserRequest> = (0..n)
        .map(|i| import_request(&format!("bulk{i:05}@example.com")))
        .collect();
    requests.push(import_request("bulk00010@example.com"));
    let before = storage.wal_sync_count();

    let results = engine.import_users(&realm, &requests, &import_context());

    let syncs = storage.wal_sync_count() - before;
    assert_eq!(results.len(), n + 1);
    for (i, result) in results.iter().take(n).enumerate() {
        let user = result.as_ref().expect("import");
        assert_eq!(user.email(), format!("bulk{i:05}@example.com"));
    }
    assert!(
        matches!(results[n], Err(IdentityError::DuplicateEmail)),
        "the repeated email: {:?}",
        results[n].as_ref().map(User::email)
    );
    for i in [0, n / 2, n - 1] {
        let email = format!("bulk{i:05}@example.com");
        assert!(
            engine
                .get_user_by_email(&realm, &email)
                .expect("get")
                .is_some(),
            "{email} is not stored"
        );
    }
    let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
    query.action = Some(AuditAction::UserCreated);
    query.limit = Some(10 * n);
    assert_eq!(
        audit.query(&query).expect("query audit").len(),
        n,
        "one UserCreated event per imported user"
    );
    assert!(
        syncs <= n as u64 / 10,
        "{syncs} durable writes to import {n} users"
    );
}

#[test]
fn concurrent_bulk_imports_all_finish() {
    let (_dir, engine, _storage, _audit) = durable_engine();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);
    let threads = 8;
    let per_thread = 20 * IMPORT_PIPELINE_DEPTH;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    for t in 0..threads {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        let done = done_tx.clone();
        std::thread::spawn(move || {
            let requests: Vec<ImportUserRequest> = (0..per_thread)
                .map(|i| import_request(&format!("t{t}-{i:05}@example.com")))
                .collect();
            let results = engine.import_users(&realm, &requests, &import_context());
            let imported = results.iter().filter(|result| result.is_ok()).count();
            done.send(imported).expect("send");
        });
    }
    drop(done_tx);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    for _ in 0..threads {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let imported = done_rx
            .recv_timeout(left)
            .expect("an import did not finish in 30 s: the imports wait for each other");
        assert_eq!(imported, per_thread, "every user of the import is imported");
    }
}

#[test]
fn a_restore_commits_more_users_with_each_fsync_than_a_live_import() {
    let (_dir, engine, storage, _audit) = durable_engine();
    let realm = create_test_realm(&engine);
    let n = 2 * RESTORE_PIPELINE_DEPTH;
    let mut restored: Vec<ImportUserRequest> = (0..n)
        .map(|i| import_request(&format!("restored{i:05}@example.com")))
        .collect();
    restored[n - 1] = import_request("restored00007@example.com");
    let before = storage.wal_sync_count();

    let results = engine.restore_users(&realm, &restored);

    let restore_syncs = storage.wal_sync_count() - before;
    assert_eq!(results.len(), n);
    for (i, result) in results.iter().take(n - 1).enumerate() {
        let user = result.as_ref().expect("restore");
        assert_eq!(user.email(), format!("restored{i:05}@example.com"));
    }
    assert!(
        matches!(results[n - 1], Err(IdentityError::DuplicateEmail)),
        "the repeated email: {:?}",
        results[n - 1].as_ref().map(User::email)
    );
    assert!(
        restore_syncs <= (n / RESTORE_PIPELINE_DEPTH) as u64,
        "{restore_syncs} durable writes to restore {n} users"
    );

    let live: Vec<ImportUserRequest> = (0..n)
        .map(|i| import_request(&format!("live{i:05}@example.com")))
        .collect();
    let before = storage.wal_sync_count();
    let results = engine.import_users(&realm, &live, &import_context());
    let live_syncs = storage.wal_sync_count() - before;
    assert!(results.iter().all(Result::is_ok), "every live user imports");
    assert!(
        live_syncs >= (n / IMPORT_PIPELINE_DEPTH) as u64,
        "{live_syncs} durable writes for {n} users: the live import enqueues \
         {IMPORT_PIPELINE_DEPTH} users at most before it waits"
    );
}

#[test]
fn concurrent_restores_and_live_imports_all_finish() {
    let (_dir, engine, _storage, _audit) = durable_engine();
    let engine = Arc::new(engine);
    let realm = create_test_realm(&engine);
    let threads = 8;
    let per_thread = 4 * RESTORE_PIPELINE_DEPTH;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    for t in 0..threads {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        let done = done_tx.clone();
        std::thread::spawn(move || {
            let requests: Vec<ImportUserRequest> = (0..per_thread)
                .map(|i| import_request(&format!("t{t}-{i:05}@example.com")))
                .collect();
            let results = if t % 2 == 0 {
                engine.restore_users(&realm, &requests)
            } else {
                engine.import_users(&realm, &requests, &import_context())
            };
            let imported = results.iter().filter(|result| result.is_ok()).count();
            done.send(imported).expect("send");
        });
    }
    drop(done_tx);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    for _ in 0..threads {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let imported = done_rx
            .recv_timeout(left)
            .expect("an import did not finish in 30 s: the imports wait for each other");
        assert_eq!(imported, per_thread, "every user of the import is imported");
    }
}

struct SometimesUnmerged {
    inner: Arc<EmbeddedAuditEngine>,
    merged_calls: std::sync::atomic::AtomicUsize,
}

impl AuditEngine for SometimesUnmerged {
    fn recent(
        &self,
        query: &crate::audit::AuditQuery,
    ) -> Result<Vec<crate::audit::AuditEvent>, crate::audit::AuditError> {
        self.inner.recent(query)
    }

    fn append(
        &self,
        event: &crate::audit::CreateAuditEvent,
    ) -> Result<crate::audit::AuditEvent, crate::audit::AuditError> {
        self.inner.append(event)
    }

    fn export_chain_material(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<crate::audit::AuditChainMaterial>, crate::audit::AuditError> {
        self.inner.export_chain_material(realm_id)
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        self.inner.on_replicated_row(realm_id, key);
    }

    fn on_replicated_snapshot(&self) {
        self.inner.on_replicated_snapshot();
    }

    fn forget_realm(&self, realm_id: &RealmId) {
        self.inner.forget_realm(realm_id);
    }

    fn import_event_stream(
        &self,
        realm_id: &RealmId,
        events: &mut dyn Iterator<Item = crate::audit::AuditEvent>,
    ) -> Result<crate::audit::AuditImportOutcome, crate::audit::AuditError> {
        self.inner.import_event_stream(realm_id, events)
    }

    fn query(
        &self,
        query: &crate::audit::AuditQuery,
    ) -> Result<Vec<crate::audit::AuditEvent>, crate::audit::AuditError> {
        self.inner.query(query)
    }

    fn verify_integrity(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<bool, crate::audit::AuditError> {
        self.inner.verify_integrity(realm_id, start, end)
    }

    fn get_retention_config(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::audit::AuditRetentionConfig, crate::audit::AuditError> {
        self.inner.get_retention_config(realm_id)
    }

    fn set_retention_config(
        &self,
        realm_id: &RealmId,
        config: &crate::audit::AuditRetentionConfig,
    ) -> Result<(), crate::audit::AuditError> {
        self.inner.set_retention_config(realm_id, config)
    }

    fn prune_before(
        &self,
        realm_id: &RealmId,
        cutoff: Timestamp,
    ) -> Result<u64, crate::audit::AuditError> {
        self.inner.prune_before(realm_id, cutoff)
    }

    fn count_events(&self, realm_id: &RealmId) -> Result<u64, crate::audit::AuditError> {
        self.inner.count_events(realm_id)
    }

    fn prune_oldest(&self, realm_id: &RealmId, n: u64) -> Result<u64, crate::audit::AuditError> {
        self.inner.prune_oldest(realm_id, n)
    }

    fn with_pending_append(
        &self,
        request: &crate::audit::CreateAuditEvent,
        rows: crate::storage::RowWrite<'_>,
    ) -> Result<crate::audit::AuditPendingWrite, crate::audit::AuditError> {
        let call = self
            .merged_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if call % 3 == 1 {
            return Err(crate::audit::AuditError::MergedAppendNotSupported);
        }
        self.inner.with_pending_append(request, rows)
    }
}

fn sometimes_unmerged_engine() -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    Arc<EmbeddedAuditEngine>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
    let embedded = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let audit = Arc::new(SometimesUnmerged {
        inner: Arc::clone(&embedded),
        merged_calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let engine = EmbeddedIdentityEngine::new(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");
    (dir, engine, embedded)
}

#[test]
fn a_bulk_import_imports_one_by_one_the_users_without_a_merged_write() {
    let (_dir, engine, embedded) = sometimes_unmerged_engine();
    let realm = create_test_realm(&engine);
    let n = 40;
    let requests: Vec<ImportUserRequest> = (0..n)
        .map(|i| import_request(&format!("mixed{i:03}@example.com")))
        .collect();

    let results = engine.import_users(&realm, &requests, &import_context());

    assert_eq!(results.len(), n);
    for (i, result) in results.iter().enumerate() {
        let user = result.as_ref().expect("import");
        assert_eq!(user.email(), format!("mixed{i:03}@example.com"));
    }
    let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
    query.action = Some(AuditAction::UserCreated);
    query.limit = Some(10 * n);
    assert_eq!(
        embedded.query(&query).expect("query audit").len(),
        n,
        "one UserCreated event per imported user"
    );
}

#[test]
fn an_import_that_leads_from_a_later_record_settles_every_record() {
    let (_dir, engine, storage, audit) = durable_engine();
    let realm = create_test_realm(&engine);
    let request = import_request("queued@example.com");
    let user = engine
        .import_users(&realm, &[request], &import_context())
        .remove(0)
        .expect("import");
    let queue = || {
        let event = crate::audit::CreateAuditEvent {
            realm_id: realm.clone(),
            actor: Actor::System.label(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: user.id().as_uuid().to_string(),
            metadata: None,
        };
        let pending = audit
            .with_pending_append(&event, crate::storage::RowWrite::default())
            .expect("pending");
        ImportSlot::Pending(user.clone(), Box::new(pending))
    };
    let first = storage
        .enqueue_batch(&realm, &[(b"first".to_vec(), b"1".to_vec())])
        .expect("first");
    assert!(first.leads_commit());
    let mut slots = vec![queue()];
    drop(first);
    slots.push(queue());
    let leads: Vec<bool> = slots.iter().map(ImportSlot::leads_commit).collect();
    assert_eq!(leads, [false, true]);

    let settled = engine.settle_imports(slots);

    assert_eq!(settled.len(), 2);
    assert!(settled
        .iter()
        .all(|r| r.as_ref().is_ok_and(|u| u.id() == user.id())));
}

pub(super) fn import_context() -> AuditContext {
    AuditContext {
        actor: Actor::System,
        metadata: None,
    }
}

#[test]
fn an_imported_password_with_an_impossible_date_still_gets_too_old() {
    let (_dir, engine, clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig {
                password_policy: Some(crate::identity::PasswordPolicy {
                    max_age_days: Some(1),
                    ..Default::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let password = CleartextPassword::from_string("imported-pass-1234".to_string());
    let hash = crate::identity::credentials::hash_password(
        &password,
        &CredentialConfig::fast_for_testing(),
        0,
    )
    .expect("hash");
    let import = |email: &str, created_at: i64| {
        let mut request = import_request(email);
        request.credential = Some(crate::identity::RawCredential {
            phc_string: hash.hash.clone(),
            created_at_micros: Some(created_at),
            pepper_version: None,
        });
        let imported = engine
            .import_users(realm.id(), &[request], &import_context())
            .remove(0);
        imported.expect("import").id().clone()
    };
    let past = import("past@example.com", i64::MIN);
    let future = import("future@example.com", i64::MAX);
    let expired = |user: &UserId| {
        let right = engine.verify_password(realm.id(), user, &password);
        assert!(right.expect("verify"));
        let expired = engine.password_has_expired(realm.id(), user);
        expired.expect("password age")
    };

    assert!(expired(&past));
    assert!(!expired(&future));
    clock.advance(2 * 86_400_000_000);
    assert!(expired(&future));
}

fn request_with_hash(email: &str, phc_string: &str) -> ImportUserRequest {
    ImportUserRequest {
        credential: Some(crate::identity::RawCredential {
            phc_string: phc_string.to_string(),
            created_at_micros: None,
            pepper_version: None,
        }),
        ..import_request(email)
    }
}

#[test]
fn a_restore_keeps_a_password_hash_above_the_import_limit() {
    let (_dir, engine, _storage, _audit) = durable_engine();
    let realm = create_test_realm(&engine);
    let hash = format!(
        "$argon2id$v=19$m=1048576,t=64,p=16$c2FsdHNhbHQ${}",
        "A".repeat(43)
    );
    let request = request_with_hash("costly@example.com", &hash);

    let live = engine.import_users(&realm, std::slice::from_ref(&request), &import_context());
    let refused = live[0].as_ref().map(|_| ()).map_err(ToString::to_string);
    let refused = refused.expect_err("a live import has a limit");
    assert!(refused.contains("above the import limit"), "{refused}");
    let single = engine.import_user(&realm, &request).map(|_| ());
    let single = single.expect_err("one imported user has the same limit");
    assert!(
        single.to_string().contains("above the import limit"),
        "{single}"
    );

    let restored = engine.restore_users(&realm, std::slice::from_ref(&request));
    let user = restored[0].as_ref().expect("a restore loses no user");
    let mut stored = Vec::new();
    engine
        .export_all_credentials(&realm, &mut |credential| {
            stored.push((credential.user_id, credential.phc_string));
            std::ops::ControlFlow::Continue(())
        })
        .expect("read the credentials");
    assert_eq!(stored, [(user.id().clone(), hash)]);
}

#[test]
fn a_stored_password_hash_above_the_import_limit_still_signs_in() {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let (_dir, engine, _storage, _audit) = durable_engine();
    let realm = create_test_realm(&engine);
    let mut digest = [0_u8; 128];
    pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
        b"Stored-Pass-1",
        b"stored-salt",
        1_000,
        &mut digest,
    )
    .expect("pbkdf2");
    let hash = format!(
        "$pbkdf2-sha256$i=1000${}${}",
        STANDARD_NO_PAD.encode(b"stored-salt"),
        STANDARD_NO_PAD.encode(digest)
    );
    let request = request_with_hash("stored@example.com", &hash);
    let live = engine.import_users(&realm, std::slice::from_ref(&request), &import_context());
    let refused = live[0].as_ref().map(|_| ()).map_err(ToString::to_string);
    let refused = refused.expect_err("a live import has a limit");
    assert!(refused.contains("above the import limit"), "{refused}");

    let restored = engine.restore_users(&realm, std::slice::from_ref(&request));
    let user = restored[0].as_ref().expect("a restore loses no user");
    for (password, matches) in [("Wrong-Pass-1", false), ("Stored-Pass-1", true)] {
        let password = CleartextPassword::from_string(password.to_string());
        let answer = engine.verify_password(&realm, user.id(), &password);
        assert_eq!(answer.expect("verify"), matches);
    }
}

#[test]
fn a_refresh_without_a_merged_write_is_stored_and_recorded() {
    let (_dir, engine, audit) = sometimes_unmerged_engine();
    let realm = create_test_realm(&engine);
    let (_, _, mut refresh, _) = super::refresh_races::seed_family(&engine, &realm);
    for _ in 0..6 {
        refresh = engine
            .refresh_tokens(&realm, &refresh, None, None)
            .expect("refresh")
            .refresh_token()
            .to_string();
    }
    let mut query = crate::audit::AuditQuery::for_realm(realm);
    query.action = Some(AuditAction::TokenRefreshed);
    assert_eq!(audit.query(&query).expect("query audit").len(), 6);
}
