use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::identity::keys::{encode_realm_id, system_realm_id};
use crate::identity::{
    CredentialConfig, MfaFactorExport, RealmConfig, RealmStatus, RegisterClientRequest,
    UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use crate::storage::{Precondition, ScanEntry, StorageDurabilityHandle, StorageError};

const NEVER: u64 = u64::MAX;

struct FailingWrites {
    inner: Arc<EmbeddedStorageEngine>,
    writes: AtomicU64,
    first: AtomicU64,
    last: AtomicU64,
}

impl FailingWrites {
    fn fail(&self, first: u64, last: u64) {
        self.writes.store(0, Ordering::SeqCst);
        self.first.store(first, Ordering::SeqCst);
        self.last.store(last, Ordering::SeqCst);
    }

    fn write(&self) -> Result<(), StorageError> {
        let n = self.writes.fetch_add(1, Ordering::SeqCst);
        if (self.first.load(Ordering::SeqCst)..=self.last.load(Ordering::SeqCst)).contains(&n) {
            return Err(StorageError::Io(std::io::Error::other("no space left")));
        }
        Ok(())
    }
}

type Rows = [(Vec<u8>, Vec<u8>)];

impl StorageEngine for FailingWrites {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.write()?;
        self.inner.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.write()?;
        self.inner.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm, start, end)
    }

    fn put_batch(&self, realm: &RealmId, rows: &Rows) -> Result<(), StorageError> {
        self.write()?;
        self.inner.put_batch(realm, rows)
    }

    fn enqueue_batch(
        &self,
        realm: &RealmId,
        rows: &Rows,
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.write()?;
        self.inner.enqueue_batch(realm, rows)
    }

    fn enqueue_write_batch_if(
        &self,
        realm: &RealmId,
        conditions: &[Precondition],
        puts: &Rows,
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.write()?;
        self.inner
            .enqueue_write_batch_if(realm, conditions, puts, deletes)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }

    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &Rows,
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.write()?;
        self.inner.write_batch(realm, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

fn failing_rig() -> (TestRig, Arc<FailingWrites>) {
    let config = IdentityConfig {
        credential: hashing_with(None),
        ..IdentityConfig::default()
    };
    let mut faults = None;
    let rig = make_rig_over(SyncMode::None, config, |inner| {
        let wrapped = Arc::new(FailingWrites {
            inner,
            writes: AtomicU64::new(0),
            first: AtomicU64::new(NEVER),
            last: AtomicU64::new(NEVER),
        });
        faults = Some(Arc::clone(&wrapped));
        wrapped
    });
    (rig, faults.expect("wrapped"))
}

fn totp(user: &UserId) -> MfaFactorExport {
    serde_json::from_value(serde_json::json!({
        "kind": "totp",
        "user_id": user,
        "state": {
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "enabled": true,
            "recovery_code_hashes": [],
            "last_used_step": null,
            "enabled_at": 1
        }
    }))
    .expect("factor")
}

fn new_user(email: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: email.to_string(),
        display_name: "User".to_string(),
        first_name: "User".to_string(),
        last_name: "Name".to_string(),
        attributes: BTreeMap::new(),
    }
}

pub(super) struct Source {
    pub(super) rig: TestRig,
    pub(super) realm: RealmId,
    pub(super) ada: UserId,
    dir: TempDir,
}

impl Source {
    pub(super) fn new() -> Self {
        let rig = make_rig();
        let (realm, ada) = realm_with_user(&rig);
        rig.rbac.seed_realm(&realm).expect("seed");
        rig.identity
            .import_mfa_factor(&realm, &totp(&ada), false)
            .expect("factor");
        rig.identity
            .create_user(&realm, &new_user("gone@example.com"))
            .expect("user");
        rig.identity
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "app".to_string(),
                    redirect_uris: vec!["https://app.example.com/cb".to_string()],
                    grant_types: vec!["authorization_code".to_string()],
                    ..RegisterClientRequest::default()
                },
            )
            .expect("client");
        let role = rig
            .rbac
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "billing".to_string(),
                    permissions: vec![Permission::new("invoice.read").expect("permission")],
                    scope_kind: RoleScopeKind::Any,
                    ..CreateRoleRequest::default()
                },
            )
            .expect("role");
        grant_in_an_organization(&rig, &realm, &ada);
        let group = rig
            .rbac
            .create_group(
                &realm,
                &CreateGroupRequest {
                    name: "Finance".to_string(),
                    slug: "finance".to_string(),
                    description: None,
                },
            )
            .expect("group");
        rig.rbac
            .add_group_member(&realm, &group.id, &GroupMember::User(ada.clone()))
            .expect("member");
        rig.rbac
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::Group(group.id),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
        Self {
            rig,
            realm,
            ada,
            dir: TempDir::new().expect("tmpdir"),
        }
    }

    pub(super) fn archive(&self, name: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        write_archive(&self.rig, &self.realm, &path);
        path
    }

    fn change_after_the_first_archive(&self) {
        let gone = self
            .rig
            .identity
            .get_user_by_email(&self.realm, "gone@example.com")
            .expect("read")
            .expect("user");
        self.rig
            .identity
            .delete_user(&self.realm, gone.id())
            .expect("delete");
        self.rig
            .identity
            .update_user(
                &self.realm,
                &self.ada,
                &UpdateUserRequest {
                    status: Some(UserStatus::Disabled),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("disable");
    }
}

pub(super) fn write_archive(rig: &TestRig, realm: &RealmId, path: &Path) {
    let dek = BackupExporter::generate_dek().expect("dek");
    let mut writer = BackupArchive::create(path).expect("create");
    let realm = BackupExporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.webhooks),
    )
    .snapshot()
    .expect("snapshot")
    .export_realm(realm, &mut writer, &ExportOptions::default(), &dek)
    .expect("export");
    let (wrapped, params) =
        BackupExporter::wrap_dek_at_cost(&dek, &test_passphrase(), (8, 1, 1)).expect("wrap");
    let mut manifest = BackupManifest::new(vec![realm], SystemClock.now());
    manifest.sections_encrypted = true;
    manifest.wrapped_dek_b64 = Some(wrapped);
    manifest.dek_wrapping_params = Some(params);
    writer.finish(manifest).expect("finish");
}

pub(super) fn restore(
    rig: &TestRig,
    path: &Path,
    mode: RestoreMode,
) -> Result<ImportReport, BackupError> {
    restore_with(
        rig,
        path,
        &ImportOptions {
            mode,
            ..opts_with_passphrase()
        },
    )
}

pub(super) fn restore_with(
    rig: &TestRig,
    path: &Path,
    opts: &ImportOptions,
) -> Result<ImportReport, BackupError> {
    let reader = BackupArchive::open(path).expect("open");
    let slug = reader.realms()[0].slug.clone();
    importer(rig).import_realm(&slug, &reader, opts)
}

pub(super) fn rows(rig: &TestRig, realm: &RealmId) -> BTreeMap<String, Vec<u8>> {
    rig.storage
        .scan(realm, &[], &[0xFF; 64])
        .expect("scan")
        .into_iter()
        .map(|row| {
            (
                String::from_utf8_lossy(&row.key).into_owned(),
                row.value.clone(),
            )
        })
        .filter(|(key, _)| !key.starts_with("audit:") && !key.starts_with("usr:srch:ob:"))
        .filter(|(key, _)| !is_change_mark(key))
        .collect()
}

fn missing(all: &BTreeMap<String, Vec<u8>>, now: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    all.keys()
        .filter(|key| !now.contains_key(*key))
        .cloned()
        .collect()
}

fn status(rig: &TestRig, realm: &RealmId) -> Option<RealmStatus> {
    rig.identity
        .get_realm(realm)
        .expect("get realm")
        .map(|realm| realm.status())
}

fn complete_restore(path: &Path, realm: &RealmId) -> (BTreeMap<String, Vec<u8>>, u64) {
    let (rig, faults) = failing_rig();
    faults.fail(NEVER, NEVER);
    restore(&rig, path, RestoreMode::Skip).expect("restore");
    (rows(&rig, realm), faults.writes.load(Ordering::SeqCst))
}

#[test]
fn a_realm_opens_only_with_every_record_of_its_archive() {
    let source = Source::new();
    let archive = source.archive("a.bak");
    let (all, writes) = complete_restore(&archive, &source.realm);
    assert!(writes > 20, "{writes} writes");

    let mut opened = Vec::new();
    let mut unnamed = Vec::new();
    for write in 0..writes {
        let (rig, faults) = failing_rig();
        faults.fail(write, write);
        let result = restore(&rig, &archive, RestoreMode::Skip);
        let missing = missing(&all, &rows(&rig, &source.realm));
        if missing.is_empty() {
            continue;
        }
        if status(&rig, &source.realm) == Some(RealmStatus::Active) {
            opened.push((write, missing));
        } else if result.is_ok_and(|report| report.conflicts.len() < 2) {
            unnamed.push((write, missing));
        }
    }
    assert_eq!(opened, [], "open realms with missing rows");
    assert_eq!(
        unnamed,
        [],
        "closed realms whose report does not name the record"
    );
}

#[test]
fn a_restore_that_stopped_anywhere_can_be_repeated() {
    let source = Source::new();
    let archive = source.archive("a.bak");
    let (all, writes) = complete_restore(&archive, &source.realm);
    for mode in [
        RestoreMode::Skip,
        RestoreMode::Merge,
        RestoreMode::Overwrite,
    ] {
        for write in 0..writes {
            let (rig, faults) = failing_rig();
            faults.fail(write, NEVER);
            let _ = restore(&rig, &archive, RestoreMode::Skip);
            faults.fail(NEVER, NEVER);
            if let Err(e) = restore(&rig, &archive, mode.clone()) {
                assert!(
                    matches!(e, BackupError::RealmExists { .. }),
                    "{mode:?} after write {write}: {e}"
                );
            }
            let now = rows(&rig, &source.realm);
            assert_eq!(
                (
                    status(&rig, &source.realm),
                    missing(&all, &now),
                    missing(&now, &all)
                ),
                (Some(RealmStatus::Active), vec![], vec![]),
                "{mode:?} after write {write}"
            );
            assert!(
                rig.audit
                    .verify_integrity(&source.realm, None, None)
                    .expect("verify"),
                "audit log, {mode:?} after write {write}"
            );
        }
    }
}

#[test]
fn a_continued_restore_brings_back_the_saml_key_of_the_archive() {
    let source = Source::new();
    let sp = "https://sp.example.com";
    let key_of = |rig: &TestRig| {
        let key = rig.identity.export_realm_saml_key(&source.realm);
        key.expect("export").map(|key| key.to_vec())
    };
    let made = |rig: &TestRig| {
        let made = rig
            .identity
            .get_or_create_saml_signing_key(&source.realm, sp);
        made.expect("saml key");
    };
    made(&source.rig);
    let archive = source.archive("a.bak");
    let (_, writes) = complete_restore(&archive, &source.realm);
    let mut continued = 0;
    for write in 0..writes {
        let (rig, faults) = failing_rig();
        faults.fail(write, NEVER);
        let _ = restore(&rig, &archive, RestoreMode::Skip);
        faults.fail(NEVER, NEVER);
        if status(&rig, &source.realm) != Some(RealmStatus::Suspended) {
            continue;
        }
        made(&rig);

        restore(&rig, &archive, RestoreMode::Skip).expect("continue");

        continued += 1;
        assert!(
            key_of(&rig) == key_of(&source.rig),
            "after write {write}: the providers trust the certificate of the archive"
        );
    }
    assert!(continued > 10, "{continued} restores were continued");
}

#[test]
fn an_overwrite_leaves_a_realm_that_the_same_archive_restored() {
    let source = Source::new();
    let first = source.archive("a.bak");
    let (rig, _) = failing_rig();
    restore(&rig, &first, RestoreMode::Overwrite).expect("restore");
    let later = rig
        .identity
        .create_user(&source.realm, &new_user("later@example.com"))
        .expect("user");

    let report = restore(&rig, &first, RestoreMode::Overwrite).expect("report");

    let refused = ImportReport::refuse_already_restored([&report]).expect_err("nothing was done");
    assert!(
        matches!(refused, BackupError::AlreadyRestored { .. }),
        "{refused}"
    );
    let skipped = restore(&rig, &first, RestoreMode::Skip).expect("skip");
    ImportReport::refuse_already_restored([&report, &skipped]).expect("one realm was restored");
    assert_eq!(report.users.overwritten, 0);
    assert!(rig
        .identity
        .get_user(&source.realm, later.id())
        .expect("read")
        .is_some());
    let error = restore(&rig, &source.archive("b.bak"), RestoreMode::Overwrite)
        .expect_err("another archive over a live realm");
    assert!(matches!(error, BackupError::RealmExists { .. }), "{error}");
}

#[test]
fn an_unfinished_realm_takes_another_archive_only_from_the_start() {
    let source = Source::new();
    let monday = source.archive("monday.bak");
    source.change_after_the_first_archive();
    let tuesday = source.archive("tuesday.bak");
    let (all, writes) = complete_restore(&tuesday, &source.realm);

    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        let (rig, faults) = failing_rig();
        faults.fail(writes - 8, NEVER);
        let _ = restore(&rig, &monday, RestoreMode::Skip);
        faults.fail(NEVER, NEVER);
        let before = rows(&rig, &source.realm);
        let error = restore(&rig, &tuesday, mode)
            .expect_err("refused")
            .to_string();
        assert!(
            error.contains("--mode overwrite") && error.contains("same archive"),
            "{error}"
        );
        assert_eq!(rows(&rig, &source.realm), before);
    }

    for write in (0..writes + 40).chain([NEVER]) {
        let (rig, faults) = failing_rig();
        faults.fail(writes - 8, NEVER);
        let _ = restore(&rig, &monday, RestoreMode::Skip);
        faults.fail(write, NEVER);
        if restore(&rig, &tuesday, RestoreMode::Overwrite).is_err() || write != NEVER {
            faults.fail(NEVER, NEVER);
            restore(&rig, &tuesday, RestoreMode::Overwrite).expect("repeat");
        }
        let now = rows(&rig, &source.realm);
        assert_eq!(
            (
                status(&rig, &source.realm),
                missing(&all, &now),
                missing(&now, &all)
            ),
            (Some(RealmStatus::Active), vec![], vec![]),
            "stopped at write {write}"
        );
        let ada = rig
            .identity
            .get_user(&source.realm, &source.ada)
            .expect("read")
            .expect("ada");
        assert_eq!(ada.status(), UserStatus::Disabled);
    }
}

#[test]
fn a_user_whose_second_factor_was_refused_is_not_written() {
    const REALM: &str = "00000000-0000-0000-0000-0000000000b8";
    let realm = RealmId::new(REALM.parse().expect("uuid"));
    let factor = serde_json::json!({
        "kind": "passkey",
        "user_id": "00000000-0000-0000-0000-000000000001",
        "credential": {
            "credential_id_b64": "not base64!",
            "cose_public_key_b64": "AQID",
            "algorithm": -7,
            "sign_count": 0,
            "discoverable": false,
            "rp_id": "example.com",
            "created_at": 1
        }
    });
    let tmp = TempDir::new().expect("tmpdir");
    let rig = make_rig();
    let empty = make_archive(&tmp, SLUG, REALM, "", &[], &[]);
    restore(&rig, &empty, RestoreMode::Skip).expect("live realm");
    let archive = make_test_archive_with(
        &tmp,
        SLUG,
        REALM,
        &[("mfa_factors.ndjson", &factor.to_string())],
    );

    let report = restore(&rig, &archive, RestoreMode::Skip).expect("restore");

    let is_there = |email: &str| {
        rig.identity
            .get_user_by_email(&realm, email)
            .expect("read")
            .is_some()
    };
    assert_eq!(
        (is_there("alice@example.com"), is_there("bob@example.com")),
        (false, true)
    );
    assert_eq!((report.users.created, report.users.errored), (1, 1));
    assert!(
        report
            .conflicts
            .iter()
            .any(|c| c.entity_type == "user" && c.identifier == "alice@example.com"),
        "{:?}",
        report.conflicts
    );
}

#[test]
fn an_overwritten_operator_is_never_there_without_the_second_factor() {
    let system = system_realm_id();
    let source = make_rig();
    let operator = source
        .identity
        .create_admin_user(&new_user("root@example.com"))
        .expect("operator");
    source
        .identity
        .import_mfa_factor(&system, &totp(operator.id()), false)
        .expect("factor");
    let dir = TempDir::new().expect("tmpdir");
    let archive = dir.path().join("system.bak");
    write_archive(&source, &system, &archive);

    let mut write = 0;
    loop {
        let (rig, faults) = failing_rig();
        restore(&rig, &archive, RestoreMode::Skip).expect("restore");
        faults.fail(write, NEVER);
        let _ = restore(&rig, &archive, RestoreMode::Overwrite);
        let done = faults.writes.load(Ordering::SeqCst) <= write;
        let there = rig
            .identity
            .get_user_by_email(&system, "root@example.com")
            .expect("read");
        if let Some(user) = there {
            assert!(
                rig.identity
                    .mfa_enabled(&system, user.id())
                    .expect("factor"),
                "stopped at write {write}"
            );
        } else {
            assert!(!done, "the operator is missing after a complete restore");
        }
        if done {
            return;
        }
        write += 1;
    }
}

#[test]
fn a_realm_deleted_during_its_restore_leaves_no_rows() {
    let source = Source::new();
    let archive = source.archive("a.bak");
    for delay in 0..20u64 {
        let (rig, _) = failing_rig();
        let deleted = std::thread::scope(|scope| {
            let restoring = scope.spawn(|| restore(&rig, &archive, RestoreMode::Skip));
            while status(&rig, &source.realm).is_none() {
                std::hint::spin_loop();
            }
            std::thread::sleep(std::time::Duration::from_micros(delay * 450));
            let archived = rig.identity.update_realm(
                &source.realm,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::Archived),
                    ..UpdateRealmRequest::default()
                },
            );
            archived.expect("archive");
            let deleted = rig.identity.delete_realm(&source.realm);
            restoring
                .join()
                .expect("restore thread")
                .expect("the restore was not disturbed");
            deleted
        });
        if let Err(e) = deleted {
            assert!(
                matches!(e, IdentityError::RealmRestoreRunning),
                "delay {delay}: {e}"
            );
            assert_eq!(
                status(&rig, &source.realm),
                Some(RealmStatus::Archived),
                "the restore keeps what the operator set"
            );
            rig.identity
                .delete_realm(&source.realm)
                .expect("the restore ended");
        }
        let left = rows(&rig, &source.realm);
        assert!(left.is_empty(), "delay {delay}: {:?}", left.keys());
    }
}

#[test]
fn a_restored_user_holds_everything_it_held_before() {
    let source = Source::new();
    let archive = source.archive("a.bak");
    let target = make_rig();
    restore(&target, &archive, RestoreMode::Skip).expect("restore");

    let before = rows(&source.rig, &source.realm);
    let after = rows(&target, &source.realm);
    assert_eq!(missing(&before, &after), Vec::<String>::new());
    assert_eq!(missing(&after, &before), Vec::<String>::new());
}

const LOW_COST_PASSWORD: &str = "seven grey herons on a tin roof";

fn archive_with_password_costs(memory: u32, time: u32) -> (TempDir, RealmId, UserId) {
    let source = make_rig_with(
        crate::storage::wal::SyncMode::None,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
    );
    let (realm, user) = realm_with_user(&source);
    source
        .identity
        .set_password(
            &realm,
            &user,
            &CleartextPassword::from_string(LOW_COST_PASSWORD.to_string()),
        )
        .expect("password");
    let mut stored = source
        .identity
        .get_realm(&realm)
        .expect("get")
        .expect("realm");
    stored.set_config(RealmConfig {
        password_memory_cost: Some(memory),
        password_time_cost: Some(time),
        ..stored.config().clone()
    });
    let row = serde_json::to_vec(&stored).expect("encode");
    source
        .storage
        .put(&system_realm_id(), &encode_realm_id(&realm), &row)
        .expect("a realm of an earlier version");
    let dir = TempDir::new().expect("tmpdir");
    write_archive(&source, &realm, &dir.path().join("a.bak"));
    (dir, realm, user)
}

fn restore_archive_in(dir: &TempDir, target: &TestRig) -> Result<ImportReport, BackupError> {
    let reader = BackupArchive::open(&dir.path().join("a.bak")).expect("open");
    let slug = reader.realms()[0].slug.clone();
    importer(target).import_realm(&slug, &reader, &opts_with_passphrase())
}

#[test]
fn password_costs_above_the_limit_are_refused_before_any_write() {
    for (memory, time, named) in [
        (1_048_577, 2, "password_memory_cost 1048577"),
        (19_456, u32::MAX, "password_time_cost 4294967295"),
    ] {
        let (dir, realm, _) = archive_with_password_costs(memory, time);
        let target = make_rig();

        let err = restore_archive_in(&dir, &target).expect_err("the setting is refused");

        let text = err.to_string();
        assert!(text.contains(SLUG) && text.contains(named), "{text}");
        assert!(target.identity.get_realm(&realm).expect("get").is_none());
    }
}

#[test]
fn password_costs_below_the_floor_are_raised_and_the_users_still_sign_in() {
    let (dir, realm, user) = archive_with_password_costs(8, 1);
    let target = make_rig();

    let report = restore_archive_in(&dir, &target).expect("restore");

    let config = target
        .identity
        .get_realm(&realm)
        .expect("get")
        .expect("realm")
        .config()
        .clone();
    assert_eq!(
        (config.password_memory_cost, config.password_time_cost),
        (Some(19_456), Some(2))
    );
    let said: Vec<&str> = report.conflicts.iter().map(|c| c.reason.as_str()).collect();
    assert!(
        matches!(said[..], [line] if line.contains("19456 KiB with time cost 2")),
        "{said:?}"
    );
    let password = CleartextPassword::from_string(LOW_COST_PASSWORD.to_string());
    assert!(target
        .identity
        .verify_password(&realm, &user, &password)
        .expect("verify"));
}
