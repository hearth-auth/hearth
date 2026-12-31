use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::config::MigrateConflictPolicy;
use hearth::core::{Clock as _, RealmId, SystemClock, UserId};
use hearth::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions, CrossRealmMigrationError,
    CrossRealmMigrationReport,
};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, IdentityEngine, IdentityError,
    ImportUserRequest, RealmStatus, SessionContext, UpdateRealmRequest, UserStatus,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, RoleScopeKind, Scope, Subject};
use hearth::storage::{ScanEntry, StorageEngine, StorageError};
use std::sync::atomic::{AtomicUsize, Ordering};

fn seed_password(user_id: &hearth::core::UserId) -> String {
    format!("Mig-{}-Aa1!", user_id.as_uuid())
}

fn make_realm(identity: &dyn IdentityEngine, name: &str) -> hearth::core::RealmId {
    identity
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: None,
        })
        .unwrap_or_else(|_| panic!("create realm {name}"))
        .id()
        .clone()
}

fn make_user(
    identity: &dyn IdentityEngine,
    realm: &hearth::core::RealmId,
    email: &str,
) -> hearth::identity::User {
    identity
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Test".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap_or_else(|_| panic!("create user {email}"))
}

fn set_password(
    identity: &dyn IdentityEngine,
    realm: &hearth::core::RealmId,
    user_id: &hearth::core::UserId,
    password: &str,
) {
    identity
        .set_password(
            realm,
            user_id,
            &CleartextPassword::from_string(password.to_string()),
        )
        .expect("set password");
}

fn default_opts(move_semantics: bool) -> CrossRealmMigrateOptions {
    CrossRealmMigrateOptions {
        move_semantics,
        orgs: true,
        on_conflict: MigrateConflictPolicy::Error,
        ..CrossRealmMigrateOptions::default()
    }
}

fn migrate(
    identity: &dyn IdentityEngine,
    rbac: &dyn hearth::rbac::RbacEngine,
    storage: &dyn StorageEngine,
    src: &RealmId,
    dst: &RealmId,
    slug: &str,
    opts: &CrossRealmMigrateOptions,
) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
    let source = identity.get_realm(src).expect("read").expect("source");
    let set_status = |status| {
        let change = UpdateRealmRequest {
            status: Some(status),
            ..Default::default()
        };
        identity.update_realm(src, &change).expect("status");
    };
    let suspend = opts.move_semantics && source.status() == RealmStatus::Active;
    if suspend {
        set_status(RealmStatus::Suspended);
    }
    let report = execute_cross_realm_migration(identity, rbac, storage, src, dst, slug, opts);
    if suspend {
        set_status(RealmStatus::Active);
    }
    report
}

#[tokio::test]
async fn move_copies_users_and_deletes_source() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "migration-move-src");
    let dst = make_realm(identity, "migration-move-dst");

    let user = make_user(identity, &src, "alice@example.com");
    let password = seed_password(user.id());
    set_password(identity, &src, user.id(), &password);

    let report = migrate(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "migration-move-src",
        &default_opts(true),
    )
    .expect("migration should succeed");

    assert_eq!(report.migrated, 1);
    assert_eq!(report.skipped, 0);

    let dst_user = identity
        .get_user(&dst, user.id())
        .expect("get dst user")
        .expect("user should be in dst realm");
    assert_eq!(dst_user.email(), "alice@example.com");

    let ok = identity
        .verify_password(
            &dst,
            user.id(),
            &CleartextPassword::from_string(password.clone()),
        )
        .expect("verify dst password");
    assert!(ok, "password should verify in destination realm");

    let src_user = identity.get_user(&src, user.id()).expect("get src user");
    assert!(
        src_user.is_none(),
        "user should be removed from source after move"
    );

    let email_key = "usr:email:alice@example.com".to_string();
    let src_email = storage
        .get(&src, email_key.as_bytes())
        .expect("storage get");
    assert!(
        src_email.is_none(),
        "email index must be removed from source"
    );

    let sort_keys = |realm| {
        storage
            .scan_keys(
                realm,
                b"usr:sort:",
                &hearth::storage::prefix_scan_end(b"usr:sort:"),
            )
            .expect("scan sort index")
            .len()
    };
    assert_eq!(sort_keys(&src), 0, "sort index entries left in the source");
    assert_eq!(sort_keys(&dst), 7, "sort index entries in the destination");
}

#[tokio::test]
async fn copy_leaves_source_intact() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "migration-copy-src");
    let dst = make_realm(identity, "migration-copy-dst");

    let user = make_user(identity, &src, "bob@example.com");
    let password = seed_password(user.id());
    set_password(identity, &src, user.id(), &password);

    let report = migrate(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "migration-copy-src",
        &default_opts(false),
    )
    .expect("copy should succeed");

    assert_eq!(report.migrated, 1);

    assert!(identity
        .get_user(&dst, user.id())
        .expect("dst get")
        .is_some());

    assert!(
        identity
            .get_user(&src, user.id())
            .expect("src get")
            .is_some(),
        "user must remain in source after copy"
    );
}

#[tokio::test]
async fn rbac_assignments_translated_by_role_name() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "rbac-src");
    let dst = make_realm(identity, "rbac-dst");

    let src_role = rbac
        .create_role(
            &src,
            &CreateRoleRequest {
                name: "editor".to_string(),
                description: Some("Editor role".to_string()),
                permissions: vec![],
                scope_kind: RoleScopeKind::Realm,
                parent_roles: vec![],
            },
        )
        .expect("create src role");
    let dst_role = rbac
        .create_role(
            &dst,
            &CreateRoleRequest {
                name: "editor".to_string(),
                description: Some("Editor role".to_string()),
                permissions: vec![],
                scope_kind: RoleScopeKind::Realm,
                parent_roles: vec![],
            },
        )
        .expect("create dst role");

    let user = make_user(identity, &src, "carol@example.com");

    rbac.assign_role(
        &src,
        &AssignRoleRequest {
            role_id: src_role.id,
            subject: Subject::User(user.id().clone()),
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign src role");

    let report = migrate(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "rbac-src",
        &default_opts(true),
    )
    .expect("migration should succeed");

    assert_eq!(report.role_assignments_translated, 1);
    assert_eq!(report.role_assignments_skipped, 0);

    let dst_assignments = rbac
        .list_user_assignments(&dst, user.id())
        .expect("list dst assignments");
    assert!(
        dst_assignments.iter().any(|a| a.role_id == dst_role.id),
        "user should have the translated editor role in destination"
    );
}

#[tokio::test]
async fn org_scoped_assignments_stripped_when_orgs_false() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "orgstrip-src");
    let dst = make_realm(identity, "orgstrip-dst");

    let src_role = rbac
        .create_role(
            &src,
            &CreateRoleRequest {
                name: "member".to_string(),
                description: None,
                permissions: vec![],
                scope_kind: RoleScopeKind::Realm,
                parent_roles: vec![],
            },
        )
        .expect("create role");
    rbac.create_role(
        &dst,
        &CreateRoleRequest {
            name: "member".to_string(),
            description: None,
            permissions: vec![],
            scope_kind: RoleScopeKind::Realm,
            parent_roles: vec![],
        },
    )
    .expect("create dst role");

    let org_id = hearth::core::OrganizationId::generate();

    let user = make_user(identity, &src, "dave@example.com");

    rbac.assign_role(
        &src,
        &AssignRoleRequest {
            role_id: src_role.id,
            subject: Subject::User(user.id().clone()),
            scope: Scope::Org { org_id },
            assigned_by: None,
        },
    )
    .expect("assign org-scoped role");

    let opts = CrossRealmMigrateOptions {
        move_semantics: true,
        orgs: false,
        on_conflict: MigrateConflictPolicy::Error,
        ..CrossRealmMigrateOptions::default()
    };

    let report = migrate(identity, rbac, storage, &src, &dst, "orgstrip-src", &opts)
        .expect("migration should succeed");

    assert_eq!(
        report.role_assignments_skipped, 1,
        "org-scoped assignment should be skipped"
    );
    assert_eq!(report.role_assignments_translated, 0);
}

#[tokio::test]
async fn on_conflict_error_fails_with_conflict_list() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "conflict-src");
    let dst = make_realm(identity, "conflict-dst");

    make_user(identity, &src, "eve@example.com");
    make_user(identity, &src, "frank@example.com");
    make_user(identity, &dst, "eve@example.com");

    let result = migrate(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "conflict-src",
        &CrossRealmMigrateOptions {
            move_semantics: true,
            orgs: true,
            on_conflict: MigrateConflictPolicy::Error,
            ..CrossRealmMigrateOptions::default()
        },
    );

    let Err(CrossRealmMigrationError::Conflict(conflict)) = result else {
        panic!("should fail when conflict exists: {result:?}");
    };
    assert!(conflict.emails.contains(&"eve@example.com".to_string()));
    assert!(!conflict.emails.contains(&"frank@example.com".to_string()));
}

#[tokio::test]
async fn on_conflict_skip_migrates_non_conflicting() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "skip-src");
    let dst = make_realm(identity, "skip-dst");

    let conflicting = make_user(identity, &src, "grace@example.com");
    let non_conflicting = make_user(identity, &src, "heidi@example.com");

    make_user(identity, &dst, "grace@example.com");

    let report = migrate(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "skip-src",
        &CrossRealmMigrateOptions {
            move_semantics: true,
            orgs: true,
            on_conflict: MigrateConflictPolicy::Skip,
            ..CrossRealmMigrateOptions::default()
        },
    )
    .expect("skip policy should not return Err");

    assert_eq!(report.skipped, 1, "conflicting user should be skipped");
    assert_eq!(
        report.migrated, 1,
        "non-conflicting user should be migrated"
    );

    assert!(
        identity
            .get_user(&dst, non_conflicting.id())
            .expect("get heidi dst")
            .is_some(),
        "heidi should be in destination"
    );

    let dst_grace = identity
        .get_user_by_email(&dst, "grace@example.com")
        .expect("get grace dst")
        .expect("grace should still be in dst");
    assert_ne!(dst_grace.id(), conflicting.id());
}

#[tokio::test]
async fn a_finished_move_leaves_no_row_about_the_user_and_can_run_again() {
    let m = Move::new(MigrateConflictPolicy::Error).await;
    assert_eq!(m.run().migrated, 1);
    let key = format!("config:migration:progress:old-portal:{}", m.user.as_uuid());
    let row =
        m.h.storage()
            .get(&RealmId::new(uuid::Uuid::nil()), key.as_bytes())
            .expect("read");
    assert_eq!(row, None);

    let late = make_user(m.h.identity(), &m.src, "late@example.com");
    let second = m.run();

    assert_eq!((second.migrated, second.next), (1, None));
    let moved = m.h.identity().get_user(&m.dst, late.id()).expect("read");
    assert_eq!(moved.expect("moved").email(), "late@example.com");
}

fn search_forward_keys(
    storage: &dyn hearth::storage::StorageEngine,
    realm: &hearth::core::RealmId,
) -> usize {
    let prefix = b"usr:srch:fwd:";
    let end = hearth::storage::prefix_scan_end(prefix);
    storage
        .scan_keys(realm, prefix, &end)
        .expect("scan forward keys")
        .len()
}

#[tokio::test]
async fn a_move_takes_the_user_out_of_the_source_search_index() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let storage = h.storage();

    let src = make_realm(identity, "migration-search-src");
    let dst = make_realm(identity, "migration-search-dst");
    make_user(identity, &src, "searchable@example.com");
    identity.merge_search_index(&src, 1_024).expect("merge src");
    assert_eq!(search_forward_keys(storage, &src), 1, "the user is indexed");

    migrate(
        identity,
        h.rbac(),
        storage,
        &src,
        &dst,
        "migration-search-src",
        &default_opts(true),
    )
    .expect("migration should succeed");
    identity.merge_search_index(&src, 1_024).expect("merge src");
    identity.merge_search_index(&dst, 1_024).expect("merge dst");

    assert_eq!(
        search_forward_keys(storage, &src),
        0,
        "the moved user stays in the source search index"
    );
    assert_eq!(
        search_forward_keys(storage, &dst),
        1,
        "the moved user is not in the destination search index"
    );
}

fn totp_code(secret: &[u8], unix_secs: u64) -> String {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

fn unix_now() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).expect("after 1970")
}

#[tokio::test]
async fn an_authenticator_app_keeps_working_in_the_destination_realm() {
    for move_semantics in [true, false] {
        let h = common::TestHarness::in_process().await.expect("harness");
        let identity = h.identity();
        let src = make_realm(identity, "totp-src");
        let dst = make_realm(identity, "totp-dst");
        let user = make_user(identity, &src, "alice@example.com");
        let enrollment = identity.enroll_totp(&src, user.id()).expect("enroll");
        let secret = data_encoding::BASE32_NOPAD
            .decode(enrollment.secret_base32.as_bytes())
            .expect("base32");
        let now = unix_now();
        identity
            .verify_totp_enrollment(&src, user.id(), &totp_code(&secret, now))
            .expect("confirm");
        let codes = enrollment.recovery_codes.as_slice();
        identity
            .verify_recovery_code(&src, user.id(), &codes[0])
            .expect("use one recovery code in the source realm");

        let report = migrate(
            identity,
            h.rbac(),
            h.storage(),
            &src,
            &dst,
            "totp-src",
            &default_opts(move_semantics),
        )
        .expect("migrate");

        assert_eq!(report.migrated, 1);
        assert!(identity.mfa_enabled(&dst, user.id()).expect("status"));
        assert!(
            matches!(
                identity.verify_recovery_code(&dst, user.id(), &codes[0]),
                Err(IdentityError::InvalidMfaCode)
            ),
            "a recovery code used in the source stays used"
        );
        assert!(
            matches!(
                identity.verify_totp(&dst, user.id(), &totp_code(&secret, now)),
                Err(IdentityError::InvalidMfaCode)
            ),
            "a code used in the source stays used"
        );
        identity
            .verify_recovery_code(&dst, user.id(), &codes[1])
            .expect("an unused recovery code works");
        identity
            .verify_totp(&dst, user.id(), &totp_code(&secret, now + 30))
            .expect("a code of the same app works");
        assert_eq!(
            identity.mfa_enabled(&src, user.id()).expect("source"),
            !move_semantics
        );
    }
}

#[tokio::test]
async fn a_recovery_code_claimed_just_before_the_move_stays_used() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let src = make_realm(identity, "claim-src");
    let dst = make_realm(identity, "claim-dst");
    let user = make_user(identity, &src, "alice@example.com");
    let enrollment = identity.enroll_totp(&src, user.id()).expect("enroll");
    let secret = data_encoding::BASE32_NOPAD
        .decode(enrollment.secret_base32.as_bytes())
        .expect("base32");
    identity
        .verify_totp_enrollment(&src, user.id(), &totp_code(&secret, unix_now()))
        .expect("confirm");
    let row = format!("mfa:totp:{}", user.id().as_uuid()).into_bytes();
    let before_use = h.storage().get(&src, &row).expect("read").expect("row");
    let code = &enrollment.recovery_codes.as_slice()[0];
    identity
        .verify_recovery_code(&src, user.id(), code)
        .expect("use the code");
    h.storage()
        .put(&src, &row, &before_use)
        .expect("only the claim says that the code is used");

    migrate(
        identity,
        h.rbac(),
        h.storage(),
        &src,
        &dst,
        "claim-src",
        &default_opts(true),
    )
    .expect("migrate");

    assert!(matches!(
        identity.verify_recovery_code(&dst, user.id(), code),
        Err(IdentityError::InvalidMfaCode)
    ));
}

struct KilledAfter<'a> {
    storage: &'a dyn StorageEngine,
    writes_left: AtomicUsize,
}

impl KilledAfter<'_> {
    fn count_write(&self) {
        if self.writes_left.fetch_sub(1, Ordering::SeqCst) == 1 {
            std::panic::panic_any("killed");
        }
    }
}

impl StorageEngine for KilledAfter<'_> {
    fn write_window(&self) -> std::time::Duration {
        self.storage.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.storage.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.storage.put(realm, key, value)?;
        self.count_write();
        Ok(())
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.storage.delete(realm, key)?;
        self.count_write();
        Ok(())
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.storage.scan(realm, start, end)
    }

    fn put_batch(
        &self,
        realm: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.storage.put_batch(realm, entries)?;
        self.count_write();
        Ok(())
    }

    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.storage.write_batch(realm, puts, deletes)?;
        self.count_write();
        Ok(())
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.storage.list_realms()
    }

    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.storage.begin_snapshot_restore(id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.storage.complete_snapshot_restore()
    }
}

struct Move {
    h: common::TestHarness,
    src: RealmId,
    dst: RealmId,
    user: UserId,
    opts: CrossRealmMigrateOptions,
}

impl Move {
    async fn new(on_conflict: MigrateConflictPolicy) -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let src = make_realm(h.identity(), "old-portal");
        let dst = make_realm(h.identity(), "new-portal");
        let user = make_user(h.identity(), &src, "alice@example.com")
            .id()
            .clone();
        set_password(h.identity(), &src, &user, &seed_password(&user));
        for realm in [&src, &dst] {
            let role = h
                .rbac()
                .create_role(
                    realm,
                    &CreateRoleRequest {
                        name: "billing".to_string(),
                        description: None,
                        permissions: Vec::new(),
                        parent_roles: Vec::new(),
                        scope_kind: RoleScopeKind::Realm,
                    },
                )
                .expect("create role");
            if realm == &src {
                h.rbac()
                    .assign_role(
                        &src,
                        &AssignRoleRequest {
                            role_id: role.id,
                            subject: Subject::User(user.clone()),
                            scope: Scope::Realm,
                            assigned_by: None,
                        },
                    )
                    .expect("assign role");
            }
        }
        Self {
            h,
            src,
            dst,
            user,
            opts: CrossRealmMigrateOptions {
                on_conflict,
                ..default_opts(true)
            },
        }
    }

    fn run(&self) -> CrossRealmMigrationReport {
        self.run_on(self.h.storage()).expect("no conflict")
    }

    fn run_on(
        &self,
        storage: &dyn StorageEngine,
    ) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
        migrate(
            self.h.identity(),
            self.h.rbac(),
            storage,
            &self.src,
            &self.dst,
            "old-portal",
            &self.opts,
        )
    }

    fn killed_after(&self, writes: usize) -> bool {
        let storage = KilledAfter {
            storage: self.h.storage(),
            writes_left: AtomicUsize::new(writes),
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.run_on(&storage))).is_err()
    }

    fn roles_in_destination(&self) -> usize {
        self.h
            .rbac()
            .list_user_assignments(&self.dst, &self.user)
            .expect("list roles")
            .len()
    }

    fn assert_moved(&self, when: &str) {
        let identity = self.h.identity();
        assert_eq!(
            identity.get_user(&self.src, &self.user).expect("source"),
            None,
            "{when}"
        );
        let password = CleartextPassword::from_string(seed_password(&self.user));
        assert!(
            identity
                .verify_password(&self.dst, &self.user, &password)
                .expect("verify"),
            "{when}"
        );
    }
}

#[tokio::test]
async fn a_move_that_was_interrupted_anywhere_is_finished_by_the_next_run() {
    for policy in [MigrateConflictPolicy::Error, MigrateConflictPolicy::Skip] {
        let mut writes = 1;
        loop {
            let m = Move::new(policy).await;
            let killed = m.killed_after(writes);
            let report = m.run();
            let when = format!("{policy:?}, killed after write {writes}");
            assert_eq!((report.skipped, report.failed), (0, 0), "{when}");
            m.assert_moved(&when);
            assert_eq!(m.roles_in_destination(), 1, "{when}");
            if !killed {
                break;
            }
            writes += 1;
        }
        assert!(writes > 3, "the move was interrupted {} times", writes - 1);
    }
}

#[tokio::test]
async fn a_retry_does_not_give_back_a_role_that_was_removed_in_the_destination() {
    let m = Move::new(MigrateConflictPolicy::Error).await;
    let destination_markers_and_user_row = 4;
    assert!(m.killed_after(destination_markers_and_user_row));
    let source = m.h.identity().get_user(&m.src, &m.user).expect("read");
    assert!(source.is_some(), "killed before the source is cleaned");
    let assigned = m.h.rbac().list_user_assignments(&m.dst, &m.user);
    for assignment in assigned.expect("list roles") {
        m.h.rbac()
            .unassign_role(&m.dst, &assignment.id)
            .expect("an administrator removes the role");
    }

    assert_eq!(m.run().migrated, 1);

    m.assert_moved("after the retry");
    assert_eq!(m.roles_in_destination(), 0);
}

#[tokio::test]
async fn an_account_with_the_same_id_that_the_move_did_not_create_is_a_conflict() {
    for policy in [MigrateConflictPolicy::Error, MigrateConflictPolicy::Skip] {
        let m = Move::new(policy).await;
        let identity = m.h.identity();
        identity
            .import_user(
                &m.dst,
                &ImportUserRequest {
                    id: Some(m.user.clone()),
                    email: "someone-else@example.com".to_string(),
                    display_name: "Someone Else".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    status: UserStatus::Active,
                    credential: None,
                    attributes: BTreeMap::new(),
                    restored: None,
                },
            )
            .expect("import");

        match (policy, m.run_on(m.h.storage())) {
            (MigrateConflictPolicy::Error, Err(CrossRealmMigrationError::Conflict(conflict))) => {
                assert_eq!(conflict.emails, ["alice@example.com"]);
            }
            (MigrateConflictPolicy::Skip, Ok(report)) => assert_eq!(report.skipped, 1),
            (_, other) => panic!("{policy:?}: {other:?}"),
        }
        for (realm, email) in [
            (&m.src, "alice@example.com"),
            (&m.dst, "someone-else@example.com"),
        ] {
            let user = identity.get_user(realm, &m.user).expect("read");
            assert_eq!(user.expect("still there").email(), email, "{policy:?}");
        }
    }
}

#[tokio::test]
async fn a_moved_user_has_no_session_or_refresh_token_in_the_source_realm() {
    for archived in [false, true] {
        let m = Move::new(MigrateConflictPolicy::Error).await;
        let identity = m.h.identity();
        let session = identity
            .create_session(&m.src, &m.user, &SessionContext::default())
            .expect("session");
        let tokens = identity
            .issue_tokens(&m.src, &m.user, session.id())
            .expect("tokens");
        let set_status = |status| {
            let change = UpdateRealmRequest {
                status: Some(status),
                ..Default::default()
            };
            identity.update_realm(&m.src, &change).expect("status");
        };
        if archived {
            set_status(RealmStatus::Archived);
        }

        assert_eq!(m.run().migrated, 1);

        m.assert_moved("after the move");
        set_status(RealmStatus::Active);
        assert_eq!(
            identity.get_session(&m.src, session.id()).expect("read"),
            None
        );
        let refreshed = identity.refresh_tokens(&m.src, tokens.refresh_token(), None, None);
        assert!(
            matches!(refreshed, Err(IdentityError::InvalidToken)),
            "archived {archived}: {:?}",
            refreshed.err()
        );
    }
}

#[tokio::test]
async fn the_history_has_one_entry_for_each_run_and_not_for_each_round() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let src = make_realm(identity, "history-src");
    let dst = make_realm(identity, "history-dst");
    for name in ["ann", "ben", "cat"] {
        make_user(identity, &src, &format!("{name}@example.com"));
    }
    let run = |limit| {
        let mut opts = CrossRealmMigrateOptions {
            limit,
            ..default_opts(false)
        };
        opts.on_conflict = MigrateConflictPolicy::Skip;
        loop {
            let round = identity.move_realm_users(&src, &dst, &opts).expect("round");
            let Some(next) = round.next else { break };
            opts.after = Some(next);
        }
    };

    run(1);
    make_user(identity, &src, "dan@example.com");
    run(100);

    let history = identity.realm_move_history().expect("history");
    let counts: Vec<u64> = history.iter().map(|run| run.users_migrated).collect();
    assert_eq!(counts, [4, 3], "{history:?}");

    for _ in 0..30 {
        run(100);
    }
    let history = identity.realm_move_history().expect("history");
    assert_eq!(history.len(), 20, "the newest runs are kept");
    assert!(history.iter().all(|run| run.users_migrated == 4));
}
