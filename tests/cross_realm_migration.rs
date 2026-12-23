use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::config::MigrateConflictPolicy;
use hearth::core::{Clock as _, SystemClock};
use hearth::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions,
};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, IdentityEngine, IdentityError,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, RoleScopeKind, Scope, Subject};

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
        users: true,
        orgs: true,
        on_conflict: MigrateConflictPolicy::Error,
    }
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

    let report = execute_cross_realm_migration(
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

    let report = execute_cross_realm_migration(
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

    let report = execute_cross_realm_migration(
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
        users: true,
        orgs: false,
        on_conflict: MigrateConflictPolicy::Error,
    };

    let report =
        execute_cross_realm_migration(identity, rbac, storage, &src, &dst, "orgstrip-src", &opts)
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

    let result = execute_cross_realm_migration(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "conflict-src",
        &CrossRealmMigrateOptions {
            move_semantics: true,
            users: true,
            orgs: true,
            on_conflict: MigrateConflictPolicy::Error,
        },
    );

    let conflict = result.expect_err("should fail when conflict exists");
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

    let report = execute_cross_realm_migration(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "skip-src",
        &CrossRealmMigrateOptions {
            move_semantics: true,
            users: true,
            orgs: true,
            on_conflict: MigrateConflictPolicy::Skip,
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
async fn progress_and_completion_markers_written() {
    use hearth::core::RealmId;

    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "markers-src");
    let dst = make_realm(identity, "markers-dst");
    let user = make_user(identity, &src, "judy@example.com");

    let report = execute_cross_realm_migration(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "markers-src",
        &default_opts(true),
    )
    .expect("migration should succeed");
    assert_eq!(report.migrated, 1);

    let sys = RealmId::new(uuid::Uuid::nil());

    let user_uuid = user.id().as_uuid();
    let progress_key = format!("config:migration:progress:markers-src:{user_uuid}").into_bytes();
    assert!(
        storage
            .get(&sys, &progress_key)
            .expect("storage get progress key")
            .is_some(),
        "per-user progress marker must be written after successful migration"
    );

    let completed_key = b"config:migration:completed:markers-src".to_vec();
    assert!(
        storage
            .get(&sys, &completed_key)
            .expect("storage get completion key")
            .is_some(),
        "completion marker must be written after all users are migrated"
    );
}

#[tokio::test]
async fn completed_migration_is_idempotent() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let identity = h.identity();
    let rbac = h.rbac();
    let storage = h.storage();

    let src = make_realm(identity, "idempotent-src");
    let dst = make_realm(identity, "idempotent-dst");

    make_user(identity, &src, "ivan@example.com");

    let r1 = execute_cross_realm_migration(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "idempotent-src",
        &default_opts(true),
    )
    .expect("first run");
    assert_eq!(r1.migrated, 1);

    let r2 = execute_cross_realm_migration(
        identity,
        rbac,
        storage,
        &src,
        &dst,
        "idempotent-src",
        &default_opts(true),
    )
    .expect("second run");
    assert_eq!(
        r2.migrated, 0,
        "second run should be a no-op due to completed marker"
    );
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

    execute_cross_realm_migration(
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
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = ring::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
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

        let report = execute_cross_realm_migration(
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
