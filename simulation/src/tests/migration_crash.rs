use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::config::MigrateConflictPolicy;
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions,
};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const SRC_SLUG: &str = "sim-crash-src";
const N_USERS: usize = 100;
const CRASH_AFTER: usize = 50;

fn sys_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn user_primary_key(user_uuid: uuid::Uuid) -> Vec<u8> {
    format!("usr:id:{user_uuid}").into_bytes()
}

fn user_email_key(email: &str) -> Vec<u8> {
    format!("usr:email:{email}").into_bytes()
}

fn progress_key(src_slug: &str, user_uuid: uuid::Uuid) -> Vec<u8> {
    format!("config:migration:progress:{src_slug}:{user_uuid}").into_bytes()
}

fn completed_key(src_slug: &str) -> Vec<u8> {
    format!("config:migration:completed:{src_slug}").into_bytes()
}

fn open_engines(
    dir: &std::path::Path,
) -> (
    Arc<EmbeddedStorageEngine>,
    EmbeddedIdentityEngine,
    EmbeddedRbacEngine,
) {
    let config = StorageConfig::dev(dir.to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = EmbeddedIdentityEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig::default(),
        Arc::clone(&audit),
    )
    .expect("identity engine");
    let rbac = EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    );
    (storage, identity, rbac)
}

fn count_users_in_realm(storage: &dyn StorageEngine, realm: &RealmId) -> usize {
    let start = b"usr:id:".to_vec();
    let mut end = start.clone();
    *end.last_mut().expect("non-empty") += 1;
    storage.scan(realm, &start, &end).expect("scan users").len()
}

#[test]
fn simulation_crash_mid_migration_resumes_correctly() {
    let dir = tempfile::tempdir().expect("tempdir");

    let (storage, identity, _rbac) = open_engines(dir.path());

    let src = identity
        .create_realm(&CreateRealmRequest {
            name: SRC_SLUG.to_string(),
            config: None,
        })
        .expect("create src realm")
        .id()
        .clone();

    let dst = identity
        .create_realm(&CreateRealmRequest {
            name: "sim-crash-dst".to_string(),
            config: None,
        })
        .expect("create dst realm")
        .id()
        .clone();

    let mut users: Vec<(uuid::Uuid, String)> = Vec::new();
    for i in 0..N_USERS {
        let email = format!("simuser-{i}@crash.example.com");
        let user = identity
            .create_user(
                &src,
                &CreateUserRequest {
                    email: email.clone(),
                    display_name: format!("Sim User {i}"),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: Default::default(),
                },
            )
            .expect("create user");
        users.push((*user.id().as_uuid(), email));
    }

    let sys = sys_realm_id();
    for (user_uuid, email) in &users[..CRASH_AFTER] {
        let pk = user_primary_key(*user_uuid);
        let ek = user_email_key(email);

        let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if let Some(v) = storage.get(&src, &pk).expect("get primary") {
            batch.push((pk.clone(), v));
        }
        if let Some(v) = storage.get(&src, &ek).expect("get email") {
            batch.push((ek.clone(), v));
        }
        storage.put_batch(&dst, &batch).expect("copy to dst");

        storage.delete(&src, &pk).expect("delete src primary");
        storage.delete(&src, &ek).expect("delete src email");

        storage
            .put(&sys, &progress_key(SRC_SLUG, *user_uuid), b"done")
            .expect("write progress marker");
    }

    assert_eq!(count_users_in_realm(&*storage, &src), N_USERS - CRASH_AFTER);
    assert_eq!(count_users_in_realm(&*storage, &dst), CRASH_AFTER);
    assert!(storage
        .get(&sys, &completed_key(SRC_SLUG))
        .expect("check completed")
        .is_none());

    drop(identity);
    drop(_rbac);
    drop(storage);

    let (storage, identity, rbac) = open_engines(dir.path());

    let opts = CrossRealmMigrateOptions {
        move_semantics: true,
        users: true,
        orgs: true,
        on_conflict: MigrateConflictPolicy::Error,
    };

    let report = execute_cross_realm_migration(
        &identity as &dyn IdentityEngine,
        &rbac as &dyn RbacEngine,
        &*storage as &dyn StorageEngine,
        &src,
        &dst,
        SRC_SLUG,
        &opts,
    )
    .expect("resumed migration must not fail");

    assert_eq!(
        report.migrated,
        (N_USERS - CRASH_AFTER) as u64,
        "resumed run should migrate only the unfinished users"
    );

    assert_eq!(
        count_users_in_realm(&*storage, &dst),
        N_USERS,
        "destination must contain all {N_USERS} users after resume"
    );

    assert_eq!(
        count_users_in_realm(&*storage, &src),
        0,
        "source must be empty after move-semantics migration completes"
    );

    assert!(
        storage
            .get(&sys_realm_id(), &completed_key(SRC_SLUG))
            .expect("check completed")
            .is_some(),
        "completed marker must be written after full resume"
    );
}

#[test]
fn simulation_resume_skips_user_by_progress_marker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (storage, identity, rbac) = open_engines(dir.path());
    let sys = sys_realm_id();

    let src = identity
        .create_realm(&CreateRealmRequest {
            name: "sim-marker-src".to_string(),
            config: None,
        })
        .expect("create src realm")
        .id()
        .clone();
    let dst = identity
        .create_realm(&CreateRealmRequest {
            name: "sim-marker-dst".to_string(),
            config: None,
        })
        .expect("create dst realm")
        .id()
        .clone();

    let user = identity
        .create_user(
            &src,
            &CreateUserRequest {
                email: "marker@crash.example.com".to_string(),
                display_name: "Marker User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .expect("create user");
    let user_uuid = *user.id().as_uuid();
    let pk = user_primary_key(user_uuid);

    const SENTINEL: &[u8] = b"ALREADY_COPIED_SENTINEL";
    storage
        .put(&dst, &pk, SENTINEL)
        .expect("plant destination sentinel");
    storage
        .put(&sys, &progress_key(SRC_SLUG, user_uuid), b"done")
        .expect("write progress marker");

    assert!(
        storage.get(&src, &pk).expect("get src").is_some(),
        "user must still be present in source for the marker-skip path to be exercised"
    );

    let opts = CrossRealmMigrateOptions {
        move_semantics: true,
        users: true,
        orgs: true,
        on_conflict: MigrateConflictPolicy::Error,
    };
    let report = execute_cross_realm_migration(
        &identity as &dyn IdentityEngine,
        &rbac as &dyn RbacEngine,
        &*storage as &dyn StorageEngine,
        &src,
        &dst,
        SRC_SLUG,
        &opts,
    )
    .expect("resume must not fail");

    assert_eq!(
        report.migrated, 1,
        "the marker-skipped user must be counted as already migrated"
    );
    assert_eq!(
        storage.get(&dst, &pk).expect("get dst").as_deref(),
        Some(SENTINEL),
        "destination record must be left as-is — a re-migration would overwrite the sentinel"
    );
    assert!(
        storage.get(&src, &pk).expect("get src after").is_some(),
        "marker-skip must leave the untouched source record in place"
    );
}

#[test]
fn simulation_crash_mid_migration_record_intact() {
    let dir = tempfile::tempdir().expect("tempdir");

    let (storage, identity, rbac) = open_engines(dir.path());

    let src = identity
        .create_realm(&CreateRealmRequest {
            name: "sim-noop-src".to_string(),
            config: None,
        })
        .expect("create src realm")
        .id()
        .clone();

    let dst = identity
        .create_realm(&CreateRealmRequest {
            name: "sim-noop-dst".to_string(),
            config: None,
        })
        .expect("create dst realm")
        .id()
        .clone();

    for i in 0..10 {
        identity
            .create_user(
                &src,
                &CreateUserRequest {
                    email: format!("noop-{i}@crash.example.com"),
                    display_name: format!("Noop {i}"),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: Default::default(),
                },
            )
            .expect("create user");
    }

    let opts = CrossRealmMigrateOptions {
        move_semantics: true,
        users: true,
        orgs: true,
        on_conflict: MigrateConflictPolicy::Error,
    };

    let r1 = execute_cross_realm_migration(
        &identity as &dyn IdentityEngine,
        &rbac as &dyn RbacEngine,
        &*storage as &dyn StorageEngine,
        &src,
        &dst,
        "sim-noop-src",
        &opts,
    )
    .expect("first migration");
    assert_eq!(r1.migrated, 10);

    drop(identity);
    drop(rbac);
    drop(storage);
    let (storage, identity, rbac) = open_engines(dir.path());

    let r2 = execute_cross_realm_migration(
        &identity as &dyn IdentityEngine,
        &rbac as &dyn RbacEngine,
        &*storage as &dyn StorageEngine,
        &src,
        &dst,
        "sim-noop-src",
        &opts,
    )
    .expect("second migration (no-op)");

    assert_eq!(r2.migrated, 0, "no-op run must report zero migrated");

    assert_eq!(count_users_in_realm(&*storage, &dst), 10);
}
