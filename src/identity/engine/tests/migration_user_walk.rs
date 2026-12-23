use super::*;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::user_list_reads::counting_engine;
use crate::config::MigrateConflictPolicy;
use crate::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions,
};

fn migration_user_reads(users: u64) -> usize {
    let (_dir, counting, engine) = counting_engine();
    let src = create_test_realm(&engine);
    let dst = create_test_realm(&engine);
    for i in 0..users {
        engine
            .create_user(
                &src,
                &CreateUserRequest {
                    email: format!("u{i:05}@example.com"),
                    display_name: format!("User {i}"),
                    ..Default::default()
                },
            )
            .expect("create user");
    }
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let rbac = crate::rbac::EmbeddedRbacEngine::new(Arc::clone(&storage), clock);
    let opts = CrossRealmMigrateOptions {
        move_semantics: false,
        users: true,
        orgs: false,
        on_conflict: MigrateConflictPolicy::Skip,
    };

    counting.user_reads.store(0, Ordering::SeqCst);
    let report = execute_cross_realm_migration(
        &engine,
        &rbac,
        storage.as_ref(),
        &src,
        &dst,
        "walk-src",
        &opts,
    )
    .expect("migration");
    assert_eq!(report.migrated, users);
    counting.user_reads.load(Ordering::SeqCst)
}

#[test]
fn a_migration_reads_each_source_user_a_fixed_number_of_times() {
    let small = migration_user_reads(1_000);
    let large = migration_user_reads(2_000);
    assert!(large <= small * 2 + 100, "small {small}, large {large}");
    assert!(large <= 4 * 2_000, "large {large}");
}

#[test]
fn a_user_whose_factor_cannot_be_read_stays_in_the_source_and_is_tried_again() {
    let (_dir, counting, engine) = counting_engine();
    let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
    let src = create_test_realm(&engine);
    let dst = create_test_realm(&engine);
    let user = engine
        .create_user(
            &src,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    engine.enroll_totp(&src, user.id()).expect("enroll");
    let row = keys::encode_mfa_totp_key(user.id());
    let good = storage.get(&src, &row).expect("read").expect("factor row");
    storage.put(&src, &row, b"damaged").expect("damage the row");

    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let rbac = crate::rbac::EmbeddedRbacEngine::new(Arc::clone(&storage), clock);
    let run = || {
        execute_cross_realm_migration(
            &engine,
            &rbac,
            storage.as_ref(),
            &src,
            &dst,
            "src",
            &CrossRealmMigrateOptions::default(),
        )
        .expect("migrate")
    };

    let first = run();
    assert_eq!((first.migrated, first.failed), (0, 1));
    assert!(engine.get_user(&src, user.id()).expect("read").is_some());
    assert!(engine.get_user(&dst, user.id()).expect("read").is_none());

    storage.put(&src, &row, &good).expect("repair the row");
    let second = run();
    assert_eq!((second.migrated, second.failed), (1, 0));
    assert!(engine.get_user(&src, user.id()).expect("read").is_none());
    assert!(engine.get_user(&dst, user.id()).expect("read").is_some());
}
