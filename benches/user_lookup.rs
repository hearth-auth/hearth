use std::collections::BTreeMap;
use std::sync::Arc;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn setup_user() -> (
    tempfile::TempDir,
    EmbeddedIdentityEngine,
    RealmId,
    hearth::core::UserId,
    String,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
        IdentityConfig::default(),
        Arc::clone(&audit),
    )
    .expect("engine creation");
    let realm = RealmId::generate();

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create");

    let user_id = user.id().clone();
    let email = user.email().to_string();

    (dir, engine, realm, user_id, email)
}

fn bench_user_lookup_by_id(c: &mut Criterion) {
    let (_dir, engine, realm, user_id, _email) = setup_user();

    c.bench_function("identity_user_lookup_by_id", |b| {
        b.iter(|| {
            let result = engine.get_user(&realm, &user_id).expect("get");
            assert!(result.is_some());
        });
    });
}

fn bench_user_lookup_by_email(c: &mut Criterion) {
    let (_dir, engine, realm, _user_id, email) = setup_user();

    c.bench_function("identity_user_lookup_by_email", |b| {
        b.iter(|| {
            let result = engine.get_user_by_email(&realm, &email).expect("get");
            assert!(result.is_some());
        });
    });
}

fn bench_user_creation(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
        IdentityConfig::default(),
        Arc::clone(&audit),
    )
    .expect("engine creation");
    let realm = RealmId::generate();

    let mut group = c.benchmark_group("identity_user_creation");
    group.sample_size(10);

    let mut counter = 0u64;
    group.bench_function(BenchmarkId::new("create_user_with_argon2id", ""), |b| {
        b.iter(|| {
            counter += 1;
            let email = format!("bench-user-{counter}@example.com");
            let user = engine
                .create_user(
                    &realm,
                    &CreateUserRequest {
                        email: email.clone(),
                        display_name: "Bench User".to_string(),
                        first_name: String::new(),
                        last_name: String::new(),
                        attributes: BTreeMap::new(),
                    },
                )
                .expect("create");
            let password = CleartextPassword::from_string("BenchmarkP@ssw0rd!".to_string());
            engine
                .set_password(&realm, user.id(), &password)
                .expect("set_password");
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_user_lookup_by_id,
    bench_user_lookup_by_email,
    bench_user_creation
);
criterion_main!(benches);
