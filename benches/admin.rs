use std::collections::BTreeMap;
use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const USER_COUNT: usize = 10_000;
const PAGE_SIZE: usize = 100;

fn setup_admin() -> (tempfile::TempDir, EmbeddedIdentityEngine, RealmId) {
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

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "bench-admin-realm".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    for i in 0..USER_COUNT {
        engine
            .create_user(
                &realm_id,
                &CreateUserRequest {
                    email: format!("user-{i:05}@bench.example.com"),
                    display_name: format!("Bench User {i}"),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");
    }

    (dir, engine, realm_id)
}

fn bench_admin_list_users_page(c: &mut Criterion) {
    let (_dir, engine, realm_id) = setup_admin();

    let mid_offset = (USER_COUNT / PAGE_SIZE / 2 * PAGE_SIZE) as u64;

    c.bench_function("admin_list_users_page_mid", |b| {
        b.iter(|| {
            let page = engine
                .list_users(
                    &realm_id,
                    &hearth::core::PageRequest::new(
                        mid_offset,
                        u32::try_from(PAGE_SIZE).expect("page size fits u32"),
                    ),
                )
                .expect("list_users");
            assert_eq!(page.items.len(), PAGE_SIZE);
        });
    });
}

fn bench_admin_list_users_full_walk(c: &mut Criterion) {
    let (_dir, engine, realm_id) = setup_admin();

    c.bench_function("admin_list_users_full_walk", |b| {
        b.iter(|| {
            let mut offset = 0u64;
            let mut total = 0usize;
            loop {
                let page = engine
                    .list_users(
                        &realm_id,
                        &hearth::core::PageRequest::new(
                            offset,
                            u32::try_from(PAGE_SIZE).expect("page size fits u32"),
                        ),
                    )
                    .expect("list_users");
                let n = page.items.len();
                total += n;
                if n == 0 || offset + n as u64 >= page.total {
                    break;
                }
                offset += n as u64;
            }
            assert_eq!(total, USER_COUNT);
        });
    });
}

criterion_group!(
    benches,
    bench_admin_list_users_page,
    bench_admin_list_users_full_walk
);
criterion_main!(benches);
