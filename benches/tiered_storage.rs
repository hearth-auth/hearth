use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion};

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn setup_hot_tier(count: usize) -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();

    for i in 0..count {
        let key = format!("session:{i:08}");
        let value = format!("session-data-{i:08}-padding-to-realistic-size-xxxxxxxxxxxxx");
        engine
            .put(&realm, key.as_bytes(), value.as_bytes())
            .expect("put");
    }

    for i in 0..count {
        let key = format!("session:{i:08}");
        let _ = engine.get(&realm, key.as_bytes());
    }

    (dir, engine, realm)
}

fn bench_hot_tier_lookup(c: &mut Criterion) {
    let (_dir, engine, realm) = setup_hot_tier(1000);

    c.bench_function("tiered_hot_tier_lookup", |b| {
        let mut i = 0u64;
        b.iter(|| {
            let idx = (i % 1000) as usize;
            let key = format!("session:{idx:08}");
            let result = engine.get(&realm, key.as_bytes()).expect("get");
            assert!(result.is_some());
            i += 1;
        });
    });
}

fn bench_cold_to_hot_promotion(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        use hearth::storage::StorageConfig;
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        for i in 0u32..500 {
            let key = format!("cold:{i:08}");
            let value = format!("cold-data-{i:08}-padding-for-realistic-session-size-xxxxx");
            engine
                .put(&realm, key.as_bytes(), value.as_bytes())
                .expect("put");
        }
    }

    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = EmbeddedStorageEngine::open(config).expect("reopen");

    c.bench_function("tiered_cold_to_hot_promotion", |b| {
        let mut i = 0u64;
        b.iter(|| {
            let idx = (i % 500) as u32;
            let key = format!("cold:{idx:08}");
            let result = engine.get(&realm, key.as_bytes()).expect("get");
            assert!(result.is_some());
            i += 1;
        });
    });

    drop(dir);
}

fn bench_hot_tier_memory_footprint(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
    let realm = RealmId::generate();

    let entry_count = 10_000usize;
    for i in 0..entry_count {
        let key = format!("user:{i:08}");
        let value = "x".repeat(200);
        engine
            .put(&realm, key.as_bytes(), value.as_bytes())
            .expect("put");
    }

    c.bench_function("tiered_populate_and_read_10k", |b| {
        b.iter(|| {
            for i in 0..100 {
                let key = format!("user:{i:08}");
                let _ = engine.get(&realm, key.as_bytes());
            }
        });
    });
}

criterion_group!(
    benches,
    bench_hot_tier_lookup,
    bench_cold_to_hot_promotion,
    bench_hot_tier_memory_footprint
);
criterion_main!(benches);
