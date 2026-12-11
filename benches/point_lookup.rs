use std::time::{Duration, Instant};

use criterion::{black_box, criterion_group, Criterion};

use hearth::core::RealmId;
use hearth::storage::wal::SyncMode;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const HOT_TIER_CAPACITY: usize = 100_000;

const HOT_WARM_COUNT: usize = 1_000;

const COLD_HOT_TIER_CAPACITY: usize = 1_000;

const VALUE_SIZE: usize = 256;

const SAMPLES: usize = 5_000;

const WARMUP: usize = 200;

const HOT_P99_CEILING: Duration = Duration::from_micros(100);

const COLD_P99_CEILING: Duration = Duration::from_millis(5);

const COLD_SCALE_LIMIT: f64 = 20.0;

const SEED_BATCH_SIZE: usize = 5_000;

const REALM_SIZES: [usize; 3] = [10_000, 100_000, 500_000];

fn open_engine(hot_capacity: usize) -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::production(
        dir.path().to_path_buf(),
        64 * 1024 * 1024,
        4 * 1024 * 1024,
        hot_capacity,
    );
    config.dev_mode = true;
    config.wal_config.sync_mode = SyncMode::None;
    config.compaction.enabled = false;
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    (dir, engine, realm)
}

fn make_key(i: usize) -> Vec<u8> {
    format!("usr:{i:016}").into_bytes()
}

fn pre_gen_keys(count: usize) -> Vec<Vec<u8>> {
    (0..count).map(make_key).collect()
}

fn make_value() -> Vec<u8> {
    vec![0x42u8; VALUE_SIZE]
}

fn populate(engine: &EmbeddedStorageEngine, realm: &RealmId, count: usize) {
    let value = make_value();
    let entries: Vec<(Vec<u8>, Vec<u8>)> =
        (0..count).map(|i| (make_key(i), value.clone())).collect();
    for chunk in entries.chunks(SEED_BATCH_SIZE) {
        engine.put_batch(realm, chunk).expect("put_batch");
    }
}

fn warm_hot_tier(engine: &EmbeddedStorageEngine, realm: &RealmId, keys: &[Vec<u8>]) {
    for key in keys {
        let _ = engine.get(realm, key);
    }
}

fn measure(
    engine: &EmbeddedStorageEngine,
    realm: &RealmId,
    keys: &[Vec<u8>],
    samples: usize,
) -> Vec<Duration> {
    let n = keys.len();
    for i in 0..WARMUP {
        let _ = black_box(engine.get(realm, black_box(&keys[i % n])).expect("get"));
    }
    let mut times = Vec::with_capacity(samples);
    for i in 0..samples {
        let key = &keys[i % n];
        let t = Instant::now();
        let _ = black_box(engine.get(realm, black_box(key)).expect("get"));
        times.push(t.elapsed());
    }
    times
}

fn p50_p99(mut samples: Vec<Duration>) -> (Duration, Duration) {
    samples.sort_unstable();
    let p50 = samples[samples.len() / 2];
    let p99 = samples[samples.len() * 99 / 100];
    (p50, p99)
}

#[allow(clippy::too_many_lines)]
fn gate_flat_latency() {
    println!("=== point_lookup gate: measuring hot-tier hit latency ===");

    let mut hot_p99s: Vec<(usize, Duration)> = Vec::new();

    for &user_count in &REALM_SIZES {
        let (_dir, engine, realm) = open_engine(HOT_TIER_CAPACITY);
        populate(&engine, &realm, user_count);
        let warm_keys = pre_gen_keys(HOT_WARM_COUNT);
        warm_hot_tier(&engine, &realm, &warm_keys);

        let times = measure(&engine, &realm, &warm_keys, SAMPLES);
        let (p50, p99) = p50_p99(times);
        println!(
            "  hot-tier hit {:>7}k users  p50={p50:?}  p99={p99:?}",
            user_count / 1_000,
        );

        assert!(
            p99 <= HOT_P99_CEILING,
            "hot-tier p99 {p99:?} at {user_count} users exceeds ceiling {HOT_P99_CEILING:?} — \
             expected O(1) EpochCell read; see benches/point_lookup.rs for threshold rationale"
        );
        hot_p99s.push((user_count, p99));
    }

    println!("=== point_lookup gate: measuring cold (SST) read latency ===");

    let mut cold_p99s: Vec<(usize, Duration)> = Vec::new();

    for &user_count in &REALM_SIZES {
        let (_dir, engine, realm) = open_engine(COLD_HOT_TIER_CAPACITY);
        populate(&engine, &realm, user_count);
        let keys = pre_gen_keys(user_count);

        let times = measure(&engine, &realm, &keys, SAMPLES);
        let (p50, p99) = p50_p99(times);
        println!(
            "  cold random  {:>7}k users  p50={p50:?}  p99={p99:?}",
            user_count / 1_000,
        );

        assert!(
            p99 <= COLD_P99_CEILING,
            "cold-read p99 {p99:?} at {user_count} users exceeds ceiling {COLD_P99_CEILING:?} — \
             expected O(k·log n) SST fan-out; see benches/point_lookup.rs for threshold rationale"
        );
        cold_p99s.push((user_count, p99));
    }

    let cold_p99_small = cold_p99s[0].1;
    let cold_p99_large = cold_p99s[2].1;
    let small_size = cold_p99s[0].0;
    let large_size = cold_p99s[2].0;

    if cold_p99_small > Duration::ZERO {
        let ratio = cold_p99_large.as_secs_f64() / cold_p99_small.as_secs_f64();
        println!(
            "  scale ratio {large_size}/{small_size}: {ratio:.2}× (limit {COLD_SCALE_LIMIT}×)  \
             p99_{small_size}={cold_p99_small:?}  p99_{large_size}={cold_p99_large:?}"
        );
        assert!(
            ratio <= COLD_SCALE_LIMIT,
            "cold-read p99 grew {ratio:.2}× from {small_size} to {large_size} users \
             (limit {COLD_SCALE_LIMIT}×) — possible O(N) regression; \
             pre-HEA-1614 linear scan produced ~3 000×; \
             see benches/point_lookup.rs for threshold rationale"
        );
    }

    println!("=== point_lookup gate: PASSED ===");
}

fn bench_hot_hit(c: &mut Criterion, user_count: usize) {
    let (_dir, engine, realm) = open_engine(HOT_TIER_CAPACITY);
    populate(&engine, &realm, user_count);
    let warm_keys = pre_gen_keys(HOT_WARM_COUNT);
    warm_hot_tier(&engine, &realm, &warm_keys);

    let label = format!("hot_hit_{}", user_count / 1_000);
    let mut group = c.benchmark_group("point_lookup");
    group.bench_function(label, |b| {
        let mut i = 0usize;
        b.iter(|| {
            let _ = black_box(
                engine
                    .get(&realm, black_box(&warm_keys[i % HOT_WARM_COUNT]))
                    .expect("get"),
            );
            i += 1;
        });
    });
    group.finish();
}

fn bench_cold_random(c: &mut Criterion, user_count: usize) {
    let (_dir, engine, realm) = open_engine(COLD_HOT_TIER_CAPACITY);
    populate(&engine, &realm, user_count);
    let keys = pre_gen_keys(user_count);

    let label = format!("cold_random_{}", user_count / 1_000);
    let mut group = c.benchmark_group("point_lookup");
    group.bench_function(label, |b| {
        let mut i = 0usize;
        b.iter(|| {
            let _ = black_box(
                engine
                    .get(&realm, black_box(&keys[i % user_count]))
                    .expect("get"),
            );
            i += 1;
        });
    });
    group.finish();
}

fn bench_hot_hit_10k(c: &mut Criterion) {
    bench_hot_hit(c, 10_000);
}
fn bench_hot_hit_100k(c: &mut Criterion) {
    bench_hot_hit(c, 100_000);
}
fn bench_hot_hit_500k(c: &mut Criterion) {
    bench_hot_hit(c, 500_000);
}
fn bench_cold_random_10k(c: &mut Criterion) {
    bench_cold_random(c, 10_000);
}
fn bench_cold_random_100k(c: &mut Criterion) {
    bench_cold_random(c, 100_000);
}
fn bench_cold_random_500k(c: &mut Criterion) {
    bench_cold_random(c, 500_000);
}

criterion_group!(
    benches,
    bench_hot_hit_10k,
    bench_hot_hit_100k,
    bench_hot_hit_500k,
    bench_cold_random_10k,
    bench_cold_random_100k,
    bench_cold_random_500k,
);

fn main() {
    gate_flat_latency();
    benches();
}
