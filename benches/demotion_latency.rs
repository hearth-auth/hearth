use std::time::{Duration, Instant};

use criterion::{black_box, criterion_group, Criterion};

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const HOT_TIER_CAPACITY: usize = 200;

const ENTRY_COUNT: usize = HOT_TIER_CAPACITY;

const VALUE_BYTES: usize = 128;

const PHASE_SAMPLES: usize = 4_000;

const PHASE_WARMUP: usize = 100;

const P99_CEILING: Duration = Duration::from_micros(500);

fn make_engine() -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::production(
        dir.path().to_path_buf(),
        64 * 1024 * 1024,
        64 * 1024 * 1024,
        HOT_TIER_CAPACITY,
    );
    config.dev_mode = true;
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    (dir, engine, realm)
}

fn make_keys(count: usize, prefix: &str) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| format!("{prefix}:{i:08}").into_bytes())
        .collect()
}

fn sorted_p99(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[samples.len() * 99 / 100]
}

fn gate_demotion_latency() {
    let (_dir, engine, realm) = make_engine();
    let value: Vec<u8> = vec![0xAB; VALUE_BYTES];
    let hot_keys = make_keys(ENTRY_COUNT, "hot");

    for key in &hot_keys {
        engine.put(&realm, key, &value).expect("put");
    }
    for key in &hot_keys {
        let _ = engine.get(&realm, key);
    }

    for i in 0..PHASE_WARMUP {
        black_box(engine.get(&realm, &hot_keys[i % ENTRY_COUNT]).expect("get"));
    }

    let mut pre = Vec::with_capacity(PHASE_SAMPLES);
    for i in 0..PHASE_SAMPLES {
        let key = &hot_keys[i % ENTRY_COUNT];
        let t = Instant::now();
        black_box(engine.get(&realm, black_box(key)).expect("get"));
        pre.push(t.elapsed());
    }
    let pre_p99 = sorted_p99(&mut pre);

    let cold_keys = make_keys(ENTRY_COUNT, "cold");
    let mut mid = Vec::with_capacity(PHASE_SAMPLES);
    for i in 0..PHASE_SAMPLES {
        if i % 4 == 0 {
            engine
                .put(&realm, &cold_keys[i % ENTRY_COUNT], &value)
                .expect("put cold");
        }
        let key = &hot_keys[i % ENTRY_COUNT];
        let t = Instant::now();
        black_box(engine.get(&realm, black_box(key)).expect("get"));
        mid.push(t.elapsed());
    }
    let mid_p99 = sorted_p99(&mut mid);

    let mut post = Vec::with_capacity(PHASE_SAMPLES);
    for i in 0..PHASE_SAMPLES {
        let key = &hot_keys[i % ENTRY_COUNT];
        let t = Instant::now();
        black_box(engine.get(&realm, black_box(key)).expect("get"));
        post.push(t.elapsed());
    }
    let post_p99 = sorted_p99(&mut post);

    assert!(
        pre_p99 <= P99_CEILING,
        "demotion pre-phase p99 {pre_p99:?} exceeds ceiling {P99_CEILING:?} \
         — see benches/demotion_latency.rs for threshold rationale"
    );
    assert!(
        mid_p99 <= P99_CEILING,
        "demotion mid-phase p99 {mid_p99:?} exceeds ceiling {P99_CEILING:?} \
         — see benches/demotion_latency.rs for threshold rationale"
    );
    assert!(
        post_p99 <= P99_CEILING,
        "demotion post-phase p99 {post_p99:?} exceeds ceiling {P99_CEILING:?} \
         — see benches/demotion_latency.rs for threshold rationale"
    );
}

fn bench_pre_demotion_read(c: &mut Criterion) {
    let (_dir, engine, realm) = make_engine();
    let keys = make_keys(ENTRY_COUNT, "hot");
    let value: Vec<u8> = vec![0xAB; VALUE_BYTES];

    for key in &keys {
        engine.put(&realm, key, &value).expect("put");
    }
    for key in &keys {
        let _ = engine.get(&realm, key);
    }

    let mut group = c.benchmark_group("demotion_cycle");
    group.bench_function("pre_demotion_read", |b| {
        let mut i = 0usize;
        b.iter(|| {
            black_box(
                engine
                    .get(&realm, black_box(&keys[i % ENTRY_COUNT]))
                    .expect("get"),
            );
            i += 1;
        });
    });
    group.finish();
}

fn bench_post_demotion_read(c: &mut Criterion) {
    let (_dir, engine, realm) = make_engine();
    let keys = make_keys(ENTRY_COUNT, "hot");
    let cold_keys = make_keys(ENTRY_COUNT, "cold");
    let value: Vec<u8> = vec![0xAB; VALUE_BYTES];

    for key in &keys {
        engine.put(&realm, key, &value).expect("put");
    }
    for key in &keys {
        let _ = engine.get(&realm, key);
    }
    for key in &cold_keys {
        engine.put(&realm, key, &value).expect("put cold");
        let _ = engine.get(&realm, key);
    }
    for key in &keys {
        let _ = engine.get(&realm, key);
    }

    let mut group = c.benchmark_group("demotion_cycle");
    group.bench_function("post_demotion_read", |b| {
        let mut i = 0usize;
        b.iter(|| {
            black_box(
                engine
                    .get(&realm, black_box(&keys[i % ENTRY_COUNT]))
                    .expect("get"),
            );
            i += 1;
        });
    });
    group.finish();
}

criterion_group!(benches, bench_pre_demotion_read, bench_post_demotion_read);

fn main() {
    gate_demotion_latency();
    benches();
}
