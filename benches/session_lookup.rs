use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{black_box, criterion_group, Criterion};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SessionId, SystemClock, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig, SessionContext,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

struct CountingAllocator;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

static COUNTING: AtomicBool = AtomicBool::new(false);

// SAFETY: each method passes its arguments unchanged to `System`. The counting around the
// call reads only atomics and const thread-locals, which do not allocate.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const SESSION_LOOKUP_P99: Duration = Duration::from_millis(1);

const MAX_ALLOCS_PER_CALL: usize = 0;

const GATE_SAMPLES: usize = 10_000;

const GATE_WARMUP: usize = 500;

const ALLOC_ROUNDS: usize = 200;

struct BenchState {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    realm: RealmId,
    session_id: SessionId,
    user_id: UserId,
}

fn make_bench_state() -> BenchState {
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
            name: format!("bench-session-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bench-session@example.com".to_string(),
                display_name: "Bench Session User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    for _ in 0..GATE_WARMUP {
        black_box(
            engine
                .get_session(&realm, session.id())
                .expect("warmup get_session"),
        );
    }

    BenchState {
        _dir: dir,
        engine,
        realm,
        session_id: session.id().clone(),
        user_id: user.id().clone(),
    }
}

fn assert_p99(samples: &mut [Duration], gate: &str, p99_limit: Duration) {
    samples.sort_unstable();
    let p99 = samples[samples.len() * 99 / 100];
    assert!(
        p99 <= p99_limit,
        "{gate} p99 {p99:?} exceeds CI limit {p99_limit:?} \
         — see benches/session_lookup.rs and https://github.com/hearth-auth/hearth/blob/4d9dda1f5b514891e90dadeffb03d1a026af4e51/docs/specs/TEST_SCENARIOS.md § Session Management"
    );
}

fn gate_session_lookup_latency(state: &BenchState) {
    let mut samples = Vec::with_capacity(GATE_SAMPLES);
    for _ in 0..GATE_SAMPLES {
        let start = Instant::now();
        black_box(
            state
                .engine
                .get_session(&state.realm, black_box(&state.session_id))
                .expect("get_session"),
        );
        samples.push(start.elapsed());
    }
    assert_p99(&mut samples, "session_lookup", SESSION_LOOKUP_P99);
}

fn gate_session_lookup_allocs(state: &BenchState) {
    ALLOC_COUNT.store(0, Ordering::Relaxed);
    COUNTING.store(true, Ordering::SeqCst);

    for _ in 0..ALLOC_ROUNDS {
        black_box(
            state
                .engine
                .get_session(&state.realm, black_box(&state.session_id))
                .expect("get_session"),
        );
    }

    COUNTING.store(false, Ordering::SeqCst);
    let total = ALLOC_COUNT.load(Ordering::Relaxed);
    let per_call = total.div_ceil(ALLOC_ROUNDS);

    assert!(
        per_call == MAX_ALLOCS_PER_CALL,
        "session_lookup averaged {per_call} heap allocations per call \
         (limit: {MAX_ALLOCS_PER_CALL}). \
         A new format!(), clone(), read-path syscall, or boxing was added to the \
         session lookup hot path. \
         See benches/session_lookup.rs § allocation ceiling rationale."
    );
}

fn bench_session_lookup_by_id(c: &mut Criterion) {
    let state = make_bench_state();
    c.bench_function("session_lookup_by_id", |b| {
        b.iter(|| {
            let result = state
                .engine
                .get_session(&state.realm, &state.session_id)
                .expect("get");
            assert!(result.is_some());
        });
    });
}

fn bench_session_creation(c: &mut Criterion) {
    let state = make_bench_state();
    c.bench_function("session_creation", |b| {
        b.iter(|| {
            let result = state.engine.create_session(
                &state.realm,
                &state.user_id,
                &SessionContext::default(),
            );
            assert!(result.is_ok());
        });
    });
}

criterion_group!(benches, bench_session_lookup_by_id, bench_session_creation);

fn main() {
    let state = make_bench_state();
    gate_session_lookup_latency(&state);
    gate_session_lookup_allocs(&state);
    benches();
}
