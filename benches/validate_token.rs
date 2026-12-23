use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{black_box, criterion_group, Criterion};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, Uri};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityError,
    RegisterProtectedResourceRequest, SessionContext, TokenIssuanceContext,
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

const VALIDATE_TOKEN_P99: Duration = Duration::from_millis(1);

const MAX_ALLOCS_PER_CALL: usize = 0;

const GATE_SAMPLES: usize = 10_000;

const GATE_WARMUP: usize = 500;

const ALLOC_ROUNDS: usize = 200;

struct BenchState {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    realm: RealmId,
    access_token: String,
    resource_access_token: String,
}

impl BenchState {
    fn tokens(&self) -> [(&str, bool); 2] {
        [
            (self.access_token.as_str(), true),
            (self.resource_access_token.as_str(), false),
        ]
    }

    fn validate(&self, token: &str, accepted: bool) {
        let result = black_box(self.engine.validate_token(&self.realm, black_box(token)));
        match result {
            Ok(_) => assert!(accepted, "validate_token accepted a resource token"),
            Err(IdentityError::InvalidToken) if !accepted => {}
            Err(e) => panic!("validate_token: {e:?}"),
        }
    }
}

fn make_bench_state() -> BenchState {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("storage open"),
    ) as Arc<dyn StorageEngine>;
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
            name: format!("bench-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bench@example.com".to_string(),
                display_name: "Bench User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("create session");

    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("issue tokens");

    let access_token = pair.access_token().to_string();

    let removed = engine
        .register_protected_resource(
            &realm,
            &RegisterProtectedResourceRequest {
                resource_uri: "https://removed.bench.example.com/mcp".to_string(),
                display_name: "Removed".to_string(),
                scopes: Vec::new(),
                required_claims: Vec::new(),
                introspection_client_id: None,
            },
        )
        .expect("register protected resource");
    engine
        .delete_protected_resource(&realm, &removed.id)
        .expect("delete protected resource");
    let resource_access_token = engine
        .issue_tokens_with_context(
            &realm,
            user.id(),
            session.id(),
            &TokenIssuanceContext {
                granted_scopes: std::iter::once("openid".to_string()).collect(),
                resource: Some(
                    Uri::try_from("https://bench.example.com/mcp".to_string()).expect("uri"),
                ),
                ..TokenIssuanceContext::default()
            },
        )
        .expect("issue resource-bound tokens")
        .access_token()
        .to_string();

    let state = BenchState {
        _dir: dir,
        engine,
        realm,
        access_token,
        resource_access_token,
    };
    for _ in 0..GATE_WARMUP {
        for (token, accepted) in state.tokens() {
            state.validate(token, accepted);
        }
    }
    state
}

fn assert_p99(samples: &mut [Duration], gate: &str, p99_limit: Duration) {
    samples.sort_unstable();
    let p99 = samples[samples.len() * 99 / 100];
    assert!(
        p99 <= p99_limit,
        "{gate} p99 {p99:?} exceeds CI limit {p99_limit:?} \
         — see benches/validate_token.rs and VISION.md §7.3.1"
    );
}

fn gate_validate_token_latency(state: &BenchState) {
    for (token, accepted) in state.tokens() {
        let mut samples = Vec::with_capacity(GATE_SAMPLES);
        for _ in 0..GATE_SAMPLES {
            let start = Instant::now();
            state.validate(token, accepted);
            samples.push(start.elapsed());
        }
        let gate = if accepted {
            "validate_token"
        } else {
            "validate_token (resource token)"
        };
        assert_p99(&mut samples, gate, VALIDATE_TOKEN_P99);
    }
}

fn gate_validate_token_allocs(state: &BenchState) {
    ALLOC_COUNT.store(0, Ordering::Relaxed);
    COUNTING.store(true, Ordering::SeqCst);

    for _ in 0..ALLOC_ROUNDS {
        for (token, accepted) in state.tokens() {
            state.validate(token, accepted);
        }
    }

    COUNTING.store(false, Ordering::SeqCst);
    let total = ALLOC_COUNT.load(Ordering::Relaxed);
    let per_call = total.div_ceil(ALLOC_ROUNDS * 2);

    assert!(
        per_call == MAX_ALLOCS_PER_CALL,
        "validate_token averaged {per_call} heap allocations per call \
         (limit: {MAX_ALLOCS_PER_CALL}). \
         A new format!(), clone(), or boxing was added to the hot path. \
         See benches/validate_token.rs § MAX_ALLOCS_PER_CALL rationale."
    );
}

fn bench_validate_token(c: &mut Criterion) {
    let state = make_bench_state();
    c.bench_function("validate_token_hot_path", |b| {
        b.iter(|| {
            black_box(
                state
                    .engine
                    .validate_token(&state.realm, black_box(state.access_token.as_str()))
                    .expect("validate_token"),
            );
        });
    });
}

criterion_group!(benches, bench_validate_token);

fn main() {
    let state = make_bench_state();
    gate_validate_token_latency(&state);
    gate_validate_token_allocs(&state);
    benches();
}
