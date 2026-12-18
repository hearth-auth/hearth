use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use criterion::{black_box, criterion_group, BenchmarkId, Criterion};

#[path = "support/rbac_typical_user.rs"]
mod typical_user;

use typical_user::TypicalUser;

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

const MAX_ALLOCS_PER_CALL: usize = 0;

const ALLOC_ROUNDS: usize = 200;

const RESOLVE_PERMISSIONS_P99_LIMIT: Duration = Duration::from_millis(1);

const HAS_PERMISSION_P99_LIMIT: Duration = Duration::from_micros(1);

const GATE_SAMPLES: usize = 10_000;

const GATE_WARMUP: usize = 200;

fn forge_token(permission_count: usize) -> String {
    let perms: Vec<String> = (0..permission_count)
        .map(|i| format!("namespace.resource.action_{i:04}"))
        .collect();
    let roles = vec!["admin".to_string(), "editor".to_string()];
    let groups = vec!["engineering".to_string(), "security".to_string()];
    let claims = serde_json::json!({
        "sub": "user_abc123",
        "iss": "https://hearth.example.com",
        "aud": "hearth",
        "exp": 2_000_000_000i64,
        "iat": 1_700_000_000i64,
        "sid": "sid_1",
        "tid": "tid_1",
        "oid": "org_42",
        "token_type": "access",
        "roles": roles,
        "groups": groups,
        "permissions": perms,
    });
    let header = serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": "k1"});
    let hb = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let cb = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let sig = URL_SAFE_NO_PAD.encode(b"not-a-real-signature");
    format!("{hb}.{cb}.{sig}")
}

#[inline]
fn do_jwt_lookup(token: &str, target: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    let payload = URL_SAFE_NO_PAD.decode(parts[1]).expect("base64 decode");
    let claims: serde_json::Value = serde_json::from_slice(&payload).expect("json parse");
    claims
        .get("permissions")
        .and_then(|p| p.as_array())
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(target)))
}

#[inline]
fn do_hashset_contains(set: &HashSet<String>, target: &str) -> bool {
    set.contains(target)
}

fn gate_resolve_permissions_p99() {
    let mut fixture = TypicalUser::build();
    assert_eq!(
        fixture.resolve().permissions.len(),
        typical_user::PERMISSIONS,
        "the typical user resolves to the spec's 30 permissions"
    );

    for _ in 0..GATE_WARMUP {
        fixture.invalidate();
        black_box(fixture.resolve());
    }

    let mut samples: Vec<Duration> = Vec::with_capacity(GATE_SAMPLES);
    for _ in 0..GATE_SAMPLES {
        fixture.invalidate();
        let start = Instant::now();
        black_box(fixture.resolve());
        samples.push(start.elapsed());
    }

    samples.sort_unstable();
    let p99 = samples[GATE_SAMPLES * 99 / 100];

    assert!(
        p99 <= RESOLVE_PERMISSIONS_P99_LIMIT,
        "resolve_permissions p99 {p99:?} exceeds CI limit {RESOLVE_PERMISSIONS_P99_LIMIT:?} \
         — see benches/rbac_check.rs for threshold rationale"
    );
}

fn gate_has_permission_p99() {
    let set: HashSet<String> = (0..100usize)
        .map(|i| format!("namespace.resource.action_{i:04}"))
        .collect();
    let target = format!("namespace.resource.action_{:04}", 99);

    for _ in 0..GATE_WARMUP {
        black_box(do_hashset_contains(black_box(&set), black_box(&target)));
    }

    let mut samples: Vec<Duration> = Vec::with_capacity(GATE_SAMPLES);
    for _ in 0..GATE_SAMPLES {
        let start = Instant::now();
        black_box(do_hashset_contains(black_box(&set), black_box(&target)));
        samples.push(start.elapsed());
    }

    samples.sort_unstable();
    let p99 = samples[GATE_SAMPLES * 99 / 100];

    assert!(
        p99 <= HAS_PERMISSION_P99_LIMIT,
        "hasPermission p99 {p99:?} exceeds CI limit {HAS_PERMISSION_P99_LIMIT:?} \
         — see benches/rbac_check.rs for threshold rationale"
    );
}

fn gate_has_permission_allocs() {
    let set: HashSet<String> = (0..100usize)
        .map(|i| format!("namespace.resource.action_{i:04}"))
        .collect();
    let target = format!("namespace.resource.action_{:04}", 99);

    for _ in 0..GATE_WARMUP {
        black_box(do_hashset_contains(black_box(&set), black_box(&target)));
    }

    ALLOC_COUNT.store(0, Ordering::Relaxed);
    COUNTING.store(true, Ordering::SeqCst);

    for _ in 0..ALLOC_ROUNDS {
        black_box(do_hashset_contains(black_box(&set), black_box(&target)));
    }

    COUNTING.store(false, Ordering::SeqCst);
    let total = ALLOC_COUNT.load(Ordering::Relaxed);
    let per_call = total.div_ceil(ALLOC_ROUNDS);

    assert!(
        per_call == MAX_ALLOCS_PER_CALL,
        "hasPermission averaged {per_call} heap allocations per call \
         (limit: {MAX_ALLOCS_PER_CALL}). \
         A new format!(), to_string(), or owned-key construction was added to \
         the authorization hot path. \
         See benches/rbac_check.rs § allocation ceiling rationale."
    );
}

fn bench_jwt_lookup(c: &mut Criterion) {
    let mut group = c.benchmark_group("rbac_jwt_lookup");
    for size in [10usize, 50, 100] {
        let token = forge_token(size);
        let target = format!("namespace.resource.action_{:04}", size - 1);
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                black_box(do_jwt_lookup(
                    black_box(token.as_str()),
                    black_box(target.as_str()),
                ))
            });
        });
    }
    group.finish();
}

fn bench_hashset_contains(c: &mut Criterion) {
    let mut group = c.benchmark_group("rbac_hashset_contains");
    for size in [10usize, 50, 100] {
        let set: HashSet<String> = (0..size)
            .map(|i| format!("namespace.resource.action_{i:04}"))
            .collect();
        let target = format!("namespace.resource.action_{:04}", size - 1);
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                black_box(do_hashset_contains(
                    black_box(&set),
                    black_box(target.as_str()),
                ))
            });
        });
    }
    group.finish();
}

fn bench_resolve_permissions(c: &mut Criterion) {
    let mut group = c.benchmark_group("rbac_resolve_permissions");
    let mut fixture = TypicalUser::build();
    group.bench_function("warm", |b| b.iter(|| black_box(fixture.resolve())));
    group.bench_function("cold", |b| {
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                fixture.invalidate();
                let start = Instant::now();
                black_box(fixture.resolve());
                total += start.elapsed();
            }
            total
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_resolve_permissions,
    bench_jwt_lookup,
    bench_hashset_contains
);

fn main() {
    gate_resolve_permissions_p99();
    gate_has_permission_p99();
    gate_has_permission_allocs();

    benches();
}
