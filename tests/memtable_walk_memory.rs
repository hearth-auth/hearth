use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

static LIVE: AtomicIsize = AtomicIsize::new(0);

struct LiveAllocator;

// SAFETY: every method forwards to `System` with the same `Layout`; the only
// added work is relaxed atomic bookkeeping, which cannot affect the pointers.
unsafe impl GlobalAlloc for LiveAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarding unchanged to the system allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size().cast_signed(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size().cast_signed(), Ordering::Relaxed);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarding unchanged to the system allocator.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size().cast_signed(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarding unchanged to the system allocator.
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            LIVE.fetch_add(
                new_size.cast_signed() - layout.size().cast_signed(),
                Ordering::Relaxed,
            );
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: LiveAllocator = LiveAllocator;

const ROWS: usize = 2_000;
const VALUE_BYTES: usize = 100;
const BATCH: usize = 500;
const ROUNDS: usize = 12;
const WARM_UP: usize = 2;
const MAX_GROWTH_BYTES: isize = 100 * 1024;

const START: &[u8] = b"row:";
const END: &[u8] = b"row;";

fn key(i: usize) -> Vec<u8> {
    format!("row:{i:06}").into_bytes()
}

fn open(dir: &std::path::Path) -> EmbeddedStorageEngine {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.compaction.enabled = false;
    config.set_memtable_flush_bytes(1 << 30);
    config.set_hot_tier_capacity(16);
    EmbeddedStorageEngine::open(config).expect("open storage engine")
}

fn collect_replaced_nodes() {
    for _ in 0..256 {
        crossbeam_epoch::pin().flush();
    }
}

fn heap_growth_with(walk: impl Fn(&EmbeddedStorageEngine, &RealmId)) -> isize {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = open(dir.path());
    let realm = RealmId::generate();
    let value = vec![b'v'; VALUE_BYTES];
    let rows: Vec<usize> = (0..ROWS).collect();
    let mut live = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        for chunk in rows.chunks(BATCH) {
            let batch: Vec<(Vec<u8>, Vec<u8>)> =
                chunk.iter().map(|&i| (key(i), value.clone())).collect();
            engine.put_batch(&realm, &batch).expect("put_batch");
        }
        walk(&engine, &realm);
        collect_replaced_nodes();
        live.push(LIVE.load(Ordering::Relaxed));
    }
    live[ROUNDS - 1] - live[WARM_UP]
}

fn assert_no_growth(api: &str, growth: isize) {
    assert!(
        growth < MAX_GROWTH_BYTES,
        "the live heap grew {growth} bytes over {} rounds of write-then-{api}; \
         the bound is {MAX_GROWTH_BYTES} bytes",
        ROUNDS - 1 - WARM_UP,
    );
}

#[test]
fn count_prefix_does_not_keep_the_rows_it_passes_alive() {
    let growth = heap_growth_with(|engine, realm| {
        let count = engine.count_prefix(realm, START, 0).expect("count_prefix");
        assert_eq!(count, ROWS as u64);
    });
    assert_no_growth("count_prefix", growth);
}

#[test]
fn scan_does_not_keep_the_rows_it_passes_alive() {
    let growth = heap_growth_with(|engine, realm| {
        let rows = engine.scan(realm, START, END).expect("scan");
        assert_eq!(rows.len(), ROWS);
    });
    assert_no_growth("scan", growth);
}

#[test]
fn scan_keys_does_not_keep_the_rows_it_passes_alive() {
    let growth = heap_growth_with(|engine, realm| {
        let keys = engine.scan_keys(realm, START, END).expect("scan_keys");
        assert_eq!(keys.len(), ROWS);
    });
    assert_no_growth("scan_keys", growth);
}
