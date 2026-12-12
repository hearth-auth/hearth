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

const CACHE_BYTES: usize = 4 * 1024 * 1024;
const VALUE_BYTES: usize = 64;
const ROWS: usize = 60_000;
const BATCH: usize = 1_000;

fn key(i: usize) -> Vec<u8> {
    format!("user:{i:012}").into_bytes()
}

#[test]
#[allow(clippy::cast_precision_loss)]
fn the_block_cache_holds_no_more_heap_than_its_budget() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.compaction.enabled = false;
    config.block_cache_bytes = CACHE_BYTES;
    config.set_hot_tier_capacity(16);
    let engine = EmbeddedStorageEngine::open(config).expect("open engine");
    let realm = RealmId::generate();

    let value = vec![b'v'; VALUE_BYTES];
    for start in (0..ROWS).step_by(BATCH) {
        let batch: Vec<(Vec<u8>, Vec<u8>)> = (start..start + BATCH)
            .map(|i| (key(i), value.clone()))
            .collect();
        engine.put_batch(&realm, &batch).expect("put_batch");
    }
    engine.flush_memtable().expect("flush");

    let before = LIVE.load(Ordering::Relaxed);
    for i in 0..ROWS {
        let row = engine.get(&realm, &key(i)).expect("get");
        assert_eq!(row.as_deref(), Some(value.as_slice()), "row {i}");
    }
    let held = LIVE.load(Ordering::Relaxed) - before;

    let limit = (CACHE_BYTES + CACHE_BYTES / 10).cast_signed();
    assert!(
        held <= limit,
        "a full {CACHE_BYTES}-byte block cache held {held} bytes of heap ({:.2}x its budget)",
        held as f64 / CACHE_BYTES as f64
    );
    assert!(
        held > (CACHE_BYTES / 2).cast_signed(),
        "the reads left only {held} bytes in a {CACHE_BYTES}-byte cache"
    );
}
