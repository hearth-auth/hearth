use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicIsize, Ordering};

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

struct PeakAllocator;

fn note(delta: isize) {
    let now = LIVE.fetch_add(delta, Ordering::Relaxed) + delta;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every method forwards to `System` with the same `Layout`; the only
// added work is relaxed atomic bookkeeping, which cannot affect the pointers.
unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarding unchanged to the system allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            note(layout.size().cast_signed());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) };
        note(-layout.size().cast_signed());
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarding unchanged to the system allocator.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            note(layout.size().cast_signed());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarding unchanged to the system allocator.
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            note(new_size.cast_signed() - layout.size().cast_signed());
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

fn reset_peak() -> isize {
    let live = LIVE.load(Ordering::Relaxed);
    PEAK.store(live, Ordering::Relaxed);
    live
}

const FLUSH_BYTES: usize = 4 * 1024 * 1024;
const ROW_BYTES: usize = 300;
const BATCH: usize = 500;

fn config(dir: &Path, flush_bytes: usize) -> StorageConfig {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.set_memtable_flush_bytes(flush_bytes);
    config.wal_config.max_size = 128 * 1024 * 1024;
    config.compaction.enabled = false;
    config
}

fn key(i: usize) -> Vec<u8> {
    format!("row:{i:012}").into_bytes()
}

#[test]
fn a_restart_reads_a_large_wal_in_bounded_memory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let rows = 12 * FLUSH_BYTES / ROW_BYTES;
    {
        let engine =
            EmbeddedStorageEngine::open(config(dir.path(), usize::MAX)).expect("open engine");
        for first in (0..rows).step_by(BATCH) {
            let batch: Vec<(Vec<u8>, Vec<u8>)> = (first..(first + BATCH).min(rows))
                .map(|i| (key(i), vec![b'v'; ROW_BYTES]))
                .collect();
            engine.put_batch(&realm, &batch).expect("put_batch");
        }
    }
    let wal = std::fs::metadata(dir.path().join("hearth.wal"))
        .expect("the WAL")
        .len();
    assert!(wal > 10 * FLUSH_BYTES as u64, "the WAL has {wal} bytes");

    let before = reset_peak();
    let engine = EmbeddedStorageEngine::open(config(dir.path(), FLUSH_BYTES)).expect("reopen");
    let peak = PEAK.load(Ordering::Relaxed) - before;
    assert!(
        peak < (4 * FLUSH_BYTES).cast_signed(),
        "the start used {peak} bytes of heap for a WAL of {wal} bytes and a memtable limit of \
         {FLUSH_BYTES} bytes"
    );
    for i in (0..rows).step_by(997).chain([rows - 1]) {
        assert_eq!(
            engine.get(&realm, &key(i)).expect("get"),
            Some(vec![b'v'; ROW_BYTES]),
            "row {i}"
        );
    }
    drop(engine);

    let before = reset_peak();
    drop(EmbeddedStorageEngine::open(config(dir.path(), FLUSH_BYTES)).expect("open again"));
    let second = PEAK.load(Ordering::Relaxed) - before;
    assert!(
        second < (4 * FLUSH_BYTES).cast_signed(),
        "the next start used {second} bytes of heap"
    );
}
