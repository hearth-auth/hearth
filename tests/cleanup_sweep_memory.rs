use hearth_test_support::common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hearth::core::RealmId;
use hearth::core::{Clock, SystemClock};
use hearth::storage::StorageEngine;

struct PeakAllocator;

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

fn note(delta: i64) {
    if MEASURING.try_with(Cell::get).unwrap_or(false) {
        let _ = LIVE.try_with(|live| {
            let now = live.get() + delta;
            live.set(now);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
        });
    }
}

fn bytes(n: usize) -> i64 {
    i64::try_from(n).expect("byte count fits i64")
}

// SAFETY: each method passes its arguments unchanged to `System`. The counting around the
// call reads only atomics and const thread-locals, which do not allocate.
unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note(-bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(bytes(new_size) - bytes(layout.size()));
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

fn peak_heap_during<T>(f: impl FnOnce() -> T) -> (T, i64) {
    LIVE.with(|live| live.set(0));
    PEAK.with(|peak| peak.set(0));
    MEASURING.with(|m| m.set(true));
    let out = f();
    MEASURING.with(|m| m.set(false));
    (out, PEAK.with(Cell::get))
}

const MARKERS: u32 = 102_500;
const EXPIRED_EVERY: u32 = 41;
const EXPIRED_MARKERS: u32 = 2_500;
const SWEEP_BUDGET_BYTES: i64 = 1024 * 1024;

fn marker(i: u32) -> Vec<u8> {
    format!("consumed:refresh:{i:064x}").into_bytes()
}

fn is_expired(i: u32) -> bool {
    i.is_multiple_of(EXPIRED_EVERY)
}

fn now_secs() -> i64 {
    let secs = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();
    i64::try_from(secs).expect("seconds fit in i64")
}

fn write_markers(storage: &dyn StorageEngine, realm: &RealmId, range: std::ops::Range<u32>) {
    let now = now_secs();
    let ids: Vec<u32> = range.collect();
    for chunk in ids.chunks(1_000) {
        let batch: Vec<(Vec<u8>, Vec<u8>)> = chunk
            .iter()
            .map(|&i| {
                let expires_at = if is_expired(i) {
                    now - 3_600
                } else {
                    now + 7 * 86_400
                };
                (marker(i), expires_at.to_le_bytes().to_vec())
            })
            .collect();
        storage.put_batch(realm, &batch).expect("put_batch");
    }
}

fn assert_sweep_is_bounded(harness: &common::TestHarness, realm: &RealmId) {
    let (stats, peak) = peak_heap_during(|| harness.identity().sweep_expired(realm));
    let stats = stats.expect("sweep_expired");

    assert_eq!(stats.errors, 0, "the sweep reports no error");
    assert_eq!(
        stats.consumed_markers_deleted,
        u64::from(EXPIRED_MARKERS),
        "every expired marker is deleted"
    );
    let storage = harness.storage();
    for i in (0..MARKERS).step_by(7) {
        let found = storage.get(realm, &marker(i)).expect("get").is_some();
        assert_eq!(
            found,
            !is_expired(i),
            "marker {i}: expired ones go, live ones stay"
        );
    }
    assert!(
        peak <= SWEEP_BUDGET_BYTES,
        "one sweep over {MARKERS} markers held {peak} bytes of heap at its peak \
         (budget {SWEEP_BUDGET_BYTES}): the sweep grows with the rows it keeps"
    );
}

#[tokio::test]
async fn a_sweep_over_memtable_markers_holds_heap_for_what_it_deletes() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();
    write_markers(harness.storage(), &realm, 0..MARKERS);

    assert_sweep_is_bounded(&harness, &realm);
}

#[tokio::test]
async fn a_sweep_over_sst_markers_holds_heap_for_what_it_deletes() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = RealmId::generate();
    let storage = harness.storage();

    write_markers(storage, &realm, 0..MARKERS / 2);
    storage.flush_memtable().expect("flush");
    write_markers(storage, &realm, MARKERS / 2..MARKERS);
    storage.flush_memtable().expect("flush");
    write_markers(storage, &realm, 0..2);

    assert_sweep_is_bounded(&harness, &realm);
}
