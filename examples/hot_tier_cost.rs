use std::alloc::{GlobalAlloc, Layout, System};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hearth::core::RealmId;
use hearth::storage::{CompactionConfig, EmbeddedStorageEngine, StorageConfig, StorageEngine};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

struct CountingAlloc;

// SAFETY: every method forwards to the corresponding `System` allocator method
// with an unchanged `Layout`; the only added work is relaxed atomic bookkeeping,
// which cannot affect the returned pointer's validity.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Ordering::Relaxed);
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Ordering::Relaxed);
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn promotions() -> u64 {
    hearth::metrics::metrics()
        .storage_hot_tier_promotions_total
        .get() as u64
}

const MAX_ALLOCS_PER_PROMOTE: f64 = 32.0;

#[derive(Default)]
struct Window {
    admitted: u32,
    allocs: u32,
    time: Duration,
    worst: Duration,
}

impl Window {
    fn allocs_per_promote(&self) -> f64 {
        f64::from(self.allocs) / f64::from(self.admitted.max(1))
    }

    fn report(&self, label: &str) {
        let n = self.admitted.max(1);
        println!(
            "{label:>14}  {:>9.1} µs/promote  worst {:>9.1} µs  {:>9.0} allocs/promote",
            (self.time / n).as_secs_f64() * 1e6,
            self.worst.as_secs_f64() * 1e6,
            self.allocs_per_promote(),
        );
        assert!(
            self.allocs_per_promote() <= MAX_ALLOCS_PER_PROMOTE,
            "{label}: {:.0} allocations per promote; the limit is {MAX_ALLOCS_PER_PROMOTE}",
            self.allocs_per_promote()
        );
    }
}

fn promote(engine: &EmbeddedStorageEngine, realm: &RealmId, key: &[u8], window: &mut Window) {
    for _ in 0..16 {
        let before = promotions();
        let allocs = ALLOCS.load(Ordering::Relaxed);
        let start = Instant::now();
        let value = engine.get(realm, key).expect("get");
        let took = start.elapsed();
        assert!(value.is_some(), "every measured key was written");
        if promotions() > before {
            window.admitted += 1;
            window.allocs += u32::try_from(ALLOCS.load(Ordering::Relaxed) - allocs)
                .expect("allocations per promote fit u32");
            window.time += took;
            window.worst = window.worst.max(took);
            return;
        }
    }
    panic!("key was not admitted after 16 misses");
}

fn key(prefix: &str, i: usize) -> Vec<u8> {
    format!("{prefix}:{i:012}").into_bytes()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let capacity: usize = args.next().map_or(Ok(1_474_140), |a| a.parse())?;
    let value_bytes: usize = args.next().map_or(Ok(300), |a| a.parse())?;
    let full_tier_promotes = 4_000;
    println!("hot tier: capacity {capacity} entries, value {value_bytes} bytes\n");

    let tmp = tempfile::tempdir()?;
    let mut config = StorageConfig::production(
        PathBuf::from(tmp.path()),
        8 * 1024 * 1024 * 1024,
        4 * 1024 * 1024 * 1024,
        capacity,
    );
    config.dev_mode = true;
    config.wal_config.sync_mode = hearth::storage::wal::SyncMode::None;
    config.set_hot_tier_per_realm_metrics(false);
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 4,
    };
    let engine = EmbeddedStorageEngine::open(config)?;
    let realm = RealmId::generate();
    let value = vec![b'x'; value_bytes];

    for i in 0..capacity {
        engine.put(&realm, &key("sess", i), &value)?;
    }
    for i in 0..full_tier_promotes {
        engine.put(&realm, &key("late", i), &value)?;
    }

    let live_before = LIVE.load(Ordering::Relaxed);
    let tenth = capacity / 10;
    for step in 0..10 {
        let mut window = Window::default();
        for i in step * tenth..(step + 1) * tenth {
            promote(&engine, &realm, &key("sess", i), &mut window);
        }
        window.report(&format!("{}–{}% full", step * 10, step * 10 + 10));
    }
    let cached = promotions();
    let live_after = LIVE.load(Ordering::Relaxed);
    let grown = live_after - live_before;
    let grown_kib = u32::try_from(grown / 1024).expect("heap growth fits u32 KiB");
    println!(
        "\nlive heap per cached entry: {} bytes ({} entries, {:.1} MiB)",
        grown / usize::try_from(cached.max(1)).expect("entry count fits usize"),
        cached,
        f64::from(grown_kib) / 1024.0
    );

    let mut window = Window::default();
    for i in 0..full_tier_promotes {
        promote(&engine, &realm, &key("late", i), &mut window);
    }
    window.report("full (evicts)");
    Ok(())
}
