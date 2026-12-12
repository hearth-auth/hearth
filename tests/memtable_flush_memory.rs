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

const FLUSH_BYTES: usize = 16 * 1024 * 1024;
const VALUE_BYTES: usize = 300;
const BATCH: usize = 500;

fn key(prefix: &str, i: usize) -> Vec<u8> {
    format!("{prefix}:{i:012}").into_bytes()
}

fn logical_bytes(key: &[u8]) -> usize {
    16 + key.len() + VALUE_BYTES
}

fn sst_files(dir: &Path) -> usize {
    let mut count = 0;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read data dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "sst") {
                count += 1;
            }
        }
    }
    count
}

fn open(dir: &tempfile::TempDir) -> EmbeddedStorageEngine {
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.set_memtable_flush_bytes(FLUSH_BYTES);
    config.compaction.enabled = false;
    EmbeddedStorageEngine::open(config).expect("open engine")
}

fn fill_below_threshold(engine: &EmbeddedStorageEngine, realm: &RealmId, dir: &Path) -> usize {
    let value = vec![b'v'; VALUE_BYTES];
    let mut logical = 0;
    let mut i = 0;
    while logical < FLUSH_BYTES * 95 / 100 {
        let batch: Vec<(Vec<u8>, Vec<u8>)> = (i..i + BATCH)
            .map(|n| (key("user", n), value.clone()))
            .collect();
        logical += batch.iter().map(|(k, _)| logical_bytes(k)).sum::<usize>();
        engine.put_batch(realm, &batch).expect("put_batch");
        i += BATCH;
    }
    assert_eq!(sst_files(dir), 0, "no flush below the threshold");
    logical
}

fn write_until_flushed(engine: &EmbeddedStorageEngine, realm: &RealmId, dir: &Path) {
    let value = vec![b'v'; VALUE_BYTES];
    let mut burst = 0;
    while sst_files(dir) == 0 {
        assert!(
            burst < FLUSH_BYTES / logical_bytes(&key("burst", 0)),
            "no SST after writing past the flush threshold"
        );
        let batch: Vec<(Vec<u8>, Vec<u8>)> = (burst..burst + 100)
            .map(|n| (key("burst", n), value.clone()))
            .collect();
        engine.put_batch(realm, &batch).expect("put_batch");
        burst += 100;
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn rss_anon_bytes() -> isize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let kib: isize = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("RssAnon in /proc/self/status");
    kib * 1024
}

#[test]
#[allow(clippy::cast_precision_loss)]
fn a_memtable_flush_holds_no_copy_of_the_sst_in_memory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = open(&dir);
    let realm = RealmId::generate();

    let logical = fill_below_threshold(&engine, &realm, dir.path());
    let before = reset_peak();
    write_until_flushed(&engine, &realm, dir.path());
    let transient = PEAK.load(Ordering::Relaxed) - before;

    let flushed = logical.cast_signed();
    assert!(
        transient < flushed / 2,
        "the flush held {transient} bytes of extra heap for {flushed} flushed bytes \
         ({:.2}x); a copy of the SST in memory is about 1x",
        transient as f64 / flushed as f64
    );
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn a_memtable_flush_gives_the_freed_memtable_back_to_the_system() {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine = open(&dir);
    let realm = RealmId::generate();

    let empty = rss_anon_bytes();
    let logical = fill_below_threshold(&engine, &realm, dir.path());
    let full = rss_anon_bytes();
    write_until_flushed(&engine, &realm, dir.path());
    let after = rss_anon_bytes();

    let memtable = full - empty;
    assert!(
        memtable > logical.cast_signed() / 2,
        "the full memtable must cost a measurable amount of memory: {memtable} bytes of \
         RssAnon for {logical} bytes of entries"
    );
    let kept = after - empty;
    assert!(
        kept < memtable / 4,
        "after the flush the process kept {kept} of the {memtable} bytes of RssAnon that \
         the memtable used"
    );
}
