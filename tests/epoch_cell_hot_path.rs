use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, ThreadId};

use hearth::core::EpochCell;

struct CountingAllocator;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

fn note_allocation() {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    }
}

// SAFETY: each method passes its arguments unchanged to `System`. The counting around the
// call reads only atomics and const thread-locals, which do not allocate.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarding unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations_during(f: impl FnOnce()) -> usize {
    ALLOCATIONS.store(0, Ordering::SeqCst);
    COUNTING.with(|c| c.set(true));
    f();
    COUNTING.with(|c| c.set(false));
    ALLOCATIONS.load(Ordering::SeqCst)
}

const MEASURED_LOADS: u64 = 1_000_000;
const MIN_CONCURRENT_OPS: u64 = 2_000;
const MAX_LOAD_FACTOR: u64 = 200;

fn loads_overlapping(progress: &AtomicU64, mut load: impl FnMut()) -> (u64, usize) {
    let mut loads = 0_u64;
    let allocated = allocations_during(|| {
        let start = progress.load(Ordering::Relaxed);
        loop {
            for _ in 0..1_024 {
                load();
            }
            loads += 1_024;
            let overlapped = progress.load(Ordering::Relaxed) - start >= MIN_CONCURRENT_OPS;
            if (loads >= MEASURED_LOADS && overlapped) || loads >= MEASURED_LOADS * MAX_LOAD_FACTOR
            {
                break;
            }
        }
        let steps = progress.load(Ordering::Relaxed) - start;
        assert!(
            steps >= MIN_CONCURRENT_OPS,
            "the concurrent thread made only {steps} steps during {loads} loads"
        );
    });
    (loads, allocated)
}

struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

static FOREIGN_WORK_ON_READER: AtomicUsize = AtomicUsize::new(0);

fn note_if_on_measuring_thread() {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        FOREIGN_WORK_ON_READER.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct DropLog {
    dropped: Mutex<Vec<(u64, ThreadId)>>,
}

impl DropLog {
    fn ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .dropped
            .lock()
            .expect("drop log")
            .iter()
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    fn threads(&self) -> Vec<ThreadId> {
        self.dropped
            .lock()
            .expect("drop log")
            .iter()
            .map(|(_, thread)| *thread)
            .collect()
    }
}

struct Logged {
    id: u64,
    log: Arc<DropLog>,
}

impl Logged {
    fn new(id: u64, log: &Arc<DropLog>) -> Self {
        Self {
            id,
            log: Arc::clone(log),
        }
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        self.log
            .dropped
            .lock()
            .expect("drop log")
            .push((self.id, thread::current().id()));
    }
}

#[test]
fn epoch_cell_meets_its_hot_path_contract_in_a_quiet_process() {
    let cache = EpochCell::from_pointee(HashMap::from([(7_u64, Arc::new(String::from("seven")))]));
    warm_loads_allocate_nothing_while_nothing_writes(&cache);
    let log = Arc::new(DropLog::default());
    let cell = writes_release_what_they_replace_before_returning(&log);
    a_pinned_reader_holds_the_grace_period_open(cell, &log);
    other_codes_epoch_garbage_never_reaches_a_load(&cache);
    a_running_writer_costs_at_most_one_allocation_per_1024_loads();
}

type Cache = EpochCell<HashMap<u64, Arc<String>>>;

fn warm_loads_allocate_nothing_while_nothing_writes(cache: &Cache) {
    for round in 0..16_u64 {
        cache.rcu(|current| {
            let mut next = current.clone();
            next.insert(round, Arc::new(round.to_string()));
            next
        });
    }
    for _ in 0..5_000 {
        black_box(cache.load().get(&7).map(Arc::clone));
    }
    let allocated = allocations_during(|| {
        for _ in 0..10_000 {
            black_box(cache.load().get(&7).map(Arc::clone));
            black_box(cache.load_full());
        }
    });
    assert_eq!(
        allocated, 0,
        "a warm EpochCell load allocated {allocated} times in 20,000 reads"
    );
}

fn writes_release_what_they_replace_before_returning(log: &Arc<DropLog>) -> EpochCell<Logged> {
    let cell = EpochCell::from_pointee(Logged::new(0, log));
    cell.store(Arc::new(Logged::new(1, log)));
    assert_eq!(
        log.ids(),
        vec![0],
        "with no reader pinned, store must release its predecessor before returning"
    );
    cell.rcu(|current| Logged::new(current.id + 1, log));
    assert_eq!(log.ids(), vec![0, 1], "and so must rcu");
    let me = thread::current().id();
    assert!(
        log.threads().iter().all(|t| *t == me),
        "a replaced value must be released on the thread that wrote"
    );
    cell
}

fn a_pinned_reader_holds_the_grace_period_open(cell: EpochCell<Logged>, log: &Arc<DropLog>) {
    let shared = Arc::new(cell);
    let (pinned_tx, pinned_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let reader = thread::spawn({
        let shared = Arc::clone(&shared);
        move || {
            let guard = shared.load();
            pinned_tx.send(guard.id).expect("writer is listening");
            release_rx.recv().expect("writer releases the reader");
            guard.id
        }
    });

    assert_eq!(pinned_rx.recv().expect("reader pinned"), 2);
    shared.store(Arc::new(Logged::new(3, log)));
    shared.store(Arc::new(Logged::new(4, log)));
    assert_eq!(
        log.ids(),
        vec![0, 1],
        "no value may be released while a reader pinned before the writes is still pinned"
    );

    release_tx.send(()).expect("reader is waiting");
    assert_eq!(reader.join().expect("reader thread"), 2);

    shared.reclaim();
    assert_eq!(
        log.ids(),
        vec![0, 1, 2, 3],
        "once the reader unpinned, reclaim must release everything it held back"
    );

    shared.store(Arc::new(Logged::new(5, log)));
    assert_eq!(log.ids(), vec![0, 1, 2, 3, 4]);
    assert_eq!(shared.load().id, 5);
    let me = thread::current().id();
    assert!(
        log.threads().iter().all(|t| *t == me),
        "every release ran on the writing thread, never on the reader"
    );
}

fn other_codes_epoch_garbage_never_reaches_a_load(cache: &Cache) {
    for _ in 0..10_000 {
        black_box(cache.load().get(&7).map(Arc::clone));
    }
    let deferred = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let (loads, allocated) = thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                let guard = crossbeam_epoch::pin();
                guard.defer(note_if_on_measuring_thread);
                guard.flush();
                deferred.fetch_add(1, Ordering::Relaxed);
            }
        });
        let _stop = StopOnDrop(&stop);
        loads_overlapping(&deferred, || {
            black_box(cache.load().get(&7).map(Arc::clone));
        })
    });
    assert_eq!(
        FOREIGN_WORK_ON_READER.load(Ordering::Relaxed),
        0,
        "an EpochCell load ran work another thread deferred to crossbeam-epoch's default collector"
    );
    assert_eq!(
        allocated, 0,
        "work deferred to crossbeam-epoch's default collector cost EpochCell loads \
         {allocated} allocations in {loads} loads"
    );
}

fn a_running_writer_costs_at_most_one_allocation_per_1024_loads() {
    let counter = EpochCell::from_pointee(0_u64);
    let writes = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let (loads, allocated) = thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                counter.rcu(|n| n + 1);
                writes.fetch_add(1, Ordering::Relaxed);
            }
        });
        let _stop = StopOnDrop(&stop);
        loads_overlapping(&writes, || {
            black_box(*counter.load());
        })
    });
    let bound = usize::try_from(loads / 1_024 + 2).expect("the bound fits a usize");
    assert!(
        allocated <= bound,
        "with a writer running, {loads} loads allocated {allocated} times, more than \
         the collector's bound of one per 1,024 loads ({bound})"
    );
    assert_eq!(
        *counter.load(),
        writes.load(Ordering::Relaxed),
        "every write landed"
    );
}
