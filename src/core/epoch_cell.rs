use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use crossbeam_epoch as epoch;

static COLLECTOR: LazyLock<epoch::Collector> = LazyLock::new(epoch::Collector::new);

thread_local! {
    static PARTICIPANT: epoch::LocalHandle = COLLECTOR.register();
}

#[inline]
fn pin() -> epoch::Guard {
    PARTICIPANT
        .try_with(epoch::LocalHandle::pin)
        .unwrap_or_else(|_| COLLECTOR.register().pin())
}

fn is_pinned() -> bool {
    PARTICIPANT
        .try_with(epoch::LocalHandle::is_pinned)
        .unwrap_or(false)
}

const RECLAIM_NUDGES: usize = 4;

pub struct EpochCell<T> {
    current: AtomicPtr<T>,
    retired: Mutex<Vec<Retired<T>>>,
    _owns: PhantomData<Arc<T>>,
}

struct Retired<T> {
    _value: Arc<T>,
    grace_elapsed: Arc<AtomicBool>,
}

impl<T> Retired<T> {
    fn grace_elapsed(&self) -> bool {
        self.grace_elapsed.load(Ordering::Acquire)
    }
}

#[must_use = "an EpochGuard pins the thread until it is dropped"]
pub struct EpochGuard<'a, T> {
    ptr: *const T,
    pin: epoch::Guard,
    _cell: PhantomData<&'a EpochCell<T>>,
}

impl<T> Deref for EpochGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: `ptr` was loaded from an `EpochCell` after `pin` pinned this
        // thread in `COLLECTOR`, the collector every write retires into. The
        // load is `Acquire` and pairs with the `Release` half of the write that
        // published `ptr`, so the value's contents are visible here. The
        // cell only ever holds non-null `Arc::into_raw` pointers and owns a
        // strong count for each: while it is current, and on the retired list
        // after a write replaces it. A retired value is dropped only after its
        // grace-period flag is raised, and `crossbeam-epoch` runs the callback
        // that raises it only once every thread pinned in `COLLECTOR` at
        // retirement has unpinned — this one included, and it cannot unpin
        // before `pin` drops. The borrow `'a` on the cell rules out the cell
        // itself dropping first. So the value stays allocated for as long as
        // the returned reference, which cannot outlive `self`. The cell never
        // hands out `&mut T` to a published value, so a shared reference is
        // sound; interior mutability, such as the hot tier's atomic reference
        // bits, goes through `UnsafeCell` as it would behind any `&T`.
        unsafe { &*self.ptr }
    }
}

impl<T: fmt::Debug> fmt::Debug for EpochGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<T> EpochCell<T> {
    #[must_use]
    pub fn from_pointee(value: T) -> Self {
        Self::from_arc(Arc::new(value))
    }

    #[must_use]
    pub fn from_arc(value: Arc<T>) -> Self {
        Self {
            current: AtomicPtr::new(Arc::into_raw(value).cast_mut()),
            retired: Mutex::new(Vec::new()),
            _owns: PhantomData,
        }
    }

    #[inline]
    pub fn load(&self) -> EpochGuard<'_, T> {
        let pin = pin();
        let ptr = self.current.load(Ordering::Acquire);
        EpochGuard {
            ptr,
            pin,
            _cell: PhantomData,
        }
    }

    #[must_use]
    pub fn load_full(&self) -> Arc<T> {
        let guard = self.load();
        // SAFETY: `guard.ptr` came from `Arc::into_raw`, and for as long as
        // `guard` pins this thread the strong count the cell (or its retired
        // list) owns for it cannot be released — the argument in
        // `EpochGuard::deref`. The count is therefore at least one throughout
        // this block, so incrementing it and adopting the increment with
        // `from_raw` hands the caller an `Arc` of its own.
        unsafe {
            Arc::increment_strong_count(guard.ptr);
            Arc::from_raw(guard.ptr)
        }
    }

    pub fn store(&self, value: Arc<T>) {
        let next = Arc::into_raw(value).cast_mut();
        let pin = pin();
        let prev = self.current.swap(next, Ordering::AcqRel);
        self.retire(prev, pin);
    }

    pub fn rcu<F>(&self, mut f: F)
    where
        F: FnMut(&T) -> T,
    {
        let mut current = self.load();
        loop {
            let next = Arc::new(f(&current));
            let next_ptr = Arc::as_ptr(&next).cast_mut();
            match self.current.compare_exchange(
                current.ptr.cast_mut(),
                next_ptr,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(prev) => {
                    let published = Arc::into_raw(next);
                    debug_assert!(std::ptr::eq(published, next_ptr));
                    let EpochGuard { pin, .. } = current;
                    self.retire(prev, pin);
                    return;
                }
                Err(actual) => current.ptr = actual.cast_const(),
            }
        }
    }

    fn retire(&self, prev: *mut T, pin: epoch::Guard) {
        // SAFETY: `prev` is the pointer this cell held until the swap or
        // compare-and-swap that returned it: produced by `Arc::into_raw`, with
        // one strong count owned by the cell. The atomic exchange removed it
        // from the cell, so exactly one write receives it and adopts that
        // count here; nothing else ever will.
        let value = unsafe { Arc::from_raw(prev) };

        let grace_elapsed = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&grace_elapsed);
        pin.defer(move || signal.store(true, Ordering::Release));
        pin.flush();
        drop(pin);

        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Retired {
                _value: value,
                grace_elapsed: Arc::clone(&grace_elapsed),
            });

        nudge_collector(&grace_elapsed);
        self.release_elapsed();
    }

    pub fn reclaim(&self) {
        let newest = self
            .retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .map(|retired| Arc::clone(&retired.grace_elapsed));
        if let Some(grace_elapsed) = newest {
            nudge_collector(&grace_elapsed);
        }
        self.release_elapsed();
    }

    #[cfg(test)]
    pub(crate) fn retired_len(&self) -> usize {
        self.retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn release_elapsed(&self) {
        let released: Vec<Retired<T>> = self
            .retired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extract_if(.., |retired| retired.grace_elapsed())
            .collect();
        drop(released);
    }
}

fn nudge_collector(grace_elapsed: &AtomicBool) {
    for _ in 0..RECLAIM_NUDGES {
        if grace_elapsed.load(Ordering::Acquire) {
            return;
        }
        if is_pinned() {
            return;
        }
        pin().flush();
    }
}

impl<T> Drop for EpochCell<T> {
    fn drop(&mut self) {
        let current = *self.current.get_mut();
        // SAFETY: `current` came from `Arc::into_raw` and the cell owns one
        // strong count for it. `&mut self` proves no `EpochGuard` and no
        // in-flight `load_full` borrows this cell, so nothing reads through
        // `current` again; adopting the count releases the cell's share. The
        // same proof lets `retired` drop with the cell before its grace periods
        // end: a reader reaches a retired value only through a borrow of this
        // cell.
        drop(unsafe { Arc::from_raw(current) });
    }
}

impl<T: Default> Default for EpochCell<T> {
    fn default() -> Self {
        Self::from_pointee(T::default())
    }
}

impl<T: fmt::Debug> fmt::Debug for EpochCell<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EpochCell").field(&*self.load()).finish()
    }
}

pub struct EpochCellOption<T> {
    inner: EpochCell<Option<Arc<T>>>,
}

impl<T> EpochCellOption<T> {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: EpochCell::from_pointee(None),
        }
    }

    #[inline]
    pub fn load(&self) -> EpochGuard<'_, Option<Arc<T>>> {
        self.inner.load()
    }

    #[must_use]
    pub fn load_full(&self) -> Option<Arc<T>> {
        self.inner.load().as_ref().map(Arc::clone)
    }

    pub fn store(&self, value: Option<Arc<T>>) {
        self.inner.store(Arc::new(value));
    }

    pub fn reclaim(&self) {
        self.inner.reclaim();
    }

    #[cfg(test)]
    pub(crate) fn retired_len(&self) -> usize {
        self.inner.retired_len()
    }
}

impl<T> Default for EpochCellOption<T> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T: fmt::Debug> fmt::Debug for EpochCellOption<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EpochCellOption")
            .field(&*self.inner.load())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{EpochCell, EpochCellOption};
    use proptest::prelude::*;
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Barrier};
    use std::thread;

    const fn stress(n: u64) -> u64 {
        if cfg!(miri) {
            n / 100 + 2
        } else {
            n
        }
    }

    struct Tracked {
        id: u64,
        drops: Arc<AtomicUsize>,
    }

    impl Tracked {
        fn new(id: u64, drops: &Arc<AtomicUsize>) -> Self {
            Self {
                id,
                drops: Arc::clone(drops),
            }
        }
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn load_and_load_full_see_the_initial_value() {
        let cell = EpochCell::from_pointee(7_u64);
        assert_eq!(*cell.load(), 7);

        let full = cell.load_full();
        assert_eq!(*full, 7);
        let guard = cell.load();
        assert!(
            std::ptr::eq(std::ptr::from_ref::<u64>(&guard), Arc::as_ptr(&full)),
            "load and load_full must reach the same allocation"
        );
    }

    #[test]
    fn from_arc_adopts_the_shared_value() {
        let shared = Arc::new(String::from("initial"));
        let cell = EpochCell::from_arc(Arc::clone(&shared));
        assert!(Arc::ptr_eq(&cell.load_full(), &shared));

        let next = Arc::new(String::from("replaced"));
        cell.store(Arc::clone(&next));
        assert!(Arc::ptr_eq(&cell.load_full(), &next));
        assert_eq!(*shared, "initial", "the caller's own Arc is untouched");
    }

    #[test]
    fn store_publishes_the_new_value_and_keeps_an_owned_old_one() {
        let cell = EpochCell::from_pointee(String::from("a"));
        let old = cell.load_full();

        cell.store(Arc::new(String::from("b")));

        assert_eq!(*cell.load(), "b");
        assert_eq!(*old, "a", "an Arc taken before the store outlives it");
    }

    #[test]
    fn rcu_derives_the_next_value_from_the_current_one() {
        let cell = EpochCell::from_pointee(vec![1_u32]);
        cell.rcu(|current| {
            let mut next = current.clone();
            next.push(2);
            next
        });
        assert_eq!(*cell.load(), vec![1, 2]);
    }

    #[test]
    fn rcu_reruns_against_the_value_a_racing_writer_installed() {
        let cell = EpochCell::from_pointee(0_u64);
        let mut seen = Vec::new();

        cell.rcu(|current| {
            seen.push(*current);
            if seen.len() == 1 {
                cell.store(Arc::new(100));
            }
            *current + 1
        });

        assert_eq!(
            seen,
            vec![0, 100],
            "the closure must re-run against the racing writer's value"
        );
        assert_eq!(*cell.load(), 101, "the racing store must not be lost");
    }

    fn reclaim_until<T>(cell: &EpochCell<T>, drops: &AtomicUsize, expected: usize) {
        for _ in 0..100_000 {
            if drops.load(Ordering::SeqCst) >= expected {
                break;
            }
            cell.reclaim();
            thread::yield_now();
        }
        assert_eq!(
            drops.load(Ordering::SeqCst),
            expected,
            "the cell did not release exactly the replaced values"
        );
    }

    #[test]
    fn a_write_releases_what_it_replaced_once_no_reader_can_hold_it() {
        let drops = Arc::new(AtomicUsize::new(0));
        let cell = EpochCell::from_pointee(Tracked::new(0, &drops));

        cell.store(Arc::new(Tracked::new(1, &drops)));
        reclaim_until(&cell, &drops, 1);

        cell.rcu(|current| Tracked::new(current.id + 1, &drops));
        reclaim_until(&cell, &drops, 2);
        assert_eq!(cell.load().id, 2);
    }

    #[test]
    fn a_pinned_reader_keeps_a_replaced_value_alive() {
        let drops = Arc::new(AtomicUsize::new(0));
        let cell = Arc::new(EpochCell::from_pointee(Tracked::new(0, &drops)));
        let (pinned_tx, pinned_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let reader = thread::spawn({
            let cell = Arc::clone(&cell);
            move || {
                let guard = cell.load();
                pinned_tx.send(guard.id).expect("main thread is listening");
                release_rx.recv().expect("main thread releases the reader");
                guard.id
            }
        });

        assert_eq!(pinned_rx.recv().expect("reader pinned"), 0);
        cell.store(Arc::new(Tracked::new(1, &drops)));
        cell.store(Arc::new(Tracked::new(2, &drops)));
        assert_eq!(
            drops.load(Ordering::SeqCst),
            0,
            "nothing may be released while a reader that pinned before the writes is still pinned"
        );

        release_tx.send(()).expect("reader is waiting");
        assert_eq!(
            reader.join().expect("reader thread"),
            0,
            "the pinned reader still reads the value it loaded"
        );

        cell.store(Arc::new(Tracked::new(3, &drops)));
        reclaim_until(&cell, &drops, 3);
        assert_eq!(cell.load().id, 3);
    }

    thread_local! {
        static IS_READER: Cell<bool> = const { Cell::new(false) };
    }

    struct DropSite {
        on_reader: Arc<AtomicUsize>,
    }

    impl Drop for DropSite {
        fn drop(&mut self) {
            if IS_READER.with(Cell::get) {
                self.on_reader.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn replaced_values_are_never_dropped_on_a_reader_thread() {
        let on_reader = Arc::new(AtomicUsize::new(0));
        let cell = Arc::new(EpochCell::from_pointee(DropSite {
            on_reader: Arc::clone(&on_reader),
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    IS_READER.with(|r| r.set(true));
                    let mut loads = 0_u64;
                    while !stop.load(Ordering::Relaxed) || loads < stress(1_000) {
                        let guard = cell.load();
                        std::hint::black_box(&*guard);
                        loads += 1;
                    }
                })
            })
            .collect();

        for _ in 0..stress(2_000) {
            cell.store(Arc::new(DropSite {
                on_reader: Arc::clone(&on_reader),
            }));
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread");
        }

        assert_eq!(
            on_reader.load(Ordering::SeqCst),
            0,
            "a replaced value was dropped inside a reader"
        );
    }

    #[test]
    fn loads_never_run_work_deferred_to_the_default_collector() {
        static RAN_ON_READER: AtomicUsize = AtomicUsize::new(0);
        fn note_if_on_reader() {
            if IS_READER.try_with(Cell::get).unwrap_or(false) {
                RAN_ON_READER.fetch_add(1, Ordering::SeqCst);
            }
        }

        let cell = Arc::new(EpochCell::from_pointee(0_u64));
        let stop = Arc::new(AtomicBool::new(false));
        let start = Arc::new(Barrier::new(5));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    IS_READER.with(|r| r.set(true));
                    start.wait();
                    let mut loads = 0_u64;
                    while !stop.load(Ordering::Relaxed) || loads < stress(100_000) {
                        std::hint::black_box(*cell.load());
                        loads += 1;
                    }
                })
            })
            .collect();

        start.wait();
        for _ in 0..stress(20_000) {
            let guard = crossbeam_epoch::pin();
            guard.defer(note_if_on_reader);
            guard.flush();
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread");
        }

        assert_eq!(
            RAN_ON_READER.load(Ordering::SeqCst),
            0,
            "an EpochCell load ran work deferred to crossbeam-epoch's default collector"
        );
    }

    #[test]
    fn a_default_collector_guard_does_not_hold_back_reclamation() {
        let drops = Arc::new(AtomicUsize::new(0));
        let cell = EpochCell::from_pointee(Tracked::new(0, &drops));

        let foreign = crossbeam_epoch::pin();
        cell.store(Arc::new(Tracked::new(1, &drops)));
        reclaim_until(&cell, &drops, 1);
        drop(foreign);

        assert_eq!(cell.load().id, 1);
    }

    #[test]
    fn concurrent_rcu_never_loses_an_update() {
        const WRITERS: u64 = 4;
        const PER_WRITER: u64 = stress(2_500);

        let cell = Arc::new(EpochCell::from_pointee(0_u64));
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    let mut last = 0_u64;
                    while !stop.load(Ordering::Relaxed) {
                        let seen = *cell.load();
                        assert!(seen >= last, "counter went backwards: {last} then {seen}");
                        assert!(seen <= WRITERS * PER_WRITER, "counter overshot: {seen}");
                        last = seen;
                    }
                })
            })
            .collect();

        let writers: Vec<_> = (0..WRITERS)
            .map(|_| {
                let cell = Arc::clone(&cell);
                thread::spawn(move || {
                    for _ in 0..PER_WRITER {
                        cell.rcu(|current| *current + 1);
                    }
                })
            })
            .collect();

        for w in writers {
            w.join().expect("writer thread");
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread");
        }

        assert_eq!(
            *cell.load(),
            WRITERS * PER_WRITER,
            "an rcu increment was lost"
        );
    }

    #[test]
    fn concurrent_store_publishes_the_last_value() {
        const STORES: u64 = stress(5_000);

        let cell = Arc::new(EpochCell::from_pointee(0_u64));
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let seen = *cell.load_full();
                        assert!(seen <= STORES, "observed a value never stored: {seen}");
                    }
                })
            })
            .collect();

        for i in 1..=STORES {
            cell.store(Arc::new(i));
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread");
        }

        assert_eq!(*cell.load(), STORES, "the last store was not published");
    }

    #[derive(Clone)]
    struct Versioned {
        version: u64,
        check: u64,
        label: String,
        payload: HashMap<u64, Vec<String>>,
    }

    impl Versioned {
        fn new(version: u64) -> Self {
            let payload = (0..=(version % 8))
                .map(|k| (k, vec![version.to_string(); 3]))
                .collect();
            Self {
                version,
                check: !version,
                label: format!("v{version}"),
                payload,
            }
        }

        fn assert_consistent(&self) {
            assert_eq!(self.check, !self.version, "torn header");
            assert_eq!(self.label, format!("v{}", self.version), "torn label");
            assert_eq!(
                self.payload.len() as u64,
                (self.version % 8) + 1,
                "torn map"
            );
            let expected = self.version.to_string();
            for strings in self.payload.values() {
                assert!(strings.iter().all(|s| *s == expected), "torn payload");
            }
        }
    }

    #[test]
    fn concurrent_readers_never_observe_a_torn_or_freed_value() {
        const WRITERS: u64 = 2;
        const PER_WRITER: u64 = stress(1_500);

        let cell = Arc::new(EpochCell::from_pointee(Versioned::new(0)));
        let stop = Arc::new(AtomicBool::new(false));
        let start = Arc::new(Barrier::new(
            4 + usize::try_from(WRITERS).expect("writer count fits usize"),
        ));

        let readers: Vec<_> = (0..4)
            .map(|i| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    let mut last = 0_u64;
                    while !stop.load(Ordering::Relaxed) {
                        let version = if i % 2 == 0 {
                            let guard = cell.load();
                            guard.assert_consistent();
                            guard.version
                        } else {
                            let owned = cell.load_full();
                            owned.assert_consistent();
                            owned.version
                        };
                        assert!(version >= last, "version went backwards");
                        last = version;
                    }
                })
            })
            .collect();

        let writers: Vec<_> = (0..WRITERS)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    for _ in 0..PER_WRITER {
                        cell.rcu(|current| {
                            current.assert_consistent();
                            Versioned::new(current.version + 1)
                        });
                    }
                })
            })
            .collect();

        for w in writers {
            w.join().expect("writer thread");
        }
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread");
        }

        let last = cell.load();
        last.assert_consistent();
        assert_eq!(last.version, WRITERS * PER_WRITER, "an rcu was lost");
    }

    #[test]
    fn load_full_outlives_the_cell() {
        let cell = EpochCell::from_pointee(String::from("kept"));
        let owned = cell.load_full();
        drop(cell);
        assert_eq!(*owned, "kept");
    }

    #[test]
    fn dropping_the_cell_releases_every_value_it_still_holds() {
        let drops = Arc::new(AtomicUsize::new(0));
        {
            let cell = EpochCell::from_pointee(Tracked::new(0, &drops));
            let pin_that_keeps_every_write_retired = super::pin();
            for id in 1..=5 {
                cell.store(Arc::new(Tracked::new(id, &drops)));
            }
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            drop(pin_that_keeps_every_write_retired);
        }
        assert_eq!(
            drops.load(Ordering::SeqCst),
            6,
            "the current value and all five retired ones, each exactly once"
        );
    }

    #[test]
    fn option_cell_round_trips_some_and_none() {
        let cell: EpochCellOption<String> = EpochCellOption::empty();
        assert!(cell.load().is_none());
        assert!(cell.load_full().is_none());

        cell.store(Some(Arc::new(String::from("parked"))));
        assert_eq!(cell.load().as_deref().map(String::as_str), Some("parked"));
        let owned = cell.load_full().expect("a value is stored");

        cell.store(None);
        assert!(cell.load().is_none());
        assert_eq!(*owned, "parked", "an owned Arc outlives the clear");
    }

    #[derive(Debug, Clone)]
    enum Op {
        Store(u64),
        Add(u64),
        HoldThenStore(u64),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            any::<u64>().prop_map(Op::Store),
            any::<u64>().prop_map(Op::Add),
            any::<u64>().prop_map(Op::HoldThenStore),
        ]
    }

    fn proptest_config() -> ProptestConfig {
        if cfg!(miri) {
            ProptestConfig {
                cases: 4,
                failure_persistence: None,
                ..ProptestConfig::default()
            }
        } else {
            ProptestConfig::default()
        }
    }

    proptest! {
        #![proptest_config(proptest_config())]

        #[test]
        fn any_write_sequence_matches_a_model_and_releases_each_value_once(
            ops in proptest::collection::vec(op(), 0..48)
        ) {
            let drops = Arc::new(AtomicUsize::new(0));
            let mut created = 1_usize;
            let cell = EpochCell::from_pointee(Tracked::new(0, &drops));
            let mut model = 0_u64;

            for op in ops {
                match op {
                    Op::Store(v) => {
                        cell.store(Arc::new(Tracked::new(v, &drops)));
                        model = v;
                    }
                    Op::Add(d) => {
                        cell.rcu(|current| Tracked::new(current.id.wrapping_add(d), &drops));
                        model = model.wrapping_add(d);
                    }
                    Op::HoldThenStore(v) => {
                        let held = cell.load_full();
                        cell.store(Arc::new(Tracked::new(v, &drops)));
                        prop_assert_eq!(held.id, model, "a held Arc kept its value");
                        model = v;
                    }
                }
                created += 1;
                prop_assert_eq!(cell.load().id, model);
                prop_assert_eq!(cell.load_full().id, model);
            }

            drop(cell);
            prop_assert_eq!(drops.load(Ordering::SeqCst), created);
        }
    }
}
