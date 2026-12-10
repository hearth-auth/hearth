use std::sync::{Arc, PoisonError, RwLock};

#[derive(Debug)]
pub struct SwapCell<T> {
    inner: RwLock<Arc<T>>,
}

impl<T> SwapCell<T> {
    #[must_use]
    pub fn from_pointee(value: T) -> Self {
        Self::from_arc(Arc::new(value))
    }

    #[must_use]
    pub fn from_arc(value: Arc<T>) -> Self {
        Self {
            inner: RwLock::new(value),
        }
    }

    #[must_use]
    pub fn load(&self) -> Arc<T> {
        Arc::clone(&self.inner.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn store(&self, value: Arc<T>) {
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = value;
    }

    pub fn rcu<F>(&self, f: F)
    where
        F: FnOnce(&Arc<T>) -> T,
    {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let next = Arc::new(f(&guard));
        *guard = next;
    }
}

#[cfg(test)]
mod tests {
    use super::SwapCell;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn concurrent_rcu_never_loses_an_update() {
        const WRITERS: u64 = 4;
        const PER_WRITER: u64 = 250;

        let cell = Arc::new(SwapCell::from_pointee(0_u64));
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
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
                std::thread::spawn(move || {
                    for _ in 0..PER_WRITER {
                        cell.rcu(|current| **current + 1);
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
        const STORES: u64 = 2_000;

        let cell = Arc::new(SwapCell::from_pointee(0_u64));
        let stop = Arc::new(AtomicBool::new(false));

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut observed_nonzero = false;
                    while !stop.load(Ordering::Relaxed) {
                        let seen = *cell.load();
                        assert!(seen <= STORES, "observed a value never stored: {seen}");
                        observed_nonzero |= seen > 0;
                    }
                    observed_nonzero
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

    #[test]
    fn from_arc_adopts_the_shared_value() {
        let shared = Arc::new(String::from("initial"));
        let cell = SwapCell::from_arc(Arc::clone(&shared));
        assert!(Arc::ptr_eq(&cell.load(), &shared));

        let next = Arc::new(String::from("replaced"));
        cell.store(Arc::clone(&next));
        assert!(Arc::ptr_eq(&cell.load(), &next));
    }
}
