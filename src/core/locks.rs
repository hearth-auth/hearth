use std::sync::{
    Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
};

pub trait LockUnpoisoned<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T>;

    fn try_lock_unpoisoned(&self) -> Option<MutexGuard<'_, T>>;

    fn lock_or_reset(&self, reset: impl FnOnce(&mut T)) -> MutexGuard<'_, T>;
}

impl<T> LockUnpoisoned<T> for Mutex<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_lock_unpoisoned(&self) -> Option<MutexGuard<'_, T>> {
        match self.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    fn lock_or_reset(&self, reset: impl FnOnce(&mut T)) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            reset(&mut guard);
            self.clear_poison();
            guard
        })
    }
}

pub trait RwLockUnpoisoned<T> {
    fn read_unpoisoned(&self) -> RwLockReadGuard<'_, T>;

    fn write_unpoisoned(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T> RwLockUnpoisoned<T> for RwLock<T> {
    fn read_unpoisoned(&self) -> RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_unpoisoned(&self) -> RwLockWriteGuard<'_, T> {
        self.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HalfWritten;

impl std::fmt::Display for HalfWritten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a panic may have left this data half written; restart the server")
    }
}

impl std::error::Error for HalfWritten {}

pub trait LockOrRefuse<T> {
    fn lock_or_refuse(&self) -> Result<MutexGuard<'_, T>, HalfWritten>;
}

impl<T> LockOrRefuse<T> for Mutex<T> {
    fn lock_or_refuse(&self) -> Result<MutexGuard<'_, T>, HalfWritten> {
        self.lock().map_err(|_| HalfWritten)
    }
}

#[cfg(test)]
pub(crate) fn panic_under<T>(lock: &Mutex<T>) {
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = lock.lock().expect("lock");
        panic!("a request panics while it holds the lock");
    }));
    assert!(panicked.is_err_and(|_| lock.is_poisoned()));
}
