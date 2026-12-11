use std::collections::HashMap;
use std::sync::{Arc, LockResult, Mutex, MutexGuard};

pub(super) type AdvisoryLockMap = Mutex<HashMap<String, Arc<Mutex<()>>>>;

pub(super) struct AdvisoryLock<'a> {
    map: &'a AdvisoryLockMap,
    key: String,
    inner: Arc<Mutex<()>>,
}

impl<'a> AdvisoryLock<'a> {
    pub(super) fn acquire(map: &'a AdvisoryLockMap, key: &str) -> Self {
        let inner = {
            let mut guard = map.lock().expect("advisory lock map poisoned");
            Arc::clone(
                guard
                    .entry(key.to_string())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };
        Self {
            map,
            key: key.to_string(),
            inner,
        }
    }

    pub(super) fn lock(&self) -> LockResult<MutexGuard<'_, ()>> {
        self.inner.lock()
    }

    pub(super) fn try_lock(&self) -> std::sync::TryLockResult<MutexGuard<'_, ()>> {
        self.inner.try_lock()
    }

    #[cfg(test)]
    pub(super) fn mutex(&self) -> &Mutex<()> {
        &self.inner
    }
}

impl Drop for AdvisoryLock<'_> {
    fn drop(&mut self) {
        let Ok(mut guard) = self.map.lock() else {
            return;
        };
        if let Some(existing) = guard.get(&self.key) {
            if Arc::strong_count(existing) == 2 && Arc::ptr_eq(existing, &self.inner) {
                guard.remove(&self.key);
            }
        }
    }
}
