use std::cell::RefCell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::core::LockUnpoisoned;

use super::{ClusterUnavailableCause, StorageError};

const VAIN_WAIT_COUNTS_FOR: Duration = Duration::from_secs(1);

thread_local! {
    static CALL: RefCell<Option<WriteTrace>> = const { RefCell::new(None) };
}

tokio::task_local! {
    static REQUEST: WriteTrace;
}

#[derive(Debug, Clone, Default)]
pub struct WriteTrace(Arc<Trace>);

#[derive(Debug, Default)]
struct Trace {
    has_written: AtomicBool,
    waited_in_vain: Mutex<Option<(Instant, VainWait)>>,
}

#[derive(Debug)]
pub(crate) struct VainWait {
    pub(crate) ended_with: StorageError,
    pub(crate) was_last_attempt: bool,
}

impl VainWait {
    fn copy(&self) -> Self {
        Self {
            ended_with: self.ended_with.copy(),
            was_last_attempt: self.was_last_attempt,
        }
    }
}

struct Restore(Option<WriteTrace>);

impl Drop for Restore {
    fn drop(&mut self) {
        CALL.set(self.0.take());
    }
}

impl WriteTrace {
    pub async fn over_request<T>(request: impl Future<Output = T>) -> T {
        REQUEST.scope(Self::default(), request).await
    }

    #[must_use]
    pub fn of_request() -> Self {
        REQUEST.try_with(Clone::clone).unwrap_or_default()
    }

    pub fn during<T>(self, call: impl FnOnce() -> T) -> T {
        let _restore = Restore(CALL.replace(Some(self)));
        call()
    }

    fn current() -> Option<Self> {
        CALL.with_borrow(Clone::clone)
            .or_else(|| REQUEST.try_with(Clone::clone).ok())
    }

    pub(crate) fn note_write() {
        if let Some(trace) = Self::current() {
            trace.0.has_written.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn unavailable(cause: ClusterUnavailableCause, reason: String) -> StorageError {
        if Self::has_written() {
            return StorageError::ClusterWriteOutcomeUnknown {
                reason: format!("an earlier write of this request was made; then: {reason}"),
            };
        }
        StorageError::ClusterUnavailable { cause, reason }
    }

    pub(crate) fn has_written() -> bool {
        Self::current().is_some_and(|trace| trace.0.has_written.load(Ordering::Relaxed))
    }

    pub(crate) fn note_vain_wait(wait: VainWait) {
        if let Some(trace) = Self::current() {
            *trace.0.waited_in_vain.lock_unpoisoned() = Some((Instant::now(), wait));
        }
    }

    pub(crate) fn recent_vain_wait() -> Option<VainWait> {
        let trace = Self::current()?;
        let waited = trace.0.waited_in_vain.lock_unpoisoned();
        let (at, wait) = waited.as_ref()?;
        (at.elapsed() < VAIN_WAIT_COUNTS_FOR).then(|| wait.copy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_is_remembered_for_its_own_call_only() {
        WriteTrace::note_write();
        assert!(!WriteTrace::has_written(), "outside a call");
        WriteTrace::default().during(|| {
            assert!(!WriteTrace::has_written());
            WriteTrace::note_write();
            assert!(WriteTrace::has_written());
            WriteTrace::default().during(|| assert!(!WriteTrace::has_written()));
            assert!(WriteTrace::has_written());
        });
        assert!(!WriteTrace::has_written());
        let panicked = std::panic::catch_unwind(|| {
            WriteTrace::default().during(|| {
                WriteTrace::note_write();
                panic!("the call failed");
            });
        });
        assert!(panicked.is_err_and(|_| !WriteTrace::has_written()));
    }

    #[tokio::test]
    async fn a_handler_that_writes_without_a_call_is_part_of_its_request() {
        WriteTrace::over_request(async {
            assert!(!WriteTrace::has_written());
            WriteTrace::note_write();
            assert!(WriteTrace::has_written());
            let later_call = WriteTrace::of_request();
            assert!(later_call.during(WriteTrace::has_written));
        })
        .await;
        WriteTrace::over_request(async { assert!(!WriteTrace::has_written()) }).await;
    }

    #[tokio::test]
    async fn the_calls_of_one_request_share_what_they_wrote() {
        let blocking = |call: fn() -> bool| {
            let trace = WriteTrace::of_request();
            async move {
                tokio::task::spawn_blocking(move || trace.during(call))
                    .await
                    .unwrap()
            }
        };
        let write = || {
            WriteTrace::note_write();
            WriteTrace::has_written()
        };
        WriteTrace::over_request(async {
            assert!(!blocking(WriteTrace::has_written).await);
            assert!(blocking(write).await);
            assert!(blocking(WriteTrace::has_written).await);
        })
        .await;
        WriteTrace::over_request(async {
            assert!(!blocking(WriteTrace::has_written).await);
        })
        .await;
    }
}
