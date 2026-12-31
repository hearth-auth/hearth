use std::cell::RefCell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::core::{LockUnpoisoned, RealmId};

use super::{ClusterUnavailableCause, Precondition, StorageError};

const VAIN_WAIT_COUNTS_FOR: Duration = Duration::from_secs(1);

thread_local! {
    static CALL: RefCell<Option<WriteTrace>> = const { RefCell::new(None) };
}

tokio::task_local! {
    static REQUEST: WriteTrace;
}

#[derive(Debug, Clone, Default)]
pub struct WriteTrace(Arc<Trace>, Marks, Arc<Mutex<Step>>);

#[derive(Debug, Default)]
struct Step {
    checked: Vec<(RealmId, Precondition)>,
    overtaken: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Marks {
    #[default]
    FirstWrite,
    NoWrite,
}

#[derive(Debug, Default)]
struct Trace {
    has_written: AtomicBool,
    repeat_mark: Option<Vec<u8>>,
    repeat_mark_taken: AtomicBool,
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

pub(crate) struct FirstWrite {
    pub(crate) repeat_mark: Option<Vec<u8>>,
    pub(crate) checked: Vec<Precondition>,
    realm: RealmId,
    trace: WriteTrace,
}

impl FirstWrite {
    pub(crate) fn not_written(self) {
        if self.repeat_mark.is_some() {
            let taken = &self.trace.0.repeat_mark_taken;
            taken.store(false, Ordering::SeqCst);
        }
        let rows = self
            .checked
            .into_iter()
            .map(|row| (self.realm.clone(), row));
        self.trace.2.lock_unpoisoned().checked.extend(rows);
    }

    pub(crate) fn overtaken(&self) -> StorageError {
        self.trace.2.lock_unpoisoned().overtaken = true;
        StorageError::CheckOvertaken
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

    pub async fn over_repeatable_request<T>(
        repeat_mark: Option<Vec<u8>>,
        request: impl Future<Output = T>,
    ) -> T {
        let trace = Self(
            Arc::new(Trace {
                repeat_mark,
                ..Trace::default()
            }),
            Marks::FirstWrite,
            Arc::default(),
        );
        REQUEST.scope(trace, request).await
    }

    pub async fn in_one_step<T>(step: impl Future<Output = T>) -> Option<T> {
        let Self(trace, marks, _) = Self::current().unwrap_or_default();
        let state = Arc::<Mutex<Step>>::default();
        let answer = REQUEST.scope(Self(trace, marks, Arc::clone(&state)), step);
        let answer = answer.await;
        let overtaken = state.lock_unpoisoned().overtaken;
        (!overtaken).then_some(answer)
    }

    pub fn next_write_only_while(realm: &RealmId, row: Precondition) {
        if let Some(Self(_, _, step)) = Self::current() {
            let mut step = step.lock_unpoisoned();
            step.checked.push((realm.clone(), row));
        }
    }

    pub(crate) fn take_first_write(realm: &RealmId) -> Result<Option<FirstWrite>, StorageError> {
        let Some(trace) = Self::current().filter(|trace| trace.1 == Marks::FirstWrite) else {
            return Ok(None);
        };
        let checked: Vec<_> = {
            let mut step = trace.2.lock_unpoisoned();
            if step.overtaken {
                return Err(StorageError::CheckOvertaken);
            }
            let of_realm = step.checked.extract_if(.., |(of, _)| of == realm);
            of_realm.map(|(_, row)| row).collect()
        };
        let repeat_mark = trace.0.repeat_mark.clone();
        let repeat_mark =
            repeat_mark.filter(|_| !trace.0.repeat_mark_taken.swap(true, Ordering::SeqCst));
        if repeat_mark.is_none() && checked.is_empty() {
            return Ok(None);
        }
        Ok(Some(FirstWrite {
            repeat_mark,
            checked,
            realm: realm.clone(),
            trace,
        }))
    }

    pub(crate) fn beside_the_change<T>(write: impl FnOnce() -> T) -> T {
        match Self::current() {
            Some(Self(trace, _, step)) => Self(trace, Marks::NoWrite, step).during(write),
            None => write(),
        }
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
    async fn the_change_of_a_request_takes_its_mark_and_the_writes_beside_it_do_not() {
        let mark = Some(b"mark".to_vec());
        let realm = RealmId::generate();
        let first_write = || WriteTrace::take_first_write(&realm).expect("goes on");
        WriteTrace::over_repeatable_request(mark, async {
            WriteTrace::beside_the_change(|| {
                assert!(first_write().is_none());
                WriteTrace::note_write();
            });
            assert!(WriteTrace::has_written(), "it is still a write");
            let first = first_write().expect("the change");
            assert!(first_write().is_none(), "one per request");
            first.not_written();
            assert!(first_write().is_some());
        })
        .await;
        assert!(first_write().is_none(), "no request");
    }

    #[tokio::test]
    async fn the_rows_of_a_check_go_with_the_first_write_of_their_realm_and_step() {
        let (realm, other) = (RealmId::generate(), RealmId::generate());
        let row = Precondition::absent(b"checked".to_vec());
        let rows_for = |realm: &RealmId| {
            let first = WriteTrace::take_first_write(realm).expect("goes on");
            first.map(|first| first.checked)
        };
        WriteTrace::over_request(async {
            let step = WriteTrace::in_one_step(async {
                WriteTrace::next_write_only_while(&realm, row.clone());
                WriteTrace::beside_the_change(|| assert!(rows_for(&realm).is_none()));
                assert!(rows_for(&other).is_none(), "another realm");
                let first = WriteTrace::take_first_write(&realm).expect("goes on");
                first.expect("the first write").not_written();
                assert_eq!(rows_for(&realm), Some(vec![row.clone()]));
                assert!(rows_for(&realm).is_none(), "the step has begun");
            });
            assert!(step.await.is_some());

            let step = WriteTrace::in_one_step(async {
                WriteTrace::next_write_only_while(&realm, row.clone());
                let first = WriteTrace::take_first_write(&realm).expect("goes on");
                let first = first.expect("the first write");
                assert!(matches!(first.overtaken(), StorageError::CheckOvertaken));
                assert!(WriteTrace::take_first_write(&other).is_err());
                WriteTrace::beside_the_change(|| assert!(rows_for(&realm).is_none()));
            });
            assert!(step.await.is_none(), "the check has to run again");
            assert!(rows_for(&realm).is_none(), "the rows stay in their step");
        })
        .await;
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
