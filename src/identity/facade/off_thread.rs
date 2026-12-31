use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Mutex;
use std::thread::ThreadId;
use std::time::Duration;

use tokio::sync::{oneshot, Semaphore};

use crate::core::LockUnpoisoned;
use crate::identity::{kdf_gate, AuditContext, IdentityError};
use crate::storage::{ClusterUnavailableCause, WriteTrace};

pub const MAX_IDENTITY_CALLS: usize = 512;

pub(super) const MAX_WAITING_IDENTITY_CALLS: usize = 1024;

pub(super) static RUNNING_CALLS: Semaphore = Semaphore::const_new(MAX_IDENTITY_CALLS);
pub(super) static ADMITTED_CALLS: Semaphore =
    Semaphore::const_new(MAX_IDENTITY_CALLS + MAX_WAITING_IDENTITY_CALLS);

#[cfg(not(test))]
const IDLE_THREAD_ENDS_AFTER: Duration = Duration::from_secs(10);
#[cfg(test)]
const IDLE_THREAD_ENDS_AFTER: Duration = Duration::from_millis(1);

type Job = Box<dyn FnOnce() + Send>;

static IDLE_THREADS: Mutex<Vec<(ThreadId, SyncSender<Job>)>> = Mutex::new(Vec::new());

// INVARIANT: the thread that became idle last gets the next job. Tokio's blocking pool wakes the
// one that waited longest, so under a steady load no thread of it is ever idle long enough to end.
fn run_on_a_thread(job: Job) -> std::io::Result<()> {
    let idle = IDLE_THREADS.lock_unpoisoned().pop();
    let job = match idle {
        Some((_, thread)) => match thread.send(job) {
            Ok(()) => return Ok(()),
            Err(unsent) => unsent.0,
        },
        None => job,
    };
    std::thread::Builder::new()
        .name("identity-call".to_owned())
        .spawn(move || run_jobs(job))
        .map(drop)
}

fn run_jobs(mut job: Job) {
    let me = std::thread::current().id();
    let (sender, jobs) = sync_channel(1);
    loop {
        job();
        IDLE_THREADS.lock_unpoisoned().push((me, sender.clone()));
        job = if let Ok(next) = jobs.recv_timeout(IDLE_THREAD_ENDS_AFTER) {
            next
        } else {
            let mut idle = IDLE_THREADS.lock_unpoisoned();
            if let Some(at) = idle.iter().position(|(thread, _)| *thread == me) {
                idle.remove(at);
                return;
            }
            drop(idle);
            let Ok(next) = jobs.recv() else { return };
            next
        };
    }
}

fn too_many_calls() -> IdentityError {
    IdentityError::Storage(Box::new(WriteTrace::unavailable(
        ClusterUnavailableCause::WriteLimit,
        format!("{MAX_IDENTITY_CALLS} identity calls run and {MAX_WAITING_IDENTITY_CALLS} wait"),
    )))
}

pub(in crate::identity) async fn off_thread<T: Send + 'static>(
    method: &'static str,
    acting: Option<AuditContext>,
    call: impl FnOnce() -> Result<T, IdentityError> + Send + 'static,
) -> Result<T, IdentityError> {
    let trace = WriteTrace::of_request();
    let Ok(admitted) = ADMITTED_CALLS.try_acquire() else {
        return Err(trace.during(too_many_calls));
    };
    let running = RUNNING_CALLS.acquire().await;
    let permit = kdf_gate::shared_permit();
    let call = move || trace.during(|| crate::audit::acting_as(acting, call));
    let runtime = tokio::runtime::Handle::current();
    let (answer, answered) = oneshot::channel();
    let started = run_on_a_thread(Box::new(move || {
        let _in_the_runtime = runtime.enter();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _until_the_call_ends = (admitted, running);
            kdf_gate::with_shared_permit(permit, call)
        }));
        let _ = answer.send(result);
    }));
    let reason = match (started, answered.await) {
        (_, Ok(Ok(result))) => return result,
        (_, Ok(Err(_))) => "it panicked".to_owned(),
        (Err(error), _) => format!("no thread for it: {error}"),
        (Ok(()), Err(_)) => "its thread ended".to_owned(),
    };
    tracing::error!(method, reason, "identity engine call did not finish");
    Err(IdentityError::Internal {
        reason: format!("identity engine call {method} did not finish: {reason}"),
    })
}
