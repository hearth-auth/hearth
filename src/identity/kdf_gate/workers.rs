use std::any::Any;
use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, Mutex};

use crate::core::LockUnpoisoned;

type Job = Box<dyn FnOnce() + Send>;

thread_local! {
    static ON_WORKER: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn on_worker() -> bool {
    ON_WORKER.get()
}

pub(super) struct Workers {
    jobs: mpsc::Sender<Job>,
}

impl Workers {
    pub(super) fn start(count: usize, name: &str, nice: u8) -> Arc<Self> {
        let (sender, receiver) = mpsc::channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        let priority = cpu_priority::below_this_thread(nice);
        for _ in 0..count {
            let receiver = Arc::clone(&receiver);
            std::thread::Builder::new()
                .name(name.to_string())
                .spawn(move || {
                    ON_WORKER.set(true);
                    cpu_priority::take(priority);
                    while let Some(job) = next_job(&receiver) {
                        job();
                    }
                })
                .expect("the server starts its password hashing threads");
        }
        Arc::new(Self { jobs: sender })
    }

    pub(super) fn submit<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        answer: impl FnOnce(Result<T, Box<dyn Any + Send>>) + Send + 'static,
    ) {
        let job = Box::new(move || answer(catch_unwind(AssertUnwindSafe(work))));
        if self.jobs.send(job).is_err() {
            tracing::error!("the password hashing threads are gone");
        }
    }
}

fn next_job(receiver: &Mutex<mpsc::Receiver<Job>>) -> Option<Job> {
    receiver.lock_unpoisoned().recv().ok()
}

#[cfg(target_os = "linux")]
mod cpu_priority {
    use rustix::process::{getpriority_process, setpriority_process};

    pub(super) fn below_this_thread(nice: u8) -> Option<i32> {
        if nice == 0 {
            return None;
        }
        match getpriority_process(None) {
            Ok(current) => Some(current.saturating_add(i32::from(nice))),
            Err(error) => {
                tracing::warn!(%error, "password hashing keeps the normal CPU priority");
                None
            }
        }
    }

    pub(super) fn take(priority: Option<i32>) {
        let Some(priority) = priority else {
            return;
        };
        if let Err(error) = setpriority_process(None, priority) {
            tracing::warn!(%error, "a password hashing thread keeps the normal CPU priority");
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod cpu_priority {
    pub(super) fn below_this_thread(_nice: u8) -> Option<i32> {
        None
    }

    pub(super) fn take(_priority: Option<i32>) {}
}
