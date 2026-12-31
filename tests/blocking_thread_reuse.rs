use std::collections::HashSet;
use std::sync::{Arc, Barrier};
use std::thread::ThreadId;

const BURST: usize = 64;

async fn thread_of_one_call() -> ThreadId {
    tokio::task::spawn_blocking(|| std::thread::current().id())
        .await
        .expect("the call returns")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn calls_one_after_the_other_use_every_thread_that_a_burst_started() {
    let together = Arc::new(Barrier::new(BURST));
    let burst: Vec<_> = (0..BURST)
        .map(|_| {
            let together = Arc::clone(&together);
            tokio::task::spawn_blocking(move || {
                together.wait();
                std::thread::current().id()
            })
        })
        .collect();
    let mut started = HashSet::new();
    for call in burst {
        started.insert(call.await.expect("the call returns"));
    }
    assert_eq!(started.len(), BURST, "one thread for each waiting call");

    let mut used = HashSet::new();
    for _ in 0..100 * BURST {
        used.insert(thread_of_one_call().await);
        if started.is_subset(&used) {
            return;
        }
    }
    panic!(
        "tokio wakes the thread that has waited longest, so a load of only one call at a time \
         keeps every thread of the burst from its keep-alive time; it used {} of {BURST}",
        used.len()
    );
}
