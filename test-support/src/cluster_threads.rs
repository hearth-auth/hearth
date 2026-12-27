use std::time::Duration;

use crate::poll::blocking::eventually;

struct WaitAtTheEnd;

thread_local! {
    static WAIT: WaitAtTheEnd = const { WaitAtTheEnd };
}

impl Drop for WaitAtTheEnd {
    fn drop(&mut self) {
        eventually(Duration::from_secs(30), || match running() {
            0 => Ok(()),
            left => Err(format!("{left} threads of a cluster node still run")),
        });
    }
}

pub fn end_before_this_test() {
    WAIT.with(|_| ());
}

pub fn running() -> usize {
    let Ok(threads) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    threads
        .flatten()
        .filter_map(|thread| std::fs::read_to_string(thread.path().join("comm")).ok())
        .filter(|name| name.trim_end() == "hearth-cluster")
        .count()
}
