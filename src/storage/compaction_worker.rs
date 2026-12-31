use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use tokio::sync::Notify;

use super::{EmbeddedStorageEngine, StorageError};

pub struct CompactionWorker {
    stop: Arc<Notify>,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<usize, StorageError>>>,
}

impl CompactionWorker {
    pub fn start(engine: Arc<EmbeddedStorageEngine>) -> Result<Self, StorageError> {
        let stop = Arc::new(Notify::new());
        let stopping = Arc::new(AtomicBool::new(false));
        let thread = std::thread::Builder::new()
            .name("hearth-compact".to_string())
            .spawn({
                let stop = Arc::clone(&stop);
                let stopping = Arc::clone(&stopping);
                move || run(&engine, &stop, &stopping)
            })?;
        Ok(Self {
            stop,
            stopping,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) -> Result<usize, StorageError> {
        self.join()
    }

    fn join(&mut self) -> Result<usize, StorageError> {
        self.stopping.store(true, Ordering::Release);
        self.stop.notify_one();
        match self.thread.take() {
            Some(thread) => thread.join().unwrap_or_else(|_| {
                Err(StorageError::Io(std::io::Error::other(
                    "the compaction worker panicked",
                )))
            }),
            None => Ok(0),
        }
    }
}

impl Drop for CompactionWorker {
    fn drop(&mut self) {
        if let Err(e) = self.join() {
            tracing::warn!(error = %e, "background SST compaction failed");
        }
    }
}

fn run(
    engine: &EmbeddedStorageEngine,
    stop: &Notify,
    stopping: &AtomicBool,
) -> Result<usize, StorageError> {
    let wake = engine.compaction_notify();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    runtime.block_on(async {
        let mut merged = 0;
        loop {
            tokio::select! {
                biased;
                () = stop.notified() => return Ok(merged),
                () = wake.notified() => {}
            }
            while !stopping.load(Ordering::Acquire) {
                match engine.compact_partial() {
                    Ok(0) => break,
                    Ok(n) => merged += n,
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            "SST files were not merged; the next flush tries again"
                        );
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RealmId;
    use crate::storage::{CompactionConfig, StorageConfig, StorageEngine};

    fn sst_count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .expect("read data dir")
            .filter(|e| {
                e.as_ref()
                    .is_ok_and(|e| e.path().extension().is_some_and(|x| x == "sst"))
            })
            .count()
    }

    fn open(dir: &std::path::Path) -> Arc<EmbeddedStorageEngine> {
        let mut config = StorageConfig::dev(dir.to_path_buf());
        config.set_memtable_flush_bytes(16 * 1024);
        config.compaction = CompactionConfig {
            interval_secs: 0,
            ..CompactionConfig::default()
        };
        Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"))
    }

    fn bulk_write(engine: &EmbeddedStorageEngine, realm: &RealmId, rounds: u32) {
        for i in 0..rounds * 64 {
            let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..4)
                .map(|j| (format!("k{i:08}-{j}").into_bytes(), vec![b'v'; 64]))
                .collect();
            engine.put_batch(realm, &rows).expect("write");
        }
    }

    fn wait_for_ssts_at_most(dir: &std::path::Path, bound: usize) -> usize {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let n = sst_count(dir);
            if n <= bound || std::time::Instant::now() > deadline {
                return n;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn a_worker_keeps_the_sst_count_of_a_bulk_write_bounded() {
        let realm = RealmId::new(uuid::Uuid::from_u128(912));

        let control_dir = tempfile::tempdir().expect("tempdir");
        let control = open(control_dir.path());
        bulk_write(&control, &realm, 48);
        let without = sst_count(control_dir.path());
        assert!(without >= 40, "the control flushed {without} SSTs");

        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        let worker = CompactionWorker::start(Arc::clone(&engine)).expect("start");
        bulk_write(&engine, &realm, 48);
        let with = wait_for_ssts_at_most(dir.path(), 16);
        let merged = worker.stop().expect("the worker's merges succeed");

        assert!(with <= 16, "{with} SSTs with a worker, {without} without");
        assert!(merged > 0, "the worker merged no SST");
        for i in (0..48 * 64).step_by(97) {
            let key = format!("k{i:08}-3").into_bytes();
            assert!(
                engine.get(&realm, &key).expect("get").is_some(),
                "key {i} is lost"
            );
        }
    }

    #[test]
    fn a_worker_goes_on_after_a_merge_that_failed() {
        let realm = RealmId::generate();
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = open(dir.path());
        bulk_write(&engine, &realm, 48);
        let before = sst_count(dir.path());
        let next = std::fs::read_dir(dir.path())
            .expect("read data dir")
            .filter_map(|e| e.ok()?.path().file_stem()?.to_str()?.parse::<u64>().ok())
            .max()
            .expect("an SST")
            + 1;
        std::fs::create_dir(dir.path().join(format!("{next:06}.sst.tmp")))
            .expect("a directory where the first merge wants its file");

        let worker = CompactionWorker::start(Arc::clone(&engine)).expect("start");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while sst_count(dir.path()) > 16 && std::time::Instant::now() < deadline {
            engine.compaction_notify().notify_one();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let after = sst_count(dir.path());
        assert!(after <= 16, "{after} of {before} SSTs are left");
        let merged = worker.stop().expect("the worker still runs");
        assert!(merged > 0, "the worker merged no SST");
    }

    #[test]
    fn a_worker_with_nothing_to_merge_stops() {
        let dir = tempfile::tempdir().expect("tempdir");
        let worker = CompactionWorker::start(open(dir.path())).expect("start");
        assert_eq!(worker.stop().expect("stop"), 0);
    }

    #[test]
    fn a_dropped_worker_lets_the_store_open_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        drop(CompactionWorker::start(open(dir.path())).expect("start"));
        open(dir.path());
    }
}
