use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::audit::EmbeddedAuditEngine;
use hearth::cluster::{ClusterEngine, ClusterStorageAdapter};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityFacade,
};
use hearth::storage::wal::SyncMode;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::{FaultConfig, FaultFs};

const LOAD_INTERVAL: Duration = Duration::from_micros(2_500);
const STALL_SYNC_US: u64 = 750_000;
const STALL_WAITERS: usize = 200;
const SLOW_WRITE: Duration = Duration::from_micros(STALL_SYNC_US / 2);
const EXTRA_THREADS_ALLOWED: usize = 64;
const SETTLE_DEADLINE: Duration = Duration::from_secs(20);

type Write = Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

#[derive(Default)]
struct Load {
    completed: AtomicU64,
    in_flight: AtomicUsize,
    slow: AtomicU64,
    failed: AtomicU64,
    stop: AtomicBool,
}

fn open_single_node(dir: &Path, fs: Arc<FaultFs>) -> Arc<ClusterEngine> {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let inner = Arc::new(EmbeddedStorageEngine::open_with_fs(config, fs).expect("open storage"));
    Arc::new(ClusterEngine::single_node(inner))
}

fn rows_with_a_limit_of_32(node: Arc<ClusterEngine>) -> Write {
    let storage = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(node, 32));
    let realm = RealmId::generate();
    Arc::new(move |n| {
        let (storage, realm) = (Arc::clone(&storage), realm.clone());
        let write = move || {
            let key = format!("stall:{n}").into_bytes();
            storage.put(&realm, &key, b"v").is_ok()
        };
        Box::pin(async move {
            if n.is_multiple_of(2) {
                write()
            } else {
                tokio::task::spawn_blocking(write)
                    .await
                    .expect("spawn_blocking write")
            }
        })
    })
}

fn users_with_the_default_limit(node: Arc<ClusterEngine>) -> Write {
    let storage: Arc<dyn StorageEngine> = Arc::new(ClusterStorageAdapter::new(node));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::new(storage, clock, IdentityConfig::default(), audit)
        .expect("identity engine");
    let realms: Vec<RealmId> = (0..64)
        .map(|n| {
            let request = CreateRealmRequest {
                name: format!("stall-{n}"),
                config: None,
            };
            engine.create_realm(&request).expect("realm").id().clone()
        })
        .collect();
    let facade = IdentityFacade::from(Arc::new(engine));
    Arc::new(move |n| {
        let (facade, realm) = (facade.clone(), realms[n as usize % realms.len()].clone());
        let request = CreateUserRequest {
            email: format!("user{n}@example.test"),
            display_name: "User".to_owned(),
            first_name: "Some".to_owned(),
            last_name: "User".to_owned(),
            attributes: BTreeMap::new(),
        };
        Box::pin(async move { facade.create_user(&realm, &request).await.is_ok() })
    })
}

fn thread_count() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|count| count.trim().parse().ok())
        .expect("a Threads: line in /proc/self/status")
}

fn wait_until(deadline: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

async fn run_load(write: Write, load: Arc<Load>) {
    let mut ticks = tokio::time::interval(LOAD_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    while !load.stop.load(Ordering::SeqCst) {
        ticks.tick().await;
        n += 1;
        let (write, load) = (write(n), Arc::clone(&load));
        load.in_flight.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let start = Instant::now();
            if !write.await {
                load.failed.fetch_add(1, Ordering::SeqCst);
            }
            if start.elapsed() >= SLOW_WRITE {
                load.slow.fetch_add(1, Ordering::SeqCst);
            }
            load.completed.fetch_add(1, Ordering::SeqCst);
            load.in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

#[test]
fn a_write_stall_does_not_leave_hundreds_of_extra_threads() {
    threads_go_after_a_stall(rows_with_a_limit_of_32);
}

#[test]
fn a_write_stall_under_identity_calls_does_not_leave_hundreds_of_extra_threads() {
    threads_go_after_a_stall(users_with_the_default_limit);
}

fn threads_go_after_a_stall(writes: fn(Arc<ClusterEngine>) -> Write) {
    let dir = tempfile::tempdir().expect("tempdir");
    let faults = FaultConfig::default();
    let write = writes(open_single_node(
        dir.path(),
        Arc::new(FaultFs::with_config(faults.clone())),
    ));
    let load = Arc::new(Load::default());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");
    runtime.spawn(run_load(Arc::clone(&write), Arc::clone(&load)));

    let warmed_up = wait_until(Duration::from_secs(30), || {
        load.completed.load(Ordering::SeqCst) >= 1_000
    });
    assert!(
        warmed_up,
        "the load completed fewer than 1,000 writes in 30 s"
    );
    let before = thread_count();

    let mut peak = before;
    faults
        .sync_latency_us
        .store(STALL_SYNC_US, Ordering::SeqCst);
    wait_until(Duration::from_secs(3), || {
        peak = peak.max(thread_count());
        load.in_flight.load(Ordering::SeqCst) >= STALL_WAITERS
    });
    faults.sync_latency_us.store(0, Ordering::SeqCst);
    let drained = wait_until(Duration::from_secs(30), || {
        peak = peak.max(thread_count());
        load.in_flight.load(Ordering::SeqCst) < 50
    });

    let mut after = thread_count();
    let settled = wait_until(SETTLE_DEADLINE, || {
        after = thread_count();
        after <= before + EXTRA_THREADS_ALLOWED
    });

    load.stop.store(true, Ordering::SeqCst);
    wait_until(Duration::from_secs(30), || {
        load.in_flight.load(Ordering::SeqCst) == 0
    });
    let final_write = runtime.block_on(async move {
        tokio::spawn(write(u64::MAX))
            .await
            .expect("final write task")
    });
    runtime.shutdown_timeout(Duration::from_secs(10));

    assert!(
        drained,
        "the writes that waited for the slow sync did not finish"
    );
    assert!(
        load.slow.load(Ordering::SeqCst) > 0,
        "no write waited for a slow sync, so the test did not stall the disk"
    );
    assert!(final_write, "a write after the stall must succeed");
    assert!(
        settled,
        "{after} threads {SETTLE_DEADLINE:?} after a write stall, {before} before it \
         (peak {peak}, {} failed writes): at most {EXTRA_THREADS_ALLOWED} extra threads \
         may stay (#596)",
        load.failed.load(Ordering::SeqCst)
    );
}
