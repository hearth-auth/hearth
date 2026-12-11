use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::core::RealmId;
use hearth::storage::wal::{SyncMode, WalConfig};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::FaultFs;

fn open_engine(dir: &std::path::Path, fs: &Arc<FaultFs>) -> Arc<EmbeddedStorageEngine> {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.wal_config = WalConfig {
        max_size: 64 * 1024 * 1024,
        sync_mode: SyncMode::EveryWrite,
    };
    Arc::new(EmbeddedStorageEngine::open_with_fs(config, Arc::clone(fs) as _).expect("open"))
}

#[test]
fn simulation_put_if_absent_is_refused_when_its_fsync_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FaultFs::new());
    let engine = open_engine(dir.path(), &fs);
    let realm = RealmId::generate();

    let syncs_before = fs.config.datasync_count.load(Ordering::SeqCst);
    assert!(
        engine
            .put_if_absent(&realm, b"control", b"1")
            .expect("a claim on a healthy disk"),
        "the first claim of an absent key must win"
    );
    assert!(
        fs.config.datasync_count.load(Ordering::SeqCst) > syncs_before,
        "put_if_absent acknowledged a claim without an fsync"
    );
    assert!(!engine.is_write_fenced());

    fs.config.arm_sync_failure();
    let failed = engine.put_if_absent(&realm, b"unsynced", b"1");
    assert!(
        failed.is_err(),
        "put_if_absent acknowledged a claim whose fsync failed: {failed:?}"
    );
    assert!(
        engine.is_write_fenced(),
        "a failed claim fsync must fence the WAL"
    );
    assert!(
        engine.put_if_absent(&realm, b"after-fence", b"1").is_err(),
        "a fenced engine acknowledged a new claim"
    );
}

#[test]
fn simulation_a_claim_racing_an_unsynced_claim_loses_and_neither_wins_if_the_fsync_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FaultFs::new());
    let engine = open_engine(dir.path(), &fs);
    let realm = RealmId::generate();

    fs.config.set_latency(0, 0, 2_000_000, 0, 451);
    fs.config.arm_sync_failure();
    let first = {
        let engine = Arc::clone(&engine);
        let realm = realm.clone();
        std::thread::spawn(move || engine.put_if_absent(&realm, b"spent", b"first"))
    };

    let deadline = Instant::now() + Duration::from_secs(10);
    while engine.get(&realm, b"spent").expect("get").is_none() {
        assert!(
            Instant::now() < deadline,
            "the first claim never reached the memtable"
        );
        std::thread::yield_now();
    }

    let second = engine.put_if_absent(&realm, b"spent", b"second");
    let first_still_waiting = !first.is_finished();
    fs.config.clear_latency();
    let first = first.join().expect("first claimer");

    assert!(
        matches!(second, Ok(false)),
        "a claim of a key already claimed must lose, durable or not: {second:?}"
    );
    assert!(
        first_still_waiting,
        "the racing claim waited for the first claim's fsync: put_if_absent holds its \
         lock across the fsync again"
    );
    assert!(
        first.is_err(),
        "the first claim was acknowledged although its fsync failed: {first:?}"
    );
    assert!(
        engine.is_write_fenced(),
        "a failed claim fsync must fence the WAL"
    );
}
