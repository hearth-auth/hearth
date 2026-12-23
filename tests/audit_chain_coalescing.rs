use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn prod_storage(tmp: &tempfile::TempDir) -> Arc<EmbeddedStorageEngine> {
    let mut config = StorageConfig::production(
        PathBuf::from(tmp.path()),
        256 * 1024 * 1024,
        8 * 1024 * 1024,
        4_096,
    );
    config.dev_mode = true;
    Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"))
}

fn make_request(realm_id: RealmId, i: usize) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id,
        actor: format!("actor-{i}"),
        action: AuditAction::UserCreated,
        resource_type: "test".to_string(),
        resource_id: format!("res-{i}"),
        metadata: None,
    }
}

#[test]
fn concurrent_appends_coalesce_fsyncs() {
    const N: usize = 8;
    const APPENDS_PER_THREAD: usize = 50;
    const TOTAL: usize = N * APPENDS_PER_THREAD;

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage_engine = prod_storage(&tmp);
    let storage = Arc::clone(&storage_engine) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(Arc::clone(&storage), clock));

    let realm = RealmId::generate();
    audit
        .append(&make_request(realm.clone(), 0))
        .expect("warm-up append");

    let start_barrier = Arc::new(Barrier::new(N));

    let sync_before = storage_engine.wal_sync_count();

    let handles: Vec<_> = (0..N)
        .map(|i| {
            let audit = Arc::clone(&audit);
            let realm = realm.clone();
            let b = Arc::clone(&start_barrier);
            std::thread::spawn(move || {
                b.wait();
                for n in 0..APPENDS_PER_THREAD {
                    audit
                        .append(&make_request(realm.clone(), i * APPENDS_PER_THREAD + n + 1))
                        .expect("concurrent append");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread panicked");
    }

    let sync_after = storage_engine.wal_sync_count();
    let fsyncs = sync_after - sync_before;

    assert!(
        fsyncs < TOTAL as u64,
        "expected WAL fsyncs to coalesce: got {fsyncs} for {TOTAL} concurrent appends. \
         With the chain lock released before the fsync wait, concurrent appenders \
         should share a single group-commit batch (fsyncs < appends). \
         If the numbers are equal, the chain lock is still held across the fsync wait (HEA-1948)."
    );
}

#[test]
fn concurrent_appends_preserve_chain_integrity() {
    const M: usize = 16;

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(PathBuf::from(tmp.path())))
            .expect("open storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(Arc::clone(&storage), clock));

    let realm = RealmId::generate();
    audit
        .append(&make_request(realm.clone(), 0))
        .expect("warm-up append");

    let start_barrier = Arc::new(Barrier::new(M));

    let handles: Vec<_> = (0..M)
        .map(|i| {
            let audit = Arc::clone(&audit);
            let realm = realm.clone();
            let b = Arc::clone(&start_barrier);
            std::thread::spawn(move || {
                b.wait();
                audit.append(&make_request(realm, i + 1)).expect("append")
            })
        })
        .collect();

    let events: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread panicked"))
        .collect();

    assert_eq!(events.len(), M, "all {M} appends must succeed");

    let valid = audit
        .verify_integrity(&realm, None, None)
        .expect("verify_integrity must not fail");

    assert!(
        valid,
        "audit chain must pass integrity verification after {M} concurrent appends. \
         A false result means the prev_hash sequence was corrupted — the optimistic \
         cache update or enqueue ordering is incorrect (HEA-1948)."
    );

    let all = audit
        .query(&AuditQuery::for_realm(realm.clone()))
        .expect("query all events");
    assert_eq!(
        all.len(),
        M + 1,
        "expected {} events in the audit log, found {}",
        M + 1,
        all.len()
    );
}
