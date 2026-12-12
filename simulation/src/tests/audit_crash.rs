use std::io::Write;
use std::sync::Arc;
use std::thread;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::core::{RealmId, SystemClock};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn make_event(realm_id: RealmId, seq: u32) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id,
        actor: format!("actor-{seq:04}"),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: format!("user-{seq:04}"),
        metadata: None,
    }
}

fn open_audit(dir: &std::path::Path) -> (Arc<EmbeddedStorageEngine>, EmbeddedAuditEngine) {
    let config = StorageConfig::dev(dir.to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(&storage) as Arc<dyn StorageEngine>, clock);
    (storage, audit)
}

#[test]
fn simulation_audit_crash_mid_batch_discards_partial_event() {
    let seed = 51u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let (_storage, audit) = open_audit(dir.path());
        audit
            .append(&make_event(realm.clone(), 1))
            .expect("append 1");
        audit
            .append(&make_event(realm.clone(), 2))
            .expect("append 2");
    }

    {
        let wal_path = dir.path().join("hearth.wal");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal for corruption");
        file.write_all(&4096u32.to_le_bytes())
            .expect("write orphan length");
        file.sync_all().expect("sync");
    }

    {
        let (_storage, audit) = open_audit(dir.path());
        let events = audit
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("query after crash");
        assert_eq!(
            events.len(),
            2,
            "crash mid-batch must roll back the entire event — no partial survivor (seed={seed})"
        );

        let valid = audit
            .verify_integrity(&realm, None, None)
            .expect("verify after crash");
        assert!(
            valid,
            "audit chain integrity must survive aborted batch (seed={seed})"
        );
    }
}

#[test]
fn simulation_audit_crash_corrupt_crc_rolls_back_last_event() {
    let seed = 52u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let (_storage, audit) = open_audit(dir.path());
        for i in 1..=3 {
            audit.append(&make_event(realm.clone(), i)).expect("append");
        }
    }

    {
        let wal_path = dir.path().join("hearth.wal");
        let mut bytes = std::fs::read(&wal_path).expect("read wal");
        let len = bytes.len();
        assert!(len >= 4, "wal must have at least one CRC trailer");
        for b in &mut bytes[len - 4..] {
            *b ^= 0xFF;
        }
        std::fs::write(&wal_path, &bytes).expect("write back corrupt wal");
    }

    {
        let (_storage, audit) = open_audit(dir.path());
        let events = audit
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("query after CRC corruption");
        assert_eq!(
            events.len(),
            2,
            "bad CRC on final record must drop it whole (seed={seed})"
        );

        let valid = audit
            .verify_integrity(&realm, None, None)
            .expect("verify after CRC corruption");
        assert!(valid, "hash chain must be intact after CRC rollback");
    }
}

#[test]
fn simulation_audit_integrity_under_sustained_load() {
    let seed = 53u64;

    const THREADS: u32 = 8;
    const EVENTS_PER_THREAD: u32 = 250;
    const TOTAL: usize = (THREADS * EVENTS_PER_THREAD) as usize;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let (_storage, audit) = open_audit(dir.path());
    let audit = Arc::new(audit);

    let mut handles = Vec::with_capacity(THREADS as usize);
    for thread_id in 0..THREADS {
        let audit = Arc::clone(&audit);
        let realm = realm.clone();
        let handle = thread::spawn(move || {
            for i in 0..EVENTS_PER_THREAD {
                let marker = thread_id * EVENTS_PER_THREAD + i;
                audit
                    .append(&make_event(realm.clone(), marker))
                    .expect("append under load");
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().expect("thread joined");
    }

    let events = audit
        .query(&AuditQuery::for_realm(realm.clone()))
        .expect("query after load");
    assert_eq!(
        events.len(),
        TOTAL,
        "all {TOTAL} events must be persisted under sustained load (seed={seed})"
    );

    for window in events.windows(2) {
        assert!(
            window[1].timestamp >= window[0].timestamp,
            "event ordering violated under load (seed={seed})"
        );
    }

    let valid = audit
        .verify_integrity(&realm, None, None)
        .expect("verify after load");
    assert!(
        valid,
        "hash chain must remain consistent under concurrent writes (seed={seed})"
    );
}
