use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::core::SystemClock;
use crate::storage::wal::SyncMode;
use crate::storage::{EmbeddedStorageEngine, StorageConfig};

fn event(realm_id: &RealmId) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm_id.clone(),
        actor: "system".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "u".to_string(),
        metadata: None,
    }
}

#[test]
fn a_prune_does_not_hold_back_a_writer_whose_commit_it_waits_for() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
    let engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::new(SystemClock) as Arc<dyn Clock>,
    ));
    let realm_id = RealmId::generate();
    for _ in 0..3 {
        engine.append(&event(&realm_id)).expect("append");
    }
    let pending = {
        let engine = Arc::clone(&engine);
        let storage = Arc::clone(&storage);
        let realm_id = realm_id.clone();
        move || {
            let (storage, to) = (Arc::clone(&storage), realm_id.clone());
            engine
                .with_pending_append(
                    &event(&realm_id),
                    Box::new(move |rows| storage.enqueue_batch(&to, rows)),
                )
                .expect("pending append")
        }
    };

    let leader = pending();
    let pruner = {
        let engine = Arc::clone(&engine);
        let realm_id = realm_id.clone();
        std::thread::spawn(move || engine.prune_oldest(&realm_id, 2))
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while engine.count_events(&realm_id).expect("count") != 2 {
        assert!(Instant::now() < deadline, "the prune stages its deletes");
        std::thread::yield_now();
    }

    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || done_tx.send(pending()));
    let follower = done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the writer stages its next event while the prune waits for its commit");

    for write in [leader, follower] {
        storage.await_batch_durable(write.handle).expect("durable");
        (write.on_success)();
    }
    assert_eq!(pruner.join().expect("pruner thread").expect("prune"), 2);
    assert_eq!(engine.count_events(&realm_id).expect("count"), 3);
    assert!(engine
        .verify_integrity(&realm_id, None, None)
        .expect("verify"));
}
