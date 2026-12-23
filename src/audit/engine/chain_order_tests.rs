use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::*;
use crate::audit::AuditAction;
use crate::core::FakeClock;
use crate::storage::{EmbeddedStorageEngine, StorageConfig};

const DAY: i64 = 86_400_000_000;

struct Log {
    _dir: tempfile::TempDir,
    storage: Arc<dyn StorageEngine>,
    clock: Arc<FakeClock>,
    realm: RealmId,
}

impl Log {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        );
        Self {
            _dir: dir,
            storage,
            clock: Arc::new(FakeClock::new(Timestamp::from_micros(10_000 * DAY))),
            realm: RealmId::generate(),
        }
    }

    fn engine(&self) -> EmbeddedAuditEngine {
        EmbeddedAuditEngine::new(
            Arc::clone(&self.storage),
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        )
    }

    fn append(&self, engine: &EmbeddedAuditEngine, resource: &str) -> AuditEvent {
        engine
            .append(&CreateAuditEvent {
                realm_id: self.realm.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: resource.to_string(),
                metadata: None,
            })
            .expect("append")
    }

    fn query(&self) -> AuditQuery {
        AuditQuery::for_realm(self.realm.clone())
    }

    fn verifies(&self, engine: &EmbeddedAuditEngine) -> bool {
        engine
            .verify_integrity(&self.realm, None, None)
            .expect("verify")
    }
}

fn resources(events: &[AuditEvent]) -> Vec<&str> {
    events.iter().map(|e| e.resource_id.as_str()).collect()
}

#[test]
fn a_clock_that_steps_back_keeps_the_chain_in_order() {
    let log = Log::new();
    let engine = log.engine();
    let first = log.append(&engine, "first");
    log.clock.advance(-DAY);
    let second = log.append(&engine, "second");
    assert!(log.verifies(&engine), "a step under a running server");

    let restarted = log.engine();
    log.append(&restarted, "third");
    assert!(log.verifies(&restarted), "a step across a restart");

    log.clock.advance(2 * DAY);
    let after = log.append(&restarted, "after");
    assert!(log.verifies(&restarted), "the clock is right again");
    assert_eq!(second.timestamp, first.timestamp);
    assert_eq!(after.timestamp, log.clock.now());

    let all = restarted.query(&log.query()).expect("query");
    assert_eq!(resources(&all), ["first", "second", "third", "after"]);
}

#[test]
fn the_newest_events_are_shown_while_the_clock_is_behind_them() {
    let log = Log::new();
    let engine = log.engine();
    log.append(&engine, "first");
    log.clock.advance(-DAY);
    log.append(&engine, "second");

    let recent = engine.recent(&log.query()).expect("recent");

    assert_eq!(resources(&recent), ["second", "first"]);
}

#[test]
fn a_check_that_overlaps_a_write_does_not_report_tampering() {
    let log = Log::new();
    let engine = log.engine();
    for i in 0..200 {
        log.append(&engine, &i.to_string());
    }
    let checked = AtomicBool::new(false);
    let broken = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !checked.load(Ordering::Relaxed) {
                log.append(&engine, "overlap");
            }
        });
        let broken = (0..5).filter(|_| !log.verifies(&engine)).count();
        checked.store(true, Ordering::Relaxed);
        broken
    });
    assert_eq!(broken, 0);
}
