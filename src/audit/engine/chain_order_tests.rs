use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::audit::AuditAction;
use crate::core::FakeClock;
use crate::storage::{EmbeddedStorageEngine, EntryVisitor, StorageConfig, StorageError};

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;
const STEPS: [i64; 3] = [0, -HOUR, 365 * DAY];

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

    fn with_a_clock_step(engine_step: i64) -> (Self, EmbeddedAuditEngine, Vec<AuditEvent>) {
        let log = Self::new();
        let engine = log.engine();
        let mut events = Vec::new();
        for step in [0, engine_step, -engine_step] {
            log.clock.advance(step);
            for _ in 0..3 {
                log.clock.advance(1_000_000);
                events.push(log.append(&engine, &events.len().to_string()));
            }
        }
        (log, engine, events)
    }

    fn exported(&self, engine: &EmbeddedAuditEngine) -> Vec<AuditEvent> {
        let mut events = Vec::new();
        engine
            .export_events(&self.realm, &mut |event| {
                events.push(event);
                ControlFlow::Continue(())
            })
            .expect("export");
        events
    }

    fn rows(&self) -> Vec<(keys::EventAddress, Vec<u8>)> {
        let prefix = keys::event_scan_prefix();
        let mut rows: Vec<_> = self
            .storage
            .scan(&self.realm, &prefix, &keys::prefix_end(&prefix))
            .expect("scan")
            .into_iter()
            .map(|row| (keys::decode_event_key(&row.key).expect("key"), row.value))
            .collect();
        rows.sort_unstable();
        rows
    }

    fn put(&self, address: keys::EventAddress, value: &[u8]) {
        self.storage
            .put(&self.realm, &address.key(), value)
            .expect("put");
    }

    fn remove(&self, address: keys::EventAddress) {
        self.storage
            .delete(&self.realm, &address.key())
            .expect("delete");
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

const ALL: [&str; 9] = ["0", "1", "2", "3", "4", "5", "6", "7", "8"];

#[test]
fn a_clock_step_leaves_real_times_and_a_chain_that_verifies() {
    for step in STEPS {
        let (log, engine, events) = Log::with_a_clock_step(step);
        let times: Vec<i64> = events.iter().map(|e| e.timestamp.as_micros()).collect();
        assert_eq!(times[3] - times[2], step + 1_000_000, "step {step}");
        assert_eq!(times[6] - times[5], 1_000_000 - step, "step {step}");
        assert!(log.verifies(&engine), "step {step}");
        assert!(log.verifies(&log.engine()), "after a restart, step {step}");
        let part = |from: usize, to: usize| {
            let bound = |i: usize| Some(events[i].timestamp);
            engine.verify_integrity(&log.realm, bound(from), bound(to))
        };
        assert!(part(0, 2).expect("verify"), "a part, step {step}");
        assert!(part(6, 8).expect("verify"), "a later part, step {step}");
    }
}

#[test]
fn a_backup_after_a_clock_step_restores_with_its_times() {
    for step in STEPS {
        let (log, engine, events) = Log::with_a_clock_step(step);
        let exported = log.exported(&engine);
        assert_eq!(resources(&exported), ALL, "step {step}");
        let key = engine.get_realm_hmac_key(&log.realm).expect("key");
        assert_eq!(first_broken_link(&exported, &key, GENESIS_HASH), None);

        let target = Log::new();
        let restored = target.engine();
        restored
            .import_events(&target.realm, &exported)
            .expect("import");
        target.append(&restored, "after the restore");
        assert!(target.verifies(&restored), "step {step}");
        let times = |events: &[AuditEvent]| -> Vec<_> {
            events.iter().map(|e| e.timestamp).take(9).collect()
        };
        assert_eq!(times(&target.exported(&restored)), times(&events));
    }
}

#[test]
fn a_prune_after_a_clock_step_removes_the_beginning_and_the_rest_verifies() {
    for step in STEPS {
        let (log, engine, events) = Log::with_a_clock_step(step);
        let deleted = engine
            .prune_before(&log.realm, events[7].timestamp)
            .expect("prune");
        assert_eq!(deleted, 7, "step {step}");
        assert_eq!(resources(&log.exported(&engine)), ["7", "8"], "step {step}");
        assert!(log.verifies(&engine), "step {step}");
        let indexed = AuditQuery {
            actor: Some("system".to_string()),
            ..log.query()
        };
        assert_eq!(engine.query(&indexed).expect("query").len(), 2);

        log.clock.advance(40 * DAY);
        let cutoff = log.clock.now().add_micros(-30 * DAY);
        engine.prune_before(&log.realm, cutoff).expect("prune");
        assert_eq!(engine.count_events(&log.realm).expect("count"), 0);
        log.append(&engine, "after");
        assert!(log.verifies(&engine), "step {step}");
    }
}

#[test]
fn an_event_dated_too_early_stays_until_its_older_neighbours_go() {
    let (log, engine, events) = Log::with_a_clock_step(-HOUR);
    let between = events[5].timestamp.add_micros(1);
    let prune = |cutoff| engine.prune_before(&log.realm, cutoff).expect("prune");
    assert_eq!(prune(between), 0);
    assert_eq!(prune(events[2].timestamp.add_micros(1)), 6);
    assert!(log.verifies(&engine));
}

#[test]
fn an_event_from_the_future_goes_only_together_with_a_later_old_one() {
    let log = Log::new();
    let engine = log.engine();
    log.append(&engine, "old");
    log.clock.advance(365 * DAY);
    log.append(&engine, "future");
    log.clock.advance(-364 * DAY);
    let cutoff = log.clock.now();
    log.append(&engine, "kept");
    assert_eq!(engine.prune_before(&log.realm, cutoff).expect("prune"), 1);
    assert_eq!(resources(&log.exported(&engine)), ["future", "kept"]);
    assert!(log.verifies(&engine));
}

#[test]
fn a_limit_on_the_number_of_events_removes_the_first_recorded_ones() {
    for step in STEPS {
        let (log, engine, _) = Log::with_a_clock_step(step);
        assert_eq!(engine.prune_oldest(&log.realm, 4).expect("prune"), 4);
        assert_eq!(resources(&log.exported(&engine)), ALL[4..], "step {step}");
        assert!(log.verifies(&engine), "step {step}");
    }
}

#[test]
fn a_changed_removed_doubled_or_moved_event_is_found() {
    for step in STEPS {
        let (log, engine, _) = Log::with_a_clock_step(step);
        let rows = log.rows();
        for (address, value) in &rows {
            let at = format!("step {step}, event {}", address.number);
            let mut event = decode_event(value).expect("event");
            event.actor = "someone else".to_string();
            log.put(*address, &encode_event(&event).expect("encode"));
            assert!(!log.verifies(&engine), "changed: {at}");

            log.remove(*address);
            assert!(!log.verifies(&engine), "removed: {at}");

            for number in 0..=rows.len() as u64 + 1 {
                if number == address.number {
                    continue;
                }
                let moved = keys::EventAddress { number, ..*address };
                log.put(moved, value);
                assert!(!log.verifies(&engine), "moved to {number}: {at}");
                log.remove(moved);
            }
            log.put(*address, value);

            for number in [address.number, rows.len() as u64 + 1, u64::MAX] {
                let double = keys::EventAddress {
                    number,
                    id: uuid::Uuid::new_v4(),
                    ..*address
                };
                log.put(double, value);
                assert!(!log.verifies(&engine), "doubled as {number}: {at}");
                log.remove(double);
            }
            assert!(log.verifies(&engine), "put back: {at}");
        }
    }
}

#[test]
fn a_chain_that_is_already_broken_is_still_pruned() {
    let (log, engine, events) = Log::with_a_clock_step(0);
    let rows = log.rows();
    log.remove(rows[1].0);
    let (address, value) = &rows[3];
    log.put(
        keys::EventAddress {
            id: uuid::Uuid::new_v4(),
            ..*address
        },
        value,
    );
    assert!(!log.verifies(&engine));
    engine
        .prune_before(&log.realm, events[7].timestamp)
        .expect("prune");
    assert_eq!(resources(&log.exported(&engine)), ["7", "8"]);
}

#[test]
fn a_check_waits_for_no_write_and_holds_none_up() {
    let (log, engine, _) = Log::with_a_clock_step(365 * DAY);
    let chain = engine.realm_chain_lock(&log.realm);
    let _a_write_in_progress = chain.lock().expect("lock");
    assert!(log.verifies(&engine));
    log.remove(log.rows()[4].0);
    assert!(!log.verifies(&engine));
}

#[test]
fn the_newest_events_are_shown_while_the_clock_is_behind_them() {
    let log = Log::new();
    let engine = log.engine();
    log.append(&engine, "first");
    log.clock.advance(-DAY);
    log.append(&engine, "second");
    let recent = engine.recent(&log.query()).expect("recent");
    assert_eq!(resources(&recent), ["first", "second"]);
}

#[test]
fn a_check_that_overlaps_a_write_does_not_report_tampering() {
    for step in STEPS {
        let (log, engine, _) = Log::with_a_clock_step(step);
        let checks = AtomicUsize::new(0);
        let broken = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut written = 0;
                while checks.load(Ordering::Relaxed) < 20 {
                    if written < 20 * (checks.load(Ordering::Relaxed) + 1) {
                        log.append(&engine, "overlap");
                        written += 1;
                    } else {
                        std::thread::yield_now();
                    }
                }
            });
            let is_broken = |_: &i32| {
                let holds = log.verifies(&engine);
                checks.fetch_add(1, Ordering::Relaxed);
                !holds
            };
            (0..20).filter(is_broken).count()
        });
        assert_eq!(broken, 0, "step {step}");
    }
}

#[test]
fn a_check_of_a_part_finds_an_event_whose_stored_time_was_moved_out_of_it() {
    let (log, engine, events) = Log::with_a_clock_step(0);
    let (address, value) = log.rows().swap_remove(4);
    let mut event = decode_event(&value).expect("event");
    event.timestamp = events[8].timestamp;
    event.actor = "someone else".to_string();
    log.put(address, &encode_event(&event).expect("encode"));
    let part = engine
        .verify_integrity(
            &log.realm,
            Some(events[3].timestamp),
            Some(events[6].timestamp),
        )
        .expect("verify");
    assert!(!part);
}

type Hook = Box<dyn FnOnce() + Send>;

struct WritesDuringAListing {
    inner: Arc<dyn StorageEngine>,
    rows_before: AtomicUsize,
    write: Mutex<Option<Hook>>,
}

impl StorageEngine for WritesDuringAListing {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm, key)
    }
    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm, key, value)
    }
    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm, key)
    }
    fn scan(
        &self,
        realm: &RealmId,
        from: &[u8],
        to: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm, from, to)
    }
    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(realm, puts, deletes)
    }
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
    fn visit_entries(
        &self,
        realm: &RealmId,
        from: &[u8],
        to: &[u8],
        visit: &mut EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        self.inner
            .visit_entries(realm, from, to, &mut |key, value| {
                let flow = visit(key, value);
                if self.rows_before.fetch_sub(1, Ordering::Relaxed) == 1 {
                    if let Some(write) = self.write.lock().expect("lock").take() {
                        write();
                    }
                }
                flow
            })
    }
}

#[test]
fn a_prune_leaves_no_hole_when_the_clock_steps_while_it_lists_the_events() {
    for by_count in [false, true] {
        for rows_before in [1, 5, 10] {
            let log = Arc::new(Log::new());
            let writer = log.engine();
            for i in 0..10 {
                log.clock.advance(1_000);
                log.append(&writer, &i.to_string());
            }
            let cutoff = log.clock.now().add_micros(60_000_000);
            let during = {
                let log = Arc::clone(&log);
                move || {
                    for step in [-HOUR, HOUR, 0] {
                        log.clock.advance(step + 100);
                        log.append(&writer, "during");
                    }
                }
            };
            let storage = WritesDuringAListing {
                inner: Arc::clone(&log.storage),
                rows_before: AtomicUsize::new(rows_before),
                write: Mutex::new(Some(Box::new(during))),
            };
            let clock = Arc::clone(&log.clock) as Arc<dyn Clock>;
            let engine = EmbeddedAuditEngine::new(Arc::new(storage), clock);
            let pruned = if by_count {
                engine.prune_oldest(&log.realm, 11)
            } else {
                engine.prune_before(&log.realm, cutoff)
            };
            let at = format!("by count: {by_count}, after row {rows_before}");
            assert_eq!(pruned.expect("prune"), 10, "{at}");
            assert!(log.verifies(&log.engine()), "{at}");
        }
    }
}
