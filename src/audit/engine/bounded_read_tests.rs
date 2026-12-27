use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::core::FakeClock;
use crate::storage::{EmbeddedStorageEngine, EntryVisitor, StorageConfig, StorageError};

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

struct EntryCountingStorage {
    inner: Arc<dyn StorageEngine>,
    entries_read: AtomicUsize,
}

impl EntryCountingStorage {
    fn add(&self, n: usize) {
        self.entries_read.fetch_add(n, Ordering::SeqCst);
    }
    fn take(&self) -> usize {
        self.entries_read.swap(0, Ordering::SeqCst)
    }
}

impl StorageEngine for EntryCountingStorage {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.add(1);
        self.inner.get(realm_id, key)
    }
    fn get_uncached(
        &self,
        realm_id: &RealmId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.add(1);
        self.inner.get_uncached(realm_id, key)
    }
    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }
    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }
    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        let entries = self.inner.scan(realm_id, start, end)?;
        self.add(entries.len());
        Ok(entries)
    }
    fn scan_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let keys = self.inner.scan_keys(realm_id, start, end)?;
        self.add(keys.len());
        Ok(keys)
    }
    fn visit_keys(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), StorageError> {
        self.inner.visit_keys(realm_id, start, end, &mut |key| {
            self.add(1);
            visit(key)
        })
    }
    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        self.inner
            .visit_entries(realm_id, start, end, &mut |key, value| {
                self.add(1);
                visit(key, value)
            })
    }
    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.inner.put_batch(realm_id, entries)
    }
    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(realm_id, puts, deletes)
    }
    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct Fixture {
    engine: EmbeddedAuditEngine,
    storage: Arc<EntryCountingStorage>,
    clock: Arc<FakeClock>,
    realm: RealmId,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let storage = Arc::new(EntryCountingStorage {
        inner,
        entries_read: AtomicUsize::new(0),
    });
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    Fixture {
        engine,
        storage,
        clock,
        realm: RealmId::generate(),
        _dir: dir,
    }
}

impl Fixture {
    fn append_at(&self, at: i64, actor: &str, action: AuditAction) -> Timestamp {
        self.clock.set(Timestamp::from_micros(at));
        self.engine
            .append(&CreateAuditEvent {
                realm_id: self.realm.clone(),
                actor: actor.to_string(),
                action,
                resource_type: "user".to_string(),
                resource_id: format!("u-{at}"),
                metadata: None,
            })
            .expect("append")
            .timestamp
    }

    fn thirty_busy_days(&self) -> Vec<Timestamp> {
        let start = 400 * DAY;
        let mut stamps = Vec::new();
        for i in 0..(30 * 24 * 4) {
            let (actor, action) = if i % 2 == 0 {
                ("alice", AuditAction::UserCreated)
            } else {
                ("bob", AuditAction::UserUpdated)
            };
            stamps.push(self.append_at(start + i * (HOUR / 4), actor, action));
        }
        let last = stamps.last().expect("events").as_micros();
        self.clock.set(Timestamp::from_micros(last + 1));
        self.storage.take();
        stamps
    }

    fn query(&self) -> AuditQuery {
        AuditQuery::for_realm(self.realm.clone())
    }
}

fn newest_first(stamps: &[Timestamp], n: usize) -> Vec<Timestamp> {
    stamps.iter().rev().take(n).copied().collect()
}

fn stamps_of(events: &[AuditEvent]) -> Vec<Timestamp> {
    events.iter().map(|e| e.timestamp).collect()
}

#[test]
fn recent_returns_the_newest_page_and_reads_only_one_day() {
    let f = fixture();
    let stamps = f.thirty_busy_days();

    let events = f
        .engine
        .recent(&AuditQuery {
            limit: Some(50),
            ..f.query()
        })
        .expect("recent");
    let read = f.storage.take();

    assert_eq!(stamps_of(&events), newest_first(&stamps, 50));
    assert!(
        read <= 120,
        "one page of 50 read {read} entries of a 2,880-event log"
    );
}

#[test]
fn recent_by_actor_reads_only_recent_index_entries() {
    let f = fixture();
    let stamps = f.thirty_busy_days();
    let alice: Vec<Timestamp> = stamps.iter().step_by(2).copied().collect();

    let events = f
        .engine
        .recent(&AuditQuery {
            actor: Some("alice".to_string()),
            limit: Some(20),
            ..f.query()
        })
        .expect("recent");
    let read = f.storage.take();

    assert_eq!(stamps_of(&events), newest_first(&alice, 20));
    assert!(events.iter().all(|e| e.actor == "alice"));
    assert!(read <= 120, "an actor page of 20 read {read} entries");
}

#[test]
fn recent_by_action_reads_only_recent_index_entries() {
    let f = fixture();
    let stamps = f.thirty_busy_days();
    let updates: Vec<Timestamp> = stamps.iter().skip(1).step_by(2).copied().collect();

    let events = f
        .engine
        .recent(&AuditQuery {
            action: Some(AuditAction::UserUpdated),
            limit: Some(20),
            ..f.query()
        })
        .expect("recent");
    let read = f.storage.take();

    assert_eq!(stamps_of(&events), newest_first(&updates, 20));
    assert!(read <= 120, "an action page of 20 read {read} entries");
}

#[test]
fn recent_keeps_to_the_start_and_end_bounds() {
    let f = fixture();
    let stamps: Vec<Timestamp> = (1..=10)
        .map(|h| f.append_at(h * HOUR, "alice", AuditAction::UserCreated))
        .collect();
    f.clock.set(Timestamp::from_micros(20 * HOUR));

    let events = f
        .engine
        .recent(&AuditQuery {
            start_time: Some(stamps[2]),
            end_time: Some(stamps[7]),
            limit: Some(100),
            ..f.query()
        })
        .expect("recent");

    let expected: Vec<Timestamp> = stamps[2..7].iter().rev().copied().collect();
    assert_eq!(stamps_of(&events), expected);
}

#[test]
fn recent_in_a_quiet_realm_reaches_events_older_than_a_year() {
    let f = fixture();
    let stamps: Vec<Timestamp> = (0..3)
        .map(|i| f.append_at(DAY + i * HOUR, "alice", AuditAction::UserCreated))
        .collect();
    f.clock.set(Timestamp::from_micros(800 * DAY));

    let events = f
        .engine
        .recent(&AuditQuery {
            limit: Some(50),
            ..f.query()
        })
        .expect("recent");

    assert_eq!(stamps_of(&events), newest_first(&stamps, 3));
}

#[test]
fn recent_fills_a_page_across_window_edges_without_repeats() {
    let f = fixture();
    let now = 1_000 * DAY;
    let ages = [600 * DAY, 200 * DAY, 20 * DAY, 3 * DAY, 12 * HOUR, HOUR / 2];
    let stamps: Vec<Timestamp> = ages
        .iter()
        .map(|age| f.append_at(now - age, "alice", AuditAction::UserCreated))
        .collect();
    f.clock.set(Timestamp::from_micros(now));

    let events = f
        .engine
        .recent(&AuditQuery {
            limit: Some(50),
            ..f.query()
        })
        .expect("recent");

    assert_eq!(stamps_of(&events), newest_first(&stamps, 6));
}

#[test]
fn an_actor_and_an_action_filter_both_apply() {
    let f = fixture();
    f.append_at(HOUR, "alice", AuditAction::UserCreated);
    let wanted = f.append_at(2 * HOUR, "alice", AuditAction::UserUpdated);
    f.append_at(3 * HOUR, "bob", AuditAction::UserUpdated);
    f.clock.set(Timestamp::from_micros(4 * HOUR));
    let query = AuditQuery {
        actor: Some("alice".to_string()),
        action: Some(AuditAction::UserUpdated),
        ..f.query()
    };

    let forward = f.engine.query(&query).expect("query");
    let newest = f.engine.recent(&query).expect("recent");

    assert_eq!(stamps_of(&forward), [wanted]);
    assert_eq!(stamps_of(&newest), [wanted]);
}

#[test]
fn a_metadata_filter_applies_before_the_limit() {
    let f = fixture();
    for i in 0..6 {
        f.clock.set(Timestamp::from_micros((i + 1) * HOUR));
        f.engine
            .append(&CreateAuditEvent {
                realm_id: f.realm.clone(),
                actor: "alice".to_string(),
                action: AuditAction::UserUpdated,
                resource_type: "user".to_string(),
                resource_id: format!("u-{i}"),
                metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                    "tool": if i % 3 == 0 { "deploy" } else { "other" }
                }))),
            })
            .expect("append");
    }
    f.clock.set(Timestamp::from_micros(10 * HOUR));
    let query = AuditQuery {
        actor: Some("alice".to_string()),
        tool: Some("deploy".to_string()),
        limit: Some(2),
        ..f.query()
    };

    let forward = f.engine.query(&query).expect("query");
    let newest = f.engine.recent(&query).expect("recent");

    let ids = |events: &[AuditEvent]| -> Vec<String> {
        events.iter().map(|e| e.resource_id.clone()).collect()
    };
    assert_eq!(ids(&forward), ["u-0", "u-3"]);
    assert_eq!(ids(&newest), ["u-3", "u-0"]);
}

#[test]
fn query_from_a_start_time_reads_only_up_to_its_limit() {
    let f = fixture();
    let stamps = f.thirty_busy_days();

    let events = f
        .engine
        .query(&AuditQuery {
            start_time: Some(stamps[100]),
            limit: Some(10),
            ..f.query()
        })
        .expect("query");
    let read = f.storage.take();

    assert_eq!(stamps_of(&events), stamps[100..110].to_vec());
    assert!(
        read <= 20,
        "a page of 10 from a start time read {read} entries"
    );
}

#[test]
fn query_by_actor_from_a_start_time_reads_only_up_to_its_limit() {
    let f = fixture();
    let stamps = f.thirty_busy_days();
    let alice: Vec<Timestamp> = stamps.iter().step_by(2).copied().collect();

    let events = f
        .engine
        .query(&AuditQuery {
            start_time: Some(alice[100]),
            actor: Some("alice".to_string()),
            limit: Some(10),
            ..f.query()
        })
        .expect("query");
    let read = f.storage.take();

    assert_eq!(stamps_of(&events), alice[100..110].to_vec());
    assert!(read <= 30, "an actor page of 10 read {read} entries");
}
