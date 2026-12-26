use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::cluster::{ClusterEngine, ClusterStorageAdapter};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::storage::{
    ending_access, EmbeddedStorageEngine, StorageConfig, StorageEngine, StorageError,
};

use crate::FaultFs;

const VOLUME: u64 = 24 << 20;
const LOG_SEGMENT: u64 = 2 << 20;
const MEMTABLE: u64 = 1 << 20;
const VALUE: usize = 64 << 10;

struct Volume {
    _dir: tempfile::TempDir,
    config: StorageConfig,
    faults: crate::FaultConfig,
    clock: Arc<FakeClock>,
    engine: Arc<EmbeddedStorageEngine>,
    store: ClusterStorageAdapter,
}

fn used(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .expect("data directory")
        .map(|entry| entry.and_then(|e| e.metadata()).map_or(0, |m| m.len()))
        .sum()
}

impl Volume {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let mut config =
            StorageConfig::production(dir.path().to_path_buf(), LOG_SEGMENT, MEMTABLE, 100);
        config.dev_mode = true;
        config.clock = Arc::clone(&clock) as Arc<dyn Clock>;
        let fs = FaultFs::new();
        let faults = fs.config.clone();
        let engine = Arc::new(
            EmbeddedStorageEngine::open_with_fs(config.clone(), Arc::new(fs)).expect("open"),
        );
        let store =
            ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&engine))));
        Self {
            _dir: dir,
            config,
            faults,
            clock,
            engine,
            store,
        }
    }

    fn free(&self) -> u64 {
        VOLUME.saturating_sub(used(&self.config.data_dir))
    }

    fn a_second_passes(&self) {
        self.faults.free_space.store(self.free(), Ordering::SeqCst);
        self.clock.advance(1_000_000);
    }

    fn fill(&self, realm: &RealmId) -> u32 {
        for n in 0u32..1_000 {
            self.a_second_passes();
            match self.store.put(realm, &n.to_be_bytes(), &[7; VALUE]) {
                Ok(()) => {}
                Err(StorageError::DiskFull) => return n,
                Err(e) => panic!("write {n}: {e}"),
            }
        }
        panic!("the volume never filled");
    }
}

#[test]
fn a_full_volume_takes_deletes_and_flushes_and_opens_again_without_a_restart() {
    let volume = Volume::new();
    let realm = RealmId::generate();

    let written = volume.fill(&realm);

    assert!(volume.free() > 0 && !volume.engine.is_write_fenced());
    let last = volume.store.get(&realm, &(written - 1).to_be_bytes());
    assert_eq!(last.expect("read"), Some(vec![7; VALUE]));
    volume
        .engine
        .put(&realm, b"replicated", b"row")
        .expect("a committed entry of the log is always applied");
    volume.engine.flush_memtable().expect("flush");

    for n in 0..written {
        volume.a_second_passes();
        volume
            .store
            .delete(&realm, &n.to_be_bytes())
            .expect("a delete stores nothing new");
    }
    volume.a_second_passes();
    let refused = volume.store.put(&realm, b"new", b"row");
    assert!(matches!(refused, Err(StorageError::DiskFull)));
    assert!(volume.engine.is_disk_full());

    volume.engine.flush_memtable().expect("flush");
    volume.engine.compact_ssts(1).expect("compaction");
    volume.a_second_passes();
    volume
        .store
        .put(&realm, b"new", b"row")
        .expect("a write once there is space");
    assert!(!volume.store.is_disk_full());
}

#[test]
fn a_crash_on_a_full_volume_loses_no_accepted_write() {
    let volume = Volume::new();
    let realm = RealmId::generate();
    let written = volume.fill(&realm);
    volume
        .store
        .delete(&realm, &0u32.to_be_bytes())
        .expect("delete");
    volume.faults.kill_after_ops(0);
    let Volume {
        _dir,
        config,
        engine,
        store,
        ..
    } = volume;
    drop((store, engine));

    let engine = EmbeddedStorageEngine::open(config).expect("open");
    assert_eq!(engine.get(&realm, &0u32.to_be_bytes()).expect("read"), None);
    for n in 1..written {
        let row = engine.get(&realm, &n.to_be_bytes()).expect("read");
        assert_eq!(row, Some(vec![7; VALUE]), "write {n}");
    }
}

#[test]
fn a_removal_that_finds_no_space_at_all_is_refused_and_a_restart_goes_on() {
    let volume = Volume::new();
    let realm = RealmId::generate();
    let written = volume.fill(&realm);
    volume.faults.room.store(300_000, Ordering::SeqCst);
    let removal = |n: u32| format!("removal-{n}").into_bytes();

    let mut stored = 0;
    let refused = loop {
        let _ending = ending_access();
        match volume.store.put(&realm, &removal(stored), &[9; VALUE]) {
            Ok(()) => stored += 1,
            Err(e) => break e,
        }
    };

    assert!(stored > 0, "a removal may use the reserve");
    assert!(
        refused.to_string().contains("no storage space"),
        "{refused}"
    );
    assert!(volume.engine.is_write_fenced());
    let holds_what_was_stored = |store: &dyn StorageEngine| {
        for n in 0..written {
            let row = store.get(&realm, &n.to_be_bytes()).expect("read");
            assert_eq!(row, Some(vec![7; VALUE]), "write {n}");
        }
        for n in 0..stored {
            let row = store.get(&realm, &removal(n)).expect("read");
            assert_eq!(row, Some(vec![9; VALUE]), "removal {n}");
        }
    };
    holds_what_was_stored(&volume.store);
    volume.faults.room.store(u64::MAX, Ordering::SeqCst);
    volume
        .store
        .delete(&realm, b"any")
        .expect_err("a fenced store takes writes again only after a restart");

    let Volume {
        _dir,
        config,
        engine,
        store,
        ..
    } = volume;
    drop((store, engine));
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    holds_what_was_stored(&engine);
    let row = engine.get(&realm, &removal(stored)).expect("read");
    assert_eq!(row, None, "the refused removal came back");
    engine
        .put(&realm, &removal(stored), b"again")
        .expect("a write after the restart");
}

const RESERVE: u64 = LOG_SEGMENT + MEMTABLE;

fn volume_with_ssts(realm: &RealmId) -> Volume {
    let volume = Volume::new();
    for n in 0u32..96 {
        let row = volume.engine.put(realm, &n.to_be_bytes(), &[7; VALUE]);
        row.expect("put");
        if n % 32 == 31 {
            volume.engine.flush_memtable().expect("flush");
        }
    }
    volume
}

fn ssts(volume: &Volume) -> (usize, u64) {
    let files = std::fs::read_dir(&volume.config.data_dir).expect("data directory");
    let sizes: Vec<u64> = files
        .map(|entry| entry.expect("entry"))
        .filter(|entry| entry.file_name().to_string_lossy().contains(".sst"))
        .map(|entry| entry.metadata().expect("metadata").len())
        .collect();
    (sizes.len(), sizes.iter().sum())
}

fn assert_a_sign_out_is_stored(volume: &Volume, realm: &RealmId, room: u64) {
    volume.clock.advance(1_000_000);
    let _ending = ending_access();
    volume
        .store
        .put(realm, b"revoked", &[1; VALUE])
        .unwrap_or_else(|e| panic!("no space for a sign-out with {room} bytes before: {e}"));
    assert!(!volume.engine.is_write_fenced(), "{room}");
}

#[test]
fn a_merge_leaves_half_of_the_reserve_for_what_ends_access() {
    let realm = RealmId::generate();
    let (_, all) = ssts(&volume_with_ssts(&realm));
    assert!(all > 2 * RESERVE, "the merge needs more than the reserve");
    for room in [
        RESERVE / 2 - 1,
        RESERVE - 1,
        RESERVE,
        2 * RESERVE,
        all + RESERVE / 2 - 1,
    ] {
        let volume = volume_with_ssts(&realm);
        let before = ssts(&volume);
        volume.faults.room.store(room, Ordering::SeqCst);

        for _hour in 0..2 {
            let merged = volume.engine.compact_ssts(3);
            assert!(
                matches!(merged, Err(StorageError::DiskFull)),
                "{room}: {merged:?}"
            );
        }

        assert_eq!(ssts(&volume), before, "{room}: a copy is left");
        let left = volume.faults.room.load(Ordering::SeqCst);
        if room >= RESERVE {
            assert_eq!(left, room, "a merge that does not fit writes nothing");
        }
        assert_a_sign_out_is_stored(&volume, &realm, room);

        volume.faults.room.store(u64::MAX, Ordering::SeqCst);
        assert!(volume.engine.compact_ssts(3).expect("space again") > 2);
    }
}

#[test]
fn a_merge_without_the_oldest_file_stops_too_when_it_copies_deletions() {
    let realm = RealmId::generate();
    let volume = Volume::new();
    let key = |file: u32, n: u32| format!("{:0>200}", file * 10_000 + n).into_bytes();
    for n in 0..30_000 {
        volume.engine.put(&realm, &key(9, n), b"row").expect("put");
    }
    volume.engine.flush_memtable().expect("flush");
    volume.engine.compact_ssts(1).expect("one old file");
    for file in 0..12 {
        for n in 0..3_000 {
            volume.engine.delete(&realm, &key(file, n)).expect("delete");
        }
        volume.engine.flush_memtable().expect("flush");
    }
    let before = ssts(&volume);
    volume.faults.room.store(RESERVE / 2 + 1, Ordering::SeqCst);

    let merged = volume.engine.compact_partial();

    assert!(matches!(merged, Err(StorageError::DiskFull)), "{merged:?}");
    assert_eq!(ssts(&volume), before);
    let left = volume.faults.room.load(Ordering::SeqCst);
    let between_two_looks = 5 << 18;
    assert!(
        left + between_two_looks > RESERVE / 2,
        "{left} bytes are left"
    );
    assert_a_sign_out_is_stored(&volume, &realm, RESERVE / 2 + 1);
}

#[test]
fn a_prune_that_stopped_for_space_goes_on_after_a_merge() {
    const EVENTS: u64 = 4_000;
    let realm = RealmId::generate();
    let volume = Volume::new();
    let audit = EmbeddedAuditEngine::new(
        Arc::clone(&volume.engine) as Arc<dyn StorageEngine>,
        Arc::clone(&volume.clock) as Arc<dyn Clock>,
    );
    let event = CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "admin".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "x".repeat(200),
        metadata: None,
    };
    for _ in 0..EVENTS {
        audit.append(&event).expect("append");
    }
    volume.engine.flush_memtable().expect("flush");
    volume.engine.compact_ssts(1).expect("merge");
    let others = VOLUME - used(&volume.config.data_dir) - RESERVE * 7 / 8;
    let look = || {
        let free = volume.free() - others;
        volume.faults.free_space.store(free, Ordering::SeqCst);
        volume.clock.advance(1_000_000);
        free
    };

    let mut stops = 0;
    let mut left = EVENTS;
    while left > 0 {
        let free = look();
        {
            let _ending = ending_access();
            volume
                .store
                .put(&realm, b"revoked", &[1; VALUE])
                .expect("a sign-out");
        }
        match audit.prune_oldest(&realm, 100) {
            Ok(_) => left = audit.count_events(&realm).expect("count"),
            Err(e) => {
                stops += 1;
                assert!(stops < 40, "stuck at {left} events with {free} bytes: {e}");
                volume.engine.flush_memtable().expect("flush");
                let merged = volume.engine.compact_ssts(2);
                assert!(
                    matches!(merged, Ok(2..)),
                    "after a prune that stopped at {free}: {merged:?}"
                );
            }
        }
    }
    assert!(stops > 0, "the prune never stopped");
}

#[test]
fn a_merge_that_fits_is_done() {
    let realm = RealmId::generate();
    let volume = volume_with_ssts(&realm);
    let (_, all) = ssts(&volume);
    volume
        .faults
        .room
        .store(all + RESERVE / 2, Ordering::SeqCst);
    assert!(volume.engine.compact_ssts(3).expect("it fits") > 2);
    assert_a_sign_out_is_stored(&volume, &realm, all + RESERVE / 2);
}

#[test]
fn a_merge_stops_when_something_else_takes_the_space() {
    let realm = RealmId::generate();
    let volume = volume_with_ssts(&realm);
    let before = ssts(&volume);
    let (faults, engine) = (volume.faults.clone(), Arc::clone(&volume.engine));
    faults.room.store(before.1 + RESERVE, Ordering::SeqCst);
    let merged = std::thread::scope(|threads| {
        let merge = threads.spawn(|| engine.compact_ssts(3));
        while faults.room.load(Ordering::SeqCst) == before.1 + RESERVE && !merge.is_finished() {
            std::thread::yield_now();
        }
        faults.room.store(RESERVE / 2 + 100_000, Ordering::SeqCst);
        merge.join().expect("no panic")
    });
    assert!(matches!(merged, Err(StorageError::DiskFull)), "{merged:?}");
    assert_eq!(ssts(&volume), before, "a copy is left");
    assert_a_sign_out_is_stored(&volume, &realm, RESERVE / 2);
}
