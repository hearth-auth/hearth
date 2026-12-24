use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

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
