use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use openraft::storage::{RaftLogStorageExt, RaftSnapshotBuilder, RaftStateMachine};
use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, RaftLogReader};
use uuid::Uuid;

use hearth::cluster::types::RaftCommand;
use hearth::cluster::{HearthLogStore, HearthRaftConfig, HearthStateMachine};
use hearth::core::RealmId;
use hearth::storage::fs::Fs;
use hearth::storage::{EmbeddedStorageEngine, RealFs, StorageConfig, StorageEngine, StorageError};

use crate::{FaultFs, Unsynced};

const OLD: &str = "aa";
const NEW: &str = "bb";
const WRONG: &str = "cc";

type Failure = Box<dyn std::error::Error>;

fn start_with(master_key: &str, previous: Option<&str>) {
    std::env::set_var("HEARTH_MASTER_KEY", master_key.repeat(32));
    match previous {
        Some(key) => std::env::set_var("HEARTH_PREVIOUS_MASTER_KEY", key.repeat(32)),
        None => std::env::remove_var("HEARTH_PREVIOUS_MASTER_KEY"),
    }
}

fn open(dir: &Path, fs: Arc<dyn Fs>) -> Result<EmbeddedStorageEngine, Failure> {
    let config = StorageConfig::dev(dir.to_path_buf());
    Ok(EmbeddedStorageEngine::open_with_fs(config, fs)?)
}

fn realm() -> RealmId {
    RealmId::new(Uuid::from_u128(7))
}

fn entry(index: u64) -> Entry<HearthRaftConfig> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), index),
        payload: EntryPayload::Normal(RaftCommand::Put {
            leader_timestamp: 0,
            realm: realm(),
            key: format!("raft-{index}").into_bytes(),
            value: vec![7; 40],
        }),
    }
}

struct Node {
    engine: Arc<EmbeddedStorageEngine>,
    log: HearthLogStore,
    state: HearthStateMachine,
}

impl Node {
    fn start(dir: &Path, fs: Arc<dyn Fs>) -> Result<Self, Failure> {
        let engine = Arc::new(open(dir, fs)?);
        let log = HearthLogStore::open(&dir.join("raft.db"), &engine.sealed_files())?;
        let state = HearthStateMachine::new(Arc::clone(&engine))?;
        Ok(Self { engine, log, state })
    }

    async fn log(&mut self) -> Vec<u64> {
        let entries = self.log.try_get_log_entries(0..).await.expect("read log");
        entries.iter().map(|entry| entry.log_id.index).collect()
    }
}

fn rows(engine: &EmbeddedStorageEngine) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let rows = engine.scan(&realm(), &[0], &[0xFF]).expect("scan");
    rows.into_iter().map(|row| (row.key, row.value)).collect()
}

async fn node_of_the_old_key() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    start_with(OLD, None);
    let mut node = Node::start(dir.path(), Arc::new(RealFs)).expect("start");
    for name in [b"first", b"other"] {
        node.engine.put(&realm(), name, name).expect("put");
        node.engine.flush_memtable().expect("flush");
    }
    node.log
        .blocking_append([entry(1), entry(2)])
        .await
        .expect("append");
    node.state.apply([entry(1), entry(2)]).await.expect("apply");
    let mut builder = node.state.get_snapshot_builder().await;
    builder.build_snapshot().await.expect("snapshot");
    node.engine
        .put(&realm(), b"in the log", b"x")
        .expect("put in the WAL");
    dir
}

fn copy_of(from: &Path) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    copy_into(from, dir.path());
    dir
}

fn copy_into(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create");
    for entry in std::fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_into(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy");
        }
    }
}

fn contents(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            found.extend(contents(&path));
        } else if !path.ends_with("LOCK") {
            let bytes = std::fs::read(&path).expect("read");
            found.insert(path, bytes);
        }
    }
    found
}

fn keys_in(dir: &Path) -> Vec<Vec<u8>> {
    let content = std::fs::read(dir.join("hearth.keys")).expect("hearth.keys");
    content[2..]
        .chunks(84)
        .map(|key| key[..16].to_vec())
        .collect()
}

fn files_with(dir: &Path, key: &[u8]) -> Vec<PathBuf> {
    let files = contents(dir).into_iter();
    files
        .filter(|(_, bytes)| bytes.windows(key.len()).any(|at| at == key))
        .map(|(path, _)| path)
        .collect()
}

async fn rotate(dir: &Path, fs: Arc<dyn Fs>) -> Result<(), Failure> {
    let mut node = Node::start(dir, fs)?;
    node.engine.put(&realm(), b"rotated", b"y")?;
    if node.log().await.len() == 2 {
        node.log.blocking_append([entry(3)]).await?;
    }
    node.engine.compact_ssts(100)?;
    Ok(())
}

async fn assert_rotated(dir: &Path, old_key: &[u8], at: &str) {
    let mut node = Node::start(dir, Arc::new(RealFs)).expect("start with the new key alone");
    assert!(!node.engine.holds_old_storage_keys(), "{at}");
    let rows = rows(&node.engine);
    for key in [
        "first",
        "other",
        "in the log",
        "rotated",
        "raft-1",
        "raft-2",
    ] {
        assert!(rows.contains_key(key.as_bytes()), "{at}: {key} is lost");
    }
    assert_eq!(node.log().await, [1, 2, 3], "{at}");
    let snapshot = node.state.get_current_snapshot().await.expect("snapshot");
    assert!(snapshot.is_some(), "{at}: the snapshot is lost");
    drop(node);
    let keys = keys_in(dir);
    assert_eq!(keys.len(), 1, "{at}");
    assert_ne!(keys[0], old_key, "{at}");
    for path in files_with(dir, old_key) {
        assert!(path.ends_with("raft.db"), "{at}: {} is old", path.display());
    }
}

#[tokio::test]
async fn a_kill_at_any_change_during_the_rotation_loses_nothing() {
    let old = node_of_the_old_key().await;
    let old_key = keys_in(old.path()).remove(0);
    let mut kills = 0;
    for at in 0u64.. {
        let dir = copy_of(old.path());
        start_with(NEW, Some(OLD));
        let killed_at = |ops| {
            let fs = FaultFs::new();
            fs.config.kill_after_ops(ops);
            fs
        };
        let first = killed_at(at);
        let faults = first.config.clone();
        let outcome = rotate(dir.path(), Arc::new(first)).await;
        if !faults.killed() {
            outcome.expect("a rotation without a kill");
            break;
        }
        kills += 1;
        for second in [at % 5, at % 23] {
            drop(rotate(dir.path(), Arc::new(killed_at(second))).await);
        }
        rotate(dir.path(), Arc::new(RealFs))
            .await
            .unwrap_or_else(|e| panic!("kill at change {at}: {e}"));
        start_with(NEW, None);
        assert_rotated(dir.path(), &old_key, &format!("kill at change {at}")).await;
    }
    assert!(kills > 30, "the rotation makes only {kills} changes");
}

#[test]
fn a_power_loss_at_any_change_during_the_rotation_loses_nothing() {
    let old = tempfile::tempdir().expect("tempdir");
    start_with(OLD, None);
    let engine = open(old.path(), Arc::new(RealFs)).expect("open");
    engine.put(&realm(), b"flushed", b"1").expect("put");
    engine.flush_memtable().expect("flush");
    engine.put(&realm(), b"in the log", b"2").expect("put");
    let expected = rows(&engine);
    drop(engine);

    start_with(NEW, Some(OLD));
    for unsynced in [Unsynced::Lost, Unsynced::DeletionsKept] {
        for cut in 0.. {
            let dir = copy_of(old.path());
            let fs = Arc::new(FaultFs::with_power_loss(unsynced));
            fs.sync_dir(dir.path()).expect("take over the files");
            fs.config.kill_after_ops(cut);
            if let Ok(engine) = open(dir.path(), Arc::clone(&fs) as _) {
                drop(engine.compact_ssts(100));
            }
            let disk = tempfile::tempdir().expect("tempdir");
            fs.disk_after_power_loss(disk.path()).expect("write disk");
            let engine = open(disk.path(), Arc::new(RealFs))
                .unwrap_or_else(|e| panic!("{unsynced:?}, power loss at change {cut}: {e}"));
            assert_eq!(rows(&engine), expected, "{unsynced:?} at change {cut}");
            if !fs.config.killed() {
                assert!(cut > 15, "the rotation makes only {cut} changes");
                break;
            }
        }
    }
}

#[tokio::test]
async fn the_old_master_key_opens_nothing_written_after_the_rotation() {
    let old = node_of_the_old_key().await;
    let old_key = keys_in(old.path()).remove(0);
    let dir = copy_of(old.path());
    start_with(NEW, Some(OLD));
    rotate(dir.path(), Arc::new(RealFs)).await.expect("rotate");
    start_with(NEW, None);
    assert_rotated(dir.path(), &old_key, "no kill").await;

    start_with(OLD, None);
    let refused = open(dir.path(), Arc::new(RealFs))
        .map(drop)
        .expect_err("refused");
    assert!(refused.to_string().contains("HEARTH_MASTER_KEY"));
    std::fs::copy(
        old.path().join("hearth.keys"),
        dir.path().join("hearth.keys"),
    )
    .expect("put the old hearth.keys back");
    let refused = open(dir.path(), Arc::new(RealFs))
        .map(drop)
        .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("does not hold the storage key"),
        "{refused}"
    );

    let old_node = open(old.path(), Arc::new(RealFs)).expect("the old copy opens");
    let old_files = old_node.sealed_files();
    let log = HearthLogStore::open(&dir.path().join("raft.db"), &old_files);
    assert!(log.is_err_and(|e| e.to_string().contains("raft.db")));
    for (path, _) in contents(&dir.path().join("raft-snapshots")) {
        let opened = old_files.open(&path);
        assert!(opened.is_err_and(|e| e.to_string().contains("KEK")));
    }
}

#[tokio::test]
async fn a_start_with_a_wrong_previous_master_key_changes_nothing_on_the_disk() {
    let node = node_of_the_old_key().await;
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures/store-format-6-many-files");
    for from in [node.path(), &fixture] {
        let dir = copy_of(from);
        std::fs::write(dir.path().join("000099.sst.tmp"), b"left by a crash").expect("write");
        let before = contents(dir.path());
        for previous in [Some(WRONG), None] {
            start_with(NEW, previous);
            let refused = open(dir.path(), Arc::new(RealFs))
                .map(drop)
                .expect_err("refused");
            assert!(refused.to_string().contains("HEARTH_MASTER_KEY"));
            assert!(
                contents(dir.path()) == before,
                "{} changed with the previous key {previous:?}",
                from.display()
            );
        }
    }
}

#[tokio::test]
async fn a_disk_without_room_delays_the_rotation_and_stops_no_start() {
    let dir = node_of_the_old_key().await;
    let old_key = keys_in(dir.path()).remove(0);
    start_with(NEW, Some(OLD));
    let fs = FaultFs::new();
    let faults = fs.config.clone();
    faults.free_space.store(4096, Ordering::SeqCst);
    let node = Node::start(dir.path(), Arc::new(fs)).expect("start on a full disk");

    assert!(matches!(
        node.engine.compact_ssts(100),
        Err(StorageError::DiskFull)
    ));
    assert!(node.engine.holds_old_storage_keys());
    assert_eq!(keys_in(dir.path())[0], old_key);

    faults.free_space.store(u64::MAX, Ordering::SeqCst);
    assert!(node.engine.compact_ssts(100).expect("room") > 0);
    assert!(!node.engine.holds_old_storage_keys());
}

#[tokio::test]
async fn an_error_while_the_log_is_moved_delays_the_rotation_and_stops_no_start() {
    let dir = node_of_the_old_key().await;
    let wal = dir.path().join("hearth.wal");
    let old_key = keys_in(dir.path()).remove(0);
    let log_is_old = || files_with(dir.path(), &old_key).contains(&wal);
    start_with(NEW, Some(OLD));
    let fs = FaultFs::new();
    fs.config.arm_wal_header_sync_failure();

    let node = Node::start(dir.path(), Arc::new(fs)).expect("start with the old log");
    node.engine.put(&realm(), b"later", b"z").expect("put");
    node.engine.compact_ssts(100).expect("compact");
    assert!(log_is_old() && node.engine.holds_old_storage_keys());
    let expected = rows(&node.engine);
    assert!(expected.contains_key(b"in the log".as_slice()));
    drop(node);

    start_with(NEW, None);
    let node = Node::start(dir.path(), Arc::new(RealFs)).expect("a later start");
    assert_eq!(rows(&node.engine), expected);
    node.engine.compact_ssts(100).expect("compact");
    assert!(!log_is_old() && !node.engine.holds_old_storage_keys());
}

#[tokio::test]
async fn a_start_that_does_not_open_the_raft_files_keeps_the_key_that_they_need() {
    let dir = node_of_the_old_key().await;
    let old_key = keys_in(dir.path()).remove(0);
    start_with(NEW, Some(OLD));
    let log = dir.path().join("raft.db");
    let aside = dir.path().join("aside");
    for snapshots_alone in [false, true] {
        if snapshots_alone {
            std::fs::rename(&log, &aside).expect("move aside");
        }
        let engine = open(dir.path(), Arc::new(RealFs)).expect("open");
        engine.compact_ssts(100).expect("compact");
        assert!(engine.holds_old_storage_keys(), "{snapshots_alone}");
    }
    std::fs::rename(&aside, &log).expect("move back");

    rotate(dir.path(), Arc::new(RealFs)).await.expect("rotate");
    start_with(NEW, None);
    assert_rotated(dir.path(), &old_key, "after a start without raft.db").await;
}

#[test]
fn a_key_that_a_file_needs_stays_when_another_file_cannot_be_read() {
    const NEWEST: &str = "dd";

    let dir = tempfile::tempdir().expect("tempdir");
    let start = |master_key, previous| {
        start_with(master_key, previous);
        open(dir.path(), Arc::new(RealFs)).expect("open")
    };
    let engine = start(OLD, None);
    for name in ["deleted", "kept"] {
        engine.put(&realm(), name.as_bytes(), b"1").expect("put");
    }
    engine.flush_memtable().expect("flush");
    drop(engine);
    let engine = start(NEW, Some(OLD));
    engine.delete(&realm(), b"deleted").expect("delete");
    engine.put(&realm(), b"later", b"2").expect("put");
    engine.flush_memtable().expect("flush");
    let expected = rows(&engine);
    drop(engine);
    drop(start(NEWEST, Some(NEW)));

    let key_file = dir.path().join("hearth.keys");
    let whole = std::fs::read(&key_file).expect("read");
    let [first, second, _] = &keys_in(dir.path())[..] else {
        panic!("three master keys make three storage keys");
    };
    let mut without_the_first = whole.clone();
    without_the_first.drain(2..2 + 84);
    std::fs::write(&key_file, without_the_first).expect("lose the first key");

    start_with(NEWEST, None);
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.allow_missing_keks = true;
    let engine = EmbeddedStorageEngine::open(config).expect("open without the first file");
    assert_eq!(engine.get(&realm(), b"kept").expect("get"), None);
    assert_eq!(engine.compact_ssts(1).expect("compact"), 0);
    drop(engine);
    let kept = keys_in(dir.path());
    assert!(kept.contains(second) && !kept.contains(first));

    std::fs::write(&key_file, whole).expect("find the first key");
    assert_eq!(rows(&start(NEWEST, None)), expected);
}
