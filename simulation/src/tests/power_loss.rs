use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::fs::{Fs, FsFile};
use hearth::storage::{
    CompactionConfig, EmbeddedStorageEngine, StorageConfig, StorageEngine, StorageError,
};

use crate::{FaultFs, Unsynced};

const WAL_BYTES: u64 = 4096;
const MODES: [Unsynced; 2] = [Unsynced::Lost, Unsynced::DeletionsKept];

type Acknowledged = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

fn config(dir: &Path) -> StorageConfig {
    let mut config = StorageConfig::production(dir.to_path_buf(), WAL_BYTES, 1 << 20, 100);
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 2,
    };
    config.dev_mode = true;
    config
}

fn write(
    engine: &EmbeddedStorageEngine,
    realm: &RealmId,
    key: &str,
    value: Option<Vec<u8>>,
    acknowledged: &mut Acknowledged,
) -> Result<(), StorageError> {
    let result = match &value {
        Some(value) => engine.put(realm, key.as_bytes(), value),
        None => engine.delete(realm, key.as_bytes()),
    };
    match result {
        Ok(()) => {
            acknowledged.insert(key.as_bytes().to_vec(), value);
        }
        Err(_) => {
            acknowledged.remove(key.as_bytes());
        }
    }
    result
}

fn workload(
    dir: &Path,
    fs: &Arc<FaultFs>,
    realm: &RealmId,
    acknowledged: &mut Acknowledged,
) -> Result<(), StorageError> {
    let engine = EmbeddedStorageEngine::open_with_fs(config(dir), Arc::clone(fs) as Arc<dyn Fs>)?;
    for round in 0u8..4 {
        for i in 0u8..6 {
            let value = vec![round * 16 + i; 400];
            write(
                &engine,
                realm,
                &format!("{round}-{i}"),
                Some(value),
                acknowledged,
            )?;
        }
        if round > 0 {
            write(
                &engine,
                realm,
                &format!("{}-0", round - 1),
                None,
                acknowledged,
            )?;
        }
        engine.flush_memtable()?;
        if round == 1 {
            assert!(engine.compact_partial()? > 0, "round {round} must merge");
        }
    }
    assert!(
        engine.compact_ssts(2)? > 0,
        "the full compaction must merge"
    );
    write(
        &engine,
        realm,
        "last",
        Some(b"value".to_vec()),
        acknowledged,
    )
}

fn disk_after(fs: &FaultFs) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    fs.disk_after_power_loss(dir.path())
        .expect("write the disk");
    dir
}

fn changes_of_the_whole_workload(unsynced: Unsynced) -> u64 {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FaultFs::with_power_loss(unsynced));
    fs.config.kill_after_ops(u64::MAX - 1);
    let mut acknowledged = Acknowledged::new();
    workload(dir.path(), &fs, &RealmId::generate(), &mut acknowledged).expect("no fault");
    assert!(acknowledged.len() > 20, "the workload must write");
    u64::MAX - 1 - fs.config.kill_countdown.load(Ordering::SeqCst)
}

#[test]
fn simulation_power_loss_at_every_change_keeps_acknowledged_writes() {
    for unsynced in MODES {
        let changes = changes_of_the_whole_workload(unsynced);
        assert!(changes > 50, "only {changes} changes to the disk");
        for cut in 0..=changes {
            let dir = tempfile::tempdir().expect("tempdir");
            let fs = Arc::new(FaultFs::with_power_loss(unsynced));
            fs.config.kill_after_ops(cut);
            let realm = RealmId::generate();
            let mut acknowledged = Acknowledged::new();
            let finished = workload(dir.path(), &fs, &realm, &mut acknowledged).is_ok();
            assert_eq!(finished, cut == changes, "cut {cut} of {changes}");

            let disk = disk_after(&fs);
            let engine = EmbeddedStorageEngine::open(config(disk.path()))
                .unwrap_or_else(|e| panic!("{unsynced:?}, cut {cut}: no start: {e}"));
            for (key, value) in &acknowledged {
                assert_eq!(
                    engine.get(&realm, key).expect("get"),
                    *value,
                    "{unsynced:?}, cut {cut}: key {}",
                    String::from_utf8_lossy(key)
                );
            }
        }
    }
}

fn store_with_a_flushed_and_an_unflushed_half(dir: &Path, realm: &RealmId) -> Vec<String> {
    let keys: Vec<String> = (0u8..6).map(|i| format!("key-{i}")).collect();
    let engine = EmbeddedStorageEngine::open(config(dir)).expect("open");
    for (i, key) in keys.iter().enumerate() {
        if i == keys.len() / 2 {
            engine.flush_memtable().expect("flush");
        }
        engine.put(realm, key.as_bytes(), b"value").expect("put");
    }
    keys
}

fn assert_no_power_loss_during_a_start_loses_a_row(
    store: &Path,
    realm: &RealmId,
    keys: &[String],
    starts_cut_in_a_row: usize,
) {
    for unsynced in MODES {
        let mut started = false;
        let mut cuts = 0;
        while !started {
            let dir = tempfile::tempdir().expect("tempdir");
            for entry in std::fs::read_dir(store).expect("read dir") {
                let entry = entry.expect("entry");
                std::fs::copy(entry.path(), dir.path().join(entry.file_name())).expect("copy");
            }
            let fs = Arc::new(FaultFs::with_power_loss(unsynced));
            fs.sync_dir(dir.path()).expect("take over the files");
            fs.config.kill_after_ops(cuts);
            started = EmbeddedStorageEngine::open_with_fs(
                config(dir.path()),
                Arc::clone(&fs) as Arc<dyn Fs>,
            )
            .and_then(|engine| engine.put(realm, b"after", b"value"))
            .is_ok();

            let disk = disk_after(&fs);
            if !started && starts_cut_in_a_row > 1 {
                assert_no_power_loss_during_a_start_loses_a_row(
                    disk.path(),
                    realm,
                    keys,
                    starts_cut_in_a_row - 1,
                );
            }
            let engine = EmbeddedStorageEngine::open(config(disk.path()))
                .unwrap_or_else(|e| panic!("{unsynced:?}, cut {cuts}: no start: {e}"));
            for key in keys {
                assert_eq!(
                    engine.get(realm, key.as_bytes()).expect("get"),
                    Some(b"value".to_vec()),
                    "{unsynced:?}, cut {cuts}: {key}"
                );
            }
            if started {
                assert_eq!(
                    engine.get(realm, b"after").expect("get"),
                    Some(b"value".to_vec()),
                    "{unsynced:?}, cut {cuts}: the write after the start"
                );
            }
            cuts += 1;
        }
        assert!(cuts > 3, "the start must change the disk, {cuts} cuts");
    }
}

#[test]
fn simulation_power_loss_while_a_torn_log_is_repaired_keeps_acknowledged_writes() {
    let torn = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let keys = store_with_a_flushed_and_an_unflushed_half(torn.path(), &realm);
    let log = torn.path().join("hearth.wal");
    let mut bytes = std::fs::read(&log).expect("read the log");
    bytes.extend_from_slice(b"half a record");
    std::fs::write(&log, bytes).expect("tear the log");

    assert_no_power_loss_during_a_start_loses_a_row(torn.path(), &realm, &keys, 2);
}

#[test]
fn simulation_power_loss_while_a_start_gives_the_log_a_new_key_keeps_acknowledged_writes() {
    let store = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let keys = store_with_a_flushed_and_an_unflushed_half(store.path(), &realm);

    assert_no_power_loss_during_a_start_loses_a_row(store.path(), &realm, &keys, 2);
}

#[test]
fn simulation_power_loss_in_a_start_after_a_killed_start_keeps_acknowledged_writes() {
    let store = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let keys = store_with_a_flushed_and_an_unflushed_half(store.path(), &realm);
    let start = |dir: &Path, fs: &Arc<FaultFs>, changes| {
        fs.config.reset();
        fs.config.kill_after_ops(changes);
        let _ = EmbeddedStorageEngine::open_with_fs(config(dir), Arc::clone(fs) as Arc<dyn Fs>);
        !fs.config.killed()
    };

    for unsynced in MODES {
        let mut killed_at = 0;
        let mut first_started = false;
        while !first_started {
            let mut lost_at = 0;
            let mut second_started = false;
            while !second_started {
                let dir = tempfile::tempdir().expect("tempdir");
                for entry in std::fs::read_dir(store.path()).expect("read dir") {
                    let entry = entry.expect("entry");
                    std::fs::copy(entry.path(), dir.path().join(entry.file_name())).expect("copy");
                }
                let fs = Arc::new(FaultFs::with_power_loss(unsynced));
                fs.sync_dir(dir.path()).expect("take over the files");
                first_started = start(dir.path(), &fs, killed_at);
                second_started = start(dir.path(), &fs, lost_at);

                let disk = disk_after(&fs);
                let place = format!("{unsynced:?}, killed at {killed_at}, power lost at {lost_at}");
                let engine = EmbeddedStorageEngine::open(config(disk.path()))
                    .unwrap_or_else(|e| panic!("{place}: no start: {e}"));
                for key in &keys {
                    let row = engine.get(&realm, key.as_bytes()).expect("get");
                    assert_eq!(row.as_deref(), Some(b"value".as_slice()), "{place}: {key}");
                }
                lost_at += 1;
            }
            killed_at += 1;
        }
        assert!(
            killed_at > 10,
            "the start must change the disk, {killed_at} cuts"
        );
    }
}

#[test]
fn simulation_power_loss_keeps_the_restore_marker_until_the_restore_completes() {
    for unsynced in MODES {
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = Arc::new(FaultFs::with_power_loss(unsynced));
        let engine =
            EmbeddedStorageEngine::open_with_fs(config(dir.path()), Arc::clone(&fs) as Arc<dyn Fs>)
                .expect("open");

        engine.begin_snapshot_restore("snapshot-1").expect("begin");
        let torn = EmbeddedStorageEngine::open(config(disk_after(&fs).path()));
        assert!(
            matches!(
                &torn,
                Err(StorageError::TornSnapshotRestore { snapshot_id, .. })
                    if snapshot_id == "snapshot-1"
            ),
            "{unsynced:?}: a started restore must stop the next start, got {torn:?}"
        );

        engine.complete_snapshot_restore().expect("complete");
        EmbeddedStorageEngine::open(config(disk_after(&fs).path()))
            .unwrap_or_else(|e| panic!("{unsynced:?}: a completed restore must start: {e}"));
    }
}

#[test]
fn the_simulated_disk_drops_what_was_not_synced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a");
    let fs = FaultFs::with_power_loss(Unsynced::Lost);
    let on_disk = || std::fs::read(disk_after(&fs).path().join("a")).ok();

    let mut file: Box<dyn FsFile> = fs.create(&path).expect("create");
    file.write_all(b"one").expect("write");
    file.sync_all().expect("sync");
    assert_eq!(on_disk(), None, "the directory was not synced");

    fs.sync_dir(dir.path()).expect("sync dir");
    file.write_all(b"two").expect("write");
    assert_eq!(on_disk().as_deref(), Some(b"one".as_slice()));

    file.sync_data().expect("sync");
    assert_eq!(on_disk().as_deref(), Some(b"onetwo".as_slice()));

    fs.remove_file(&path).expect("remove");
    assert!(on_disk().is_some(), "the removal was not synced");
    fs.sync_dir(dir.path()).expect("sync dir");
    assert_eq!(on_disk(), None);
}

#[test]
fn the_simulated_disk_can_keep_deletions_that_were_not_synced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a");
    let fs = FaultFs::with_power_loss(Unsynced::DeletionsKept);
    let on_disk = || std::fs::read(disk_after(&fs).path().join("a")).ok();

    let mut file = fs.create(&path).expect("create");
    file.write_all(b"one").expect("write");
    file.sync_all().expect("sync");
    fs.sync_dir(dir.path()).expect("sync dir");
    file.set_len(1).expect("truncate");
    assert_eq!(on_disk().as_deref(), Some(b"o".as_slice()));

    fs.remove_file(&path).expect("remove");
    assert_eq!(on_disk(), None);
}
