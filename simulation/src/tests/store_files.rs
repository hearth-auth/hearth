use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::fs::Fs;
use hearth::storage::wal::SyncMode;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::{FaultConfig, FaultFs, Unsynced};

fn config(dir: &Path) -> StorageConfig {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.wal_config.sync_mode = SyncMode::EveryWrite;
    config.compaction.merge_min = 2;
    config
}

fn open(dir: &Path) -> EmbeddedStorageEngine {
    EmbeddedStorageEngine::open(config(dir)).expect("open")
}

fn open_with_faults(dir: &Path) -> (EmbeddedStorageEngine, FaultConfig) {
    let fs = FaultFs::new();
    let faults = fs.config.clone();
    let engine = EmbeddedStorageEngine::open_with_fs(config(dir), Arc::new(fs)).expect("open");
    (engine, faults)
}

fn refusal(dir: &Path) -> String {
    match EmbeddedStorageEngine::open(config(dir)) {
        Ok(_) => panic!("the store must refuse to start"),
        Err(e) => e.to_string(),
    }
}

fn ssts(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "sst"))
        .collect();
    paths.sort();
    paths
}

fn flushed_put(engine: &EmbeddedStorageEngine, realm: &RealmId, key: &[u8], value: &[u8]) {
    engine.put(realm, key, value).expect("put");
    engine.flush_memtable().expect("flush");
}

fn store_with_a_deleted_user(dir: &Path) -> RealmId {
    let realm = RealmId::generate();
    let engine = open(dir);
    flushed_put(&engine, &realm, b"user", b"active");
    engine.delete(&realm, b"user").expect("delete");
    flushed_put(&engine, &realm, b"other", b"row");
    realm
}

fn copy_of(dir: &Path) -> tempfile::TempDir {
    let copy = tempfile::tempdir().expect("tempdir");
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        std::fs::copy(entry.path(), copy.path().join(entry.file_name())).expect("copy");
    }
    copy
}

fn log_header(dir: &Path) -> Vec<u8> {
    const VERSION_AND_WRAPPED_KEY: usize = 82;
    let mut log = std::fs::read(dir.join("hearth.wal")).expect("read the log");
    log.truncate(VERSION_AND_WRAPPED_KEY);
    log
}

#[test]
fn every_start_gives_the_log_a_key_of_its_own() {
    for flushed in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let engine = open(dir.path());
        engine.put(&realm, b"user", b"active").expect("put");
        if flushed {
            engine.flush_memtable().expect("flush");
        }
        drop(engine);
        let stopped = log_header(dir.path());
        let copy = copy_of(dir.path());

        let first = open(dir.path());
        let second = open(copy.path());
        for (engine, row) in [(&first, b"one"), (&second, b"two")] {
            engine.put(&realm, b"later", row).expect("put");
        }

        let headers = [stopped, log_header(dir.path()), log_header(copy.path())];
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            assert_ne!(headers[a], headers[b], "flushed {flushed}: {a} and {b}");
        }
        drop((first, second));
        for (dir, later) in [(dir.path(), b"one"), (copy.path(), b"two")] {
            let engine = open(dir);
            let get = |key: &[u8]| engine.get(&realm, key).expect("get");
            assert_eq!(get(b"user").as_deref(), Some(b"active".as_slice()));
            assert_eq!(get(b"later").as_deref(), Some(later.as_slice()));
        }
    }
}

#[test]
fn a_start_takes_the_records_out_of_the_log_that_are_in_an_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let log = dir.path().join("hearth.wal");
    let size = || std::fs::metadata(&log).expect("log").len();
    let engine = open(dir.path());
    engine.put(&realm, b"flushed", &[7; 4096]).expect("put");
    engine.flush_memtable().expect("flush");
    engine.put(&realm, b"in the log", b"row").expect("put");
    drop(engine);
    assert!(size() > 4096, "setup: the flushed record is in the log");

    let engine = open(dir.path());

    assert!(size() < 1024, "the log still holds {} bytes", size());
    let get = |key: &[u8]| engine.get(&realm, key).expect("get");
    assert_eq!(get(b"flushed"), Some(vec![7; 4096]));
    assert_eq!(get(b"in the log").as_deref(), Some(b"row".as_slice()));
}

#[test]
fn a_store_starts_when_the_log_cannot_be_written_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    open(dir.path())
        .put(&realm, b"user", b"active")
        .expect("put");
    let before = std::fs::read(dir.path().join("hearth.wal")).expect("read the log");
    for writes_that_work in 0..2 {
        let fs = FaultFs::new();
        let faults = fs.config.clone();
        faults.fail_write_after(writes_that_work);
        let engine = EmbeddedStorageEngine::open_with_fs(config(dir.path()), Arc::new(fs))
            .unwrap_or_else(|e| panic!("{writes_that_work} writes, then a full disk: {e}"));
        let user = engine.get(&realm, b"user").expect("get");
        assert_eq!(user.as_deref(), Some(b"active".as_slice()));
        let log = std::fs::read(dir.path().join("hearth.wal")).expect("read the log");
        assert_eq!(log, before, "{writes_that_work} writes: the log is kept");
    }
    open(dir.path()).put(&realm, b"later", b"row").expect("put");
}

#[test]
fn a_missing_sst_stops_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    store_with_a_deleted_user(dir.path());
    let newest = ssts(dir.path()).pop().expect("an SST");
    let name = newest.file_name().and_then(|n| n.to_str()).expect("name");
    std::fs::remove_file(&newest).expect("remove");

    let text = refusal(dir.path());
    assert!(text.contains(name), "the error must name the file: {text}");
    assert_eq!(refusal(dir.path()), text, "a second start is refused too");
}

#[test]
fn an_sst_from_another_copy_of_the_store_stops_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = store_with_a_deleted_user(dir.path());
    let copy = copy_of(dir.path());
    flushed_put(&open(copy.path()), &realm, b"user", b"active");
    flushed_put(&open(dir.path()), &realm, b"later", b"row");

    let name = "000003.sst";
    std::fs::copy(copy.path().join(name), dir.path().join(name)).expect("replace");
    let text = refusal(dir.path());
    assert!(text.contains(name), "the error must name the file: {text}");
}

#[test]
fn a_merged_away_sst_that_comes_back_is_not_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = store_with_a_deleted_user(dir.path());
    let first = ssts(dir.path()).remove(0);
    let old_copy = std::fs::read(&first).expect("read");
    {
        let mut config = config(dir.path());
        config.wal_config.max_size = 2 * 1024;
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        for i in 0..4u8 {
            engine.put(&realm, &[i], &[i; 1024]).expect("put");
        }
        assert!(engine.compact_ssts(2).expect("compact") > 2);
    }
    assert!(!first.exists());
    std::fs::write(&first, old_copy).expect("put the old file back");

    let engine = open(dir.path());
    assert_eq!(engine.get(&realm, b"user").expect("get"), None);
    assert_eq!(
        engine.get(&realm, b"other").expect("get"),
        Some(b"row".to_vec())
    );
    flushed_put(&engine, &realm, b"later", b"row");
    assert_eq!(engine.get(&realm, b"user").expect("get"), None);
}

#[test]
fn a_missing_or_emptied_wal_stops_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    open(dir.path()).put(&realm, b"k", b"v").expect("put");
    let wal = dir.path().join("hearth.wal");
    let intact = std::fs::read(&wal).expect("read");

    std::fs::write(&wal, b"").expect("empty the WAL");
    assert!(refusal(dir.path()).contains("hearth.wal"));
    std::fs::write(&wal, &intact[..40]).expect("cut the WAL header");
    assert!(refusal(dir.path()).contains("hearth.wal"));
    std::fs::remove_file(&wal).expect("remove");
    for _ in 0..2 {
        assert!(refusal(dir.path()).contains("hearth.wal"));
    }
    assert!(!wal.exists(), "a refused start must not make a new WAL");

    std::fs::write(&wal, intact).expect("put the WAL back");
    assert_eq!(
        open(dir.path()).get(&realm, b"k").expect("get"),
        Some(b"v".to_vec())
    );
}

#[test]
fn an_older_wal_segment_stops_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let wal = dir.path().join("hearth.wal");
    let mut config = config(dir.path());
    config.wal_config.max_size = 4 * 1024;
    {
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        engine.put(&realm, b"role", b"admin").expect("put");
        let old_segment = std::fs::read(&wal).expect("read");
        engine.delete(&realm, b"role").expect("delete");
        for i in 0..8u8 {
            engine.put(&realm, &[i], &[i; 1024]).expect("put");
        }
        drop(engine);
        std::fs::write(&wal, old_segment).expect("put the old segment back");
    }
    assert!(refusal(dir.path()).contains("hearth.wal"));
}

#[test]
fn a_failed_unlink_in_a_partial_compaction_loses_no_later_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let (engine, faults) = open_with_faults(dir.path());
    for i in 0..3u8 {
        flushed_put(&engine, &realm, &[b'k', i], &[i; 64]);
    }
    faults.arm_remove_file_failure();
    let merged = engine.compact_partial();
    faults.reset();
    assert_eq!(merged.expect("the merge is complete"), 3);

    flushed_put(&engine, &realm, b"later", b"row");
    let check = |engine: &EmbeddedStorageEngine| {
        for i in 0..3u8 {
            assert_eq!(
                engine.get(&realm, &[b'k', i]).expect("get"),
                Some(vec![i; 64])
            );
        }
        assert_eq!(
            engine.get(&realm, b"later").expect("get"),
            Some(b"row".to_vec())
        );
    };
    check(&engine);
    drop(engine);
    check(&open(dir.path()));
    assert_eq!(
        ssts(dir.path()).len(),
        2,
        "the next start removes the merged-away file"
    );
}

#[test]
fn a_restart_does_not_put_flushed_records_back_in_memory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    {
        let engine = open(dir.path());
        flushed_put(&engine, &realm, b"k", b"flushed");
    }
    let before = ssts(dir.path()).len();
    let engine = open(dir.path());
    engine.flush_memtable().expect("flush");
    assert_eq!(
        ssts(dir.path()).len(),
        before,
        "the restart replayed a record that an SST already holds"
    );
    engine.put(&realm, b"k", b"newer").expect("put");
    drop(engine);
    assert_eq!(
        open(dir.path()).get(&realm, b"k").expect("get"),
        Some(b"newer".to_vec())
    );
}

#[test]
fn a_flush_ahead_of_the_wal_hides_no_later_record() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    {
        let engine = open(dir.path());
        engine.put(&realm, b"durable", b"1").expect("put");
        for i in 0..4u8 {
            let _never_awaited = engine
                .enqueue_batch(&realm, &[(vec![b'q', i], vec![i])])
                .expect("enqueue");
        }
        engine.flush_memtable().expect("flush");
    }
    for i in 0..4u8 {
        let engine = open(dir.path());
        engine.put(&realm, &[b'a', i], &[i]).expect("put");
        drop(engine);
        let engine = open(dir.path());
        for i in 0..=i {
            assert_eq!(
                engine.get(&realm, &[b'a', i]).expect("get"),
                Some(vec![i]),
                "an acknowledged write is gone after a restart"
            );
        }
    }
}

type Rows = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

struct Workload {
    acknowledged: Rows,
    in_doubt: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

fn run_until_the_kill(
    dir: &Path,
    realm: &RealmId,
    sync_mode: SyncMode,
    kill_after: u64,
) -> (Workload, bool) {
    let fs = FaultFs::new();
    let faults = fs.config.clone();
    faults.kill_after_ops(kill_after);
    let mut done = Workload {
        acknowledged: Rows::new(),
        in_doubt: None,
    };
    let mut config = config(dir);
    config.wal_config.max_size = 2 * 1024;
    config.wal_config.sync_mode = sync_mode;
    let Ok(engine) = EmbeddedStorageEngine::open_with_fs(config, Arc::new(fs)) else {
        assert!(faults.killed(), "only the kill stops the first start");
        return (done, true);
    };
    for step in 0..36u8 {
        let key = vec![b'k', step % 7];
        let value = (step % 5 != 4).then(|| vec![step; 90]);
        let written = match &value {
            Some(value) => engine.put(realm, &key, value),
            None => engine.delete(realm, &key),
        };
        if written.is_err() {
            done.in_doubt = Some((key, value));
            break;
        }
        done.acknowledged.insert(key, value);
        let upkeep = match step % 12 {
            3 | 7 => engine.flush_memtable().map(|()| 0),
            9 => engine.compact_partial(),
            11 => engine.compact_ssts(2),
            _ => Ok(0),
        };
        if upkeep.is_err() {
            break;
        }
    }
    (done, faults.killed())
}

fn assert_rows(engine: &EmbeddedStorageEngine, realm: &RealmId, done: &Workload, at: u64) {
    for (key, acknowledged) in &done.acknowledged {
        let found = engine.get(realm, key).expect("get");
        let in_doubt = done.in_doubt.as_ref().filter(|(k, _)| k == key);
        assert!(
            found == *acknowledged || in_doubt.is_some_and(|(_, value)| found == *value),
            "kill at change {at}: {key:?} reads {found:?}, acknowledged {acknowledged:?}"
        );
    }
}

fn copy_of_the_format_6_store() -> tempfile::TempDir {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures/store-format-6-many-files");
    let dir = tempfile::tempdir().expect("tempdir");
    for entry in std::fs::read_dir(source).expect("read fixture") {
        let entry = entry.expect("entry");
        std::fs::copy(entry.path(), dir.path().join(entry.file_name())).expect("copy");
    }
    dir
}

fn rows_of_the_format_6_store(engine: &EmbeddedStorageEngine) -> Vec<(Vec<u8>, Vec<u8>)> {
    engine
        .scan(&RealmId::new(uuid::Uuid::from_u128(7)), b"k", b"l")
        .expect("scan")
        .into_iter()
        .map(|row| (row.key, row.value))
        .collect()
}

#[test]
fn a_kill_at_any_change_during_the_upgrade_leaves_a_store_that_starts() {
    let intact = copy_of_the_format_6_store();
    let expected = rows_of_the_format_6_store(&open(intact.path()));
    assert!(!expected.is_empty());

    let mut states = std::collections::BTreeSet::new();
    for at in 0.. {
        let dir = copy_of_the_format_6_store();
        let fs = FaultFs::new();
        let faults = fs.config.clone();
        faults.kill_after_ops(at);
        drop(EmbeddedStorageEngine::open_with_fs(
            config(dir.path()),
            Arc::new(fs),
        ));
        if !faults.killed() {
            break;
        }
        states.insert((
            dir.path().join("MANIFEST").exists(),
            std::fs::read_to_string(dir.path().join("FORMAT")).expect("read FORMAT"),
        ));
        for start in 1..=2 {
            assert_eq!(
                rows_of_the_format_6_store(&open(dir.path())),
                expected,
                "kill at change {at}, start {start}"
            );
        }
    }
    let format = |n| format!("hearth-store-format {n}\n");
    assert_eq!(
        states.into_iter().collect::<Vec<_>>(),
        [(false, format(6)), (false, format(7)), (true, format(7))],
        "a killed upgrade must not leave FORMAT 6 next to a MANIFEST"
    );
}

#[test]
fn a_power_loss_at_any_change_during_the_upgrade_leaves_a_store_that_starts() {
    let intact = copy_of_the_format_6_store();
    let expected = rows_of_the_format_6_store(&open(intact.path()));

    for unsynced in [Unsynced::Lost, Unsynced::DeletionsKept] {
        for cut in 0.. {
            let dir = copy_of_the_format_6_store();
            let fs = Arc::new(FaultFs::with_power_loss(unsynced));
            fs.sync_dir(dir.path()).expect("take over the files");
            fs.config.kill_after_ops(cut);
            drop(EmbeddedStorageEngine::open_with_fs(
                config(dir.path()),
                Arc::clone(&fs) as Arc<dyn Fs>,
            ));
            let disk = tempfile::tempdir().expect("tempdir");
            fs.disk_after_power_loss(disk.path())
                .expect("write the disk");
            assert_eq!(
                rows_of_the_format_6_store(&open(disk.path())),
                expected,
                "{unsynced:?}, power loss at change {cut}"
            );
            if !fs.config.killed() {
                assert!(cut > 6, "the upgrade changes the disk, {cut} changes");
                break;
            }
        }
    }
}

#[test]
fn an_upgraded_store_with_an_old_format_file_is_refused() {
    let dir = copy_of_the_format_6_store();
    drop(open(dir.path()));
    let manifest = std::fs::read(dir.path().join("MANIFEST")).expect("read MANIFEST");
    let old = "hearth-store-format 6\n";
    std::fs::write(dir.path().join("FORMAT"), old).expect("write FORMAT");

    let text = refusal(dir.path());

    assert!(
        text.contains("FORMAT says store format 6") && text.contains("disaster-recovery.md"),
        "{text}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("FORMAT")).expect("read FORMAT"),
        old
    );
    assert_eq!(
        std::fs::read(dir.path().join("MANIFEST")).expect("read MANIFEST"),
        manifest
    );
}

#[test]
fn a_disk_error_at_the_start_names_the_data_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(open(dir.path()));
    let fs = FaultFs::new();
    fs.config.arm_read_failure();
    let Err(e) = EmbeddedStorageEngine::open_with_fs(config(dir.path()), Arc::new(fs)) else {
        panic!("the start must fail");
    };
    let text = e.to_string();
    assert!(
        text.contains(&dir.path().display().to_string()),
        "the error must name the directory: {text}"
    );
}

#[test]
fn the_upgrade_stops_at_an_sst_that_it_cannot_read() {
    let dir = copy_of_the_format_6_store();
    let damaged = &ssts(dir.path())[0];
    std::fs::write(damaged, b"HSST").expect("cut the file");
    refusal(dir.path());
    let format = std::fs::read_to_string(dir.path().join("FORMAT")).expect("read FORMAT");
    assert_eq!(
        format, "hearth-store-format 6\n",
        "the upgrade must not be recorded"
    );
}

#[test]
fn a_kill_at_any_change_to_the_disk_keeps_every_acknowledged_write() {
    kill_at_every_change(&SyncMode::EveryWrite);
}

#[test]
fn a_kill_at_any_change_to_the_disk_keeps_every_write_of_a_dev_store() {
    kill_at_every_change(&SyncMode::None);
}

fn kill_at_every_change(sync_mode: &SyncMode) {
    let realm = RealmId::generate();
    let mut at = 0;
    loop {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut done, killed) = run_until_the_kill(dir.path(), &realm, sync_mode.clone(), at);
        if !killed {
            break;
        }
        for second_kill in 0..6 {
            let fs = FaultFs::new();
            fs.config.kill_after_ops(second_kill);
            drop(EmbeddedStorageEngine::open_with_fs(
                config(dir.path()),
                Arc::new(fs),
            ));
        }
        {
            let engine = open(dir.path());
            assert_rows(&engine, &realm, &done, at);
            if let Some((key, _)) = done.in_doubt.take() {
                let found = engine.get(&realm, &key).expect("get");
                done.acknowledged.insert(key, found);
            }
            for i in 0..3u8 {
                let key = vec![b'k', i];
                engine.put(&realm, &key, &[i]).expect("put after the kill");
                done.acknowledged.insert(key, Some(vec![i]));
            }
        }
        assert_rows(&open(dir.path()), &realm, &done, at);
        at += 1;
    }
    assert!(at > 150, "the workload made only {at} changes to the disk");
}
