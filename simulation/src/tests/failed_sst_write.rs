use std::path::Path;
use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::{FaultConfig, FaultFs};

fn config(dir: &Path) -> StorageConfig {
    let mut config = StorageConfig::dev(dir.to_path_buf());
    config.compaction.merge_min = 2;
    config
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
        .collect();
    names.sort();
    names
}

fn store_with_three_ssts(dir: &Path) -> (EmbeddedStorageEngine, FaultConfig, RealmId) {
    let fs = FaultFs::new();
    let faults = fs.config.clone();
    let engine = EmbeddedStorageEngine::open_with_fs(config(dir), Arc::new(fs)).expect("open");
    let realm = RealmId::generate();
    for sst in 0..3u8 {
        engine.put(&realm, &[b'k', sst], &[sst; 64]).expect("put");
        engine.flush_memtable().expect("flush");
    }
    (engine, faults, realm)
}

fn assert_rows_readable(engine: &EmbeddedStorageEngine, realm: &RealmId) {
    for sst in 0..3u8 {
        assert_eq!(
            engine.get(realm, &[b'k', sst]).expect("get"),
            Some(vec![sst; 64])
        );
    }
}

#[test]
fn a_failed_memtable_flush_leaves_no_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (engine, faults, realm) = store_with_three_ssts(dir.path());
    engine.put(&realm, b"new", b"row").expect("put");
    let before = file_names(dir.path());

    for attempt in 1..=3 {
        faults.fail_write_after(1);
        engine.flush_memtable().expect_err("the disk is full");
        faults.reset();
        assert_eq!(file_names(dir.path()), before, "after attempt {attempt}");
    }
    engine.flush_memtable().expect("flush with a free disk");
    assert_rows_readable(&engine, &realm);
    assert_eq!(
        engine.get(&realm, b"new").expect("get"),
        Some(b"row".to_vec())
    );
}

#[test]
fn a_failed_compaction_leaves_no_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (engine, faults, realm) = store_with_three_ssts(dir.path());
    let before = file_names(dir.path());

    for arm in [
        |faults: &FaultConfig| faults.fail_write_after(1),
        |faults: &FaultConfig| faults.arm_sync_failure(),
    ] {
        arm(&faults);
        engine.compact_ssts(2).expect_err("full compaction");
        faults.reset();
        assert_eq!(file_names(dir.path()), before, "after a full compaction");

        arm(&faults);
        engine.compact_partial().expect_err("partial compaction");
        faults.reset();
        assert_eq!(file_names(dir.path()), before, "after a partial compaction");
    }
    assert_rows_readable(&engine, &realm);
    assert_eq!(engine.compact_ssts(2).expect("compact"), 3);
    assert_rows_readable(&engine, &realm);
}

#[test]
fn start_up_frees_leftover_files_before_the_wal_needs_space() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (engine, _, realm) = store_with_three_ssts(dir.path());
    drop(engine);
    let leftovers = ["000009.sst.tmp", "000010.sst.staging"];
    for name in leftovers {
        std::fs::write(dir.path().join(name), "partial output").expect("write");
    }
    let wal = dir.path().join("hearth.wal");
    let mut torn = std::fs::read(&wal).expect("read WAL");
    torn.extend_from_slice(&[0x55; 40]);
    std::fs::write(&wal, torn).expect("tear the WAL tail");

    let fs = FaultFs::new();
    fs.config.fail_write_after(0);
    EmbeddedStorageEngine::open_with_fs(config(dir.path()), Arc::new(fs))
        .err()
        .expect("the WAL cannot be rewritten on a full disk");
    let names = file_names(dir.path());
    assert!(
        leftovers.iter().all(|l| !names.iter().any(|n| n == l)),
        "the leftovers still use the disk: {names:?}"
    );

    let engine = EmbeddedStorageEngine::open(config(dir.path())).expect("open");
    assert_rows_readable(&engine, &realm);
}
