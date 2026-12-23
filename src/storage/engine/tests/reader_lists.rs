use super::*;

#[derive(Clone, Copy)]
enum Compaction {
    Full,
    Partial,
}

impl Compaction {
    fn run(self, engine: &EmbeddedStorageEngine) -> usize {
        match self {
            Self::Full => engine.compact_ssts(2).expect("compact_ssts"),
            Self::Partial => engine.compact_partial().expect("compact_partial"),
        }
    }
}

fn engine_with_ssts(ssts: usize) -> (tempfile::TempDir, EmbeddedStorageEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 1 << 20;
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 2,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    for i in 0..ssts {
        engine
            .put(&realm, format!("key-{i}").as_bytes(), b"value")
            .expect("put");
        engine.flush_memtable().expect("flush");
    }
    assert_eq!(count_sst_files(dir.path()), ssts, "one SST per flush");
    (dir, engine)
}

#[cfg(target_os = "linux")]
fn unlinked_sst_maps(dir: &std::path::Path) -> usize {
    let dir = dir.canonicalize().expect("canonical data dir");
    let dir = dir.to_string_lossy();
    std::fs::read_to_string("/proc/self/maps")
        .expect("read /proc/self/maps")
        .lines()
        .filter(|line| {
            line.contains(dir.as_ref()) && line.contains(".sst") && line.ends_with("(deleted)")
        })
        .count()
}

fn assert_compaction_releases_the_list_it_replaced(kind: Compaction) {
    use std::sync::mpsc;

    let (dir, engine) = engine_with_ssts(3);
    let engine = Arc::new(engine);

    let (pinned_tx, pinned_rx) = mpsc::channel();
    let (unpin_tx, unpin_rx) = mpsc::channel::<()>();
    let (unpinned_tx, unpinned_rx) = mpsc::channel();
    let (exit_tx, exit_rx) = mpsc::channel::<()>();
    let reader = std::thread::spawn({
        let engine = Arc::clone(&engine);
        move || {
            let pinned = engine.sst_readers.load();
            pinned_tx
                .send(pinned.len())
                .expect("compactor is listening");
            unpin_rx.recv().expect("compactor releases the reader");
            drop(pinned);
            unpinned_tx.send(()).expect("compactor is listening");
            exit_rx.recv().expect("compactor lets the reader exit");
        }
    });
    assert_eq!(pinned_rx.recv().expect("reader pinned"), 3);

    let data_dir = dir.path().to_path_buf();
    AFTER_COMPACTION_PUBLISH.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move || {
            #[cfg(target_os = "linux")]
            assert!(
                unlinked_sst_maps(&data_dir) > 0,
                "precondition: the replaced list maps the unlinked inputs"
            );
            #[cfg(not(target_os = "linux"))]
            let _ = &data_dir;
            unpin_tx.send(()).expect("reader is waiting");
            unpinned_rx.recv().expect("reader unpinned");
        }));
    });
    let merged = kind.run(&engine);
    AFTER_COMPACTION_PUBLISH.with_borrow_mut(Option::take);

    assert_eq!(merged, 3, "the compaction merged every SST");
    assert_eq!(
        engine.sst_readers.retired_len(),
        0,
        "the reader-list cell still holds the list the compaction replaced"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        unlinked_sst_maps(dir.path()),
        0,
        "the compaction returned still mapping the SSTs it unlinked"
    );

    exit_tx.send(()).expect("reader is waiting to exit");
    reader.join().expect("reader thread");
}

#[test]
fn the_sst_reader_bytes_gauge_follows_the_live_reader_list() {
    let (_dir, engine) = engine_with_ssts(3);
    let live = |engine: &EmbeddedStorageEngine| {
        crate::metrics::gauge_value(
            engine
                .sst_readers
                .load()
                .iter()
                .map(|r| r.resident_bytes())
                .sum::<usize>(),
        )
    };
    let gauge = || crate::metrics::metrics().storage_sst_reader_bytes.get();

    let flushed = live(&engine);
    assert!(
        flushed > 0,
        "each SST holds a Bloom filter and a block index"
    );
    assert_eq!(gauge(), flushed, "after the flushes");

    assert_eq!(engine.compact_ssts(2).expect("compact"), 3);
    let compacted = live(&engine);
    assert_ne!(compacted, flushed, "one merged SST replaced three");
    assert_eq!(
        gauge(),
        compacted,
        "after the compaction: gauge {}, readers {compacted}",
        gauge()
    );
}

#[test]
fn compact_ssts_releases_the_reader_list_it_replaced_even_if_a_reader_held_it() {
    assert_compaction_releases_the_list_it_replaced(Compaction::Full);
}

#[test]
fn compact_partial_releases_the_reader_list_it_replaced_even_if_a_reader_held_it() {
    assert_compaction_releases_the_list_it_replaced(Compaction::Partial);
}

fn assert_a_compaction_wake_releases_a_list_left_retired(kind: Compaction) {
    let (dir, engine) = engine_with_ssts(3);

    let pinned = engine.sst_readers.load();
    assert_eq!(
        kind.run(&engine),
        3,
        "the first compaction merged every SST"
    );
    drop(pinned);
    assert_eq!(
        engine.sst_readers.retired_len(),
        1,
        "precondition: the pinned reader kept the replaced list retired"
    );
    #[cfg(target_os = "linux")]
    assert!(
        unlinked_sst_maps(dir.path()) > 0,
        "precondition: the retired list maps the unlinked inputs"
    );

    assert_eq!(kind.run(&engine), 0, "one SST left: nothing to merge");
    assert_eq!(
        engine.sst_readers.retired_len(),
        0,
        "a compaction wake left a replaced reader list retired"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        unlinked_sst_maps(dir.path()),
        0,
        "a compaction wake left unlinked SSTs mapped"
    );
    #[cfg(not(target_os = "linux"))]
    let _ = &dir;
}

#[test]
fn a_compact_ssts_wake_releases_a_reader_list_left_retired() {
    assert_a_compaction_wake_releases_a_list_left_retired(Compaction::Full);
}

#[test]
fn a_compact_partial_wake_releases_a_reader_list_left_retired() {
    assert_a_compaction_wake_releases_a_list_left_retired(Compaction::Partial);
}

fn open_readers(engine: &EmbeddedStorageEngine) -> Vec<(u64, Option<u64>)> {
    engine
        .sst_readers
        .load_full()
        .iter()
        .map(|r| (r.sst_number(), r.reader_id()))
        .collect()
}

#[test]
fn a_flush_keeps_the_readers_of_files_already_open() {
    let (_dir, engine) = engine_with_ssts(2);
    let before = open_readers(&engine);

    engine
        .put(&RealmId::generate(), b"next", b"value")
        .expect("put");
    engine.flush_memtable().expect("flush");

    let after = open_readers(&engine);
    assert_eq!(after.len(), 3, "the flush added one SST");
    assert_eq!(
        after[1..],
        before[..],
        "a flush opened a file again that it already had open"
    );
}

#[test]
fn a_rotation_flush_keeps_the_readers_of_files_already_open() {
    let (_dir, engine) = engine_with_ssts(2);
    let before = open_readers(&engine);

    engine
        .put(&RealmId::generate(), b"next", b"value")
        .expect("put");
    engine.wal.run_pre_rotate_fn().expect("rotation flush");

    let after = open_readers(&engine);
    assert_eq!(after.len(), 3, "the rotation flush added one SST");
    assert_eq!(
        after[1..],
        before[..],
        "a rotation flush opened a file again that it already had open"
    );
}

#[test]
fn a_partial_compaction_opens_its_output_and_keeps_the_readers_outside_its_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 1 << 20;
    config.compaction = CompactionConfig {
        enabled: false,
        interval_secs: 0,
        min_sst_count: 2,
        max_sst_count: 0,
        merge_min: 2,
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    for i in 0..16 {
        engine
            .put(&realm, format!("big-{i:02}").as_bytes(), b"value")
            .expect("put");
    }
    engine.flush_memtable().expect("flush");
    for key in [b"small-1", b"small-2"] {
        engine.put(&realm, key, b"value").expect("put");
        engine.flush_memtable().expect("flush");
    }
    let before = open_readers(&engine);

    assert_eq!(
        engine.compact_partial().expect("compact_partial"),
        2,
        "the two small SSTs form the run"
    );

    let after = open_readers(&engine);
    assert_eq!(after.len(), 2, "the run became one SST");
    assert_eq!(
        after[1], before[2],
        "a partial compaction opened a file again that is outside its run"
    );
    assert!(
        before.iter().all(|(number, _)| *number != after[0].0),
        "a compaction output must not take the number of another file"
    );
    assert!(
        before.iter().all(|(_, id)| *id != after[0].1),
        "the compaction kept the reader of a file that it replaced"
    );
    let readers = engine.sst_readers.load_full();
    for key in [b"small-1", b"small-2"] {
        assert!(
            readers[0].get(&realm, key).expect("get").is_some(),
            "the reader at the output's number must read the output"
        );
    }
}
