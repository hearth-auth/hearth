use super::*;

fn read_all_four_ways(
    storage: &dyn StorageEngine,
    realm: &RealmId,
    start: &[u8],
    end: &[u8],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let scanned: Vec<(Vec<u8>, Vec<u8>)> = storage
        .scan(realm, start, end)
        .expect("scan")
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect();
    let keys = storage.scan_keys(realm, start, end).expect("scan_keys");
    let mut visited_keys = Vec::new();
    storage
        .visit_keys(realm, start, end, &mut |k| {
            visited_keys.push(k.to_vec());
            std::ops::ControlFlow::Continue(())
        })
        .expect("visit_keys");
    let mut visited = Vec::new();
    storage
        .visit_entries(realm, start, end, &mut |k, v| {
            visited.push((k.to_vec(), v.to_vec()));
            std::ops::ControlFlow::Continue(())
        })
        .expect("visit_entries");
    let scanned_keys: Vec<Vec<u8>> = scanned.iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(keys, scanned_keys, "scan_keys agrees with scan");
    assert_eq!(visited_keys, scanned_keys, "visit_keys agrees with scan");
    assert_eq!(visited, scanned, "visit_entries agrees with scan");
    scanned
}

fn sst_file_names(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn a_snapshot_holds_its_moment_and_no_later_write() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"k/flushed", b"sst").expect("put");
    engine.put(&realm, b"k/gone", b"sst").expect("put");
    engine.flush_memtable().expect("flush");
    engine.put(&realm, b"k/fresh", b"memtable").expect("put");
    engine.delete(&realm, b"k/gone").expect("delete");

    let snapshot = engine
        .read_snapshot()
        .expect("snapshot")
        .expect("the embedded engine makes snapshots");

    engine
        .put(&realm, b"k/flushed", b"later")
        .expect("later put");
    engine.put(&realm, b"k/new", b"later").expect("later put");
    engine.delete(&realm, b"k/fresh").expect("later delete");
    engine.put(&realm, b"k/gone", b"back").expect("later put");

    let expected = vec![
        (b"k/flushed".to_vec(), b"sst".to_vec()),
        (b"k/fresh".to_vec(), b"memtable".to_vec()),
    ];
    assert_eq!(
        read_all_four_ways(&*snapshot, &realm, b"k/", b"k0"),
        expected
    );
    assert_eq!(
        snapshot.get(&realm, b"k/flushed").expect("get"),
        Some(b"sst".to_vec())
    );
    assert_eq!(snapshot.get(&realm, b"k/gone").expect("get"), None);
    assert_eq!(snapshot.get(&realm, b"k/new").expect("get"), None);
    assert_eq!(snapshot.list_realms().expect("realms"), vec![realm.clone()]);

    assert_eq!(
        engine.get(&realm, b"k/flushed").expect("get"),
        Some(b"later".to_vec())
    );
    assert_eq!(engine.get(&realm, b"k/fresh").expect("get"), None);
}

#[test]
fn a_snapshot_refuses_every_write() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"k", b"v").expect("put");
    let snapshot = engine.read_snapshot().expect("snapshot").expect("some");

    assert!(matches!(
        snapshot.put(&realm, b"k", b"w"),
        Err(StorageError::ReadOnlySnapshot)
    ));
    assert!(matches!(
        snapshot.delete(&realm, b"k"),
        Err(StorageError::ReadOnlySnapshot)
    ));
    assert!(matches!(
        snapshot.write_batch(&realm, &[(b"k".to_vec(), b"w".to_vec())], &[]),
        Err(StorageError::ReadOnlySnapshot)
    ));
    assert!(matches!(
        snapshot.begin_snapshot_restore("s1"),
        Err(StorageError::ReadOnlySnapshot)
    ));
    assert!(matches!(
        snapshot.complete_snapshot_restore(),
        Err(StorageError::ReadOnlySnapshot)
    ));
    let again = snapshot.read_snapshot().expect("snapshot").expect("some");
    assert_eq!(again.get(&realm, b"k").expect("get"), Some(b"v".to_vec()));
    assert!(!snapshot.accepts_writes());
    assert_eq!(
        snapshot.get(&realm, b"k").expect("get"),
        Some(b"v".to_vec())
    );
}

#[test]
fn a_snapshot_reads_its_data_after_compaction_removes_its_files() {
    let (dir, engine) = setup_engine();
    let realm = RealmId::generate();
    for round in 0..3u8 {
        for i in 0..20u8 {
            engine.put(&realm, &[b'k', i], &[round, i]).expect("put");
        }
        engine.flush_memtable().expect("flush");
    }
    let snapshot = engine.read_snapshot().expect("snapshot").expect("some");
    let before = read_all_four_ways(&*snapshot, &realm, b"k", b"l");
    assert_eq!(before.len(), 20);
    let files_at_snapshot = sst_file_names(dir.path());

    for i in 0..20u8 {
        engine.put(&realm, &[b'k', i], b"rewritten").expect("put");
    }
    engine.flush_memtable().expect("flush");
    let compacted = engine.compact_ssts(2).expect("compact");
    assert!(compacted >= 2, "compaction merged the SSTs ({compacted})");
    let files_now = sst_file_names(dir.path());
    assert!(
        files_at_snapshot.iter().any(|f| !files_now.contains(f)),
        "precondition: compaction removed a file of the snapshot \
         ({files_at_snapshot:?} -> {files_now:?})"
    );

    assert_eq!(read_all_four_ways(&*snapshot, &realm, b"k", b"l"), before);
    assert_eq!(
        snapshot.get(&realm, &[b'k', 7]).expect("get"),
        Some(vec![2, 7])
    );
    assert_eq!(
        engine.get(&realm, &[b'k', 7]).expect("get"),
        Some(b"rewritten".to_vec())
    );
}

#[test]
fn a_snapshot_never_holds_half_a_write_batch() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_dir, engine) = setup_engine();
    let engine = Arc::new(engine);
    let realm = RealmId::generate();
    engine.put(&realm, b"t/a", b"0").expect("seed");
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (engine, realm, stop) = (Arc::clone(&engine), realm.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut n: u64 = 0;
            while !stop.load(Ordering::SeqCst) {
                n += 1;
                let (to, from): (&[u8], &[u8]) = if n % 2 == 1 {
                    (b"t/b", b"t/a")
                } else {
                    (b"t/a", b"t/b")
                };
                engine
                    .write_batch(
                        &realm,
                        &[(to.to_vec(), n.to_le_bytes().to_vec())],
                        &[from.to_vec()],
                    )
                    .expect("batch");
            }
            n
        })
    };
    for _ in 0..200 {
        let snapshot = engine.read_snapshot().expect("snapshot").expect("some");
        let held = read_all_four_ways(&*snapshot, &realm, b"t/", b"t0");
        assert_eq!(
            held.len(),
            1,
            "a snapshot holds exactly one token key: {held:?}"
        );
    }
    stop.store(true, Ordering::SeqCst);
    let batches = writer.join().expect("writer");
    assert!(batches > 0, "the writer ran");
}

#[test]
fn an_empty_range_is_empty_and_a_reversed_one_is_refused() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"k", b"v").expect("put");
    let snapshot = engine.read_snapshot().expect("snapshot").expect("some");
    for store in [&engine as &dyn StorageEngine, &*snapshot] {
        assert_eq!(read_all_four_ways(store, &realm, b"k", b"k"), []);
        let reversed = store.visit_keys(&realm, b"l", b"k", &mut |_| unreachable!("no key"));
        assert!(matches!(reversed, Err(StorageError::InvalidRange)));
    }
}
