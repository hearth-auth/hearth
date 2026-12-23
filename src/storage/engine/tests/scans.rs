use super::*;

#[test]
fn engine_scan_returns_range() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();

    engine.put(&realm, b"apple", b"v-apple").expect("put");
    engine.put(&realm, b"banana", b"v-banana").expect("put");
    engine.put(&realm, b"cherry", b"v-cherry").expect("put");
    engine.put(&realm, b"date", b"v-date").expect("put");

    let results = engine.scan(&realm, b"banana", b"date").expect("scan");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].key, b"banana");
    assert_eq!(results[0].value, b"v-banana");
    assert_eq!(results[1].key, b"cherry");
    assert_eq!(results[1].value, b"v-cherry");
}

fn scans_racing_flushes<S>(scan: S) -> (usize, usize)
where
    S: Fn(&EmbeddedStorageEngine, &RealmId) -> Vec<Vec<u8>> + Copy + Send + 'static,
{
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    const FLUSHES: u64 = 200;
    const FILLER: u32 = 2_000;
    const NONE_YET: u64 = u64::MAX;
    fn probe(i: u64) -> Vec<u8> {
        format!("k{i:05}").into_bytes()
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig {
            flush_threshold_bytes: 64 * 1024 * 1024,
        },
        tiered_config: TieredConfig::default(),
        allow_missing_keks: false,
        compaction: CompactionConfig::default(),
        dev_mode: true,
        block_cache_bytes: 4 * 1024 * 1024,
        clock: Arc::new(SystemClock),
    };
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
    let realm = RealmId::generate();

    for n in 0..FILLER {
        engine
            .put(&realm, format!("f{n:05}").as_bytes(), b"filler")
            .expect("put filler");
    }
    engine.flush_memtable().expect("flush filler");

    let newest = Arc::new(AtomicU64::new(NONE_YET));
    let stop = Arc::new(AtomicBool::new(false));
    let scans = Arc::new(AtomicUsize::new(0));
    let misses = Arc::new(AtomicUsize::new(0));

    let scanners: Vec<_> = (0..3)
        .map(|_| {
            let engine = Arc::clone(&engine);
            let realm = realm.clone();
            let newest = Arc::clone(&newest);
            let stop = Arc::clone(&stop);
            let scans = Arc::clone(&scans);
            let misses = Arc::clone(&misses);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let i = newest.load(Ordering::Acquire);
                    if i == NONE_YET {
                        std::hint::spin_loop();
                        continue;
                    }
                    let found: HashSet<Vec<u8>> = scan(&engine, &realm).into_iter().collect();
                    scans.fetch_add(1, Ordering::Relaxed);
                    if (0..=i).any(|j| !found.contains(&probe(j))) {
                        misses.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();

    for i in 0..FLUSHES {
        engine.put(&realm, &probe(i), b"probe").expect("put probe");
        newest.store(i, Ordering::Release);
        engine.flush_memtable().expect("flush");
    }
    stop.store(true, Ordering::Relaxed);
    for s in scanners {
        s.join().expect("scanner thread");
    }

    (
        scans.load(Ordering::Relaxed),
        misses.load(Ordering::Relaxed),
    )
}

#[test]
fn a_narrow_scan_does_not_slow_down_as_the_memtable_grows() {
    use std::time::{Duration, Instant};

    fn engine_with_rows(rows: u32) -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = StorageConfig::test_config(dir.path().to_path_buf());
        config.memtable_config.flush_threshold_bytes = 1 << 30;
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        let realm = RealmId::generate();
        let filler: Vec<(Vec<u8>, Vec<u8>)> = (0..rows)
            .map(|i| (format!("user:{i:08}").into_bytes(), vec![0u8; 64]))
            .collect();
        for chunk in filler.chunks(1_000) {
            engine.put_batch(&realm, chunk).expect("put_batch");
        }
        engine
            .put(&realm, b"session:target", b"v")
            .expect("put target");
        (dir, engine, realm)
    }

    fn fastest_scan(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Duration {
        (0..20)
            .map(|_| {
                let started = Instant::now();
                let rows = engine.scan(realm, b"session:", b"session;").expect("scan");
                let elapsed = started.elapsed();
                assert_eq!(rows.len(), 1, "the window holds exactly one row");
                elapsed
            })
            .min()
            .expect("samples")
    }

    let (_small_dir, small, small_realm) = engine_with_rows(1_000);
    let (_large_dir, large, large_realm) = engine_with_rows(100_000);
    let small_scan = fastest_scan(&small, &small_realm);
    let large_scan = fastest_scan(&large, &large_realm);
    let ratio = large_scan.as_secs_f64() / small_scan.as_secs_f64().max(1e-9);
    assert!(
        ratio < 10.0,
        "a one-row scan took {large_scan:?} with 100,000 unflushed rows and \
         {small_scan:?} with 1,000 ({ratio:.1}×): the scan reads outside its window"
    );
}

#[test]
fn a_scan_never_misses_a_key_a_concurrent_flush_moves() {
    let (scans, misses) = scans_racing_flushes(|engine, realm| {
        engine
            .scan(realm, b"f", b"l")
            .expect("scan")
            .into_iter()
            .map(|entry| entry.key)
            .collect()
    });
    assert!(scans > 0, "no scan ran while the flushes did");
    assert_eq!(
        misses, 0,
        "{misses} of {scans} scans missed a key a concurrent flush was moving to an SST"
    );
}

#[test]
fn a_key_scan_never_misses_a_key_a_concurrent_flush_moves() {
    let (scans, misses) = scans_racing_flushes(|engine, realm| {
        engine.scan_keys(realm, b"f", b"l").expect("scan_keys")
    });
    assert!(scans > 0, "no key scan ran while the flushes did");
    assert_eq!(
        misses, 0,
        "{misses} of {scans} key scans missed a key a concurrent flush was moving to an SST"
    );
}

#[test]
fn engine_scan_merges_memtable_and_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let config = StorageConfig {
        data_dir: dir.path().to_path_buf(),
        wal_config: WalConfig {
            max_size: 64 * 1024 * 1024,
            sync_mode: SyncMode::None,
        },
        memtable_config: MemtableConfig {
            flush_threshold_bytes: 100,
        },
        tiered_config: TieredConfig::default(),
        allow_missing_keks: false,
        compaction: CompactionConfig::default(),
        dev_mode: true,
        block_cache_bytes: 4 * 1024 * 1024,
        clock: Arc::new(SystemClock),
    };
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    engine.put(&realm, b"aaa", b"sst-val").expect("put");
    engine.put(&realm, b"bbb", b"sst-val").expect("put");
    engine.put(&realm, b"ccc", b"sst-val").expect("put");

    engine.put(&realm, b"ddd", b"mem-val").expect("put");
    engine.put(&realm, b"eee", b"mem-val").expect("put");

    assert!(
        !engine.sst_readers.load().is_empty(),
        "flush threshold must have produced ≥1 SST so the scan actually spans layers"
    );

    let results = engine.scan(&realm, b"aaa", b"fff").expect("scan");

    let found: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = results
        .iter()
        .map(|r| (r.key.clone(), r.value.clone()))
        .collect();
    assert_eq!(
        found,
        [
            (b"aaa".to_vec(), b"sst-val".to_vec()),
            (b"bbb".to_vec(), b"sst-val".to_vec()),
            (b"ccc".to_vec(), b"sst-val".to_vec()),
            (b"ddd".to_vec(), b"mem-val".to_vec()),
            (b"eee".to_vec(), b"mem-val".to_vec()),
        ]
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>(),
        "cross-layer scan must return all 5 keys with their exact values"
    );

    for window in results.windows(2) {
        assert!(
            window[0].key <= window[1].key,
            "scan results should be sorted: {:?} > {:?}",
            window[0].key,
            window[1].key
        );
    }
}

#[test]
fn scan_refuses_a_reversed_window() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"usr:alice", b"a").expect("put");
    engine.put(&realm, b"usr:bob", b"b").expect("put");

    let err = engine
        .scan(&realm, b"usr:z", b"usr:a")
        .expect_err("reversed window must be refused");
    assert!(
        matches!(err, StorageError::InvalidRange),
        "expected InvalidRange, got: {err:?}"
    );
    let err = engine
        .scan_keys(&realm, b"usr:z", b"usr:a")
        .expect_err("reversed window must be refused");
    assert!(
        matches!(err, StorageError::InvalidRange),
        "expected InvalidRange, got: {err:?}"
    );

    assert_eq!(
        engine
            .scan(&realm, b"usr:a", b"usr:a")
            .expect("equal bounds are legal"),
        [] as [crate::storage::ScanEntry; 0]
    );
}

#[test]
fn scan_keys_returns_only_keys() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine
        .put(&realm, b"usr:alice", b"large-value-bytes")
        .expect("put");
    engine
        .put(&realm, b"usr:bob", b"another-large-value")
        .expect("put");
    let end = crate::storage::prefix_scan_end(b"usr:");
    let mut keys = engine.scan_keys(&realm, b"usr:", &end).expect("scan_keys");
    keys.sort();
    assert_eq!(keys, vec![b"usr:alice".to_vec(), b"usr:bob".to_vec()]);
}

#[test]
fn scan_keys_excludes_tombstones() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"usr:alice", b"val").expect("put");
    engine.put(&realm, b"usr:bob", b"val").expect("put");
    engine.delete(&realm, b"usr:bob").expect("delete");
    let end = crate::storage::prefix_scan_end(b"usr:");
    let keys = engine.scan_keys(&realm, b"usr:", &end).expect("scan_keys");
    assert_eq!(keys, vec![b"usr:alice".to_vec()]);
}

#[test]
fn scan_keys_realm_isolation() {
    let (_dir, engine) = setup_engine();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();
    engine.put(&realm_a, b"usr:a", b"v").expect("put a");
    engine.put(&realm_b, b"usr:x", b"v").expect("put b");
    engine.put(&realm_b, b"usr:y", b"v").expect("put b2");
    let end = crate::storage::prefix_scan_end(b"usr:");
    let keys_a = engine
        .scan_keys(&realm_a, b"usr:", &end)
        .expect("scan_keys");
    assert_eq!(keys_a, vec![b"usr:a".to_vec()]);
}

#[test]
fn scan_keys_empty_prefix_returns_empty() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"usr:x", b"v").expect("put");
    let keys = engine.scan_keys(&realm, b"", b"").expect("scan_keys");
    assert_eq!(keys, [] as [std::vec::Vec<u8>; 0]);
}

#[test]
fn visit_keys_walks_the_live_keys_across_ssts_and_the_memtable() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let neighbour = RealmId::generate();
    let mut model = std::collections::BTreeSet::new();
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for step in 0..3_000_u32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let key = format!("usr:{:04}", state % 600).into_bytes();
        if state.is_multiple_of(4) {
            engine.delete(&realm, &key).expect("delete");
            model.remove(&key);
        } else {
            engine.put(&realm, &key, &step.to_le_bytes()).expect("put");
            model.insert(key.clone());
        }
        engine.put(&neighbour, &key, b"other realm").expect("put");
    }
    assert!(
        engine.sst_readers.load_full().len() > 2,
        "precondition: the keys are spread over several SSTs"
    );

    let walked = visited_keys(&engine, &realm, b"usr:", b"usr;");
    assert_eq!(walked, model.iter().cloned().collect::<Vec<_>>());
    assert_eq!(
        walked,
        engine
            .scan_keys(&realm, b"usr:", b"usr;")
            .expect("scan_keys")
    );

    let inner = visited_keys(&engine, &realm, b"usr:0100", b"usr:0200");
    let expected: Vec<Vec<u8>> = model
        .range(b"usr:0100".to_vec()..b"usr:0200".to_vec())
        .cloned()
        .collect();
    assert_eq!(inner, expected);
}

#[test]
fn visit_keys_stops_when_the_visitor_breaks() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr", 500);
    let mut seen = 0;
    engine
        .visit_keys(&realm, b"usr:", b"usr;", &mut |_| {
            seen += 1;
            if seen == 7 {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        })
        .expect("visit_keys");
    assert_eq!(seen, 7);
}

#[test]
fn visit_keys_refuses_a_reversed_window() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr", 50);
    let err = engine
        .visit_keys(&realm, b"usr:z", b"usr:a", &mut |_| {
            std::ops::ControlFlow::Continue(())
        })
        .expect_err("a reversed window is an error, not a panic");
    assert!(matches!(err, StorageError::InvalidRange), "{err:?}");
}

fn visited_entries(
    engine: &EmbeddedStorageEngine,
    realm: &RealmId,
    start: &[u8],
    end: &[u8],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    engine
        .visit_entries(realm, start, end, &mut |key, value| {
            out.push((key.to_vec(), value.to_vec()));
            std::ops::ControlFlow::Continue(())
        })
        .expect("visit_entries");
    out
}

#[test]
fn visit_entries_walks_the_live_entries_across_ssts_and_the_memtable() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let neighbour = RealmId::generate();
    let mut model = std::collections::BTreeMap::new();
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for step in 0..3_000_u32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let key = format!("usr:{:04}", state % 600).into_bytes();
        if state.is_multiple_of(4) {
            engine.delete(&realm, &key).expect("delete");
            model.remove(&key);
        } else {
            let value = step.to_le_bytes().to_vec();
            engine.put(&realm, &key, &value).expect("put");
            model.insert(key.clone(), value);
        }
        engine.put(&neighbour, &key, b"other realm").expect("put");
    }
    assert!(
        engine.sst_readers.load_full().len() > 2,
        "precondition: the entries are spread over several SSTs"
    );

    let walked = visited_entries(&engine, &realm, b"usr:", b"usr;");
    assert_eq!(
        walked,
        model
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>()
    );
    let scanned: Vec<(Vec<u8>, Vec<u8>)> = engine
        .scan(&realm, b"usr:", b"usr;")
        .expect("scan")
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect();
    assert_eq!(walked, scanned);

    let inner = visited_entries(&engine, &realm, b"usr:0100", b"usr:0200");
    let expected: Vec<(Vec<u8>, Vec<u8>)> = model
        .range(b"usr:0100".to_vec()..b"usr:0200".to_vec())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(inner, expected);
}

#[test]
fn visit_entries_leaves_the_block_cache_alone() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr", 2_000);
    engine.flush_memtable().expect("flush");
    assert!(
        !engine.sst_readers.load_full().is_empty(),
        "precondition: the entries are in SSTs"
    );
    let before = engine.files.block_cache.resident_bytes();

    let walked = visited_entries(&engine, &realm, b"usr:", b"usr;");

    assert_eq!(walked.len(), 2_000, "the walk read every entry");
    assert_eq!(
        engine.files.block_cache.resident_bytes(),
        before,
        "the walk cached none of the blocks it read"
    );
}

#[test]
fn visit_entries_stops_when_the_visitor_breaks() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr", 500);
    let mut seen = 0;
    engine
        .visit_entries(&realm, b"usr:", b"usr;", &mut |_, _| {
            seen += 1;
            if seen == 7 {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        })
        .expect("visit_entries");
    assert_eq!(seen, 7);
}

#[test]
fn visit_entries_refuses_a_reversed_window() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr", 50);
    let err = engine
        .visit_entries(&realm, b"usr:z", b"usr:a", &mut |_, _| {
            std::ops::ControlFlow::Continue(())
        })
        .expect_err("a reversed window is an error, not a panic");
    assert!(matches!(err, StorageError::InvalidRange), "{err:?}");
}

#[test]
fn get_uncached_answers_like_get_and_caches_nothing() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "fam", 2_000);
    engine.flush_memtable().expect("flush");
    engine.delete(&realm, b"fam:00007").expect("delete");
    engine.put(&realm, b"fam:00009", b"new").expect("put");
    let before = engine.cache_footprint();

    let expected: [(&[u8], Option<&[u8]>); 6] = [
        (b"fam:00001", Some(b"v")),
        (b"fam:01999", Some(b"v")),
        (b"fam:00007", None),
        (b"fam:00009", Some(b"new")),
        (b"fam:zzzzz", None),
        (b"other", None),
    ];
    for (key, value) in expected {
        assert_eq!(
            engine.get_uncached(&realm, key).expect("get_uncached"),
            value.map(<[u8]>::to_vec),
            "{}",
            String::from_utf8_lossy(key)
        );
    }
    assert_eq!(
        engine.cache_footprint(),
        before,
        "(hot-tier entries, block-cache bytes): nothing was cached"
    );
    for (key, _) in expected {
        assert_eq!(
            engine.get_uncached(&realm, key).expect("get_uncached"),
            engine.get(&realm, key).expect("get"),
        );
    }
}
