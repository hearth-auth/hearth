use super::*;
use crate::core::{RealmId, Timestamp};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicBool;

impl Memtable {
    pub(crate) fn get(&self, realm_id: &RealmId, key: &[u8]) -> Option<Vec<u8>> {
        match self.get_entry(realm_id, key) {
            Some(MemtableValue::Data(v)) => Some(v),
            Some(MemtableValue::Tombstone) | None => None,
        }
    }

    pub(crate) fn iter_realm(&self, realm_id: &RealmId) -> Vec<(Vec<u8>, MemtableValue)> {
        let active = self.data.load_full();
        let flushing = self.flushing.load_full();
        let Some(parked) = flushing.as_ref() else {
            return Self::scan_realm(&active, realm_id);
        };
        let mut merged: BTreeMap<Vec<u8>, MemtableValue> = BTreeMap::new();
        for (k, v) in Self::scan_realm(parked, realm_id) {
            merged.insert(k, v);
        }
        for (k, v) in Self::scan_realm(&active, realm_id) {
            merged.insert(k, v);
        }
        merged.into_iter().collect()
    }

    fn scan_realm(map: &MemtableMap, realm_id: &RealmId) -> Vec<(Vec<u8>, MemtableValue)> {
        let start = CompositeKey {
            realm_id: realm_id.clone(),
            key: vec![],
        };
        entries_from(map, &start)
            .take_while(|entry| entry.key().realm_id == *realm_id)
            .map(|entry| {
                (
                    entry.key().key.clone(),
                    MemtableValue::clone(&entry.value().load()),
                )
            })
            .collect()
    }

    pub(crate) fn iter_all(&self) -> Vec<(CompositeKey, MemtableValue)> {
        let active = self.data.load_full();
        let flushing = self.flushing.load_full();
        let Some(parked) = flushing.as_ref() else {
            return active
                .iter()
                .map(|entry| {
                    (
                        entry.key().clone(),
                        MemtableValue::clone(&entry.value().load()),
                    )
                })
                .collect();
        };
        let mut merged: BTreeMap<CompositeKey, MemtableValue> = BTreeMap::new();
        for entry in parked.iter() {
            merged.insert(
                entry.key().clone(),
                MemtableValue::clone(&entry.value().load()),
            );
        }
        for entry in active.iter() {
            merged.insert(
                entry.key().clone(),
                MemtableValue::clone(&entry.value().load()),
            );
        }
        merged.into_iter().collect()
    }

    pub(crate) fn clear(&self) -> Result<(), StorageError> {
        let mut published = self
            .write_lock
            .lock()
            .map_err(|_| StorageError::Io(std::io::Error::other("memtable mutex poisoned")))?;

        self.data.store(Arc::new(SkipMap::new()));
        self.flushing.store(None);
        self.approximate_size.store(0, Ordering::Relaxed);
        published.set(MemtableStateLabel::Active, 0, 0);
        published.set(MemtableStateLabel::Flushing, 0, 0);

        Ok(())
    }
}

#[test]
fn insert_and_retrieve_single_key() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"value1").expect("put");

    assert_eq!(mt.get(&realm, b"key1"), Some(b"value1".to_vec()));
}

#[test]
fn insert_and_retrieve_multiple_keys() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"val1").expect("put 1");
    mt.put(&realm, b"key2", b"val2").expect("put 2");
    mt.put(&realm, b"key3", b"val3").expect("put 3");

    assert_eq!(mt.get(&realm, b"key1"), Some(b"val1".to_vec()));
    assert_eq!(mt.get(&realm, b"key2"), Some(b"val2".to_vec()));
    assert_eq!(mt.get(&realm, b"key3"), Some(b"val3".to_vec()));
}

#[test]
fn get_nonexistent_key_returns_none() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    assert_eq!(mt.get(&realm, b"missing"), None);
}

#[test]
fn get_entry_distinguishes_data_tombstone_and_absent() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"live", b"v").expect("put");
    mt.delete(&realm, b"dead").expect("delete");

    assert!(
        matches!(mt.get_entry(&realm, b"live"), Some(MemtableValue::Data(v)) if v == b"v"),
        "live key returns Data"
    );
    assert!(
        matches!(
            mt.get_entry(&realm, b"dead"),
            Some(MemtableValue::Tombstone)
        ),
        "deleted key returns Tombstone, not None"
    );
    assert!(
        mt.get_entry(&realm, b"absent").is_none(),
        "absent key returns None"
    );
}

#[test]
fn put_batch_matches_sequential_puts() {
    let realm = RealmId::generate();
    let entries: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"key1".to_vec(), b"value-one".to_vec()),
        (b"key2".to_vec(), b"v2".to_vec()),
        (b"key3".to_vec(), b"value-three-longer".to_vec()),
        (b"key1".to_vec(), b"value-one-updated".to_vec()),
    ];

    let seq = Memtable::new(MemtableConfig::default());
    for (k, v) in &entries {
        seq.put(&realm, k, v).expect("put");
    }

    let batch = Memtable::new(MemtableConfig::default());
    batch.put_batch(&realm, &entries).expect("put_batch");

    for key in [b"key1".as_slice(), b"key2".as_slice(), b"key3".as_slice()] {
        assert_eq!(
            batch.get(&realm, key),
            seq.get(&realm, key),
            "batch and sequential disagree on {key:?}"
        );
    }
    assert_eq!(
        batch.get(&realm, b"key1"),
        Some(b"value-one-updated".to_vec())
    );
    assert_eq!(
        batch.approximate_size(),
        seq.approximate_size(),
        "put_batch must track the same approximate_size as sequential puts"
    );
}

#[test]
fn put_batch_empty_is_noop() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put_batch(&realm, &[]).expect("empty put_batch");
    assert_eq!(mt.approximate_size(), 0);
}

#[test]
fn flush_streaming_snapshots_then_empties() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"k1", b"v1").expect("put 1");
    mt.put(&realm, b"k2", b"v2").expect("put 2");

    let mut captured: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let flushed = mt
        .flush_streaming(|map| {
            for entry in map {
                if let MemtableValue::Data(bytes) = &*entry.value().load() {
                    captured.push((entry.key().key().to_vec(), bytes.clone()));
                }
            }
            Ok(())
        })
        .expect("flush");

    assert!(flushed, "non-empty memtable must report a flush");
    assert_eq!(captured.len(), 2, "closure must see the full parked map");
    assert!(
        mt.iter_all().is_empty(),
        "memtable must be empty after a successful flush"
    );
    assert_eq!(mt.approximate_size(), 0);
}

#[test]
fn flush_streaming_empty_is_noop() {
    let mt = Memtable::new(MemtableConfig::default());
    let mut called = false;
    let flushed = mt
        .flush_streaming(|_| {
            called = true;
            Ok(())
        })
        .expect("flush");
    assert!(!flushed, "empty memtable reports no flush");
    assert!(!called, "closure must not run for an empty memtable");
}

#[test]
fn flush_streaming_parked_keys_readable_mid_flush() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"parked", b"old").expect("put");

    let flushed = mt
        .flush_streaming(|map| {
            assert_eq!(
                mt.get(&realm, b"parked"),
                Some(b"old".to_vec()),
                "parked key must be readable during the flush"
            );
            assert!(matches!(
                mt.get_entry(&realm, b"parked"),
                Some(MemtableValue::Data(_))
            ));
            mt.put(&realm, b"parked", b"new").expect("racing put");
            assert_eq!(mt.get(&realm, b"parked"), Some(b"new".to_vec()));
            assert_eq!(map.len(), 1);
            Ok(())
        })
        .expect("flush");

    assert!(flushed);
    assert_eq!(mt.get(&realm, b"parked"), Some(b"new".to_vec()));
}

#[test]
fn a_key_is_never_missing_while_a_flush_moves_it() {
    use std::sync::atomic::AtomicU64;

    const FLUSHES: u64 = 3_000;
    const NONE_YET: u64 = u64::MAX;

    let mt = Arc::new(Memtable::new(MemtableConfig::default()));
    let realm = RealmId::generate();
    let sst: Arc<Mutex<HashSet<Vec<u8>>>> = Arc::default();
    let newest = Arc::new(AtomicU64::new(NONE_YET));
    let stop = Arc::new(AtomicBool::new(false));
    let misses = Arc::new(AtomicUsize::new(0));

    let readers: Vec<_> = (0..3)
        .map(|_| {
            let mt = Arc::clone(&mt);
            let sst = Arc::clone(&sst);
            let newest = Arc::clone(&newest);
            let stop = Arc::clone(&stop);
            let misses = Arc::clone(&misses);
            let realm = realm.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let i = newest.load(Ordering::Acquire);
                    if i == NONE_YET {
                        continue;
                    }
                    let key = i.to_be_bytes();
                    let found = mt.get_entry(&realm, &key).is_some()
                        || sst.lock().expect("sst set").contains(key.as_slice());
                    if !found {
                        misses.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();

    for i in 0..FLUSHES {
        let key = i.to_be_bytes();
        mt.put(&realm, &key, b"v").expect("put");
        newest.store(i, Ordering::Release);
        let flushed = mt
            .flush_streaming(|parked| {
                let mut sst = sst.lock().expect("sst set");
                for entry in parked {
                    sst.insert(entry.key().key().to_vec());
                }
                Ok(())
            })
            .expect("flush");
        assert!(flushed);
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().expect("reader thread");
    }

    assert_eq!(
        misses.load(Ordering::Relaxed),
        0,
        "a concurrent read found a key in neither the memtable nor the SST it was flushed to"
    );
}

#[test]
fn a_flush_releases_the_flushed_map_even_if_a_reader_held_it() {
    use std::sync::mpsc;

    let mt = Arc::new(Memtable::new(MemtableConfig::default()));
    let realm = RealmId::generate();
    mt.put(&realm, b"k", b"v").expect("put");

    let (pinned_tx, pinned_rx) = mpsc::channel();
    let (unpin_tx, unpin_rx) = mpsc::channel::<()>();
    let (unpinned_tx, unpinned_rx) = mpsc::channel();
    let (exit_tx, exit_rx) = mpsc::channel::<()>();
    let reader = std::thread::spawn({
        let mt = Arc::clone(&mt);
        move || {
            let pinned = mt.data.load();
            pinned_tx.send(pinned.len()).expect("flusher is listening");
            unpin_rx.recv().expect("flusher releases the reader");
            drop(pinned);
            unpinned_tx.send(()).expect("flusher is listening");
            exit_rx.recv().expect("flusher lets the reader exit");
        }
    });
    assert_eq!(pinned_rx.recv().expect("reader pinned"), 1);

    mt.flush_streaming(|_parked| {
        unpin_tx.send(()).expect("reader is waiting");
        unpinned_rx.recv().expect("reader unpinned");
        Ok(())
    })
    .expect("flush");

    assert_eq!(
        mt.data.retired_len(),
        0,
        "the active-map cell still holds the flushed map after the flush returned"
    );
    assert_eq!(
        mt.flushing.retired_len(),
        0,
        "the parked slot still holds the flushed map after the flush returned"
    );

    exit_tx.send(()).expect("reader is waiting to exit");
    reader.join().expect("reader thread");
}

#[test]
fn flush_streaming_preserves_data_on_error() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"k1", b"v1").expect("put");
    mt.put(&realm, b"k2", b"v2").expect("put");
    let before = mt.approximate_size();

    let res = mt.flush_streaming(|_| {
        Err(StorageError::Io(std::io::Error::other(
            "simulated SST failure",
        )))
    });

    assert!(res.is_err(), "flush must surface the SST write error");
    assert_eq!(mt.get(&realm, b"k1"), Some(b"v1".to_vec()));
    assert_eq!(mt.get(&realm, b"k2"), Some(b"v2".to_vec()));
    assert_eq!(mt.approximate_size(), before);
    assert!(mt.flushing.load().is_none());
}

#[test]
fn flush_streaming_error_reabsorb_active_wins() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"shared", b"old").expect("put");

    let res = mt.flush_streaming(|_| {
        mt.put(&realm, b"shared", b"new").expect("racing put");
        Err(StorageError::Io(std::io::Error::other("boom")))
    });

    assert!(res.is_err());
    assert_eq!(mt.get(&realm, b"shared"), Some(b"new".to_vec()));
    assert!(mt.flushing.load().is_none());
}

#[test]
fn flush_streaming_does_not_block_writers_for_sst_write() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let mt = Arc::new(Memtable::new(MemtableConfig::default()));
    let realm = RealmId::generate();
    mt.put(&realm, b"flushme", b"v").expect("put");

    let (started_tx, started_rx) = mpsc::channel::<()>();
    let flush_dur = Duration::from_millis(400);

    let mt_flush = Arc::clone(&mt);
    let handle = std::thread::spawn(move || {
        mt_flush
            .flush_streaming(|_map| {
                started_tx.send(()).expect("signal");
                std::thread::sleep(flush_dur);
                Ok(())
            })
            .expect("flush");
    });

    started_rx.recv().expect("flush started");

    let start = Instant::now();
    mt.put(&realm, b"concurrent", b"w").expect("concurrent put");
    let elapsed = start.elapsed();
    assert!(
        elapsed < flush_dur / 2,
        "writer blocked for {elapsed:?} during a {flush_dur:?} flush — the SST \
         write must not hold the write lock"
    );

    handle.join().expect("flush thread");
    assert_eq!(mt.get(&realm, b"concurrent"), Some(b"w".to_vec()));
}

#[test]
fn update_overwrites_value() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"original").expect("put 1");
    assert_eq!(mt.get(&realm, b"key1"), Some(b"original".to_vec()));

    mt.put(&realm, b"key1", b"updated").expect("put 2");
    assert_eq!(mt.get(&realm, b"key1"), Some(b"updated".to_vec()));
}

#[test]
fn delete_key_returns_none_on_lookup() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"value1").expect("put");
    assert_eq!(mt.get(&realm, b"key1"), Some(b"value1".to_vec()));

    mt.delete(&realm, b"key1").expect("delete");
    assert_eq!(mt.get(&realm, b"key1"), None);
}

#[test]
fn delete_nonexistent_key_succeeds() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.delete(&realm, b"missing").expect("delete");
    assert_eq!(mt.get(&realm, b"missing"), None);
}

#[test]
fn delete_inserts_tombstone_visible_in_iterator() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"value1").expect("put");
    mt.delete(&realm, b"key1").expect("delete");

    let entries = mt.iter_realm(&realm);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], (b"key1".to_vec(), MemtableValue::Tombstone));
}

#[test]
fn flush_threshold_triggers_at_configured_size() {
    let config = MemtableConfig {
        flush_threshold_bytes: 100,
    };
    let mt = Memtable::new(config);
    let realm = RealmId::generate();

    assert!(!mt.should_flush());
    assert_eq!(mt.approximate_size(), 0);

    mt.put(&realm, b"key1", &[0u8; 32]).expect("put 1");
    assert!(!mt.should_flush());

    mt.put(&realm, b"key2", &[0u8; 32]).expect("put 2");
    assert!(mt.should_flush());
}

#[test]
fn size_tracking_accounts_for_updates() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", &[0u8; 100]).expect("put large");
    let size_after_large = mt.approximate_size();

    mt.put(&realm, b"key1", &[0u8; 10]).expect("put small");
    let size_after_small = mt.approximate_size();

    assert!(
        size_after_small < size_after_large,
        "size should decrease on smaller update: {size_after_small} vs {size_after_large}"
    );

    for len in [10, 50] {
        mt.put(&realm, b"key1", &vec![0; len]).expect("overwrite");
        let written_once = Memtable::new(MemtableConfig::default());
        written_once
            .put(&realm, b"key1", &vec![0; len])
            .expect("put");
        assert_eq!(mt.approximate_size(), written_once.approximate_size());
    }
}

#[test]
fn iterator_returns_sorted_key_order() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"charlie", b"3").expect("put");
    mt.put(&realm, b"alpha", b"1").expect("put");
    mt.put(&realm, b"delta", b"4").expect("put");
    mt.put(&realm, b"bravo", b"2").expect("put");

    let entries = mt.iter_realm(&realm);
    let keys: Vec<&[u8]> = entries.iter().map(|(k, _)| k.as_slice()).collect();
    assert_eq!(
        keys,
        vec![
            b"alpha".as_slice(),
            b"bravo".as_slice(),
            b"charlie".as_slice(),
            b"delta".as_slice(),
        ]
    );
}

#[test]
fn iter_realm_range_returns_only_the_window() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    let other = RealmId::generate();
    for key in [b"a".as_slice(), b"b", b"ba", b"c", b"d"] {
        mt.put(&realm, key, b"v").expect("put");
        mt.put(&other, key, b"other").expect("put other realm");
    }
    mt.delete(&realm, b"ba").expect("delete");

    assert_eq!(
        mt.iter_realm_range(&realm, b"b", b"d"),
        vec![
            (b"b".to_vec(), MemtableValue::Data(b"v".to_vec())),
            (b"ba".to_vec(), MemtableValue::Tombstone),
            (b"c".to_vec(), MemtableValue::Data(b"v".to_vec())),
        ]
    );
    let keys = vec![
        (b"b".to_vec(), true),
        (b"ba".to_vec(), false),
        (b"c".to_vec(), true),
    ];
    assert_eq!(mt.iter_realm_range_keys(&realm, b"b", b"d"), keys);
    let maps = mt.maps();
    let mut cursor = MemtableKeyCursor::new(&maps.active, &realm, b"b", b"d");
    let mut walked = Vec::new();
    while let Some((key, alive)) = cursor.current() {
        walked.push((key.to_vec(), alive));
        cursor.advance().expect("advance");
    }
    assert_eq!(walked, keys);
    assert_eq!(mt.iter_realm_range(&realm, b"b", b"b"), vec![]);
    assert_eq!(mt.iter_realm_range(&realm, b"x", b"z"), vec![]);
}

#[test]
fn iter_realm_range_reads_the_parked_map_mid_flush() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"b", b"old").expect("put");
    mt.put(&realm, b"c", b"parked").expect("put");
    mt.put(&realm, b"z", b"outside").expect("put");

    mt.flush_streaming(|_| {
        mt.put(&realm, b"b", b"new").expect("racing put");
        mt.put(&realm, b"ca", b"active").expect("racing put");
        assert_eq!(
            mt.iter_realm_range(&realm, b"b", b"d"),
            vec![
                (b"b".to_vec(), MemtableValue::Data(b"new".to_vec())),
                (b"c".to_vec(), MemtableValue::Data(b"parked".to_vec())),
                (b"ca".to_vec(), MemtableValue::Data(b"active".to_vec())),
            ]
        );
        Ok(())
    })
    .expect("flush");
}

#[test]
fn realm_isolation_no_cross_realm_reads() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    mt.put(&realm_a, b"shared_key", b"value-a").expect("put a");
    mt.put(&realm_b, b"shared_key", b"value-b").expect("put b");
    mt.put(&realm_a, b"only-a", b"exclusive").expect("put a2");

    assert_eq!(mt.get(&realm_a, b"shared_key"), Some(b"value-a".to_vec()));
    assert_eq!(mt.get(&realm_b, b"shared_key"), Some(b"value-b".to_vec()));
    assert_eq!(mt.get(&realm_b, b"only-a"), None);

    let entries_a = mt.iter_realm(&realm_a);
    assert_eq!(entries_a.len(), 2);
    let entries_b = mt.iter_realm(&realm_b);
    assert_eq!(entries_b.len(), 1);
}

#[test]
fn apply_wal_entry_put_and_delete() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    let put_entry = WalEntry {
        timestamp: Timestamp::from_micros(1_000_000),
        realm_id: realm.clone(),
        operation: WalOperation::Put,
        key: b"key1".to_vec(),
        value: b"value1".to_vec(),
    };
    mt.apply_wal_entry(&put_entry).expect("apply put");
    assert_eq!(mt.get(&realm, b"key1"), Some(b"value1".to_vec()));

    let delete_entry = WalEntry {
        timestamp: Timestamp::from_micros(2_000_000),
        realm_id: realm.clone(),
        operation: WalOperation::Delete,
        key: b"key1".to_vec(),
        value: vec![],
    };
    mt.apply_wal_entry(&delete_entry).expect("apply delete");
    assert_eq!(mt.get(&realm, b"key1"), None);
}

#[test]
fn clear_resets_data_and_size() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"value1").expect("put 1");
    mt.put(&realm, b"key2", b"value2").expect("put 2");
    assert!(mt.approximate_size() > 0);

    mt.clear().expect("clear");

    assert_eq!(mt.get(&realm, b"key1"), None);
    assert_eq!(mt.get(&realm, b"key2"), None);
    assert_eq!(mt.approximate_size(), 0);
    assert_eq!(
        mt.iter_realm(&realm),
        [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
    );
    assert_eq!(
        mt.iter_all(),
        [] as [(
            crate::storage::memtable::CompositeKey,
            crate::storage::memtable::MemtableValue
        ); 0]
    );
}

#[test]
fn iter_all_returns_entries_across_realms() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    mt.put(&realm_a, b"a1", b"va1").expect("put");
    mt.put(&realm_b, b"b1", b"vb1").expect("put");

    let all = mt.iter_all();
    assert_eq!(all.len(), 2);

    assert!(all[0].0 < all[1].0, "iter_all should return sorted entries");
}

#[test]
fn memtable_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Memtable>();
}

fn avg_put_nanos(realm: &RealmId, prefill: u32, probe: u32) -> f64 {
    use std::time::Instant;
    let mt = Memtable::new(MemtableConfig {
        flush_threshold_bytes: usize::MAX,
    });
    let value = [0u8; 256];
    for i in 0..prefill {
        mt.put(realm, &i.to_be_bytes(), &value)
            .expect("prefill put");
    }
    let start = Instant::now();
    for i in prefill..(prefill + probe) {
        mt.put(realm, &i.to_be_bytes(), &value).expect("probe put");
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(probe)
}

#[test]
fn put_cost_does_not_scale_with_occupancy() {
    let realm = RealmId::generate();
    const PROBE: u32 = 2_000;
    const LOW_OCCUPANCY: u32 = 2_000;
    const HIGH_OCCUPANCY: u32 = 16_000;

    let _ = avg_put_nanos(&realm, 256, 256);

    let low = avg_put_nanos(&realm, LOW_OCCUPANCY, PROBE);
    let high = avg_put_nanos(&realm, HIGH_OCCUPANCY, PROBE);

    assert!(
        high < low * 4.0,
        "put cost scales with occupancy: {high:.0} ns/put at {HIGH_OCCUPANCY} entries \
         vs {low:.0} ns/put at {LOW_OCCUPANCY} entries (ratio {:.1}×, expected < 4×). \
         This indicates an O(N)-per-put copy of the backing map.",
        high / low
    );
}

use proptest::prelude::*;

#[derive(Debug, Clone)]
enum TestOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

fn arb_test_op() -> impl Strategy<Value = TestOp> {
    prop_oneof![
        (
            prop::collection::vec(any::<u8>(), 1..32),
            prop::collection::vec(any::<u8>(), 0..64),
        )
            .prop_map(|(k, v)| TestOp::Put(k, v)),
        prop::collection::vec(any::<u8>(), 1..32).prop_map(TestOp::Delete),
    ]
}

proptest! {
    #[test]
    fn proptest_random_ops_maintain_correct_key_set(
        ops in prop::collection::vec(arb_test_op(), 1..200)
    ) {
        let mt = Memtable::new(MemtableConfig::default());
        let realm = RealmId::generate();
        let mut oracle: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();

        for op in &ops {
            match op {
                TestOp::Put(key, value) => {
                    mt.put(&realm, key, value).expect("put");
                    oracle.insert(key.clone(), value.clone());
                }
                TestOp::Delete(key) => {
                    mt.delete(&realm, key).expect("delete");
                    oracle.remove(key);
                }
            }
        }

        for (key, expected) in &oracle {
            let actual = mt.get(&realm, key);
            prop_assert_eq!(
                actual.as_deref(),
                Some(expected.as_slice()),
                "key {:?} mismatch",
                key
            );
        }

        let entries = mt.iter_realm(&realm);
        let live_entries: Vec<_> = entries
            .into_iter()
            .filter(|(_, v)| matches!(v, MemtableValue::Data(_)))
            .collect();
        let memtable_keys: HashSet<Vec<u8>> =
            live_entries.iter().map(|(k, _)| k.clone()).collect();
        let oracle_keys: HashSet<Vec<u8>> = oracle.keys().cloned().collect();
        prop_assert_eq!(memtable_keys, oracle_keys);
    }
}

#[test]
fn concurrent_reads_during_writes_see_consistent_snapshots() {
    const READERS: usize = 4;

    let mt = Arc::new(Memtable::new(MemtableConfig::default()));
    let realm = RealmId::generate();
    let done = Arc::new(AtomicBool::new(false));
    let start = Arc::new(std::sync::Barrier::new(READERS + 1));

    std::thread::scope(|s| {
        let mt_w = &mt;
        let t_w = &realm;
        let done_w = &done;
        let start_w = &start;
        s.spawn(move || {
            start_w.wait();
            for i in 0u32..1000 {
                mt_w.put(t_w, &i.to_be_bytes(), &i.to_be_bytes())
                    .expect("put");
            }
            done_w.store(true, Ordering::Release);
        });

        for _ in 0..READERS {
            let mt_r = &mt;
            let t_r = &realm;
            let done_r = &done;
            let start_r = &start;
            s.spawn(move || {
                start_r.wait();
                let mut iterations = 0u64;
                loop {
                    let entries = mt_r.iter_realm(t_r);
                    for window in entries.windows(2) {
                        assert!(
                            window[0].0 <= window[1].0,
                            "snapshot not sorted at iteration {iterations}"
                        );
                    }
                    iterations += 1;
                    if done_r.load(Ordering::Acquire) {
                        break;
                    }
                }
                assert!(iterations > 0, "reader thread never ran");
            });
        }
    });

    for i in 0u32..1000 {
        assert_eq!(
            mt.get(&realm, &i.to_be_bytes()),
            Some(i.to_be_bytes().to_vec()),
            "key {i} missing after concurrent writes"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SizeGauges {
    active_entries: i64,
    active_bytes: i64,
    flushing_entries: i64,
    flushing_bytes: i64,
}

impl SizeGauges {
    fn read() -> Self {
        use crate::metrics::MemtableStateLabel;
        let m = crate::metrics::metrics();
        Self {
            active_entries: m.memtable_entries(MemtableStateLabel::Active),
            active_bytes: m.memtable_bytes(MemtableStateLabel::Active),
            flushing_entries: m.memtable_entries(MemtableStateLabel::Flushing),
            flushing_bytes: m.memtable_bytes(MemtableStateLabel::Flushing),
        }
    }

    fn since(base: Self) -> Self {
        let now = Self::read();
        Self {
            active_entries: now.active_entries - base.active_entries,
            active_bytes: now.active_bytes - base.active_bytes,
            flushing_entries: now.flushing_entries - base.flushing_entries,
            flushing_bytes: now.flushing_bytes - base.flushing_bytes,
        }
    }

    fn active(entries: usize, bytes: usize) -> Self {
        Self {
            active_entries: crate::metrics::gauge_value(entries),
            active_bytes: crate::metrics::gauge_value(bytes),
            flushing_entries: 0,
            flushing_bytes: 0,
        }
    }
}

#[test]
fn size_gauges_follow_puts_overwrites_and_deletes() {
    let base = SizeGauges::read();
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"k1", b"v1").expect("put");
    mt.put(&realm, b"k2", b"v2").expect("put");
    assert_eq!(
        SizeGauges::since(base),
        SizeGauges::active(2, mt.approximate_size())
    );

    mt.put_batch(
        &realm,
        &[
            (b"k3".to_vec(), b"v3".to_vec()),
            (b"k1".to_vec(), b"a-longer-value".to_vec()),
        ],
    )
    .expect("put_batch");
    mt.delete(&realm, b"k2").expect("delete");
    mt.delete(&realm, b"k4").expect("delete of an absent key");

    assert_eq!(
        SizeGauges::since(base),
        SizeGauges::active(4, mt.approximate_size())
    );
}

#[test]
fn a_flush_moves_the_size_to_flushing_then_releases_it() {
    let base = SizeGauges::read();
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"k1", b"v1").expect("put");
    mt.put(&realm, b"k2", b"v2").expect("put");
    let size = mt.approximate_size();

    let mut during = None;
    let flushed = mt
        .flush_streaming(|_| {
            during = Some(SizeGauges::since(base));
            Ok(())
        })
        .expect("flush");
    assert!(flushed);

    let expected_during = SizeGauges {
        active_entries: 0,
        active_bytes: 0,
        flushing_entries: 2,
        flushing_bytes: crate::metrics::gauge_value(size),
    };
    assert_eq!(during, Some(expected_during));
    assert_eq!(SizeGauges::since(base), SizeGauges::active(0, 0));
}

#[test]
fn a_write_during_a_flush_counts_as_active() {
    let base = SizeGauges::read();
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"k1", b"v1").expect("put");
    let parked_size = mt.approximate_size();

    let mut during = None;
    mt.flush_streaming(|_| {
        mt.put(&realm, b"k2", b"v2-longer")
            .expect("put during flush");
        during = Some((SizeGauges::since(base), mt.approximate_size()));
        Ok(())
    })
    .expect("flush");

    let (during, active_size) = during.expect("closure ran");
    let expected_during = SizeGauges {
        flushing_entries: 1,
        flushing_bytes: crate::metrics::gauge_value(parked_size),
        ..SizeGauges::active(1, active_size)
    };
    assert_eq!(during, expected_during);
    assert_eq!(
        SizeGauges::since(base),
        SizeGauges::active(1, mt.approximate_size())
    );
}

#[test]
fn a_failed_flush_returns_the_size_to_active() {
    let base = SizeGauges::read();
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"k1", b"v1").expect("put");
    mt.put(&realm, b"k2", b"v2").expect("put");
    let size = mt.approximate_size();

    let res = mt.flush_streaming(|_| {
        Err(StorageError::Io(std::io::Error::other(
            "simulated SST failure",
        )))
    });
    assert!(matches!(res, Err(StorageError::Io(_))));

    assert_eq!(SizeGauges::since(base), SizeGauges::active(2, size));
}

#[test]
fn clear_and_drop_remove_only_that_memtables_share() {
    let base = SizeGauges::read();
    let realm = RealmId::generate();
    let a = Memtable::new(MemtableConfig::default());
    let b = Memtable::new(MemtableConfig::default());
    a.put(&realm, b"a1", b"v").expect("put");
    a.put(&realm, b"a2", b"v").expect("put");
    b.put(&realm, b"b1", b"value").expect("put");
    assert_eq!(
        SizeGauges::since(base),
        SizeGauges::active(3, a.approximate_size() + b.approximate_size())
    );

    a.clear().expect("clear");
    assert_eq!(
        SizeGauges::since(base),
        SizeGauges::active(1, b.approximate_size())
    );

    drop(b);
    assert_eq!(SizeGauges::since(base), SizeGauges::active(0, 0));
    drop(a);
    assert_eq!(SizeGauges::since(base), SizeGauges::active(0, 0));
}

#[test]
fn a_read_finds_a_row_while_failed_flushes_put_it_back() {
    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();
    mt.put(&realm, b"row", b"v").expect("put");

    std::thread::scope(|scope| {
        let flusher = scope.spawn(|| {
            for _ in 0..200_000 {
                mt.flush_streaming(|_| Err(StorageError::HotTierFull))
                    .expect_err("the flush fails");
            }
        });
        while !flusher.is_finished() {
            assert!(mt.get_entry(&realm, b"row").is_some(), "the row is stored");
        }
    });
}
