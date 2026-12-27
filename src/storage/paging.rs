use std::ops::ControlFlow;

use crate::core::RealmId;
use crate::storage::{prefix_scan_end, ScanEntry, StorageEngine, StorageError};

pub(super) fn visit_collected_keys<E: StorageEngine + ?Sized>(
    engine: &E,
    realm_id: &RealmId,
    start: &[u8],
    end: &[u8],
    visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<(), StorageError> {
    for key in engine.scan_keys(realm_id, start, end)? {
        if visit(&key).is_break() {
            break;
        }
    }
    Ok(())
}

pub(super) fn count_prefix<E: StorageEngine + ?Sized>(
    engine: &E,
    realm_id: &RealmId,
    prefix: &[u8],
    cap: u64,
) -> Result<u64, StorageError> {
    if prefix.is_empty() {
        return Ok(0);
    }
    let end = prefix_scan_end(prefix);
    let mut n: u64 = 0;
    engine.visit_keys(realm_id, prefix, &end, &mut |_| {
        n += 1;
        if cap != 0 && n >= cap {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    Ok(if cap == 0 { n } else { n.min(cap) })
}

pub(super) fn scan_prefix_paged<E: StorageEngine + ?Sized>(
    engine: &E,
    realm_id: &RealmId,
    prefix: &[u8],
    offset: u64,
    limit: u32,
    cap: u64,
) -> Result<(Vec<ScanEntry>, u64), StorageError> {
    if prefix.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let prefix_end = prefix_scan_end(prefix);
    let after_window = offset.saturating_add(u64::from(limit));

    let mut n: u64 = 0;
    let mut window_start: Option<Vec<u8>> = None;
    let mut window_end: Option<Vec<u8>> = None;
    engine.visit_keys(realm_id, prefix, &prefix_end, &mut |key| {
        if n == offset {
            if limit > 0 {
                window_start = Some(key.to_vec());
            }
        } else if n == after_window {
            window_end = Some(key.to_vec());
        }
        n += 1;
        let window_known = limit == 0 || window_end.is_some();
        if window_known && cap != 0 && n >= cap {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    let total = if cap == 0 { n } else { n.min(cap) };

    let Some(window_start) = window_start else {
        return Ok((Vec::new(), total));
    };
    let window_end = window_end.as_deref().unwrap_or(&prefix_end);
    let mut window = engine.scan(realm_id, &window_start, window_end)?;
    window.truncate(limit as usize);
    Ok((window, total))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ops::ControlFlow;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::core::RealmId;
    use crate::storage::{ScanEntry, StorageEngine, StorageError};

    struct WalkOnlyStore {
        rows: BTreeMap<Vec<u8>, Vec<u8>>,
        largest_scan: AtomicUsize,
        scans: AtomicUsize,
        keys_walked: AtomicUsize,
    }

    impl WalkOnlyStore {
        fn with_keys(n: u32) -> Self {
            let rows = (0..n)
                .map(|i| (format!("usr:{i:08}").into_bytes(), i.to_le_bytes().to_vec()))
                .chain((0..10).map(|i| (format!("usx:{i}").into_bytes(), Vec::new())))
                .collect();
            Self {
                rows,
                largest_scan: AtomicUsize::new(0),
                scans: AtomicUsize::new(0),
                keys_walked: AtomicUsize::new(0),
            }
        }
    }

    impl StorageEngine for WalkOnlyStore {
        fn write_window(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }

        fn get(&self, _realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(self.rows.get(key).cloned())
        }

        fn put(&self, _: &RealmId, _: &[u8], _: &[u8]) -> Result<(), StorageError> {
            unreachable!("read-only fixture")
        }

        fn delete(&self, _: &RealmId, _: &[u8]) -> Result<(), StorageError> {
            unreachable!("read-only fixture")
        }

        fn scan(
            &self,
            _realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<ScanEntry>, StorageError> {
            let window: Vec<ScanEntry> = self
                .rows
                .range(start.to_vec()..end.to_vec())
                .map(|(key, value)| ScanEntry {
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect();
            self.scans.fetch_add(1, Ordering::SeqCst);
            self.largest_scan.fetch_max(window.len(), Ordering::SeqCst);
            Ok(window)
        }

        fn scan_keys(&self, _: &RealmId, _: &[u8], _: &[u8]) -> Result<Vec<Vec<u8>>, StorageError> {
            panic!("collected every key in the range instead of walking them")
        }

        fn visit_keys(
            &self,
            _realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
            visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
        ) -> Result<(), StorageError> {
            for key in self
                .rows
                .range(start.to_vec()..end.to_vec())
                .map(|(k, _)| k)
            {
                self.keys_walked.fetch_add(1, Ordering::SeqCst);
                if visit(key).is_break() {
                    break;
                }
            }
            Ok(())
        }

        fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
            Ok(Vec::new())
        }

        fn begin_snapshot_restore(&self, _: &str) -> Result<(), StorageError> {
            Ok(())
        }

        fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
            Ok(())
        }
    }

    fn key(i: u32) -> Vec<u8> {
        format!("usr:{i:08}").into_bytes()
    }

    fn keys(window: &[ScanEntry]) -> Vec<Vec<u8>> {
        window.iter().map(|e| e.key.clone()).collect()
    }

    #[test]
    fn a_page_counts_the_total_without_collecting_the_keys() {
        let store = WalkOnlyStore::with_keys(100_000);
        let realm = RealmId::generate();

        let (window, total) = store
            .scan_prefix_paged(&realm, b"usr:", 0, 200, 0)
            .expect("page");

        assert_eq!(total, 100_000, "cap 0 reports the exact total");
        assert_eq!(keys(&window), (0..200).map(key).collect::<Vec<_>>());
        assert_eq!(
            store.largest_scan.load(Ordering::SeqCst),
            200,
            "the value scan reads the page, not the prefix"
        );
    }

    #[test]
    fn a_page_starts_its_value_scan_at_the_offset() {
        let store = WalkOnlyStore::with_keys(1_000);
        let realm = RealmId::generate();

        let (window, total) = store
            .scan_prefix_paged(&realm, b"usr:", 990, 200, 0)
            .expect("last page");

        assert_eq!(total, 1_000);
        assert_eq!(keys(&window), (990..1_000).map(key).collect::<Vec<_>>());
        assert_eq!(store.largest_scan.load(Ordering::SeqCst), 10);
    }

    #[test]
    fn a_page_past_the_end_reads_no_values() {
        let store = WalkOnlyStore::with_keys(1_000);
        let realm = RealmId::generate();

        let (window, total) = store
            .scan_prefix_paged(&realm, b"usr:", 5_000, 200, 0)
            .expect("page past the end");

        assert_eq!(keys(&window), Vec::<Vec<u8>>::new(), "no rows past the end");
        assert_eq!(total, 1_000);
        assert_eq!(store.scans.load(Ordering::SeqCst), 0, "no value scan");
    }

    #[test]
    fn a_zero_limit_page_is_empty_and_still_counts() {
        let store = WalkOnlyStore::with_keys(1_000);
        let realm = RealmId::generate();

        let (window, total) = store
            .scan_prefix_paged(&realm, b"usr:", 0, 0, 0)
            .expect("empty page");

        assert_eq!(keys(&window), Vec::<Vec<u8>>::new());
        assert_eq!(total, 1_000);
        assert_eq!(store.scans.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_capped_total_stops_walking_at_the_cap() {
        let store = WalkOnlyStore::with_keys(100_000);
        let realm = RealmId::generate();

        let (window, total) = store
            .scan_prefix_paged(&realm, b"usr:", 0, 200, 1_000)
            .expect("capped page");

        assert_eq!(total, 1_000);
        assert_eq!(window.len(), 200);
        assert_eq!(store.keys_walked.load(Ordering::SeqCst), 1_000);
    }

    #[test]
    fn a_capped_total_still_walks_to_a_page_beyond_the_cap() {
        let store = WalkOnlyStore::with_keys(5_000);
        let realm = RealmId::generate();

        let (window, total) = store
            .scan_prefix_paged(&realm, b"usr:", 2_000, 100, 1_000)
            .expect("page beyond the cap");

        assert_eq!(total, 1_000, "the reported total is capped");
        assert_eq!(keys(&window), (2_000..2_100).map(key).collect::<Vec<_>>());
    }

    #[test]
    fn count_prefix_walks_keys_and_stops_at_the_cap() {
        let store = WalkOnlyStore::with_keys(100_000);
        let realm = RealmId::generate();

        assert_eq!(
            store.count_prefix(&realm, b"usr:", 0).expect("count"),
            100_000
        );
        store.keys_walked.store(0, Ordering::SeqCst);
        assert_eq!(store.count_prefix(&realm, b"usr:", 10).expect("count"), 10);
        assert_eq!(store.keys_walked.load(Ordering::SeqCst), 10);
        assert_eq!(store.count_prefix(&realm, b"", 0).expect("count"), 0);
    }

    #[derive(Default)]
    struct OnlyWhatIsRequired(std::sync::Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);

    impl StorageEngine for OnlyWhatIsRequired {
        fn write_window(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }

        fn get(&self, _: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(self.0.lock().expect("rows").get(key).cloned())
        }

        fn put(&self, _: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            let mut rows = self.0.lock().expect("rows");
            rows.insert(key.to_vec(), value.to_vec());
            Ok(())
        }

        fn delete(&self, _: &RealmId, key: &[u8]) -> Result<(), StorageError> {
            self.0.lock().expect("rows").remove(key);
            Ok(())
        }

        fn scan(
            &self,
            _: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<ScanEntry>, StorageError> {
            let rows = self.0.lock().expect("rows");
            let window = rows.range(start.to_vec()..end.to_vec());
            Ok(window
                .map(|(key, value)| ScanEntry {
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect())
        }

        fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
            Ok(Vec::new())
        }

        fn begin_snapshot_restore(&self, _: &str) -> Result<(), StorageError> {
            Ok(())
        }

        fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
            Ok(())
        }
    }

    #[test]
    fn an_engine_with_only_the_required_methods_does_every_other_one() {
        use crate::storage::{InTimeWrite, Precondition, RowWrite};

        let store = OnlyWhatIsRequired::default();
        let realm = RealmId::generate();
        let row = |key: &str, value: &str| (key.as_bytes().to_vec(), value.as_bytes().to_vec());
        let get = |key: &str| store.get_uncached(&realm, key.as_bytes()).expect("get");
        let is = |value: &str| Some(value.as_bytes().to_vec());

        store.put_node_local(&realm, b"a", b"1").expect("put");
        store.put_batch(&realm, &[row("b", "2")]).expect("batch");
        store
            .write_batch(&realm, &[row("c", "3")], &[b"b".to_vec()])
            .expect("write batch");
        assert_eq!([get("a"), get("b"), get("c")], [is("1"), None, is("3")]);

        let keys = store.scan_keys(&realm, b"a", b"z").expect("keys");
        assert_eq!(keys, [b"a", b"c"]);
        let mut walked = Vec::new();
        store
            .visit_keys(&realm, b"a", b"z", &mut |key| {
                walked.push(key.to_vec());
                ControlFlow::Continue(())
            })
            .expect("visit keys");
        assert_eq!(walked, keys);
        let mut values = Vec::new();
        store
            .visit_entries(&realm, b"a", b"z", &mut |_, value| {
                values.push(value.to_vec());
                ControlFlow::Continue(())
            })
            .expect("visit entries");
        assert_eq!(values, [b"1", b"3"]);

        store.delete_node_local(&realm, b"a").expect("delete");
        let claim = |value| store.put_if_absent(&realm, b"a", value).expect("claim");
        assert_eq!([claim(b"4"), claim(b"5")], [true, false]);
        assert_eq!(get("a"), is("4"));
        let guarded = |guard: &[u8]| {
            let rows = [row("d", "6")];
            let handle = store.enqueue_batch_if_absent(&realm, guard, b"g", &rows);
            handle.expect("enqueue").is_some()
        };
        assert!(!guarded(b"a"));
        assert_eq!(get("d"), None);
        assert!(guarded(b"guard"));
        assert_eq!([get("guard"), get("d")], [is("g"), is("6")]);

        let head = |value: &str| Precondition::unchanged(b"a".to_vec(), value.as_bytes().to_vec());
        let chained = |expected| {
            let handle = store.enqueue_audit_batch(&realm, &head(expected), &[row("e", "7")]);
            handle.expect("enqueue").is_some()
        };
        assert!(!chained("other"));
        assert_eq!(get("e"), None);
        assert!(chained("4"));
        assert_eq!(get("e"), is("7"));

        let puts = [row("f", "8")];
        let rows = RowWrite {
            puts: &puts,
            ..RowWrite::default()
        };
        assert!(RowWrite::default().is_empty());
        assert!(!rows.is_empty(), "a write without rows is skipped");
        let in_time = |answer: bool| {
            let written = store.write_batch_in_time(&realm, rows, &move || answer);
            written.expect("write")
        };
        assert_eq!((in_time(false), get("f")), (InTimeWrite::TooLate, None));
        assert_eq!((in_time(true), get("f")), (InTimeWrite::Written, is("8")));

        let count = || store.increment_u64(&realm, b"n").expect("increment");
        assert_eq!([count(), count(), count()], [1, 2, 3]);
        assert!(!store.is_write_fenced());
        assert!(!store.is_disk_full());
        assert!(!store.is_a_quarter_of_the_disk_reserve_used());
    }
}
