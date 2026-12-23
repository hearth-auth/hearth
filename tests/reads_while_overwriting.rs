use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const OVERWRITES: u64 = 60_000;
const FLUSH_AT: usize = 1 << 20;
const READERS: usize = 3;
const KEYS: [&[u8]; 4] = [b"row:a", b"row:b", b"row:c", b"row:d"];
const END: &[u8] = b"row;";

type Read = fn(&EmbeddedStorageEngine, &RealmId) -> Vec<u64>;

fn holds_an_sst(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir)
        .expect("read dir")
        .any(|entry| entry.expect("entry").path().extension() == Some("sst".as_ref()))
}

fn number(value: &[u8]) -> u64 {
    u64::from_be_bytes(value.try_into().expect("eight bytes"))
}

fn assert_no_read_goes_back(flush_first: bool, read: Read) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.set_memtable_flush_bytes(FLUSH_AT);
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    let write_all = |n: u64| {
        let rows: Vec<_> = KEYS
            .iter()
            .map(|key| (key.to_vec(), n.to_be_bytes().to_vec()))
            .collect();
        engine.put_batch(&realm, &rows).expect("overwrite");
    };
    write_all(1);
    if flush_first {
        engine
            .put(&realm, b"filler", &vec![0; FLUSH_AT])
            .expect("fill the memtable");
        assert!(holds_an_sst(dir.path()), "the first values are flushed");
        write_all(2);
    }

    let acknowledged = AtomicU64::new(if flush_first { 2 } else { 1 });
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let readers: Vec<_> = (0..READERS)
            .map(|_| {
                scope.spawn(|| {
                    let (mut reads, mut wrong) = (0_u64, 0_u64);
                    while !done.load(Ordering::Acquire) {
                        let oldest_allowed = acknowledged.load(Ordering::Acquire);
                        let seen = read(&engine, &realm);
                        reads += 1;
                        wrong += u64::from(
                            seen.len() != KEYS.len() || seen.iter().any(|n| *n < oldest_allowed),
                        );
                    }
                    (reads, wrong)
                })
            })
            .collect();
        for n in 3..OVERWRITES {
            write_all(n);
            acknowledged.store(n, Ordering::Release);
        }
        done.store(true, Ordering::Release);
        for reader in readers {
            let (reads, wrong) = reader.join().expect("reader");
            assert!(reads > 0, "a reader never ran");
            assert_eq!(wrong, 0, "of {reads} reads");
        }
    });
}

fn get(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<u64> {
    KEYS.iter()
        .filter_map(|key| engine.get(realm, key).expect("get"))
        .map(|value| number(&value))
        .collect()
}

fn get_uncached(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<u64> {
    KEYS.iter()
        .filter_map(|key| engine.get_uncached(realm, key).expect("get"))
        .map(|value| number(&value))
        .collect()
}

fn scan(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<u64> {
    let rows = engine.scan(realm, KEYS[0], END).expect("scan");
    rows.iter().map(|row| number(&row.value)).collect()
}

fn visit(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<u64> {
    let mut seen = Vec::new();
    engine
        .visit_entries(realm, KEYS[0], END, &mut |_, value| {
            seen.push(number(value));
            std::ops::ControlFlow::Continue(())
        })
        .expect("visit");
    seen
}

fn count(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<u64> {
    let rows = engine.count_prefix(realm, b"row:", 0).expect("count");
    (0..rows).map(|_| u64::MAX).collect()
}

fn keys(engine: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<u64> {
    let rows = engine.scan_keys(realm, KEYS[0], END).expect("keys");
    rows.iter().map(|_| u64::MAX).collect()
}

#[test]
fn a_get_sees_the_last_acknowledged_value_while_the_row_is_overwritten() {
    assert_no_read_goes_back(false, get);
    assert_no_read_goes_back(true, get);
}

#[test]
fn an_uncached_get_sees_the_last_acknowledged_value_while_the_row_is_overwritten() {
    assert_no_read_goes_back(false, get_uncached);
    assert_no_read_goes_back(true, get_uncached);
}

#[test]
fn a_scan_sees_the_last_acknowledged_values_while_the_rows_are_overwritten() {
    assert_no_read_goes_back(false, scan);
    assert_no_read_goes_back(true, scan);
}

#[test]
fn a_visit_sees_the_last_acknowledged_values_while_the_rows_are_overwritten() {
    assert_no_read_goes_back(false, visit);
    assert_no_read_goes_back(true, visit);
}

#[test]
fn a_count_stays_the_same_while_the_rows_are_overwritten() {
    assert_no_read_goes_back(false, count);
    assert_no_read_goes_back(false, keys);
}

#[test]
fn a_deleted_row_does_not_come_back_while_it_is_deleted_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.set_memtable_flush_bytes(FLUSH_AT);
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    let realm = RealmId::generate();
    engine.put(&realm, KEYS[0], b"old").expect("put");
    engine
        .put(&realm, b"filler", &vec![0; FLUSH_AT])
        .expect("fill the memtable");
    assert!(holds_an_sst(dir.path()), "the old row is flushed");
    engine.delete(&realm, KEYS[0]).expect("delete");

    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut came_back = 0_u64;
            while !done.load(Ordering::Acquire) {
                let row = engine.get(&realm, KEYS[0]).expect("get");
                let rows = engine.scan(&realm, KEYS[0], END).expect("scan");
                came_back += u64::from(row.is_some() || !rows.is_empty());
            }
            came_back
        });
        for _ in 0..OVERWRITES {
            engine.delete(&realm, KEYS[0]).expect("delete again");
        }
        done.store(true, Ordering::Release);
        assert_eq!(reader.join().expect("reader"), 0);
    });
}
