use super::*;
use crate::core::panic_under;

const WRITES: u32 = 400;

fn key(i: u32) -> Vec<u8> {
    format!("k{i}").into_bytes()
}

fn small_memtable(dir: &std::path::Path) -> EmbeddedStorageEngine {
    let mut config = StorageConfig::test_config(dir.to_path_buf());
    config.memtable_config.flush_threshold_bytes = 20_000;
    EmbeddedStorageEngine::open(config).expect("open")
}

type Poison = fn(&EmbeddedStorageEngine);

#[test]
fn a_panic_that_can_leave_a_write_half_done_refuses_every_later_write() {
    let locks: [(&str, Poison); 3] = [
        ("flush", |e| panic_under(&e.files.manifest)),
        ("memtable", |e| e.active_memtable.panic_under_its_lock()),
        ("key file", |e| e.key_registry.panic_under_its_file_lock()),
    ];
    for (name, poison) in locks {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let engine = small_memtable(dir.path());
        engine.put(&realm, b"before", b"1").expect("put");
        assert!(!engine.is_write_fenced(), "{name}");

        poison(&engine);

        assert!(engine.is_write_fenced(), "{name}: /readyz must say it");
        for i in 0..WRITES {
            let refused = match i % 4 {
                0 => engine.put(&realm, &key(i), b"x"),
                1 => engine.put_batch(&realm, &[(key(i), b"x".to_vec())]),
                2 => engine.put_if_absent(&realm, &key(i), b"x").map(|_| ()),
                _ => engine.increment_u64(&realm, &key(i)).map(|_| ()),
            };
            assert!(
                matches!(refused, Err(StorageError::Io(_))),
                "{name}: write {i}: {refused:?}"
            );
        }
        let hidden = |engine: &EmbeddedStorageEngine| {
            (0..WRITES).all(|i| engine.get(&realm, &key(i)).expect("get").is_none())
        };
        assert!(hidden(&engine), "{name}: a refused write is visible");
        assert_eq!(
            engine.get(&realm, b"before").expect("get"),
            Some(b"1".to_vec()),
            "{name}: reads go on"
        );
        drop(engine);

        let engine = small_memtable(dir.path());
        assert!(hidden(&engine), "{name}: a refused write came back");
        engine.put(&realm, b"after", b"1").expect("a restart helps");
    }
}

#[test]
fn a_panic_that_leaves_whole_data_stops_nothing() {
    let locks: [(&str, Poison); 4] = [
        ("realm keys", |e| e.key_registry.panic_under_its_keys()),
        ("compaction", |e| panic_under(&e.compaction_lock)),
        ("put if absent", |e| panic_under(&e.put_if_absent_lock)),
        ("counter", |e| panic_under(&e.counter_lock)),
    ];
    for (name, poison) in locks {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let engine = small_memtable(dir.path());

        poison(&engine);

        for i in 0..WRITES {
            engine
                .put(&realm, &key(i), &[7; 200])
                .unwrap_or_else(|e| panic!("{name}: write {i}: {e}"));
        }
        let claim = || engine.put_if_absent(&realm, b"claim", b"1").expect(name);
        assert_eq!([claim(), claim()], [true, false], "{name}");
        let count = || engine.increment_u64(&realm, b"count").expect(name);
        assert_eq!([count(), count()], [1, 2], "{name}");
        engine.flush_memtable().expect(name);
        engine.compact_ssts(2).expect(name);
        assert!(!engine.is_write_fenced(), "{name}");
    }
}

#[test]
fn a_panic_under_a_hot_tier_lock_does_not_keep_an_old_value() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let engine = small_memtable(dir.path());
    engine.put(&realm, b"user", b"active").expect("put");
    engine.flush_memtable().expect("flush");
    for _ in 0..2 {
        engine.get(&realm, b"user").expect("get");
    }
    assert_eq!(
        engine.hot_tier.get(&realm, b"user").as_deref(),
        Some(b"active".as_slice()),
        "the value must be in the hot tier"
    );

    engine.hot_tier.panic_under_every_lock();
    engine.put(&realm, b"user", b"disabled").expect("put");

    assert_eq!(
        engine.get(&realm, b"user").expect("get"),
        Some(b"disabled".to_vec())
    );
}

#[test]
fn a_write_that_is_in_the_log_is_acknowledged_when_the_flush_panicked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let engine = small_memtable(dir.path());
    engine
        .active_memtable
        .put(&realm, b"large", &vec![7; 30_000])
        .expect("a write that passed the check");
    assert!(engine.active_memtable.should_flush());

    panic_under(&engine.files.manifest);

    engine
        .flush_after_write()
        .expect("the write is durable and visible, so it must not be reported as failed");
    assert!(engine.is_write_fenced(), "the next write is refused");
}
