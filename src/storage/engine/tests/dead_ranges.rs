use super::*;
use crate::storage::dead_ranges::MEANWHILE;
use crate::storage::key_merge::DEAD_KEYS_PASSED;

const DEAD_ROWS: usize = 3_000;
const PREFIX: &[u8] = b"outbox:";
const END: &[u8] = b"outbox;";

fn outbox_key(i: usize) -> Vec<u8> {
    format!("outbox:{i:05}").into_bytes()
}

fn engine_with_dead_rows() -> (tempfile::TempDir, EmbeddedStorageEngine, RealmId) {
    let (dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let puts: Vec<_> = (0..DEAD_ROWS)
        .map(|i| (outbox_key(i), b"v".to_vec()))
        .collect();
    let deletes: Vec<_> = (0..DEAD_ROWS).map(outbox_key).collect();
    engine.put_batch(&realm, &puts).expect("puts");
    engine.flush_memtable().expect("flush");
    engine
        .write_batch(&realm, &[], &deletes)
        .expect("write the deletes");
    engine.flush_memtable().expect("flush");
    (dir, engine, realm)
}

fn walk(engine: &EmbeddedStorageEngine, realm: &RealmId) -> (Vec<Vec<u8>>, u64) {
    DEAD_KEYS_PASSED.set(0);
    let keys = visited_keys(engine, realm, PREFIX, END);
    (keys, DEAD_KEYS_PASSED.get())
}

#[test]
fn a_repeated_walk_of_a_range_does_not_pass_its_deleted_rows_again() {
    let (_dir, engine, realm) = engine_with_dead_rows();
    assert_eq!(walk(&engine, &realm), (vec![], DEAD_ROWS as u64));
    assert_eq!(walk(&engine, &realm), (vec![], 0));
}

#[test]
fn a_walk_finds_the_rows_written_after_the_range_was_noted_as_dead() {
    let (_dir, engine, realm) = engine_with_dead_rows();
    walk(&engine, &realm);

    for (i, flush) in [(7, false), (DEAD_ROWS + 1, true)] {
        engine.put(&realm, &outbox_key(i), b"v").expect("put");
        if flush {
            engine.flush_memtable().expect("flush");
        }
    }
    let live = vec![outbox_key(7), outbox_key(DEAD_ROWS + 1)];
    assert_eq!(walk(&engine, &realm), (live.clone(), 0));
    assert_eq!(walk(&engine, &realm), (live, 0));

    engine.delete(&realm, &outbox_key(7)).expect("delete");
    assert_eq!(
        walk(&engine, &realm),
        (vec![outbox_key(DEAD_ROWS + 1)], 1),
        "only the new tombstone is passed"
    );
}

#[test]
fn a_file_with_a_live_row_stays_in_every_walk() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let puts: Vec<_> = (0..DEAD_ROWS)
        .map(|i| (outbox_key(i), b"v".to_vec()))
        .collect();
    let deletes: Vec<_> = (1..DEAD_ROWS).map(outbox_key).collect();
    engine.put_batch(&realm, &puts).expect("puts");
    engine.flush_memtable().expect("flush");
    engine.write_batch(&realm, &[], &deletes).expect("deletes");
    engine.flush_memtable().expect("flush");
    for _ in 0..3 {
        assert_eq!(walk(&engine, &realm).0, vec![outbox_key(0)]);
    }
}

#[test]
fn a_compaction_of_noted_files_brings_no_deleted_row_back() {
    let (_dir, engine, realm) = engine_with_dead_rows();
    walk(&engine, &realm);
    for _ in 0..3 {
        engine.put(&realm, b"other", b"v").expect("put");
        engine.flush_memtable().expect("flush");
    }
    engine.compact_partial().expect("partial");
    assert_eq!(walk(&engine, &realm).0, Vec::<Vec<u8>>::new());
    engine.compact_ssts(2).expect("full");
    assert_eq!(walk(&engine, &realm), (vec![], 0));
}

fn meanwhile(
    engine: &Arc<EmbeddedStorageEngine>,
    run: impl FnOnce(&EmbeddedStorageEngine) + 'static,
) {
    let engine = Arc::clone(engine);
    MEANWHILE.set(Some(Box::new(move || run(&engine))));
}

#[test]
fn a_walk_while_a_flush_ends_hides_no_row() {
    let (_dir, engine, realm) = engine_with_dead_rows();
    let engine = Arc::new(engine);
    engine.put(&realm, &outbox_key(7), b"v").expect("put");
    let during = realm.clone();
    meanwhile(&engine, move |engine| {
        assert_eq!(walk(engine, &during).0, vec![outbox_key(7)]);
    });

    engine.flush_memtable().expect("flush");

    assert!(MEANWHILE.take().is_none(), "the walk ran in the flush");
    assert_eq!(walk(&engine, &realm).0, vec![outbox_key(7)]);
}

#[test]
fn a_row_written_and_flushed_while_a_walk_starts_stays_in_later_walks() {
    let (_dir, engine, realm) = engine_with_dead_rows();
    let engine = Arc::new(engine);
    engine.delete(&realm, &outbox_key(7)).expect("delete");
    let during = realm.clone();
    meanwhile(&engine, move |engine| {
        engine.flush_memtable().expect("flush the deleted row");
        engine.put(&during, &outbox_key(7), b"v").expect("put");
        engine.flush_memtable().expect("flush the new row");
    });

    walk(&engine, &realm);

    assert!(MEANWHILE.take().is_none(), "the flushes ran in the walk");
    assert_eq!(walk(&engine, &realm).0, vec![outbox_key(7)]);
}
