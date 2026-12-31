use super::*;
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
