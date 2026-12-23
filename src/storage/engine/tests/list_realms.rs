use super::*;
use crate::storage::sst;

#[test]
fn list_realms_empty_engine_returns_empty() {
    let (_dir, engine) = setup_engine();
    let realms = engine.list_realms().expect("list_realms");
    assert!(realms.is_empty(), "fresh engine must report no realms");
}

#[test]
fn list_realms_returns_written_realms() {
    let (_dir, engine) = setup_engine();
    let r1 = RealmId::generate();
    let r2 = RealmId::generate();

    engine.put(&r1, b"k1", b"v1").expect("put r1");
    engine.put(&r2, b"k2", b"v2").expect("put r2");

    let mut realms = engine.list_realms().expect("list_realms");
    realms.sort();
    let mut expected = vec![r1.clone(), r2.clone()];
    expected.sort();
    assert_eq!(
        realms, expected,
        "list_realms must include all written realms"
    );
}

#[test]
fn list_realms_includes_tombstone_only_realms() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    engine.put(&realm, b"k", b"v").expect("put");
    engine.delete(&realm, b"k").expect("delete");

    let realms = engine.list_realms().expect("list_realms");
    assert!(
        realms.contains(&realm),
        "a tombstone-only realm must still appear in list_realms"
    );
}

#[test]
fn list_realms_sees_data_in_sst_after_flush() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::test_config(dir.path().to_path_buf());
    config.memtable_config.flush_threshold_bytes = 1;
    let engine = EmbeddedStorageEngine::open(config).expect("open");

    let r1 = RealmId::generate();
    let r2 = RealmId::generate();
    engine.put(&r1, b"k1", b"v1").expect("put r1");
    engine.put(&r2, b"k2", b"v2").expect("put r2");

    let mut realms = engine.list_realms().expect("list_realms after sst flush");
    realms.sort();
    let mut expected = vec![r1.clone(), r2.clone()];
    expected.sort();
    assert_eq!(
        realms, expected,
        "list_realms must include realms whose data flushed to SST files"
    );
}

fn write_one_big_and_three_small_realms(engine: &EmbeddedStorageEngine) -> Vec<RealmId> {
    let big = RealmId::new(uuid::Uuid::from_bytes([0x40; 16]));
    let small = [
        RealmId::new(uuid::Uuid::from_bytes([0x10; 16])),
        RealmId::new(uuid::Uuid::from_bytes([0x80; 16])),
        RealmId::new(uuid::Uuid::from_bytes([0xff; 16])),
    ];
    let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..4_000_u32)
        .map(|i| (format!("user:{i:08}").into_bytes(), vec![b'x'; 200]))
        .collect();
    engine.put_batch(&big, &rows).expect("put the big realm");
    for realm in &small {
        engine.put(realm, b"k", b"v").expect("put a small realm");
    }
    engine
        .delete(&small[2], b"k")
        .expect("tombstone-only realm");
    engine.flush_memtable().expect("flush");

    let before = sst::data_block_reads();
    let end = keys_end(b"user:");
    assert_eq!(
        engine.scan(&big, b"user:", &end).expect("scan").len(),
        4_000
    );
    let realm_blocks = sst::data_block_reads() - before;
    assert!(
        realm_blocks >= 100,
        "the big realm should span many data blocks, read {realm_blocks}"
    );

    let mut expected = vec![big];
    expected.extend(small);
    expected.sort();
    expected
}

fn assert_list_realms_reads_one_block_per_realm(storage: &dyn StorageEngine, expected: &[RealmId]) {
    let before = sst::data_block_reads();
    let mut realms = storage.list_realms().expect("list_realms");
    let reads = sst::data_block_reads() - before;
    realms.sort();
    assert_eq!(realms, expected, "every realm in the SST, and only those");
    assert!(
        reads <= 2 * expected.len() as u64,
        "list_realms read {reads} data blocks for {} realms",
        expected.len()
    );
}

#[test]
fn list_realms_reads_one_block_per_realm_not_every_record() {
    let (_dir, engine) = setup_engine();
    let expected = write_one_big_and_three_small_realms(&engine);
    assert_list_realms_reads_one_block_per_realm(&engine, &expected);
}

#[test]
fn snapshot_list_realms_reads_one_block_per_realm_not_every_record() {
    let (_dir, engine) = setup_engine();
    let expected = write_one_big_and_three_small_realms(&engine);
    let snapshot = engine
        .read_snapshot()
        .expect("snapshot")
        .expect("the embedded engine makes snapshots");
    assert_list_realms_reads_one_block_per_realm(&*snapshot, &expected);
}

fn keys_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    end
}
