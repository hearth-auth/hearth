use super::*;

#[test]
fn count_prefix_zero_when_empty() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let count = engine.count_prefix(&realm, b"usr:", 10_000).expect("count");
    assert_eq!(count, 0);
}

#[test]
fn count_prefix_exact_count() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 7);
    let count = engine.count_prefix(&realm, b"usr:", 10_000).expect("count");
    assert_eq!(count, 7);
}

#[test]
fn count_prefix_caps_at_cap() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 20);
    let count = engine.count_prefix(&realm, b"usr:", 10).expect("count");
    assert_eq!(count, 10);
}

#[test]
fn count_prefix_cap_boundary_exact() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 10);
    let count = engine.count_prefix(&realm, b"usr:", 10).expect("count");
    assert_eq!(count, 10);
}

#[test]
fn count_prefix_realm_isolation() {
    let (_dir, engine) = setup_engine();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();
    put_prefixed(&engine, &realm_a, "usr:", 5);
    put_prefixed(&engine, &realm_b, "usr:", 99);
    let count = engine
        .count_prefix(&realm_a, b"usr:", 10_000)
        .expect("count");
    assert_eq!(count, 5);
}

#[test]
fn scan_prefix_paged_offset_zero() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 15);
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 0, 5, 10_000)
        .expect("paged scan");
    assert_eq!(total, 15);
    assert_eq!(window.len(), 5);
}

#[test]
fn scan_prefix_paged_offset_mid() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 15);
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 10, 5, 10_000)
        .expect("paged scan");
    assert_eq!(total, 15);
    assert_eq!(window.len(), 5);
}

#[test]
fn scan_prefix_paged_offset_past_end() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 5);
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 100, 10, 10_000)
        .expect("paged scan");
    assert_eq!(total, 5, "total still reflects full count");
    assert!(window.is_empty(), "past-end offset returns no items");
}

#[test]
fn scan_prefix_paged_last_page_partial() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 7);
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 5, 10, 10_000)
        .expect("paged scan");
    assert_eq!(total, 7);
    assert_eq!(window.len(), 2);
}

#[test]
fn scan_prefix_paged_empty_store() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 0, 10, 10_000)
        .expect("paged scan on empty store");
    assert_eq!(total, 0);
    assert_eq!(window, [] as [crate::storage::ScanEntry; 0]);
}

#[test]
fn scan_prefix_paged_realm_isolation() {
    let (_dir, engine) = setup_engine();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();
    put_prefixed(&engine, &realm_a, "usr:", 3);
    put_prefixed(&engine, &realm_b, "usr:", 50);
    let (window, total) = engine
        .scan_prefix_paged(&realm_a, b"usr:", 0, 100, 10_000)
        .expect("paged scan");
    assert_eq!(total, 3);
    assert_eq!(window.len(), 3);
}

#[test]
fn scan_prefix_paged_total_is_capped() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 20);
    let cap = 10;
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 0, 5, cap)
        .expect("paged scan");
    assert_eq!(total, cap, "total must be capped at cap value");
    assert_eq!(window.len(), 5);
}

#[test]
fn scan_prefix_paged_window_carries_values() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    for i in 0..10u32 {
        let key = format!("usr:{i:04}");
        let val = format!("val-{i}");
        engine
            .put(&realm, key.as_bytes(), val.as_bytes())
            .expect("put");
    }
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 3, 4, 0)
        .expect("paged scan");
    assert_eq!(total, 10);
    assert_eq!(window.len(), 4);
    assert_eq!(window[0].key, b"usr:0003");
    assert_eq!(window[0].value, b"val-3");
    assert_eq!(window[3].key, b"usr:0006");
    assert_eq!(window[3].value, b"val-6");
}

#[test]
fn scan_prefix_paged_last_window_bounded_correctly() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    for i in 0..7u32 {
        engine
            .put(&realm, format!("usr:{i:04}").as_bytes(), b"v")
            .expect("put");
    }
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 5, 10, 0)
        .expect("paged scan");
    assert_eq!(total, 7);
    assert_eq!(window.len(), 2);
    assert_eq!(window[0].key, b"usr:0005");
    assert_eq!(window[1].key, b"usr:0006");
}

#[test]
fn count_prefix_cap_zero_means_uncapped() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    put_prefixed(&engine, &realm, "usr:", 12);
    let count = engine.count_prefix(&realm, b"usr:", 0).expect("count");
    assert_eq!(count, 12);
}

#[test]
fn scan_prefix_paged_cap_zero_reports_exact_total_above_default() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let n = 10_050usize;
    let puts: Vec<(Vec<u8>, Vec<u8>)> = (0..n)
        .map(|i| (format!("usr:{i:06}").into_bytes(), b"v".to_vec()))
        .collect();
    engine
        .write_batch(&realm, &puts, &[])
        .expect("batch insert");
    let (window, total) = engine
        .scan_prefix_paged(&realm, b"usr:", 0, 25, 0)
        .expect("paged scan");
    assert_eq!(
        total, n as u64,
        "cap=0 must report the true total, not the 10k cap"
    );
    assert_eq!(window.len(), 25);
}

#[test]
fn a_conditional_batch_cannot_write_a_stored_count() {
    let (_dir, engine) = setup_engine();
    let realm = RealmId::generate();
    let prefix = crate::core::COUNTED_KEY_PREFIXES[0];
    let row = |n: u8| ([prefix, &[n]].concat(), vec![n]);
    let counter = crate::storage::key_count::counter_key(prefix);
    let forged = (counter.clone(), 99u64.to_le_bytes().to_vec());
    let write = |puts: &[(Vec<u8>, Vec<u8>)], deletes: &[Vec<u8>]| {
        let absent = [Precondition::absent(b"other".to_vec())];
        engine
            .write_batch_if(&realm, &absent, puts, deletes)
            .expect("write")
    };
    let count = || engine.count_prefix(&realm, prefix, 1_000).expect("count");

    assert!(write(&[row(1), row(2), row(3), forged], &[]));
    assert_eq!(count(), 3);
    assert!(write(&[], &[row(1).0, counter]));
    assert_eq!(count(), 2);
}

fn open_at(dir: &std::path::Path) -> EmbeddedStorageEngine {
    EmbeddedStorageEngine::open(StorageConfig::test_config(dir.to_path_buf())).expect("open")
}

fn store_of_the_previous_format_with_uncounted_rows(
    dir: &std::path::Path,
    realm: &RealmId,
) -> Vec<Vec<u8>> {
    let prefix = crate::core::COUNTED_KEY_PREFIXES[0];
    let keys: Vec<Vec<u8>> = (0..5u8).map(|n| [prefix, &[n]].concat()).collect();
    let engine = open_at(dir);
    for key in &keys[..3] {
        engine.put_without_count_for_test(realm, key, b"v");
    }
    engine.flush_memtable().expect("flush");
    for key in &keys[3..] {
        engine.put(realm, key, b"v").expect("put");
    }
    engine.delete(realm, &keys[0]).expect("delete");
    drop(engine);
    std::fs::remove_file(dir.join("MANIFEST")).expect("remove MANIFEST");
    std::fs::write(dir.join("FORMAT"), "hearth-store-format 6\n").expect("write FORMAT");
    keys
}

#[test]
fn the_upgrade_counts_the_rows_that_no_release_had_counted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let prefix = crate::core::COUNTED_KEY_PREFIXES[0];
    let keys = store_of_the_previous_format_with_uncounted_rows(dir.path(), &realm);
    let count =
        |engine: &EmbeddedStorageEngine| engine.count_prefix(&realm, prefix, 0).expect("count");

    let engine = open_at(dir.path());
    assert_eq!(count(&engine), 4);
    engine.delete(&realm, &keys[1]).expect("delete");
    assert_eq!(count(&engine), 3);
    drop(engine);

    assert_eq!(count(&open_at(dir.path())), 3, "after another start");
}
