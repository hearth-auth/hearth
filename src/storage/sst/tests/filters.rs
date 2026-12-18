use super::*;

#[test]
fn may_contain_prunes_keys_outside_range() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("range.sst");
    let realm = RealmId::generate();

    let entries = vec![
        (
            CompositeKey::new(realm.clone(), b"key1".to_vec()),
            MemtableValue::Data(b"v1".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"key3".to_vec()),
            MemtableValue::Data(b"v3".to_vec()),
        ),
    ];
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

    assert!(!reader.may_contain(&realm, b"key0"), "below min pruned");
    assert!(!reader.may_contain(&realm, b"key9"), "above max pruned");
    assert!(reader.may_contain(&realm, b"key1"), "min boundary kept");
    assert!(reader.may_contain(&realm, b"key3"), "max boundary kept");
    assert!(reader.may_contain(&realm, b"key2"), "interior kept");

    let other = RealmId::generate();
    assert!(!reader.may_contain(&other, b"key2"));

    assert!(reader.get(&realm, b"key9").expect("get").is_none());
}

#[test]
fn empty_sst_never_contains_or_overlaps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("empty_range.sst");
    let entries: Vec<(CompositeKey, MemtableValue)> = vec![];
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

    let realm = RealmId::generate();
    assert!(!reader.may_contain(&realm, b"anything"));
    assert!(!reader.overlaps_range(&realm, b"a", b"z"));
}

#[test]
fn overlaps_range_prunes_disjoint_scan_windows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("scan_range.sst");
    let realm = RealmId::generate();

    let entries = vec![
        (
            CompositeKey::new(realm.clone(), b"key3".to_vec()),
            MemtableValue::Data(b"v3".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"key6".to_vec()),
            MemtableValue::Data(b"v6".to_vec()),
        ),
    ];
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

    assert!(!reader.overlaps_range(&realm, b"key0", b"key3"));
    assert!(!reader.overlaps_range(&realm, b"key7", b"key9"));
    assert!(reader.overlaps_range(&realm, b"key0", b"key4"));
    assert!(reader.overlaps_range(&realm, b"key5", b"key9"));

    assert_eq!(
        reader
            .range_scan(&realm, b"key7", b"key9")
            .expect("range_scan"),
        [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
    );
    assert_eq!(
        reader
            .range_scan(&realm, b"key0", b"zzz")
            .expect("range_scan")
            .len(),
        2
    );
}

#[test]
fn bloom_filter_unit_insert_and_query() {
    let realm = RealmId::generate();
    let entries: Vec<(CompositeKey, MemtableValue)> = (0u32..50)
        .map(|i| {
            let key = format!("k{i:04}").into_bytes();
            (
                CompositeKey::new(realm.clone(), key),
                MemtableValue::Data(vec![u8::try_from(i).expect("i < 50")]),
            )
        })
        .collect();

    let filter = BloomFilter::build(&entries);
    assert!(
        !filter.bits.is_empty(),
        "non-empty entry set must produce a filter"
    );

    for (key, _) in &entries {
        assert!(
            filter.might_contain(key.realm_id(), key.key()),
            "false negative for key {:?} — silent data loss",
            key.key()
        );
    }
}

#[test]
fn bloom_filter_rejects_different_realm_same_key_bytes() {
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    let hashes_a = bloom_hashes(&realm_a, b"shared-key");
    let hashes_b = bloom_hashes(&realm_b, b"shared-key");
    assert_ne!(
        hashes_a, hashes_b,
        "realm must participate in the bloom hash — identical key bytes in \
         different realms must not hash to the same probe positions"
    );

    let filter = BloomFilter::build(&[(
        CompositeKey::new(realm_a.clone(), b"shared-key".to_vec()),
        MemtableValue::Data(b"v".to_vec()),
    )]);
    assert!(
        filter.might_contain(&realm_a, b"shared-key"),
        "the inserted realm/key must never be a false negative"
    );
}

#[test]
fn bloom_filter_empty_entries_is_empty_and_permissive() {
    let filter = BloomFilter::build(&[]);
    assert_eq!(filter.bits, [] as [u8; 0]);
    let realm = RealmId::generate();
    assert!(filter.might_contain(&realm, b"any-key"));
}

#[test]
fn bloom_filter_survives_sst_write_and_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("bloom_reopen.sst");
    let realm = RealmId::generate();

    let entries: Vec<(CompositeKey, MemtableValue)> = (0u32..200)
        .map(|i| {
            let key = format!("user:{i:08}").into_bytes();
            (
                CompositeKey::new(realm.clone(), key),
                MemtableValue::Data(vec![42u8; 16]),
            )
        })
        .collect();

    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("reopen");

    assert!(
        !partitions(&reader).is_empty() && partitions(&reader).iter().all(|p| p.filter.is_some()),
        "every partition of a new SST must have its Bloom filter after reopen"
    );

    for (key, _) in &entries {
        assert!(
            reader
                .get(key.realm_id(), key.key())
                .expect("get")
                .is_some(),
            "bloom filter false negative after reopen for key {:?}",
            key.key()
        );
    }
    assert!(reader
        .get(&realm, b"totally-absent")
        .expect("get")
        .is_none());
}

#[test]
fn sst_get_bloom_rejects_wrong_realm_without_false_negative() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("reject.sst");
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    let entries = vec![(
        CompositeKey::new(realm_a.clone(), b"key1".to_vec()),
        MemtableValue::Data(b"value".to_vec()),
    )];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

    assert!(reader.get(&realm_a, b"key1").expect("get").is_some());
    assert!(reader.get(&realm_b, b"key1").expect("get").is_none());
}

proptest! {
    #[test]
    fn proptest_bloom_no_false_negatives(
        keys in prop::collection::vec(
            prop::collection::vec(any::<u8>(), 1..64usize),
            1..200usize,
        )
    ) {
        let realm = RealmId::generate();
        let entries: Vec<(CompositeKey, MemtableValue)> = keys
            .into_iter()
            .map(|key| (CompositeKey::new(realm.clone(), key), MemtableValue::Data(vec![0u8])))
            .collect();

        let filter = BloomFilter::build(&entries);
        for (ck, _) in &entries {
            prop_assert!(
                filter.might_contain(ck.realm_id(), ck.key()),
                "false negative for key {:?}",
                ck.key()
            );
        }
    }
}
