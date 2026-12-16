use super::*;

fn realms_of(entries: &[(CompositeKey, MemtableValue)]) -> Vec<RealmId> {
    let mut realms: Vec<RealmId> = entries.iter().map(|(k, _)| k.realm_id().clone()).collect();
    realms.dedup();
    realms
}

fn edge_realms() -> Vec<RealmId> {
    [0_u128, 1, 2, 0x4000, 0x4001, u128::MAX - 1, u128::MAX]
        .into_iter()
        .map(|n| RealmId::new(Uuid::from_u128(n)))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn proptest_realm_ids_match_a_full_read(
        rows in prop::collection::vec((0..7_usize, 0..400_u32, any::<bool>()), 0..1_500),
        v3 in any::<bool>(),
    ) {
        let realms = edge_realms();
        let mut map = std::collections::BTreeMap::new();
        for (realm, key, tombstone) in rows {
            let value = if tombstone {
                MemtableValue::Tombstone
            } else {
                MemtableValue::Data(vec![b'v'; 120])
            };
            map.insert(
                CompositeKey::new(realms[realm].clone(), format!("k{key:05}").into_bytes()),
                value,
            );
        }
        let entries: Vec<_> = map.into_iter().collect();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("realms.sst");
        let (dek, enc) = test_encryption_context();
        write_either(v3, &path, &entries, 1, &dek, &enc);
        let reader = SstReader::open(&path, 1, &dek).expect("open");
        prop_assert_eq!(reader.realm_ids().expect("realm_ids"), realms_of(&entries));
    }
}

#[test]
fn realm_ids_across_partitions_reads_one_block_per_realm() {
    let realms = edge_realms();
    let mut entries = Vec::new();
    for realm in &realms {
        entries.extend(fixed_entries(realm, PARTITIONED_ROWS / 7));
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("partitioned-realms.sst");
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&path, 1, &dek).expect("open");
    assert!(
        partitions(&reader).len() >= 3,
        "precondition: {} partitions",
        partitions(&reader).len()
    );
    let blocks = data_blocks(&reader).len();

    let before = data_block_reads();
    assert_eq!(reader.realm_ids().expect("realm_ids"), realms);
    let reads = data_block_reads() - before;
    assert!(
        reads <= 2 * realms.len() as u64,
        "{reads} data blocks read for {} realms in a file of {blocks} blocks",
        realms.len()
    );
}

#[test]
fn a_metadata_caching_lookup_caches_filter_and_index_blocks_but_no_data_block() {
    let realm = RealmId::new(Uuid::from_u128(0x905));
    let entries = fixed_entries(&realm, PARTITIONED_ROWS);
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("metadata-caching.sst");
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&path, 1, &dek).expect("open");
    let decrypted_since = |before: [u64; 3]| {
        let after = block_decrypts();
        [0, 1, 2].map(|kind| after[kind] - before[kind])
    };
    let present = b"k012345";
    let absent = b"k012345-absent";
    let expected = Some(entries[12_345].1.clone());

    let before = block_decrypts();
    assert_eq!(
        reader
            .get_caching_metadata(&realm, present, KeyHashes::new(&realm, present))
            .expect("get"),
        expected
    );
    assert_eq!(decrypted_since(before), [1, 1, 1], "first lookup");

    let before = block_decrypts();
    assert_eq!(
        reader
            .get_caching_metadata(&realm, present, KeyHashes::new(&realm, present))
            .expect("get"),
        expected
    );
    assert_eq!(decrypted_since(before), [0, 0, 1], "second lookup");

    let before = block_decrypts();
    assert_eq!(
        reader
            .get_caching_metadata(&realm, absent, KeyHashes::new(&realm, absent))
            .expect("get"),
        None
    );
    assert_eq!(decrypted_since(before), [0, 0, 0], "absent key");
}

#[test]
fn realm_ids_of_a_v1_file() {
    let realms = edge_realms();
    let entries: Vec<_> = realms
        .iter()
        .flat_map(|realm| {
            [b"a".to_vec(), b"b".to_vec()].map(|key| {
                (
                    CompositeKey::new(realm.clone(), key),
                    MemtableValue::Data(b"v".to_vec()),
                )
            })
        })
        .collect();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v1.sst");
    let (dek, enc) = test_encryption_context();
    write_v1_manual(&path, &entries, 1, &dek, &enc);
    let reader = SstReader::open(&path, 1, &dek).expect("open");
    assert_eq!(reader.realm_ids().expect("realm_ids"), realms);
}
