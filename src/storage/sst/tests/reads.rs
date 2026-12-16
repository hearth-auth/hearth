use super::*;

#[test]
fn data_block_entries_sort_and_search_as_composite_keys() {
    let realms = [
        RealmId::new(Uuid::from_bytes([0x00; 16])),
        RealmId::new(Uuid::from_bytes([
            0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
        ])),
        RealmId::new(Uuid::from_bytes([0x80; 16])),
        RealmId::new(Uuid::from_bytes([0xff; 16])),
    ];
    let keys: [&[u8]; 5] = [b"", b"a", b"a\x00", b"ab", b"b"];
    let mut entries: Vec<(CompositeKey, MemtableValue)> = realms
        .iter()
        .flat_map(|realm| {
            keys.iter().enumerate().map(move |(i, key)| {
                let value = if i % 2 == 0 {
                    MemtableValue::Data(key.to_vec())
                } else {
                    MemtableValue::Tombstone
                };
                (CompositeKey::new(realm.clone(), key.to_vec()), value)
            })
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let block = DataBlock::from_entries(&entries);

    assert_eq!(block.len(), entries.len());
    for (i, (key, value)) in entries.iter().enumerate() {
        let entry = block.entry(i).expect("entry");
        assert_eq!(
            entry.into_owned(),
            (key.clone(), value.clone()),
            "entry {i}"
        );
        for (other, _) in &entries {
            assert_eq!(
                entry.cmp_composite(other),
                key.cmp(other),
                "{key:?} against {other:?}"
            );
        }
        assert_eq!(block.lower_bound(key.realm_id(), key.key()), i);
        assert_eq!(
            block
                .find(key.realm_id(), key.key())
                .map(|e| e.memtable_value()),
            Some(value.clone())
        );
    }
    let absent = RealmId::new(Uuid::from_bytes([0x40; 16]));
    assert!(block.find(&absent, b"a").is_none());
    assert_eq!(block.lower_bound(&absent, b"a"), 2 * keys.len());
}

#[test]
fn flush_memtable_to_sst_produces_valid_format() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("test.sst");

    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"key1", b"value1").expect("put");
    mt.put(&realm, b"key2", b"value2").expect("put");
    mt.put(&realm, b"key3", b"value3").expect("put");

    let entries = mt.iter_all();
    let (dek, enc_header) = test_encryption_context();
    let metadata =
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    assert_eq!(metadata.entry_count, 3);
    assert!(metadata.file_size > 0);

    let raw = std::fs::read(&sst_path).expect("read file");
    assert!(raw.len() >= TOTAL_HEADER_SIZE);
    assert_eq!(&raw[0..4], b"HSS4", "new SSTs must use V4 magic");
    assert_eq!(u32::from_le_bytes(raw[4..8].try_into().expect("bytes")), 3);
}

#[test]
fn read_sst_matches_original_memtable_contents() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("test.sst");

    let mt = Memtable::new(MemtableConfig::default());
    let realm = RealmId::generate();

    mt.put(&realm, b"alpha", b"val-a").expect("put");
    mt.put(&realm, b"bravo", b"val-b").expect("put");
    mt.delete(&realm, b"charlie").expect("delete");
    mt.put(&realm, b"delta", b"val-d").expect("put");

    let original_entries = mt.iter_all();
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &original_entries, 1, &dek, &enc_header).expect("write_sst");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let read_entries = reader.iter_all().expect("iter_all");

    assert_eq!(read_entries.len(), original_entries.len());
    for (orig, read) in original_entries.iter().zip(read_entries.iter()) {
        assert_eq!(orig, read);
    }
}

#[test]
fn a_v4_reader_holds_only_its_partition_list_on_the_heap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (dek, enc_header) = test_encryption_context();
    let realm = RealmId::generate();
    let entries: Vec<(CompositeKey, MemtableValue)> = (0..20_000)
        .map(|i| {
            (
                CompositeKey::new(realm.clone(), format!("key-{i:08}").into_bytes()),
                MemtableValue::Data(vec![b'v'; 200]),
            )
        })
        .collect();
    let v4_path = dir.path().join("v4.sst");
    let v3_path = dir.path().join("v3.sst");
    SstWriter::write_sst(&v4_path, &entries, 1, &dek, &enc_header).expect("write v4");
    write_v3_for_test(&v3_path, &entries, 2, &dek, &enc_header);
    let v4 = SstReader::open(&v4_path, 1, &dek).expect("open v4");
    let v3 = SstReader::open(&v3_path, 2, &dek).expect("open v3");

    assert!(
        partitions(&v4).len() >= 2,
        "precondition: 4.7 MB of rows span several partitions"
    );
    assert!(
        v4.resident_bytes() < 4096,
        "a v4 reader of 20,000 rows holds {} bytes of heap",
        v4.resident_bytes()
    );
    let bloom_bytes = 20_000 * 10 / 8;
    assert!(
        v3.resident_bytes() > bloom_bytes,
        "a v3 reader reports {} bytes; its Bloom filter alone is {bloom_bytes}",
        v3.resident_bytes()
    );
    for (key, value) in entries.iter().step_by(997) {
        assert_eq!(
            v4.get(&realm, key.key()).expect("get v4").as_ref(),
            Some(value)
        );
        assert_eq!(
            v3.get(&realm, key.key()).expect("get v3").as_ref(),
            Some(value)
        );
    }
}

#[test]
fn empty_memtable_flush_produces_valid_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("empty.sst");

    let entries: Vec<(CompositeKey, MemtableValue)> = vec![];
    let (dek, enc_header) = test_encryption_context();
    let metadata =
        SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    assert_eq!(metadata.entry_count, 0);

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    assert_eq!(reader.entry_count(), 0);
    assert_eq!(
        reader.iter_all().expect("iter_all"),
        [] as [(
            crate::storage::memtable::CompositeKey,
            crate::storage::memtable::MemtableValue
        ); 0]
    );
}

#[test]
fn realm_isolation_in_reader() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("multi_realm.sst");

    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    let mt = Memtable::new(MemtableConfig::default());
    mt.put(&realm_a, b"a-key1", b"a-val1").expect("put");
    mt.put(&realm_a, b"a-key2", b"a-val2").expect("put");
    mt.put(&realm_b, b"b-key1", b"b-val1").expect("put");

    let entries = mt.iter_all();
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

    let a_entries = reader.iter_realm(&realm_a).expect("iter_realm");
    assert_eq!(a_entries.len(), 2);
    for (k, _) in &a_entries {
        assert!(k.starts_with(b"a-key"), "unexpected key: {k:?}");
    }

    let b_entries = reader.iter_realm(&realm_b).expect("iter_realm");
    assert_eq!(b_entries.len(), 1);
    assert_eq!(b_entries[0].0, b"b-key1".to_vec());

    let ghost = RealmId::generate();
    assert_eq!(
        reader.iter_realm(&ghost).expect("iter_realm"),
        [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
    );
}

#[test]
fn point_lookup_and_range_scan_over_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("lookup.sst");
    let realm = RealmId::generate();

    let mt = Memtable::new(MemtableConfig::default());
    mt.put(&realm, b"apple", b"v-apple").expect("put");
    mt.put(&realm, b"banana", b"v-banana").expect("put");
    mt.put(&realm, b"cherry", b"v-cherry").expect("put");
    mt.put(&realm, b"date", b"v-date").expect("put");
    mt.put(&realm, b"elderberry", b"v-elder").expect("put");
    mt.delete(&realm, b"fig").expect("delete");

    let entries = mt.iter_all();
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");

    assert_eq!(
        reader.get(&realm, b"banana").expect("get"),
        Some(MemtableValue::Data(b"v-banana".to_vec()))
    );
    assert_eq!(reader.get(&realm, b"grape").expect("get"), None);
    assert_eq!(
        reader.get(&realm, b"fig").expect("get"),
        Some(MemtableValue::Tombstone)
    );

    let range = reader
        .range_scan(&realm, b"banana", b"date")
        .expect("range");
    assert_eq!(range.len(), 2);
    assert_eq!(range[0].0, b"banana".to_vec());
    assert_eq!(range[1].0, b"cherry".to_vec());

    let ghost = RealmId::generate();
    assert_eq!(
        reader.range_scan(&ghost, b"a", b"z").expect("range"),
        [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
    );
    assert_eq!(reader.get(&ghost, b"apple").expect("get"), None);

    let realm_entries = reader.iter_realm(&realm).expect("iter_realm");
    assert_eq!(realm_entries.len(), 6);
}

#[test]
fn reversed_scan_window_on_a_legacy_eager_sst_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("reversed_v2.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 200);
    let (dek, enc) = test_encryption_context();
    write_v2_manual(&sst_path, &entries, 7, &dek, &enc);
    let reader = SstReader::open(&sst_path, 7, &dek).expect("open");

    let err = reader
        .range_scan(&realm, b"k000150", b"k000050")
        .expect_err("reversed window must be refused");
    assert!(
        matches!(err, StorageError::InvalidRange),
        "expected InvalidRange, got: {err:?}"
    );
    let err = reader
        .range_scan_keys(&realm, b"k000150", b"k000050")
        .expect_err("reversed window must be refused");
    assert!(
        matches!(err, StorageError::InvalidRange),
        "expected InvalidRange, got: {err:?}"
    );

    assert_eq!(
        reader
            .range_scan(&realm, b"k000050", b"k000050")
            .expect("equal bounds are legal"),
        [] as [(std::vec::Vec<u8>, crate::storage::memtable::MemtableValue); 0]
    );
}

fn walk_cursor(
    reader: &SstReader,
    realm: &RealmId,
    start: &[u8],
    end: &[u8],
) -> Vec<(Vec<u8>, bool)> {
    let mut cursor = reader.key_cursor(realm, start, end).expect("key_cursor");
    let mut out = Vec::new();
    while let Some((key, alive)) = cursor.current() {
        out.push((key.to_vec(), alive));
        cursor.advance().expect("advance");
    }
    out
}

#[test]
fn key_cursor_walks_what_range_scan_keys_collects() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let other_realm = RealmId::generate();
    let mut entries = fixed_entries(&realm, 400);
    for (i, (_, value)) in entries.iter_mut().enumerate() {
        if i % 7 == 0 {
            *value = MemtableValue::Tombstone;
        }
    }
    let (dek, enc) = test_encryption_context();
    let blocked_path = dir.path().join("cursor_v3.sst");
    SstWriter::write_sst(&blocked_path, &entries, 1, &dek, &enc).expect("write v3");
    let eager_path = dir.path().join("cursor_v2.sst");
    write_v2_manual(&eager_path, &entries, 2, &dek, &enc);
    let blocked = SstReader::open(&blocked_path, 1, &dek).expect("open v3");
    let eager = SstReader::open(&eager_path, 2, &dek).expect("open v2");
    assert!(
        data_blocks(&blocked).len() > 3,
        "precondition: a blocked SST of several blocks"
    );
    assert!(
        matches!(eager.body, SstBody::Eager(_)),
        "precondition: eager"
    );

    let windows: [(&[u8], &[u8]); 6] = [
        (b"k", b"l"),
        (b"k000123", b"k000321"),
        (b"k000050", b"k000051"),
        (b"k000050", b"k000050"),
        (b"a", b"b"),
        (b"k000399", b"z"),
    ];
    for (kind, reader) in [("blocked", &blocked), ("eager", &eager)] {
        for (start, end) in windows {
            assert_eq!(
                walk_cursor(reader, &realm, start, end),
                reader
                    .range_scan_keys(&realm, start, end)
                    .expect("range_scan_keys"),
                "window {:?}..{:?} on the {kind} SST",
                String::from_utf8_lossy(start),
                String::from_utf8_lossy(end),
            );
        }
        assert_eq!(walk_cursor(reader, &other_realm, b"k", b"l"), Vec::new());
        assert!(matches!(
            reader.key_cursor(&realm, b"k000150", b"k000050"),
            Err(StorageError::InvalidRange)
        ));
    }
}
