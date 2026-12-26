use super::*;

#[test]
fn v3_multi_block_round_trip_all_keys_and_tombstones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("multi.sst");
    let realm = RealmId::generate();

    let mut entries = fixed_entries(&realm, 400);
    entries.push((
        CompositeKey::new(realm.clone(), b"k999999".to_vec()),
        MemtableValue::Tombstone,
    ));
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let (dek, enc) = test_encryption_context();
    write_v3_for_test(&sst_path, &entries, 1, &dek, &enc);

    let raw = std::fs::read(&sst_path).expect("read");
    assert_eq!(&raw[0..4], b"HSS3");
    let index = read_v3_index(&raw, 1, &dek);
    assert!(
        index.len() >= 3,
        "expected several blocks, got {}",
        index.len()
    );

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    for (k, v) in &entries {
        assert_eq!(
            reader.get(k.realm_id(), k.key()).expect("get").as_ref(),
            Some(v),
            "key {:?} not read back correctly",
            k.key()
        );
    }
    assert_eq!(
        reader.get(&realm, b"k999999").expect("get"),
        Some(MemtableValue::Tombstone)
    );
    assert_eq!(reader.iter_all().expect("iter_all").len(), entries.len());
}

#[test]
fn v4_round_trip_across_partitions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("partitioned.sst");
    let realm = RealmId::generate();
    let mut entries = fixed_entries(&realm, PARTITIONED_ROWS);
    for (i, (_, value)) in entries.iter_mut().enumerate() {
        if i % 11 == 0 {
            *value = MemtableValue::Tombstone;
        }
    }
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let parts = partitions(&reader);
    assert!(parts.len() >= 3, "precondition: {} partitions", parts.len());

    let boundaries: Vec<usize> = parts
        .iter()
        .map(|p| {
            entries
                .iter()
                .position(|(k, _)| k == &p.first_key)
                .expect("a partition starts at a stored key")
        })
        .collect();
    assert_eq!(boundaries[0], 0);
    for &b in &boundaries[1..] {
        for (k, v) in &entries[b - 1..=b] {
            assert_eq!(reader.get(&realm, k.key()).expect("get").as_ref(), Some(v));
        }
    }
    for (k, v) in entries.iter().step_by(7) {
        assert_eq!(reader.get(&realm, k.key()).expect("get").as_ref(), Some(v));
    }
    for absent in [&b"a"[..], b"k000100x", b"z"] {
        assert_eq!(reader.get(&realm, absent).expect("get"), None, "{absent:?}");
    }
    assert_eq!(reader.iter_all().expect("iter_all"), entries);

    let b = boundaries[1];
    let (start, end) = (entries[b - 50].0.key(), entries[b + 50].0.key());
    let scanned = reader.range_scan(&realm, start, end).expect("scan");
    let expected: Vec<(Vec<u8>, MemtableValue)> = entries[b - 50..b + 50]
        .iter()
        .map(|(k, v)| (k.key().to_vec(), v.clone()))
        .collect();
    assert_eq!(scanned, expected);
    let mut cursor = reader.key_cursor(&realm, start, end).expect("cursor");
    let mut walked = Vec::new();
    while let Some((key, alive)) = cursor.current() {
        walked.push((key.to_vec(), alive));
        cursor.advance().expect("advance");
    }
    assert_eq!(
        walked,
        reader
            .range_scan_keys(&realm, start, end)
            .expect("scan keys")
    );
}

#[test]
fn v3_files_still_read_and_compact_into_v4() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let mut entries = fixed_entries(&realm, 2_000);
    entries[10].1 = MemtableValue::Tombstone;
    let (dek, enc) = test_encryption_context();
    let v3_path = dir.path().join("old.sst");
    write_v3_for_test(&v3_path, &entries, 1, &dek, &enc);
    assert_eq!(&std::fs::read(&v3_path).expect("read")[0..4], b"HSS3");
    let v3 = SstReader::open(&v3_path, 1, &dek).expect("open v3");
    for (k, v) in &entries {
        assert_eq!(v3.get(&realm, k.key()).expect("get").as_ref(), Some(v));
    }

    let out_path = dir.path().join("new.sst");
    compact(&[&v3], &out_path, 2, &dek, &enc).expect("compact");
    assert_eq!(&std::fs::read(&out_path).expect("read")[0..4], b"HSS4");
    let v4 = SstReader::open(&out_path, 2, &dek).expect("open v4");
    let live: Vec<_> = entries
        .iter()
        .filter(|(_, v)| matches!(v, MemtableValue::Data(_)))
        .cloned()
        .collect();
    assert_eq!(
        v4.iter_all().expect("iter_all"),
        live,
        "a full merge drops tombstones"
    );
}

#[test]
fn v2_tampered_entry_count_does_not_oversize_allocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("bad_count_v2.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 200);
    let (dek, enc) = test_encryption_context();
    write_v2_manual(&sst_path, &entries, 7, &dek, &enc);

    let mut raw = std::fs::read(&sst_path).expect("read");
    raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&sst_path, &raw).expect("rewrite");

    let err = SstReader::open(&sst_path, 7, &dek).expect_err("tampered count must be rejected");
    assert!(
        matches!(err, StorageError::InvalidSstFormat { ref reason }
            if reason.contains("entry count mismatch")),
        "expected a clean count-mismatch error, got: {err:?}"
    );
}

#[test]
fn v1_and_v2_legacy_files_still_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let entries = vec![
        (
            CompositeKey::new(realm.clone(), b"alpha".to_vec()),
            MemtableValue::Data(b"a".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"bravo".to_vec()),
            MemtableValue::Tombstone,
        ),
        (
            CompositeKey::new(realm.clone(), b"charlie".to_vec()),
            MemtableValue::Data(b"c".to_vec()),
        ),
    ];

    for (name, sst_num, write) in [
        (
            "legacy_v1.sst",
            1u64,
            write_v1_manual
                as fn(
                    &Path,
                    &[(CompositeKey, MemtableValue)],
                    u64,
                    &DataEncryptionKey,
                    &EncryptionHeader,
                ),
        ),
        ("legacy_v2.sst", 2u64, write_v2_manual),
    ] {
        let path = dir.path().join(name);
        let (dek, enc) = test_encryption_context();
        write(&path, &entries, sst_num, &dek, &enc);
        let reader = SstReader::open(&path, sst_num, &dek).expect("open legacy");
        assert_eq!(
            reader.get(&realm, b"alpha").expect("get"),
            Some(MemtableValue::Data(b"a".to_vec())),
            "{name}: alpha"
        );
        assert_eq!(
            reader.get(&realm, b"bravo").expect("get"),
            Some(MemtableValue::Tombstone),
            "{name}: bravo tombstone"
        );
        assert_eq!(
            reader.get(&realm, b"charlie").expect("get"),
            Some(MemtableValue::Data(b"c".to_vec())),
            "{name}: charlie"
        );
        assert_eq!(
            reader.get(&realm, b"absent").expect("get"),
            None,
            "{name}: absent"
        );
        assert_eq!(
            reader.iter_all().expect("iter_all").len(),
            3,
            "{name}: iter_all"
        );
        let expected: Vec<_> = entries
            .iter()
            .map(|(key, value)| (key.key().to_vec(), value.clone()))
            .collect();
        assert_eq!(
            reader.range_scan(&realm, b"a", b"z").expect("range_scan"),
            expected,
            "{name}: range_scan"
        );
    }
}

#[test]
fn v3_tampered_entry_count_does_not_oversize_allocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("bad_count.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 200);
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");

    let mut raw = std::fs::read(&sst_path).expect("read");
    raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&sst_path, &raw).expect("rewrite");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    assert_eq!(reader.entry_count(), u32::MAX, "tampered count is loaded");

    let all = reader.iter_all().expect("iter_all");
    assert_eq!(all.len(), entries.len(), "real entries recovered");
    for (orig, got) in entries.iter().zip(all.iter()) {
        assert_eq!(orig, got);
    }
}

#[test]
fn compaction_tampered_input_entry_count_does_not_oversize_allocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let src_path = dir.path().join("tampered_input.sst");
    let entries = fixed_entries(&realm, 200);
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&src_path, &entries, 1, &dek, &enc).expect("write");

    let mut raw = std::fs::read(&src_path).expect("read");
    raw[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    std::fs::write(&src_path, &raw).expect("rewrite");

    let tampered = SstReader::open(&src_path, 1, &dek).expect("open");
    assert_eq!(tampered.entry_count(), u32::MAX, "tampered count is loaded");

    let (dek_out, enc_out) = test_encryption_context();
    let out_path = dir.path().join("compacted.sst");
    let meta = compact_with_fs_opts(
        &[&tampered],
        &out_path,
        &RealFs,
        2,
        &dek_out,
        &enc_out,
        true,
    )
    .expect("compaction must not abort on a tampered input count");

    assert_eq!(
        meta.entry_count as usize,
        entries.len(),
        "real count written"
    );
    let compacted = SstReader::open(&out_path, 2, &dek_out).expect("open compacted");
    let all = compacted.iter_all().expect("iter_all");
    assert_eq!(all.len(), entries.len(), "real entries recovered");
    for (orig, got) in entries.iter().zip(all.iter()) {
        assert_eq!(orig, got);
    }
}

#[test]
fn v3_bounded_cache_reads_correctly_under_eviction() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("evict.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 800);
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");

    let cache = Arc::new(BlockCache::new(16 * 1024));
    let reader =
        SstReader::open_with_fs(&sst_path, &RealFs, 1, &dek, Arc::clone(&cache)).expect("open");

    for step in [1usize, 7, 13] {
        let mut i = 0usize;
        while i < entries.len() {
            let (k, v) = &entries[i];
            assert_eq!(
                reader.get(k.realm_id(), k.key()).expect("get").as_ref(),
                Some(v),
                "wrong value for {:?} under eviction",
                k.key()
            );
            i += step;
        }
    }
    assert!(
        cache.resident_bytes() <= 16 * 1024 + 16 * 4096,
        "cache residency {} exceeds cap + slack",
        cache.resident_bytes()
    );
}
