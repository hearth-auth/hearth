use super::*;

#[test]
fn compaction_sizes_each_filter_from_its_real_row_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let rows = |range: std::ops::Range<usize>| -> Vec<(CompositeKey, MemtableValue)> {
        range
            .map(|i| {
                (
                    CompositeKey::new(realm.clone(), format!("key-{i:08}").into_bytes()),
                    MemtableValue::Data(vec![b'v'; 120]),
                )
            })
            .collect()
    };
    let (dek, enc) = test_encryption_context();
    let (a_path, b_path) = (dir.path().join("a.sst"), dir.path().join("b.sst"));
    SstWriter::write_sst(&a_path, &rows(0..10_000), 1, &dek, &enc).expect("write a");
    SstWriter::write_sst(&b_path, &rows(5_000..15_000), 2, &dek, &enc).expect("write b");
    let a = SstReader::open(&a_path, 1, &dek).expect("open a");
    let b = SstReader::open(&b_path, 2, &dek).expect("open b");
    let out_path = dir.path().join("out.sst");
    let meta = compact(&[&a, &b], &out_path, 3, &dek, &enc).expect("compact");
    assert_eq!(meta.entry_count, 15_000, "the inputs overlap by 5,000 rows");

    let out = SstReader::open(&out_path, 3, &dek).expect("open output");
    let SstBody::Blocked(body) = &out.body else {
        panic!("compaction writes a blocked SST");
    };
    let filter_bytes: usize = body
        .partitions
        .iter()
        .map(|p| {
            let filter = p.filter.as_ref().expect("a v4 partition has a filter");
            let block = body
                .piece(filter, BlockKind::Filter, 3, CacheUse::Bypass)
                .expect("load filter");
            block.block.filter().expect("filter block").bits.len()
        })
        .sum();
    let exact = 15_000 * 10 / 8;
    assert!(
        filter_bytes >= exact && filter_bytes <= exact + 8 * body.partitions.len(),
        "15,000 rows took {filter_bytes} bytes of filter; 10 bits a row is {exact}"
    );
    for i in (0..15_000).step_by(499) {
        assert!(
            out.get(&realm, format!("key-{i:08}").as_bytes())
                .expect("get")
                .is_some(),
            "row {i}"
        );
    }
}

#[test]
fn compaction_merges_deduplicates_and_removes_tombstones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let sst1_path = dir.path().join("sst1.sst");
    let entries1 = vec![
        (
            CompositeKey::new(realm.clone(), b"key1".to_vec()),
            MemtableValue::Data(b"v1-old".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"key2".to_vec()),
            MemtableValue::Data(b"v2".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"key3".to_vec()),
            MemtableValue::Data(b"v3".to_vec()),
        ),
    ];
    let (dek1, enc1) = test_encryption_context();
    SstWriter::write_sst(&sst1_path, &entries1, 1, &dek1, &enc1).expect("write sst1");

    let sst2_path = dir.path().join("sst2.sst");
    let entries2 = vec![
        (
            CompositeKey::new(realm.clone(), b"key1".to_vec()),
            MemtableValue::Data(b"v1-new".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"key3".to_vec()),
            MemtableValue::Tombstone,
        ),
    ];
    let (dek2, enc2) = test_encryption_context();
    SstWriter::write_sst(&sst2_path, &entries2, 2, &dek2, &enc2).expect("write sst2");

    let reader1 = SstReader::open(&sst1_path, 1, &dek1).expect("open sst1");
    let reader2 = SstReader::open(&sst2_path, 2, &dek2).expect("open sst2");
    let output_path = dir.path().join("compacted.sst");
    let (dek_out, enc_out) = test_encryption_context();
    let metadata =
        compact(&[&reader1, &reader2], &output_path, 3, &dek_out, &enc_out).expect("compact");

    assert_eq!(metadata.entry_count, 2);

    let compacted = SstReader::open(&output_path, 3, &dek_out).expect("open compacted");
    let all = compacted.iter_all().expect("iter_all");

    assert_eq!(all.len(), 2);
    assert_eq!(all[0].0.key(), b"key1");
    assert_eq!(all[0].1, MemtableValue::Data(b"v1-new".to_vec()));
    assert_eq!(all[1].0.key(), b"key2");
    assert_eq!(all[1].1, MemtableValue::Data(b"v2".to_vec()));
}

#[test]
fn streaming_compaction_merges_correctly_across_many_blocks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let key = |i: usize| CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes());
    const N: usize = 2000;

    let mut old_entries: Vec<(CompositeKey, MemtableValue)> = (0..N)
        .map(|i| (key(i), MemtableValue::Data(format!("old-{i}").into_bytes())))
        .collect();
    old_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let (dek_old, enc_old) = test_encryption_context();
    let old_path = dir.path().join("old.sst");
    SstWriter::write_sst(&old_path, &old_entries, 1, &dek_old, &enc_old).expect("write old");

    let mut new_entries: Vec<(CompositeKey, MemtableValue)> = (0..N)
        .filter_map(|i| {
            if i % 10 == 0 {
                Some((key(i), MemtableValue::Tombstone))
            } else if i % 2 == 0 {
                Some((key(i), MemtableValue::Data(format!("new-{i}").into_bytes())))
            } else {
                None
            }
        })
        .collect();
    new_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let (dek_new, enc_new) = test_encryption_context();
    let new_path = dir.path().join("new.sst");
    SstWriter::write_sst(&new_path, &new_entries, 2, &dek_new, &enc_new).expect("write new");

    let old_reader = SstReader::open(&old_path, 1, &dek_old).expect("open old");
    let new_reader = SstReader::open(&new_path, 2, &dek_new).expect("open new");
    assert!(
        data_blocks(&old_reader).len() > 1,
        "corpus must span multiple blocks"
    );

    let (dek_out, enc_out) = test_encryption_context();
    let out_path = dir.path().join("compacted.sst");
    let meta = compact(
        &[&old_reader, &new_reader],
        &out_path,
        3,
        &dek_out,
        &enc_out,
    )
    .expect("compact");

    let expected: Vec<(String, String)> = (0..N)
        .filter_map(|i| {
            if i % 10 == 0 {
                None
            } else if i % 2 == 0 {
                Some((format!("key{i:06}"), format!("new-{i}")))
            } else {
                Some((format!("key{i:06}"), format!("old-{i}")))
            }
        })
        .collect();
    assert_eq!(meta.entry_count as usize, expected.len());

    let compacted = SstReader::open(&out_path, 3, &dek_out).expect("open compacted");
    let all = compacted.iter_all().expect("iter_all");
    assert_eq!(all.len(), expected.len());
    for (i, (got, (exp_key, exp_val))) in all.iter().zip(expected.iter()).enumerate() {
        assert_eq!(got.0.key(), exp_key.as_bytes(), "key order mismatch at {i}");
        assert_eq!(
            got.1,
            MemtableValue::Data(exp_val.clone().into_bytes()),
            "value mismatch at {i}"
        );
    }
    for w in all.windows(2) {
        assert!(w[0].0 < w[1].0, "entries not strictly sorted");
    }

    assert!(
        compacted.get(&realm, b"key000010").expect("get").is_none(),
        "deleted key must be absent"
    );
    assert_eq!(
        compacted.get(&realm, b"key000002").expect("get"),
        Some(MemtableValue::Data(b"new-2".to_vec())),
        "even key overwritten by newer SST"
    );
    assert_eq!(
        compacted.get(&realm, b"key001997").expect("get"),
        Some(MemtableValue::Data(b"old-1997".to_vec())),
        "odd key retained from older SST"
    );
}

#[test]
fn streaming_partial_compaction_preserves_tombstones_across_blocks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let key = |i: usize| CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes());
    const N: usize = 1500;

    let mut a: Vec<(CompositeKey, MemtableValue)> = (0..N)
        .map(|i| (key(i), MemtableValue::Data(format!("a-{i}").into_bytes())))
        .collect();
    a.sort_by(|x, y| x.0.cmp(&y.0));
    let (dek_a, enc_a) = test_encryption_context();
    let a_path = dir.path().join("a.sst");
    SstWriter::write_sst(&a_path, &a, 5, &dek_a, &enc_a).expect("write a");

    let mut b: Vec<(CompositeKey, MemtableValue)> = (0..N)
        .filter(|i| i % 7 == 0)
        .map(|i| (key(i), MemtableValue::Tombstone))
        .collect();
    b.sort_by(|x, y| x.0.cmp(&y.0));
    let (dek_b, enc_b) = test_encryption_context();
    let b_path = dir.path().join("b.sst");
    SstWriter::write_sst(&b_path, &b, 6, &dek_b, &enc_b).expect("write b");

    let reader_a = SstReader::open(&a_path, 5, &dek_a).expect("open a");
    let reader_b = SstReader::open(&b_path, 6, &dek_b).expect("open b");
    let (dek_out, enc_out) = test_encryption_context();
    let out_path = dir.path().join("partial.sst");
    compact_with_fs_opts(
        &[&reader_a, &reader_b],
        &out_path,
        &RealFs,
        6,
        &dek_out,
        &enc_out,
        false,
    )
    .expect("partial compact");

    let compacted = SstReader::open(&out_path, 6, &dek_out).expect("open partial");
    assert_eq!(
        compacted.get(&realm, b"key000007").expect("get"),
        Some(MemtableValue::Tombstone),
        "tombstone must be preserved in a partial merge"
    );
    assert_eq!(
        compacted.get(&realm, b"key001400").expect("get"),
        Some(MemtableValue::Tombstone),
        "tombstone in a late block must be preserved too"
    );
    assert_eq!(
        compacted.get(&realm, b"key000008").expect("get"),
        Some(MemtableValue::Data(b"a-8".to_vec())),
    );
}

#[test]
fn streaming_compaction_holds_bounded_entries_regardless_of_corpus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let key = |i: usize| CompositeKey::new(realm.clone(), format!("key{i:06}").into_bytes());
    const N: usize = 4000;

    let mut a_entries: Vec<(CompositeKey, MemtableValue)> = (0..N)
        .step_by(2)
        .map(|i| (key(i), MemtableValue::Data(format!("a-{i}").into_bytes())))
        .collect();
    a_entries.sort_by(|x, y| x.0.cmp(&y.0));
    let (dek_a, enc_a) = test_encryption_context();
    let a_path = dir.path().join("a.sst");
    SstWriter::write_sst(&a_path, &a_entries, 1, &dek_a, &enc_a).expect("write a");

    let mut b_entries: Vec<(CompositeKey, MemtableValue)> = (1..N)
        .step_by(2)
        .map(|i| (key(i), MemtableValue::Data(format!("b-{i}").into_bytes())))
        .collect();
    b_entries.sort_by(|x, y| x.0.cmp(&y.0));
    let (dek_b, enc_b) = test_encryption_context();
    let b_path = dir.path().join("b.sst");
    SstWriter::write_sst(&b_path, &b_entries, 2, &dek_b, &enc_b).expect("write b");

    let reader_a = SstReader::open(&a_path, 1, &dek_a).expect("open a");
    let reader_b = SstReader::open(&b_path, 2, &dek_b).expect("open b");

    let max_block_entries = |reader: &SstReader| -> usize {
        let blocks = data_blocks(reader);
        assert!(
            blocks.len() >= 8,
            "corpus must span many blocks (got {})",
            blocks.len()
        );
        blocks
            .iter()
            .map(|b| b.block.data().expect("data block").len())
            .max()
            .unwrap_or(0)
    };
    let block_cap = max_block_entries(&reader_a).max(max_block_entries(&reader_b));

    let inputs = [&reader_a, &reader_b];
    let bound = block_cap * (inputs.len() + 1);

    let mut merge = KMergeIter::new(&inputs);
    let mut produced = 0usize;
    let mut peak = 0usize;
    while let Some(item) = merge.next() {
        item.expect("merge item");
        produced += 1;
        let resident: usize = merge.cursors.iter().map(|c| c.buf.len()).sum();
        peak = peak.max(resident);
        assert!(
            resident <= bound,
            "streaming merge held {resident} entries (> bound {bound} = \
             {block_cap} block × {} inputs + 1); compaction is materialising \
             more than O(#inputs × block) — the HEA-1922 streaming property \
             is broken",
            inputs.len()
        );
    }

    assert_eq!(produced, N, "merge must yield every key exactly once");
    assert!(
        peak < N / 4,
        "peak residency {peak} is not meaningfully below corpus {N}; the \
         bound would not distinguish streaming from an eager merge"
    );
}

#[test]
fn compaction_all_tombstones_produces_empty_sst() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let sst_path = dir.path().join("tombstones.sst");
    let entries = vec![
        (
            CompositeKey::new(realm.clone(), b"k1".to_vec()),
            MemtableValue::Tombstone,
        ),
        (
            CompositeKey::new(realm, b"k2".to_vec()),
            MemtableValue::Tombstone,
        ),
    ];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let output_path = dir.path().join("compacted.sst");
    let (dek_out, enc_out) = test_encryption_context();
    let metadata = compact(&[&reader], &output_path, 2, &dek_out, &enc_out).expect("compact");

    assert_eq!(metadata.entry_count, 0);
    let compacted = SstReader::open(&output_path, 2, &dek_out).expect("open compacted");
    assert_eq!(
        compacted.iter_all().expect("iter_all"),
        [] as [(
            crate::storage::memtable::CompositeKey,
            crate::storage::memtable::MemtableValue
        ); 0]
    );
}

#[test]
fn compaction_single_sst_input_preserves_live_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    let sst_path = dir.path().join("single.sst");
    let entries = vec![
        (
            CompositeKey::new(realm.clone(), b"k1".to_vec()),
            MemtableValue::Data(b"v1".to_vec()),
        ),
        (
            CompositeKey::new(realm.clone(), b"k2".to_vec()),
            MemtableValue::Tombstone,
        ),
        (
            CompositeKey::new(realm, b"k3".to_vec()),
            MemtableValue::Data(b"v3".to_vec()),
        ),
    ];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let output_path = dir.path().join("compacted.sst");
    let (dek_out, enc_out) = test_encryption_context();
    let metadata = compact(&[&reader], &output_path, 2, &dek_out, &enc_out).expect("compact");

    assert_eq!(metadata.entry_count, 2);
    let compacted = SstReader::open(&output_path, 2, &dek_out).expect("open compacted");
    let all = compacted.iter_all().expect("iter_all");
    assert_eq!(all[0].0.key(), b"k1");
    assert_eq!(all[1].0.key(), b"k3");
}
