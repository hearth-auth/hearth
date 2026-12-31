use super::*;

#[test]
fn wrong_dek_fails_decryption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("wrong_dek.sst");

    let realm = RealmId::generate();
    let entries = vec![(
        CompositeKey::new(realm, b"key1".to_vec()),
        MemtableValue::Data(b"val1".to_vec()),
    )];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    let wrong_dek = encryption::generate_dek().expect("wrong dek");
    let result = SstReader::open(&sst_path, 1, &wrong_dek);

    assert!(result.is_err());
}

#[test]
fn wrong_sst_number_fails_decryption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("wrong_num.sst");

    let realm = RealmId::generate();
    let entries = vec![(
        CompositeKey::new(realm, b"key1".to_vec()),
        MemtableValue::Data(b"val1".to_vec()),
    )];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 42, &dek, &enc_header).expect("write_sst");

    let result = SstReader::open(&sst_path, 99, &dek);

    assert!(result.is_err());
}

#[test]
fn corruption_in_ciphertext_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("corrupt.sst");

    let realm = RealmId::generate();
    let entries = vec![(
        CompositeKey::new(realm.clone(), b"key1".to_vec()),
        MemtableValue::Data(b"val1".to_vec()),
    )];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    let mut raw = std::fs::read(&sst_path).expect("read");
    raw[TOTAL_HEADER_SIZE + 1] ^= 0xFF;
    std::fs::write(&sst_path, &raw).expect("write corrupt");

    let result = SstReader::open(&sst_path, 1, &dek);
    let is_err = result.is_err() || result.expect("open").get(&realm, b"key1").is_err();
    assert!(is_err, "corrupt block must surface an error on read");
}

#[test]
fn invalid_magic_detected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("bad_magic.sst");

    let realm = RealmId::generate();
    let entries = vec![(
        CompositeKey::new(realm, b"k".to_vec()),
        MemtableValue::Data(b"v".to_vec()),
    )];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    let mut raw = std::fs::read(&sst_path).expect("read");
    raw[0..4].copy_from_slice(b"BAAD");
    std::fs::write(&sst_path, &raw).expect("write");

    let result = SstReader::open(&sst_path, 1, &dek);
    assert!(matches!(result, Err(StorageError::InvalidSstFormat { .. })));
}

struct ByteCountingFs {
    inner: crate::storage::fs::RealFs,
    whole_file_bytes: std::sync::atomic::AtomicUsize,
    prefix_bytes: std::sync::atomic::AtomicUsize,
}

impl ByteCountingFs {
    fn new() -> Self {
        Self {
            inner: crate::storage::fs::RealFs,
            whole_file_bytes: std::sync::atomic::AtomicUsize::new(0),
            prefix_bytes: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl Fs for ByteCountingFs {
    fn open_append(&self, path: &Path) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        self.inner.open_append(path)
    }
    fn create(&self, path: &Path) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        self.inner.create(path)
    }
    fn open_read(&self, path: &Path) -> std::io::Result<Box<dyn crate::storage::fs::FsFile>> {
        self.inner.open_read(path)
    }
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        let data = self.inner.read(path)?;
        self.whole_file_bytes
            .fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(data)
    }
    fn read_prefix(&self, path: &Path, len: usize) -> std::io::Result<Vec<u8>> {
        let data = self.inner.read_prefix(path, len)?;
        self.prefix_bytes
            .fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(data)
    }
    fn write(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        self.inner.write(path, data)
    }
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
        self.inner.read_dir(path)
    }
    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        self.inner.remove_file(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
        self.inner.sync_dir(dir)
    }
}

#[test]
fn read_encryption_header_reads_only_the_header() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("big.sst");

    let realm = RealmId::generate();
    let value = vec![b'v'; 4096];
    let entries: Vec<_> = (0..256)
        .map(|i| {
            (
                CompositeKey::new(realm.clone(), format!("key{i:04}").into_bytes()),
                MemtableValue::Data(value.clone()),
            )
        })
        .collect();
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    let file_len = at(std::fs::metadata(&sst_path).expect("metadata").len());
    assert!(
        file_len > 512 * 1024,
        "the fixture must be large enough for the difference to matter, got {file_len} bytes"
    );

    let fs = ByteCountingFs::new();
    let (_kek_id, _hdr) = read_encryption_header(&sst_path, &fs).expect("read header");

    let whole = fs
        .whole_file_bytes
        .load(std::sync::atomic::Ordering::Relaxed);
    let prefix = fs.prefix_bytes.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        whole, 0,
        "reading a {TOTAL_HEADER_SIZE}-byte header must not read the whole file"
    );
    assert!(
        prefix <= 4096,
        "header read took {prefix} bytes; it needs {TOTAL_HEADER_SIZE}"
    );
}

#[test]
fn read_encryption_header_extracts_kek_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("enc_header.sst");

    let realm = RealmId::generate();
    let entries = vec![(
        CompositeKey::new(realm, b"key1".to_vec()),
        MemtableValue::Data(b"val1".to_vec()),
    )];
    let (dek, enc_header) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc_header).expect("write_sst");

    let (kek_id, _) = read_encryption_header(&sst_path, &RealFs).expect("read header");
    assert_eq!(kek_id, enc_header.kek_id);
}

#[test]
fn v3_block_tamper_fails_aead_no_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("tamper.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 200);
    let (dek, enc) = test_encryption_context();
    write_v3_for_test(&sst_path, &entries, 1, &dek, &enc);

    let mut raw = std::fs::read(&sst_path).expect("read");
    let index = read_v3_index(&raw, 1, &dek);
    let off0 = at(index[0].file_offset);
    raw[off0 + 3] ^= 0xFF;
    std::fs::write(&sst_path, &raw).expect("rewrite");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let first_key = entries[0].0.key().to_vec();
    let result = reader.get(&realm, &first_key);
    assert!(
        matches!(result, Err(StorageError::Crypto { .. })),
        "tampered block must surface a crypto error, got {result:?}"
    );
}

#[test]
fn v3_block_swap_forgery_fails_position_binding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("swap.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 400);
    let (dek, enc) = test_encryption_context();
    write_v3_for_test(&sst_path, &entries, 1, &dek, &enc);

    let mut raw = std::fs::read(&sst_path).expect("read");
    let index = read_v3_index(&raw, 1, &dek);
    assert!(index.len() >= 3);
    assert_eq!(
        index[0].ciphertext_len, index[1].ciphertext_len,
        "test needs equal-length blocks for a clean splice"
    );
    let (off0, len0) = (at(index[0].file_offset), index[0].ciphertext_len as usize);
    let off1 = at(index[1].file_offset);
    let block0 = raw[off0..off0 + len0].to_vec();
    raw[off1..off1 + len0].copy_from_slice(&block0);
    std::fs::write(&sst_path, &raw).expect("rewrite");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let block1_key = index[1].first_key.key().to_vec();
    let result = reader.get(&realm, &block1_key);
    assert!(
        matches!(result, Err(StorageError::Crypto { .. })),
        "block-swap must fail position binding, got {result:?}"
    );
}

#[test]
fn v4_index_and_filter_block_tamper_fails_aead_no_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("tamper_v4.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, PARTITIONED_ROWS);
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
    let (index0, filter1, key0, key1) = {
        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let parts = partitions(&reader);
        (
            stored(&parts[0].index),
            stored(parts[1].filter.as_ref().expect("filter")),
            parts[0].first_key.key().to_vec(),
            parts[1].first_key.key().to_vec(),
        )
    };

    let mut raw = std::fs::read(&sst_path).expect("read");
    raw[at(index0.file_offset) + 3] ^= 0xFF;
    raw[at(filter1.file_offset) + 3] ^= 0xFF;
    std::fs::write(&sst_path, &raw).expect("rewrite");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    for key in [key0, key1] {
        let result = reader.get(&realm, &key);
        assert!(
            matches!(result, Err(StorageError::Crypto { .. })),
            "a tampered piece must surface a crypto error, got {result:?}"
        );
    }
}

#[test]
fn v4_filter_block_swap_forgery_fails_position_binding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sst_path = dir.path().join("swap_v4.sst");
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, PARTITIONED_ROWS);
    let (dek, enc) = test_encryption_context();
    SstWriter::write_sst(&sst_path, &entries, 1, &dek, &enc).expect("write");
    let (filter0, filter1, key1) = {
        let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
        let parts = partitions(&reader);
        (
            stored(parts[0].filter.as_ref().expect("filter")),
            stored(parts[1].filter.as_ref().expect("filter")),
            parts[1].first_key.key().to_vec(),
        )
    };
    assert_eq!(
        filter0.ciphertext_len, filter1.ciphertext_len,
        "test needs equal-length filter blocks for a clean splice"
    );

    let mut raw = std::fs::read(&sst_path).expect("read");
    let (off0, off1) = (at(filter0.file_offset), at(filter1.file_offset));
    let len = filter0.ciphertext_len as usize;
    let block0 = raw[off0..off0 + len].to_vec();
    raw[off1..off1 + len].copy_from_slice(&block0);
    std::fs::write(&sst_path, &raw).expect("rewrite");

    let reader = SstReader::open(&sst_path, 1, &dek).expect("open");
    let result = reader.get(&realm, &key1);
    assert!(
        matches!(result, Err(StorageError::Crypto { .. })),
        "a filter block moved to another partition must fail, got {result:?}"
    );
}

#[test]
fn truncated_v3_and_v4_files_are_clean_errors() {
    let realm = RealmId::generate();
    let entries = fixed_entries(&realm, 200);
    for v3 in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (dek, enc) = test_encryption_context();
        for cut in [TRAILER_SIZE + 8, 0] {
            let sst_path = dir.path().join(format!("trunc_{v3}_{cut}.sst"));
            write_either(v3, &sst_path, &entries, 1, &dek, &enc);
            let mut raw = std::fs::read(&sst_path).expect("read");
            let keep = if cut == 0 {
                TOTAL_HEADER_SIZE + 100
            } else {
                raw.len() - cut
            };
            raw.truncate(keep);
            std::fs::write(&sst_path, &raw).expect("rewrite");
            let result = SstReader::open(&sst_path, 1, &dek);
            assert!(
                matches!(
                    result,
                    Err(StorageError::InvalidSstFormat { .. }
                        | StorageError::ChecksumMismatch { .. })
                ),
                "v3={v3}, cut={cut}: a truncated file must be a clean error, got {result:?}"
            );
        }
    }
}

fn at(offset: u64) -> usize {
    usize::try_from(offset).expect("offset fits usize")
}

#[test]
fn a_cut_header_another_kind_or_a_block_outside_the_data_is_a_clean_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cut.sst");
    let (dek, enc) = test_encryption_context();
    let entries = fixed_entries(&RealmId::generate(), 3);
    SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
    let mut raw = std::fs::read(&path).expect("read");
    let invalid = |bytes: &[u8], what: &str| {
        std::fs::write(&path, bytes).expect("rewrite");
        let opened = SstReader::open(&path, 1, &dek).map(|_| ());
        let header = read_encryption_header(&path, &RealFs).map(|_| ());
        for result in [opened, header] {
            assert!(
                matches!(result, Err(StorageError::InvalidSstFormat { .. })),
                "{what}: {result:?}"
            );
        }
    };
    for len in 0..TOTAL_HEADER_SIZE {
        invalid(&raw[..len], &format!("{len} bytes"));
    }
    raw[..4].copy_from_slice(b"HSS9");
    invalid(&raw, "another magic");

    SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
    let reader = SstReader::open(&path, 1, &dek).expect("open");
    let SstBody::Blocked(body) = &reader.body else {
        panic!("expected a block-structured SST");
    };
    let blocks_end = u64::try_from(body.blocks_end).expect("offset");
    for (file_offset, ciphertext_len) in [(0, 50), (blocks_end - 10, 100_000), (u64::MAX, 1)] {
        let handle = BlockHandle {
            file_offset,
            ciphertext_len,
            plaintext_len: 1,
            ordinal: 77,
        };
        let loaded = body.load(handle, BlockKind::Data, 1, CacheUse::Bypass);
        assert!(
            matches!(loaded.map(drop), Err(StorageError::InvalidSstFormat { .. })),
            "a block of {ciphertext_len} bytes at {file_offset}"
        );
    }
}

#[test]
fn a_footer_cut_at_any_length_is_a_clean_error() {
    for key in [&b"key"[..], b""] {
        let key = CompositeKey::new(RealmId::generate(), key.to_vec());
        let mut bytes = vec![0xEE];
        write_footer_key(&mut bytes, &key).expect("write");
        let read = read_footer_key(&bytes, 1).expect("the whole key");
        assert_eq!(read, (key, bytes.len()));
        for len in 1..bytes.len() {
            read_footer_key(&bytes[..len], 1).expect_err("a cut key");
        }
    }

    let footer = |filter: &[u8]| [&[0; 5][..], filter].concat();
    let (_, _, none) = SstReader::parse_v3_footer(&footer(&[0; 4])).expect("no filter");
    assert!(none.is_none());
    let whole = footer(&[2, 0, 0, 0, 7, 0xAA, 0xBB]);
    let (_, _, filter) = SstReader::parse_v3_footer(&whole).expect("a filter");
    let filter = filter.expect("a filter");
    assert_eq!((filter.k, filter.bits), (7, vec![0xAA, 0xBB]));
    for len in 0..whole.len() {
        let cut = SstReader::parse_v3_footer(&whole[..len]);
        assert!(
            matches!(cut, Err(StorageError::InvalidSstFormat { .. })),
            "{len} bytes"
        );
    }
}

#[test]
fn a_v2_file_reads_without_a_filter_and_not_with_a_cut_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v2.sst");
    let (dek, enc) = test_encryption_context();
    let open = |plaintext: &[u8], count| {
        write_v2_plaintext(&path, plaintext, count, 1, &dek, &enc);
        SstReader::open(&path, 1, &dek)
    };
    let filter = [&8u32.to_le_bytes()[..], &[3], &[0xAA; 8]].concat();
    for whole in [&[0; 4][..], &filter] {
        let reader = open(whole, 0).expect("a file without rows");
        assert_eq!(reader.iter_all().expect("rows"), []);
    }
    let rows = fixed_entries(&RealmId::generate(), 3);
    let mut without_a_filter = vec![0; 4];
    for (key, value) in &rows {
        SstWriter::serialize_entry(&mut without_a_filter, key, value).expect("serialize");
    }
    let reader = open(&without_a_filter, 3).expect("a file without a filter");
    assert!(reader.bloom_filter.is_none());
    for (key, value) in &rows {
        let found = reader.get(key.realm_id(), key.key()).expect("get");
        assert_eq!(found.as_ref(), Some(value));
    }
    for len in 0..filter.len() {
        let cut = open(&filter[..len], 0);
        assert!(
            matches!(cut, Err(StorageError::InvalidSstFormat { .. })),
            "{len} bytes: {cut:?}"
        );
    }
}

#[test]
fn a_footer_that_points_outside_the_file_is_refused_at_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("footer.sst");
    let (dek, enc) = test_encryption_context();
    let entries = fixed_entries(&RealmId::generate(), 3);
    SstWriter::write_sst(&path, &entries, 1, &dek, &enc).expect("write");
    let raw = std::fs::read(&path).expect("read");
    let trailer = raw.len() - TRAILER_SIZE;
    let footer_at = u64::from_le_bytes(raw[trailer..trailer + 8].try_into().expect("offset"));
    let blocks_end = at(footer_at);
    let refused = |bytes: &[u8], what: &str| {
        std::fs::write(&path, bytes).expect("rewrite");
        let opened = SstReader::open(&path, 1, &dek);
        assert!(
            matches!(opened, Err(StorageError::InvalidSstFormat { .. })),
            "{what}: {opened:?}"
        );
    };

    let mut long = raw.clone();
    let to_the_end = u32::try_from(raw.len() - blocks_end).expect("length");
    for more in [0, 1] {
        long[trailer + 8..].copy_from_slice(&(to_the_end + more).to_le_bytes());
        refused(&long, "a footer over the trailer");
    }

    let nonce = block_nonce(1, SST_FOOTER_BLOCK_INDEX);
    let footer = encryption::decrypt_section(&raw[blocks_end..trailer], &dek, &nonce, &nonce)
        .expect("decrypt");
    let (_, handle_at) = read_footer_key(&footer, 12).expect("the first key");
    let handle = BlockHandle::read(&footer, handle_at).expect("the first handle");
    for (what, wrong) in [
        (
            "in the header",
            BlockHandle {
                file_offset: 0,
                ..handle
            },
        ),
        (
            "past the blocks",
            BlockHandle {
                file_offset: footer_at,
                ..handle
            },
        ),
        (
            "with the nonce of the footer",
            BlockHandle {
                ordinal: SST_FOOTER_BLOCK_INDEX,
                ..handle
            },
        ),
    ] {
        let mut written = Vec::new();
        wrong.write(&mut written);
        let mut footer = footer.clone();
        footer[handle_at..handle_at + HANDLE_BYTES].copy_from_slice(&written);
        let sealed = encryption::encrypt_section(&footer, &dek, &nonce, &nonce).expect("encrypt");
        let mut bytes = raw.clone();
        bytes[blocks_end..trailer].copy_from_slice(&sealed);
        bytes[8..12].copy_from_slice(&crc32fast::hash(&sealed).to_le_bytes());
        refused(&bytes, what);
    }
}

#[test]
fn a_damaged_block_names_its_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("000042.sst");
    let (dek, enc) = test_encryption_context();
    let realm = RealmId::generate();
    SstWriter::write_sst(&path, &fixed_entries(&realm, 3), 42, &dek, &enc).expect("write");
    let mut raw = std::fs::read(&path).expect("read");
    raw[TOTAL_HEADER_SIZE + 5] ^= 0xff;
    std::fs::write(&path, &raw).expect("rewrite");
    let reader = SstReader::open(&path, 42, &dek).expect("the footer is whole");
    let SstBody::Blocked(body) = &reader.body else {
        panic!("expected a block-structured SST");
    };
    let mut walk = BlockWalk::from_start(body, 42, false);
    let error = walk.next_block(None).map(drop);
    let error = error.expect_err("a damaged block").to_string();
    assert!(error.contains("000042.sst"), "{error}");
    assert!(error.contains("damaged"), "{error}");
}
