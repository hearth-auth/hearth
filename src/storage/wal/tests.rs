use super::*;
use crate::core::RealmId;
use crate::storage::encryption::KEK_ID_SIZE;
use crate::storage::fs::RealFs;
use proptest::prelude::*;
use std::io::Write;
use std::time::Duration;

mod limits;

fn test_kek() -> (encryption::KeyEncryptionKey, KekId) {
    let mut kek_bytes = [0u8; 32];
    for (byte, i) in kek_bytes.iter_mut().zip(0u8..) {
        *byte = i.wrapping_mul(13).wrapping_add(7);
    }
    let kek = encryption::KeyEncryptionKey::from_bytes(kek_bytes);
    let kek_id = [0x42u8; KEK_ID_SIZE];
    (kek, kek_id)
}

fn open_test_wal(path: &Path, config: WalConfig) -> Wal {
    let (kek, kek_id) = test_kek();
    Wal::open_with_fs(path, config, &RealFs, &kek, kek_id).expect("open wal")
}

fn make_entry(key: &[u8], value: &[u8], op: WalOperation) -> WalEntry {
    WalEntry {
        timestamp: Timestamp::from_micros(1_700_000_000_000_000),
        realm_id: RealmId::new(Uuid::new_v4()),
        operation: op,
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

#[test]
fn new_wal_file_has_hwal_version_header() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let wal = open_test_wal(
        &wal_path,
        WalConfig {
            max_size: 0,
            sync_mode: SyncMode::None,
        },
    );
    drop(wal);

    let data = std::fs::read(&wal_path).expect("read wal file");
    assert!(
        data.starts_with(b"HWAL"),
        "new WAL should start with HWAL magic, got: {:?}",
        &data[..4.min(data.len())]
    );
    assert_eq!(
        u16::from_le_bytes([data[4], data[5]]),
        1,
        "expected format version 1"
    );
    assert_eq!(
        data.len(),
        V1_RECORD_START,
        "new empty WAL should be exactly {V1_RECORD_OFFSET} bytes"
    );
}

#[test]
fn write_fence_is_reported_and_metered() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let wal = open_test_wal(
        &wal_path,
        WalConfig {
            max_size: 0,
            sync_mode: SyncMode::None,
        },
    );

    assert!(!wal.is_fenced(), "a healthy WAL must not report a fence");
    assert!(
        !crate::metrics::metrics()
            .render()
            .contains("hearth_wal_write_fenced"),
        "the fence time series must be absent until a fence engages"
    );

    wal.engage_fence("test_fault");

    assert!(wal.is_fenced(), "the fence must be reported once engaged");
    wal.append(&make_entry(b"after-fence", b"v", WalOperation::Put))
        .expect_err("a fenced WAL must refuse every write");

    let rendered = crate::metrics::metrics().render();
    assert!(
        rendered.contains("hearth_wal_write_fenced{reason=\"test_fault\"} 1"),
        "the fence must raise its metric; got: {rendered}"
    );
}

#[test]
fn legacy_v0_wal_with_records_migrated_and_persisted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("legacy-records.wal");
    let config = WalConfig {
        max_size: 0,
        sync_mode: SyncMode::None,
    };

    let entry1 = make_entry(b"v0-key-1", b"v0-val-1", WalOperation::Put);
    let entry2 = make_entry(b"v0-key-2", b"v0-val-2", WalOperation::Put);

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }
    let v1_bytes = std::fs::read(&wal_path).expect("read v1");
    std::fs::write(&wal_path, &v1_bytes[WAL_VERSION_HEADER_SIZE..]).expect("write v0");

    {
        let wal = open_test_wal(&wal_path, config.clone());
        assert_eq!(
            wal.read_all().expect("read migrated"),
            vec![entry1.clone(), entry2.clone()],
            "a v0 segment's records must survive the migration"
        );
    }

    let migrated = std::fs::read(&wal_path).expect("re-read");
    assert!(
        migrated.starts_with(&WAL_MAGIC),
        "the migrated form must be written back to disk"
    );
    assert_eq!(
        migrated.len(),
        v1_bytes.len(),
        "the migrated form must hold every record"
    );

    let wal = open_test_wal(&wal_path, config);
    assert_eq!(
        wal.read_all().expect("read after restart"),
        vec![entry1, entry2],
        "the persisted migration must reopen as a v1 segment"
    );
}

#[test]
fn corrupt_magic_does_not_rewrite_the_segment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: 0,
        sync_mode: SyncMode::None,
    };

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&make_entry(b"key-1", b"value-1", WalOperation::Put))
            .expect("append 1");
        wal.append(&make_entry(b"key-2", b"value-2", WalOperation::Put))
            .expect("append 2");
    }

    let mut bytes = std::fs::read(&wal_path).expect("read wal");
    bytes[0] = b'X';
    std::fs::write(&wal_path, &bytes).expect("write corrupted wal");

    let (kek, kek_id) = test_kek();
    let result = Wal::open_with_fs(&wal_path, config, &RealFs, &kek, kek_id);
    assert!(
        result.is_err(),
        "a corrupt magic must not open as a legacy v0 segment"
    );

    assert_eq!(
        std::fs::read(&wal_path).expect("re-read wal"),
        bytes,
        "a failed open must leave the segment byte-identical, so the \
         operator can still repair or copy it"
    );
}

#[test]
fn partial_wal_header_reinitialised_rather_than_refused() {
    for truncate_to in [1u64, 3, 5, 40, 81] {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let config = WalConfig {
            max_size: 0,
            sync_mode: SyncMode::None,
        };

        let entry = make_entry(b"after-repair", b"value", WalOperation::Put);

        {
            let wal = open_test_wal(&wal_path, config.clone());
            drop(wal);
        }
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&wal_path)
                .expect("open for truncation");
            file.set_len(truncate_to).expect("truncate header");
        }

        {
            let wal = open_test_wal(&wal_path, config.clone());
            assert_eq!(
                wal.read_all().expect("read after repair"),
                vec![],
                "a {truncate_to}-byte header holds no record"
            );
            wal.append(&entry).expect("append after repair");
        }

        let wal = open_test_wal(&wal_path, config);
        assert_eq!(
            wal.read_all().expect("read after restart"),
            vec![entry],
            "the record written after repair must replay (truncate_to={truncate_to})"
        );
    }
}

#[test]
fn legacy_v0_wal_migrated_to_v1_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("legacy.wal");
    let (kek, kek_id) = test_kek();

    {
        let dek = encryption::generate_dek().expect("generate dek");
        let enc_header = encryption::wrap_dek(&dek, &kek, kek_id).expect("wrap dek");
        std::fs::write(&wal_path, enc_header.to_bytes()).expect("write v0 wal");
    }

    let wal = Wal::open_with_fs(&wal_path, WalConfig::default(), &RealFs, &kek, kek_id)
        .expect("open migrated wal");
    let entries = wal.read_all().expect("read migrated wal");
    assert!(
        entries.is_empty(),
        "migrated empty WAL should have no records"
    );
    drop(wal);

    let data = std::fs::read(&wal_path).expect("read migrated file");
    assert!(
        data.starts_with(b"HWAL"),
        "v0 file should have been migrated to v1 on open"
    );
    assert_eq!(
        u16::from_le_bytes([data[4], data[5]]),
        1,
        "migrated file should be at version 1"
    );
}

#[test]
fn v1_wal_entries_survive_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let entry = make_entry(b"persist-key", b"persist-val", WalOperation::Put);

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        wal.append(&entry).expect("append");
    }
    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read all");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, b"persist-key");
        assert_eq!(entries[0].value, b"persist-val");
    }
}

#[test]
fn wal_entry_put_serde_round_trip() {
    let entry = make_entry(b"users/alice", b"data-here", WalOperation::Put);
    let bytes = entry.serialize().expect("serialize");
    let decoded = WalEntry::deserialize(&bytes).expect("deserialize");
    assert_eq!(entry, decoded);
}

#[test]
fn wal_entry_delete_serde_round_trip() {
    let entry = make_entry(b"users/bob", b"", WalOperation::Delete);
    let bytes = entry.serialize().expect("serialize");
    let decoded = WalEntry::deserialize(&bytes).expect("deserialize");
    assert_eq!(entry, decoded);
}

#[test]
fn empty_wal_returns_no_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let wal = open_test_wal(&wal_path, WalConfig::default());
    let entries = wal.read_all().expect("read");
    assert_eq!(entries, [] as [crate::storage::wal::WalEntry; 0]);
}

#[test]
fn append_single_entry_and_read_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let wal = open_test_wal(&wal_path, WalConfig::default());

    let entry = make_entry(b"key1", b"value1", WalOperation::Put);
    wal.append(&entry).expect("append");

    let entries = wal.read_all().expect("read");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], entry);
}

#[test]
fn append_multiple_preserves_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let wal = open_test_wal(&wal_path, WalConfig::default());

    let mut expected = Vec::new();
    for i in 0..10 {
        let entry = make_entry(
            format!("key{i}").as_bytes(),
            format!("val{i}").as_bytes(),
            WalOperation::Put,
        );
        wal.append(&entry).expect("append");
        expected.push(entry);
    }

    let entries = wal.read_all().expect("read");
    assert_eq!(entries.len(), 10);
    assert_eq!(entries, expected);
}

#[test]
fn wal_data_persists_across_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let entry = make_entry(b"durable-key", b"durable-val", WalOperation::Put);

    {
        let wal = open_test_wal(
            &wal_path,
            WalConfig {
                sync_mode: SyncMode::EveryWrite,
                ..WalConfig::default()
            },
        );
        wal.append(&entry).expect("append");
    }

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], entry);
    }
}

#[test]
fn wal_recovery_stops_at_corruption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let entry1 = make_entry(b"good1", b"val1", WalOperation::Put);
    let entry2 = make_entry(b"good2", b"val2", WalOperation::Put);

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }

    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for corruption");
        file.write_all(b"GARBAGE_CORRUPT_DATA_HERE")
            .expect("write garbage");
        file.sync_all().expect("sync");
    }

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], entry1);
        assert_eq!(entries[1], entry2);
    }
}

#[test]
fn corrupt_tail_truncated_so_post_recovery_appends_survive_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let entry1 = make_entry(b"good1", b"val1", WalOperation::Put);
    let entry2 = make_entry(b"good2", b"val2", WalOperation::Put);
    let post = make_entry(b"post-recovery", b"must-survive", WalOperation::Put);

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }

    let original = std::fs::read(&wal_path).expect("read wal file");
    let original_header: Vec<u8> = original
        [WAL_VERSION_HEADER_SIZE..WAL_VERSION_HEADER_SIZE + ENCRYPTION_HEADER_SIZE]
        .to_vec();

    const GARBAGE: &[u8] = b"POWER_LOSS_GARBAGE_PARTIAL_RECORD";
    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for corruption");
        file.write_all(GARBAGE).expect("write garbage");
        file.sync_all().expect("sync");
    }

    let corrupt_size = std::fs::metadata(&wal_path).expect("stat").len();

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read after recovery");
        assert_eq!(entries, vec![entry1.clone(), entry2.clone()]);
    }

    let recovered = std::fs::read(&wal_path).expect("read wal file");
    assert!(
        (recovered.len() as u64) < corrupt_size,
        "corrupt tail must be truncated on recovery: {corrupt_size} -> {} bytes",
        recovered.len()
    );
    assert!(
        !recovered.windows(GARBAGE.len()).any(|w| w == GARBAGE),
        "the corrupt tail bytes must not remain in the recovered segment"
    );
    assert_ne!(
        &recovered[WAL_VERSION_HEADER_SIZE..WAL_VERSION_HEADER_SIZE + ENCRYPTION_HEADER_SIZE],
        &original_header[..],
        "recovery must install a fresh wrapped DEK"
    );

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        wal.append(&post).expect("append after recovery");
    }

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read after second open");
        assert_eq!(
            entries,
            vec![entry1, entry2, post],
            "post-recovery append must survive the next restart"
        );
    }
}

fn frame_offset(data: &[u8], index: usize) -> usize {
    let mut pos = V1_RECORD_START;
    for _ in 0..index {
        let len = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("len bytes")) as usize;
        pos += 4 + len + 4;
    }
    pos
}

#[test]
fn open_refuses_mid_segment_corruption_and_preserves_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let entries: Vec<WalEntry> = (0..4)
        .map(|i| make_entry(format!("key-{i}").as_bytes(), b"val", WalOperation::Put))
        .collect();
    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        for e in &entries {
            wal.append(e).expect("append");
        }
    }

    let mut data = std::fs::read(&wal_path).expect("read wal");
    let target = frame_offset(&data, 1) + 4;
    data[target] ^= 0x01;
    std::fs::write(&wal_path, &data).expect("write corrupted wal");

    let (kek, kek_id) = test_kek();
    let result = Wal::open_with_fs(&wal_path, WalConfig::default(), &RealFs, &kek, kek_id);
    match result {
        Err(StorageError::WalMidSegmentCorruption {
            recovered_records, ..
        }) => {
            assert_eq!(
                recovered_records, 1,
                "one record replays before the corruption"
            );
        }
        Err(other) => panic!("expected WalMidSegmentCorruption, got: {other}"),
        Ok(_) => {
            panic!("open must refuse a mid-segment corruption with valid records after it")
        }
    }

    let after = std::fs::read(&wal_path).expect("read wal after refused open");
    assert_eq!(after, data, "a refused open must not rewrite the segment");
}

#[test]
fn open_refuses_corrupt_length_field_hiding_survivors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let entries: Vec<WalEntry> = (0..4)
        .map(|i| make_entry(format!("key-{i}").as_bytes(), b"val", WalOperation::Put))
        .collect();
    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        for e in &entries {
            wal.append(e).expect("append");
        }
    }

    let mut data = std::fs::read(&wal_path).expect("read wal");
    let len_field = frame_offset(&data, 1);
    data[len_field..len_field + 4].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
    std::fs::write(&wal_path, &data).expect("write corrupted wal");

    let (kek, kek_id) = test_kek();
    let result = Wal::open_with_fs(&wal_path, WalConfig::default(), &RealFs, &kek, kek_id);
    match result {
        Err(StorageError::WalMidSegmentCorruption { .. }) => {}
        Err(other) => panic!("expected WalMidSegmentCorruption, got: {other}"),
        Ok(_) => panic!("open must refuse a corrupt length field that hides survivors"),
    }

    let after = std::fs::read(&wal_path).expect("read wal after refused open");
    assert_eq!(after, data, "a refused open must not rewrite the segment");
}

fn log_of_records(
    count: usize,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    Vec<WalEntry>,
    Vec<u8>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let entries: Vec<WalEntry> = (0..count)
        .map(|i| make_entry(format!("key-{i}").as_bytes(), b"val", WalOperation::Put))
        .collect();
    let config = WalConfig {
        max_size: 0,
        sync_mode: SyncMode::None,
    };
    let wal = open_test_wal(&wal_path, config);
    for entry in &entries {
        wal.append(entry).expect("append");
    }
    drop(wal);
    let data = std::fs::read(&wal_path).expect("read wal");
    (dir, wal_path, entries, data)
}

fn assert_refused_as_mid_segment(wal_path: &Path, damaged: &[u8], recovered: u64, case: &str) {
    std::fs::write(wal_path, damaged).expect("write damaged wal");
    let (kek, kek_id) = test_kek();
    match Wal::open_with_fs(wal_path, WalConfig::default(), &RealFs, &kek, kek_id) {
        Err(StorageError::WalMidSegmentCorruption {
            recovered_records, ..
        }) => assert_eq!(recovered_records, recovered, "{case}"),
        Err(other) => panic!("{case}: expected WalMidSegmentCorruption, got: {other}"),
        Ok(_) => panic!("{case}: intact records after the damage must stop the start"),
    }
    assert_eq!(
        std::fs::read(wal_path).expect("read wal"),
        damaged,
        "{case}: a refused open must not rewrite the segment"
    );
}

#[test]
fn damage_of_any_length_before_intact_records_is_refused() {
    for damaged_records in [1, 32, 33, 40, 97] {
        let (_dir, wal_path, _, data) = log_of_records(100);
        let start = frame_offset(&data, 2);
        let end = frame_offset(&data, 2 + damaged_records);

        let mut garbage = data.clone();
        garbage[start..end].fill(0xA5);
        let case = format!("{damaged_records} records overwritten with garbage");
        assert_refused_as_mid_segment(&wal_path, &garbage, 2, &case);

        let mut zeros = data.clone();
        zeros[start..end].fill(0);
        let case = format!("{damaged_records} records overwritten with zeros");
        assert_refused_as_mid_segment(&wal_path, &zeros, 2, &case);
    }
}

#[test]
fn a_zero_filled_tail_is_dropped() {
    for zeros in [7, 8, 23, 24, 82, 4096, 65536] {
        let (_dir, wal_path, mut entries, mut data) = log_of_records(3);
        data.resize(data.len() + zeros, 0);
        std::fs::write(&wal_path, &data).expect("write wal");

        let after = make_entry(b"after", b"val", WalOperation::Put);
        {
            let wal = open_test_wal(&wal_path, WalConfig::default());
            assert_eq!(wal.read_all().expect("read"), entries, "{zeros} zero bytes");
            wal.append(&after).expect("append after recovery");
        }
        entries.push(after);
        let wal = open_test_wal(&wal_path, WalConfig::default());
        assert_eq!(wal.read_all().expect("read"), entries, "{zeros} zero bytes");
    }
}

#[test]
fn a_header_of_zeros_with_no_records_is_written_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    std::fs::write(&wal_path, [0u8; V1_RECORD_START]).expect("write zeros");

    let entry = make_entry(b"after-repair", b"value", WalOperation::Put);
    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        assert_eq!(wal.read_all().expect("read"), vec![]);
        wal.append(&entry).expect("append");
    }
    let wal = open_test_wal(&wal_path, WalConfig::default());
    assert_eq!(wal.read_all().expect("read"), vec![entry]);
}

#[test]
fn a_header_of_zeros_before_records_is_refused() {
    let (_dir, wal_path, _, mut data) = log_of_records(3);
    data[..V1_RECORD_START].fill(0);
    std::fs::write(&wal_path, &data).expect("write wal");

    let (kek, kek_id) = test_kek();
    let err = Wal::open_with_fs(&wal_path, WalConfig::default(), &RealFs, &kek, kek_id)
        .expect_err("records follow the lost header");
    assert!(matches!(err, StorageError::Crypto { .. }), "{err}");
    assert_eq!(std::fs::read(&wal_path).expect("read wal"), data);
}

#[test]
fn open_refuses_an_authenticated_record_that_does_not_decode() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: 0,
        sync_mode: SyncMode::None,
    };

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&make_entry(b"before", b"v", WalOperation::Put))
            .expect("append");
        let mut undecodable = make_entry(b"future", b"v", WalOperation::Put)
            .serialize()
            .expect("serialize");
        undecodable[24] = 0x7F;
        assert!(WalEntry::deserialize(&undecodable).is_err());
        wal.write_entry_no_sync(&undecodable, || Ok(()), || Ok(()))
            .expect("write the undecodable record");
        wal.append(&make_entry(b"after-1", b"v", WalOperation::Put))
            .expect("append");
        wal.append(&make_entry(b"after-2", b"v", WalOperation::Put))
            .expect("append");
    }
    let before = std::fs::read(&wal_path).expect("read wal");

    let (kek, kek_id) = test_kek();
    let result = Wal::open_with_fs(&wal_path, config, &RealFs, &kek, kek_id);
    match result {
        Err(StorageError::DeserializationFailed { reason }) => {
            assert!(
                reason.contains("record 1"),
                "the error must name the undecodable record: {reason}"
            );
        }
        Err(other) => panic!("expected DeserializationFailed, got: {other}"),
        Ok(wal) => panic!(
            "open must refuse an authenticated record that does not decode; it replayed {} \
             record(s) and truncated the rest",
            wal.read_all().map(|e| e.len()).unwrap_or_default()
        ),
    }

    let after = std::fs::read(&wal_path).expect("read wal after refused open");
    assert_eq!(after, before, "a refused open must not rewrite the segment");
}

#[test]
fn wal_rotation_at_size_threshold() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let config = WalConfig {
        max_size: 500,
        sync_mode: SyncMode::None,
    };
    let wal = open_test_wal(&wal_path, config);

    for i in 0..20 {
        let entry = make_entry(
            format!("key-{i}").as_bytes(),
            format!("value-{i}").as_bytes(),
            WalOperation::Put,
        );
        wal.append(&entry).expect("append");
    }

    let entries = wal.read_all().expect("read");
    assert!(
        entries.len() < 20,
        "expected rotation to truncate, got {} entries",
        entries.len()
    );
}

#[test]
fn wal_reads_across_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let config = WalConfig {
        max_size: 500,
        sync_mode: SyncMode::None,
    };
    let wal = open_test_wal(&wal_path, config);

    for i in 0..30 {
        let entry = make_entry(
            format!("burst-{i}").as_bytes(),
            format!("val-{i}").as_bytes(),
            WalOperation::Put,
        );
        wal.append(&entry).expect("append");
    }

    let post_entry = make_entry(b"post-rotate", b"survives", WalOperation::Put);
    wal.append(&post_entry).expect("append post");

    let entries = wal.read_all().expect("read");
    assert!(
        entries.iter().any(|e| e.key == b"post-rotate"),
        "post-rotation entry should be readable"
    );
}

#[test]
fn rotation_counter_resets_atomically_with_dek() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("rot_atomic.wal");

    let config = WalConfig {
        max_size: 600,
        sync_mode: SyncMode::EveryWrite,
    };

    let post1 = make_entry(b"post-rotate-1", b"val-1", WalOperation::Put);
    let post2 = make_entry(b"post-rotate-2", b"val-2", WalOperation::Put);
    let post3 = make_entry(b"post-rotate-3", b"val-3", WalOperation::Put);

    {
        let wal = open_test_wal(&wal_path, config.clone());
        for i in 0..10u8 {
            wal.append(&make_entry(
                format!("fill-{i}").as_bytes(),
                b"filler",
                WalOperation::Put,
            ))
            .expect("fill");
        }
        wal.append(&post1).expect("post1");
        wal.append(&post2).expect("post2");
        wal.append(&post3).expect("post3");

        let entries = wal.read_all().expect("read live");
        assert!(
            entries.iter().any(|e| e.key == b"post-rotate-1"),
            "post1 must be readable after rotation"
        );
        assert!(
            entries.iter().any(|e| e.key == b"post-rotate-2"),
            "post2 must be readable after rotation"
        );
        assert!(
            entries.iter().any(|e| e.key == b"post-rotate-3"),
            "post3 must be readable after rotation"
        );
    }

    {
        let wal = open_test_wal(&wal_path, config);
        assert!(
            wal.read_all()
                .expect("read after reopen")
                .iter()
                .any(|e| e.key == b"post-rotate-1"),
            "post1 must survive WAL reopen"
        );
        wal.append(&make_entry(b"after-reopen", b"ok", WalOperation::Put))
            .expect("append after reopen");
        assert!(
            wal.read_all()
                .expect("read after extra append")
                .iter()
                .any(|e| e.key == b"after-reopen"),
            "entry written after reopen must be readable"
        );
    }
}

#[test]
fn counter_reconstructed_from_disk_on_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("counter_reopen.wal");
    const N: usize = 5;

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        for i in 0..N {
            wal.append(&make_entry(
                format!("k{i}").as_bytes(),
                format!("v{i}").as_bytes(),
                WalOperation::Put,
            ))
            .expect("write");
        }
    }

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        assert_eq!(
            wal.read_all().expect("read before extra").len(),
            N,
            "expected {N} entries before extra write"
        );
        wal.append(&make_entry(b"extra", b"e", WalOperation::Put))
            .expect("extra write");
        let after = wal.read_all().expect("read after extra");
        assert_eq!(after.len(), N + 1, "expected {} entries", N + 1);
        assert_eq!(after.last().expect("last").key, b"extra");
    }
}

#[test]
fn wal_tampered_gcm_ciphertext_detected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let entry1 = make_entry(b"good1", b"val1", WalOperation::Put);
    let entry2 = make_entry(b"good2", b"val2", WalOperation::Put);

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }

    {
        let mut data = std::fs::read(&wal_path).expect("read wal");
        let mut pos = V1_RECORD_START;

        if pos + 4 <= data.len() {
            let len0 =
                u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4-byte slice")) as usize;
            pos += 4 + len0 + 4;
        }
        if pos + 4 <= data.len() {
            let len1 =
                u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4-byte slice")) as usize;
            let tag_pos = pos + 4 + len1 - 1;
            data[tag_pos] ^= 0xFF;
        }

        std::fs::write(&wal_path, &data).expect("write tampered wal");
    }

    {
        let wal = open_test_wal(&wal_path, WalConfig::default());
        let entries = wal.read_all().expect("read");
        assert_eq!(
            entries.len(),
            1,
            "only first record should survive tampering"
        );
        assert_eq!(entries[0], entry1);
    }
}

fn arb_wal_entry() -> impl Strategy<Value = WalEntry> {
    (
        any::<i64>(),
        any::<[u8; 16]>(),
        prop_oneof![Just(0u8), Just(1u8)],
        prop::collection::vec(any::<u8>(), 0..256),
        prop::collection::vec(any::<u8>(), 0..256),
    )
        .prop_map(|(ts, uuid_bytes, op_byte, key, value)| {
            let operation = if op_byte == 0 {
                WalOperation::Put
            } else {
                WalOperation::Delete
            };
            WalEntry {
                timestamp: Timestamp::from_micros(ts),
                realm_id: RealmId::new(Uuid::from_bytes(uuid_bytes)),
                operation,
                key,
                value,
            }
        })
}

fn arb_batch_entries() -> impl Strategy<Value = Vec<BatchEntry>> {
    let entry = (
        any::<bool>(),
        proptest::collection::vec(any::<u8>(), 0..48),
        proptest::collection::vec(any::<u8>(), 0..48),
    )
        .prop_map(|(put, key, value)| BatchEntry {
            operation: if put {
                WalOperation::Put
            } else {
                WalOperation::Delete
            },
            key,
            value,
        });
    proptest::collection::vec(entry, 0..12)
}

#[test]
fn decode_batch_payload_oversized_count_does_not_over_allocate() {
    let mut data = vec![0u8; 4];
    data[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    let result = decode_batch_payload(&data).expect("capped count → empty Ok, not OOM");
    assert!(result.is_empty(), "no sub-entry bytes → no entries decoded");
}

proptest! {
    #[test]
    fn proptest_entry_serde_round_trip(entry in arb_wal_entry()) {
        let bytes = entry.serialize().expect("serialize");
        let decoded = WalEntry::deserialize(&bytes).expect("deserialize");
        prop_assert_eq!(entry, decoded);
    }

    #[test]
    fn proptest_batch_payload_round_trips(entries in arb_batch_entries()) {
        let bytes = encode_batch_payload(&entries).expect("encode");
        let decoded = decode_batch_payload(&bytes).expect("decode");
        prop_assert_eq!(entries, decoded);
    }

    #[test]
    fn proptest_decode_batch_payload_reads_only_its_input(
        entries in arb_batch_entries(),
        damaged_at in any::<prop::sample::Index>(),
        damage in any::<u8>(),
        cut_at in any::<prop::sample::Index>(),
    ) {
        let mut data = encode_batch_payload(&entries).expect("encode");
        let at = damaged_at.index(data.len());
        data[at] = damage;
        data.truncate(cut_at.index(data.len() + 1));
        if let Ok(entries) = decode_batch_payload(&data) {
            let read: usize = entries
                .iter()
                .map(|entry| 9 + entry.key.len() + entry.value.len())
                .sum();
            prop_assert!(4 + read <= data.len());
        }
    }

    #[test]
    fn proptest_random_writes_maintain_order(
        entries in prop::collection::vec(arb_wal_entry(), 1..50)
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let config = WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        };
        let wal = open_test_wal(&wal_path, config);

        for entry in &entries {
            wal.append(entry).expect("append");
        }

        let read_back = wal.read_all().expect("read");
        prop_assert_eq!(entries, read_back);
    }

    #[test]
    fn proptest_wal_replay_prefix_consistency(
        entries in prop::collection::vec(arb_wal_entry(), 1..30)
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("test.wal");
        let config = WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        };

        {
            let wal = open_test_wal(&wal_path, config.clone());
            for entry in &entries {
                wal.append(entry).expect("append");
            }
        }

        {
            let wal = open_test_wal(&wal_path, config);
            let read_back = wal.read_all().expect("read");
            prop_assert_eq!(entries, read_back);
        }
    }
}

fn test_signal() -> Arc<(Mutex<CommitSignal>, Condvar)> {
    Arc::new((Mutex::new(CommitSignal::default()), Condvar::new()))
}

#[test]
fn leader_guard_drop_does_not_fail_committed_writer() {
    let signal = test_signal();
    signal.0.lock().expect("fresh mutex").completed = 3;

    let group = Arc::new(Mutex::new(GroupState {
        pending: VecDeque::new(),
        leader_active: true,
        next_ticket: 4,
    }));

    let guard = LeaderGuard {
        group: Arc::clone(&group),
        signal: Arc::clone(&signal),
        in_flight_from: None,
        lead: Lead::Committing,
    };
    drop(guard);

    let sig = signal.0.lock().expect("signal mutex must not be poisoned");
    assert_eq!(
        sig.completed, 3,
        "watermark must not regress on an armed drop"
    );
    match &sig.failed_from {
        None => {}
        Some((from, msg)) => panic!(
            "committed writers must not be retroactively failed; \
             got failed_from=({from}, {msg})"
        ),
    }
}

#[test]
fn no_writer_can_lead_before_the_failure_of_the_last_leader_is_recorded() {
    let signal = test_signal();
    let group = Arc::new(Mutex::new(GroupState {
        pending: VecDeque::new(),
        leader_active: true,
        next_ticket: 3,
    }));
    let (leads, next_leader) = std::sync::mpsc::channel();

    std::thread::scope(|scope| {
        let signal_held = signal.0.lock().expect("fresh mutex");
        scope.spawn(|| {
            drop(LeaderGuard {
                group: Arc::clone(&group),
                signal: Arc::clone(&signal),
                in_flight_from: Some(1),
                lead: Lead::Committing,
            });
        });
        scope.spawn(|| {
            while group.lock().expect("group").leader_active {
                std::thread::yield_now();
            }
            leads.send(()).expect("the test listens");
        });
        assert_eq!(
            next_leader.recv_timeout(Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "the next leader would record its own, later ticket as the first failure"
        );
        drop(signal_held);
        next_leader
            .recv_timeout(Duration::from_secs(10))
            .expect("the place of the leader is free afterwards");
    });

    let sig = signal.0.lock().expect("signal");
    assert_eq!(sig.failed_from.as_ref().map(|(from, _)| *from), Some(1));
    assert_eq!(sig.completed, 2);
}

#[test]
fn leader_guard_drop_on_poisoned_group_mutex_releases_in_flight() {
    let signal = test_signal();
    let group = Arc::new(Mutex::new(GroupState {
        pending: VecDeque::new(),
        leader_active: true,
        next_ticket: 3,
    }));

    {
        let g = Arc::clone(&group);
        std::thread::spawn(move || {
            let _lock = g.lock().expect("fresh mutex should not be poisoned");
            panic!("poison the group mutex for R2 test");
        })
        .join()
        .expect_err("spawned thread must have panicked");
    }
    assert!(
        group.lock().is_err(),
        "group mutex must be poisoned after thread panic"
    );

    let guard = LeaderGuard {
        group: Arc::clone(&group),
        signal: Arc::clone(&signal),
        in_flight_from: Some(1),
        lead: Lead::Committing,
    };
    drop(guard);

    let sig = signal.0.lock().expect("signal mutex must not be poisoned");
    assert_eq!(
        sig.completed, 2,
        "watermark must cover every issued ticket so no writer waits forever"
    );
    let (from, msg) = sig
        .failed_from
        .as_ref()
        .expect("in-flight writer must receive an error on the drop path");
    assert_eq!(*from, 1, "failure must start at the in-flight batch");
    assert!(!msg.is_empty(), "error message must be populated");
}

#[test]
fn earlier_tickets_keep_their_ack_when_a_later_batch_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal = open_test_wal(&dir.path().join("test.wal"), WalConfig::default());
    {
        let mut sig = wal.commit_signal.0.lock().expect("fresh mutex");
        sig.completed = 10;
        sig.failed_from = Some((6, "write fault".to_string()));
    }
    for ticket in 1..=10u64 {
        let answer = wal.await_ticket_or_lead(ticket, &mut Some(|| Ok(())));
        assert_eq!(
            answer.map_err(|e| e.to_string().contains("write fault")),
            if ticket < 6 { Ok(()) } else { Err(true) },
            "ticket {ticket}"
        );
    }
}

struct PacedSyncFs {
    gate: Arc<(Mutex<bool>, Condvar)>,
    entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    delay: std::time::Duration,
}

struct PacedSyncFile {
    inner: Box<dyn FsFile>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    delay: std::time::Duration,
}

impl FsFile for PacedSyncFile {
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.inner.write_all(buf)
    }
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
        self.inner.read_to_end(buf)
    }
    fn sync_all(&self) -> std::io::Result<()> {
        self.inner.sync_all()
    }
    fn sync_data(&self) -> std::io::Result<()> {
        if let Some(tx) = self.entered.lock().expect("entered").take() {
            let _ = tx.send(());
            let (lock, cv) = &*self.gate;
            let mut closed = lock.lock().expect("gate");
            while *closed {
                closed = cv.wait(closed).expect("gate wait");
            }
        } else {
            std::thread::sleep(self.delay);
        }
        self.inner.sync_data()
    }
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
    fn set_len(&self, size: u64) -> std::io::Result<()> {
        self.inner.set_len(size)
    }
}

impl Fs for PacedSyncFs {
    fn open_append(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
        Ok(Box::new(PacedSyncFile {
            inner: RealFs.open_append(path)?,
            gate: Arc::clone(&self.gate),
            entered: Arc::clone(&self.entered),
            delay: self.delay,
        }))
    }
    fn create(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
        Ok(Box::new(PacedSyncFile {
            inner: RealFs.create(path)?,
            gate: Arc::clone(&self.gate),
            entered: Arc::clone(&self.entered),
            delay: self.delay,
        }))
    }
    fn open_read(&self, path: &Path) -> std::io::Result<Box<dyn FsFile>> {
        RealFs.open_read(path)
    }
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        RealFs.read(path)
    }
    fn write(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        RealFs.write(path, data)
    }
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        RealFs.create_dir_all(path)
    }
    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
        RealFs.read_dir(path)
    }
    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        RealFs.remove_file(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        RealFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
        RealFs.sync_dir(dir)
    }
}

#[test]
fn a_group_commit_leader_returns_while_writers_keep_the_queue_busy() {
    const LEADER_BOUND: u64 = 32;
    const GIVE_UP_AT: u64 = 400;

    let dir = tempfile::tempdir().expect("tempdir");
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let gate = Arc::new((Mutex::new(true), Condvar::new()));
    let fs = Arc::new(PacedSyncFs {
        gate: Arc::clone(&gate),
        entered: Arc::new(Mutex::new(Some(entered_tx))),
        delay: std::time::Duration::from_millis(2),
    });
    let (kek, kek_id) = test_kek();
    let wal = Arc::new(
        Wal::open_with_fs(
            &dir.path().join("test.wal"),
            WalConfig::default(),
            &*fs,
            &kek,
            kek_id,
        )
        .expect("open wal"),
    );

    let probe = {
        let wal = Arc::clone(&wal);
        std::thread::spawn(move || {
            wal.append(&make_entry(b"probe", b"v", WalOperation::Put))
                .expect("probe append");
            wal.commit_profile().batches
        })
    };
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the probe never reached its fsync");

    let stop = Arc::new(AtomicBool::new(false));
    let writers: Vec<_> = (0..8)
        .map(|w| {
            let wal = Arc::clone(&wal);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::SeqCst) && wal.commit_profile().batches < GIVE_UP_AT {
                    wal.append(&make_entry(
                        format!("w{w}-{n}").as_bytes(),
                        b"v",
                        WalOperation::Put,
                    ))
                    .expect("writer append");
                    n += 1;
                }
                n
            })
        })
        .collect();

    {
        let (lock, cv) = &*gate;
        *lock.lock().expect("gate") = false;
        cv.notify_all();
    }
    let batches_when_probe_returned = probe.join().expect("probe");
    stop.store(true, Ordering::SeqCst);
    let written: u64 = writers.into_iter().map(|w| w.join().expect("writer")).sum();

    assert!(
        batches_when_probe_returned <= LEADER_BOUND,
        "the leader's own write returned only after {batches_when_probe_returned} batches: \
         it kept leading while other writers kept the queue non-empty"
    );
    let replayed = wal.read_all().expect("read back").len() as u64;
    assert_eq!(
        replayed,
        written + 1,
        "every acknowledged append is in the WAL"
    );
}
