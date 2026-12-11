use std::io::Write;
use std::sync::Arc;

use hearth::core::{RealmId, Timestamp};
use hearth::storage::encryption;
use hearth::storage::error::StorageError;
use hearth::storage::fs::RealFs;
use hearth::storage::migrations::WAL_VERSION_HEADER_SIZE;
use hearth::storage::wal::{SyncMode, Wal, WalConfig, WalEntry, WalOperation};

use crate::FaultFs;

fn test_kek() -> (encryption::KeyEncryptionKey, encryption::KekId) {
    let mut kek_bytes = [0u8; 32];
    for (i, b) in kek_bytes.iter_mut().enumerate() {
        *b = (i * 13 + 7) as u8;
    }
    let kek = encryption::KeyEncryptionKey::from_bytes(kek_bytes);
    let kek_id = [0x42u8; encryption::KEK_ID_SIZE];
    (kek, kek_id)
}

fn open_test_wal(path: &std::path::Path, config: WalConfig) -> Wal {
    let (kek, kek_id) = test_kek();
    Wal::open_with_fs(path, config, Arc::new(RealFs), &kek, kek_id).expect("open wal")
}

fn make_entry(key: &[u8], value: &[u8]) -> WalEntry {
    WalEntry {
        timestamp: Timestamp::from_micros(1_700_000_000_000_000),
        realm_id: RealmId::generate(),
        operation: WalOperation::Put,
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

#[test]
fn simulation_crash_mid_write() {
    let seed = 42u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let entry1 = make_entry(b"committed-1", b"value-1");
    let entry2 = make_entry(b"committed-2", b"value-2");
    let entry3 = make_entry(b"in-flight", b"never-committed");

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }

    {
        let payload = entry3.serialize();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for partial write");

        #[allow(clippy::cast_possible_truncation)]
        let payload_len = payload.len() as u32;
        file.write_all(&payload_len.to_le_bytes())
            .expect("write length");

        let half = payload.len() / 2;
        file.write_all(&payload[..half])
            .expect("write partial payload");

        file.sync_all().expect("sync");
    }

    {
        let wal = open_test_wal(&wal_path, config);
        let entries = wal.read_all().expect("read");
        assert_eq!(
            entries.len(),
            2,
            "crash mid-write: only committed entries should survive (seed={seed})"
        );
        assert_eq!(entries[0], entry1);
        assert_eq!(entries[1], entry2);
    }
}

#[test]
fn simulation_crash_mid_fsync() {
    let seed = 43u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let entry1 = make_entry(b"safe-key", b"safe-value");

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append 1");
    }

    {
        let payload = make_entry(b"unsafe-key", b"unsafe-val").serialize();

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for corrupt write");

        #[allow(clippy::cast_possible_truncation)]
        let payload_len = payload.len() as u32;
        file.write_all(&payload_len.to_le_bytes())
            .expect("write length");
        file.write_all(&payload).expect("write payload");
        file.write_all(&[0xFF, 0xFE, 0xFD, 0xFC])
            .expect("write bad CRC");
        file.sync_all().expect("sync");
    }

    {
        let wal = open_test_wal(&wal_path, config);
        let entries = wal.read_all().expect("read");
        assert_eq!(
            entries.len(),
            1,
            "crash mid-fsync: record with bad CRC must be discarded (seed={seed})"
        );
        assert_eq!(entries[0], entry1);
    }
}

#[test]
fn simulation_orphan_length_prefix_discarded_on_recovery() {
    let seed = 44u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let entry1 = make_entry(b"before-failure", b"val");

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append");
    }

    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for injection");
        file.write_all(&100u32.to_le_bytes())
            .expect("write orphan length");
        file.sync_all().expect("sync");
    }

    {
        let wal = open_test_wal(&wal_path, config);
        let entries = wal.read_all().expect("read after failure");
        assert_eq!(
            entries.len(),
            1,
            "partial record from I/O failure must be discarded (seed={seed})"
        );
        assert_eq!(entries[0], entry1);
    }
}

#[test]
fn simulation_wal_mid_record_truncation() {
    let seed = 45u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let entry1 = make_entry(b"trunc-committed", b"survives");
    let entry2 = make_entry(b"trunc-inflight", b"lost");

    let committed_len = {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append 1");
        std::fs::metadata(&wal_path)
            .expect("stat after first append")
            .len()
    };

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry2).expect("append 2");
    }

    let full_len = std::fs::metadata(&wal_path).expect("stat").len();
    let mid = committed_len + (full_len - committed_len) / 2;
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&wal_path)
            .expect("open for truncation");
        f.set_len(mid).expect("set_len mid-record");
    }

    {
        let wal = open_test_wal(&wal_path, config);
        let entries = wal.read_all().expect("read after mid-record truncation");
        assert_eq!(
            entries.len(),
            1,
            "mid-record truncation: only committed entries must survive (seed={seed})"
        );
        assert_eq!(entries[0], entry1);
    }
}

#[test]
fn simulation_wal_tail_corruption() {
    let seed = 46u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let entry1 = make_entry(b"tail-safe-1", b"val-1");
    let entry2 = make_entry(b"tail-safe-2", b"val-2");

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }

    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for tail corruption");
        file.write_all(b"\xDE\xAD\xBE\xEF\xCA\xFE\xBA\xBE\x01\x02\x03\x04\x05")
            .expect("write garbage tail");
        file.sync_all().expect("sync");
    }

    {
        let wal = open_test_wal(&wal_path, config);
        let entries = wal.read_all().expect("read after tail corruption");
        assert_eq!(
            entries.len(),
            2,
            "tail corruption: both committed entries must survive (seed={seed})"
        );
        assert_eq!(entries[0], entry1);
        assert_eq!(entries[1], entry2);
    }
}

#[test]
fn simulation_recovery_fsyncs_parent_dir_after_rename() {
    let seed = 47u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::EveryWrite,
    };

    let entry1 = make_entry(b"dir-fsync-1", b"val-1");
    let entry2 = make_entry(b"dir-fsync-2", b"val-2");

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&entry1).expect("append 1");
        wal.append(&entry2).expect("append 2");
    }

    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open for corruption");
        file.write_all(b"POWER_LOSS_GARBAGE_PARTIAL_RECORD")
            .expect("write garbage tail");
        file.sync_all().expect("sync");
    }

    let (kek, kek_id) = test_kek();
    let fs = Arc::new(FaultFs::new());
    let wal = Wal::open_with_fs(
        &wal_path,
        config,
        Arc::<FaultFs>::clone(&fs) as Arc<dyn hearth::storage::fs::Fs>,
        &kek,
        kek_id,
    )
    .expect("reopen after corruption");

    let entries = wal.read_all().expect("read after recovery");
    assert_eq!(
        entries,
        vec![entry1, entry2],
        "recovery must recover the committed prefix (seed={seed})"
    );

    let expected_parent = wal_path.parent().expect("wal has parent dir");
    let synced = fs.dir_syncs();
    assert!(
        synced.iter().any(|p| p == expected_parent),
        "recovery rename must fsync the WAL's parent dir; synced dirs were {synced:?} \
         (expected to contain {}) (seed={seed})",
        expected_parent.display()
    );
}

#[test]
fn simulation_aead_detects_tampered_ciphertext_with_valid_crc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::EveryWrite,
    };

    {
        let wal = open_test_wal(&wal_path, config.clone());
        wal.append(&make_entry(b"k1", b"v1")).expect("append 1");
        wal.append(&make_entry(b"k2", b"v2")).expect("append 2");
    }

    {
        let mut data = std::fs::read(&wal_path).expect("read wal");
        let header_size = WAL_VERSION_HEADER_SIZE + encryption::ENCRYPTION_HEADER_SIZE;
        let len_off = header_size;
        let ct_off = len_off + 4;
        let len = u32::from_le_bytes(data[len_off..len_off + 4].try_into().unwrap()) as usize;
        let crc_off = ct_off + len;

        data[ct_off + len / 2] ^= 0x01;

        let new_crc = crc32fast::hash(&data[ct_off..ct_off + len]);
        data[crc_off..crc_off + 4].copy_from_slice(&new_crc.to_le_bytes());

        std::fs::write(&wal_path, &data).expect("write tampered");
    }

    let tampered_bytes = std::fs::read(&wal_path).expect("read tampered wal");

    let (kek, kek_id) = test_kek();
    let result = Wal::open_with_fs(&wal_path, config, Arc::new(RealFs), &kek, kek_id);
    assert!(
        matches!(result, Err(StorageError::Crypto { .. })),
        "tampered ciphertext must be rejected with Crypto error; got {:?}",
        result.map(|_| "opened")
    );

    assert_eq!(
        std::fs::read(&wal_path).expect("re-read wal"),
        tampered_bytes,
        "a failed open must not rewrite or truncate the segment"
    );
}

#[test]
fn simulation_none_sync_write_fault_does_not_burn_record_number() {
    let seed = 48u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let doomed = make_entry(b"doomed", b"never-lands");
    let survivor = make_entry(b"survivor", b"must-replay");

    let (kek, kek_id) = test_kek();
    let fs = Arc::new(FaultFs::new());
    {
        let wal = Wal::open_with_fs(
            &wal_path,
            config.clone(),
            Arc::<FaultFs>::clone(&fs) as Arc<dyn hearth::storage::fs::Fs>,
            &kek,
            kek_id,
        )
        .expect("open wal");

        fs.config.arm_write_failure();
        wal.append(&doomed)
            .expect_err("an injected write fault must surface to the caller");

        wal.append(&survivor)
            .expect("a healthy append after one failed write must succeed");
    }

    let wal = Wal::open_with_fs(&wal_path, config, Arc::new(RealFs), &kek, kek_id)
        .expect("one failed write must not make the segment permanently unopenable");

    let entries = wal.read_all().expect("read after reopen");
    assert_eq!(
        entries,
        vec![survivor],
        "the failed write must leave nothing behind, and the next write must \
         replay (seed={seed})"
    );
}

#[test]
fn simulation_none_sync_torn_write_leaves_segment_openable() {
    let seed = 49u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: u64::MAX,
        sync_mode: SyncMode::None,
    };

    let torn = make_entry(b"torn", b"half-written");
    let survivor = make_entry(b"survivor", b"must-replay");

    let (kek, kek_id) = test_kek();
    let fs = Arc::new(FaultFs::new());
    {
        let wal = Wal::open_with_fs(
            &wal_path,
            config.clone(),
            Arc::<FaultFs>::clone(&fs) as Arc<dyn hearth::storage::fs::Fs>,
            &kek,
            kek_id,
        )
        .expect("open wal");

        fs.config.fail_write_after(0);
        wal.append(&torn)
            .expect_err("an injected partial write must surface to the caller");

        fs.config.fail_write_after(u64::MAX);
        wal.append(&survivor)
            .expect("a healthy append after a torn write must succeed");
    }

    let wal = Wal::open_with_fs(&wal_path, config, Arc::new(RealFs), &kek, kek_id)
        .expect("a torn write must not make the segment permanently unopenable");

    let entries = wal.read_all().expect("read after reopen");
    assert_eq!(
        entries,
        vec![survivor],
        "the torn record must be rolled back, and the next write must replay \
         (seed={seed})"
    );
}
