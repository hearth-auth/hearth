use super::*;
use crate::core::panic_under;

const NEVER_ROTATE: u64 = 0;

fn wal_in(dir: &tempfile::TempDir, max_size: u64, sync_mode: SyncMode) -> Wal {
    let config = WalConfig {
        max_size,
        sync_mode,
    };
    open_test_wal(&dir.path().join("test.wal"), config)
}

fn row(key: &[u8]) -> WalEntry {
    make_entry(key, b"val", WalOperation::Put)
}

#[test]
fn a_record_cut_at_any_length_is_an_error() {
    let long_key = [b'k'; 20];
    for (key, value) in [(&long_key[..], &b"value"[..]), (b"key", b""), (b"", b"")] {
        let entry = make_entry(key, value, WalOperation::Put);
        let bytes = entry.serialize().expect("serialize");
        assert_eq!(WalEntry::deserialize(&bytes).expect("whole"), entry);
        for len in 0..bytes.len() {
            WalEntry::deserialize(&bytes[..len]).expect_err("a cut record");
        }
    }
}

#[test]
fn a_log_cut_inside_its_last_record_keeps_every_whole_record_before() {
    let (_dir, wal_path, entries, data) = log_of_records(3);
    let mut damaged = data.clone();
    damaged[frame_offset(&data, 1) + 4] ^= 0x01;
    for (bytes, kept) in [(&data, 2), (&damaged, 1)] {
        for len in frame_offset(&data, 2) + 1..data.len() {
            std::fs::write(&wal_path, &bytes[..len]).expect("cut");
            let wal = open_test_wal(&wal_path, WalConfig::default());
            assert_eq!(wal.read_all().expect("read"), entries[..kept], "{len}");
        }
    }
}

#[test]
fn the_refusal_of_a_damaged_log_names_the_damage_and_the_next_whole_record() {
    let (_dir, wal_path, _, data) = log_of_records(5);
    for damaged in [0..1, 0..2, 1..2, 2..4] {
        let mut bytes = data.clone();
        for record in damaged.clone() {
            bytes[frame_offset(&data, record) + 4] ^= 0x01;
        }
        std::fs::write(&wal_path, &bytes).expect("damage");
        let (kek, kek_id) = test_kek();
        let opened = Wal::open_with_fs(&wal_path, WalConfig::default(), &RealFs, &kek, kek_id);
        let Err(StorageError::WalMidSegmentCorruption {
            corrupt_offset,
            survivor_offset,
            recovered_records,
        }) = opened
        else {
            panic!("{damaged:?}: the log must be refused, got {opened:?}");
        };
        assert_eq!(
            [corrupt_offset, survivor_offset, recovered_records],
            [
                frame_offset(&data, damaged.start) as u64,
                frame_offset(&data, damaged.end) as u64,
                damaged.start as u64
            ],
            "records {damaged:?}"
        );
    }
}

#[test]
fn a_log_header_that_is_cut_or_newer_is_refused() {
    let (_dir, wal_path, _, mut data) = log_of_records(1);
    let (kek, kek_id) = test_kek();
    let keys = (kek_id, kek.clone_key());
    NewSegment::read(&data, &keys).expect("the whole header");
    for len in 0..V1_RECORD_START {
        assert!(
            NewSegment::read(&data[..len], &keys).is_err_and(|e| !e.to_string().is_empty()),
            "a header of {len} bytes"
        );
    }

    data[4] = 2;
    std::fs::write(&wal_path, &data).expect("newer version");
    let opened = Wal::open_with_fs(&wal_path, WalConfig::default(), &RealFs, &kek, kek_id);
    assert!(
        matches!(
            opened,
            Err(StorageError::UnsupportedWalVersion { found: 2 })
        ),
        "{opened:?}"
    );
    assert_eq!(std::fs::read(&wal_path).expect("read"), data);
}

#[test]
fn a_full_log_rotates_and_an_almost_full_one_asks_once_for_a_flush() {
    for sync_mode in [SyncMode::None, SyncMode::EveryWrite] {
        let two_records = {
            let dir = tempfile::tempdir().expect("tempdir");
            let wal = wal_in(&dir, NEVER_ROTATE, sync_mode.clone());
            for key in [b"a", b"b"] {
                wal.append(&row(key)).expect("append");
            }
            assert_eq!(wal.read_all().expect("read").len(), 2);
            std::fs::metadata(dir.path().join("test.wal"))
                .expect("size")
                .len()
        };
        for (max_size, held) in [(two_records, [1, 2, 1]), (two_records - 1, [1, 1, 1])] {
            let dir = tempfile::tempdir().expect("tempdir");
            let wal = wal_in(&dir, max_size, sync_mode.clone());
            let after_each = [b"a", b"b", b"c"].map(|key| {
                wal.append(&row(key)).expect("append");
                wal.read_all().expect("read").len()
            });
            assert_eq!(after_each, held, "{sync_mode:?}, {max_size} bytes");
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let wal = wal_in(&dir, 1000, SyncMode::EveryWrite);
    let mut records = 0;
    while wal.turn_to_shorten().is_none() {
        wal.append(&row(b"k")).expect("append");
        records += 1;
        assert!(records < 100, "never claimed");
    }
    assert!(records > 5, "claimed after {records} records");
    let turn = wal.turn_to_shorten();
    assert!(turn.is_some(), "claimed again after the first claim ended");
    assert!(wal.turn_to_shorten().is_none(), "one flush at a time");
    drop(turn);
    assert!(
        wal.turn_to_shorten().is_some(),
        "a failed flush is tried again"
    );
}

#[test]
fn a_panic_under_any_lock_of_the_log_fences_it() {
    type Poison = fn(&Wal);
    let locks: [(&str, Poison); 4] = [
        ("file", |wal| panic_under(&wal.file)),
        ("group", |wal| panic_under(&wal.group)),
        ("rotation", |wal| panic_under(&wal.rotation)),
        ("signal", |wal| panic_under(&wal.commit_signal.0)),
    ];
    for (name, poison) in locks {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal = wal_in(&dir, NEVER_ROTATE, SyncMode::EveryWrite);
        assert!(!wal.is_fenced(), "{name}");
        poison(&wal);
        assert!(wal.is_fenced(), "{name}");
    }
}

#[test]
fn waiting_for_the_applied_records_syncs_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal = wal_in(&dir, NEVER_ROTATE, SyncMode::EveryWrite);
    wal.await_applied_durable(|| Ok(())).expect("no records");
    let nobody_waits = wal
        .enqueue_entry(&row(b"k"), || Ok(()), || Ok(()))
        .expect("enqueue");
    drop(nobody_waits);
    assert_eq!(wal.sync_count(), 0);

    wal.await_applied_durable(|| Ok(())).expect("durable");

    assert_eq!(wal.sync_count(), 1);
    assert_eq!(wal.read_all().expect("read").len(), 1);
}

#[test]
fn a_writer_stops_leading_when_new_records_never_end() {
    const RECORDS: usize = 100;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut wal = wal_in(&dir, 1, SyncMode::EveryWrite);
    let added = AtomicU64::new(0);
    wal.set_pre_rotate_fn(move |wal| {
        if added.fetch_add(1, Ordering::SeqCst) < RECORDS as u64 {
            drop(wal.enqueue_entry(&row(b"another"), || Ok(()), || Ok(()))?);
        }
        Ok(())
    });

    wal.append(&row(b"mine")).expect("append");

    assert_eq!(
        wal.commit_profile().batches,
        MAX_LEADER_BATCHES as u64,
        "the writer waited for the records of others"
    );
}
