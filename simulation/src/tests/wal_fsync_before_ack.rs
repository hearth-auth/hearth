use std::sync::atomic::Ordering;
use std::sync::Arc;

use hearth::core::{RealmId, Timestamp};
use hearth::storage::encryption;
use hearth::storage::wal::{SyncMode, Wal, WalConfig, WalEntry, WalOperation};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine, StorageError};

use crate::{FaultFs, Unsynced};

fn test_kek() -> (encryption::KeyEncryptionKey, encryption::KekId) {
    let mut kek_bytes = [0u8; 32];
    for (i, b) in kek_bytes.iter_mut().enumerate() {
        *b = (i * 17 + 3) as u8;
    }
    (
        encryption::KeyEncryptionKey::from_bytes(kek_bytes),
        [0x55u8; encryption::KEK_ID_SIZE],
    )
}

fn open_wal(path: &std::path::Path, sync_mode: SyncMode, fs: Arc<FaultFs>) -> Wal {
    let (kek, kek_id) = test_kek();
    Wal::open_with_fs(
        path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode,
        },
        &*fs,
        &kek,
        kek_id,
    )
    .expect("open wal")
}

fn make_entry(key: &[u8]) -> WalEntry {
    WalEntry {
        timestamp: Timestamp::from_micros(1_700_000_000_000_000),
        realm_id: RealmId::generate(),
        operation: WalOperation::Put,
        key: key.to_vec(),
        value: b"durable-value".to_vec(),
    }
}

#[test]
fn simulation_append_is_refused_when_the_fsync_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("fsync-before-ack.wal");
    let fault_fs = Arc::new(FaultFs::new());
    let wal = open_wal(&wal_path, SyncMode::EveryWrite, Arc::clone(&fault_fs));

    wal.append(&make_entry(b"control-key"))
        .expect("an unarmed append must succeed");

    let before = fault_fs.config.sync_count.load(Ordering::SeqCst);
    assert!(
        before > 0,
        "the control append must actually have synced, or arming the fault \
         below proves nothing"
    );

    fault_fs.config.arm_sync_failure();
    let result = wal.append(&make_entry(b"doomed-key"));

    assert!(
        result.is_err(),
        "an append whose fsync failed must not be acknowledged — returning Ok \
         here tells the caller a lost write is durable"
    );
}

#[test]
fn simulation_sync_fault_does_not_bite_a_wal_that_never_syncs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("no-sync.wal");
    let fault_fs = Arc::new(FaultFs::new());
    let wal = open_wal(&wal_path, SyncMode::None, Arc::clone(&fault_fs));

    let before = fault_fs.config.sync_count.load(Ordering::SeqCst);
    fault_fs.config.arm_sync_failure();

    wal.append(&make_entry(b"unsynced-key"))
        .expect("SyncMode::None must not consult the fsync that just failed");

    assert_eq!(
        fault_fs.config.sync_count.load(Ordering::SeqCst),
        before,
        "SyncMode::None must not sync on the append path at all"
    );
}

#[test]
fn simulation_every_write_syncs_once_per_append() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("count.wal");
    let fault_fs = Arc::new(FaultFs::new());
    let wal = open_wal(&wal_path, SyncMode::EveryWrite, Arc::clone(&fault_fs));

    let before = fault_fs.config.sync_count.load(Ordering::SeqCst);
    for i in 0..5u8 {
        wal.append(&make_entry(&[b'k', i])).expect("append");
    }
    let after = fault_fs.config.sync_count.load(Ordering::SeqCst);

    assert!(
        after - before >= 5,
        "EveryWrite must sync at least once per append; got {} syncs for 5 appends",
        after - before
    );
}

fn open_store(dir: &std::path::Path, fs: &Arc<FaultFs>) -> EmbeddedStorageEngine {
    let mut config = StorageConfig::production(dir.to_path_buf(), 1 << 20, 1 << 20, 100);
    config.dev_mode = true;
    EmbeddedStorageEngine::open_with_fs(config, Arc::clone(fs) as Arc<dyn hearth::storage::Fs>)
        .expect("open store")
}

fn row_after_power_loss(fs: &FaultFs, realm: &RealmId, key: &[u8]) -> Option<Vec<u8>> {
    let disk = tempfile::tempdir().expect("tempdir");
    fs.disk_after_power_loss(disk.path())
        .expect("write the disk");
    open_store(disk.path(), &Arc::new(FaultFs::new()))
        .get(realm, key)
        .expect("get")
}

#[test]
fn simulation_a_row_of_another_writer_is_durable_after_a_wait_for_the_writes_so_far() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FaultFs::with_power_loss(Unsynced::Lost));
    let engine = open_store(dir.path(), &fs);
    let realm = RealmId::generate();
    let row = (b"status".to_vec(), b"revoked".to_vec());
    drop(engine.enqueue_batch(&realm, &[row]).expect("enqueue"));
    let seen = engine.get(&realm, b"status").expect("get");
    assert_eq!(seen.as_deref(), Some(b"revoked".as_slice()));
    assert_eq!(
        row_after_power_loss(&fs, &realm, b"status"),
        None,
        "setup: the row that the reader saw is not on the disk yet"
    );

    engine.await_writes_so_far().expect("wait");

    assert_eq!(
        row_after_power_loss(&fs, &realm, b"status").as_deref(),
        Some(b"revoked".as_slice())
    );
}

#[test]
fn simulation_a_wait_for_the_writes_so_far_fails_when_a_seen_row_did_not_reach_the_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FaultFs::new());
    let engine = open_store(dir.path(), &fs);
    let realm = RealmId::generate();
    engine.put(&realm, b"status", b"active").expect("put");
    engine.await_writes_so_far().expect("a healthy log");
    fs.config.arm_sync_failure();
    engine
        .put(&realm, b"status", b"revoked")
        .expect_err("the sync fails");
    let seen = engine.get(&realm, b"status").expect("get");
    assert_eq!(seen.as_deref(), Some(b"revoked".as_slice()));

    let error = engine
        .await_writes_so_far()
        .expect_err("the row that readers see is not in the log");

    assert!(matches!(error, StorageError::Io(_)), "{error}");
}
