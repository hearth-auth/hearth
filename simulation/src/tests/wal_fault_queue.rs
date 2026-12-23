use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::{FaultConfig, FaultFs};

const WRITERS: usize = 8;

fn config(dir: &Path, wal_max_size: u64) -> StorageConfig {
    let mut config = StorageConfig::production(dir.to_path_buf(), wal_max_size, 64 << 20, 100);
    config.dev_mode = true;
    config
}

fn write_until_fenced(
    dir: &Path,
    realm: &RealmId,
    wal_max_size: u64,
    arm: impl Fn(&FaultConfig, u64) + Sync,
) -> BTreeSet<Vec<u8>> {
    let fs = FaultFs::new();
    let faults = fs.config.clone();
    let engine =
        EmbeddedStorageEngine::open_with_fs(config(dir, wal_max_size), Arc::new(fs)).expect("open");
    faults.set_latency(0, 0, 2_000, 0, 0);

    let acked: BTreeSet<Vec<u8>> = std::thread::scope(|scope| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let (engine, faults, arm) = (&engine, &faults, &arm);
                scope.spawn(move || {
                    let mut acked = Vec::new();
                    for i in 0.. {
                        if writer == 0 {
                            arm(faults, i);
                        }
                        let key = format!("{writer}-{i}").into_bytes();
                        if engine.put(realm, &key, &[7; 200]).is_err() {
                            break;
                        }
                        acked.push(key);
                    }
                    acked
                })
            })
            .collect();
        writers
            .into_iter()
            .flat_map(|w| w.join().expect("writer"))
            .collect()
    });
    assert!(engine.is_write_fenced(), "the fault must fence the WAL");
    acked
}

fn assert_restart_keeps(dir: &Path, realm: &RealmId, acked: &BTreeSet<Vec<u8>>) {
    let engine = EmbeddedStorageEngine::open(config(dir, 64 << 20))
        .expect("a fenced node must start again on a healthy disk");
    for key in acked {
        assert!(
            engine.get(realm, key).expect("get").is_some(),
            "acknowledged key {} is gone",
            String::from_utf8_lossy(key)
        );
    }
    engine.put(realm, b"after", b"restart").expect("put");
}

#[test]
fn a_node_starts_again_after_a_torn_write_with_writers_waiting() {
    for _ in 0..5 {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let acked = write_until_fenced(dir.path(), &realm, 64 << 20, |faults, i| {
            if i == 10 {
                faults.arm_torn_write();
            }
        });
        assert_restart_keeps(dir.path(), &realm, &acked);
    }
}

#[test]
fn a_node_starts_again_after_a_failed_rotation_with_writers_waiting() {
    for _ in 0..5 {
        let dir = tempfile::tempdir().expect("tempdir");
        let realm = RealmId::generate();
        let acked = write_until_fenced(dir.path(), &realm, 16 << 10, |faults, _| {
            faults.arm_wal_header_sync_failure();
        });
        assert_restart_keeps(dir.path(), &realm, &acked);
    }
}

#[test]
fn a_refused_batch_does_not_come_back_in_part() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();
    let row = |key: &[u8], value: &[u8]| (key.to_vec(), value.to_vec());
    {
        let fs = FaultFs::new();
        let faults = fs.config.clone();
        let engine =
            EmbeddedStorageEngine::open_with_fs(config(dir.path(), 64 << 20), Arc::new(fs))
                .expect("open");
        engine
            .put_batch(&realm, &[row(b"role", b"old"), row(b"name:old", b"role")])
            .expect("first batch");
        faults.arm_torn_write();
        engine
            .put_batch(&realm, &[row(b"role", b"new"), row(b"name:new", b"role")])
            .expect_err("the write fault refuses the batch");
        engine
            .flush_memtable()
            .expect_err("a fenced engine must not persist refused rows");
    }
    let engine = EmbeddedStorageEngine::open(config(dir.path(), 64 << 20)).expect("reopen");
    let get = |key: &[u8]| engine.get(&realm, key).expect("get");
    assert_eq!(get(b"role"), Some(b"old".to_vec()));
    assert_eq!(get(b"name:old"), Some(b"role".to_vec()));
    assert_eq!(get(b"name:new"), None);
}
