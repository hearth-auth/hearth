use hearth::core::RealmId;
use hearth::storage::wal::{SyncMode, WalConfig};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

#[test]
fn simulation_memtable_flushed_before_wal_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.wal_config = WalConfig {
            max_size: 500,
            sync_mode: SyncMode::None,
        };
        let engine = EmbeddedStorageEngine::open(config).expect("open");

        for i in 0u32..10 {
            let key = format!("rot-key-{i:04}");
            let val = format!("rot-val-{i:04}");
            engine
                .put(&realm, key.as_bytes(), val.as_bytes())
                .expect("put");
        }

        let sst_count = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert!(
            sst_count >= 1,
            "WAL rotation must have triggered a memtable flush to SST (found {sst_count} SSTs)"
        );
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let engine = EmbeddedStorageEngine::open(config).expect("reopen");

        for i in 0u32..10 {
            let key = format!("rot-key-{i:04}");
            let expected = format!("rot-val-{i:04}");
            assert_eq!(
                engine.get(&realm, key.as_bytes()).expect("get"),
                Some(expected.into_bytes()),
                "key {key} lost after WAL rotation — HEA-1050 regression"
            );
        }
    }
}

#[test]
fn simulation_concurrent_writer_ack_survives_wal_rotation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    let dir = tempfile::tempdir().expect("tempdir");
    let realm = RealmId::generate();

    {
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.wal_config = WalConfig {
            max_size: 4096,
            sync_mode: SyncMode::EveryWrite,
        };
        let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));

        let parked = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let armed = Arc::new(AtomicBool::new(true));

        {
            let parked = Arc::clone(&parked);
            let release = Arc::clone(&release);
            let armed = Arc::clone(&armed);
            engine.set_post_ack_hook(Arc::new(move || {
                if !armed.swap(false, Ordering::SeqCst) {
                    return;
                }
                {
                    let (lock, cv) = &*parked;
                    *lock.lock().expect("parked lock") = true;
                    cv.notify_all();
                }
                let (lock, cv) = &*release;
                let mut go = lock.lock().expect("release lock");
                while !*go {
                    go = cv.wait(go).expect("release wait");
                }
            }));
        }

        let writer = {
            let engine = Arc::clone(&engine);
            let realm = realm.clone();
            std::thread::spawn(move || {
                engine
                    .put(&realm, b"survivor", b"acknowledged-before-rotation")
                    .expect("the write is acknowledged");
            })
        };

        {
            let (lock, cv) = &*parked;
            let mut is_parked = lock.lock().expect("parked lock");
            while !*is_parked {
                is_parked = cv.wait(is_parked).expect("parked wait");
            }
        }

        for i in 0u32..200 {
            let key = format!("filler-{i:04}");
            engine.put(&realm, key.as_bytes(), &[0u8; 64]).expect("put");
        }

        let sst_count = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert!(
            sst_count >= 1,
            "the filler writes must have rotated the WAL (found {sst_count} SSTs)"
        );

        {
            let (lock, cv) = &*release;
            *lock.lock().expect("release lock") = true;
            cv.notify_all();
        }
        writer.join().expect("writer thread");
    }

    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
        .expect("reopen after exit");
    let got = engine.get(&realm, b"survivor").expect("get");
    assert_eq!(
        got.as_deref(),
        Some(&b"acknowledged-before-rotation"[..]),
        "a write acknowledged before a concurrent rotation must survive it"
    );
}

#[test]
fn simulation_write_fault_during_rotation_fences_and_leaves_openable_segment() {
    use std::sync::Arc;

    use hearth::core::Timestamp;
    use hearth::storage::encryption;
    use hearth::storage::fs::RealFs;
    use hearth::storage::wal::{Wal, WalEntry, WalOperation};

    use crate::FaultFs;

    let mut kek_bytes = [0u8; 32];
    for (i, b) in kek_bytes.iter_mut().enumerate() {
        *b = (i * 13 + 7) as u8;
    }
    let kek = encryption::KeyEncryptionKey::from_bytes(kek_bytes);
    let kek_id = [0x42u8; encryption::KEK_ID_SIZE];

    let entry = |key: &[u8]| WalEntry {
        timestamp: Timestamp::from_micros(1_700_000_000_000_000),
        realm_id: RealmId::generate(),
        operation: WalOperation::Put,
        key: key.to_vec(),
        value: b"value".to_vec(),
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");
    let config = WalConfig {
        max_size: 200,
        sync_mode: SyncMode::None,
    };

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

        wal.append(&entry(b"before-rotation"))
            .expect("first append");

        fs.config.fail_write_after(0);
        wal.append(&entry(b"triggers-rotation"))
            .expect_err("a write fault during rotation must surface");

        fs.config.fail_write_after(u64::MAX);
        wal.append(&entry(b"after-the-fault"))
            .expect_err("the WAL must be fenced after a failed rotation");
    }

    let header_bytes = std::fs::metadata(&wal_path).expect("stat wal").len();
    assert!(
        header_bytes < 82,
        "the fault must leave a short header for the repair path to handle, got {header_bytes} bytes"
    );

    let wal = Wal::open_with_fs(&wal_path, config, Arc::new(RealFs), &kek, kek_id)
        .expect("a failed rotation must not make the data directory unopenable");
    assert_eq!(
        wal.read_all().expect("read after repair"),
        vec![],
        "rotation truncated the segment, so it must reopen empty"
    );
}
