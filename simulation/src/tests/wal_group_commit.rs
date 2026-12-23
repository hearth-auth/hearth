use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;

use hearth::core::{RealmId, Timestamp};
use hearth::storage::encryption;
use hearth::storage::fs::Fs;
use hearth::storage::wal::{SyncMode, Wal, WalConfig, WalEntry, WalOperation};
use hearth::storage::StorageError;

use crate::FaultFs;

fn test_kek() -> (encryption::KeyEncryptionKey, encryption::KekId) {
    let mut kek_bytes = [0u8; 32];
    for (i, b) in kek_bytes.iter_mut().enumerate() {
        *b = (i * 17 + 3) as u8;
    }
    let kek = encryption::KeyEncryptionKey::from_bytes(kek_bytes);
    let kek_id = [0x55u8; encryption::KEK_ID_SIZE];
    (kek, kek_id)
}

fn open_wal(path: &std::path::Path, config: WalConfig) -> Wal {
    let (kek, kek_id) = test_kek();
    Wal::open_with_fs(path, config, &hearth::storage::RealFs, &kek, kek_id).expect("open wal")
}

fn open_wal_with_fs(path: &std::path::Path, config: WalConfig, fs: Arc<dyn Fs>) -> Wal {
    let (kek, kek_id) = test_kek();
    Wal::open_with_fs(path, config, &*fs, &kek, kek_id).expect("open wal with fs")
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
fn group_commit_all_writers_acked_after_sync() {
    const N: usize = 8;
    const K: usize = 20;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    {
        let wal = Arc::new(open_wal(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
        ));

        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for k in 0..K {
                        let entry = make_entry(
                            format!("key-{t:02}-{k:03}").as_bytes(),
                            format!("val-{t:02}-{k:03}").as_bytes(),
                        );
                        wal.append(&entry)
                            .expect("all concurrent appends must succeed");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("worker thread panicked");
        }
    }

    let wal = open_wal(
        &wal_path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        },
    );
    let entries = wal.read_all().expect("read_all after group commit");
    assert_eq!(
        entries.len(),
        N * K,
        "all {N}×{K} entries committed with Ok must survive restart"
    );
}

#[test]
fn group_commit_reduces_fsyncs() {
    const N: usize = 8;
    const K: usize = 10;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let fault_fs = Arc::new(FaultFs::new());
    fault_fs.config.set_latency(0, 0, 5_000, 0, 0);

    {
        let wal = Arc::new(open_wal_with_fs(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
            Arc::clone(&fault_fs) as Arc<dyn Fs>,
        ));

        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for k in 0..K {
                        wal.append(&make_entry(format!("k{t}-{k}").as_bytes(), b"value"))
                            .expect("append");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread");
        }
    }

    let total_syncs = fault_fs
        .config
        .sync_count
        .load(std::sync::atomic::Ordering::Relaxed);
    let total_writes = (N * K) as u64;

    assert!(
        total_syncs < total_writes,
        "group commit must batch fsyncs: {total_syncs} sync_all calls for \
         {total_writes} writes (ratio = {:.2}; should be < 1.0)",
        total_syncs as f64 / total_writes as f64,
    );
}

#[test]
fn appends_use_fdatasync_while_rotation_uses_full_fsync() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("wal.log");
    let fault_fs = Arc::new(FaultFs::new());

    let counts = || {
        (
            fault_fs
                .config
                .sync_count
                .load(std::sync::atomic::Ordering::Relaxed),
            fault_fs
                .config
                .datasync_count
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    };

    let wal = open_wal_with_fs(
        &wal_path,
        WalConfig {
            max_size: 4096,
            sync_mode: SyncMode::EveryWrite,
        },
        Arc::clone(&fault_fs) as Arc<dyn Fs>,
    );

    let (sync_before, data_before) = counts();
    wal.append(&make_entry(b"steady-1", b"value"))
        .expect("append");
    wal.append(&make_entry(b"steady-2", b"value"))
        .expect("append");
    let (sync_after, data_after) = counts();

    let syncs = sync_after - sync_before;
    let datasyncs = data_after - data_before;
    assert!(datasyncs > 0, "appends must issue at least one fdatasync");
    assert_eq!(
        syncs, datasyncs,
        "every sync on the steady-state append path must be an fdatasync; \
         got {syncs} syncs of which only {datasyncs} were fdatasync"
    );

    let (sync_before, data_before) = counts();
    let big = vec![b'x'; 2048];
    for i in 0..8 {
        wal.append(&make_entry(format!("rot-{i}").as_bytes(), &big))
            .expect("append");
    }
    let (sync_after, data_after) = counts();

    let syncs = sync_after - sync_before;
    let datasyncs = data_after - data_before;
    assert!(
        syncs > datasyncs,
        "rotation must issue a full sync_all, not an fdatasync: {syncs} total \
         syncs and {datasyncs} fdatasyncs means rotation used fdatasync too"
    );
}

#[test]
fn concurrent_writes_preserve_nonce_ordering() {
    const N: usize = 8;
    const K: usize = 15;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let fault_fs = Arc::new(FaultFs::new());
    fault_fs.config.set_latency(0, 100, 0, 200, 99);

    {
        let wal = Arc::new(open_wal_with_fs(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
            Arc::clone(&fault_fs) as Arc<dyn Fs>,
        ));

        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for k in 0..K {
                        wal.append(&make_entry(format!("ord-{t}-{k}").as_bytes(), b"v"))
                            .expect("append");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread");
        }
    }

    let wal = open_wal(
        &wal_path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        },
    );
    let entries = wal
        .read_all()
        .expect("read_all must succeed — AEAD failure indicates nonce ordering violation");
    assert_eq!(
        entries.len(),
        N * K,
        "all {N}×{K} entries must be decryptable (ordering violation breaks AEAD)"
    );
}

#[test]
fn group_commit_sync_failure_propagates_to_all_batch_members() {
    const N: usize = 4;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    let fault_fs = Arc::new(FaultFs::new());

    let error_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    {
        let mut wal = open_wal_with_fs(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
            Arc::clone(&fault_fs) as Arc<dyn Fs>,
        );
        wal.commit_barrier = Some(Arc::new(std::sync::Barrier::new(N)));
        let wal = Arc::new(wal);

        fault_fs
            .config
            .fail_next_sync
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let start = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&start);
                let errs = Arc::clone(&error_count);
                std::thread::spawn(move || {
                    b.wait();
                    let result = wal.append(&make_entry(format!("fail-{t}").as_bytes(), b"v"));
                    if result.is_err() {
                        errs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread");
        }
    }

    let errs = error_count.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        errs, N,
        "sync failure must propagate to every member of the failed batch; \
         got {errs}/{N} errors"
    );

    let wal = open_wal(
        &wal_path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        },
    );
    wal.read_all()
        .expect("WAL must recover to a valid prefix after group sync failure");
}

#[test]
fn group_commit_rotation_does_not_cause_nonce_reuse() {
    const N: usize = 4;
    const K: usize = 30;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("rotation-nonce.wal");

    {
        let wal = Arc::new(open_wal(
            &wal_path,
            WalConfig {
                max_size: 300,
                sync_mode: SyncMode::EveryWrite,
            },
        ));

        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for k in 0..K {
                        let _ = wal.append(&make_entry(
                            format!("rot-{t}-{k}").as_bytes(),
                            b"rotation-nonce-val",
                        ));
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("rotation thread panicked");
        }
    }

    let wal = open_wal(
        &wal_path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        },
    );
    let entries = wal.read_all().expect(
        "read_all must succeed after concurrent rotations — \
         AEAD failure indicates nonce reuse under group commit",
    );

    assert!(
        !entries.is_empty(),
        "WAL must contain at least one readable entry after concurrent rotations; \
         got none — possible rotation or nonce-counter bug"
    );
}

#[test]
fn concurrent_crash_mid_batch_leaves_valid_prefix() {
    const N: usize = 4;
    const K_BEFORE: usize = 10;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("test.wal");

    {
        let wal = Arc::new(open_wal(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
        ));

        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for k in 0..K_BEFORE {
                        wal.append(&make_entry(format!("pre-{t}-{k}").as_bytes(), b"v"))
                            .expect("pre-write");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("pre-thread");
        }
    }

    {
        let fault_fs = Arc::new(FaultFs::new());
        fault_fs.config.fail_write_after(2);

        let wal = Arc::new(open_wal_with_fs(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
            Arc::clone(&fault_fs) as Arc<dyn Fs>,
        ));

        let barrier = Arc::new(Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    let _ = wal.append(&make_entry(format!("post-crash-{t}").as_bytes(), b"v"));
                })
            })
            .collect();
        for h in handles {
            h.join().expect("crash-thread");
        }
    }

    let wal = open_wal(
        &wal_path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        },
    );
    let entries = wal
        .read_all()
        .expect("read after crash — valid prefix required");

    let recovered_keys: std::collections::HashSet<Vec<u8>> =
        entries.iter().map(|e| e.key.clone()).collect();

    let missing: Vec<String> = (0..N)
        .flat_map(|t| (0..K_BEFORE).map(move |k| format!("pre-{t}-{k}")))
        .filter(|k| !recovered_keys.contains(k.as_bytes()))
        .collect();

    assert!(
        missing.is_empty(),
        "{} pre-crash key(s) missing after recovery: {:?}",
        missing.len(),
        &missing[..missing.len().min(5)],
    );
}

#[test]
fn leader_panic_in_pre_rotate_does_not_strand_in_flight_batch() {
    const N: usize = 3;

    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("panic.wal");

    let mut wal = open_wal(
        &wal_path,
        WalConfig {
            max_size: 1,
            sync_mode: SyncMode::EveryWrite,
        },
    );
    wal.commit_barrier = Some(Arc::new(std::sync::Barrier::new(N)));
    let wal = Arc::new(wal);

    let (tx, rx) = std::sync::mpsc::channel::<usize>();
    for t in 0..N {
        let wal = Arc::clone(&wal);
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = wal
                    .append_with_pre_rotate(&make_entry(format!("p-{t}").as_bytes(), b"v"), || {
                        panic!("simulated memtable-flush panic inside pre_rotate")
                    });
            }));
            let _ = tx.send(t);
        });
    }
    drop(tx);

    let mut finished = 0;
    while finished < N {
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(_) => finished += 1,
            Err(_) => break,
        }
    }
    assert_eq!(
        finished, N,
        "all {N} writers must return after a leader panic; only {finished} did — \
         in-flight batch members are stranded on their condvars"
    );
}

#[test]
fn a_panic_while_a_write_is_committed_refuses_writes_and_reports_the_fence() {
    for sync_mode in [SyncMode::EveryWrite, SyncMode::None] {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = WalConfig {
            max_size: 1,
            sync_mode: sync_mode.clone(),
        };
        let wal = open_wal(&dir.path().join("panic.wal"), config);
        assert!(!wal.is_fenced());

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wal.append_with_pre_rotate(&make_entry(b"lost", b"v"), || {
                panic!("simulated panic while the log is locked")
            })
        }));
        let payload = panicked.expect_err("the panic must surface");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"simulated panic while the log is locked"),
            "{sync_mode:?}: another panic came first"
        );

        assert!(
            wal.is_fenced(),
            "{sync_mode:?}: a log that can take no write must say so"
        );
        let next = wal.append(&make_entry(b"next", b"v"));
        assert!(
            matches!(&next, Err(StorageError::Io(e)) if e.to_string().contains("fenced")),
            "{sync_mode:?}: a write after the panic must be refused, got {next:?}"
        );
    }
}

#[test]
#[ignore = "HEA-1955: manual measurement — run with -- --ignored --nocapture; ~300 ms wall time, \
            and the gap assertion depends on scheduler timing unreliable in loaded CI containers"]
fn measure_looping_leader_inter_fsync_gap() {
    const T: usize = 16;
    const SYNC_LAT_US: u64 = 5_000;
    const RUN_MS: u64 = 300;

    let dir = tempfile::tempdir().expect("tempdir");
    let fault_fs = Arc::new(FaultFs::new());
    fault_fs.config.set_latency(0, 0, SYNC_LAT_US, 0, 0);

    let wal = Arc::new(open_wal_with_fs(
        &dir.path().join("gap.wal"),
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::EveryWrite,
        },
        Arc::clone(&fault_fs) as Arc<dyn Fs>,
    ));

    let sync_start = fault_fs.config.sync_count.load(Ordering::SeqCst);
    let start = std::time::Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let total_ops = Arc::new(AtomicU64::new(0));

    let handles: Vec<_> = (0..T)
        .map(|t| {
            let wal = Arc::clone(&wal);
            let stop = Arc::clone(&stop);
            let ops = Arc::clone(&total_ops);
            std::thread::spawn(move || {
                let mut k: u64 = 0;
                while !stop.load(Ordering::Relaxed) {
                    wal.append(&make_entry(format!("gap-{t}-{k}").as_bytes(), b"v"))
                        .expect("append");
                    ops.fetch_add(1, Ordering::Relaxed);
                    k += 1;
                }
            })
        })
        .collect();

    std::thread::sleep(Duration::from_millis(RUN_MS));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("thread");
    }

    let elapsed = start.elapsed();
    let syncs = fault_fs.config.sync_count.load(Ordering::Relaxed) - sync_start;
    let ops = total_ops.load(Ordering::Relaxed);

    let effective_rate_hz = syncs as f64 / elapsed.as_secs_f64();
    let theoretical_rate_hz = 1_000_000.0 / SYNC_LAT_US as f64;
    let avg_batch = if syncs > 0 {
        ops as f64 / syncs as f64
    } else {
        0.0
    };
    let avg_gap_ms = if syncs > 0 {
        (elapsed.as_secs_f64() / syncs as f64 - SYNC_LAT_US as f64 / 1_000_000.0) * 1_000.0
    } else {
        f64::MAX
    };
    let efficiency_pct = (effective_rate_hz / theoretical_rate_hz) * 100.0;

    eprintln!(
        "HEA-1955 measurement: T={T}, ops={ops}, syncs={syncs}, \
         avg_batch={avg_batch:.1}, efficiency={efficiency_pct:.1}%, \
         avg_gap_ms={avg_gap_ms:.2}"
    );
    eprintln!("  promote-follower baseline: gap≈1–3ms, efficiency≈60–75%");
    eprintln!("  looping-leader target:     gap≈0ms,   efficiency≈95–100%");

    assert!(ops > 0 && syncs > 0, "no writes completed in {RUN_MS} ms");
    assert!(
        syncs <= ops,
        "sync count {syncs} must not exceed op count {ops}"
    );
}

#[test]
fn group_commit_looping_leader_chains_multiple_batches_correctly() {
    const T: usize = 8;
    const K: usize = 40;
    const SYNC_LAT_US: u64 = 2_000;

    let dir = tempfile::tempdir().expect("tempdir");
    let fault_fs = Arc::new(FaultFs::new());
    fault_fs.config.set_latency(0, 0, SYNC_LAT_US, 0, 0);

    let wal_path = dir.path().join("chain.wal");
    {
        let wal = Arc::new(open_wal_with_fs(
            &wal_path,
            WalConfig {
                max_size: u64::MAX,
                sync_mode: SyncMode::EveryWrite,
            },
            Arc::clone(&fault_fs) as Arc<dyn Fs>,
        ));

        let barrier = Arc::new(Barrier::new(T));
        let handles: Vec<_> = (0..T)
            .map(|t| {
                let wal = Arc::clone(&wal);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for k in 0..K {
                        wal.append(&make_entry(format!("chain-{t}-{k:03}").as_bytes(), b"val"))
                            .expect("append must succeed");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("worker panicked");
        }
    }

    let wal_ro = open_wal(
        &wal_path,
        WalConfig {
            max_size: u64::MAX,
            sync_mode: SyncMode::None,
        },
    );
    let entries = wal_ro.read_all().expect("read_all after multi-batch loop");
    assert_eq!(
        entries.len(),
        T * K,
        "all {T}×{K} entries must be durable after looping-leader commits; \
         got {} — looping leader may have dropped entries across batch boundaries",
        entries.len()
    );

    let total_syncs = fault_fs.config.sync_count.load(Ordering::Relaxed);
    let total_writes = (T * K) as u64;
    assert!(
        total_syncs < total_writes,
        "looping leader must batch writes: {total_syncs} fsyncs for \
         {total_writes} writes — ratio should be < 1.0"
    );
}
