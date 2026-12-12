#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use tempfile::tempdir;
use uuid::Uuid;

use hearth::core::RealmId;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine, StorageError};

fn make_realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

#[test]
fn torn_restore_detected_at_startup() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();
        engine.put(&realm, b"key1", b"value1").unwrap();
        engine.put(&realm, b"key2", b"value2").unwrap();

        engine
            .begin_snapshot_restore("snap-42-aaaabbbb-cccc-dddd-eeee-ffffffffffff")
            .unwrap();

        engine.delete(&realm, b"key1").unwrap();
    }

    let result = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone()));
    assert!(
        matches!(result, Err(StorageError::TornSnapshotRestore { .. })),
        "expected TornSnapshotRestore on open after torn restore, got: {result:?}"
    );
}

#[test]
fn clean_restore_leaves_no_marker() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();
        engine.put(&realm, b"oldkey", b"oldval").unwrap();

        engine.begin_snapshot_restore("snap-clean-test").unwrap();
        engine.delete(&realm, b"oldkey").unwrap();
        engine.put(&realm, b"newkey", b"newval").unwrap();
        engine.complete_snapshot_restore().unwrap();
    }

    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir)).unwrap();
    assert_eq!(
        engine.get(&realm, b"newkey").unwrap(),
        Some(b"newval".to_vec()),
        "post-restore data must be readable after a clean restore"
    );
    assert_eq!(
        engine.get(&realm, b"oldkey").unwrap(),
        None,
        "pre-restore data must be absent after a clean restore"
    );
}

#[test]
fn torn_restore_error_names_marker_and_snapshot_id() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();
        engine
            .begin_snapshot_restore("snap-abc-deadbeef-1234-5678-dead-beefcafebabe")
            .unwrap();
    }

    let err = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone()))
        .expect_err("must fail with torn restore error");

    match err {
        StorageError::TornSnapshotRestore {
            ref marker_path,
            ref snapshot_id,
            ref finish_error,
        } => {
            assert_eq!(*finish_error, None, "a plain open tries no finish");
            assert!(
                marker_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "SNAPSHOT_RESTORE_IN_PROGRESS"),
                "marker_path must point to the marker file, got: {}",
                marker_path.display()
            );
            assert_eq!(
                snapshot_id, "snap-abc-deadbeef-1234-5678-dead-beefcafebabe",
                "snapshot_id must match the value written by begin_snapshot_restore"
            );
        }
        other => panic!("expected TornSnapshotRestore, got: {other}"),
    }

    let msg = err.to_string();
    assert!(
        msg.contains("SNAPSHOT_RESTORE_IN_PROGRESS"),
        "error message must name the marker file, got: {msg}"
    );
}

#[test]
fn begin_snapshot_restore_is_idempotent() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();

        engine.begin_snapshot_restore("snap-first").unwrap();
        engine.begin_snapshot_restore("snap-second").unwrap();
        engine.complete_snapshot_restore().unwrap();
    }

    EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
        .expect("engine must open normally after complete_snapshot_restore");
}

#[test]
fn begin_snapshot_restore_overwrites_stale_marker() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();
        engine.begin_snapshot_restore("snap-stale").unwrap();
        engine.begin_snapshot_restore("snap-latest").unwrap();
    }

    let err = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
        .expect_err("must fail with torn restore error");

    match err {
        StorageError::TornSnapshotRestore { snapshot_id, .. } => {
            assert_eq!(
                snapshot_id, "snap-latest",
                "marker must contain the latest snapshot ID after an overwrite"
            );
        }
        other => panic!("expected TornSnapshotRestore, got: {other}"),
    }
}

#[test]
fn fresh_engine_opens_without_marker_error() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");

    EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
        .expect("fresh engine must open without TornSnapshotRestore");
}

#[test]
fn full_restore_roundtrip_multi_realm() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm_a = make_realm();
    let realm_b = make_realm();

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();
        engine.put(&realm_a, b"a-old", b"a-old-val").unwrap();
        engine.put(&realm_b, b"b-old", b"b-old-val").unwrap();
    }

    {
        let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap();

        engine.begin_snapshot_restore("snap-multi-realm").unwrap();

        engine.delete(&realm_a, b"a-old").unwrap();
        engine.delete(&realm_b, b"b-old").unwrap();

        engine
            .put_batch(&realm_a, &[(b"a-new".to_vec(), b"a-new-val".to_vec())])
            .unwrap();
        engine
            .put_batch(&realm_b, &[(b"b-new".to_vec(), b"b-new-val".to_vec())])
            .unwrap();

        engine.complete_snapshot_restore().unwrap();
    }

    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir)).unwrap();

    assert_eq!(
        engine.get(&realm_a, b"a-new").unwrap(),
        Some(b"a-new-val".to_vec()),
        "realm_a new key must be readable after restore"
    );
    assert_eq!(
        engine.get(&realm_a, b"a-old").unwrap(),
        None,
        "realm_a old key must be absent after restore"
    );
    assert_eq!(
        engine.get(&realm_b, b"b-new").unwrap(),
        Some(b"b-new-val".to_vec()),
        "realm_b new key must be readable after restore"
    );
    assert_eq!(
        engine.get(&realm_b, b"b-old").unwrap(),
        None,
        "realm_b old key must be absent after restore"
    );
}

#[test]
fn trait_object_dispatch_reaches_engine_impl() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");

    {
        let engine: Arc<dyn StorageEngine> =
            Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).unwrap());

        engine.begin_snapshot_restore("snap-dyn-dispatch").unwrap();
        engine.complete_snapshot_restore().unwrap();
    }

    EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
        .expect("engine must open normally after complete via trait object");
}

#[test]
fn a_marker_write_cut_short_leaves_no_marker() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();
    {
        let fs = Arc::new(crate::FaultFs::new());
        let engine = EmbeddedStorageEngine::open_with_fs(
            StorageConfig::dev(data_dir.clone()),
            Arc::clone(&fs) as Arc<dyn hearth::storage::Fs>,
        )
        .unwrap();
        engine.put(&realm, b"key", b"value").unwrap();
        fs.config.arm_write_failure();
        let begun = engine.begin_snapshot_restore("snap-cut-short");
        assert!(
            matches!(begun, Err(StorageError::Io(_))),
            "the marker's write fails: {begun:?}"
        );
    }
    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone()))
        .expect("no restore began: the store opens");
    assert_eq!(engine.get(&realm, b"key").unwrap(), Some(b"value".to_vec()));
    let left: Vec<_> = std::fs::read_dir(&data_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("SNAPSHOT_RESTORE_IN_PROGRESS"))
        .collect();
    assert_eq!(left, Vec::<String>::new(), "no marker file is left over");
}

fn torn_store(data_dir: &std::path::Path, realm: &RealmId, snapshot_id: &str) {
    let engine = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.to_path_buf())).unwrap();
    engine.put(realm, b"key", b"old").unwrap();
    engine.begin_snapshot_restore(snapshot_id).unwrap();
    engine.delete(realm, b"key").unwrap();
}

#[test]
fn an_open_finishes_a_torn_restore_with_its_finisher() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();
    torn_store(&data_dir, &realm, "snap-7");

    let calls = std::sync::Mutex::new(Vec::new());
    let finish = |engine: &EmbeddedStorageEngine, snapshot_id: &str| -> Result<(), String> {
        calls.lock().unwrap().push(snapshot_id.to_string());
        engine
            .put(&realm, b"key", b"from-snapshot")
            .map_err(|e| e.to_string())?;
        engine
            .complete_snapshot_restore()
            .map_err(|e| e.to_string())
    };
    let engine = EmbeddedStorageEngine::open_finishing_restore(
        StorageConfig::dev(data_dir.clone()),
        Arc::new(hearth::storage::RealFs),
        &finish,
    )
    .expect("a finished restore opens");
    assert_eq!(*calls.lock().unwrap(), vec!["snap-7".to_string()]);
    assert_eq!(
        engine.get(&realm, b"key").unwrap(),
        Some(b"from-snapshot".to_vec())
    );
    drop(engine);
    EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
        .expect("no marker is left: a plain open works too");
}

#[test]
fn an_open_whose_finisher_fails_refuses_the_torn_store() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();
    torn_store(&data_dir, &realm, "snap-8");

    let finish = |_: &EmbeddedStorageEngine, _: &str| -> Result<(), String> {
        Err("no whole file of it".to_string())
    };
    let err = EmbeddedStorageEngine::open_finishing_restore(
        StorageConfig::dev(data_dir.clone()),
        Arc::new(hearth::storage::RealFs),
        &finish,
    )
    .expect_err("a restore that cannot be finished is refused");
    match &err {
        StorageError::TornSnapshotRestore {
            snapshot_id,
            finish_error,
            ..
        } => {
            assert_eq!(snapshot_id, "snap-8");
            assert_eq!(finish_error.as_deref(), Some("no whole file of it"));
        }
        other => panic!("expected TornSnapshotRestore, got: {other}"),
    }
    let msg = err.to_string();
    assert!(
        msg.starts_with("torn Raft snapshot restore detected: marker file")
            && msg.contains("no whole file of it"),
        "the message keeps its prefix and gives the reason: {msg}"
    );
    assert!(data_dir.join("SNAPSHOT_RESTORE_IN_PROGRESS").exists());
    assert!(matches!(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir)),
        Err(StorageError::TornSnapshotRestore { .. })
    ));
}

#[test]
fn an_open_refuses_a_finisher_that_leaves_the_marker() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let realm = make_realm();
    torn_store(&data_dir, &realm, "snap-9");

    let finish = |_: &EmbeddedStorageEngine, _: &str| -> Result<(), String> { Ok(()) };
    let result = EmbeddedStorageEngine::open_finishing_restore(
        StorageConfig::dev(data_dir.clone()),
        Arc::new(hearth::storage::RealFs),
        &finish,
    );
    assert!(
        matches!(
            result,
            Err(StorageError::TornSnapshotRestore {
                finish_error: Some(_),
                ..
            })
        ),
        "got: {:?}",
        result.map(|_| ())
    );
    assert!(data_dir.join("SNAPSHOT_RESTORE_IN_PROGRESS").exists());
}

#[test]
fn an_open_without_a_marker_calls_no_finisher() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let called = std::sync::atomic::AtomicBool::new(false);
    let finish = |_: &EmbeddedStorageEngine, _: &str| -> Result<(), String> {
        called.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    };
    EmbeddedStorageEngine::open_finishing_restore(
        StorageConfig::dev(data_dir),
        Arc::new(hearth::storage::RealFs),
        &finish,
    )
    .unwrap();
    assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
}
