use super::*;

#[tokio::test]
async fn adapter_forwards_the_inner_read_snapshot() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let realm = RealmId::generate();
    inner.put(&realm, b"before", b"v").unwrap();
    let adapter =
        ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));

    let snapshot = adapter
        .read_snapshot()
        .unwrap()
        .expect("the adapter must forward the snapshot, not swallow it");
    inner.put(&realm, b"after", b"v").unwrap();

    assert_eq!(
        snapshot.get(&realm, b"before").unwrap(),
        Some(b"v".to_vec())
    );
    assert_eq!(snapshot.get(&realm, b"after").unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn adapter_hands_back_the_inner_group_commit_handle() {
    let dir = tempdir().unwrap();
    let mut config = StorageConfig::dev(dir.path().join("data"));
    config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
    let inner = Arc::new(EmbeddedStorageEngine::open(config).expect("open engine"));
    let adapter =
        ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));
    let realm = RealmId::generate();

    let handle = adapter
        .enqueue_batch(&realm, &[(b"k".to_vec(), b"v".to_vec())])
        .expect("enqueue");
    assert!(
        matches!(
            handle.0,
            crate::storage::StorageDurabilityHandleKind::Pending(_)
        ),
        "the adapter must return the inner engine's group-commit handle, \
             so the caller waits for the fsync outside its own lock"
    );
    adapter.await_batch_durable(handle).expect("durable");
    assert!(
        inner.wal_sync_count() >= 1,
        "awaiting the handle must leave the batch fsynced"
    );
    assert_eq!(adapter.get(&realm, b"k").unwrap(), Some(b"v".to_vec()));
}

#[tokio::test(flavor = "multi_thread")]
async fn adapter_reports_the_inner_wal_write_fence() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let adapter =
        ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));
    assert!(
        !adapter.is_write_fenced(),
        "an unfenced engine must not report a fence"
    );

    inner.engage_wal_fence_for_test();

    assert!(
        inner.is_write_fenced(),
        "precondition: the inner engine is fenced"
    );
    assert!(
        adapter.is_write_fenced(),
        "the adapter must report the inner engine's WAL write fence"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn adapter_key_only_scans_match_the_inner_engine() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let adapter =
        ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(Arc::clone(&inner))));
    let realm = make_realm();
    for k in [b"p:a".as_slice(), b"p:b", b"p:c", b"q:z"] {
        adapter.put(&realm, k, b"v").unwrap();
    }
    adapter.delete(&realm, b"p:b").unwrap();

    let keys = adapter.scan_keys(&realm, b"p:", b"p;").unwrap();
    assert_eq!(keys, vec![b"p:a".to_vec(), b"p:c".to_vec()]);
    assert_eq!(keys, inner.scan_keys(&realm, b"p:", b"p;").unwrap());
    let mut visited = Vec::new();
    adapter
        .visit_keys(&realm, b"p:", b"p;", &mut |key| {
            visited.push(key.to_vec());
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(visited, keys);
    let mut entries = Vec::new();
    adapter
        .visit_entries(&realm, b"p:", b"p;", &mut |key, value| {
            entries.push((key.to_vec(), value.to_vec()));
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
    assert_eq!(
        entries,
        vec![
            (b"p:a".to_vec(), b"v".to_vec()),
            (b"p:c".to_vec(), b"v".to_vec())
        ]
    );
    assert_eq!(
        adapter.get_uncached(&realm, b"p:a").unwrap(),
        Some(b"v".to_vec())
    );
    assert_eq!(adapter.get_uncached(&realm, b"p:b").unwrap(), None);
    assert_eq!(adapter.count_prefix(&realm, b"p:", 0).unwrap(), 2);
    assert_eq!(adapter.count_prefix(&realm, b"p:", 1).unwrap(), 1);
    let (window, total) = adapter.scan_prefix_paged(&realm, b"p:", 1, 5, 0).unwrap();
    assert_eq!(total, 2);
    assert_eq!(
        window.iter().map(|e| e.key.clone()).collect::<Vec<_>>(),
        vec![b"p:c".to_vec()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn adapter_write_batch_applies_puts_and_deletes() {
    let dir = tempdir().unwrap();
    let adapter = ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(open_engine(
        dir.path().join("data").as_path(),
    ))));
    let realm = make_realm();

    adapter.put(&realm, b"stale", b"v").unwrap();
    adapter
        .write_batch(
            &realm,
            &[(b"fresh".to_vec(), b"v2".to_vec())],
            &[b"stale".to_vec()],
        )
        .unwrap();

    assert_eq!(adapter.get(&realm, b"fresh").unwrap(), Some(b"v2".to_vec()));
    assert_eq!(adapter.get(&realm, b"stale").unwrap(), None);
}

#[tokio::test]
async fn single_node_put_get_roundtrip() {
    let dir = tempdir().unwrap();
    let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
    let realm = make_realm();
    engine.put(&realm, b"k", b"v").await.expect("put");
    let got = engine.get(&realm, b"k").await.expect("get");
    assert_eq!(got, Some(b"v".to_vec()));
}

#[tokio::test]
async fn single_node_delete_removes_value() {
    let dir = tempdir().unwrap();
    let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
    let realm = make_realm();
    engine.put(&realm, b"k", b"v").await.expect("put");
    engine.delete(&realm, b"k").await.expect("delete");
    assert!(engine.get(&realm, b"k").await.expect("get").is_none());
}

#[tokio::test]
async fn single_node_put_batch_writes_all() {
    let dir = tempdir().unwrap();
    let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
    let realm = make_realm();
    let pairs = vec![
        (b"a".to_vec(), b"1".to_vec()),
        (b"b".to_vec(), b"2".to_vec()),
    ];
    engine.put_batch(&realm, &pairs).await.expect("put_batch");
    assert_eq!(
        engine.get(&realm, b"a").await.expect("get a"),
        Some(b"1".to_vec())
    );
    assert_eq!(
        engine.get(&realm, b"b").await.expect("get b"),
        Some(b"2".to_vec())
    );
}

#[tokio::test]
async fn single_node_scan_returns_entries() {
    let dir = tempdir().unwrap();
    let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
    let realm = make_realm();
    engine.put(&realm, b"a", b"1").await.expect("put a");
    engine.put(&realm, b"b", b"2").await.expect("put b");
    let results = engine.scan(&realm, b"a", &[0xFF; 4]).await.expect("scan");
    assert_eq!(results.len(), 2);
}

#[tokio::test]
async fn single_node_reads_ok_always_true() {
    let dir = tempdir().unwrap();
    let engine = ClusterEngine::single_node(open_engine(dir.path().join("data").as_path()));
    assert!(engine.reads_ok(), "single-node never blocks reads");
}
#[tokio::test]
async fn adapter_list_realms_delegates_to_inner() {
    use crate::storage::StorageEngine as _;

    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let realm_a = make_realm();
    let realm_b = make_realm();

    inner.put(&realm_a, b"key", b"val").expect("put realm_a");
    inner.put(&realm_b, b"key", b"val").expect("put realm_b");

    let cluster_engine = Arc::new(ClusterEngine::single_node(Arc::clone(&inner)));
    let adapter = ClusterStorageAdapter::new(cluster_engine);

    let mut realms = adapter.list_realms().expect("list_realms");
    realms.sort();
    let mut expected = vec![realm_a, realm_b];
    expected.sort();
    assert_eq!(
        realms, expected,
        "adapter must report all realms held by inner engine"
    );
}

#[tokio::test]
async fn adapter_begin_snapshot_restore_delegates_to_inner() {
    use crate::storage::{StorageConfig, StorageEngine as _};

    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let inner = open_engine(data_dir.as_path());
    let cluster_engine = Arc::new(ClusterEngine::single_node(Arc::clone(&inner)));
    let adapter = ClusterStorageAdapter::new(cluster_engine);

    adapter
        .begin_snapshot_restore("snap-delegate-begin")
        .expect("begin_snapshot_restore");
    drop(adapter);
    drop(inner);

    let torn = EmbeddedStorageEngine::open(StorageConfig::dev(data_dir));
    assert!(
        matches!(
            torn,
            Err(crate::storage::StorageError::TornSnapshotRestore { .. })
        ),
        "re-open after begin_snapshot_restore via adapter must return TornSnapshotRestore; \
             got: {torn:?}"
    );
}

#[tokio::test]
async fn adapter_complete_snapshot_restore_delegates_to_inner() {
    use crate::storage::{StorageConfig, StorageEngine as _};

    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let inner = open_engine(data_dir.as_path());
    let cluster_engine = Arc::new(ClusterEngine::single_node(Arc::clone(&inner)));
    let adapter = ClusterStorageAdapter::new(cluster_engine);

    adapter
        .begin_snapshot_restore("snap-delegate-complete")
        .expect("begin_snapshot_restore");
    adapter
        .complete_snapshot_restore()
        .expect("complete_snapshot_restore");
    drop(adapter);
    drop(inner);

    EmbeddedStorageEngine::open(StorageConfig::dev(data_dir))
        .expect("engine must open cleanly after complete_snapshot_restore via adapter");
}

#[test]
fn after_a_write_of_unknown_outcome_the_same_request_is_never_just_unavailable() {
    use crate::storage::{RetryClass, StorageError, WriteTrace};

    let no_leader = || {
        cluster_to_storage_err(ClusterError::NotLeader {
            leader_addr: "unknown".to_string(),
        })
    };
    let class = |e: &StorageError| e.retry_class();
    WriteTrace::default().during(|| {
        assert_eq!(class(&no_leader()), Some(RetryClass::Unavailable));
        let unknown = cluster_to_storage_err(ClusterError::CutOffFromLog);
        assert_eq!(class(&unknown), Some(RetryClass::OutcomeUnknown));
        assert_eq!(class(&no_leader()), Some(RetryClass::OutcomeUnknown));
    });
    assert_eq!(class(&no_leader()), Some(RetryClass::Unavailable));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_conditional_write_is_not_a_write_of_the_request() {
    use crate::cluster::engine::adapter::write_answer;
    use crate::storage::{InTimeWrite, LeaderChain, WriteTrace};
    let dir = tempfile::tempdir().expect("tempdir");
    let adapter = ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(open_engine(
        dir.path(),
    ))));
    let realm = RealmId::generate();
    let row = |key: &[u8]| vec![(key.to_vec(), b"v".to_vec())];
    adapter.put(&realm, b"taken", b"v").expect("put");
    let free = [Precondition::absent(b"taken".to_vec())];

    WriteTrace::default().during(|| {
        let puts = row(b"other");
        let refused = adapter.put_if_absent(&realm, b"taken", b"w");
        assert!(!refused.expect("put_if_absent"));
        let refused = adapter.write_batch_if(&realm, &free, &puts, &[]);
        assert!(!refused.expect("write_batch_if"));
        let refused = adapter.enqueue_batch_if_absent(&realm, b"taken", b"w", &puts);
        assert!(refused.expect("enqueue_batch_if_absent").is_none());
        for refused in [InTimeWrite::ConditionUnmet, InTimeWrite::TooLate] {
            write_answer(Ok(refused)).expect("an answer");
        }
        write_answer(Ok(LeaderChain::ConditionUnmet)).expect("an answer");
        assert!(!WriteTrace::has_written(), "nothing was written");

        let made = adapter.put_if_absent(&realm, b"free", b"v");
        assert!(made.expect("put_if_absent"));
        assert!(WriteTrace::has_written());
    });
}
