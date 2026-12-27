use super::*;

#[test]
fn a_single_node_engine_always_serves_reads() {
    let dir = tempdir().unwrap();
    let engine = Arc::new(ClusterEngine::single_node(open_engine(dir.path())));
    assert!(engine.reads_ok());
    let _guard = engine.start_up_reads();
    assert!(engine.reads_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn a_single_node_point_read_does_not_use_block_in_place() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let realm = RealmId::generate();
    inner.put(&realm, b"k", b"v").unwrap();
    let adapter = ClusterStorageAdapter::new(Arc::new(ClusterEngine::single_node(inner)));

    assert_eq!(adapter.get(&realm, b"k").unwrap(), Some(b"v".to_vec()));
    assert_eq!(
        adapter.get_uncached(&realm, b"k").unwrap(),
        Some(b"v".to_vec())
    );
}

fn wait_for_writes_in_flight(adapter: &ClusterStorageAdapter, count: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while adapter.writes_in_flight.load(Ordering::SeqCst) < count {
        assert!(
            std::time::Instant::now() < deadline,
            "{count} writes never parked"
        );
        std::thread::yield_now();
    }
}

struct ParkedWrites(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl ParkedWrites {
    fn install(inner: &EmbeddedStorageEngine) -> Self {
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let hook_gate = Arc::clone(&gate);
        inner.set_pre_wal_hook(Arc::new(move || {
            let (open, cv) = &*hook_gate;
            let mut open = open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*open {
                open = cv
                    .wait(open)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }));
        Self(gate)
    }
}

impl Drop for ParkedWrites {
    fn drop(&mut self) {
        let (open, cv) = &*self.0;
        *open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        cv.notify_all();
    }
}

#[test]
fn a_single_node_write_over_the_limit_is_refused_before_it_starts() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let parked_writes = ParkedWrites::install(&inner);
    let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
        Arc::new(ClusterEngine::single_node(inner)),
        2,
    ));
    let realm = RealmId::generate();

    let parked: Vec<_> = (0..2u8)
        .map(|i| {
            let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
            std::thread::spawn(move || adapter.put(&realm, &[b'p', i], b"v"))
        })
        .collect();
    wait_for_writes_in_flight(&adapter, 2);

    let refused = adapter.put(&realm, b"over", b"v");
    assert!(
        matches!(
            refused,
            Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                ..
            })
        ),
        "a third write over a limit of 2 must be refused: {refused:?}"
    );
    assert_eq!(
        crate::storage::StorageError::retry_class_of(&refused.unwrap_err()),
        Some(crate::storage::RetryClass::Unavailable),
        "a refused write is a 503: nothing was written"
    );

    drop(parked_writes);
    for writer in parked {
        writer.join().unwrap().expect("a parked write completes");
    }
    assert_eq!(adapter.writes_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(adapter.get(&realm, b"over").unwrap(), None);
    adapter
        .put(&realm, b"after", b"v")
        .expect("the limit is free again");
    assert_eq!(adapter.get(&realm, b"after").unwrap(), Some(b"v".to_vec()));
}

#[test]
fn a_conditional_batch_over_the_limit_writes_neither_the_guard_nor_the_entries() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let parked_writes = ParkedWrites::install(&inner);
    let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
        Arc::new(ClusterEngine::single_node(inner)),
        2,
    ));
    let realm = RealmId::generate();
    let entries = [(b"family".to_vec(), b"rotated".to_vec())];

    let parked: Vec<_> = (0..2u8)
        .map(|i| {
            let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
            std::thread::spawn(move || adapter.put(&realm, &[b'p', i], b"v"))
        })
        .collect();
    wait_for_writes_in_flight(&adapter, 2);

    let refused = adapter.enqueue_batch_if_absent(&realm, b"claim", b"1", &entries);
    assert!(
        matches!(
            refused,
            Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                ..
            })
        ),
        "a conditional batch over a limit of 2 must be refused: {:?}",
        refused.map(|handle| handle.is_some())
    );
    drop(parked_writes);
    for writer in parked {
        writer.join().unwrap().expect("a parked write completes");
    }
    assert_eq!(adapter.get(&realm, b"claim").unwrap(), None);
    assert_eq!(adapter.get(&realm, b"family").unwrap(), None);

    let handle = adapter
        .enqueue_batch_if_absent(&realm, b"claim", b"1", &entries)
        .expect("below the limit")
        .expect("the guard is still absent");
    adapter.await_batch_durable(handle).expect("durable");
    assert_eq!(adapter.get(&realm, b"claim").unwrap(), Some(b"1".to_vec()));
    assert_eq!(
        adapter.get(&realm, b"family").unwrap(),
        Some(b"rotated".to_vec())
    );
    assert!(
        adapter
            .enqueue_batch_if_absent(&realm, b"claim", b"2", &entries)
            .expect("a present guard is not an error")
            .is_none(),
        "a second claim loses"
    );
}

#[test]
fn an_audit_batch_is_admitted_above_the_write_limit_up_to_twice_the_limit() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let parked_writes = ParkedWrites::install(&inner);
    let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
        Arc::new(ClusterEngine::single_node(inner)),
        2,
    ));
    let realm = RealmId::generate();

    let parked: Vec<_> = (0..2u8)
        .map(|i| {
            let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
            std::thread::spawn(move || adapter.put(&realm, &[b'p', i], b"v"))
        })
        .collect();
    wait_for_writes_in_flight(&adapter, 2);
    assert!(
        adapter.put(&realm, b"over", b"v").is_err(),
        "the write limit of 2 is full"
    );

    let head = crate::storage::Precondition::absent(b"head".to_vec());
    let admitted = adapter
        .enqueue_audit_batch(&realm, &head, &[(b"audit".to_vec(), b"v".to_vec())])
        .expect("an audit batch at a full write limit must be admitted")
        .expect("the head is unchanged");
    adapter
        .await_batch_durable(admitted)
        .expect("the admitted audit batch is durable");
    assert_eq!(adapter.get(&realm, b"audit").unwrap(), Some(b"v".to_vec()));

    let audit_places: Vec<_> = (0..2)
        .map(|_| {
            adapter
                .try_start_write(adapter.audit_write_ceiling())
                .expect("an audit place below twice the limit")
        })
        .collect();
    let refused =
        adapter.enqueue_audit_batch(&realm, &head, &[(b"a-over".to_vec(), b"v".to_vec())]);
    assert!(
        matches!(
            refused,
            Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::WriteLimit,
                ..
            })
        ),
        "an audit batch at twice the limit must be refused: {:?}",
        refused.err()
    );

    drop(audit_places);
    drop(parked_writes);
    for writer in parked {
        writer.join().unwrap().expect("a parked write completes");
    }
    assert_eq!(adapter.writes_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(adapter.get(&realm, b"a-over").unwrap(), None);
}

#[test]
fn a_wait_for_a_queued_write_is_not_refused_at_the_limit() {
    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let inner_handle = Arc::clone(&inner);
    let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
        Arc::new(ClusterEngine::single_node(inner)),
        1,
    ));
    let realm = RealmId::generate();
    let queued = adapter
        .enqueue_batch(&realm, &[(b"queued".to_vec(), b"v".to_vec())])
        .unwrap();

    let parked_writes = ParkedWrites::install(&inner_handle);
    let parked = {
        let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
        std::thread::spawn(move || adapter.put(&realm, b"parked", b"v"))
    };
    wait_for_writes_in_flight(&adapter, 1);

    adapter
        .await_batch_durable(queued)
        .expect("a wait for a queued write must not be refused");

    drop(parked_writes);
    parked.join().unwrap().expect("the parked write completes");
    assert_eq!(adapter.writes_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(adapter.get(&realm, b"queued").unwrap(), Some(b"v".to_vec()));
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_in_flight_do_not_close_the_read_gate_of_the_leader() {
    use crate::cluster::test_fs::eventually;

    let dir = tempdir().unwrap();
    let engine = Arc::new(super::bootstrap::clustered_node(dir.path(), 1, &[]).await);
    let members = engine.initial_members().cloned().unwrap();
    engine.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| engine.reads_ok()).await, "a leader serves");

    let parked_writes = ParkedWrites::install(&engine.inner);
    let realm = RealmId::generate();
    let writers: Vec<_> = (0..600u16)
        .map(|i| {
            let (engine, realm) = (Arc::clone(&engine), realm.clone());
            tokio::spawn(async move { engine.put(&realm, &i.to_be_bytes(), b"v").await })
        })
        .collect();
    let unapplied = || compute_lag_ms(&engine.raft.as_ref().unwrap().metrics().borrow());
    assert!(eventually(|| unapplied() >= 900).await, "the writes wait");
    let closed = eventually(|| !engine.reads_ok());
    let closed = tokio::time::timeout(Duration::from_secs(1), closed).await;
    assert!(
        !closed.unwrap_or(false),
        "reads refused: {} ms",
        unapplied()
    );

    drop(parked_writes);
    for writer in writers {
        writer
            .await
            .unwrap()
            .expect("a write that waited completes");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_write_that_waits_past_its_deadline_is_not_written() {
    use crate::cluster::test_fs::eventually;
    use crate::cluster::types::{ForwardDeadline, ForwardedWrite, ForwardedWriteOutcome};

    let dir = tempdir().unwrap();
    let engine = Arc::new(super::bootstrap::clustered_node(dir.path(), 1, &[]).await);
    let members = engine.initial_members().cloned().unwrap();
    engine.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| engine.reads_ok()).await, "a leader serves");

    let forwarding = engine.forwarding.as_ref().unwrap();
    let places = u32::try_from(forwarding.proposals.available_permits()).unwrap();
    let all_places = forwarding.proposals.acquire_many(places).await.unwrap();
    let gate = engine.read_gate.as_ref().unwrap();
    let deadline = Some(ForwardDeadline::after(
        gate.stamp(),
        Duration::from_millis(500),
    ));
    let realm = RealmId::generate();
    let forwarded = wire::encode(&ForwardedWrite {
        command: RaftCommand::Put {
            leader_timestamp: 0,
            realm: realm.clone(),
            key: b"late".to_vec(),
            value: b"v".to_vec(),
        },
        ends_access: false,
    })
    .unwrap();
    let served = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.serve_forwarded_write(&forwarded, deadline).await }
    });
    assert!(eventually(|| !gate.in_time(deadline)).await);
    assert_eq!(
        forwarding.permits.available_permits(),
        MAX_CONCURRENT_FORWARDED_WRITES - 1,
        "the write waits"
    );
    drop(all_places);

    let outcome = served.await.unwrap();
    assert!(
        matches!(outcome, ForwardedWriteOutcome::TooLate),
        "{outcome:?}"
    );
    assert_eq!(engine.get(&realm, b"late").await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_audited_write_that_waits_past_its_deadline_for_a_place_is_not_written() {
    use crate::cluster::test_fs::eventually;
    use crate::storage::InTimeWrite;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempdir().unwrap();
    let engine = Arc::new(super::bootstrap::clustered_node(dir.path(), 1, &[]).await);
    let members = engine.initial_members().cloned().unwrap();
    engine.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| engine.reads_ok()).await, "a leader serves");

    let forwarding = engine.forwarding.as_ref().unwrap();
    let places = u32::try_from(forwarding.proposals.available_permits()).unwrap();
    let all_places = forwarding.proposals.acquire_many(places).await.unwrap();
    let (realm, in_time) = (RealmId::generate(), Arc::new(AtomicBool::new(true)));
    let row = [(b"late".to_vec(), b"v".to_vec())];
    let rows = crate::storage::RowWrite {
        puts: &row,
        ..Default::default()
    };
    let write = async |in_time: Arc<AtomicBool>| {
        let in_time = || in_time.load(Ordering::SeqCst);
        engine.write_batch_in_time(&realm, rows, &in_time).await
    };
    let mut waits = Box::pin(write(Arc::clone(&in_time)));
    let early = tokio::time::timeout(Duration::from_millis(50), &mut waits).await;
    assert!(early.is_err(), "the write waits for a place");
    in_time.store(false, Ordering::SeqCst);
    drop(all_places);
    assert_eq!(waits.await.unwrap(), InTimeWrite::TooLate);
    assert_eq!(engine.get(&realm, b"late").await.unwrap(), None);

    in_time.store(true, Ordering::SeqCst);
    assert_eq!(write(in_time).await.unwrap(), InTimeWrite::Written);

    let absent = [crate::storage::Precondition::absent(b"late".to_vec())];
    let only_when_absent = crate::storage::RowWrite {
        conditions: &absent,
        ..rows
    };
    let again = engine.write_batch_in_time(&realm, only_when_absent, &|| true);
    assert_eq!(again.await.unwrap(), InTimeWrite::ConditionUnmet);
}

#[test]
fn a_write_over_the_limit_after_one_that_was_made_has_an_unknown_outcome() {
    use crate::storage::{RetryClass, StorageError, WriteTrace};

    let dir = tempdir().unwrap();
    let inner = open_engine(dir.path().join("data").as_path());
    let adapter = Arc::new(ClusterStorageAdapter::with_max_writes_in_flight(
        Arc::new(ClusterEngine::single_node(Arc::clone(&inner))),
        1,
    ));
    let realm = RealmId::generate();
    let (wrote, wrote_nothing) = (WriteTrace::default(), WriteTrace::default());
    wrote
        .clone()
        .during(|| adapter.put(&realm, b"first", b"v"))
        .expect("the limit is free");

    let parked_writes = ParkedWrites::install(&inner);
    let parked = {
        let (adapter, realm) = (Arc::clone(&adapter), realm.clone());
        std::thread::spawn(move || adapter.put(&realm, b"parked", b"v"))
    };
    wait_for_writes_in_flight(&adapter, 1);
    for (trace, class) in [
        (wrote, RetryClass::OutcomeUnknown),
        (wrote_nothing, RetryClass::Unavailable),
    ] {
        let refused = trace.during(|| adapter.put(&realm, b"second", b"v"));
        assert_eq!(
            refused.as_ref().err().and_then(StorageError::retry_class),
            Some(class),
            "{refused:?}"
        );
    }
    drop(parked_writes);
    parked.join().unwrap().expect("a parked write completes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_whose_log_was_cut_while_it_waited_has_an_unknown_outcome() {
    let dir = tempdir().unwrap();
    let engine = super::bootstrap::clustered_node(dir.path(), 1, &[]).await;
    let raft = engine.raft.clone().unwrap();
    let (is_held, held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let core = tokio::spawn(async move {
        raft.with_raft_state(move |_| {
            is_held.send(()).unwrap();
            let _ = released.recv();
        })
        .await
    });
    tokio::task::block_in_place(|| held.recv()).unwrap();

    let row = [(b"key".to_vec(), b"v".to_vec())];
    let rows = crate::storage::RowWrite {
        puts: &row,
        ..Default::default()
    };
    let realm = make_realm();
    let mut write = Box::pin(engine.write_batch_in_time(&realm, rows, &|| true));
    let early = tokio::time::timeout(Duration::from_millis(50), &mut write).await;
    assert!(early.is_err(), "the write waits for the Raft core");
    let cuts = &engine.forwarding.as_ref().unwrap().log_cuts;
    cuts.fetch_add(1, Ordering::SeqCst);
    release.send(()).unwrap();
    let outcome = write.await;
    assert!(
        matches!(outcome, Err(ClusterError::CutOffFromLog)),
        "{outcome:?}"
    );
    core.await.unwrap().unwrap();

    let not_cut = engine.write_batch_in_time(&realm, rows, &|| true).await;
    assert!(
        matches!(not_cut, Err(ClusterError::NotLeader { .. })),
        "{not_cut:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_may_reach_the_size_limit_and_one_byte_more_is_refused() {
    use crate::cluster::test_fs::eventually;

    let dir = tempdir().unwrap();
    let engine = super::bootstrap::clustered_node(dir.path(), 1, &[]).await;
    let members = engine.initial_members().cloned().unwrap();
    engine.initialize_cluster(members).await.unwrap();
    assert!(eventually(|| engine.reads_ok()).await, "a leader serves");

    let realm = make_realm();
    let put = |bytes: usize| RaftCommand::Put {
        leader_timestamp: 0,
        realm: realm.clone(),
        key: b"key".to_vec(),
        value: vec![7; bytes],
    };
    let largest = wire::MAX_COMMAND_BYTES - put(0).wire_size_estimate();
    let refused = engine.propose(put(largest + 1)).await;
    assert!(
        matches!(refused, Err(ClusterError::CommandTooLarge { .. })),
        "{refused:?}"
    );
    assert_eq!(engine.get(&realm, b"key").await.unwrap(), None);
    engine.propose(put(largest)).await.unwrap();
    let stored = engine.get(&realm, b"key").await.unwrap();
    assert_eq!(stored.map(|v| v.len()), Some(largest));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_of_the_leader_that_a_stopping_node_did_not_apply_has_an_unknown_outcome() {
    let dir = tempdir().unwrap();
    let engine = super::bootstrap::clustered_node(dir.path(), 1, &[]).await;
    let raft = engine.raft.clone().unwrap();
    raft.shutdown().await.unwrap();
    let applied = engine.await_applied(&raft, 1_000_000).await;
    let class = applied
        .map_err(super::super::adapter::cluster_to_storage_err)
        .map_err(|e| e.retry_class());
    assert_eq!(class, Err(Some(crate::storage::RetryClass::OutcomeUnknown)));
}
