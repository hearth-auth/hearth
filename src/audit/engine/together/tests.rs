use super::*;
use crate::audit::{AuditAction, AuditEngine, CreateAuditEvent};
use crate::cluster::{ClusterEngine, ClusterStorageAdapter};
use crate::core::{Clock, SystemClock, Timestamp};
use crate::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, StorageConfig, StorageEngine,
};

fn engine() -> (tempfile::TempDir, Arc<EmbeddedAuditEngine>, RealmId) {
    let dir = tempfile::tempdir().expect("temp dir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let engine = EmbeddedAuditEngine::new(storage, Arc::new(SystemClock) as Arc<dyn Clock>);
    (dir, Arc::new(engine), RealmId::generate())
}

fn claiming(realm: &RealmId, key: &str, resource: &str) -> Waiting {
    Waiting {
        bytes: 0,
        new: NewEvent::of(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "system".to_string(),
            action: AuditAction::TokenRefreshed,
            resource_type: "token".to_string(),
            resource_id: resource.to_string(),
            metadata: None,
        }),
        conditions: vec![Precondition::absent(key.as_bytes().to_vec())],
        puts: vec![(key.as_bytes().to_vec(), resource.as_bytes().to_vec())],
        deletes: Vec::new(),
        ends_access: false,
        in_time: None,
        reply: None,
    }
}

fn written(answers: &[Answer]) -> Vec<bool> {
    answers
        .iter()
        .map(|answer| matches!(answer, Answer::Written(_)))
        .collect()
}

#[test]
fn a_claim_taken_earlier_in_the_same_entry_does_not_join_it() {
    let (_dir, engine, realm) = engine();
    let batch = [
        claiming(&realm, "a", "first"),
        claiming(&realm, "a", "second"),
        claiming(&realm, "b", "third"),
    ];
    let answers = engine.write_together(&realm, &batch);
    assert_eq!(written(&answers), [true, false, true]);
    let claimed = engine.storage.get(&realm, b"a").expect("claim");
    assert_eq!(claimed.as_deref(), Some(b"first".as_slice()));

    let batch = [
        claiming(&realm, "a", "late"),
        claiming(&realm, "c", "fourth"),
    ];
    let answers = engine.write_together(&realm, &batch);
    assert_eq!(written(&answers), [false, true]);
    assert_eq!(engine.count_events(&realm).expect("count"), 3);
    assert!(engine.verify_integrity(&realm, None, None).expect("verify"));
}

fn in_time_for(answers: usize) -> InTime {
    let asked = std::sync::atomic::AtomicUsize::new(0);
    Arc::new(move || asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < answers)
}

#[test]
fn a_write_whose_time_runs_out_before_the_proposal_is_not_in_the_entry() {
    let (_dir, engine, realm) = engine();
    let late = |key| Waiting {
        in_time: Some(in_time_for(1)),
        ..claiming(&realm, key, "late")
    };
    let batch = [late("a"), claiming(&realm, "b", "local")];
    let answers = engine.write_together(&realm, &batch);
    assert!(matches!(answers[..], [Answer::TooLate, Answer::Written(_)]));

    let passed = Waiting {
        in_time: Some(in_time_for(0)),
        ..claiming(&realm, "a", "late")
    };
    let early = Waiting {
        in_time: Some(in_time_for(usize::MAX)),
        ..claiming(&realm, "c", "early")
    };
    let answers = engine.write_together(&realm, &[passed, early]);
    assert!(matches!(answers[..], [Answer::TooLate, Answer::Written(_)]));

    let alone = Waiting {
        in_time: Some(in_time_for(0)),
        ..claiming(&realm, "a", "late")
    };
    let answers = engine.write_together(&realm, &[alone]);
    assert!(matches!(answers[..], [Answer::TooLate]));

    assert_eq!(engine.storage.get(&realm, b"a").expect("row"), None);
    assert_eq!(engine.count_events(&realm).expect("count"), 2);
    assert!(engine.verify_integrity(&realm, None, None).expect("verify"));
}

#[test]
fn claims_from_many_threads_are_won_once() {
    let (_dir, engine, realm) = engine();
    let won: usize = std::thread::scope(|scope| {
        let claims: Vec<_> = (0..16)
            .map(|n| {
                let (engine, realm) = (&engine, &realm);
                scope.spawn(move || {
                    let write = claiming(realm, "one", &n.to_string());
                    let answer = engine.append_together(&write.new, write.rows());
                    match answer {
                        Ok(_) => 1,
                        Err(AuditError::WriteRefused) => 0,
                        Err(e) => panic!("claim {n}: {e}"),
                    }
                })
            })
            .collect();
        claims.into_iter().map(|c| c.join().expect("claim")).sum()
    });
    assert_eq!(won, 1);
    assert_eq!(engine.count_events(&realm).expect("count"), 1);
    assert!(engine.verify_integrity(&realm, None, None).expect("verify"));
}

#[test]
fn a_waiter_that_goes_away_passes_its_turn_on() {
    let (_dir, engine, realm) = engine();
    let queue = Arc::new(ChainQueue::default());
    let holds_the_turn = queue.join(claiming(&realm, "a", "gone"));
    let gone_too = queue.join(claiming(&realm, "b", "gone too"));
    let mut next = queue.join(claiming(&realm, "c", "next"));
    assert!(next.try_recv().is_err(), "it is not its turn yet");

    drop(gone_too);
    drop(holds_the_turn);

    let Ok(Message::YourTurn(turn)) = next.try_recv() else {
        panic!("the turn was lost");
    };
    let waiting: Vec<String> = turn
        .take_batch()
        .into_iter()
        .map(|write| write.new.request.resource_id)
        .collect();
    assert_eq!(waiting, ["next"]);
    drop(turn);
    assert!(!queue.state().writing);
    drop(engine);
}

#[test]
fn a_writer_that_panics_in_its_turn_does_not_stop_the_chain() {
    let (_dir, engine, realm) = engine();
    let request = |resource: &str| claiming(&realm, "unused", resource).new;
    engine.append(&request("before").request).expect("append");
    let mut panics = engine.wait_for_turn(&request("lost"), RowWrite::default(), false, None);
    let mut in_its_batch =
        engine.wait_for_turn(&request("lost too"), RowWrite::default(), false, None);
    let Ok(Message::YourTurn(turn)) = panics.try_recv() else {
        panic!("the first writer has the turn");
    };

    let chain_lock = engine.realm_chain_lock(&realm);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let turn = turn;
        let _lost = turn.take_batch();
        let mut cached = chain_lock.lock_unpoisoned();
        let head = cached.as_mut().expect("the head is cached");
        head.seq += 7;
        head.last_hash = "of an event that was never written".to_string();
        panic!("the writer panics");
    }));
    assert!(panicked.is_err() && chain_lock.is_poisoned());

    assert!(
        matches!(
            in_its_batch.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ),
        "an event of the stopped writer is answered, with an error"
    );
    let mut next = engine.wait_for_turn(&request("next"), RowWrite::default(), false, None);
    let Ok(Message::YourTurn(turn)) = next.try_recv() else {
        panic!("the turn was lost");
    };
    let answer = engine.write_waiting(turn, &realm);
    let answer = engine.finish(answer, &request("next"), RowWrite::default(), None);
    assert_eq!(answer.expect("the next event").resource_id, "next");
    engine.append(&request("after").request).expect("append");
    assert_eq!(engine.count_events(&realm).expect("count"), 3);
    assert!(engine.verify_integrity(&realm, None, None).expect("verify"));
}

#[test]
fn one_entry_holds_a_limited_number_of_bytes_and_events() {
    let (_dir, _engine, realm) = engine();
    let queue = Arc::new(ChainQueue::default());
    let big = |key: &str| {
        let mut write = claiming(&realm, key, key);
        write.puts[0].1 = vec![0; MAX_BYTES_PER_ENTRY / 2 + 1];
        write
    };
    let mut large_event = claiming(&realm, "b", "large");
    large_event.new.request.resource_id = "x".repeat(MAX_BYTES_PER_ENTRY / 2 + 1);
    let mut first = queue.join(big("a"));
    let mut second = queue.join(large_event);
    let _rest: Vec<_> = (0..=MAX_EVENTS_PER_ENTRY)
        .map(|n| queue.join(claiming(&realm, &n.to_string(), "small")))
        .collect();
    let Ok(Message::YourTurn(turn)) = first.try_recv() else {
        panic!("the first has the turn");
    };
    assert_eq!(turn.take_batch().len(), 1, "two do not fit");
    drop(turn);
    let Ok(Message::YourTurn(turn)) = second.try_recv() else {
        panic!("the second has the turn");
    };
    assert_eq!(turn.take_batch().len(), MAX_EVENTS_PER_ENTRY);
}

#[test]
fn an_event_that_waited_while_its_realm_was_deleted_is_not_written() {
    let (_dir, engine, realm) = engine();
    let engine = Arc::try_unwrap(engine).ok().expect("one owner");
    let engine = Arc::new(engine.with_known_realms_only());
    let realm_row = crate::core::encode_realm_id(&realm);
    let system = RealmId::system();
    engine
        .storage
        .put(&system, &realm_row, b"realm")
        .expect("realm");
    let write = claiming(&realm, "a", "in time");
    engine
        .append_together(&write.new, write.rows())
        .expect("event of a realm that exists");

    let turn = engine.wait_for_turn(&write.new, RowWrite::default(), false, None);
    let late = claiming(&realm, "b", "late");
    let mut waiting = engine.wait_for_turn(&late.new, late.rows(), false, None);
    let rows = engine.storage.scan(&realm, &[], &[0xff; 8]).expect("scan");
    let keys: Vec<Vec<u8>> = rows.into_iter().map(|row| row.key).collect();
    engine
        .storage
        .write_batch(&realm, &[], &keys)
        .expect("delete");
    engine.storage.delete(&system, &realm_row).expect("delete");
    engine.forget_realm(&realm);

    let Ok(Message::YourTurn(turn)) = turn.blocking_recv() else {
        panic!("the first to wait gets the turn");
    };
    assert!(matches!(
        engine.write_waiting(turn, &realm),
        Answer::NoRealm
    ));
    assert!(matches!(
        waiting.try_recv(),
        Ok(Message::Answered(Answer::NoRealm))
    ));
    let left = engine.storage.scan(&realm, &[], &[0xff; 8]).expect("scan");
    assert_eq!(left.len(), 0, "rows of a deleted realm");
}

#[test]
fn a_full_entry_stays_below_the_limit_of_one_cluster_write() {
    let (_dir, engine, realm) = engine();
    let hmac_key = engine.get_realm_hmac_key(&realm).expect("key");
    let head = engine
        .head_without_row(&realm, &hmac_key)
        .expect("empty chain");
    let odd = "\u{1}".repeat(64);
    for many in [0, 1, 40, 400] {
        let mut write = claiming(&realm, "k", &odd);
        write.new.request.actor = odd.repeat(many);
        write.new.request.metadata = Some(crate::audit::AuditMetadata::of(&odd.repeat(many)));
        write.puts = vec![(b"k".to_vec(), Vec::new()); many];
        write.conditions = vec![Precondition::absent(b"k".to_vec()); many];
        let staged = engine.stage(&write.new, &hmac_key, &head).expect("stage");
        let counted = entry_bytes(&write);
        write.puts.extend(staged.event_rows);
        let stored = crate::cluster::RaftCommand::WriteBatchIf {
            leader_timestamp: 0,
            realm: realm.clone(),
            conditions: write.conditions,
            puts: write.puts,
            deletes: Vec::new(),
        }
        .wire_size_estimate();
        assert!(
            stored <= 2 * counted,
            "{many}: {stored} bytes for {counted} counted"
        );
    }
}

#[test]
fn a_caller_whose_event_another_thread_wrote_remembers_the_write() {
    let (_dir, engine, realm) = engine();
    let write = claiming(&realm, "a", "first");
    let mut answers = engine.write_together(&realm, &[write]);
    let no_leader = || {
        Answer::Failed(StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NoLeader,
            reason: "test".to_string(),
        })
    };
    WriteTrace::default().during(|| {
        assert!(matches!(
            seen_by_its_caller(no_leader()),
            Answer::Failed(StorageError::ClusterUnavailable { .. })
        ));
        let own = seen_by_its_caller(answers.remove(0));
        assert!(matches!(own, Answer::Written(_)));
        assert!(matches!(
            seen_by_its_caller(no_leader()),
            Answer::Failed(StorageError::ClusterWriteOutcomeUnknown { .. })
        ));
    });
}

#[test]
fn a_write_in_the_same_entry_never_meets_a_row_that_an_earlier_one_deletes() {
    let (_dir, engine, realm) = engine();
    engine.storage.put(&realm, b"old", b"1").expect("old row");
    let deletes = Waiting {
        deletes: vec![b"old".to_vec()],
        ..claiming(&realm, "a", "deletes")
    };
    let puts_it = Waiting {
        conditions: Vec::new(),
        ..claiming(&realm, "old", "puts it")
    };
    let read_it = Waiting {
        conditions: vec![Precondition::unchanged(b"old".to_vec(), b"1".to_vec())],
        ..claiming(&realm, "b", "read it")
    };
    let batch = [deletes, puts_it, read_it, claiming(&realm, "c", "other")];

    let answers = engine.write_together(&realm, &batch);

    assert_eq!(written(&answers), [true, false, false, true]);
    assert_eq!(engine.storage.get(&realm, b"old").expect("read"), None);
    assert!(engine.verify_integrity(&realm, None, None).expect("verify"));
}

#[test]
fn a_caller_whose_write_has_an_unknown_outcome_remembers_it() {
    WriteTrace::default().during(|| {
        let timed_out = StorageError::ClusterWriteOutcomeUnknown {
            reason: "timed out".to_string(),
        };
        let no_leader = StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::NoLeader,
            reason: "test".to_string(),
        };
        for failed in [timed_out, no_leader] {
            assert!(matches!(
                seen_by_its_caller(Answer::Failed(failed)),
                Answer::Failed(StorageError::ClusterWriteOutcomeUnknown { .. })
            ));
        }
    });
}

#[test]
fn a_full_disk_takes_only_the_removals_that_share_an_entry() {
    const ALMOST_FULL: u64 = 32 << 20;
    for removal_leads in [true, false] {
        let dir = tempfile::tempdir().expect("temp dir");
        let fs = crate::cluster::test_fs::TestFs::new();
        fs.set_space(u64::MAX / 2);
        let clock = Arc::new(crate::core::FakeClock::new(Timestamp::from_micros(
            1_000_000,
        )));
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.clock = Arc::clone(&clock) as Arc<dyn Clock>;
        let store = EmbeddedStorageEngine::open_with_fs(config, Arc::clone(&fs) as _);
        let single = ClusterEngine::single_node(Arc::new(store.expect("storage")));
        let storage = Arc::new(ClusterStorageAdapter::new(Arc::new(single)));
        let engine = EmbeddedAuditEngine::new(storage, Arc::clone(&clock) as Arc<dyn Clock>);
        let realm = RealmId::generate();
        let first = claiming(&realm, "a", "first");
        engine.append(&first.new.request).expect("with free space");
        fs.set_space(ALMOST_FULL);
        clock.advance(1_000_000);

        let writes = [
            (claiming(&realm, "b", "leads"), removal_leads),
            (claiming(&realm, "c", "follows"), !removal_leads),
        ];
        let [mut leads, mut follows] = [0, 1].map(|n: usize| {
            let (write, removal) = &writes[n];
            engine.wait_for_turn(&write.new, write.rows(), *removal, None)
        });
        let Ok(Message::YourTurn(turn)) = leads.try_recv() else {
            panic!("the first one writes for both");
        };
        let own = with_ending_access(removal_leads, || engine.write_waiting(turn, &realm));
        let Ok(Message::Answered(other)) = follows.try_recv() else {
            panic!("the second one has its answer");
        };
        for (answer, (write, removal)) in [own, other].into_iter().zip(&writes) {
            let ended = with_ending_access(*removal, || {
                engine.finish(answer, &write.new, write.rows(), None)
            });
            let name = &write.new.request.resource_id;
            match ended.map_err(AuditError::into_storage) {
                Ok(_) => assert!(removal, "{name}: only a removal fits"),
                Err(StorageError::DiskFull) => assert!(!removal, "{name}: a removal fits"),
                Err(e) => panic!("{name}: {e}"),
            }
        }
        let of = |action| CreateAuditEvent {
            action,
            ..first.new.request.clone()
        };
        let removal = engine.append(&of(AuditAction::SessionRevoked));
        removal.expect("a removal fits");
        let refused = engine.append(&of(AuditAction::UserCreated));
        assert!(matches!(
            refused.map_err(AuditError::into_storage),
            Err(StorageError::DiskFull)
        ));
        assert_eq!(engine.count_events(&realm).expect("count"), 3);
        assert!(engine.verify_integrity(&realm, None, None).expect("verify"));
    }
}
