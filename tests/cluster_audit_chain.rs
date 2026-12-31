use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hearth::audit::{
    AuditAction, AuditEngine, AuditError, AuditEvent, AuditQuery, CreateAuditEvent,
    EmbeddedAuditEngine,
};
use hearth::cluster::{AuditChainWriter, ClusterEngine};
use hearth::core::{AuditEventId, Clock, RealmId, SystemClock, Timestamp};
use hearth::identity::audit_prune::prune_all_realms;
use hearth::identity::{EmbeddedIdentityEngine, IdentityConfig, IdentityEngine};
use hearth::protocol::http::AppState;
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{Precondition, RetryClass, RowWrite, StorageError};
use hearth_test_support::cluster_fixture::{
    applied, blocking, realm, wait_converged, wait_for_leader, Node, ThreeNodes,
};
use hearth_test_support::poll;

fn audit_on(node: &Node) -> Arc<EmbeddedAuditEngine> {
    Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&node.storage),
        Arc::new(SystemClock),
    ))
}

fn audit_that_serves_peers(node: &Node) -> Arc<EmbeddedAuditEngine> {
    let audit = audit_on(node);
    node.cluster
        .set_audit_chain_writer(&(Arc::clone(&audit) as Arc<dyn AuditChainWriter>));
    audit
}

fn event(realm: &RealmId, resource: &str) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "system".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: resource.to_string(),
        metadata: None,
    }
}

async fn times_recorded(node: &Node, realm: &RealmId) -> BTreeMap<String, usize> {
    let audit = audit_on(node);
    let realm = realm.clone();
    let (events, intact) = blocking(move || {
        (
            audit.query(&AuditQuery::for_realm(realm.clone())).unwrap(),
            audit.verify_integrity(&realm, None, None).unwrap(),
        )
    })
    .await;
    assert!(intact, "node {}: the chain does not verify", node.id);
    let mut times = BTreeMap::new();
    for event in events {
        *times.entry(event.resource_id).or_default() += 1;
    }
    times
}

fn retry_class(refused: &AuditError) -> Option<RetryClass> {
    let AuditError::Storage(e) = refused else {
        return None;
    };
    e.downcast_ref::<StorageError>()?.retry_class()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_whose_answer_is_lost_is_in_the_chain_once() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let _on_leader = audit_that_serves_peers(cluster.leader());
    let follower = cluster.followers()[0];
    let audit = audit_that_serves_peers(follower);
    follower.faults.lose_forward_replies(cluster.leader_id);

    let request = event(&realm, "u-1");
    let refused = blocking(move || audit.append(&request))
        .await
        .expect_err("the answer was lost");
    assert_eq!(retry_class(&refused), Some(RetryClass::OutcomeUnknown));

    follower.faults.heal_all();
    cluster.converge().await;
    for node in &cluster.nodes {
        let times = times_recorded(node, &realm).await;
        assert_eq!(times, BTreeMap::from([("u-1".to_string(), 1)]));
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_delivered_after_its_caller_gave_up_is_not_recorded() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let on_leader = audit_that_serves_peers(cluster.leader());
    let follower = cluster.followers()[0];
    let audit = audit_that_serves_peers(follower);
    follower.faults.hold_forwards(cluster.leader_id);

    let request = event(&realm, "given-up");
    let refused = blocking(move || audit.append(&request))
        .await
        .expect_err("the event is held on the wire");
    assert_eq!(retry_class(&refused), Some(RetryClass::OutcomeUnknown));
    let newer = event(&realm, "newer");
    let first = Arc::clone(&on_leader);
    blocking(move || first.append(&newer))
        .await
        .expect("an event of the leader");
    let delivered = follower
        .faults
        .deliver_held_forwards(cluster.leader_id)
        .await;
    assert_eq!(delivered, 1);

    cluster.converge().await;
    for node in &cluster.nodes {
        let times = times_recorded(node, &realm).await;
        assert_eq!(times, BTreeMap::from([("newer".to_string(), 1)]));
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_follower_records_nothing_while_its_leader_cannot_chain() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let audit = audit_that_serves_peers(cluster.followers()[0]);

    let request = event(&realm, "u-1");
    let refused = blocking(move || audit.append(&request))
        .await
        .expect_err("the leader has no chain writer");
    assert_eq!(retry_class(&refused), Some(RetryClass::Unavailable));

    cluster.converge().await;
    for node in &cluster.nodes {
        assert!(times_recorded(node, &realm).await.is_empty());
    }
    cluster.shutdown();
}

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

type Answers = Arc<Mutex<Vec<(String, bool)>>>;

struct Writers {
    answers: Answers,
    recorded: Arc<AtomicUsize>,
    stop: StopOnDrop,
    running: Vec<tokio::task::JoinHandle<()>>,
}

impl Writers {
    fn start(nodes: &[(&Node, Arc<EmbeddedAuditEngine>)], realm: &RealmId) -> Self {
        let answers = Answers::default();
        let recorded = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mut running = Vec::new();
        for (node, audit) in nodes {
            for writer in 0..8 {
                let (audit, realm, id) = (Arc::clone(audit), realm.clone(), node.id);
                let (answers, recorded) = (Arc::clone(&answers), Arc::clone(&recorded));
                let stop = Arc::clone(&stop);
                running.push(tokio::task::spawn_blocking(move || {
                    for n in 0.. {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let resource = format!("{id}-{writer}-{n}");
                        let written = audit.append(&event(&realm, &resource)).is_ok();
                        recorded.fetch_add(usize::from(written), Ordering::SeqCst);
                        answers.lock().unwrap().push((resource, written));
                    }
                }));
            }
        }
        Self {
            answers,
            recorded,
            stop: StopOnDrop(stop),
            running,
        }
    }

    async fn record_more(&self, events: usize) {
        let target = self.recorded.load(Ordering::SeqCst) + events;
        poll::eventually(Duration::from_secs(40), async || {
            let recorded = self.recorded.load(Ordering::SeqCst);
            if recorded >= target {
                Ok(())
            } else {
                Err(format!("{recorded} of {target} events recorded"))
            }
        })
        .await;
    }

    async fn finish(self) -> Vec<(String, bool)> {
        drop(self.stop);
        for writer in self.running {
            writer.await.unwrap();
        }
        std::mem::take(&mut *self.answers.lock().unwrap())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn events_that_wait_when_the_leader_dies_are_never_in_the_chain_twice() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let dead = cluster.leader_id;
    let _on_leader = audit_that_serves_peers(cluster.leader());
    let survivors: Vec<_> = cluster
        .followers()
        .into_iter()
        .map(|node| (node, audit_that_serves_peers(node)))
        .collect();
    let writers = Writers::start(&survivors, &realm);
    writers.record_more(50).await;

    cluster.leader().server.abort();
    cluster.leader().cluster.shutdown().await;
    for (node, _) in &survivors {
        node.faults.isolate(dead);
    }
    let engines: Vec<Arc<ClusterEngine>> = survivors
        .iter()
        .map(|(node, _)| Arc::clone(&node.cluster))
        .collect();
    let leader = wait_for_leader(&engines, &[dead], Duration::from_secs(30)).await;
    assert_ne!(leader, dead);
    writers.record_more(200).await;
    let answers = writers.finish().await;
    wait_converged(&engines, Duration::from_secs(20)).await;

    for (node, _) in &survivors {
        let times = times_recorded(node, &realm).await;
        for (resource, written) in &answers {
            let times = times.get(resource).copied().unwrap_or(0);
            assert!(times <= 1, "{resource} is in the chain {times} times");
            assert!(!written || times == 1, "{resource} was answered and lost");
        }
    }
    cluster.shutdown();
}

fn archived(realm: &RealmId, resource: &str) -> AuditEvent {
    AuditEvent {
        id: AuditEventId::generate(),
        realm_id: realm.clone(),
        actor: "archived".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: resource.to_string(),
        timestamp: Timestamp::from_micros(1),
        metadata: None,
        integrity_hash: String::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_node_prunes_and_imports_while_all_nodes_record_events() {
    const IMPORTED: u64 = 700;

    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let nodes: Vec<_> = cluster
        .nodes
        .iter()
        .map(|node| (node, audit_that_serves_peers(node)))
        .collect();
    let writers = Writers::start(&nodes, &realm);
    writers.record_more(400).await;

    for (node, audit) in &nodes {
        let (audit, realm, id) = (Arc::clone(audit), realm.clone(), node.id);
        let (pruned, imported) = blocking(move || {
            let pruned = audit.prune_oldest(&realm, 100);
            let mut source = (0..IMPORTED).map(|n| archived(&realm, &format!("import-{id}-{n}")));
            let imported = audit.import_event_stream(&realm, &mut source);
            (pruned, imported)
        })
        .await;
        assert_eq!(pruned.expect("prune"), 100, "node {id}");
        assert_eq!(imported.expect("import").imported, IMPORTED, "node {id}");
    }

    let answers = writers.finish().await;
    cluster.converge().await;
    let recorded = answers.iter().filter(|(_, written)| *written).count();
    let kept = recorded + usize::try_from(IMPORTED).unwrap() * nodes.len() - 100 * nodes.len();
    for node in &cluster.nodes {
        assert_eq!(times_recorded(node, &realm).await.len(), kept);
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_that_is_too_large_fails_alone() {
    const TOO_LARGE: usize = 5 * 1024 * 1024;

    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let audit = audit_that_serves_peers(cluster.leader());
    let sizes = |writer: usize| match writer {
        0 => TOO_LARGE,
        n => (n % 3) * 16 * 1024,
    };
    let calls: Vec<_> = (0..200)
        .map(|writer| {
            let (audit, realm, len) = (Arc::clone(&audit), realm.clone(), sizes(writer));
            tokio::task::spawn_blocking(move || {
                (0..4)
                    .map(|n| {
                        let resource = format!("{writer}-{n}-{}", "x".repeat(len));
                        audit.append(&event(&realm, &resource)).is_ok()
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    for (writer, call) in calls.into_iter().enumerate() {
        assert_eq!(call.await.unwrap(), [writer != 0; 4], "writer {writer}");
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_and_the_rows_it_deletes_are_one_entry_from_every_node() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let audits: Vec<_> = cluster.nodes.iter().map(audit_that_serves_peers).collect();
    for (node, audit) in cluster.nodes.iter().zip(&audits) {
        let old = format!("old-{}", node.id).into_bytes();
        let (audit, storage) = (Arc::clone(audit), Arc::clone(&node.storage));
        let (request, warm_up) = (event(&realm, "u-2"), event(&realm, "u-1"));
        let (of_realm, row) = (realm.clone(), old.clone());
        let first = Arc::clone(&audit);
        blocking(move || {
            first.append(&warm_up).expect("first event");
            storage.put(&of_realm, &row, b"1").expect("old row");
        })
        .await;
        cluster.converge().await;
        let before = applied(&node.cluster);

        let row = old.clone();
        blocking(move || {
            let rows = RowWrite {
                conditions: &[Precondition::unchanged(row.clone(), b"1".to_vec())],
                puts: &[],
                deletes: &[row],
            };
            audit.with_pending_append(&request, rows).map(|_| ())
        })
        .await
        .expect("written");

        cluster.converge().await;
        assert_eq!(applied(&node.cluster), before + 1, "from node {}", node.id);
        for reader in &cluster.nodes {
            let left = reader.storage.get(&realm, &old).expect("read");
            assert_eq!(left, None, "from node {} on {}", node.id, reader.id);
        }
    }
    for node in &cluster.nodes {
        let times = times_recorded(node, &realm).await;
        let expected = [("u-1".to_string(), 3), ("u-2".to_string(), 3)];
        assert_eq!(times, BTreeMap::from(expected));
    }
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_audit_log_does_not_keep_its_cluster_alive() {
    let cluster = ThreeNodes::start().await;
    let audits: Vec<_> = cluster.nodes.iter().map(audit_that_serves_peers).collect();
    let engines: Vec<_> = cluster
        .nodes
        .iter()
        .map(|node| Arc::downgrade(&node.cluster))
        .collect();
    for (node, audit) in cluster.nodes.iter().zip(&audits) {
        let (audit, storage) = (Arc::clone(audit), Arc::clone(&node.storage));
        let cluster = Arc::clone(&node.cluster);
        blocking(move || {
            let audit = audit as Arc<dyn AuditEngine>;
            let clock = Arc::new(SystemClock);
            let identity = EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                clock.clone(),
                IdentityConfig::default(),
                Arc::clone(&audit),
            )
            .expect("identity");
            let rbac = Arc::new(EmbeddedRbacEngine::new(storage, clock.clone()));
            let identity = Arc::new(identity) as Arc<dyn IdentityEngine>;
            drop(AppState::new(identity, rbac, audit, clock).with_cluster(cluster));
        })
        .await;
    }
    for node in &cluster.nodes {
        node.cluster.shutdown().await;
    }
    cluster.shutdown();
    drop(audits);
    poll::eventually(Duration::from_secs(10), async || {
        match engines.iter().filter(|e| e.strong_count() > 0).count() {
            0 => Ok(()),
            held => Err(format!("{held} of 3 cluster engines are still held")),
        }
    })
    .await;
}

async fn prune_in_200_days(node: &Node, audit: &Arc<EmbeddedAuditEngine>) {
    let (audit, storage) = (Arc::clone(audit), Arc::clone(&node.storage));
    blocking(move || {
        let identity = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::new(SystemClock),
            IdentityConfig::default(),
            Arc::clone(&audit) as Arc<dyn AuditEngine>,
        )
        .expect("identity");
        let then = SystemClock.now().add_micros(200 * 86_400 * 1_000_000);
        prune_all_realms(audit.as_ref(), &identity, storage.as_ref(), then);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn only_the_leader_prunes_the_audit_log_of_the_system_realm() {
    let cluster = ThreeNodes::start().await;
    let audit_with = |node: &Node, days: Option<u32>| {
        let audit = EmbeddedAuditEngine::new(Arc::clone(&node.storage), Arc::new(SystemClock));
        let audit = Arc::new(audit.with_system_retention_days(days));
        node.cluster
            .set_audit_chain_writer(&(Arc::clone(&audit) as Arc<dyn AuditChainWriter>));
        audit
    };
    let (leader, follower) = (cluster.leader(), cluster.followers()[0]);
    let keeps_for_ever = audit_with(leader, Some(0));
    let has_no_setting = audit_with(follower, None);
    let audit = Arc::clone(&keeps_for_ever);
    blocking(move || {
        for i in 0..5 {
            let event = event(&RealmId::system(), &i.to_string());
            audit.append(&event).expect("append");
        }
    })
    .await;
    cluster.converge().await;
    let left = || {
        let audit = Arc::clone(&keeps_for_ever);
        blocking(move || audit.count_events(&RealmId::system()).expect("count"))
    };

    let before = left().await;
    prune_in_200_days(leader, &keeps_for_ever).await;
    let after_leader = left().await;
    prune_in_200_days(follower, &has_no_setting).await;
    cluster.converge().await;
    let after_follower = left().await;
    prune_in_200_days(leader, &audit_with(leader, None)).await;
    let after_change = left().await;
    cluster.shutdown();

    assert!(before >= 5, "{before}");
    assert!(after_leader >= before, "the leader keeps them for ever");
    assert_eq!(after_follower, after_leader, "a follower deletes nothing");
    assert_eq!(after_change, 0);
}
