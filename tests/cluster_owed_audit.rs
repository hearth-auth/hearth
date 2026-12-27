use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hearth::audit::{
    AuditAction, AuditEngine, AuditEvent, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine,
    OwedPayment, Recorded,
};
use hearth::cluster::{AuditChainWriter, ClusterEngine};
use hearth::core::{RealmId, SystemClock};
use hearth::storage::ScanEntry;
use hearth_test_support::cluster_fixture::{
    blocking, realm, wait_converged, wait_for_leader, wait_ready, Node, ThreeNodes,
};
use hearth_test_support::poll;

const OWED_ROWS: &[u8] = b"rl:audit_owed:";
const ONE_PAID: OwedPayment = OwedPayment { paid: 1, left: 0 };

fn audit_on(node: &Node) -> Arc<EmbeddedAuditEngine> {
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&node.storage),
        Arc::new(SystemClock),
    ));
    node.cluster
        .set_audit_chain_writer(&(Arc::clone(&audit) as Arc<dyn AuditChainWriter>));
    audit
}

fn event(realm: &RealmId, resource: &str) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "system".to_string(),
        action: AuditAction::UserDeleted,
        resource_type: "user".to_string(),
        resource_id: resource.to_string(),
        metadata: None,
    }
}

async fn owe(audit: &Arc<EmbeddedAuditEngine>, realm: &RealmId, resource: &str) {
    let (audit, event) = (Arc::clone(audit), event(realm, resource));
    let recorded = blocking(move || audit.append_after_change(&event)).await;
    assert!(matches!(recorded, Ok(Recorded::Owed(_))), "{recorded:?}");
}

async fn pay(audit: &Arc<EmbeddedAuditEngine>) -> (OwedPayment, Vec<AuditEvent>) {
    let audit = Arc::clone(audit);
    blocking(move || {
        let mut paid = Vec::new();
        let payment = audit.pay_owed(&|| false, &mut |event| paid.push(event.clone()));
        (payment.expect("the node serves reads"), paid)
    })
    .await
}

async fn pay_until_written(audit: &Arc<EmbeddedAuditEngine>) -> Vec<AuditEvent> {
    poll::eventually(Duration::from_secs(40), async || match pay(audit).await {
        (ONE_PAID, paid) => Ok(paid),
        (payment, _) => Err(format!("{payment:?}")),
    })
    .await
}

async fn pay_all(audit: &Arc<EmbeddedAuditEngine>) {
    poll::eventually(Duration::from_secs(40), async || {
        match pay(audit).await.0.left {
            0 => Ok(()),
            left => Err(format!("{left} events are owed")),
        }
    })
    .await;
}

async fn events(node: &Node, realm: &RealmId) -> Vec<AuditEvent> {
    let (audit, realm) = (audit_on(node), realm.clone());
    blocking(move || {
        assert!(audit.verify_integrity(&realm, None, None).expect("verify"));
        audit
            .query(&AuditQuery::for_realm(realm))
            .expect("the events of the realm")
    })
    .await
}

fn owed_rows(node: &Node) -> Vec<ScanEntry> {
    let end = [OWED_ROWS, &[0xFF]].concat();
    node.storage
        .scan(&RealmId::system(), OWED_ROWS, &end)
        .expect("owed rows")
}

async fn assert_written_once_on(nodes: &[&Node], realm: &RealmId, resource: &str) {
    for node in nodes {
        let events = events(node, realm).await;
        let written: Vec<_> = events.iter().map(|e| e.resource_id.as_str()).collect();
        assert_eq!(written, [resource], "node {}", node.id);
        assert_eq!(owed_rows(node).len(), 0, "node {}", node.id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_that_lost_its_leader_is_written_once_under_the_next_one() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let dead = cluster.leader_id;
    let survivors = cluster.followers();
    let audits: Vec<_> = cluster.nodes.iter().map(audit_on).collect();
    let (owing, other) = (survivors[0], survivors[1]);
    let at = |id| cluster.nodes.iter().position(|n| n.id == id).expect("node");
    cluster.partition(&[owing.id], &[dead, other.id]);
    owe(&audits[at(owing.id)], &realm, "u-1").await;
    assert_eq!(owed_rows(owing).len(), 1);
    assert_eq!(owed_rows(other).len(), 0, "the row stays on its node");

    cluster.leader().server.abort();
    cluster.leader().cluster.shutdown().await;
    cluster.heal();
    for node in &survivors {
        node.faults.isolate(dead);
    }
    let engines: Vec<Arc<ClusterEngine>> = survivors
        .iter()
        .map(|node| Arc::clone(&node.cluster))
        .collect();
    let leader = wait_for_leader(&engines, &[dead], Duration::from_secs(30)).await;
    assert_ne!(leader, dead);
    wait_ready(&engines, Duration::from_secs(20)).await;
    pay_until_written(&audits[at(owing.id)]).await;
    assert_eq!(
        pay(&audits[at(owing.id)]).await.0,
        OwedPayment::default(),
        "nothing is owed any more"
    );
    wait_converged(&engines, Duration::from_secs(20)).await;
    assert_written_once_on(&survivors, &realm, "u-1").await;
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_that_was_written_although_its_answer_was_lost_stays_single() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let _on_leader = audit_on(cluster.leader());
    let follower = cluster.followers()[0];
    let audit = audit_on(follower);
    assert_eq!(
        follower.storage.write_window(),
        Duration::from_secs(18),
        "write timeout, grace of a forwarded call, two elections"
    );
    follower.faults.lose_forward_replies(cluster.leader_id);
    owe(&audit, &realm, "u-1").await;
    let (payment, _) = pay(&audit).await;
    assert_eq!(payment, OwedPayment { paid: 0, left: 1 }, "no answer yet");

    follower.faults.heal_all();
    let paid = pay_until_written(&audit).await;
    cluster.converge().await;
    let nodes: Vec<_> = cluster.nodes.iter().collect();
    assert_written_once_on(&nodes, &realm, "u-1").await;
    let written = events(follower, &realm).await;
    assert_eq!(paid, written, "the answer is the event that is stored");
    assert!(
        written[0].metadata.is_none(),
        "the first attempt wrote the event"
    );
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_that_never_reached_the_leader_is_written_once() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let _on_leader = audit_on(cluster.leader());
    let follower = cluster.followers()[0];
    let audit = audit_on(follower);
    follower.faults.hold_forwards(cluster.leader_id);
    owe(&audit, &realm, "u-1").await;
    assert_eq!(events(cluster.leader(), &realm).await.len(), 0);

    let delivered = follower
        .faults
        .deliver_held_forwards(cluster.leader_id)
        .await;
    assert_eq!(delivered, 1);
    pay_until_written(&audit).await;
    cluster.converge().await;
    let nodes: Vec<_> = cluster.nodes.iter().collect();
    assert_written_once_on(&nodes, &realm, "u-1").await;
    let written = events(follower, &realm).await;
    let metadata = written[0].metadata.as_ref().expect("metadata");
    let changed_at = metadata["changed_at_micros"].as_i64().expect("a number");
    assert!(changed_at <= written[0].timestamp.as_micros());
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_writes_its_own_owed_event_after_it_lost_the_others() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let others: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();
    let audits: Vec<_> = cluster.nodes.iter().map(audit_on).collect();
    let at = cluster.nodes.iter().position(|n| n.id == cluster.leader_id);
    let audit = &audits[at.expect("leader")];
    cluster.partition(&[cluster.leader_id], &others);
    owe(audit, &realm, "u-1").await;

    cluster.heal();
    wait_for_leader(&cluster.engines(), &[], Duration::from_secs(30)).await;
    wait_ready(&cluster.engines(), Duration::from_secs(20)).await;
    pay_until_written(audit).await;
    cluster.converge().await;
    let nodes: Vec<_> = cluster.nodes.iter().collect();
    assert_written_once_on(&nodes, &realm, "u-1").await;
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_node_keeps_the_events_it_owes_over_a_restart_and_a_snapshot() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let id = cluster.followers()[0].id;
    let others: Vec<u64> = [1, 2, 3].into_iter().filter(|n| *n != id).collect();
    let _on_others: Vec<_> = others.iter().map(|n| audit_on(cluster.node(*n))).collect();
    cluster.partition(&[id], &others);
    owe(&audit_on(cluster.node(id)), &realm, "u-1").await;

    let leader = Arc::clone(&cluster.leader().storage);
    let noise = realm.clone();
    blocking(move || leader.put(&noise, b"noise", b"1"))
        .await
        .expect("a write that the cut off node misses");
    for other in &others {
        let compacted = cluster.node(*other).cluster.compact_log().await;
        compacted.expect("snapshot and purge");
    }
    cluster.restart(id).await;
    for other in &others {
        cluster.node(*other).faults.heal(id);
    }
    cluster.converge().await;
    wait_ready(&cluster.engines(), Duration::from_secs(20)).await;
    let node = cluster.node(id);
    let installed = node.cluster.raft_metrics().and_then(|m| m.snapshot);
    assert!(installed.is_some(), "the node caught up without a snapshot");
    assert_eq!(owed_rows(node).len(), 1, "the row outlives both");

    pay_until_written(&audit_on(node)).await;
    cluster.converge().await;
    let nodes: Vec<_> = cluster.nodes.iter().collect();
    assert_written_once_on(&nodes, &realm, "u-1").await;
    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_change_answered_around_the_death_of_a_leader_has_one_event() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let dead = cluster.leader_id;
    let _on_leader = audit_on(cluster.leader());
    let survivors: Vec<_> = cluster
        .followers()
        .into_iter()
        .map(|node| (node, audit_on(node)))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicUsize::new(0));
    let mut writers = Vec::new();
    for (node, audit) in &survivors {
        for writer in 0..8 {
            let (audit, realm, id) = (Arc::clone(audit), realm.clone(), node.id);
            let (stop, answered) = (Arc::clone(&stop), Arc::clone(&answered));
            writers.push(tokio::task::spawn_blocking(move || {
                let mut changes = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    let resource = format!("{id}-{writer}-{}", changes.len());
                    let recorded = audit.append_after_change(&event(&realm, &resource));
                    let owed = match recorded {
                        Ok(Recorded::Written(_)) => false,
                        Ok(Recorded::Owed(_)) => true,
                        Err(e) => panic!("{resource}: {e}"),
                    };
                    changes.push((resource, owed));
                    answered.fetch_add(1, Ordering::SeqCst);
                }
                changes
            }));
        }
    }
    let answer_more = async |changes: usize| {
        let target = answered.load(Ordering::SeqCst) + changes;
        poll::eventually(Duration::from_secs(40), async || {
            match answered.load(Ordering::SeqCst) {
                now if now >= target => Ok(()),
                now => Err(format!("{now} of {target} changes answered")),
            }
        })
        .await;
    };
    answer_more(50).await;

    cluster.leader().server.abort();
    cluster.leader().cluster.shutdown().await;
    for (node, _) in &survivors {
        node.faults.isolate(dead);
    }
    let engines: Vec<Arc<ClusterEngine>> = survivors
        .iter()
        .map(|(node, _)| Arc::clone(&node.cluster))
        .collect();
    wait_for_leader(&engines, &[dead], Duration::from_secs(30)).await;
    wait_ready(&engines, Duration::from_secs(20)).await;
    for (_, audit) in &survivors {
        pay_all(audit).await;
    }
    answer_more(200).await;
    stop.store(true, Ordering::SeqCst);
    let mut changes = Vec::new();
    for writer in writers {
        changes.extend(writer.await.expect("a writer"));
    }
    for (_, audit) in &survivors {
        pay_all(audit).await;
    }
    wait_converged(&engines, Duration::from_secs(20)).await;

    let owed = changes.iter().filter(|(_, owed)| *owed).count();
    assert!(owed > 0, "the death of the leader cost no event its answer");
    let mut expected: Vec<_> = changes.iter().map(|(resource, _)| resource).collect();
    expected.sort();
    for (node, _) in &survivors {
        let events = events(node, &realm).await;
        let mut written: Vec<_> = events.iter().map(|e| &e.resource_id).collect();
        written.sort();
        assert!(written == expected, "node {}: not one event each", node.id);
    }
    cluster.shutdown();
}
