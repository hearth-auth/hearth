use hearth_test_support::cluster_fixture;
use hearth_test_support::poll;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{blocking, realm, Node, ThreeNodes};
use hearth::audit::{AuditAction, AuditEngine, AuditError, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::cluster::AuditChainWriter;
use hearth::core::{RealmId, SystemClock};
use hearth::storage::{RetryClass, StorageError};

async fn set_free_space(node: &Node, bytes: u64, full: bool) {
    node.free_space.store(bytes, Ordering::SeqCst);
    poll::eventually(Duration::from_secs(20), async || {
        if node.storage.is_disk_full() == full {
            Ok(())
        } else {
            Err(format!("node {} says disk_full = {}", node.id, !full))
        }
    })
    .await;
}

async fn put(node: &Node, realm: &RealmId, key: &str) -> Result<(), StorageError> {
    let (storage, realm, key) = (Arc::clone(&node.storage), realm.clone(), key.to_string());
    blocking(move || storage.put(&realm, key.as_bytes(), b"v")).await
}

async fn put_while_ending_access(
    node: &Node,
    realm: &RealmId,
    key: &str,
) -> Result<(), StorageError> {
    let (storage, realm, key) = (Arc::clone(&node.storage), realm.clone(), key.to_string());
    blocking(move || {
        let _ending = hearth::storage::ending_access();
        storage.put(&realm, key.as_bytes(), b"v")
    })
    .await
}

async fn count(node: &Node, realm: &RealmId, ends_access: bool) -> Result<u64, StorageError> {
    let (storage, realm) = (Arc::clone(&node.storage), realm.clone());
    blocking(move || {
        let _ending = ends_access.then(hearth::storage::ending_access);
        storage.increment_u64(&realm, b"counter")
    })
    .await
}

async fn delete(node: &Node, realm: &RealmId, key: &str) -> Result<(), StorageError> {
    let (storage, realm, key) = (Arc::clone(&node.storage), realm.clone(), key.to_string());
    blocking(move || storage.delete(&realm, key.as_bytes())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_with_an_almost_full_disk_takes_only_what_ends_access() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let (leader, follower) = (cluster.leader(), cluster.followers()[0]);
    for key in ["a", "b"] {
        put(leader, &realm, key).await.expect("a write with space");
    }

    set_free_space(leader, 0, true).await;

    for node in [leader, follower] {
        let refused = put(node, &realm, "new").await.expect_err("a new row");
        assert_eq!(
            StorageError::retry_class_of(&refused),
            Some(RetryClass::DiskFull),
            "node {}: {refused}",
            node.id
        );
        put_while_ending_access(node, &realm, &format!("ended:{}", node.id))
            .await
            .unwrap_or_else(|e| panic!("node {} refused to end access: {e}", node.id));
        let refused = count(node, &realm, false).await.expect_err("a counter");
        assert_eq!(
            StorageError::retry_class_of(&refused),
            Some(RetryClass::DiskFull),
            "node {}: {refused}",
            node.id
        );
        count(node, &realm, true)
            .await
            .unwrap_or_else(|e| panic!("node {} refused to count: {e}", node.id));
    }
    delete(leader, &realm, "a").await.expect("a delete");
    delete(follower, &realm, "b").await.expect("a delete");

    set_free_space(leader, u64::MAX, false).await;

    for node in [leader, follower] {
        put(node, &realm, "new")
            .await
            .expect("a write once there is space again");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_follower_with_an_almost_full_disk_does_not_stop_the_cluster() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let (leader, follower) = (cluster.leader(), cluster.followers()[0]);

    set_free_space(follower, 0, true).await;

    put(leader, &realm, "a").await.expect("on the leader");
    put(follower, &realm, "b").await.expect("forwarded");
}

fn audit_on(node: &Node) -> Arc<EmbeddedAuditEngine> {
    let storage = Arc::clone(&node.storage);
    let audit = Arc::new(EmbeddedAuditEngine::new(storage, Arc::new(SystemClock)));
    node.cluster
        .set_audit_chain_writer(&(Arc::clone(&audit) as Arc<dyn AuditChainWriter>));
    audit
}

fn event(realm: &RealmId, action: AuditAction) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "system".to_string(),
        action,
        resource_type: "session".to_string(),
        resource_id: "s-1".to_string(),
        metadata: None,
    }
}

fn is_refused_for_space(refused: &AuditError) -> bool {
    matches!(refused, AuditError::Storage(e)
        if StorageError::retry_class_of(&**e) == Some(RetryClass::DiskFull))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_with_an_almost_full_disk_records_removals_from_every_node() {
    const EACH: usize = 12;
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let audits: Vec<_> = cluster.nodes.iter().map(audit_on).collect();
    for audit in &audits {
        let (audit, first) = (
            Arc::clone(audit),
            event(&realm, AuditAction::SessionCreated),
        );
        blocking(move || audit.append(&first))
            .await
            .expect("an event with space");
    }

    set_free_space(cluster.leader(), 0, true).await;

    let mut calls = tokio::task::JoinSet::new();
    for audit in &audits {
        for n in 0..2 * EACH {
            let removes = n % 2 == 0;
            let action = if removes {
                AuditAction::SessionRevoked
            } else {
                AuditAction::SessionCreated
            };
            let (audit, event) = (Arc::clone(audit), event(&realm, action));
            calls.spawn_blocking(move || (removes, audit.append(&event).map(|_| ())));
        }
    }
    for (removes, answer) in calls.join_all().await {
        match answer {
            Ok(()) => assert!(removes, "an event that ends no access was stored"),
            Err(e) => assert!(!removes && is_refused_for_space(&e), "{removes}: {e}"),
        }
    }
    let audit = Arc::clone(&audits[0]);
    let of_realm = realm.clone();
    cluster.converge().await;
    let (events, intact) = blocking(move || {
        (
            audit.count_events(&realm).expect("count"),
            audit.verify_integrity(&realm, None, None).expect("verify"),
        )
    })
    .await;
    assert_eq!(events, 3 + 3 * EACH as u64);
    assert!(intact);

    let follower = cluster.nodes.iter().position(|n| n.id != cluster.leader_id);
    let audit = Arc::clone(&audits[follower.expect("a follower")]);
    let (pruner, realm) = (Arc::clone(&audit), of_realm.clone());
    let refused = blocking(move || pruner.prune_oldest(&realm, 5)).await;
    let refused = refused.expect_err("a prune leaves three quarters of the reserve");
    assert!(is_refused_for_space(&refused), "{refused}");

    let leader = cluster.leader();
    leader.free_space.store(51 << 20, Ordering::SeqCst);
    poll::eventually(Duration::from_secs(20), async || {
        let quarter_used = leader.storage.is_a_quarter_of_the_disk_reserve_used();
        let expected = leader.storage.is_disk_full() && !quarter_used;
        expected.then_some(()).ok_or("three quarters are free")
    })
    .await;
    let (deleted, intact) = blocking(move || {
        let deleted = audit.prune_oldest(&of_realm, 5).expect("prune");
        let intact = audit.verify_integrity(&of_realm, None, None);
        (deleted, intact.expect("verify"))
    })
    .await;
    assert_eq!(deleted, 5);
    assert!(intact);
    cluster.shutdown();
}
