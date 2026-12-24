use hearth_test_support::cluster_fixture;
use hearth_test_support::poll;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{blocking, realm, Node, ThreeNodes};
use hearth::core::RealmId;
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
