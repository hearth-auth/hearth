use hearth_test_support::cluster_fixture;

use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{blocking, realm, wait_converged, wait_ready, ThreeNodes};
use hearth::cluster::ClusterEngine;
use hearth::core::RealmId;

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

const FAILED_LOGINS: &[u8] = b"rl:user:u1";

fn big_key(i: usize) -> Vec<u8> {
    format!("big:{i:05}").into_bytes()
}

async fn write_noise(leader: &Arc<ClusterEngine>, realm: &RealmId, count: usize, size: usize) {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..count {
        if tasks.len() >= 4 {
            tasks.join_next().await.unwrap().unwrap();
        }
        let (leader, realm) = (Arc::clone(leader), realm.clone());
        tasks.spawn(async move {
            leader
                .put(&realm, &big_key(i), &noise(i as u64, size))
                .await
                .unwrap_or_else(|e| panic!("the leader refused write {i}: {e}"));
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
}

fn isolate(cluster: &ThreeNodes, lagging: u64) {
    for node in cluster.nodes.iter().filter(|n| n.id != lagging) {
        node.faults.isolate(lagging);
    }
}

fn heal(cluster: &ThreeNodes) {
    for node in &cluster.nodes {
        node.faults.heal_all();
    }
}

async fn assert_holds_noise(
    cluster: &ThreeNodes,
    id: u64,
    realm: &RealmId,
    keys: &[usize],
    size: usize,
) {
    for &i in keys {
        let s = Arc::clone(&cluster.node(id).storage);
        let r = realm.clone();
        let got = blocking(move || s.get(&r, &big_key(i)).unwrap()).await;
        assert!(
            got.as_deref() == Some(noise(i as u64, size).as_slice()),
            "node {id} does not hold write {i} ({} bytes)",
            got.map_or(0, |v| v.len())
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_single_multi_mib_write_replicates_to_every_node() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);

    let value = noise(0, 2 * 1024 * 1024);
    leader
        .put(&realm, &big_key(0), &value)
        .await
        .unwrap_or_else(|e| panic!("a 2 MiB write did not commit: {e}"));
    wait_converged(&cluster.engines(), Duration::from_secs(30)).await;
    for node in &cluster.nodes {
        assert_holds_noise(&cluster, node.id, &realm, &[0], value.len()).await;
    }

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_write_too_large_for_one_heartbeat_crosses_slow_links_and_the_leader_stays() {
    const BYTES_PER_MS: u64 = 2_500;
    const DEFAULT_READ_LAG_THRESHOLD_MS: u64 = 1_250;
    let cluster = ThreeNodes::start_with_read_lag_threshold(DEFAULT_READ_LAG_THRESHOLD_MS).await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    let led = |engine: &ClusterEngine| {
        let metrics = engine.raft_metrics().expect("metrics");
        (metrics.current_leader, metrics.current_term)
    };
    let before = led(&leader);
    for node in &cluster.nodes {
        for peer in cluster.nodes.iter().filter(|p| p.id != node.id) {
            node.faults.slow_link(peer.id, BYTES_PER_MS);
        }
    }

    let value = noise(0, 3 * 1024 * 1024 / 2);
    leader
        .put(&realm, &big_key(0), &value)
        .await
        .unwrap_or_else(|e| panic!("the write did not commit over slow links: {e}"));
    wait_converged(&cluster.engines(), Duration::from_secs(30)).await;
    for node in &cluster.nodes {
        assert_holds_noise(&cluster, node.id, &realm, &[0], value.len()).await;
        assert_eq!(led(&node.cluster), before, "node {}", node.id);
    }

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_lagging_follower_catches_up_through_a_multi_mib_append_batch() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let lagging = cluster.followers()[0].id;
    let leader = Arc::clone(&cluster.leader().cluster);

    isolate(&cluster, lagging);
    write_noise(&leader, &realm, 96, 32 * 1024).await;
    heal(&cluster);

    wait_converged(&cluster.engines(), Duration::from_secs(60)).await;
    wait_ready(&cluster.engines(), Duration::from_secs(30)).await;
    assert_holds_noise(&cluster, lagging, &realm, &[0, 1, 48, 95], 32 * 1024).await;

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_follower_behind_a_purged_log_installs_a_multi_mib_snapshot() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let lagging = cluster.followers()[0].id;
    let leader = Arc::clone(&cluster.leader().cluster);
    let lagging_last = cluster
        .node(lagging)
        .cluster
        .raft_metrics()
        .and_then(|m| m.last_log_index)
        .unwrap_or(0);

    let counted_by = |id| format!("failed logins on node {id}").into_bytes();
    for node in &cluster.nodes {
        let (storage, realm, count) = (
            Arc::clone(&node.storage),
            realm.clone(),
            counted_by(node.id),
        );
        blocking(move || {
            storage
                .put_node_local(&realm, FAILED_LOGINS, &count)
                .unwrap();
        })
        .await;
    }

    isolate(&cluster, lagging);
    write_noise(&leader, &realm, 64, 96 * 1024).await;
    wait_converged(
        &cluster
            .nodes
            .iter()
            .filter(|n| n.id != lagging)
            .map(|n| Arc::clone(&n.cluster))
            .collect::<Vec<_>>(),
        Duration::from_secs(30),
    )
    .await;
    for node in cluster.nodes.iter().filter(|n| n.id != lagging) {
        let upto = node
            .cluster
            .compact_log()
            .await
            .expect("snapshot and purge");
        assert!(
            upto > lagging_last + 1,
            "precondition: node {}'s purge ({upto}) must pass node {lagging}'s log ({lagging_last})",
            node.id
        );
    }
    heal(&cluster);

    wait_converged(&cluster.engines(), Duration::from_secs(90)).await;
    wait_ready(&cluster.engines(), Duration::from_secs(30)).await;
    let snap = cluster
        .node(lagging)
        .cluster
        .raft_metrics()
        .and_then(|m| m.snapshot);
    assert!(
        snap.is_some(),
        "precondition: node {lagging} caught up without installing a snapshot"
    );
    assert_holds_noise(&cluster, lagging, &realm, &[0, 31, 63], 96 * 1024).await;
    let (storage, of_realm) = (Arc::clone(&cluster.node(lagging).storage), realm.clone());
    let kept = blocking(move || storage.get(&of_realm, FAILED_LOGINS).unwrap()).await;
    assert_eq!(kept, Some(counted_by(lagging)));

    cluster.shutdown();
}
