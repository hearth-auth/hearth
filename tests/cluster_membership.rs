//! Online membership changes on a real cluster (`cluster-membership-changes`
//! tasks 2.4 to 2.6): add a learner, promote it, remove a voter or a learner,
//! and replace a dead voter, through `ClusterEngine` on the leader.
//!
//! Three real nodes on loopback, plus spare nodes started pristine to be
//! added (`tests/cluster_fixture/`); nextest runs this binary in the
//! `three-node-cluster` group.

#![allow(clippy::unwrap_used)]

mod cluster_fixture;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{blocking, realm, wait_converged, wait_ready, ThreeNodes};
use hearth::cluster::membership_plan::Refusal;
use hearth::cluster::{ClusterEngine, ClusterError, MembershipChange};
use hearth::core::RealmId;

/// How long a test waits for replication or an election.
const WAIT: Duration = Duration::from_secs(30);

fn key(i: usize) -> Vec<u8> {
    format!("member-test:{i:04}").into_bytes()
}

fn value(i: usize) -> Vec<u8> {
    format!("value {i}").into_bytes()
}

/// Writes keys `range` through `engine`; each write is acknowledged when
/// `put` returns.
async fn write(engine: &ClusterEngine, realm: &RealmId, range: std::ops::Range<usize>) {
    for i in range {
        engine
            .put(realm, &key(i), &value(i))
            .await
            .unwrap_or_else(|e| panic!("write {i} was not acknowledged: {e}"));
    }
}

/// Asserts node `id` serves every write in `range` through its own storage.
async fn assert_reads(
    cluster: &ThreeNodes,
    id: u64,
    realm: &RealmId,
    range: std::ops::Range<usize>,
) {
    wait_ready(&[Arc::clone(&cluster.node(id).cluster)], WAIT).await;
    for i in range {
        let storage = Arc::clone(&cluster.node(id).storage);
        let r = realm.clone();
        let got = blocking(move || storage.get(&r, &key(i))).await;
        assert_eq!(
            got.unwrap_or_else(|e| panic!("node {id} refused the read of write {i}: {e}")),
            Some(value(i)),
            "node {id} does not hold acknowledged write {i}"
        );
    }
}

/// The voters and the learners of the membership `engine` holds.
fn roles(engine: &ClusterEngine) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let m = engine.raft_metrics().unwrap();
    let membership = m.membership_config.membership();
    (
        membership.voter_ids().collect(),
        membership.learner_ids().collect(),
    )
}

fn ids(list: &[u64]) -> BTreeSet<u64> {
    list.iter().copied().collect()
}

/// Waits until `engine` has applied every entry the leader has logged.
async fn wait_caught_up(leader: &ClusterEngine, engine: &ClusterEngine) {
    let target = leader.raft_metrics().unwrap().last_log_index.unwrap();
    wait_converged_to(engine, target).await;
}

async fn wait_converged_to(engine: &ClusterEngine, target: u64) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while cluster_fixture::applied(engine) < target {
        assert!(
            tokio::time::Instant::now() < deadline,
            "node did not apply index {target} within {WAIT:?}"
        );
        // AUDIT: justified-sleep: poll interval for the node's applied index; openraft has no apply notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Promotes `id`, retrying while the leader does not yet see it caught up
/// on two metrics reports in a row (design decision 6).
async fn promote_when_ready(leader: &ClusterEngine, id: u64) -> MembershipChange {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match leader.promote(id).await {
            Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(reason))) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "learner {id} was not ready within {WAIT:?}: {reason:?}"
                );
                // AUDIT: justified-sleep: retry interval while the learner catches up; readiness is read from metrics reports
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            other => return other.unwrap_or_else(|e| panic!("promote {id} failed: {e}")),
        }
    }
}

/// Adds spare node `id` as a learner and promotes it once it is caught up:
/// the cluster then has 4 voters.
async fn grow_to_four_voters(cluster: &mut ThreeNodes, id: u64) {
    let addr = cluster.start_spare(id).await.addr.clone();
    let leader = Arc::clone(&cluster.leader().cluster);
    leader.add_learner(id, addr).await.unwrap();
    promote_when_ready(&leader, id).await;
}

/// 2.4: node 4 joins a 3-voter cluster as a learner, catches up by log,
/// becomes a voter, and serves every acknowledged write. A repeated add or
/// promote changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_catches_up_by_log_is_promoted_and_serves_every_acknowledged_write() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..20).await;

    let addr = cluster.start_spare(4).await.addr.clone();
    let added = leader.add_learner(4, addr.clone()).await.unwrap();
    assert!(
        matches!(added, MembershipChange::Committed { .. }),
        "the add proposed a membership entry: {added:?}"
    );
    assert_eq!(roles(&leader), (ids(&[1, 2, 3]), ids(&[4])));
    assert_eq!(
        leader.add_learner(4, addr.clone()).await.unwrap(),
        MembershipChange::Unchanged,
        "a repeated add is a retry of one that committed"
    );
    write(&leader, &realm, 20..40).await;
    let learner = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &learner).await;
    assert!(
        learner.raft_metrics().unwrap().snapshot.is_none(),
        "the learner caught up by log, without a snapshot"
    );

    let promoted = promote_when_ready(&leader, 4).await;
    assert!(
        matches!(promoted, MembershipChange::Committed { .. }),
        "the promote proposed a membership change: {promoted:?}"
    );
    assert_eq!(roles(&leader), (ids(&[1, 2, 3, 4]), ids(&[])));
    assert_eq!(
        leader.promote(4).await.unwrap(),
        MembershipChange::Unchanged,
        "promoting a voter changes nothing"
    );
    assert_eq!(
        leader.add_learner(4, addr).await.unwrap(),
        MembershipChange::Unchanged,
        "an add retried after the promote changes nothing"
    );
    write(&leader, &realm, 40..60).await;

    wait_converged(&cluster.engines(), WAIT).await;
    assert_eq!(roles(&learner), (ids(&[1, 2, 3, 4]), ids(&[])));
    assert_reads(&cluster, 4, &realm, 0..60).await;
    cluster.shutdown();
}

/// 2.5: a learner added after the leader compacted its log catches up by
/// snapshot, and serves every acknowledged write once promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_added_after_compaction_catches_up_by_snapshot() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..30).await;
    wait_converged(&cluster.engines(), WAIT).await;
    let compacted = leader.compact_log().await.unwrap();

    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    let learner = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &learner).await;
    let installed = learner.raft_metrics().unwrap().snapshot;
    assert!(
        installed.is_some_and(|s| s.index >= compacted),
        "the learner installed the leader's snapshot (through {compacted}): {installed:?}"
    );

    write(&leader, &realm, 30..40).await;
    promote_when_ready(&leader, 4).await;
    wait_converged(&cluster.engines(), WAIT).await;
    assert_reads(&cluster, 4, &realm, 0..40).await;
    cluster.shutdown();
}

/// 2.6: removing a voter from a 4-voter cluster leaves the other three as
/// voters and retires the removed ID; the cluster keeps writing.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_removed_voter_leaves_the_voters_and_its_id_is_retired() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    grow_to_four_voters(&mut cluster, 4).await;
    let leader = Arc::clone(&cluster.leader().cluster);
    let removed = cluster.followers()[0].id;
    let mut remaining = ids(&[1, 2, 3, 4]);
    remaining.remove(&removed);

    let change = leader.remove(removed).await.unwrap();
    assert!(
        matches!(change, MembershipChange::Committed { .. }),
        "the remove proposed a membership change: {change:?}"
    );
    assert_eq!(roles(&leader), (remaining.clone(), ids(&[])));
    assert_eq!(
        leader.remove(removed).await.unwrap(),
        MembershipChange::Unchanged,
        "removing a retired ID changes nothing"
    );
    let addr = cluster.node(removed).addr.clone();
    assert!(
        matches!(
            leader.add_learner(removed, addr).await,
            Err(ClusterError::MembershipRefused(Refusal::NodeIdUsed))
        ),
        "a removed ID is retired and cannot be added again"
    );

    write(&leader, &realm, 0..10).await;
    let rest: Vec<_> = remaining
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    wait_converged(&rest, WAIT).await;
    for id in &remaining {
        assert_reads(&cluster, *id, &realm, 0..10).await;
    }
    cluster.shutdown();
}

/// 2.6: removing a learner takes it out of the membership and retires its
/// ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_removed_learner_leaves_the_membership_and_its_id_is_retired() {
    let mut cluster = ThreeNodes::start().await;
    let leader = Arc::clone(&cluster.leader().cluster);
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr.clone()).await.unwrap();
    assert_eq!(roles(&leader), (ids(&[1, 2, 3]), ids(&[4])));

    let change = leader.remove(4).await.unwrap();
    assert!(
        matches!(change, MembershipChange::Committed { .. }),
        "the remove proposed a membership change: {change:?}"
    );
    assert_eq!(roles(&leader), (ids(&[1, 2, 3]), ids(&[])));
    assert_eq!(
        leader.remove(4).await.unwrap(),
        MembershipChange::Unchanged,
        "removing a retired ID changes nothing"
    );
    assert!(
        matches!(
            leader.add_learner(4, addr).await,
            Err(ClusterError::MembershipRefused(Refusal::NodeIdUsed))
        ),
        "a removed ID is retired and cannot be added again"
    );
    cluster.shutdown();
}

/// 2.6: a dead voter is replaced by a caught-up learner in one joint change:
/// the voters go from `{1,2,3}` to the two live ones and the learner, and the
/// dead ID is retired. The cluster keeps writing, and the new voter serves
/// every acknowledged write.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_dead_voter_is_replaced_by_a_learner_in_one_joint_change() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..10).await;
    wait_converged(&cluster.engines(), WAIT).await;
    let dead = cluster.followers()[0].id;
    cluster.node(dead).cluster.shutdown().await;
    cluster.node(dead).server.abort();

    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    write(&leader, &realm, 10..20).await;
    let new = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &new).await;

    let deadline = tokio::time::Instant::now() + WAIT;
    let change = loop {
        match leader.replace(dead, 4).await {
            Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(reason))) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "learner 4 was not ready within {WAIT:?}: {reason:?}"
                );
                // AUDIT: justified-sleep: retry interval while the learner catches up; readiness is read from metrics reports
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            other => break other.unwrap_or_else(|e| panic!("replace {dead} by 4 failed: {e}")),
        }
    };
    assert!(
        matches!(change, MembershipChange::Committed { .. }),
        "the replace proposed a membership change: {change:?}"
    );
    let mut voters = ids(&[1, 2, 3, 4]);
    voters.remove(&dead);
    assert_eq!(roles(&leader), (voters.clone(), ids(&[])));
    assert_eq!(
        leader.replace(dead, 4).await.unwrap(),
        MembershipChange::Unchanged,
        "a repeated replace changes nothing"
    );

    write(&leader, &realm, 20..30).await;
    let live: Vec<_> = voters
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    wait_converged(&live, WAIT).await;
    assert_reads(&cluster, 4, &realm, 0..30).await;
    cluster.shutdown();
}
