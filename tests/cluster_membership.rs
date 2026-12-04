//! Online membership changes on a real cluster (`cluster-membership-changes`
//! tasks 2.4 to 2.9): add a learner, promote it, remove a voter or a learner,
//! and replace a dead voter, through `ClusterEngine` on the leader; a joint
//! configuration a leader left is finished by the next one; a learner cut off
//! is not promoted; a partition in the joint phase converges after the heal;
//! a removed node goes inert.
//!
//! Three real nodes on loopback, plus spare nodes started pristine to be
//! added (`tests/cluster_fixture/`); nextest runs this binary in the
//! `three-node-cluster` group.

#![allow(clippy::unwrap_used)]

mod cluster_fixture;

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{blocking, realm, wait_converged, wait_ready, ThreeNodes};
use hearth::cluster::membership_plan::{NotReady, Refusal};
use hearth::cluster::{ClusterEngine, ClusterError, MembershipChange};
use hearth::config::PeerConfig;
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

/// Runs a promote or replace `call`, again while the leader does not yet
/// see the learner caught up on two metrics reports in a row (design
/// decision 6). Returns the first other answer.
async fn when_ready<F, Fut>(mut call: F) -> Result<MembershipChange, ClusterError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<MembershipChange, ClusterError>>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match call().await {
            Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(reason))) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the learner was not ready within {WAIT:?}: {reason:?}"
                );
                // AUDIT: justified-sleep: retry interval while the learner catches up; readiness is read from metrics reports
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            other => return other,
        }
    }
}

/// Promotes `id` once the leader sees it caught up.
async fn promote_when_ready(leader: &ClusterEngine, id: u64) -> MembershipChange {
    when_ready(|| leader.promote(id))
        .await
        .unwrap_or_else(|e| panic!("promote {id} failed: {e}"))
}

/// Whether `engine`'s newest membership is the uniform configuration with
/// `voters` and no learner.
fn is_uniform(engine: &ClusterEngine, voters: &BTreeSet<u64>) -> bool {
    let m = engine.raft_metrics().unwrap();
    m.membership_config.membership().get_joint_config().len() == 1
        && roles(engine) == (voters.clone(), BTreeSet::new())
}

/// Whether `engine`'s newest membership is a joint configuration.
fn is_joint(engine: &ClusterEngine) -> bool {
    let m = engine.raft_metrics().unwrap();
    m.membership_config.membership().get_joint_config().len() > 1
}

/// Whether `engine` has applied the uniform configuration with `voters`:
/// only a committed entry is applied.
fn has_applied_uniform(engine: &ClusterEngine, voters: &BTreeSet<u64>) -> bool {
    let m = engine.raft_metrics().unwrap();
    let at = m.membership_config.log_id().map_or(0, |l| l.index);
    is_uniform(engine, voters) && cluster_fixture::applied(engine) >= at
}

/// Waits until the leader's newest membership is `what`, as `holds` reads
/// it.
async fn wait_appended(leader: &ClusterEngine, what: &str, holds: impl Fn(&ClusterEngine) -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !holds(leader) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the leader did not append {what} within {WAIT:?}"
        );
        // AUDIT: justified-sleep: poll interval for the leader's membership; openraft has no append notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until every node of `nodes` holds a joint configuration.
async fn wait_joint(cluster: &ThreeNodes, nodes: &[u64]) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !nodes.iter().all(|id| is_joint(&cluster.node(*id).cluster)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "nodes {nodes:?} did not all hold the joint entry within {WAIT:?}"
        );
        // AUDIT: justified-sleep: poll interval for the nodes' membership; openraft has no append notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until the leader has appended the uniform configuration with
/// `voters`. openraft proposes it only once the joint entry has committed
/// and applied, so the change is then between its two entries.
async fn wait_uniform_appended(leader: &ClusterEngine, voters: &BTreeSet<u64>) {
    let what = format!("the uniform configuration {voters:?}");
    wait_appended(leader, &what, |e| is_uniform(e, voters)).await;
}

/// Waits until every node of `nodes` has applied the uniform configuration
/// with `voters`.
async fn wait_applied_uniform(cluster: &ThreeNodes, nodes: &[u64], voters: &BTreeSet<u64>) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !nodes
        .iter()
        .all(|id| has_applied_uniform(&cluster.node(*id).cluster, voters))
    {
        let seen: Vec<_> = nodes
            .iter()
            .map(|id| {
                let m = cluster.node(*id).cluster.raft_metrics().unwrap();
                (
                    *id,
                    m.membership_config.membership().get_joint_config().clone(),
                )
            })
            .collect();
        assert!(
            tokio::time::Instant::now() < deadline,
            "nodes {nodes:?} did not commit the voter set {voters:?} within {WAIT:?}: {seen:?}"
        );
        // AUDIT: justified-sleep: poll interval for the nodes' applied membership; openraft has no apply notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The engine of the node of `among` that leads, once one does.
async fn leader_among(cluster: &ThreeNodes, among: &BTreeSet<u64>) -> Arc<ClusterEngine> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(id) = among.iter().find(|id| {
            let m = cluster.node(**id).cluster.raft_metrics().unwrap();
            m.state.is_leader()
        }) {
            return Arc::clone(&cluster.node(*id).cluster);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "none of {among:?} led within {WAIT:?}"
        );
        // AUDIT: justified-sleep: poll interval for an election; openraft has no leadership notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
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
/// promote changes nothing. The leader's log was never purged, so it first
/// purged its log up to a snapshot (3.11): the learner installs that
/// snapshot, then catches up by log from the add's entry on.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_catches_up_by_log_is_promoted_and_serves_every_acknowledged_write() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..20).await;

    let addr = cluster.start_spare(4).await.addr.clone();
    let added = leader.add_learner(4, addr.clone()).await.unwrap();
    let MembershipChange::Committed {
        log_index: added_at,
    } = added
    else {
        panic!("the add proposed no membership entry: {added:?}");
    };
    assert_eq!(roles(&leader), (ids(&[1, 2, 3]), ids(&[4])));
    assert_eq!(
        leader.add_learner(4, addr.clone()).await.unwrap(),
        MembershipChange::Unchanged,
        "a repeated add is a retry of one that committed"
    );
    write(&leader, &realm, 20..40).await;
    let learner = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &learner).await;
    let installed = learner.raft_metrics().unwrap().snapshot;
    assert!(
        installed.is_some_and(|s| s.index < added_at),
        "the learner installed the snapshot taken before the add (entry {added_at}) and caught \
         up from there by log: {installed:?}"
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

/// How many rows the seeded store holds.
const SEEDED_ROWS: usize = 20;

/// Asserts node `id` serves every row of the seeded store.
async fn assert_seeded_rows(cluster: &ThreeNodes, id: u64, realm: &RealmId) {
    wait_ready(&[Arc::clone(&cluster.node(id).cluster)], WAIT).await;
    for i in 0..SEEDED_ROWS {
        let storage = Arc::clone(&cluster.node(id).storage);
        let r = realm.clone();
        let got = blocking(move || storage.get(&r, &key(i))).await;
        assert_eq!(
            got.unwrap_or_else(|e| panic!("node {id} refused the read of seeded row {i}: {e}")),
            Some(value(i)),
            "node {id} does not hold seeded row {i}, written before the Raft log began"
        );
    }
}

/// 3.11 (design decision 10, owner decision 2026-11-30): on a cluster formed
/// from copies of a seeded store, rows written before the Raft log began
/// reach a learner added with an empty data directory. The leader, whose
/// log was never purged, takes a snapshot and purges its log up to it before
/// it adds the learner, so the learner installs a snapshot that holds them.
/// The next add finds the log purged and takes no new snapshot; its learner
/// gets the rows from the same snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_added_to_a_cluster_formed_on_a_seeded_store_holds_the_seeded_rows() {
    let seeded = realm();
    let seed_realm = seeded.clone();
    let mut cluster = ThreeNodes::start_on_seeded_store(move |store| {
        for i in 0..SEEDED_ROWS {
            store.put(&seed_realm, &key(i), &value(i)).unwrap();
        }
    })
    .await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    assert_eq!(
        leader.raft_metrics().unwrap().purged,
        None,
        "the leader's log was never purged"
    );
    write(&leader, &realm, 0..10).await;

    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    let learner = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &learner).await;
    promote_when_ready(&leader, 4).await;
    wait_converged(&cluster.engines(), WAIT).await;
    assert_reads(&cluster, 4, &realm, 0..10).await;
    assert_seeded_rows(&cluster, 4, &seeded).await;
    let taken = leader.raft_metrics().unwrap();
    assert!(
        taken.purged.is_some(),
        "the leader purged its log before the add"
    );

    write(&leader, &realm, 10..20).await;
    let addr = cluster.start_spare(5).await.addr.clone();
    leader.add_learner(5, addr).await.unwrap();
    let learner = Arc::clone(&cluster.node(5).cluster);
    wait_caught_up(&leader, &learner).await;
    assert_eq!(
        leader.raft_metrics().unwrap().snapshot,
        taken.snapshot,
        "an add to a leader whose log was purged takes no new snapshot"
    );
    assert_eq!(
        learner.raft_metrics().unwrap().snapshot,
        taken.snapshot,
        "the second learner installed the snapshot taken for the first add"
    );
    promote_when_ready(&leader, 5).await;
    wait_converged(&cluster.engines(), WAIT).await;
    assert_reads(&cluster, 5, &realm, 0..20).await;
    assert_seeded_rows(&cluster, 5, &seeded).await;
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

/// 3.5 (design decision 4): a node has joined once it is added (a joining
/// node's start-up window waits for that). Added as a learner it answers
/// `/readyz` `"cluster": "learner"`, also once it has caught up, and is
/// ready once it is promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_reports_learner_until_it_is_promoted() {
    let mut cluster = ThreeNodes::start().await;
    let leader = Arc::clone(&cluster.leader().cluster);
    let addr = cluster.start_spare(4).await.addr.clone();
    let learner = Arc::clone(&cluster.node(4).cluster);
    assert!(!learner.joined(), "a node not yet added has not joined");
    assert!(leader.joined());
    leader.add_learner(4, addr).await.unwrap();
    wait_caught_up(&leader, &learner).await;
    assert!(learner.joined(), "an added learner has joined");
    assert_eq!(roles(&learner), (ids(&[1, 2, 3]), ids(&[4])));
    assert_eq!(learner.not_ready_reason(), Some("learner"));

    promote_when_ready(&leader, 4).await;
    wait_ready(&[Arc::clone(&learner)], WAIT).await;
    assert_eq!(roles(&learner), (ids(&[1, 2, 3, 4]), ids(&[])));
    drop(learner);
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

/// Waits until `engine` reports that its `cluster.peers` drifted from its
/// Raft membership.
async fn wait_drift(engine: &ClusterEngine, id: u64) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !engine.peers_drift() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "node {id} did not report peers_drift within {WAIT:?}"
        );
        // AUDIT: justified-sleep: poll interval for the drift check, which runs in a task on the node's Raft metrics
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `cluster.peers` naming each of `ids` at its address in `cluster`.
fn peers_of(cluster: &ThreeNodes, ids: &[u64]) -> Vec<PeerConfig> {
    ids.iter()
        .map(|id| PeerConfig {
            id: *id,
            address: cluster.node(*id).addr.clone(),
        })
        .collect()
}

/// 3.6 (design decision 9): after a dead voter was replaced by node 4, a
/// voter restarted with a `cluster.peers` that still names the dead voter
/// starts, rejoins with the new voters, and reports `peers_drift`. Restarted
/// with a `cluster.peers` that names the voters at their addresses, it
/// reports none, until the next change it applies adds a voter.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_voter_restarted_with_stale_peers_rejoins_and_reports_drift() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader_id = cluster.leader_id;
    let leader = Arc::clone(&cluster.leader().cluster);
    let followers: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();
    let (dead, restarted) = (followers[0], followers[1]);
    write(&leader, &realm, 0..10).await;
    wait_converged(&cluster.engines(), WAIT).await;
    cluster.node(dead).cluster.shutdown().await;
    cluster.node(dead).server.abort();
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    wait_caught_up(&leader, &cluster.node(4).cluster).await;
    when_ready(|| leader.replace(dead, 4))
        .await
        .unwrap_or_else(|e| panic!("replace {dead} by 4 failed: {e}"));
    let voters = ids(&[leader_id, restarted, 4]);
    wait_applied_uniform(&cluster, &[restarted], &voters).await;

    let stale = peers_of(&cluster, &[leader_id, dead]);
    let engine = Arc::clone(&cluster.restart_with_peers(restarted, stale).await.cluster);
    wait_ready(&[Arc::clone(&engine)], WAIT).await;
    assert_eq!(roles(&engine), (voters.clone(), ids(&[])), "rejoined");
    wait_drift(&engine, restarted).await;
    drop(engine);

    let current = peers_of(&cluster, &[leader_id, 4]);
    let engine = Arc::clone(&cluster.restart_with_peers(restarted, current).await.cluster);
    wait_ready(&[Arc::clone(&engine)], WAIT).await;
    assert_eq!(roles(&engine), (voters, ids(&[])));
    assert!(!engine.peers_drift(), "cluster.peers names the voters");

    grow_to_four_voters(&mut cluster, 5).await;
    wait_drift(&engine, restarted).await;
    drop(engine);
    write(&leader, &realm, 10..20).await;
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

    let change = when_ready(|| leader.replace(dead, 4))
        .await
        .unwrap_or_else(|e| panic!("replace {dead} by 4 failed: {e}"));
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

/// Stops node `id`: its Raft core and its peer server.
async fn stop(cluster: &ThreeNodes, id: u64) {
    cluster.node(id).cluster.shutdown().await;
    cluster.node(id).server.abort();
}

/// #988: node 4 replaces a dead voter. It caught up from the snapshot the
/// leader took before the add, whose membership is voters 1, 2 and 3, and
/// keeps that snapshot. Once node 4 leads, it sends that snapshot to learner
/// 5, so node 5 holds a membership without its leader. Node 5 still takes
/// node 4's entries, catches up and is promoted.
///
/// Node 4 is made the leader by stopping the other old voter: the first
/// leader then steps down without standing, and node 4 is the only voter
/// left that can win.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_sent_a_snapshot_older_than_its_leader_catches_up_and_is_promoted() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let first = cluster.leader_id;
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..10).await;
    wait_converged(&cluster.engines(), WAIT).await;
    let followers: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();
    let (dead, kept) = (followers[0], followers[1]);
    stop(&cluster, dead).await;

    let addr = cluster.start_spare(4).await.addr.clone();
    let added = leader.add_learner(4, addr).await.unwrap();
    let MembershipChange::Committed {
        log_index: four_added,
    } = added
    else {
        panic!("the add proposed no membership entry: {added:?}");
    };
    let four = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &four).await;
    when_ready(|| leader.replace(dead, 4))
        .await
        .unwrap_or_else(|e| panic!("replace {dead} by 4 failed: {e}"));
    wait_caught_up(&leader, &four).await;
    let held = four.raft_metrics().unwrap().snapshot;
    assert!(
        held.is_some_and(|s| s.index < four_added),
        "node 4 holds the snapshot taken before its add (entry {four_added}): {held:?}"
    );

    stop(&cluster, kept).await;
    let now_leading = leader
        .transfer_leadership()
        .await
        .unwrap_or_else(|e| panic!("node {first} did not step down: {e}"));
    assert_eq!(now_leading, 4, "node 4 is the only voter that can win");
    write(&four, &realm, 10..20).await;

    let addr = cluster.start_spare(5).await.addr.clone();
    four.add_learner(5, addr).await.unwrap();
    let five = Arc::clone(&cluster.node(5).cluster);
    wait_caught_up(&four, &five).await;
    assert_eq!(
        five.raft_metrics().unwrap().snapshot,
        held,
        "node 5 installed the snapshot node 4 holds, which predates node 4"
    );

    let promoted = promote_when_ready(&four, 5).await;
    assert!(
        matches!(promoted, MembershipChange::Committed { .. }),
        "the promote proposed a membership change: {promoted:?}"
    );
    assert_eq!(roles(&four), (ids(&[first, kept, 4, 5]), ids(&[])));
    write(&four, &realm, 20..30).await;
    wait_caught_up(&four, &five).await;
    assert_reads(&cluster, 5, &realm, 0..30).await;
    cluster.shutdown();
}

/// 2.7: the leader is cut off right after the joint entry of a replace
/// commits, before the uniform entry leaves it. The next leader finishes the
/// change (design decision 8): it commits the replace's new voter set, never
/// the old one. After the heal the old leader takes the new set, and every
/// acknowledged write is on every voter.
///
/// The leader withholds the uniform entry from every follower (`PeerFaults`),
/// so the change stops between its two entries however slow the host is
/// (#1001).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_next_leader_finishes_a_joint_change_the_old_leader_left() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let old = cluster.leader_id;
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..10).await;
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    // A live follower is replaced, so the others keep a majority of both
    // voter sets once the leader is cut off.
    let replaced = cluster.followers()[0].id;
    let kept = cluster.followers()[1].id;
    let voters = ids(&[old, kept, 4]);
    let followers = [replaced, kept, 4];

    // Each follower first holds the leader's whole log, so the next
    // membership entry it is sent is the joint entry of the replace.
    for id in followers {
        wait_caught_up(&leader, &cluster.node(id).cluster).await;
        cluster.node(old).faults.withhold_after_next_membership(id);
    }
    let caller = Arc::clone(&leader);
    let call = tokio::spawn(async move { when_ready(|| caller.replace(replaced, 4)).await });
    wait_uniform_appended(&leader, &voters).await;
    // The joint entry has committed. The followers get it and nothing
    // after it, and the leader's heartbeats keep them from an election, so
    // they hold only the joint entry when the leader is cut off.
    wait_joint(&cluster, &followers).await;
    cluster.partition(&[old], &followers);

    wait_applied_uniform(&cluster, &[kept, 4], &voters).await;
    let kept_engine = Arc::clone(&cluster.node(kept).cluster);
    write(&kept_engine, &realm, 10..20).await;

    cluster.heal();
    wait_applied_uniform(&cluster, &[old, kept, 4], &voters).await;
    let answer = call.await.unwrap();
    assert!(
        matches!(answer, Err(ClusterError::MembershipOutcomeUnknown { .. })),
        "the cut-off leader cannot know the outcome: {answer:?}"
    );
    let now_leading = leader_among(&cluster, &voters).await;
    assert_eq!(
        now_leading.replace(replaced, 4).await.unwrap(),
        MembershipChange::Unchanged,
        "the replace is done"
    );
    let live: Vec<_> = voters
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    wait_converged(&live, WAIT).await;
    for id in &voters {
        assert_reads(&cluster, *id, &realm, 0..20).await;
    }
    cluster.shutdown();
}

/// 2.8: a learner the leader cannot reach falls more than 100 entries
/// behind, and promote refuses it as not caught up (design decision 6). It
/// stays a learner. Once the link heals it catches up and is promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_cut_off_from_the_leader_is_refused_as_not_caught_up() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..10).await;
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    wait_caught_up(&leader, &cluster.node(4).cluster).await;

    cluster.partition(&[4], &[1, 2, 3]);
    // 120 entries: more than the 100 a caught-up learner may trail by.
    write(&leader, &realm, 10..130).await;
    let answer = leader.promote(4).await;
    assert!(
        matches!(
            answer,
            Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(
                NotReady::NotCaughtUp
            )))
        ),
        "a learner 120 entries behind is not ready: {answer:?}"
    );
    assert_eq!(
        roles(&leader),
        (ids(&[1, 2, 3]), ids(&[4])),
        "node 4 stays a learner"
    );

    cluster.heal();
    assert!(
        matches!(
            promote_when_ready(&leader, 4).await,
            MembershipChange::Committed { .. }
        ),
        "the caught-up learner is promoted"
    );
    assert_eq!(roles(&leader), (ids(&[1, 2, 3, 4]), BTreeSet::new()));
    assert_reads(&cluster, 4, &realm, 0..130).await;
    cluster.shutdown();
}

/// 2.8: the cluster splits 2-2 once the leader has appended the joint entry
/// of a promote, which it withholds from the other side (`PeerFaults`): the
/// leader and one follower on one side, the other follower and the learner
/// being promoted on the other. Neither side holds a majority of both voter
/// sets, so neither elects a second leader or commits a write (design,
/// failure cases). After the heal the cluster converges on the new voter
/// set, and every acknowledged write is on every voter.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_partition_in_the_joint_phase_commits_nothing_and_converges_after_the_heal() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let lead = cluster.leader_id;
    let leader = Arc::clone(&cluster.leader().cluster);
    let followers: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();
    let (near, far) = (followers[0], followers[1]);
    write(&leader, &realm, 0..10).await;
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    // Each node of the other side first holds the leader's whole log, so
    // the next membership entry it is sent is the joint entry of the
    // promote.
    for id in [far, 4] {
        wait_caught_up(&leader, &cluster.node(id).cluster).await;
        cluster.node(lead).faults.withhold_from_next_membership(id);
    }

    let caller = Arc::clone(&leader);
    let call = tokio::spawn(async move { when_ready(|| caller.promote(4)).await });
    wait_appended(&leader, "the joint configuration", is_joint).await;
    cluster.partition(&[lead, near], &[far, 4]);
    for id in [far, 4] {
        assert!(
            !is_joint(&cluster.node(id).cluster),
            "node {id} must not hold the joint entry when the cluster splits"
        );
    }

    // One write on each side, each bounded by `cluster.write_timeout_ms`:
    // the leader cannot commit it, and the other side has no leader.
    let on_leader = {
        let engine = Arc::clone(&leader);
        let realm = realm.clone();
        tokio::spawn(async move { engine.put(&realm, &key(10), &value(10)).await })
    };
    let on_far_side = {
        let engine = Arc::clone(&cluster.node(far).cluster);
        let realm = realm.clone();
        tokio::spawn(async move { engine.put(&realm, &key(11), &value(11)).await })
    };
    let on_leader = on_leader.await.unwrap();
    assert!(
        matches!(on_leader, Err(ClusterError::WriteTimeout { .. })),
        "the leader acknowledged a write without a majority of both voter sets: {on_leader:?}"
    );
    let on_far_side = on_far_side.await.unwrap();
    assert!(
        matches!(on_far_side, Err(ClusterError::NotLeader { .. })),
        "node {far} acknowledged a write with no leader on its side: {on_far_side:?}"
    );
    for id in [far, 4] {
        let m = cluster.node(id).cluster.raft_metrics().unwrap();
        assert!(
            !m.state.is_leader(),
            "node {id} was elected on the side without the leader"
        );
    }

    cluster.heal();
    let voters = ids(&[1, 2, 3, 4]);
    wait_applied_uniform(&cluster, &[1, 2, 3, 4], &voters).await;
    let answer = call.await.unwrap();
    assert!(
        matches!(
            answer,
            Ok(MembershipChange::Committed { .. })
                | Err(ClusterError::MembershipOutcomeUnknown { .. })
        ),
        "the promote committed, or its caller could not know: {answer:?}"
    );
    let now_leading = leader_among(&cluster, &voters).await;
    write(&now_leading, &realm, 20..30).await;
    let live: Vec<_> = voters
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    wait_converged(&live, WAIT).await;
    for id in &voters {
        assert_reads(&cluster, *id, &realm, 0..10).await;
        assert_reads(&cluster, *id, &realm, 20..30).await;
    }
    cluster.shutdown();
}

/// How long a removed node is watched for a campaign: more than two
/// election timeouts (3 s at most each).
const INERT_WATCH: Duration = Duration::from_secs(7);

/// Waits until `engine` reports itself removed (`/readyz` `"cluster":
/// "removed"`).
async fn wait_removed(engine: &ClusterEngine, id: u64) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while engine.not_ready_reason() != Some("removed") {
        assert!(
            tokio::time::Instant::now() < deadline,
            "node {id} did not report itself removed within {WAIT:?}: {:?}",
            engine.not_ready_reason()
        );
        // AUDIT: justified-sleep: poll interval for the removed node's state; it learns it was removed from a peer's answer
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Asserts the removed node `engine` campaigns for no term during
/// [`INERT_WATCH`]: its term never passes `term`, and is `term` at the end
/// (a restarted node reports term 0 until it has loaded its vote). It keeps
/// reporting itself removed.
async fn assert_inert(engine: &ClusterEngine, id: u64, term: u64) {
    let deadline = tokio::time::Instant::now() + INERT_WATCH;
    loop {
        let m = engine.raft_metrics().unwrap();
        assert!(
            m.current_term <= term,
            "removed node {id} campaigned: its term went from {term} to {} ({:?})",
            m.current_term,
            m.state
        );
        assert_eq!(engine.not_ready_reason(), Some("removed"), "node {id}");
        if tokio::time::Instant::now() >= deadline {
            assert_eq!(m.current_term, term, "node {id} holds its term");
            return;
        }
        // AUDIT: justified-sleep: the test watches for a campaign that must not come; there is no event to wait on
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 3.10: a learner removed while it keeps running learns it was removed. The
/// leader stops replicating to it once it appends the membership without
/// it, and a learner never campaigns, so no peer answers it `REMOVED` on its
/// own. After two election timeouts with no `AppendEntries` it asks its
/// last leader for its node info, and the leader's `REMOVED` answer makes it
/// removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_removed_learner_that_keeps_running_learns_it_was_removed() {
    let mut cluster = ThreeNodes::start().await;
    let leader = Arc::clone(&cluster.leader().cluster);
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    let learner = Arc::clone(&cluster.node(4).cluster);
    wait_caught_up(&leader, &learner).await;

    leader.remove(4).await.unwrap();
    wait_removed(&learner, 4).await;
    drop(learner);
    cluster.shutdown();
}

/// 2.9: a voter removed while it keeps running learns it was removed from a
/// peer's `REMOVED` answer, stops campaigning, and reports `removed`
/// (design decision 6). After a restart on its data directory it does so at
/// once, and still campaigns for no term. The rest of the cluster serves
/// writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_removed_node_that_keeps_running_stays_inert_across_a_restart() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    grow_to_four_voters(&mut cluster, 4).await;
    let leader = Arc::clone(&cluster.leader().cluster);
    let removed = cluster.followers()[0].id;
    write(&leader, &realm, 0..10).await;

    leader.remove(removed).await.unwrap();
    let engine = Arc::clone(&cluster.node(removed).cluster);
    wait_removed(&engine, removed).await;
    let term = engine.raft_metrics().unwrap().current_term;
    assert_inert(&engine, removed, term).await;
    drop(engine);

    let engine = Arc::clone(&cluster.restart(removed).await.cluster);
    assert_eq!(
        engine.not_ready_reason(),
        Some("removed"),
        "node {removed} reports itself removed as soon as it restarts"
    );
    assert_inert(&engine, removed, term).await;
    drop(engine);

    write(&leader, &realm, 10..20).await;
    let mut remaining = ids(&[1, 2, 3, 4]);
    remaining.remove(&removed);
    let rest: Vec<_> = remaining
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    wait_converged(&rest, WAIT).await;
    for id in &remaining {
        assert_reads(&cluster, *id, &realm, 0..20).await;
    }
    cluster.shutdown();
}
