use hearth_test_support::cluster_fixture;
use hearth_test_support::poll;

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{blocking, realm, wait_converged, wait_ready, ThreeNodes};
use hearth::cluster::membership_plan::{NotReady, Refusal};
use hearth::cluster::{ClusterEngine, ClusterError, IncomingRpcDispatch, MembershipChange};
use hearth::config::PeerConfig;
use hearth::core::RealmId;

const WAIT: Duration = Duration::from_secs(30);

fn key(i: usize) -> Vec<u8> {
    format!("member-test:{i:04}").into_bytes()
}

fn value(i: usize) -> Vec<u8> {
    format!("value {i}").into_bytes()
}

async fn write(engine: &ClusterEngine, realm: &RealmId, range: std::ops::Range<usize>) {
    for i in range {
        engine
            .put(realm, &key(i), &value(i))
            .await
            .unwrap_or_else(|e| panic!("write {i} was not acknowledged: {e}"));
    }
}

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

async fn wait_caught_up(leader: &ClusterEngine, engine: &ClusterEngine) {
    let target = leader.raft_metrics().unwrap().last_log_index.unwrap();
    wait_converged_to(engine, target).await;
}

async fn wait_converged_to(engine: &ClusterEngine, target: u64) {
    poll::eventually(WAIT, async || {
        let applied = cluster_fixture::applied(engine);
        if applied >= target {
            Ok(())
        } else {
            Err(format!("node applied index {applied}, not {target}"))
        }
    })
    .await;
}

async fn when_ready<F, Fut>(mut call: F) -> Result<MembershipChange, ClusterError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<MembershipChange, ClusterError>>,
{
    poll::eventually(WAIT, || {
        let answer = call();
        async move {
            match answer.await {
                Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(reason))) => {
                    Err(format!("the learner was not ready: {reason:?}"))
                }
                other => Ok(other),
            }
        }
    })
    .await
}

async fn promote_when_ready(leader: &ClusterEngine, id: u64) -> MembershipChange {
    when_ready(|| leader.promote(id))
        .await
        .unwrap_or_else(|e| panic!("promote {id} failed: {e}"))
}

fn is_uniform(engine: &ClusterEngine, voters: &BTreeSet<u64>) -> bool {
    let m = engine.raft_metrics().unwrap();
    m.membership_config.membership().get_joint_config().len() == 1
        && roles(engine) == (voters.clone(), BTreeSet::new())
}

fn is_joint(engine: &ClusterEngine) -> bool {
    let m = engine.raft_metrics().unwrap();
    m.membership_config.membership().get_joint_config().len() > 1
}

fn has_applied_uniform(engine: &ClusterEngine, voters: &BTreeSet<u64>) -> bool {
    let m = engine.raft_metrics().unwrap();
    let at = m.membership_config.log_id().map_or(0, |l| l.index);
    is_uniform(engine, voters) && cluster_fixture::applied(engine) >= at
}

async fn wait_appended(leader: &ClusterEngine, what: &str, holds: impl Fn(&ClusterEngine) -> bool) {
    poll::eventually(WAIT, async || {
        if holds(leader) {
            Ok(())
        } else {
            Err(format!("the leader did not append {what}"))
        }
    })
    .await;
}

async fn wait_joint(cluster: &ThreeNodes, nodes: &[u64]) {
    poll::eventually(WAIT, async || {
        if nodes.iter().all(|id| is_joint(&cluster.node(*id).cluster)) {
            Ok(())
        } else {
            Err(format!("nodes {nodes:?} did not all hold the joint entry"))
        }
    })
    .await;
}

async fn wait_uniform_appended(leader: &ClusterEngine, voters: &BTreeSet<u64>) {
    let what = format!("the uniform configuration {voters:?}");
    wait_appended(leader, &what, |e| is_uniform(e, voters)).await;
}

async fn wait_applied_uniform(cluster: &ThreeNodes, nodes: &[u64], voters: &BTreeSet<u64>) {
    poll::eventually(WAIT, async || {
        if nodes
            .iter()
            .all(|id| has_applied_uniform(&cluster.node(*id).cluster, voters))
        {
            return Ok(());
        }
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
        Err(format!(
            "nodes {nodes:?} did not commit the voter set {voters:?}: {seen:?}"
        ))
    })
    .await;
}

async fn leader_among(cluster: &ThreeNodes, among: &BTreeSet<u64>) -> Arc<ClusterEngine> {
    poll::eventually(WAIT, async || {
        among
            .iter()
            .find(|id| {
                let m = cluster.node(**id).cluster.raft_metrics().unwrap();
                m.state.is_leader()
            })
            .map(|id| Arc::clone(&cluster.node(*id).cluster))
            .ok_or_else(|| format!("none of {among:?} led"))
    })
    .await
}

async fn grow_to_four_voters(cluster: &mut ThreeNodes, id: u64) {
    let addr = cluster.start_spare(id).await.addr.clone();
    let leader = Arc::clone(&cluster.leader().cluster);
    leader.add_learner(id, addr).await.unwrap();
    promote_when_ready(&leader, id).await;
}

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

const SEEDED_ROWS: usize = 20;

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

async fn wait_drift(engine: &ClusterEngine, id: u64) {
    poll::eventually(WAIT, async || {
        if engine.peers_drift() {
            Ok(())
        } else {
            Err(format!("node {id} did not report peers_drift"))
        }
    })
    .await;
}

fn peers_of(cluster: &ThreeNodes, ids: &[u64]) -> Vec<PeerConfig> {
    ids.iter()
        .map(|id| PeerConfig {
            id: *id,
            address: cluster.node(*id).addr.clone(),
        })
        .collect()
}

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

async fn stop(cluster: &ThreeNodes, id: u64) {
    cluster.node(id).cluster.shutdown().await;
    cluster.node(id).server.abort();
}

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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_next_leader_finishes_a_joint_change_the_old_leader_left() {
    let mut cluster = ThreeNodes::start().await;
    let realm = realm();
    let old = cluster.leader_id;
    let leader = Arc::clone(&cluster.leader().cluster);
    write(&leader, &realm, 0..10).await;
    let addr = cluster.start_spare(4).await.addr.clone();
    leader.add_learner(4, addr).await.unwrap();
    let replaced = cluster.followers()[0].id;
    let kept = cluster.followers()[1].id;
    let voters = ids(&[old, kept, 4]);
    let followers = [replaced, kept, 4];

    for id in followers {
        wait_caught_up(&leader, &cluster.node(id).cluster).await;
        cluster.node(old).faults.withhold_after_next_membership(id);
    }
    let caller = Arc::clone(&leader);
    let call = tokio::spawn(async move { when_ready(|| caller.replace(replaced, 4)).await });
    wait_uniform_appended(&leader, &voters).await;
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

const INERT_WATCH: Duration = Duration::from_secs(7);

async fn wait_removed(engine: &ClusterEngine, id: u64) {
    poll::eventually(WAIT, async || match engine.not_ready_reason() {
        Some("removed") => Ok(()),
        other => Err(format!(
            "node {id} did not report itself removed: {other:?}"
        )),
    })
    .await;
}

async fn assert_inert(engine: &ClusterEngine, id: u64, term: u64) {
    poll::throughout(INERT_WATCH, async || {
        let m = engine.raft_metrics().unwrap();
        if m.current_term > term {
            return Err(format!(
                "removed node {id} campaigned: its term went from {term} to {} ({:?})",
                m.current_term, m.state
            ));
        }
        match engine.not_ready_reason() {
            Some("removed") => Ok(()),
            other => Err(format!(
                "node {id} no longer reports itself removed: {other:?}"
            )),
        }
    })
    .await;
    let m = engine.raft_metrics().unwrap();
    assert_eq!(m.current_term, term, "node {id} holds its term");
}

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
    let asked = IncomingRpcDispatch::take_leadership(engine.as_ref(), cluster.leader().id).await;
    assert_eq!(
        asked,
        Err("this node was removed from the cluster and does not campaign".to_string())
    );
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
