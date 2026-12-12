#![allow(clippy::unwrap_used)]

mod cluster_fixture;
#[path = "common/poll.rs"]
mod poll;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{wait_converged, ThreeNodes};
use hearth::cluster::membership_plan::{NotReady, Refusal};
use hearth::cluster::{ClusterEngine, ClusterError, MembershipChange};

const WAIT: Duration = Duration::from_secs(30);

const OTHER_KEK: [u8; 32] = [0x0D; 32];

fn roles(engine: &ClusterEngine) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let m = engine.raft_metrics().unwrap();
    let membership = m.membership_config.membership();
    (
        membership.voter_ids().collect(),
        membership.learner_ids().collect(),
    )
}

async fn past_catch_up<F, Fut>(change: F) -> Result<MembershipChange, ClusterError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<MembershipChange, ClusterError>>,
{
    poll::eventually(WAIT, async || match change().await {
        Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(NotReady::NotCaughtUp))) => {
            Err("the learner is not caught up")
        }
        other => Ok(other),
    })
    .await
}

fn is_kek_mismatch(got: &Result<MembershipChange, ClusterError>) -> bool {
    matches!(
        got,
        Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(
            NotReady::KekMismatch
        )))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learner_with_another_kek_is_refused_promotion_with_kek_mismatch() {
    let mut cluster = ThreeNodes::start().await;
    let leader = Arc::clone(&cluster.leader().cluster);
    let addr = cluster
        .start_spare_with_kek(4, Some(OTHER_KEK))
        .await
        .addr
        .clone();
    leader.add_learner(4, addr).await.unwrap();

    let promoted = past_catch_up(|| leader.promote(4)).await;
    assert!(
        is_kek_mismatch(&promoted),
        "a learner with another KEK was not refused with kek_mismatch: {promoted:?}"
    );
    let dead = (1..=3).find(|id| *id != cluster.leader_id).unwrap();
    let replaced = past_catch_up(|| leader.replace(dead, 4)).await;
    assert!(
        is_kek_mismatch(&replaced),
        "a learner with another KEK was let replace a voter: {replaced:?}"
    );
    cluster.converge().await;
    for node in &cluster.nodes {
        assert_eq!(
            roles(&node.cluster),
            ([1, 2, 3].into(), [4].into()),
            "node {} holds another membership: the refused learner must stay a learner",
            node.id
        );
    }

    let addr = cluster.start_spare(5).await.addr.clone();
    leader.add_learner(5, addr).await.unwrap();
    let promoted = past_catch_up(|| leader.promote(5)).await;
    assert!(
        matches!(promoted, Ok(MembershipChange::Committed { .. })),
        "a learner with the cluster's KEK was not promoted: {promoted:?}"
    );
    wait_converged(&cluster.engines(), WAIT).await;
    assert_eq!(roles(&leader), ([1, 2, 3, 5].into(), [4].into()));
    cluster.shutdown();
}
