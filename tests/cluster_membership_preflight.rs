//! The promotion preflight on a real cluster (`cluster-membership-changes`
//! design decision 3, task 2.10): before a learner becomes a voter, the
//! leader asks it over the `GetNodeInfo` peer RPC whether it can unwrap the
//! cluster's global signing key with its own key-encryption key (KEK).
//!
//! Three real nodes on loopback, plus spare nodes started pristine to be
//! added (`tests/cluster_fixture/`); nextest runs this binary in the
//! `three-node-cluster` group.

#![allow(clippy::unwrap_used)]

mod cluster_fixture;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use cluster_fixture::{wait_converged, ThreeNodes};
use hearth::cluster::membership_plan::{NotReady, Refusal};
use hearth::cluster::{ClusterEngine, ClusterError, MembershipChange};

/// How long a test waits for a learner to catch up.
const WAIT: Duration = Duration::from_secs(30);

/// A KEK that is not the cluster's.
const OTHER_KEK: [u8; 32] = [0x0D; 32];

/// The voters and the learners of the membership `engine` holds.
fn roles(engine: &ClusterEngine) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let m = engine.raft_metrics().unwrap();
    let membership = m.membership_config.membership();
    (
        membership.voter_ids().collect(),
        membership.learner_ids().collect(),
    )
}

/// Runs `change` until the leader no longer answers that the learner is not
/// caught up (design decision 6: caught up on two metrics reports in a row,
/// then holding the global signing key), and returns the first other answer.
async fn past_catch_up<F, Fut>(change: F) -> Result<MembershipChange, ClusterError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<MembershipChange, ClusterError>>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match change().await {
            Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(
                NotReady::NotCaughtUp,
            ))) if tokio::time::Instant::now() < deadline => {
                // AUDIT: justified-sleep: retry interval while the learner catches up; readiness is read from metrics reports
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            other => return other,
        }
    }
}

fn is_kek_mismatch(got: &Result<MembershipChange, ClusterError>) -> bool {
    matches!(
        got,
        Err(ClusterError::MembershipRefused(Refusal::LearnerNotReady(
            NotReady::KekMismatch
        )))
    )
}

/// 2.10: a caught-up learner started with another KEK cannot unwrap the
/// cluster's global signing key, so the leader refuses to promote it, or to
/// let it replace a voter, with `kek_mismatch`, and it stays a learner. A
/// learner with the cluster's KEK is then promoted.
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
