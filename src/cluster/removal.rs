//! The removed state of a node (`cluster-membership-changes` design
//! decision 6).
//!
//! A node learns it was removed in one of two ways: a peer answers one of
//! its RPCs `REMOVED`, or it applies a committed membership that does not
//! hold it while its ID is retired. It then stops campaigning, records the
//! state in `raft.db`, reports `removed` on `/readyz`, refuses votes, and
//! logs at `ERROR` that it must be decommissioned. It stays removed across
//! restarts.
//!
//! A removed voter rarely learns it from its own log: the leader stops
//! replicating to a node as soon as it appends the membership without it,
//! so that node never receives it. The peers' `REMOVED` answer to its first
//! campaign tells it instead.
//!
//! Not on the hot path: once per membership change or peer refusal.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use openraft::Membership;
use tokio::sync::Notify;
use tracing::error;

use crate::cluster::log_store::RemovedMark;
use crate::cluster::state_machine::RetiredNodes;
use crate::cluster::types::{HearthNode, HearthRaftConfig};

/// Whether this node is removed, and whether a peer has told it so.
#[derive(Debug, Default)]
pub(crate) struct Removal {
    /// Set once the node is removed: it no longer votes or campaigns.
    removed: AtomicBool,
    /// Set once a peer answered this node `REMOVED`.
    told: AtomicBool,
    /// Wakes the watch when `told` is set.
    wake: Notify,
}

impl Removal {
    /// The state of a node that is removed already (its `raft.db` holds the
    /// mark) or not.
    pub(crate) fn new(removed: bool) -> Self {
        Self {
            removed: AtomicBool::new(removed),
            ..Self::default()
        }
    }

    /// Whether this node is removed.
    pub(crate) fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }

    /// Records that a peer answered this node `REMOVED`. The watch makes the
    /// node removed.
    pub(crate) fn told(&self) {
        if !self.told.swap(true, Ordering::AcqRel) {
            self.wake.notify_one();
        }
    }

    /// Returns once a peer has answered this node `REMOVED`.
    pub(crate) async fn wait_told(&self) {
        while !self.told.load(Ordering::Acquire) {
            self.wake.notified().await;
        }
    }
}

/// Whether node `id` is removed by what it has applied: its ID is retired,
/// and the committed membership, which is not empty, holds it neither as a
/// voter nor as a learner.
///
/// A retired ID is never a member again, so this never fires on a node that
/// is still to be added: a learner that catches up by log from index 1
/// applies memberships without it before the one that adds it, but its ID
/// is not retired.
pub(crate) fn applied_removal(
    id: u64,
    retired: &BTreeSet<u64>,
    committed: &Membership<u64, HearthNode>,
) -> bool {
    retired.contains(&id) && committed.nodes().next().is_some() && committed.get_node(&id).is_none()
}

/// Makes this node inert if `removal` says it was removed before it started
/// (`raft.db` holds the mark); otherwise spawns the watch that makes it so
/// once it learns it was removed. Call right after `Raft::new`: openraft's
/// first election timeout is 1.5 s away at the earliest.
pub(crate) fn start(
    raft: &openraft::Raft<HearthRaftConfig>,
    id: u64,
    removal: &Arc<Removal>,
    mark: RemovedMark,
    retired: &Arc<RetiredNodes>,
) {
    if removal.is_removed() {
        raft.runtime_config().elect(false);
        report(id, "raft.db records that it was removed");
        return;
    }
    tokio::spawn(watch(
        raft.clone(),
        id,
        Arc::clone(removal),
        mark,
        Arc::clone(retired),
    ));
}

/// Waits until this node learns it was removed, then makes it removed:
/// stops campaigning, records the mark in `raft.db`, and only then reports
/// `removed`. Exits when the Raft instance shuts down.
async fn watch(
    raft: openraft::Raft<HearthRaftConfig>,
    id: u64,
    removal: Arc<Removal>,
    mark: RemovedMark,
    retired: Arc<RetiredNodes>,
) {
    let mut reports = raft.metrics();
    let cause = loop {
        if removal.told.load(Ordering::Acquire) {
            break "a peer answered it REMOVED";
        }
        let set = retired.load();
        // Reads the Raft core only once this node's ID is retired.
        if set.contains(&id) {
            let applied = raft
                .with_raft_state(move |st| {
                    applied_removal(id, &set, st.membership_state.committed().membership())
                })
                .await;
            match applied {
                Ok(true) => break "it applied a membership without it",
                Ok(false) => {}
                Err(_) => return,
            }
        }
        tokio::select! {
            () = removal.wait_told() => {}
            changed = reports.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    };
    raft.runtime_config().elect(false);
    match tokio::task::spawn_blocking(move || mark.set()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!(
            node_id = id,
            error = %e,
            "could not record in raft.db that this node was removed; it is removed until it restarts"
        ),
        Err(e) => error!(
            node_id = id,
            error = %e,
            "could not record in raft.db that this node was removed; it is removed until it restarts"
        ),
    }
    removal.removed.store(true, Ordering::Release);
    report(id, cause);
}

/// Logs, at `ERROR`, that this node was removed and what the operator must
/// do.
fn report(id: u64, cause: &str) {
    error!(
        node_id = id,
        cause,
        "this node was removed from its cluster: it no longer votes or campaigns, and /readyz \
         answers 503 \"removed\". Decommission it, and do not reuse its data directory under any \
         node ID"
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn membership(voters: &[u64], learners: &[u64]) -> Membership<u64, HearthNode> {
        let nodes = voters
            .iter()
            .chain(learners)
            .map(|id| (*id, HearthNode::default()))
            .collect::<BTreeMap<_, _>>();
        Membership::new(vec![voters.iter().copied().collect()], nodes)
    }

    /// Design decision 6: a node whose retired ID is not in the committed
    /// membership is removed. A node still in it as a voter or a learner, a
    /// node whose ID is not retired (one still to be added), and a node
    /// with no membership yet are not.
    #[test]
    fn a_retired_node_out_of_the_committed_membership_is_removed() {
        let retired = BTreeSet::from([4]);
        assert!(applied_removal(4, &retired, &membership(&[1, 2, 3], &[])));
        assert!(
            !applied_removal(4, &retired, &membership(&[1, 2, 3, 4], &[])),
            "still a voter, as in the joint configuration of its removal"
        );
        assert!(
            !applied_removal(4, &retired, &membership(&[1, 2, 3], &[4])),
            "still a learner"
        );
        assert!(
            !applied_removal(5, &retired, &membership(&[1, 2, 3], &[])),
            "a node still to be added catches up through memberships without it"
        );
        assert!(
            !applied_removal(4, &retired, &membership(&[], &[])),
            "no membership yet"
        );
    }

    /// A peer's `REMOVED` answer wakes the watch, also when it came before
    /// the watch waited.
    #[tokio::test]
    async fn a_peer_answer_wakes_the_watch() {
        let removal = Removal::new(false);
        removal.told();
        removal.told();
        tokio::time::timeout(std::time::Duration::from_secs(1), removal.wait_told())
            .await
            .expect("told before the wait");
        assert!(!removal.is_removed(), "the watch, not the answer, sets it");
    }
}
