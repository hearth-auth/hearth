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
//! A removed node rarely learns it from its own log: the leader stops
//! replicating to a node as soon as it appends the membership without it,
//! so that node never receives it. A removed voter campaigns, and the
//! peers' `REMOVED` answer to its first campaign tells it. A learner never
//! campaigns, so a node that hears no `AppendEntries` from its leader for
//! two election timeouts asks its last known leader with `GetNodeInfo`, and
//! that leader's `REMOVED` answer tells it (`cluster-membership-changes`
//! task 3.10). It asks at most once per two election timeouts, and never
//! while `AppendEntries` arrive or while it leads.
//!
//! Not on the hot path: once per membership change or peer refusal, and one
//! atomic store per `AppendEntries` heard from a leader.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openraft::Membership;
use tokio::sync::Notify;
use tracing::{debug, error};

use crate::cluster::engine::ELECTION_TIMEOUT_MAX_MS;
use crate::cluster::log_store::RemovedMark;
use crate::cluster::network::NodeInfoClient;
use crate::cluster::state_machine::RetiredNodes;
use crate::cluster::types::{HearthNode, HearthRaftConfig};

/// How long a node may hear no `AppendEntries` from its leader before it
/// asks that leader whether it was removed, and how long it then waits
/// before it asks again: two election timeouts, in milliseconds.
const SILENCE_MS: u64 = 2 * ELECTION_TIMEOUT_MAX_MS;

/// How often the silence watch looks at the clock.
const SILENCE_TICK: Duration = Duration::from_secs(1);

/// The bound on one ask, connection included.
const ASK_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

/// Whether this node is removed, and whether a peer has told it so.
#[derive(Debug)]
pub(crate) struct Removal {
    /// Set once the node is removed: it no longer votes or campaigns.
    removed: AtomicBool,
    /// Set once a peer answered this node `REMOVED`.
    told: AtomicBool,
    /// Wakes the watch when `told` is set.
    wake: Notify,
    /// When this node last heard from its leader (an `AppendEntries` it did
    /// not refuse for a higher vote, or a snapshot chunk it accepted), or
    /// led, in milliseconds since `origin`. Starts at 0: a node that has
    /// just started has heard nothing yet.
    heard_ms: AtomicU64,
    /// The origin of `heard_ms`.
    origin: Instant,
}

impl Removal {
    /// The state of a node that is removed already (its `raft.db` holds the
    /// mark) or not.
    pub(crate) fn new(removed: bool) -> Self {
        Self {
            removed: AtomicBool::new(removed),
            told: AtomicBool::new(false),
            wake: Notify::new(),
            heard_ms: AtomicU64::new(0),
            origin: Instant::now(),
        }
    }

    /// Records that this node heard from its leader: the leader replicates
    /// to it, so it is still a member and the silence watch does not ask.
    pub(crate) fn heard_from_leader(&self) {
        self.heard_ms.store(self.now_ms(), Ordering::Release);
    }

    /// Milliseconds since `origin`.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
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

/// Whether a node that is not removed and does not lead asks its last known
/// leader whether it was removed (task 3.10), at `now_ms`: it knows a
/// leader, has heard nothing from one since `heard_ms`, and has not asked
/// since `asked_ms`, for [`SILENCE_MS`] each.
fn should_ask(now_ms: u64, heard_ms: u64, asked_ms: Option<u64>, knows_a_leader: bool) -> bool {
    let quiet_since = |at: u64| now_ms.saturating_sub(at) >= SILENCE_MS;
    knows_a_leader && quiet_since(heard_ms) && asked_ms.is_none_or(quiet_since)
}

/// Makes this node inert if `removal` says it was removed before it started
/// (`raft.db` holds the mark); otherwise spawns the watch that makes it so
/// once it learns it was removed, and the silence watch that asks its last
/// leader with `node_info`. Call right after `Raft::new`: openraft's first
/// election timeout is 1.5 s away at the earliest.
pub(crate) fn start(
    raft: &openraft::Raft<HearthRaftConfig>,
    id: u64,
    removal: &Arc<Removal>,
    mark: RemovedMark,
    retired: &Arc<RetiredNodes>,
    node_info: NodeInfoClient,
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
    tokio::spawn(ask_when_silent(
        raft.clone(),
        id,
        Arc::clone(removal),
        node_info,
    ));
}

/// The silence watch (task 3.10): while this node is not removed, asks its
/// last known leader for its node info when [`should_ask`] says so. A
/// `REMOVED` answer tells `removal` (in [`NodeInfoClient::get`]); any other
/// answer, or none, changes nothing. Exits once the node is removed or the
/// Raft instance shuts down.
async fn ask_when_silent(
    raft: openraft::Raft<HearthRaftConfig>,
    id: u64,
    removal: Arc<Removal>,
    node_info: NodeInfoClient,
) {
    let reports = raft.metrics();
    let mut ticks = tokio::time::interval(SILENCE_TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_leader: Option<(u64, String)> = None;
    let mut asked_ms = None;
    loop {
        ticks.tick().await;
        if removal.is_removed() || reports.has_changed().is_err() {
            return;
        }
        let (leads, leader) = {
            let m = reports.borrow();
            let leader = m.current_leader.filter(|l| *l != id).and_then(|l| {
                let node = m.membership_config.membership().get_node(&l)?;
                Some((l, node.addr.clone()))
            });
            (m.current_leader == Some(id), leader)
        };
        if leads {
            removal.heard_from_leader();
            continue;
        }
        if leader.is_some() {
            last_leader = leader;
        }
        let now_ms = removal.now_ms();
        let heard_ms = removal.heard_ms.load(Ordering::Acquire);
        if !should_ask(now_ms, heard_ms, asked_ms, last_leader.is_some()) {
            continue;
        }
        let Some((leader, addr)) = last_leader.as_ref() else {
            continue;
        };
        asked_ms = Some(now_ms);
        if let Err(e) = node_info.get(*leader, addr, ASK_WAIT).await {
            debug!(
                node_id = id,
                leader = *leader,
                error = %e,
                "no AppendEntries from the leader for two election timeouts; asked it whether this \
                 node was removed"
            );
        }
    }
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

    /// Task 3.10: a node asks its last leader only after two election
    /// timeouts with no `AppendEntries`, at most once per two election
    /// timeouts, and never without a known leader.
    #[test]
    fn a_silent_node_asks_its_leader_at_most_once_per_two_election_timeouts() {
        let s = SILENCE_MS;
        assert!(
            !should_ask(s - 1, 0, None, true),
            "AppendEntries arrived recently"
        );
        assert!(
            should_ask(s, 0, None, true),
            "two election timeouts of silence"
        );
        assert!(!should_ask(s, 0, None, false), "no leader known");
        assert!(
            !should_ask(10 * s, 10 * s - 100, None, true),
            "AppendEntries arrive: never asks"
        );
        assert!(
            !should_ask(2 * s - 1, 0, Some(s), true),
            "asked within two election timeouts"
        );
        assert!(should_ask(2 * s, 0, Some(s), true), "asks again after them");
    }

    /// An accepted `AppendEntries` moves the time this node last heard from
    /// its leader.
    #[tokio::test]
    async fn an_accepted_append_entries_is_heard() {
        let removal = Removal::new(false);
        assert_eq!(removal.heard_ms.load(Ordering::Acquire), 0);
        // AUDIT: justified-sleep: lets the clock the heard time is read from move past 0
        tokio::time::sleep(Duration::from_millis(5)).await;
        removal.heard_from_leader();
        assert!(removal.heard_ms.load(Ordering::Acquire) >= 5);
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
