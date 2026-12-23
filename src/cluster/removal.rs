use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use openraft::Membership;
use tokio::sync::Notify;
use tracing::{debug, error, warn};

use crate::cluster::engine::ELECTION_TIMEOUT_MAX_MS;
use crate::cluster::log_store::RemovedMark;
use crate::cluster::network::NodeInfoClient;
use crate::cluster::state_machine::RetiredNodes;
use crate::cluster::types::{HearthNode, HearthRaftConfig};

const SILENCE_MS: u64 = 2 * ELECTION_TIMEOUT_MAX_MS;

const SILENCE_TICK: Duration = Duration::from_secs(1);

const ASK_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

#[derive(Debug)]
pub(crate) struct Removal {
    removed: AtomicBool,
    told: Mutex<BTreeSet<u64>>,
    wake: Notify,
    heard_ms: AtomicU64,
    origin: Instant,
}

impl Removal {
    pub(crate) fn new(removed: bool) -> Self {
        Self {
            removed: AtomicBool::new(removed),
            told: Mutex::new(BTreeSet::new()),
            wake: Notify::new(),
            heard_ms: AtomicU64::new(0),
            origin: Instant::now(),
        }
    }

    pub(crate) fn heard_from_leader(&self) {
        self.heard_ms.store(self.now_ms(), Ordering::Release);
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }

    pub(crate) fn told(&self, peer: u64) {
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        if told.insert(peer) {
            self.wake.notify_one();
        }
    }

    pub(crate) fn told_by(&self) -> BTreeSet<u64> {
        self.told
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn voters_agree(id: u64, told_by: &BTreeSet<u64>, voters: &BTreeSet<u64>) -> bool {
    let others = voters.iter().filter(|voter| **voter != id).count();
    let agree = told_by
        .iter()
        .filter(|peer| **peer != id && (others == 0 || voters.contains(peer)))
        .count();
    agree > others / 2
}

pub(crate) fn applied_removal(
    id: u64,
    retired: &BTreeSet<u64>,
    committed: &Membership<u64, HearthNode>,
) -> bool {
    retired.contains(&id) && committed.nodes().next().is_some() && committed.get_node(&id).is_none()
}

fn should_ask(now_ms: u64, heard_ms: u64, asked_ms: Option<u64>, told: bool) -> bool {
    let quiet_since = |at: u64| now_ms.saturating_sub(at) >= SILENCE_MS;
    (told || quiet_since(heard_ms)) && asked_ms.is_none_or(quiet_since)
}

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

async fn ask_when_silent(
    raft: openraft::Raft<HearthRaftConfig>,
    id: u64,
    removal: Arc<Removal>,
    node_info: NodeInfoClient,
) {
    let reports = raft.metrics();
    let mut ticks = tokio::time::interval(SILENCE_TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut asked_ms = None;
    loop {
        ticks.tick().await;
        if removal.is_removed() || reports.has_changed().is_err() {
            return;
        }
        let (leads, voters) = {
            let m = reports.borrow();
            let membership = m.membership_config.membership();
            let voters: Vec<(u64, String)> = membership
                .voter_ids()
                .filter(|voter| *voter != id)
                .filter_map(|voter| Some((voter, membership.get_node(&voter)?.addr.clone())))
                .collect();
            (m.current_leader == Some(id), voters)
        };
        let told_by = removal.told_by();
        if leads && told_by.is_empty() {
            removal.heard_from_leader();
            continue;
        }
        let now_ms = removal.now_ms();
        let heard_ms = removal.heard_ms.load(Ordering::Acquire);
        if !should_ask(now_ms, heard_ms, asked_ms, !told_by.is_empty()) {
            continue;
        }
        asked_ms = Some(now_ms);
        for (voter, addr) in voters.iter().filter(|(v, _)| !told_by.contains(v)) {
            ask(id, *voter, addr, &node_info).await;
        }
    }
}

async fn ask(id: u64, voter: u64, addr: &str, node_info: &NodeInfoClient) {
    if let Err(e) = node_info.get(voter, addr, ASK_WAIT).await {
        debug!(
            node_id = id,
            voter,
            error = %e,
            "asked a voter whether this node was removed"
        );
    }
}

async fn watch(
    raft: openraft::Raft<HearthRaftConfig>,
    id: u64,
    removal: Arc<Removal>,
    mark: RemovedMark,
    retired: Arc<RetiredNodes>,
) {
    let mut reports = raft.metrics();
    let mut warned_of = 0;
    let cause = loop {
        let told_by = removal.told_by();
        if !told_by.is_empty() {
            let voters = reports
                .borrow()
                .membership_config
                .membership()
                .voter_ids()
                .collect();
            if voters_agree(id, &told_by, &voters) {
                break "a majority of the other voters answered it REMOVED";
            }
            if told_by.len() > warned_of {
                warned_of = told_by.len();
                warn!(
                    node_id = id,
                    ?told_by,
                    ?voters,
                    "a peer answered that this node was removed; it stays a member until a \
                     majority of the other voters say so"
                );
            }
        }
        let set = retired.load();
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
            () = removal.wake.notified() => {}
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

    #[test]
    fn a_silent_node_asks_the_voters_at_most_once_per_two_election_timeouts() {
        let s = SILENCE_MS;
        assert!(
            !should_ask(s - 1, 0, None, false),
            "AppendEntries arrived recently"
        );
        assert!(
            should_ask(s, 0, None, false),
            "two election timeouts of silence"
        );
        assert!(
            should_ask(1, 0, None, true),
            "a peer said REMOVED: asks the others at once"
        );
        assert!(
            !should_ask(10 * s, 10 * s - 100, None, false),
            "AppendEntries arrive: never asks"
        );
        assert!(
            !should_ask(2 * s - 1, 0, Some(s), true),
            "asked within two election timeouts"
        );
        assert!(
            should_ask(2 * s, 0, Some(s), false),
            "asks again after them"
        );
    }

    #[tokio::test]
    async fn an_accepted_append_entries_is_heard() {
        let removal = Removal::new(false);
        assert_eq!(removal.heard_ms.load(Ordering::Acquire), 0);
        tokio::time::sleep(Duration::from_millis(5)).await;
        removal.heard_from_leader();
        assert!(removal.heard_ms.load(Ordering::Acquire) >= 5);
    }

    #[test]
    fn a_majority_of_the_other_voters_must_agree_that_a_node_was_removed() {
        let agree = |id, told: &[u64], voters: &[u64]| {
            voters_agree(
                id,
                &told.iter().copied().collect(),
                &voters.iter().copied().collect(),
            )
        };
        assert!(!agree(1, &[3], &[1, 2, 3]), "one voter of three");
        assert!(agree(1, &[2, 3], &[1, 2, 3]));
        assert!(!agree(4, &[3], &[1, 2, 3]), "a learner, told by one voter");
        assert!(agree(4, &[1, 3], &[1, 2, 3]));
        assert!(!agree(1, &[2, 3], &[1, 2, 3, 4, 5]));
        assert!(agree(1, &[2, 3, 4], &[1, 2, 3, 4, 5]));
        assert!(!agree(1, &[7, 8, 9], &[1, 2, 3]), "nodes that do not vote");
        assert!(agree(1, &[2], &[1, 2]), "the only other voter");
        assert!(agree(4, &[2], &[]), "no membership yet");
    }

    #[tokio::test]
    async fn each_new_peer_that_answers_removed_wakes_the_watch_once() {
        let removal = Removal::new(false);
        let woken = || {
            let wait = Duration::from_millis(20);
            tokio::time::timeout(wait, removal.wake.notified())
        };
        for peer in [2, 3] {
            removal.told(peer);
            woken().await.expect("a new peer wakes the watch");
            removal.told(peer);
            assert!(woken().await.is_err(), "the same peer again does not");
        }
        assert_eq!(removal.told_by(), BTreeSet::from([2, 3]));
        assert!(!removal.is_removed(), "the watch, not the answer, sets it");
    }
}
