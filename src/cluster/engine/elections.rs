use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openraft::{RaftMetrics, ServerState};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info};

use super::ELECTION_TIMEOUT_MAX_MS;
use crate::cluster::network::{NodeInfoClient, NodeInfoFailure, PeerAcks};
use crate::cluster::read_gate::ReadGate;
use crate::cluster::removal::Removal;
use crate::cluster::types::{HearthNode, HearthRaftConfig};
use crate::metrics::ClusterState;

const LEADER_LEASE_MS: u64 = ELECTION_TIMEOUT_MAX_MS;

const TICK: Duration = Duration::from_millis(250);

const ASK_WAIT: Duration = Duration::from_secs(1);

const ASK_AGAIN_AFTER: Duration = Duration::from_millis(500);

const NEVER: u64 = u64::MAX;

pub(super) struct Elections {
    raft: openraft::Raft<HearthRaftConfig>,
    gate: Arc<ReadGate>,
    heard_ms: AtomicU64,
    stepping_down: watch::Sender<bool>,
    removal: Arc<Removal>,
    peers: Arc<NodeInfoClient>,
    acks: Arc<PeerAcks>,
}

impl Elections {
    pub(super) fn start(
        raft: &openraft::Raft<HearthRaftConfig>,
        gate: &Arc<ReadGate>,
        removal: &Arc<Removal>,
        peers: NodeInfoClient,
        acks: Arc<PeerAcks>,
    ) -> Arc<Self> {
        let elections = Arc::new(Self {
            raft: raft.clone(),
            gate: Arc::clone(gate),
            heard_ms: AtomicU64::new(NEVER),
            stepping_down: watch::Sender::new(false),
            removal: Arc::clone(removal),
            peers: Arc::new(peers),
            acks,
        });
        tokio::spawn(Arc::clone(&elections).allow_when_no_leader());
        elections
    }

    pub(super) fn peers(&self) -> &NodeInfoClient {
        &self.peers
    }

    pub(super) fn acks(&self) -> &PeerAcks {
        &self.acks
    }

    pub(super) fn stepping_down(&self) -> &watch::Sender<bool> {
        &self.stepping_down
    }

    pub(super) fn heard_from_leader(&self, leader_quorum_ack_age_ms: Option<u64>) {
        if leader_quorum_ack_age_ms.is_some_and(|age| age <= LEADER_LEASE_MS) {
            self.heard_ms.store(self.gate.now_ms(), Ordering::Release);
        }
    }

    pub(super) fn has_leader(&self) -> bool {
        self.has_leader_in(&self.raft.metrics().borrow())
    }

    fn has_leader_in(&self, report: &RaftMetrics<u64, HearthNode>) -> bool {
        let since = |age: Option<u64>| age.is_some_and(|age| age <= LEADER_LEASE_MS);
        if !report.vote.is_committed() {
            false
        } else if report.state == ServerState::Leader {
            !*self.stepping_down.borrow() && since(self.gate.quorum_ack_age_ms())
        } else {
            let heard = self.heard_ms.load(Ordering::Acquire);
            since((heard != NEVER).then(|| self.gate.now_ms().saturating_sub(heard)))
        }
    }

    async fn allow_when_no_leader(self: Arc<Self>) {
        let reports = self.raft.metrics();
        let mut ticks = tokio::time::interval(TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut allowed = false;
        loop {
            ticks.tick().await;
            if reports.has_changed().is_err() {
                return;
            }
            let report = reports.borrow().clone();
            let has_leader = self.has_leader_in(&report);
            self.export(&report, has_leader);
            let id = report.id;
            let membership = report.membership_config.membership();
            let votes = membership.voter_ids().any(|voter| voter == id);
            let may_campaign =
                votes && !has_leader && !self.removal.is_removed() && !*self.stepping_down.borrow();
            let asked = may_campaign && membership.voter_ids().count() > 1;
            let now_allowed = may_campaign
                && self
                    .majority_has_no_leader(
                        id,
                        membership.get_joint_config(),
                        membership.nodes().map(|(id, node)| (*id, node)).collect(),
                    )
                    .await;
            self.raft.runtime_config().elect(now_allowed);
            if now_allowed && !allowed {
                info!(
                    node_id = id,
                    "a majority of the voters has no leader; this node may start an election"
                );
            }
            allowed = now_allowed;
            if asked && !allowed {
                tokio::time::sleep(ASK_AGAIN_AFTER).await;
            }
        }
    }

    async fn majority_has_no_leader(
        &self,
        id: u64,
        configs: &[BTreeSet<u64>],
        nodes: BTreeMap<u64, &HearthNode>,
    ) -> bool {
        let mut without = BTreeSet::from([id]);
        let mut asked = JoinSet::new();
        for voter in configs.iter().flatten().filter(|voter| **voter != id) {
            let Some(addr) = nodes.get(voter).map(|node| node.addr.clone()) else {
                continue;
            };
            let (voter, peers) = (*voter, Arc::clone(&self.peers));
            asked.spawn(async move {
                let answer = peers.has_leader(voter, &addr, ASK_WAIT).await;
                (voter, answer)
            });
        }
        while !majority_of_each(configs, &without) {
            match asked.join_next().await {
                Some(Ok((voter, answer))) if allows_an_election(&answer) => {
                    without.insert(voter);
                }
                Some(Ok((voter, answer))) => {
                    debug!(node_id = id, voter, ?answer, "no election on this answer");
                }
                Some(Err(_)) => {}
                None => return false,
            }
        }
        true
    }

    fn export(&self, report: &RaftMetrics<u64, HearthNode>, has_leader: bool) {
        let leads = has_leader && report.state == ServerState::Leader;
        let voters: BTreeSet<u64> = report.membership_config.membership().voter_ids().collect();
        let silent = if leads {
            let acks = self.acks.latest(&report.vote);
            voters
                .iter()
                .filter(|voter| **voter != report.id)
                .filter(|voter| !acks.get(voter).is_some_and(|at| is_recent(*at)))
                .count()
        } else {
            0
        };
        crate::metrics::metrics().set_cluster_state(&ClusterState {
            leads,
            has_leader,
            term: report.current_term,
            last_log_index: report.last_log_index.unwrap_or(0),
            applied_index: report.last_applied.map_or(0, |applied| applied.index),
            voters: voters.len(),
            silent_voters: silent,
        });
    }
}

fn is_recent(at: Instant) -> bool {
    at.elapsed() <= Duration::from_millis(LEADER_LEASE_MS)
}

fn allows_an_election(answer: &Result<bool, NodeInfoFailure>) -> bool {
    matches!(answer, Ok(false) | Err(NodeInfoFailure::Unsupported))
}

fn majority_of_each(configs: &[BTreeSet<u64>], nodes: &BTreeSet<u64>) -> bool {
    configs
        .iter()
        .all(|config| config.intersection(nodes).count() * 2 > config.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_voter_of_an_older_release_does_not_block_an_election() {
        assert!(allows_an_election(&Ok(false)));
        assert!(allows_an_election(&Err(NodeInfoFailure::Unsupported)));
        assert!(!allows_an_election(&Ok(true)));
        assert!(!allows_an_election(&Err(NodeInfoFailure::NoAnswer(
            "no route".to_string()
        ))));
    }

    #[test]
    fn an_election_needs_a_majority_of_each_configuration() {
        let set = |ids: &[u64]| ids.iter().copied().collect::<BTreeSet<u64>>();
        assert!(majority_of_each(&[set(&[1])], &set(&[1])));
        assert!(!majority_of_each(&[set(&[1, 2])], &set(&[1])));
        assert!(!majority_of_each(&[set(&[1, 2, 3])], &set(&[1, 9])));
        assert!(majority_of_each(&[set(&[1, 2, 3])], &set(&[1, 3])));
        let joint = [set(&[1, 2, 3]), set(&[1, 4, 5])];
        assert!(!majority_of_each(&joint, &set(&[1, 2, 3])));
        assert!(majority_of_each(&joint, &set(&[1, 2, 4])));
    }
}
