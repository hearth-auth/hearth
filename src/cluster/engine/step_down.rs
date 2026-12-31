use std::time::Duration;

use openraft::{RaftMetrics, ServerState};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use super::{ClusterEngine, ClusterError};
use crate::cluster::types::{HearthNode, HearthRaftConfig};

const STEP_DOWN_WAIT: Duration = Duration::from_secs(20);

const ROUND: Duration = Duration::from_millis(300);

const HAND_OVER_CALL: Duration = Duration::from_secs(1);

const FIRST_HEARTBEATS: u32 = 5;

const FIRST_HEARTBEAT_EVERY: Duration = Duration::from_millis(50);

struct SteppingDown<'a>(&'a watch::Sender<bool>);

impl<'a> SteppingDown<'a> {
    fn begin(flag: &'a watch::Sender<bool>) -> Option<Self> {
        (!flag.send_replace(true)).then_some(Self(flag))
    }
}

impl Drop for SteppingDown<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

impl ClusterEngine {
    pub async fn transfer_leadership(&self) -> Result<u64, ClusterError> {
        self.step_down_within(STEP_DOWN_WAIT).await
    }

    pub async fn step_down_before_stop(&self, wait: Duration) {
        let leads_others = self.raft_metrics().is_some_and(|m| {
            m.state == ServerState::Leader
                && m.membership_config.membership().voter_ids().count() > 1
        });
        if !leads_others {
            return;
        }
        match self.step_down_within(wait).await {
            Ok(leader) => info!(
                leader,
                "this node stops; another node leads the cluster now"
            ),
            Err(e) => warn!(
                error = %e,
                "this node stops as the leader; the cluster elects another one after the \
                 election timeout"
            ),
        }
    }

    async fn step_down_within(&self, wait: Duration) -> Result<u64, ClusterError> {
        let (Some(raft), Some(elections)) = (self.raft.as_ref(), self.elections.as_ref()) else {
            return Err(ClusterError::Raft(
                "transfer_leadership called on single-node engine".to_string(),
            ));
        };
        if raft.metrics().borrow().state != ServerState::Leader {
            return Err(ClusterError::NotLeader {
                leader_addr: self.current_leader_addr(),
            });
        }
        let _stepping_down = SteppingDown::begin(elections.stepping_down())
            .ok_or(ClusterError::StepDownInProgress)?;
        tokio::time::timeout(wait, self.hand_over(raft, elections.peers()))
            .await
            .unwrap_or_else(|_| {
                Err(ClusterError::Raft(format!(
                    "leadership step-down did not complete within {} s: no other voter took \
                     over. A voter must be reachable and hold the whole log to win an election; \
                     check /admin/cluster/status for unhealthy peers",
                    wait.as_secs()
                )))
            })
    }

    async fn hand_over(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        peers: &crate::cluster::network::NodeInfoClient,
    ) -> Result<u64, ClusterError> {
        let mut reports = raft.metrics();
        let mut chosen = Vec::new();
        loop {
            let report = reports.borrow_and_update().clone();
            let leads = report.state == ServerState::Leader;
            if let Some(leader) = report.current_leader.filter(|l| *l != report.id) {
                return Ok(leader);
            }
            if leads {
                chosen = successors(&report);
            }
            for (voter, addr) in &chosen {
                if let Err(e) = peers.take_leadership(*voter, addr, HAND_OVER_CALL).await {
                    debug!(voter = *voter, error = %e, "a voter did not take the leadership");
                }
            }
            let next_leader = async {
                loop {
                    if reports.changed().await.is_err() {
                        return Err(ClusterError::Raft(
                            "this node's Raft core stopped during the step-down".to_string(),
                        ));
                    }
                    let report = reports.borrow_and_update();
                    let replaced = report.current_leader.is_some_and(|l| l != report.id);
                    if replaced || (chosen.is_empty() && !successors(&report).is_empty()) {
                        return Ok(());
                    }
                }
            };
            if let Ok(ended) = tokio::time::timeout(ROUND, next_leader).await {
                ended?;
            }
        }
    }

    pub(super) async fn await_step_down(&self, deadline: tokio::time::Instant) -> bool {
        let Some(elections) = self.elections.as_ref() else {
            return true;
        };
        let mut flag = elections.stepping_down().subscribe();
        let ended = async {
            let _ = flag.wait_for(|stepping_down| !stepping_down).await;
        };
        tokio::time::timeout_at(deadline, ended).await.is_ok()
    }

    pub(super) fn is_stepping_down(&self) -> bool {
        self.elections
            .as_ref()
            .is_some_and(|elections| *elections.stepping_down().borrow())
    }

    pub(super) async fn campaign_for(&self, leader: u64) -> Result<(), String> {
        let raft = self.raft.as_ref().ok_or("Raft not initialised")?;
        if self.removal.as_ref().is_some_and(|r| r.is_removed()) {
            return Err("this node was removed from the cluster and does not campaign".to_string());
        }
        let known = raft.metrics().borrow().current_leader;
        if known.is_some_and(|known| known != leader) {
            return Err("the sender is not the leader this node knows".to_string());
        }
        info!(
            leader,
            "the leader steps down and asks this node to take over"
        );
        raft.trigger().elect().await.map_err(|e| e.to_string())
    }
}

fn successors(report: &RaftMetrics<u64, HearthNode>) -> Vec<(u64, String)> {
    let membership = report.membership_config.membership();
    let Some(replicated) = report.replication.as_ref() else {
        return Vec::new();
    };
    let voters: Vec<u64> = membership.voter_ids().collect();
    let mut caught_up: Vec<_> = voters
        .iter()
        .filter(|voter| **voter != report.id)
        .filter(|voter| {
            let matched = replicated.get(voter).copied().flatten();
            matched.map(|log| log.index) == report.last_log_index
        })
        .filter_map(|voter| Some((*voter, membership.get_node(voter)?.addr.clone())))
        .collect();
    let with_this_node_a_quorum = voters.len() / 2;
    let surplus = caught_up.len().checked_sub(with_this_node_a_quorum);
    caught_up.split_off(surplus.unwrap_or(caught_up.len()))
}

pub(super) fn send_first_heartbeats(raft: openraft::Raft<HearthRaftConfig>) {
    tokio::spawn(async move {
        for _ in 0..FIRST_HEARTBEATS {
            tokio::time::sleep(FIRST_HEARTBEAT_EVERY).await;
            if raft.trigger().heartbeat().await.is_err() {
                return;
            }
        }
    });
}
