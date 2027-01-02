use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use openraft::{RaftMetrics, ServerState};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use super::elections::Elections;
use super::{ClusterEngine, ClusterError};
use crate::cluster::types::{HearthNode, HearthRaftConfig};

const STEP_DOWN_WAIT: Duration = Duration::from_secs(20);

const FIRST_ROUND: Duration = Duration::from_millis(300);

const FIRST_CANDIDATE_TRIES: u32 = 2;

const HAND_OVER_CALL: Duration = Duration::from_secs(1);

const LAST_PROPOSALS: Duration = Duration::from_secs(2);

const FIRST_HEARTBEATS: u32 = 5;

const FIRST_HEARTBEAT_EVERY: Duration = Duration::from_millis(50);

struct SteppingDown<'a>(&'a watch::Sender<bool>);

impl<'a> SteppingDown<'a> {
    fn begin(flag: &'a watch::Sender<bool>) -> Option<Self> {
        (!flag.send_replace(true)).then(|| Self(flag))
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
        tokio::time::timeout(wait, self.hand_over(raft, elections))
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
        elections: &Elections,
    ) -> Result<u64, ClusterError> {
        self.last_proposals_end().await;
        let mut reports = raft.metrics();
        let mut waits = false;
        let mut asked = BTreeSet::new();
        let mut candidates: VecDeque<(u64, String)> = VecDeque::new();
        let mut tries = 0;
        let mut max_tries = FIRST_CANDIDATE_TRIES;
        let mut round = FIRST_ROUND;
        loop {
            let report = reports.borrow_and_update().clone();
            if let Some(leader) = report.current_leader.filter(|l| *l != report.id) {
                return Ok(leader);
            }
            let led = report.state == ServerState::Leader;
            let needed = helpers_needed(&report);
            let mut committed = None;
            if led {
                committed = committed_index(raft).await?;
                let others = other_voters(&report, &elections.acks().latest(&report.vote));
                let able = caught_up(&report, &others, committed);
                waits = able.len() < needed;
                if !waits {
                    let released = release_leases(elections, &able, needed, &mut asked).await;
                    let rest = others.iter().filter(|other| !released.contains(other));
                    candidates = released.iter().chain(rest).cloned().collect();
                    tries = 1;
                    let _ = raft.trigger().heartbeat().await;
                }
            } else {
                if tries == max_tries && !candidates.is_empty() {
                    candidates.rotate_left(1);
                    tries = 0;
                    max_tries += 1;
                }
                for _ in 0..candidates.len() {
                    let (voter, addr) = &candidates[0];
                    if ask_to_take_over(elections, *voter, addr).await {
                        tries += 1;
                        break;
                    }
                    candidates.rotate_left(1);
                    tries = 0;
                }
            }
            let can_go_on = async {
                loop {
                    if reports.changed().await.is_err() {
                        return Err(ClusterError::Raft(
                            "this node's Raft core stopped during the step-down".to_string(),
                        ));
                    }
                    let report = reports.borrow_and_update();
                    let replaced = report.current_leader.is_some_and(|l| l != report.id);
                    let deposed = led && report.state != ServerState::Leader;
                    let now_enough = || {
                        let others = other_voters(&report, &BTreeMap::new());
                        caught_up(&report, &others, committed).len() >= needed
                    };
                    if replaced || deposed || (waits && now_enough()) {
                        return Ok(());
                    }
                }
            };
            match tokio::time::timeout(round, can_go_on).await {
                Ok(ended) => ended?,
                Err(_) => round *= 2,
            }
        }
    }

    async fn last_proposals_end(&self) {
        if let Some(forwarding) = self.forwarding.as_ref() {
            let all = forwarding.proposals.acquire_many(forwarding.all_proposals);
            if tokio::time::timeout(LAST_PROPOSALS, all).await.is_err() {
                debug!("writes from before the step-down are still under way");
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
        if known.is_some() && known == self.self_node_id {
            return Ok(());
        }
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

async fn release_leases(
    elections: &Elections,
    able: &[(u64, String)],
    needed: usize,
    asked: &mut BTreeSet<u64>,
) -> Vec<(u64, String)> {
    if able.iter().all(|(voter, _)| asked.contains(voter)) {
        asked.clear();
    }
    let mut released = Vec::new();
    for (voter, addr) in able {
        if released.len() < needed
            && asked.insert(*voter)
            && ask_to_take_over(elections, *voter, addr).await
        {
            released.push((*voter, addr.clone()));
        }
    }
    released.sort_unstable_by(|a, b| b.cmp(a));
    released
}

async fn ask_to_take_over(elections: &Elections, voter: u64, addr: &str) -> bool {
    let asked = elections
        .peers()
        .take_leadership(voter, addr, HAND_OVER_CALL)
        .await;
    asked
        .inspect_err(|e| debug!(voter, error = %e, "a voter did not take the leadership"))
        .is_ok()
}

async fn committed_index(
    raft: &openraft::Raft<HearthRaftConfig>,
) -> Result<Option<u64>, ClusterError> {
    raft.with_raft_state(|state| state.committed.map(|log| log.index))
        .await
        .map_err(|e| ClusterError::Raft(e.to_string()))
}

fn helpers_needed(report: &RaftMetrics<u64, HearthNode>) -> usize {
    report.membership_config.membership().voter_ids().count() / 2
}

fn other_voters(
    report: &RaftMetrics<u64, HearthNode>,
    acks: &BTreeMap<u64, Instant>,
) -> Vec<(u64, String)> {
    let membership = report.membership_config.membership();
    let mut others: Vec<_> = membership
        .voter_ids()
        .filter(|voter| *voter != report.id)
        .filter_map(|voter| Some((voter, membership.get_node(&voter)?.addr.clone())))
        .collect();
    others.sort_by_key(|(voter, _)| std::cmp::Reverse(acks.get(voter).copied()));
    others
}

pub(super) fn caught_up(
    report: &RaftMetrics<u64, HearthNode>,
    voters: &[(u64, String)],
    committed: Option<u64>,
) -> Vec<(u64, String)> {
    let Some(replicated) = report.replication.as_ref() else {
        return Vec::new();
    };
    let last_log = report.last_log_index.max(committed);
    let holds_all = |voter: &u64| {
        let matched = replicated.get(voter).copied().flatten();
        matched.map(|log| log.index) >= last_log
    };
    let able = voters.iter().filter(|(voter, _)| holds_all(voter));
    able.cloned().collect()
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
