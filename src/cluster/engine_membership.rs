//! Online membership changes on the leader (`cluster-membership-changes`
//! design decisions 6 and 7, tasks 2.4 to 2.6).
//!
//! Each call reads what the leader knows (its membership, the retired IDs,
//! which members acknowledged it, which learners are caught up), asks
//! [`plan_membership_change`] what to do, and runs the plan: retire the ID
//! the plan removes, then propose the membership change. A child module of
//! the engine, so it reads the engine's Raft handle and retired-ID set.
//!
//! Not on the hot path: an operator call.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openraft::error::{ChangeMembershipError, ClientWriteError, RaftError};
use openraft::raft::ClientWriteResponse;
use openraft::{ChangeMembers, RaftMetrics};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{info, warn};

use super::{ClusterEngine, ClusterError, ELECTION_TIMEOUT_MAX_MS};
use crate::cluster::membership_plan::{
    plan_membership_change, CurrentMembership, LeaderView, Leadership, MembershipRequest, NotReady,
    Plan, Readiness, Refusal,
};
use crate::cluster::network::PeerAcks;
use crate::cluster::types::{HearthNode, HearthRaftConfig, RaftCommand};

/// What a membership call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipChange {
    /// The request's target state already held: nothing was proposed.
    Unchanged,
    /// The change committed. For a voter change this is the uniform
    /// configuration, after the joint one.
    Committed {
        /// The log index of the membership entry that committed last.
        log_index: u64,
    },
}

/// How many entries a learner may trail the leader's last log index and
/// still count as caught up (design decision 6).
const CAUGHT_UP_ENTRIES: u64 = 100;

/// A member acknowledged the leader when it answered an `AppendEntries`
/// sent within this window: two election timeouts (design decision 7).
const ACK_WINDOW: Duration = Duration::from_millis(2 * ELECTION_TIMEOUT_MAX_MS);

/// How long a promote or replace waits for the second of the two metrics
/// reports that must both show the learner caught up. openraft reports
/// metrics at least once a heartbeat; a leader that reports nothing for an
/// election timeout cannot show a learner caught up.
const NEXT_REPORT_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

/// The leader-side state of membership changes. Absent in single-node mode.
pub(super) struct MembershipOps {
    /// Each peer's latest acknowledgement of this node as leader, recorded
    /// by the peer clients.
    acks: Arc<PeerAcks>,
    /// One change at a time on this node. The permit moves into the task
    /// that runs the change, so it is held until the change ends, even when
    /// the caller stopped waiting.
    permit: Arc<Semaphore>,
}

impl MembershipOps {
    /// The membership state of a node whose peer clients record `acks`.
    pub(super) fn new(acks: Arc<PeerAcks>) -> Self {
        Self {
            acks,
            permit: Arc::new(Semaphore::new(1)),
        }
    }
}

impl ClusterEngine {
    /// Adds `node_id`, at peer address `addr`, as a learner
    /// (`add_learner(.., blocking: false)`, design decision 6). Returns once
    /// the membership entry that adds it commits; the learner then catches
    /// up by log or by snapshot. An add of a member at the same address
    /// answers [`MembershipChange::Unchanged`].
    ///
    /// # Errors
    ///
    /// [`ClusterError::MembershipRefused`] when a refusal rule fails (design
    /// decision 7) or another change is running on this node;
    /// [`ClusterError::MembershipOutcomeUnknown`] when the change was
    /// proposed and its commit was not seen within `cluster.write_timeout_ms`
    /// or leadership changed during it.
    pub async fn add_learner(
        &self,
        node_id: u64,
        addr: String,
    ) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Add { node_id, addr })
            .await
    }

    /// Makes the learner `node_id` a voter (`AddVoterIds`, joint then
    /// uniform). Refused unless the learner is caught up on two metrics
    /// reports in a row. A voter answers [`MembershipChange::Unchanged`].
    ///
    /// # Errors
    ///
    /// As [`Self::add_learner`].
    pub async fn promote(&self, node_id: u64) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Promote { node_id })
            .await
    }

    /// Removes the voter or learner `node_id` and retires its ID: the ID is
    /// written to the retired set first, then `RemoveVoters` (joint then
    /// uniform) or `RemoveNodes` is proposed. A retired ID that is no longer
    /// a member answers [`MembershipChange::Unchanged`].
    ///
    /// # Errors
    ///
    /// As [`Self::add_learner`].
    pub async fn remove(&self, node_id: u64) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Remove { node_id })
            .await
    }

    /// Replaces the voter `dead` by the caught-up learner `new` in one joint
    /// change (`ReplaceAllVoters`), after retiring `dead` (design decision
    /// 6). Answers [`MembershipChange::Unchanged`] once `dead` is retired
    /// and gone and `new` is a voter.
    ///
    /// # Errors
    ///
    /// As [`Self::add_learner`].
    pub async fn replace(&self, dead: u64, new: u64) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Replace { dead, new })
            .await
    }

    /// Plans `request` and runs the plan. The plan runs in its own task:
    /// openraft drives a voter change's second step (the uniform
    /// configuration) from the caller's future, so a caller that stops
    /// waiting must not leave the cluster joint.
    async fn change_membership(
        &self,
        request: MembershipRequest,
    ) -> Result<MembershipChange, ClusterError> {
        let (Some(raft), Some(ops)) = (self.raft.as_ref(), self.membership.as_ref()) else {
            return Err(ClusterError::Raft(
                "membership changes need cluster mode".to_string(),
            ));
        };
        let Ok(permit) = Arc::clone(&ops.permit).try_acquire_owned() else {
            return Err(ClusterError::MembershipRefused(Refusal::InProgress));
        };
        let leadership = leadership(raft, &ops.acks, &request).await;
        let leadership = self.preflight(&request, leadership).await;
        let retired = self
            .retired
            .as_ref()
            .map_or_else(BTreeSet::new, |r| (*r.load()).clone());
        let (membership, committed) = raft
            .with_raft_state(|st| {
                let effective = st.membership_state.effective();
                (
                    effective.membership().clone(),
                    effective.log_id() == st.membership_state.committed().log_id(),
                )
            })
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?;
        let current = CurrentMembership {
            membership: &membership,
            committed,
        };
        let plan = plan_membership_change(&current, &leadership, &retired, &request)
            .map_err(ClusterError::MembershipRefused)?;
        if plan == Plan::Unchanged {
            return Ok(MembershipChange::Unchanged);
        }
        info!(?request, ?plan, "membership change: proposing");

        let task = tokio::spawn(run_plan(raft.clone(), plan, permit));
        let timeout_ms = u64::try_from(self.write_timeout.as_millis()).unwrap_or(u64::MAX);
        match tokio::time::timeout(self.write_timeout, task).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(join)) => Err(ClusterError::Raft(format!(
                "the membership change task failed: {join}"
            ))),
            Err(_) => {
                warn!(
                    ?request,
                    timeout_ms, "membership change: not committed within the write bound"
                );
                Err(ClusterError::MembershipOutcomeUnknown {
                    reason: format!("its commit was not seen within {timeout_ms} ms"),
                })
            }
        }
    }
}

/// What the node knows about leadership, for the planner: on the leader, the
/// members that acknowledged it within [`ACK_WINDOW`] and, for a promote or
/// a replace, each learner's readiness.
async fn leadership(
    raft: &openraft::Raft<HearthRaftConfig>,
    acks: &PeerAcks,
    request: &MembershipRequest,
) -> Leadership {
    let mut reports = raft.metrics();
    let first = reports.borrow_and_update().clone();
    if !first.state.is_leader() {
        return Leadership::Follower {
            leader: first.current_leader,
        };
    }
    // A process that started less than one window ago counts no ack.
    let since = Instant::now()
        .checked_sub(ACK_WINDOW)
        .unwrap_or_else(Instant::now);
    let mut acknowledged = acks.acknowledged_since(&first.vote, since);
    acknowledged.insert(first.id);
    let learners = match request {
        MembershipRequest::Promote { .. } | MembershipRequest::Replace { .. } => {
            let next = match tokio::time::timeout(NEXT_REPORT_WAIT, reports.changed()).await {
                Ok(Ok(())) => Some(reports.borrow_and_update().clone()),
                Ok(Err(_)) | Err(_) => None,
            };
            readiness(&first, next.as_ref())
        }
        MembershipRequest::Add { .. } | MembershipRequest::Remove { .. } => BTreeMap::new(),
    };
    Leadership::Leader(LeaderView {
        leader_id: first.id,
        acknowledged,
        learners,
    })
}

/// Each learner's readiness: caught up on `first` and on the report after it
/// (design decision 6). Without a second report, none is ready.
///
/// A caught-up learner is ready here; the preflight (decision 3,
/// `engine_preflight.rs`) then asks the learner a promote or a replace
/// would make a voter.
fn readiness(
    first: &RaftMetrics<u64, HearthNode>,
    next: Option<&RaftMetrics<u64, HearthNode>>,
) -> BTreeMap<u64, Readiness> {
    first
        .membership_config
        .membership()
        .learner_ids()
        .map(|id| {
            let ready = is_caught_up(first, id) && next.is_some_and(|m| is_caught_up(m, id));
            let readiness = if ready {
                Readiness::Ready
            } else {
                Readiness::NotReady(NotReady::NotCaughtUp)
            };
            (id, readiness)
        })
        .collect()
}

/// Whether the leader's report shows learner `id` within
/// [`CAUGHT_UP_ENTRIES`] of its last log index. A learner the leader has
/// matched nothing on yet is not caught up, however short the log.
fn is_caught_up(report: &RaftMetrics<u64, HearthNode>, id: u64) -> bool {
    let matched = report
        .replication
        .as_ref()
        .and_then(|r| r.get(&id))
        .and_then(|log_id| log_id.map(|l| l.index));
    let last = report.last_log_index.unwrap_or(0);
    matched.is_some_and(|m| last.saturating_sub(m) <= CAUGHT_UP_ENTRIES)
}

/// Runs an accepted plan on the leader: retires the ID it removes, then
/// proposes the membership change. Holds `_permit` until it ends.
async fn run_plan(
    raft: openraft::Raft<HearthRaftConfig>,
    plan: Plan,
    _permit: OwnedSemaphorePermit,
) -> Result<MembershipChange, ClusterError> {
    if let Some(node_id) = plan.retires() {
        let retire = RaftCommand::RetireNode {
            leader_timestamp: ClusterEngine::leader_timestamp_now(),
            node_id,
        };
        raft.client_write(retire).await.map_err(retire_failed)?;
        info!(node_id, "membership change: node ID retired");
    }
    let proposed = match plan {
        Plan::Unchanged => return Ok(MembershipChange::Unchanged),
        Plan::AddLearner { node_id, node } => raft.add_learner(node_id, node, false).await,
        Plan::RemoveLearner { node_id } => {
            raft.change_membership(ChangeMembers::RemoveNodes(BTreeSet::from([node_id])), false)
                .await
        }
        Plan::ChangeVoters(change) => raft.change_membership(change.change_members(), false).await,
    };
    let resp: ClientWriteResponse<HearthRaftConfig> = proposed.map_err(change_failed)?;
    info!(
        log_index = resp.log_id.index,
        "membership change: committed"
    );
    Ok(MembershipChange::Committed {
        log_index: resp.log_id.index,
    })
}

/// The answer for a retire write that failed. openraft refused it before it
/// entered the log when this node no longer leads; anything else is a Raft
/// failure. A retire whose outcome is unknown is harmless: it only blocks
/// re-adding the ID (design decision 6).
fn retire_failed(e: RaftError<u64, ClientWriteError<u64, HearthNode>>) -> ClusterError {
    match e {
        RaftError::APIError(ClientWriteError::ForwardToLeader(fwd)) => {
            ClusterError::MembershipRefused(fwd.leader_id.map_or(Refusal::Unavailable, |id| {
                Refusal::NotLeader { leader_id: id }
            }))
        }
        other => ClusterError::Raft(other.to_string()),
    }
}

/// The answer for a membership change that failed. openraft checks a
/// change in progress before it proposes anything; a lost leadership can
/// come after the joint entry was proposed, or after it committed, so its
/// outcome is unknown.
fn change_failed(e: RaftError<u64, ClientWriteError<u64, HearthNode>>) -> ClusterError {
    match e {
        RaftError::APIError(ClientWriteError::ChangeMembershipError(
            ChangeMembershipError::InProgress(_),
        )) => ClusterError::MembershipRefused(Refusal::InProgress),
        RaftError::APIError(ClientWriteError::ForwardToLeader(_)) => {
            ClusterError::MembershipOutcomeUnknown {
                reason: "this node stopped leading during the change".to_string(),
            }
        }
        other => ClusterError::Raft(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::{LeaderId, LogId, Membership, StoredMembership};

    fn log_id(index: u64) -> LogId<u64> {
        LogId::new(LeaderId::new(1, 1), index)
    }

    /// A leader's report: voters `{1,2,3}`, learner `4`, the last log index
    /// `last`, and learner 4 matched at `matched`.
    fn report(last: u64, matched: Option<u64>) -> RaftMetrics<u64, HearthNode> {
        let node = |n: u64| HearthNode {
            addr: format!("10.0.0.{n}:8421"),
        };
        let membership = Membership::new(
            vec![BTreeSet::from([1, 2, 3])],
            (1..=4).map(|n| (n, node(n))).collect::<BTreeMap<_, _>>(),
        );
        let mut m = RaftMetrics::new_initial(1);
        m.last_log_index = Some(last);
        m.membership_config = Arc::new(StoredMembership::new(Some(log_id(1)), membership));
        m.replication = Some(
            [
                (2, Some(log_id(last))),
                (3, Some(log_id(last))),
                (4, matched.map(log_id)),
            ]
            .into_iter()
            .collect(),
        );
        m
    }

    /// Design decision 6: a learner is ready when its matched index is
    /// within 100 entries of the leader's last log index on two reports in
    /// a row.
    #[test]
    fn a_learner_is_ready_when_caught_up_on_two_reports_in_a_row() {
        let ready = BTreeMap::from([(4, Readiness::Ready)]);
        let not = BTreeMap::from([(4, Readiness::NotReady(NotReady::NotCaughtUp))]);
        let near = report(500, Some(400));
        let far = report(500, Some(399));
        assert_eq!(readiness(&near, Some(&near)), ready, "100 behind, twice");
        assert_eq!(readiness(&far, Some(&near)), not, "101 behind first");
        assert_eq!(readiness(&near, Some(&far)), not, "101 behind second");
        assert_eq!(readiness(&near, None), not, "no second report");
        let unmatched = report(5, None);
        assert_eq!(
            readiness(&unmatched, Some(&unmatched)),
            not,
            "a learner matched on nothing is not caught up"
        );
    }
}
