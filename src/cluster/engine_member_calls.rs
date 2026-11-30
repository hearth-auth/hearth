//! The admin API's membership calls (`cluster-membership-changes` design
//! decision 1, task 3.1): read the membership, and make a change and answer
//! the membership after it.
//!
//! A child module of the engine, so it reads the engine's Raft handle,
//! retired-ID set and peer acknowledgements. Not on the hot path: an
//! operator call.

use std::collections::BTreeMap;
use std::time::Instant;

use super::{ClusterEngine, ClusterError, MembershipChange};
use crate::cluster::members::{MemberRole, MemberView, MembersView};
use crate::cluster::membership_plan::{MembershipRequest, Refusal};

impl ClusterEngine {
    /// The membership as the leader sees it: each voter and learner with
    /// its address, matched index, lag and last contact, the voter sets
    /// (two while joint), and the retired IDs (`GET /admin/cluster/members`).
    ///
    /// # Errors
    ///
    /// [`ClusterError::MembershipRefused`] with [`Refusal::NotLeader`] or
    /// [`Refusal::Unavailable`] on a node that does not lead;
    /// [`ClusterError::Raft`] in single-node mode or when this node's Raft
    /// core has stopped.
    pub async fn members(&self) -> Result<MembersView, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(no_cluster)?;
        let metrics = raft.metrics().borrow().clone();
        if !metrics.state.is_leader() {
            return Err(ClusterError::MembershipRefused(
                metrics
                    .current_leader
                    .map_or(Refusal::Unavailable, |leader_id| Refusal::NotLeader {
                        leader_id,
                    }),
            ));
        }
        self.members_view().await
    }

    /// Makes the membership change `request` (see [`Self::add_learner`],
    /// [`Self::promote`], [`Self::remove`] and [`Self::replace`]) and
    /// answers what it did and the membership after it.
    ///
    /// # Errors
    ///
    /// As [`Self::add_learner`].
    pub async fn change_members(
        &self,
        request: MembershipRequest,
    ) -> Result<(MembershipChange, MembersView), ClusterError> {
        let change = self.change_membership(request).await?;
        Ok((change, self.members_view().await?))
    }

    /// The membership as this node sees it. The effective membership is
    /// read from the Raft core, so a change that has just committed is in
    /// it; matched indexes and acknowledgements are known on the leader
    /// only.
    async fn members_view(&self) -> Result<MembersView, ClusterError> {
        let (Some(raft), Some(ops)) = (self.raft.as_ref(), self.membership.as_ref()) else {
            return Err(no_cluster());
        };
        let membership = raft
            .with_raft_state(|st| st.membership_state.effective().membership().clone())
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?;
        let metrics = raft.metrics().borrow().clone();
        let leads = metrics.state.is_leader();
        let acks = if leads {
            ops.acks().latest(&metrics.vote)
        } else {
            BTreeMap::new()
        };
        let now = Instant::now();
        let last = metrics.last_log_index.unwrap_or(0);
        let member = |node_id: u64, role: MemberRole| {
            let (matched_index, last_contact_ms) = if leads && node_id == metrics.id {
                (Some(last), Some(0))
            } else {
                let matched = metrics
                    .replication
                    .as_ref()
                    .and_then(|r| r.get(&node_id))
                    .and_then(|log_id| log_id.map(|l| l.index));
                let contact = acks.get(&node_id).map(|at| {
                    u64::try_from(now.saturating_duration_since(*at).as_millis())
                        .unwrap_or(u64::MAX)
                });
                (matched, contact)
            };
            MemberView {
                node_id,
                address: membership
                    .get_node(&node_id)
                    .map(|n| n.addr.clone())
                    .unwrap_or_default(),
                role,
                matched_index,
                lag: matched_index.map(|m| last.saturating_sub(m)),
                last_contact_ms,
            }
        };
        let voters = membership
            .voter_ids()
            .map(|id| member(id, MemberRole::Voter))
            .collect();
        let learners = membership
            .learner_ids()
            .map(|id| member(id, MemberRole::Learner))
            .collect();
        let voter_sets = membership
            .get_joint_config()
            .iter()
            .map(|set| set.iter().copied().collect())
            .collect();
        let retired = self
            .retired
            .as_ref()
            .map(|r| r.load().iter().copied().collect())
            .unwrap_or_default();
        Ok(MembersView {
            leader_id: metrics.current_leader,
            voters,
            learners,
            voter_sets,
            retired,
        })
    }
}

/// The answer of a membership call in single-node mode.
fn no_cluster() -> ClusterError {
    ClusterError::Raft("membership calls need cluster mode".to_string())
}
