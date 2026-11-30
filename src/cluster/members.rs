//! The cluster membership as the admin API shows it
//! (`cluster-membership-changes` design decision 1, task 3.1).
//!
//! `GET /admin/cluster/members` answers the leader's [`MembersView`]: only
//! the leader knows how far each member has matched its log and when each
//! last acknowledged it. A membership change answers the view after it.
//!
//! Not on the hot path: an operator call.

use serde::{Deserialize, Serialize};

/// A member's role in the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberRole {
    /// Votes and counts towards every quorum.
    Voter,
    /// Receives the log and counts towards no quorum.
    Learner,
}

/// One member, as a node sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    /// Its Raft node ID.
    pub node_id: u64,
    /// Its peer address, as the other members dial it.
    pub address: String,
    /// Voter or learner.
    pub role: MemberRole,
    /// The last log index the leader knows the member holds. `None` on a
    /// node that does not lead, and until the leader has matched one.
    pub matched_index: Option<u64>,
    /// How many entries the member trails the leader's last log index.
    /// `None` when `matched_index` is.
    pub lag: Option<u64>,
    /// Milliseconds since the member last acknowledged the leader: since
    /// the leader sent the latest `AppendEntries` the member answered in
    /// the leader's current term. `0` for the leader itself; `None` on a
    /// node that does not lead, and for a member that has not answered in
    /// this term.
    pub last_contact_ms: Option<u64>,
}

/// The membership, as a node sees it. Complete on the leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembersView {
    /// The leader this node knows of: itself on the leader.
    pub leader_id: Option<u64>,
    /// The voters, by ascending node ID. While the configuration is joint,
    /// the voters of both sets.
    pub voters: Vec<MemberView>,
    /// The learners, by ascending node ID.
    pub learners: Vec<MemberView>,
    /// The configuration's voter sets, each by ascending node ID: one, or
    /// two while a voter change is in its joint phase (the old set first).
    pub voter_sets: Vec<Vec<u64>>,
    /// Every retired node ID, ascending. A retired ID is never reused.
    pub retired: Vec<u64>,
}

impl MembersView {
    /// Whether a voter change is in its joint phase.
    #[must_use]
    pub fn is_joint(&self) -> bool {
        self.voter_sets.len() > 1
    }

    /// The member `node_id`, voter or learner.
    #[must_use]
    pub fn member(&self, node_id: u64) -> Option<&MemberView> {
        self.voters
            .iter()
            .chain(&self.learners)
            .find(|m| m.node_id == node_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(node_id: u64, role: MemberRole) -> MemberView {
        MemberView {
            node_id,
            address: format!("10.0.0.{node_id}:8421"),
            role,
            matched_index: None,
            lag: None,
            last_contact_ms: None,
        }
    }

    #[test]
    fn a_view_finds_voters_and_learners_and_knows_when_it_is_joint() {
        let mut view = MembersView {
            leader_id: Some(1),
            voters: vec![member(1, MemberRole::Voter), member(2, MemberRole::Voter)],
            learners: vec![member(4, MemberRole::Learner)],
            voter_sets: vec![vec![1, 2]],
            retired: vec![3],
        };
        assert_eq!(view.member(2).map(|m| m.role), Some(MemberRole::Voter));
        assert_eq!(view.member(4).map(|m| m.role), Some(MemberRole::Learner));
        assert_eq!(view.member(3), None);
        assert!(!view.is_joint());
        view.voter_sets.push(vec![1, 2, 4]);
        assert!(view.is_joint());
    }
}
