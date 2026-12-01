//! The cluster membership as the admin API shows it
//! (`cluster-membership-changes` design decision 1, task 3.1).
//!
//! `GET /admin/cluster/members` answers the leader's [`MembersView`]: only
//! the leader knows how far each member has matched its log and when each
//! last acknowledged it. A membership change answers the view after it.
//!
//! A follower forwards each call to the leader over the
//! `ForwardMembershipChange` peer RPC: a [`MembersCall`] there, a
//! [`ForwardedMembersOutcome`] back, each CBOR-encoded.
//!
//! Not on the hot path: an operator call.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::cluster::membership_plan::{MembershipRequest, Refusal};
use crate::cluster::MembershipChange;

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

/// One `/admin/cluster/members` call, as a follower forwards it to the
/// leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembersCall {
    /// `GET /admin/cluster/members`.
    List,
    /// A membership change.
    Change {
        /// The change.
        request: MembershipRequest,
        /// Who asked for it: the user ID the leader audits it under (task
        /// 3.3). The leader trusts the forwarding peer for it, as it
        /// trusts a forwarded write.
        caller: String,
    },
}

/// A membership change that committed, for the audit log (task 3.3). The
/// leader writes one for each change an operator's call made, once it
/// commits; a call whose target state already held writes none. A leader
/// that finishes a joint configuration a previous leader left writes one
/// too (design decision 8, owner decision 2026-11-30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipAudit {
    /// Who made the change.
    pub origin: ChangeOrigin,
    /// The change.
    pub request: MembershipRequest,
    /// The log index of the membership entry that committed last.
    pub log_index: u64,
}

/// Who made a committed membership change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeOrigin {
    /// An operator's call, on this leader or forwarded to it.
    Call {
        /// The caller's user ID.
        caller: String,
    },
    /// This leader, on its own: it finished the joint configuration a
    /// previous leader left, whose call answered that its outcome is
    /// unknown (design decision 8). No caller.
    Finisher {
        /// The voter set the finishing entry committed.
        voters: BTreeSet<u64>,
    },
}

/// The leader's answer to a forwarded [`MembersCall`]. Every refusal the
/// leader decides on travels in it; only a transport failure does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardedMembersOutcome {
    /// The call ran: what a change did (`None` for a [`MembersCall::List`]),
    /// and the membership after it.
    Done {
        /// What the change did.
        change: Option<MembershipChange>,
        /// The leader's view of the membership after it.
        view: MembersView,
    },
    /// The leader's planner refused the change; nothing was proposed.
    Refused(Refusal),
    /// The receiver does not lead; nothing was proposed. Carries the leader
    /// it knows of, for one retry there. A receiver that knows of no leader
    /// answers [`Refusal::Unavailable`].
    NotLeader {
        /// The leader the receiver knows of.
        leader_id: u64,
    },
    /// The change was proposed and its commit was not confirmed in time.
    Unknown {
        /// Why its outcome is unknown.
        reason: String,
    },
    /// The call failed before it proposed anything, or the leader could
    /// not read the membership after it.
    Failed {
        /// Why.
        reason: String,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::cluster::membership_plan::NotReady;
    use crate::cluster::wire;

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

    /// 3.2: each call and each outcome a follower and the leader exchange
    /// over `ForwardMembershipChange` comes back from the wire as it went.
    #[test]
    fn each_forwarded_call_and_outcome_survives_the_wire() {
        let view = MembersView {
            leader_id: Some(1),
            voters: vec![MemberView {
                matched_index: Some(42),
                lag: Some(0),
                last_contact_ms: Some(0),
                ..member(1, MemberRole::Voter)
            }],
            learners: vec![member(4, MemberRole::Learner)],
            voter_sets: vec![vec![1]],
            retired: vec![3],
        };
        let calls = [
            MembersCall::List,
            MembersCall::Change {
                request: MembershipRequest::Add {
                    node_id: 4,
                    addr: "10.0.0.4:8421".to_string(),
                },
                caller: "operator".to_string(),
            },
            MembersCall::Change {
                request: MembershipRequest::Promote { node_id: 4 },
                caller: "operator".to_string(),
            },
            MembersCall::Change {
                request: MembershipRequest::Remove { node_id: 4 },
                caller: "operator".to_string(),
            },
            MembersCall::Change {
                request: MembershipRequest::Replace { dead: 2, new: 4 },
                caller: "operator".to_string(),
            },
        ];
        for call in calls {
            let back: MembersCall = wire::decode(&wire::encode(&call).unwrap()).unwrap();
            assert_eq!(back, call);
        }
        let outcomes = [
            ForwardedMembersOutcome::Done {
                change: Some(MembershipChange::Committed { log_index: 9 }),
                view: view.clone(),
            },
            ForwardedMembersOutcome::Done {
                change: Some(MembershipChange::Unchanged),
                view: view.clone(),
            },
            ForwardedMembersOutcome::Done { change: None, view },
            ForwardedMembersOutcome::Refused(Refusal::LearnerNotReady(NotReady::KekMismatch)),
            ForwardedMembersOutcome::Refused(Refusal::WrongRole { node_id: 9 }),
            ForwardedMembersOutcome::NotLeader { leader_id: 2 },
            ForwardedMembersOutcome::Refused(Refusal::Unavailable),
            ForwardedMembersOutcome::Unknown {
                reason: "not committed in time".to_string(),
            },
            ForwardedMembersOutcome::Failed {
                reason: "raft stopped".to_string(),
            },
        ];
        for outcome in outcomes {
            let back: ForwardedMembersOutcome =
                wire::decode(&wire::encode(&outcome).unwrap()).unwrap();
            assert_eq!(back, outcome);
        }
    }
}
