//! The membership-change planner (`cluster-membership-changes` design
//! decision 7).
//!
//! [`plan_membership_change`] decides, from what the leader knows, whether an
//! operator's membership request may run, and what to propose for it. It is
//! pure: no I/O and no Raft handle, so every refusal rule is tested without a
//! cluster. The leader's membership operations turn a [`Plan`] into openraft
//! calls.
//!
//! The rules are checked in the order the design's table lists them, and the
//! first that fails is the answer:
//!
//! | Rule | Refusal |
//! |---|---|
//! | This node does not lead and knows no leader | [`Refusal::Unavailable`] |
//! | The newest membership entry is uncommitted, or joint | [`Refusal::InProgress`] |
//! | The voter set after the change has fewer voters than before, and fewer than [`MIN_VOTERS`] | [`Refusal::TooFewVoters`] |
//! | The voter set after the change, or the joint configuration, has no majority among the members that acknowledged the leader | [`Refusal::NoQuorumAfterChange`] |
//! | The ID to add is a member at another address, or the ID to add or promote is retired | [`Refusal::NodeIdUsed`] |
//! | The address to add is another member's | [`Refusal::AddressInUse`] |
//! | The learner to promote, or the replacement, is not ready | [`Refusal::LearnerNotReady`] |
//! | The voter to remove or replace is the leader | [`Refusal::TargetIsLeader`] |
//!
//! Between the second rule and the third, a request whose target state
//! already holds is answered [`Plan::Unchanged`] (design decision 1: every
//! call is idempotent on its target state), and a request whose node ID does
//! not have the role it acts on is refused with [`Refusal::WrongRole`]. The
//! target state of an add holds when its ID is a member, learner or voter,
//! at the same address and is not retired: a retry of an add that committed
//! (owner decision on planner gap 1, 2026-11-29).

use std::collections::{BTreeMap, BTreeSet};

use openraft::{ChangeMembers, Membership};
use serde::{Deserialize, Serialize};

use crate::cluster::types::HearthNode;

/// The fewest voters a change that shrinks the voter set may leave (design
/// decision 7). A cluster with fewer voters may still grow (owner decision on
/// planner gap 3, 2026-11-29).
pub const MIN_VOTERS: usize = 3;

// ── Inputs ───────────────────────────────────────────────────────────────────

/// A membership change an operator asks for (design decision 1). A
/// follower forwards it to the leader over `ForwardMembershipChange`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipRequest {
    /// `POST /admin/cluster/members`: add `node_id`, at `addr`, as a learner.
    Add {
        /// The new node's ID.
        node_id: u64,
        /// The new node's peer address.
        addr: String,
    },
    /// `POST /admin/cluster/members/{node_id}/promote`: a learner becomes a
    /// voter.
    Promote {
        /// The learner's ID.
        node_id: u64,
    },
    /// `DELETE /admin/cluster/members/{node_id}`: remove a voter or a learner
    /// and retire its ID.
    Remove {
        /// The member's ID.
        node_id: u64,
    },
    /// `POST /admin/cluster/members/{dead}/replace`: one joint change from the
    /// voters to the voters without `dead` and with the learner `new`; retires
    /// `dead`.
    Replace {
        /// The voter to replace.
        dead: u64,
        /// The learner that replaces it.
        new: u64,
    },
}

/// The newest membership entry this node holds.
#[derive(Debug, Clone, Copy)]
pub struct CurrentMembership<'a> {
    /// Its configuration: one voter set, or two while joint.
    pub membership: &'a Membership<u64, HearthNode>,
    /// Whether the entry is committed.
    pub committed: bool,
}

/// What the node that takes the call knows about leadership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leadership {
    /// This node leads.
    Leader(LeaderView),
    /// Another node leads, or none does: `leader` is the one this node knows
    /// of, if any.
    Follower {
        /// The leader this node knows of.
        leader: Option<u64>,
    },
}

/// The leader's view of its followers, from its replication metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaderView {
    /// The leader's own ID.
    pub leader_id: u64,
    /// The members (voters and learners) that acknowledged this leader within
    /// the last two election timeouts. The leader counts as one whether or
    /// not it is listed.
    pub acknowledged: BTreeSet<u64>,
    /// Each learner's readiness to become a voter (design decision 6:
    /// caught up on two metrics reports in a row; decision 3: preflight). A
    /// learner that is not listed is not caught up.
    pub learners: BTreeMap<u64, Readiness>,
}

/// Whether a learner may become a voter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// Caught up, and its preflight passed.
    Ready,
    /// Not, for this reason.
    NotReady(NotReady),
}

/// Why a learner may not become a voter yet (design decisions 3 and 6).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotReady {
    /// Its matched index is not close enough to the leader's last log index.
    NotCaughtUp,
    /// Its preflight reports another node ID than the one it was added under.
    WrongNodeId,
    /// Its preflight reports another cluster ID.
    WrongCluster,
    /// Its preflight reports another build version than the leader's.
    BuildMismatch,
    /// It could not unwrap the system realm's signing key with its own keys.
    KekMismatch,
}

// ── Outputs ──────────────────────────────────────────────────────────────────

/// What to propose for an accepted request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// The request's target state already holds: propose nothing and answer
    /// success.
    Unchanged,
    /// `add_learner(node_id, node, blocking: false)` (design decision 6:
    /// never `blocking: true`).
    AddLearner {
        /// The new learner's ID.
        node_id: u64,
        /// Its Raft node record.
        node: HearthNode,
    },
    /// Retire `node_id`, then `change_membership(RemoveNodes {node_id},
    /// retain: false)`.
    RemoveLearner {
        /// The learner's ID.
        node_id: u64,
    },
    /// A change of the voter set, through joint consensus.
    ChangeVoters(VoterChange),
}

impl Plan {
    /// The node ID to write to the replicated retired-ID set before the
    /// membership change is proposed (design decision 6), if the plan
    /// removes one.
    #[must_use]
    pub const fn retires(&self) -> Option<u64> {
        match self {
            Self::RemoveLearner { node_id } => Some(*node_id),
            Self::ChangeVoters(change) => change.retires(),
            Self::Unchanged | Self::AddLearner { .. } => None,
        }
    }
}

/// Which voter change a [`VoterChange`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoterStep {
    /// The learner becomes a voter.
    Promote(u64),
    /// The voter leaves the cluster.
    Remove(u64),
    /// `dead` leaves the voters and the learner `new` joins them.
    Replace {
        /// The voter replaced.
        dead: u64,
        /// The learner that replaces it.
        new: u64,
    },
}

/// A voter change the planner accepted. Only [`plan_membership_change`]
/// makes one, so its new voter set has at least [`MIN_VOTERS`] voters or no
/// fewer than its old one, and both voter sets had a majority of
/// acknowledged members when it was planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoterChange {
    step: VoterStep,
    old: BTreeSet<u64>,
    new: BTreeSet<u64>,
}

impl VoterChange {
    /// Which change this is.
    #[must_use]
    pub const fn step(&self) -> VoterStep {
        self.step
    }

    /// The voters before the change: the joint configuration's first set.
    #[must_use]
    pub const fn old_voters(&self) -> &BTreeSet<u64> {
        &self.old
    }

    /// The voters after the change: the joint configuration's second set,
    /// then the uniform one.
    #[must_use]
    pub const fn new_voters(&self) -> &BTreeSet<u64> {
        &self.new
    }

    /// The node ID the change removes, which is retired first.
    #[must_use]
    pub const fn retires(&self) -> Option<u64> {
        match self.step {
            VoterStep::Promote(_) => None,
            VoterStep::Remove(id) | VoterStep::Replace { dead: id, .. } => Some(id),
        }
    }

    /// The openraft change to propose with `change_membership(.., retain:
    /// false)` (design decisions 1 and 6).
    #[must_use]
    pub fn change_members(&self) -> ChangeMembers<u64, HearthNode> {
        match self.step {
            VoterStep::Promote(id) => ChangeMembers::AddVoterIds(BTreeSet::from([id])),
            VoterStep::Remove(id) => ChangeMembers::RemoveVoters(BTreeSet::from([id])),
            VoterStep::Replace { .. } => ChangeMembers::ReplaceAllVoters(self.new.clone()),
        }
    }
}

/// Why the planner refused a request. Each variant names the answer design
/// decision 7 gives it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// This node does not lead and knows no leader: `503`
    /// `HEARTH_CLUSTER_UNAVAILABLE`.
    Unavailable,
    /// This node does not lead; `leader_id` does. Not an answer for the
    /// operator: the call is forwarded to the leader (design decision 7, "any
    /// node takes the call").
    NotLeader {
        /// The leader this node knows of.
        leader_id: u64,
    },
    /// A membership entry is uncommitted, or the configuration is joint:
    /// `409` `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`.
    InProgress,
    /// The voter set after the change would have fewer voters than before,
    /// and fewer than [`MIN_VOTERS`]: `409` `HEARTH_CLUSTER_TOO_FEW_VOTERS`.
    TooFewVoters,
    /// The voter set after the change, or the joint configuration, has no
    /// majority among the members that acknowledged the leader: `409`
    /// `HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`.
    NoQuorumAfterChange,
    /// The node ID to add is a member at another address, or the ID to add
    /// or promote is retired: `409` `HEARTH_CLUSTER_NODE_ID_USED`.
    NodeIdUsed,
    /// The address to add is another member's: `409`
    /// `HEARTH_CLUSTER_ADDRESS_IN_USE`.
    AddressInUse,
    /// The learner to promote, or the replacement, is not ready: `409`
    /// `HEARTH_CLUSTER_LEARNER_NOT_READY` with the reason.
    LearnerNotReady(NotReady),
    /// The voter to remove or replace is the leader: `409`
    /// `HEARTH_CLUSTER_TARGET_IS_LEADER`; step it down first.
    TargetIsLeader,
    /// `node_id` does not have the role the request acts on: promote needs a
    /// learner, remove a member (or a retired ID), and replace a voter to
    /// replace and a learner to replace it with. Design decision 7 gives no
    /// answer for this; the planner refuses it, so nothing changes.
    WrongRole {
        /// The node ID without the role.
        node_id: u64,
    },
}

// ── The planner ──────────────────────────────────────────────────────────────

/// Decides whether `request` may run on a cluster whose newest membership
/// entry is `current`, as seen by a node with `leadership`, with the
/// replicated retired IDs `retired`; and what to propose for it.
///
/// # Errors
///
/// The [`Refusal`] of the first rule that fails, in the order of the module
/// docs.
pub fn plan_membership_change(
    current: &CurrentMembership<'_>,
    leadership: &Leadership,
    retired: &BTreeSet<u64>,
    request: &MembershipRequest,
) -> Result<Plan, Refusal> {
    let view = match leadership {
        Leadership::Leader(view) => view,
        Leadership::Follower {
            leader: Some(leader_id),
        } => {
            return Err(Refusal::NotLeader {
                leader_id: *leader_id,
            })
        }
        Leadership::Follower { leader: None } => return Err(Refusal::Unavailable),
    };
    let membership = current.membership;
    if !current.committed || membership.get_joint_config().len() > 1 {
        return Err(Refusal::InProgress);
    }
    let members = Members::of(membership, retired);
    let Some(draft) = members.draft(request)? else {
        return Ok(Plan::Unchanged);
    };

    let after = match &draft {
        Draft::Voters { new, .. } => new,
        Draft::AddLearner { .. } | Draft::RemoveLearner { .. } => &members.voters,
    };
    if after.len() < members.voters.len() && after.len() < MIN_VOTERS {
        return Err(Refusal::TooFewVoters);
    }
    // For a voter change the joint configuration needs a majority of both
    // sets; for a learner change both are the same set.
    let acknowledged = |id: &u64| *id == view.leader_id || view.acknowledged.contains(id);
    if !has_majority(&members.voters, acknowledged) || !has_majority(after, acknowledged) {
        return Err(Refusal::NoQuorumAfterChange);
    }
    draft.check(&members, view)?;
    Ok(draft.into_plan(members.voters))
}

/// Whether more than half of `voters` are `acknowledged`.
fn has_majority(voters: &BTreeSet<u64>, acknowledged: impl Fn(&u64) -> bool) -> bool {
    voters.iter().filter(|id| acknowledged(id)).count() * 2 > voters.len()
}

/// The settled membership the rules read.
struct Members<'a> {
    membership: &'a Membership<u64, HearthNode>,
    voters: BTreeSet<u64>,
    retired: &'a BTreeSet<u64>,
}

/// A request resolved against the membership, before the rules that need
/// the voter set after it.
enum Draft {
    AddLearner { node_id: u64, addr: String },
    RemoveLearner { node_id: u64 },
    Voters { step: VoterStep, new: BTreeSet<u64> },
}

impl<'a> Members<'a> {
    fn of(membership: &'a Membership<u64, HearthNode>, retired: &'a BTreeSet<u64>) -> Self {
        Self {
            membership,
            voters: membership.voter_ids().collect(),
            retired,
        }
    }

    fn is_member(&self, id: u64) -> bool {
        self.voters.contains(&id) || self.membership.get_node(&id).is_some()
    }

    fn is_learner(&self, id: u64) -> bool {
        !self.voters.contains(&id) && self.membership.get_node(&id).is_some()
    }

    /// The change `request` asks for, or `None` when its target state
    /// already holds.
    fn draft(&self, request: &MembershipRequest) -> Result<Option<Draft>, Refusal> {
        let voters = &self.voters;
        let draft = match request {
            MembershipRequest::Add { node_id, addr } => {
                let here = self.membership.get_node(node_id);
                if here.is_some_and(|node| node.addr == *addr) && !self.retired.contains(node_id) {
                    return Ok(None);
                }
                Draft::AddLearner {
                    node_id: *node_id,
                    addr: addr.clone(),
                }
            }
            MembershipRequest::Promote { node_id } => {
                if voters.contains(node_id) {
                    return Ok(None);
                }
                if !self.is_learner(*node_id) {
                    return Err(Refusal::WrongRole { node_id: *node_id });
                }
                let mut new = voters.clone();
                new.insert(*node_id);
                Draft::Voters {
                    step: VoterStep::Promote(*node_id),
                    new,
                }
            }
            MembershipRequest::Remove { node_id } => {
                if voters.contains(node_id) {
                    let mut new = voters.clone();
                    new.remove(node_id);
                    Draft::Voters {
                        step: VoterStep::Remove(*node_id),
                        new,
                    }
                } else if self.is_learner(*node_id) {
                    Draft::RemoveLearner { node_id: *node_id }
                } else if self.retired.contains(node_id) {
                    return Ok(None);
                } else {
                    return Err(Refusal::WrongRole { node_id: *node_id });
                }
            }
            MembershipRequest::Replace { dead, new } => {
                if !self.is_member(*dead) && self.retired.contains(dead) && voters.contains(new) {
                    return Ok(None);
                }
                if !voters.contains(dead) {
                    return Err(Refusal::WrongRole { node_id: *dead });
                }
                if !self.is_learner(*new) {
                    return Err(Refusal::WrongRole { node_id: *new });
                }
                let mut next = voters.clone();
                next.remove(dead);
                next.insert(*new);
                Draft::Voters {
                    step: VoterStep::Replace {
                        dead: *dead,
                        new: *new,
                    },
                    new: next,
                }
            }
        };
        Ok(Some(draft))
    }
}

impl Draft {
    /// The rules after the quorum rule, in their order.
    fn check(&self, members: &Members<'_>, view: &LeaderView) -> Result<(), Refusal> {
        // An ID retired but still a member (a removal interrupted between
        // its two steps, design decision 6) can still be removed: retiring
        // only blocks adding or promoting it.
        let (added, promoted, removed) = match self {
            Self::AddLearner { node_id, .. } => (Some(*node_id), None, None),
            Self::RemoveLearner { .. } => (None, None, None),
            Self::Voters { step, .. } => match *step {
                VoterStep::Promote(id) => (None, Some(id), None),
                VoterStep::Remove(id) => (None, None, Some(id)),
                VoterStep::Replace { dead, new } => (None, Some(new), Some(dead)),
            },
        };
        if let Some(id) = added {
            if members.is_member(id) || members.retired.contains(&id) {
                return Err(Refusal::NodeIdUsed);
            }
        }
        if let Some(id) = promoted {
            if members.retired.contains(&id) {
                return Err(Refusal::NodeIdUsed);
            }
        }
        if let Self::AddLearner { addr, .. } = self {
            if members
                .membership
                .nodes()
                .any(|(_, node)| node.addr == *addr)
            {
                return Err(Refusal::AddressInUse);
            }
        }
        if let Some(id) = promoted {
            match view.learners.get(&id) {
                Some(Readiness::Ready) => {}
                Some(Readiness::NotReady(reason)) => return Err(Refusal::LearnerNotReady(*reason)),
                None => return Err(Refusal::LearnerNotReady(NotReady::NotCaughtUp)),
            }
        }
        if removed == Some(view.leader_id) {
            return Err(Refusal::TargetIsLeader);
        }
        Ok(())
    }

    fn into_plan(self, old: BTreeSet<u64>) -> Plan {
        match self {
            Self::AddLearner { node_id, addr } => Plan::AddLearner {
                node_id,
                node: HearthNode { addr },
            },
            Self::RemoveLearner { node_id } => Plan::RemoveLearner { node_id },
            Self::Voters { step, new } => Plan::ChangeVoters(VoterChange { step, old, new }),
        }
    }
}

#[cfg(test)]
#[path = "membership_plan_tests.rs"]
mod tests;
