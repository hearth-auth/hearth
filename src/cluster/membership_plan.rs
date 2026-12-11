use std::collections::{BTreeMap, BTreeSet};

use openraft::{ChangeMembers, Membership};
use serde::{Deserialize, Serialize};

use crate::cluster::types::HearthNode;

pub const MIN_VOTERS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipRequest {
    Add { node_id: u64, addr: String },
    Promote { node_id: u64 },
    Remove { node_id: u64 },
    Replace { dead: u64, new: u64 },
}

#[derive(Debug, Clone, Copy)]
pub struct CurrentMembership<'a> {
    pub membership: &'a Membership<u64, HearthNode>,
    pub committed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leadership {
    Leader(LeaderView),
    Follower { leader: Option<u64> },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaderView {
    pub leader_id: u64,
    pub acknowledged: BTreeSet<u64>,
    pub learners: BTreeMap<u64, Readiness>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    NotReady(NotReady),
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotReady {
    NotCaughtUp,
    WrongNodeId,
    WrongCluster,
    BuildMismatch,
    KekMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    Unchanged,
    AddLearner { node_id: u64, node: HearthNode },
    RemoveLearner { node_id: u64 },
    ChangeVoters(VoterChange),
}

impl Plan {
    #[must_use]
    pub const fn retires(&self) -> Option<u64> {
        match self {
            Self::RemoveLearner { node_id } => Some(*node_id),
            Self::ChangeVoters(change) => change.retires(),
            Self::Unchanged | Self::AddLearner { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoterStep {
    Promote(u64),
    Remove(u64),
    Replace { dead: u64, new: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoterChange {
    step: VoterStep,
    old: BTreeSet<u64>,
    new: BTreeSet<u64>,
}

impl VoterChange {
    #[must_use]
    pub const fn step(&self) -> VoterStep {
        self.step
    }

    #[must_use]
    pub const fn old_voters(&self) -> &BTreeSet<u64> {
        &self.old
    }

    #[must_use]
    pub const fn new_voters(&self) -> &BTreeSet<u64> {
        &self.new
    }

    #[must_use]
    pub const fn retires(&self) -> Option<u64> {
        match self.step {
            VoterStep::Promote(_) => None,
            VoterStep::Remove(id) | VoterStep::Replace { dead: id, .. } => Some(id),
        }
    }

    #[must_use]
    pub fn change_members(&self) -> ChangeMembers<u64, HearthNode> {
        match self.step {
            VoterStep::Promote(id) => ChangeMembers::AddVoterIds(BTreeSet::from([id])),
            VoterStep::Remove(id) => ChangeMembers::RemoveVoters(BTreeSet::from([id])),
            VoterStep::Replace { .. } => ChangeMembers::ReplaceAllVoters(self.new.clone()),
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    Unavailable,
    NotLeader { leader_id: u64 },
    InProgress,
    TooFewVoters,
    NoQuorumAfterChange,
    NodeIdUsed,
    AddressInUse,
    LearnerNotReady(NotReady),
    TargetIsLeader,
    WrongRole { node_id: u64 },
}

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
    let acknowledged = |id: &u64| *id == view.leader_id || view.acknowledged.contains(id);
    if !has_majority(&members.voters, acknowledged) || !has_majority(after, acknowledged) {
        return Err(Refusal::NoQuorumAfterChange);
    }
    draft.check(&members, view)?;
    Ok(draft.into_plan(members.voters))
}

fn has_majority(voters: &BTreeSet<u64>, acknowledged: impl Fn(&u64) -> bool) -> bool {
    voters.iter().filter(|id| acknowledged(id)).count() * 2 > voters.len()
}

struct Members<'a> {
    membership: &'a Membership<u64, HearthNode>,
    voters: BTreeSet<u64>,
    retired: &'a BTreeSet<u64>,
}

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
    fn check(&self, members: &Members<'_>, view: &LeaderView) -> Result<(), Refusal> {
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
