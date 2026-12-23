use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::cluster::membership_plan::{MembershipRequest, Refusal};
use crate::cluster::MembershipChange;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberRole {
    Voter,
    Learner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    pub node_id: u64,
    pub address: String,
    pub role: MemberRole,
    pub matched_index: Option<u64>,
    pub lag: Option<u64>,
    pub last_contact_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembersView {
    pub leader_id: Option<u64>,
    pub voters: Vec<MemberView>,
    pub learners: Vec<MemberView>,
    pub voter_sets: Vec<Vec<u64>>,
    pub retired: Vec<u64>,
}

impl MembersView {
    #[must_use]
    pub fn is_joint(&self) -> bool {
        self.voter_sets.len() > 1
    }

    #[must_use]
    pub fn member(&self, node_id: u64) -> Option<&MemberView> {
        self.voters
            .iter()
            .chain(&self.learners)
            .find(|m| m.node_id == node_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembersCall {
    List,
    Change {
        request: MembershipRequest,
        caller: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipAudit {
    pub origin: ChangeOrigin,
    pub request: MembershipRequest,
    pub log_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeOrigin {
    Call { caller: String },
    Finisher { voters: BTreeSet<u64> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardedMembersOutcome {
    Done {
        change: Option<MembershipChange>,
        view: MembersView,
    },
    Refused(Refusal),
    TooLate,
    NotLeader {
        leader_id: u64,
    },
    Unknown {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[cfg(test)]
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
            ForwardedMembersOutcome::TooLate,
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
