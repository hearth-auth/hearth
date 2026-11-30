//! Unit tests of [`plan_membership_change`]: one per refusal rule of design
//! decision 7, and one per accepted plan (task 2.1).

use std::collections::{BTreeMap, BTreeSet};

use openraft::{ChangeMembers, Membership};

use super::*;
use crate::cluster::types::HearthNode;

fn addr(id: u64) -> String {
    format!("10.0.0.{id}:8421")
}

fn ids(list: &[u64]) -> BTreeSet<u64> {
    list.iter().copied().collect()
}

/// A uniform membership: `voters` and `learners`, each at [`addr`].
fn uniform(voters: &[u64], learners: &[u64]) -> Membership<u64, HearthNode> {
    let nodes: BTreeMap<u64, HearthNode> = voters
        .iter()
        .chain(learners)
        .map(|&id| (id, HearthNode { addr: addr(id) }))
        .collect();
    Membership::new(vec![ids(voters)], nodes)
}

fn committed(membership: &Membership<u64, HearthNode>) -> CurrentMembership<'_> {
    CurrentMembership {
        membership,
        committed: true,
    }
}

/// Node 1 leads; `acknowledged` acked it recently; `ready` are ready
/// learners.
fn led_by_1(acknowledged: &[u64], ready: &[u64]) -> Leadership {
    Leadership::Leader(LeaderView {
        leader_id: 1,
        acknowledged: ids(acknowledged),
        learners: ready.iter().map(|&id| (id, Readiness::Ready)).collect(),
    })
}

fn add(node_id: u64) -> MembershipRequest {
    MembershipRequest::Add {
        node_id,
        addr: addr(node_id),
    }
}

fn promote(node_id: u64) -> MembershipRequest {
    MembershipRequest::Promote { node_id }
}

fn remove(node_id: u64) -> MembershipRequest {
    MembershipRequest::Remove { node_id }
}

fn replace(dead: u64, new: u64) -> MembershipRequest {
    MembershipRequest::Replace { dead, new }
}

/// Plans `request` on `membership`, led by node 1.
fn plan(
    membership: &Membership<u64, HearthNode>,
    leadership: &Leadership,
    retired: &[u64],
    request: &MembershipRequest,
) -> Result<Plan, Refusal> {
    plan_membership_change(&committed(membership), leadership, &ids(retired), request)
}

fn voter_change(plan: Result<Plan, Refusal>) -> VoterChange {
    match plan {
        Ok(Plan::ChangeVoters(change)) => change,
        other => panic!("expected a voter change, got {other:?}"),
    }
}

// ── Accepted plans ───────────────────────────────────────────────────────────

#[test]
fn add_plans_a_learner_at_its_address() {
    let m = uniform(&[1, 2, 3], &[]);
    let got = plan(&m, &led_by_1(&[2, 3], &[]), &[], &add(4));
    assert_eq!(
        got,
        Ok(Plan::AddLearner {
            node_id: 4,
            node: HearthNode { addr: addr(4) },
        })
    );
    assert_eq!(
        got.as_ref().map(Plan::retires),
        Ok(None),
        "an add retires nothing"
    );
}

#[test]
fn promote_plans_a_joint_change_that_adds_the_voter() {
    let m = uniform(&[1, 2, 3], &[4]);
    let change = voter_change(plan(&m, &led_by_1(&[2, 3, 4], &[4]), &[], &promote(4)));
    assert_eq!(change.step(), VoterStep::Promote(4));
    assert_eq!(change.old_voters(), &ids(&[1, 2, 3]));
    assert_eq!(change.new_voters(), &ids(&[1, 2, 3, 4]));
    assert_eq!(
        change.change_members(),
        ChangeMembers::AddVoterIds(ids(&[4]))
    );
    assert_eq!(change.retires(), None, "a promote retires nothing");
}

#[test]
fn removing_a_voter_retires_it_and_removes_the_voter() {
    let m = uniform(&[1, 2, 3, 4], &[]);
    let got = plan(&m, &led_by_1(&[2, 3, 4], &[]), &[], &remove(4));
    assert_eq!(got.as_ref().map(Plan::retires), Ok(Some(4)));
    let change = voter_change(got);
    assert_eq!(change.step(), VoterStep::Remove(4));
    assert_eq!(change.old_voters(), &ids(&[1, 2, 3, 4]));
    assert_eq!(change.new_voters(), &ids(&[1, 2, 3]));
    assert_eq!(
        change.change_members(),
        ChangeMembers::RemoveVoters(ids(&[4]))
    );
}

#[test]
fn removing_a_learner_retires_it_and_leaves_the_voters() {
    let m = uniform(&[1, 2, 3], &[4]);
    let got = plan(&m, &led_by_1(&[2, 3], &[]), &[], &remove(4));
    assert_eq!(got, Ok(Plan::RemoveLearner { node_id: 4 }));
    assert_eq!(got.as_ref().map(Plan::retires), Ok(Some(4)));
}

/// The spec's "Replacing a dead voter": voters 1, 2 and 3, 3 dead, 4 a
/// ready learner.
#[test]
fn replace_plans_one_joint_change_and_retires_the_dead_voter() {
    let m = uniform(&[1, 2, 3], &[4]);
    let got = plan(&m, &led_by_1(&[2, 4], &[4]), &[], &replace(3, 4));
    assert_eq!(got.as_ref().map(Plan::retires), Ok(Some(3)));
    let change = voter_change(got);
    assert_eq!(change.step(), VoterStep::Replace { dead: 3, new: 4 });
    assert_eq!(change.old_voters(), &ids(&[1, 2, 3]));
    assert_eq!(change.new_voters(), &ids(&[1, 2, 4]));
    assert_eq!(
        change.change_members(),
        ChangeMembers::ReplaceAllVoters(ids(&[1, 2, 4]))
    );
}

/// Design decision 6: a crash between retiring an ID and removing it leaves
/// it retired but a member, "which only blocks re-adding it". The removal
/// can be issued again.
#[test]
fn a_retired_id_that_is_still_a_member_can_still_be_removed() {
    let m = uniform(&[1, 2, 3, 4], &[5]);
    let ack = led_by_1(&[2, 3, 4, 5], &[5]);
    let change = voter_change(plan(&m, &ack, &[4], &remove(4)));
    assert_eq!(change.new_voters(), &ids(&[1, 2, 3]));
    assert_eq!(
        plan(&m, &ack, &[5], &remove(5)),
        Ok(Plan::RemoveLearner { node_id: 5 })
    );
    let m = uniform(&[1, 2, 3], &[4]);
    let change = voter_change(plan(&m, &led_by_1(&[2, 4], &[4]), &[3], &replace(3, 4)));
    assert_eq!(change.new_voters(), &ids(&[1, 2, 4]));
}

// ── Idempotent calls (design decision 1) ─────────────────────────────────────

#[test]
fn a_call_whose_target_state_holds_changes_nothing() {
    let m = uniform(&[1, 2, 4], &[]);
    let ack = led_by_1(&[2, 4], &[]);
    // The spec's "A promote is repeated".
    assert_eq!(plan(&m, &ack, &[3], &promote(4)), Ok(Plan::Unchanged));
    // Removing a retired ID.
    assert_eq!(plan(&m, &ack, &[3], &remove(3)), Ok(Plan::Unchanged));
    // The replace of 3 by 4 has committed.
    assert_eq!(plan(&m, &ack, &[3], &replace(3, 4)), Ok(Plan::Unchanged));
}

/// Owner decision on planner gap 1 (2026-11-29): an add whose node is a
/// member at the same address, as a learner or as a voter, is a retry of an
/// add that committed, and changes nothing. The same ID at another address,
/// and a retired ID, are still used.
#[test]
fn an_add_of_a_member_at_its_own_address_changes_nothing() {
    let m = uniform(&[1, 2, 3], &[4]);
    let ack = led_by_1(&[2, 3, 4], &[4]);
    // A learner (an add retried after its commit) and a voter (an add
    // retried after the node was also promoted).
    for id in [4, 2] {
        assert_eq!(
            plan(&m, &ack, &[], &add(id)),
            Ok(Plan::Unchanged),
            "add {id}"
        );
    }
    for id in [4, 2] {
        let elsewhere = MembershipRequest::Add {
            node_id: id,
            addr: addr(9),
        };
        assert_eq!(
            plan(&m, &ack, &[], &elsewhere),
            Err(Refusal::NodeIdUsed),
            "add {id} at another address"
        );
    }
    // A learner whose removal was interrupted after its ID was retired.
    assert_eq!(plan(&m, &ack, &[4], &add(4)), Err(Refusal::NodeIdUsed));
}

// ── Refusal rules, in the table's order ──────────────────────────────────────

fn every_kind() -> [MembershipRequest; 4] {
    [add(4), promote(4), remove(3), replace(3, 4)]
}

#[test]
fn a_follower_that_knows_no_leader_is_unavailable() {
    let m = uniform(&[1, 2, 3], &[4]);
    let follower = Leadership::Follower { leader: None };
    for request in every_kind() {
        assert_eq!(
            plan(&m, &follower, &[], &request),
            Err(Refusal::Unavailable),
            "{request:?}"
        );
    }
}

#[test]
fn a_follower_that_knows_the_leader_sends_the_call_there() {
    let m = uniform(&[1, 2, 3], &[4]);
    let follower = Leadership::Follower { leader: Some(2) };
    for request in every_kind() {
        assert_eq!(
            plan(&m, &follower, &[], &request),
            Err(Refusal::NotLeader { leader_id: 2 }),
            "{request:?}"
        );
    }
}

/// Includes the spec's "Two changes at once": a second call while a promote
/// is in its joint phase.
#[test]
fn an_uncommitted_or_joint_membership_is_a_change_in_progress() {
    let leader = led_by_1(&[2, 3, 4], &[4]);
    let settled = uniform(&[1, 2, 3, 4], &[]);
    let uncommitted = CurrentMembership {
        membership: &settled,
        committed: false,
    };
    let nodes: BTreeMap<u64, HearthNode> = (1..=4)
        .map(|id| (id, HearthNode { addr: addr(id) }))
        .collect();
    let joint = Membership::new(vec![ids(&[1, 2, 3]), ids(&[1, 2, 3, 4])], nodes);
    for current in [uncommitted, committed(&joint)] {
        for request in [add(5), promote(4), remove(3), replace(3, 4)] {
            assert_eq!(
                plan_membership_change(&current, &leader, &BTreeSet::new(), &request),
                Err(Refusal::InProgress),
                "{request:?}"
            );
        }
    }
}

/// The spec's "Shrinking a 3-voter cluster", and a 2-voter cluster that
/// would shrink to 1: the floor refuses a change that leaves fewer voters
/// than before and fewer than 3 (owner decision on planner gap 3,
/// 2026-11-29).
#[test]
fn a_change_that_leaves_fewer_than_three_voters_is_refused() {
    let m = uniform(&[1, 2, 3], &[]);
    let ack = led_by_1(&[2, 3], &[]);
    assert_eq!(plan(&m, &ack, &[], &remove(3)), Err(Refusal::TooFewVoters));
    let two = uniform(&[1, 2], &[]);
    let ack = led_by_1(&[2], &[]);
    assert_eq!(
        plan(&two, &ack, &[], &remove(2)),
        Err(Refusal::TooFewVoters)
    );
}

/// Owner decision on planner gap 3 (2026-11-29): a cluster formed with 1 or
/// 2 voters may add learners, promote them, remove learners and replace a
/// voter, since none of these leaves fewer voters than before.
#[test]
fn a_cluster_with_fewer_than_three_voters_may_grow() {
    let one = uniform(&[1], &[2]);
    let ack = led_by_1(&[2], &[2]);
    assert!(
        matches!(
            plan(&one, &ack, &[], &add(3)),
            Ok(Plan::AddLearner { node_id: 3, .. })
        ),
        "a 1-voter cluster adds a learner"
    );
    let change = voter_change(plan(&one, &ack, &[], &promote(2)));
    assert_eq!(change.new_voters(), &ids(&[1, 2]));

    let two = uniform(&[1, 2], &[3]);
    let ack = led_by_1(&[2, 3], &[3]);
    assert!(
        matches!(
            plan(&two, &ack, &[], &add(4)),
            Ok(Plan::AddLearner { node_id: 4, .. })
        ),
        "a 2-voter cluster adds a learner"
    );
    let change = voter_change(plan(&two, &ack, &[], &promote(3)));
    assert_eq!(change.new_voters(), &ids(&[1, 2, 3]));
    assert_eq!(
        plan(&two, &ack, &[], &remove(3)),
        Ok(Plan::RemoveLearner { node_id: 3 })
    );
    let change = voter_change(plan(&two, &ack, &[], &replace(2, 3)));
    assert_eq!(change.new_voters(), &ids(&[1, 3]));
}

/// The spec's "Removing a live voter while another is dead": 5 voters, 4 and
/// 5 dead, remove 3.
#[test]
fn a_new_voter_set_without_a_live_majority_is_refused() {
    let m = uniform(&[1, 2, 3, 4, 5], &[]);
    let got = plan(&m, &led_by_1(&[2, 3], &[]), &[], &remove(3));
    assert_eq!(got, Err(Refusal::NoQuorumAfterChange));
}

/// The new set {1, 2, 4} has a live majority, but the joint configuration
/// also needs one of the old set {1, 2, 3}, where only the leader is live.
#[test]
fn a_joint_configuration_without_a_live_majority_of_the_old_voters_is_refused() {
    let m = uniform(&[1, 2, 3], &[4]);
    let got = plan(&m, &led_by_1(&[4], &[4]), &[], &replace(3, 4));
    assert_eq!(got, Err(Refusal::NoQuorumAfterChange));
}

/// A learner change keeps the voters, so their set needs a live majority.
#[test]
fn a_learner_change_without_a_live_majority_is_refused() {
    let m = uniform(&[1, 2, 3], &[4]);
    let ack = led_by_1(&[4], &[]);
    for request in [add(5), remove(4)] {
        assert_eq!(
            plan(&m, &ack, &[], &request),
            Err(Refusal::NoQuorumAfterChange),
            "{request:?}"
        );
    }
}

/// The leader counts itself as acknowledged: {1, 2} of {1, 2, 3} is a
/// majority although only 2 is listed.
#[test]
fn the_leader_counts_towards_the_live_majority() {
    let m = uniform(&[1, 2, 3], &[]);
    let got = plan(&m, &led_by_1(&[2], &[]), &[], &add(4));
    assert!(
        matches!(got, Ok(Plan::AddLearner { node_id: 4, .. })),
        "{got:?}"
    );
}

/// Includes the spec's "A replacement reuses the dead node's ID". A member
/// is added at an address that is not its own (at its own address the add
/// changes nothing, see `an_add_of_a_member_at_its_own_address_changes_nothing`).
#[test]
fn an_id_that_is_a_member_or_retired_is_used() {
    let m = uniform(&[1, 2, 4], &[5]);
    let ack = led_by_1(&[2, 4, 5], &[5]);
    for id in [1, 2, 5, 3] {
        let request = MembershipRequest::Add {
            node_id: id,
            addr: addr(9),
        };
        assert_eq!(
            plan(&m, &ack, &[3], &request),
            Err(Refusal::NodeIdUsed),
            "add {id}"
        );
    }
    assert_eq!(plan(&m, &ack, &[3], &add(3)), Err(Refusal::NodeIdUsed));
    // A learner whose removal was interrupted after its ID was retired is
    // promoted to nothing, and replaces nothing.
    assert_eq!(
        plan(&m, &ack, &[3, 5], &promote(5)),
        Err(Refusal::NodeIdUsed)
    );
    assert_eq!(
        plan(&m, &ack, &[3, 5], &replace(4, 5)),
        Err(Refusal::NodeIdUsed)
    );
}

/// The spec's "A new node at a member's address", for a voter's and a
/// learner's address.
#[test]
fn another_members_address_is_in_use() {
    let m = uniform(&[1, 2, 3], &[4]);
    let ack = led_by_1(&[2, 3], &[]);
    for taken in [2, 4] {
        let request = MembershipRequest::Add {
            node_id: 6,
            addr: addr(taken),
        };
        assert_eq!(
            plan(&m, &ack, &[], &request),
            Err(Refusal::AddressInUse),
            "{request:?}"
        );
    }
}

/// A retired node's address is free: a replacement often takes the dead
/// node's address.
#[test]
fn a_retired_nodes_address_is_free() {
    let m = uniform(&[1, 2, 4], &[]);
    let request = MembershipRequest::Add {
        node_id: 5,
        addr: addr(3),
    };
    let got = plan(&m, &led_by_1(&[2, 4], &[]), &[3], &request);
    assert!(
        matches!(got, Ok(Plan::AddLearner { node_id: 5, .. })),
        "{got:?}"
    );
}

#[test]
fn a_learner_that_is_not_ready_is_refused_with_its_reason() {
    let m = uniform(&[1, 2, 3], &[4]);
    // Not listed: no metrics report says it caught up.
    let unknown = led_by_1(&[2, 3, 4], &[]);
    for request in [promote(4), replace(3, 4)] {
        assert_eq!(
            plan(&m, &unknown, &[], &request),
            Err(Refusal::LearnerNotReady(NotReady::NotCaughtUp)),
            "{request:?}"
        );
    }
    let reasons = [
        NotReady::NotCaughtUp,
        NotReady::WrongNodeId,
        NotReady::WrongCluster,
        NotReady::BuildMismatch,
        NotReady::KekMismatch,
    ];
    for reason in reasons {
        let leader = Leadership::Leader(LeaderView {
            leader_id: 1,
            acknowledged: ids(&[2, 3, 4]),
            learners: BTreeMap::from([(4, Readiness::NotReady(reason))]),
        });
        for request in [promote(4), replace(3, 4)] {
            assert_eq!(
                plan(&m, &leader, &[], &request),
                Err(Refusal::LearnerNotReady(reason)),
                "{request:?}"
            );
        }
    }
}

/// The spec's "The operator removes the leader", on a cluster large enough
/// that no earlier rule refuses it.
#[test]
fn removing_or_replacing_the_leader_is_refused() {
    let m = uniform(&[1, 2, 3, 4], &[5]);
    let ack = led_by_1(&[2, 3, 4, 5], &[5]);
    for request in [remove(1), replace(1, 5)] {
        assert_eq!(
            plan(&m, &ack, &[], &request),
            Err(Refusal::TargetIsLeader),
            "{request:?}"
        );
    }
}

/// Design decision 7 gives no answer for a request whose node ID does not
/// have the role it acts on; the planner refuses it.
#[test]
fn a_node_id_without_the_role_the_request_acts_on_is_refused() {
    let m = uniform(&[1, 2, 3], &[4]);
    let ack = led_by_1(&[2, 3, 4], &[4]);
    let cases = [
        (promote(9), 9),    // not a member
        (remove(9), 9),     // never a member, not retired
        (replace(4, 3), 4), // replaces a learner
        (replace(9, 4), 9), // replaces a non-member
        (replace(3, 2), 2), // the replacement is a voter
        (replace(3, 9), 9), // the replacement is not a member
        (replace(3, 3), 3), // replaces a voter by itself
    ];
    for (request, node_id) in cases {
        assert_eq!(
            plan(&m, &ack, &[], &request),
            Err(Refusal::WrongRole { node_id }),
            "{request:?}"
        );
    }
}

// ── Property: request sequences on a model cluster (task 2.2) ────────────────

/// A model cluster of up to seven nodes, some of them dead, that applies the
/// plans the planner accepts. Every accepted plan must leave no fewer voters
/// than before unless it leaves at least [`MIN_VOTERS`], reuse no node ID,
/// and have a live majority in both the joint and the new voter set. A plan
/// refused as too few voters must be one that shrinks the voters below
/// [`MIN_VOTERS`] (owner decision on planner gap 3, 2026-11-29).
mod model {
    use std::collections::{BTreeMap, BTreeSet};

    use openraft::Membership;
    use proptest::prelude::*;

    use super::addr;
    use crate::cluster::membership_plan::{
        plan_membership_change, CurrentMembership, LeaderView, Leadership, MembershipRequest,
        NotReady, Plan, Readiness, Refusal, MIN_VOTERS,
    };
    use crate::cluster::types::HearthNode;

    /// Node IDs `1..=NODES`.
    const NODES: u64 = 7;

    /// What becomes of a plan once the planner accepted it.
    #[derive(Debug, Clone, Copy)]
    enum Outcome {
        /// Every step commits.
        Done,
        /// The leader dies after the ID is retired and before the
        /// membership change commits (design decision 6), or the change's
        /// entry is lost with it.
        Interrupted,
        /// The joint entry commits, then the leader dies: the cluster stays
        /// joint until a leader finishes it (design decision 8).
        Joint,
    }

    #[derive(Debug, Clone)]
    enum Event {
        Request(MembershipRequest, Outcome),
        Kill(u64),
        Revive(u64),
        /// Leadership moves to this node, if it is a live voter.
        Elect(u64),
        /// A leader finishes a joint configuration.
        Finish,
    }

    /// An event, with the live nodes that acknowledged the leader and the
    /// learners that are ready when a request is planned (bit `n - 1` for
    /// node `n`).
    #[derive(Debug, Clone)]
    struct Step {
        event: Event,
        acked: u8,
        ready: u8,
    }

    fn bit(mask: u8, id: u64) -> bool {
        mask & (1_u8 << (id - 1)) != 0
    }

    /// Whether a majority of `voters` is live.
    fn live_majority(voters: &BTreeSet<u64>, alive: &BTreeSet<u64>) -> bool {
        voters.intersection(alive).count() * 2 > voters.len()
    }

    #[derive(Debug)]
    struct Cluster {
        /// One voter set, or two while joint.
        configs: Vec<BTreeSet<u64>>,
        nodes: BTreeMap<u64, HearthNode>,
        retired: BTreeSet<u64>,
        alive: BTreeSet<u64>,
        leader: Option<u64>,
        /// Every node ID that was ever a member.
        ever: BTreeSet<u64>,
        /// The most voters the newest configuration ever had.
        most_voters: usize,
    }

    impl Cluster {
        fn new(voters: u64, learners: u64, alive: u8) -> Self {
            let members: BTreeSet<u64> = (1..=voters + learners).collect();
            let mut cluster = Self {
                configs: vec![(1..=voters).collect()],
                nodes: members
                    .iter()
                    .map(|&id| (id, HearthNode { addr: addr(id) }))
                    .collect(),
                retired: BTreeSet::new(),
                alive: (1..=NODES).filter(|&id| bit(alive, id)).collect(),
                leader: None,
                ever: members,
                most_voters: usize::try_from(voters).unwrap_or(usize::MAX),
            };
            cluster.keep_a_leader();
            cluster
        }

        fn voters(&self) -> BTreeSet<u64> {
            self.configs.iter().flatten().copied().collect()
        }

        fn members(&self) -> BTreeSet<u64> {
            let mut members = self.voters();
            members.extend(self.nodes.keys());
            members
        }

        fn learners(&self) -> BTreeSet<u64> {
            let voters = self.voters();
            self.nodes
                .keys()
                .copied()
                .filter(|id| !voters.contains(id))
                .collect()
        }

        /// A dead or removed leader is followed by the lowest live voter, if
        /// any; whether it has a live majority is the planner's to check.
        fn keep_a_leader(&mut self) {
            let voters = self.voters();
            let leads = |id: &u64| voters.contains(id) && self.alive.contains(id);
            if !self.leader.as_ref().is_some_and(leads) {
                self.leader = voters.iter().copied().find(|id| self.alive.contains(id));
            }
        }

        fn leadership(&self, acked: u8, ready: u8) -> Leadership {
            let Some(leader_id) = self.leader else {
                return Leadership::Follower { leader: None };
            };
            let readiness = |id: u64| {
                if bit(ready, id) {
                    Readiness::Ready
                } else {
                    Readiness::NotReady(NotReady::NotCaughtUp)
                }
            };
            Leadership::Leader(LeaderView {
                leader_id,
                acknowledged: self
                    .members()
                    .into_iter()
                    .filter(|&id| self.alive.contains(&id) && bit(acked, id))
                    .collect(),
                learners: self
                    .learners()
                    .into_iter()
                    .map(|id| (id, readiness(id)))
                    .collect(),
            })
        }

        fn step(&mut self, step: &Step) -> Result<(), TestCaseError> {
            match &step.event {
                Event::Kill(id) => {
                    self.alive.remove(id);
                }
                Event::Revive(id) => {
                    self.alive.insert(*id);
                }
                Event::Elect(id) => {
                    if self.voters().contains(id) && self.alive.contains(id) {
                        self.leader = Some(*id);
                    }
                }
                Event::Finish => self.finish(),
                Event::Request(request, outcome) => {
                    self.request(request, *outcome, step.acked, step.ready)?;
                }
            }
            self.keep_a_leader();
            self.check_invariants()
        }

        fn finish(&mut self) {
            if self.configs.len() < 2 || self.leader.is_none() {
                return;
            }
            let old = self.configs.remove(0);
            for id in old.difference(&self.configs[0]) {
                self.nodes.remove(id);
            }
        }

        fn request(
            &mut self,
            request: &MembershipRequest,
            outcome: Outcome,
            acked: u8,
            ready: u8,
        ) -> Result<(), TestCaseError> {
            let membership = Membership::new(self.configs.clone(), self.nodes.clone());
            let current = CurrentMembership {
                membership: &membership,
                committed: true,
            };
            let leadership = self.leadership(acked, ready);
            let got = plan_membership_change(&current, &leadership, &self.retired, request);
            let Some(leader) = self.leader else {
                prop_assert_eq!(got, Err(Refusal::Unavailable));
                return Ok(());
            };
            if self.configs.len() > 1 {
                prop_assert_eq!(got, Err(Refusal::InProgress));
                return Ok(());
            }
            let plan = match got {
                Ok(plan) => plan,
                Err(Refusal::TooFewVoters) => {
                    let voters = self.voters();
                    let after = requested_voters(&voters, request);
                    prop_assert!(
                        after.len() < voters.len() && after.len() < MIN_VOTERS,
                        "{request:?} refused as too few voters on {self:?}"
                    );
                    return Ok(());
                }
                Err(_) => return Ok(()),
            };
            self.check_plan(&plan, request, leader)?;
            self.apply(&plan, outcome);
            Ok(())
        }

        /// The properties of an accepted plan, on the settled membership it
        /// was planned on.
        fn check_plan(
            &self,
            plan: &Plan,
            request: &MembershipRequest,
            leader: u64,
        ) -> Result<(), TestCaseError> {
            let voters = self.voters();
            let learners = self.learners();
            match plan {
                Plan::Unchanged => prop_assert!(
                    self.target_holds(request),
                    "{request:?} answered Unchanged on {self:?}"
                ),
                Plan::AddLearner { node_id, node } => {
                    prop_assert!(!self.ever.contains(node_id), "re-used ID {node_id}");
                    prop_assert!(
                        self.nodes.values().all(|n| n.addr != node.addr),
                        "shared address {}",
                        node.addr
                    );
                    prop_assert!(live_majority(&voters, &self.alive), "{plan:?} on {self:?}");
                }
                Plan::RemoveLearner { node_id } => {
                    prop_assert!(learners.contains(node_id), "{plan:?} on {self:?}");
                    prop_assert!(live_majority(&voters, &self.alive), "{plan:?} on {self:?}");
                }
                Plan::ChangeVoters(change) => {
                    prop_assert_eq!(change.old_voters(), &voters);
                    prop_assert_eq!(change.new_voters(), &requested_voters(&voters, request));
                    prop_assert!(
                        change.new_voters().len() >= MIN_VOTERS.min(voters.len()),
                        "{change:?} shrinks the voters below {MIN_VOTERS}"
                    );
                    prop_assert!(
                        live_majority(change.old_voters(), &self.alive)
                            && live_majority(change.new_voters(), &self.alive),
                        "no live quorum for {change:?} with live nodes {:?}",
                        self.alive
                    );
                    for id in change.new_voters().difference(change.old_voters()) {
                        prop_assert!(
                            learners.contains(id) && !self.retired.contains(id),
                            "{change:?} makes {id} a voter on {self:?}"
                        );
                    }
                    prop_assert_ne!(change.retires(), Some(leader), "removes the leader");
                }
            }
            Ok(())
        }

        /// Design decision 1's target state of `request`.
        fn target_holds(&self, request: &MembershipRequest) -> bool {
            let gone = |id: &u64| !self.members().contains(id) && self.retired.contains(id);
            match request {
                MembershipRequest::Add { node_id, addr } => {
                    !self.retired.contains(node_id)
                        && self.nodes.get(node_id).is_some_and(|n| n.addr == *addr)
                }
                MembershipRequest::Promote { node_id } => self.voters().contains(node_id),
                MembershipRequest::Remove { node_id } => gone(node_id),
                MembershipRequest::Replace { dead, new } => {
                    gone(dead) && self.voters().contains(new)
                }
            }
        }

        fn apply(&mut self, plan: &Plan, outcome: Outcome) {
            if let Some(id) = plan.retires() {
                self.retired.insert(id);
            }
            match (plan, outcome) {
                (Plan::AddLearner { node_id, node }, Outcome::Done) => {
                    self.nodes.insert(*node_id, node.clone());
                }
                (Plan::RemoveLearner { node_id }, Outcome::Done) => {
                    self.nodes.remove(node_id);
                }
                (Plan::ChangeVoters(change), Outcome::Done) => {
                    self.configs = vec![change.new_voters().clone()];
                    for id in change.old_voters().difference(change.new_voters()) {
                        self.nodes.remove(id);
                    }
                }
                (Plan::ChangeVoters(change), Outcome::Joint) => {
                    self.configs = vec![change.old_voters().clone(), change.new_voters().clone()];
                }
                _ => {}
            }
            let members = self.members();
            self.ever.extend(members);
            let newest = self.configs.last().map_or(0, BTreeSet::len);
            self.most_voters = self.most_voters.max(newest);
        }

        fn check_invariants(&self) -> Result<(), TestCaseError> {
            // The older set of a joint configuration was the newest before.
            let newest = self.configs.last().map_or(0, BTreeSet::len);
            prop_assert!(
                newest >= MIN_VOTERS.min(self.most_voters),
                "the voters shrank below {MIN_VOTERS}: {self:?}"
            );
            let members = self.members();
            for id in self.ever.difference(&members) {
                prop_assert!(self.retired.contains(id), "{id} left unretired: {self:?}");
            }
            Ok(())
        }
    }

    /// The voters `request` asks for, from `voters`.
    fn requested_voters(voters: &BTreeSet<u64>, request: &MembershipRequest) -> BTreeSet<u64> {
        let mut next = voters.clone();
        match *request {
            MembershipRequest::Add { .. } => {}
            MembershipRequest::Promote { node_id } => {
                next.insert(node_id);
            }
            MembershipRequest::Remove { node_id } => {
                next.remove(&node_id);
            }
            MembershipRequest::Replace { dead, new } => {
                next.remove(&dead);
                next.insert(new);
            }
        }
        next
    }

    fn node() -> impl Strategy<Value = u64> {
        1..=NODES
    }

    fn request() -> impl Strategy<Value = MembershipRequest> {
        prop_oneof![
            (node(), node()).prop_map(|(node_id, at)| MembershipRequest::Add {
                node_id,
                addr: addr(at),
            }),
            node().prop_map(|node_id| MembershipRequest::Promote { node_id }),
            node().prop_map(|node_id| MembershipRequest::Remove { node_id }),
            (node(), node()).prop_map(|(dead, new)| MembershipRequest::Replace { dead, new }),
        ]
    }

    fn event() -> impl Strategy<Value = Event> {
        let outcome = prop_oneof![
            6 => Just(Outcome::Done),
            1 => Just(Outcome::Interrupted),
            1 => Just(Outcome::Joint),
        ];
        prop_oneof![
            8 => (request(), outcome).prop_map(|(r, o)| Event::Request(r, o)),
            1 => node().prop_map(Event::Kill),
            1 => node().prop_map(Event::Revive),
            1 => node().prop_map(Event::Elect),
            1 => Just(Event::Finish),
        ]
    }

    /// Everyone, half the time; any subset otherwise.
    fn mask() -> impl Strategy<Value = u8> {
        prop_oneof![Just(u8::MAX), any::<u8>()]
    }

    fn step() -> impl Strategy<Value = Step> {
        (event(), mask(), mask()).prop_map(|(event, acked, ready)| Step {
            event,
            acked,
            ready,
        })
    }

    proptest! {
        #[test]
        fn every_accepted_plan_keeps_the_voter_floor_a_live_quorum_and_fresh_ids(
            voters in 1..=5_u64,
            learners in 0..=2_u64,
            alive in mask(),
            steps in proptest::collection::vec(step(), 1..48),
        ) {
            let mut cluster = Cluster::new(voters, learners, alive);
            for step in &steps {
                cluster.step(step)?;
            }
        }
    }
}
