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

/// The spec's "Shrinking a 3-voter cluster". A cluster formed with fewer
/// than 3 voters changes nothing either: the rule reads the voter set after
/// every change, learner changes included.
#[test]
fn a_change_that_leaves_fewer_than_three_voters_is_refused() {
    let m = uniform(&[1, 2, 3], &[]);
    let ack = led_by_1(&[2, 3], &[]);
    assert_eq!(plan(&m, &ack, &[], &remove(3)), Err(Refusal::TooFewVoters));
    let two = uniform(&[1, 2], &[3]);
    let ack = led_by_1(&[2, 3], &[3]);
    for request in [add(4), remove(3), replace(2, 3)] {
        assert_eq!(
            plan(&two, &ack, &[], &request),
            Err(Refusal::TooFewVoters),
            "{request:?}"
        );
    }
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

/// Includes the spec's "A replacement reuses the dead node's ID".
#[test]
fn an_id_that_is_a_member_or_retired_is_used() {
    let m = uniform(&[1, 2, 4], &[5]);
    let ack = led_by_1(&[2, 4, 5], &[5]);
    for id in [1, 2, 5, 3] {
        assert_eq!(
            plan(&m, &ack, &[3], &add(id)),
            Err(Refusal::NodeIdUsed),
            "add {id}"
        );
    }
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
