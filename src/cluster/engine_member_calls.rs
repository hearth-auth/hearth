//! The admin API's membership calls (`cluster-membership-changes` design
//! decision 1, tasks 3.1 and 3.2): read the membership, and make a change and
//! answer the membership after it.
//!
//! Only the leader runs a call. A follower forwards it to the leader over the
//! `ForwardMembershipChange` peer RPC, as it forwards a write (H-3), and
//! answers what the leader answered. A node that serves a forwarded call
//! never forwards it onward: one that does not lead answers
//! [`ForwardedMembersOutcome::NotLeader`], so a forward cannot loop.
//!
//! A child module of the engine, so it reads the engine's Raft handle,
//! retired-ID set and peer acknowledgements. Not on the hot path: an
//! operator call.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, warn};

use super::{
    ClusterEngine, ClusterError, MembershipChange, ELECTION_TIMEOUT_MAX_MS, FORWARD_GRACE,
};
use crate::cluster::members::{
    ForwardedMembersOutcome, MemberRole, MemberView, MembersCall, MembersView,
};
use crate::cluster::membership_plan::{MembershipRequest, Refusal};
use crate::cluster::network::ForwardFailure;
use crate::cluster::wire;
use crate::cluster::MembershipAuditor;

/// What a members call answers: what a change did (`None` for a read), and
/// the membership after it.
type MembersAnswer = (Option<MembershipChange>, MembersView);

impl ClusterEngine {
    /// Installs the auditor this node records each committed change an
    /// operator's call made with, as the leader (see [`MembershipAuditor`]).
    /// The protocol layer calls it when it attaches the engine to its
    /// application state. A no-op in single-node mode; a second call is
    /// ignored with a warning.
    pub fn set_membership_auditor(&self, auditor: Arc<dyn MembershipAuditor>) {
        if let Some(ops) = &self.membership {
            ops.set_auditor(auditor);
        }
    }

    /// The membership as the leader sees it: each voter and learner with
    /// its address, matched index, lag and last contact, the voter sets
    /// (two while joint), and the retired IDs (`GET /admin/cluster/members`).
    /// A follower asks the leader.
    ///
    /// # Errors
    ///
    /// [`ClusterError::MembershipRefused`] with [`Refusal::Unavailable`]
    /// when no leader answered; [`ClusterError::Raft`] in single-node mode,
    /// when this node's Raft core has stopped, or when the leader could not
    /// be asked.
    pub async fn members(&self) -> Result<MembersView, ClusterError> {
        match self.members_here().await {
            Err(ClusterError::MembershipRefused(Refusal::NotLeader { leader_id })) => self
                .forward_members_call(leader_id, MembersCall::List)
                .await
                .map(|(_, view)| view),
            other => other,
        }
    }

    /// Makes the membership change `request` (see [`Self::add_learner`],
    /// [`Self::promote`], [`Self::remove`] and [`Self::replace`]) for
    /// `caller`, a user ID, and answers what it did and the membership after
    /// it. A follower forwards the change to the leader. The leader records
    /// a change that commits with the installed [`MembershipAuditor`] under
    /// `caller` (task 3.3).
    ///
    /// # Errors
    ///
    /// As [`Self::add_learner`], except that a follower forwards the change
    /// rather than answer [`Refusal::NotLeader`]; it answers
    /// [`Refusal::Unavailable`] when no leader took it.
    pub async fn change_members(
        &self,
        request: MembershipRequest,
        caller: &str,
    ) -> Result<(MembershipChange, MembersView), ClusterError> {
        let answer = match self
            .change_members_here(request.clone(), caller.to_string())
            .await
        {
            Err(ClusterError::MembershipRefused(Refusal::NotLeader { leader_id })) => {
                let call = MembersCall::Change {
                    request,
                    caller: caller.to_string(),
                };
                self.forward_members_call(leader_id, call).await?
            }
            other => other?,
        };
        match answer {
            (Some(change), view) => Ok((change, view)),
            (None, _) => Err(ClusterError::Raft(
                "the leader answered a membership change without its outcome".to_string(),
            )),
        }
    }

    /// Serves an `/admin/cluster/members` call a follower forwarded to this
    /// node: runs it if this node leads, and answers in every other case
    /// whether it can have changed anything. Never forwards onward.
    ///
    /// # Errors
    ///
    /// Only when the call does not decode; the decode error is not echoed,
    /// since serde quotes input fragments.
    pub(super) async fn serve_forwarded_members_call(
        &self,
        payload: &[u8],
    ) -> Result<ForwardedMembersOutcome, String> {
        let Ok(call) = wire::decode::<MembersCall>(payload) else {
            return Err(
                "the forwarded members call could not be decoded (are all nodes on the same \
                 Hearth build?)"
                    .to_string(),
            );
        };
        debug!(?call, "serving a forwarded members call");
        let answer = match call {
            MembersCall::List => self.members_here().await.map(|view| (None, view)),
            MembersCall::Change { request, caller } => {
                self.change_members_here(request, caller).await
            }
        };
        Ok(match answer {
            Ok((change, view)) => ForwardedMembersOutcome::Done { change, view },
            Err(ClusterError::MembershipRefused(Refusal::NotLeader { leader_id })) => {
                ForwardedMembersOutcome::NotLeader { leader_id }
            }
            Err(ClusterError::MembershipRefused(refusal)) => {
                ForwardedMembersOutcome::Refused(refusal)
            }
            Err(ClusterError::MembershipOutcomeUnknown { reason }) => {
                ForwardedMembersOutcome::Unknown { reason }
            }
            Err(e) => ForwardedMembersOutcome::Failed {
                reason: e.to_string(),
            },
        })
    }

    /// The membership, if this node leads.
    async fn members_here(&self) -> Result<MembersView, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(no_cluster)?;
        let metrics = raft.metrics().borrow().clone();
        if !metrics.state.is_leader() {
            return Err(ClusterError::MembershipRefused(
                metrics
                    .current_leader
                    .filter(|leader| *leader != metrics.id)
                    .map_or(Refusal::Unavailable, |leader_id| Refusal::NotLeader {
                        leader_id,
                    }),
            ));
        }
        self.members_view().await
    }

    /// Makes the change `request` for `caller` if this node leads, and
    /// reads the membership after it.
    async fn change_members_here(
        &self,
        request: MembershipRequest,
        caller: String,
    ) -> Result<MembersAnswer, ClusterError> {
        let change = self.change_membership(request, Some(caller)).await?;
        Ok((Some(change), self.members_view().await?))
    }

    /// Sends `call` to `leader` and answers what it answered. A call that
    /// provably changed nothing (never sent, or the receiver does not lead)
    /// goes once more to the leader this node or the receiver names.
    async fn forward_members_call(
        &self,
        leader: u64,
        call: MembersCall,
    ) -> Result<MembersAnswer, ClusterError> {
        let (Some(raft), Some(ops)) = (self.raft.as_ref(), self.membership.as_ref()) else {
            return Err(no_cluster());
        };
        let payload = wire::encode(&call).map_err(ClusterError::Raft)?;
        let timeout = self.members_forward_timeout();
        let mut leader = leader;
        for round in 0..2 {
            let addr = self.node_addr(leader);
            let next = match ops
                .forwarder()
                .forward(leader, &addr, payload.clone(), timeout)
                .await
            {
                Ok(answer) => match wire::decode::<ForwardedMembersOutcome>(&answer) {
                    Ok(ForwardedMembersOutcome::Done { change, view }) => {
                        return Ok((change, view));
                    }
                    Ok(ForwardedMembersOutcome::Refused(refusal)) => {
                        return Err(ClusterError::MembershipRefused(refusal));
                    }
                    Ok(ForwardedMembersOutcome::NotLeader { leader_id }) => Some(leader_id),
                    Ok(ForwardedMembersOutcome::Unknown { reason }) => {
                        return Err(ClusterError::MembershipOutcomeUnknown { reason });
                    }
                    Ok(ForwardedMembersOutcome::Failed { reason }) => {
                        return Err(ClusterError::Raft(format!(
                            "the leader failed the call: {reason}"
                        )));
                    }
                    Err(e) => {
                        return Err(outcome_lost(
                            &call,
                            &format!("its answer did not decode: {e}"),
                        ))
                    }
                },
                Err(ForwardFailure::NotSent(e)) => {
                    debug!(leader, error = %e, "members call: not sent to the leader");
                    raft.metrics().borrow().current_leader
                }
                Err(ForwardFailure::Unknown(e)) => {
                    warn!(leader, error = %e, "members call: the leader's answer was lost");
                    return Err(outcome_lost(&call, &e.to_string()));
                }
                Err(ForwardFailure::Unsupported(_)) => {
                    return Err(ClusterError::Raft(
                        "the leader runs a Hearth build without membership call forwarding; \
                         call the leader, or finish the upgrade"
                            .to_string(),
                    ));
                }
            };
            match next {
                Some(next) if round == 0 && next != leader && Some(next) != self.self_node_id => {
                    leader = next;
                }
                _ => break,
            }
        }
        Err(ClusterError::MembershipRefused(Refusal::Unavailable))
    }

    /// How long a follower waits for the leader's answer to a forwarded
    /// members call: the leader's own bound on a change (the write bound),
    /// plus its wait for a second metrics report and for the learner's
    /// preflight answer (one election timeout each), plus [`FORWARD_GRACE`]
    /// so the leader's own answer arrives first.
    fn members_forward_timeout(&self) -> Duration {
        self.write_timeout + Duration::from_millis(2 * ELECTION_TIMEOUT_MAX_MS) + FORWARD_GRACE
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

/// The answer of a forwarded call whose answer was lost: a change may have
/// been made, so its outcome is unknown; a read changed nothing.
fn outcome_lost(call: &MembersCall, why: &str) -> ClusterError {
    match call {
        MembersCall::Change { .. } => ClusterError::MembershipOutcomeUnknown {
            reason: format!("the leader's answer was lost: {why}"),
        },
        MembersCall::List => ClusterError::Raft(format!("the leader's answer was lost: {why}")),
    }
}

/// The answer of a membership call in single-node mode.
fn no_cluster() -> ClusterError {
    ClusterError::Raft("membership calls need cluster mode".to_string())
}
