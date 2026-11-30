//! Online membership changes on the leader (`cluster-membership-changes`
//! design decisions 6 to 8, tasks 2.4 to 2.7).
//!
//! Each call reads what the leader knows (its membership, the retired IDs,
//! which members acknowledged it, which learners are caught up), asks
//! [`plan_membership_change`] what to do, and runs the plan: retire the ID
//! the plan removes, then propose the membership change. A child module of
//! the engine, so it reads the engine's Raft handle and retired-ID set.
//! Before an add, a leader whose log was never purged purges it up to a
//! snapshot ([`purge_before_add`], task 3.11).
//!
//! A leader that wins a term while the configuration is joint finishes the
//! change a previous leader left (design decision 8), and records it in the
//! audit log with the system as its actor: see
//! [`MembershipOps::finish_joint`].
//!
//! Not on the hot path: an operator call, or once per won term.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use openraft::error::{ChangeMembershipError, ClientWriteError, RaftError};
use openraft::metrics::WaitError;
use openraft::raft::ClientWriteResponse;
use openraft::{ChangeMembers, Membership, RaftMetrics};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{info, warn};

use super::{ClusterEngine, ClusterError, ELECTION_TIMEOUT_MAX_MS};
use crate::cluster::members::{ChangeOrigin, MembershipAudit};
use crate::cluster::membership_plan::{
    plan_membership_change, CurrentMembership, LeaderView, Leadership, MembershipRequest, NotReady,
    Plan, Readiness, Refusal,
};
use crate::cluster::network::{HearthNetworkFactory, MembersForwarder, PeerAcks};
use crate::cluster::types::{HearthNode, HearthRaftConfig, RaftCommand};
use crate::cluster::MembershipAuditor;

/// What a membership call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
#[derive(Clone)]
pub(super) struct MembershipOps {
    /// Each peer's latest acknowledgement of this node as leader, recorded
    /// by the peer clients.
    acks: Arc<PeerAcks>,
    /// One change at a time on this node. The permit moves into the task
    /// that runs the change, so it is held until the change ends, even when
    /// the caller stopped waiting.
    permit: Arc<Semaphore>,
    /// Sends an `/admin/cluster/members` call that reached this node as a
    /// follower to the leader.
    forwarder: Arc<MembersForwarder>,
    /// Records each committed change an operator's call made, and each
    /// joint configuration this node finished. Installed by the protocol
    /// layer ([`ClusterEngine::set_membership_auditor`]); until then nothing
    /// is recorded.
    auditor: Arc<OnceLock<Arc<dyn MembershipAuditor>>>,
}

impl MembershipOps {
    /// The membership state of a node whose peer clients `network` makes:
    /// they record each peer's acknowledgements, and forward this node's
    /// members calls to the leader.
    pub(super) fn new(network: &HearthNetworkFactory) -> Self {
        Self {
            acks: network.peer_acks(),
            permit: Arc::new(Semaphore::new(1)),
            forwarder: Arc::new(network.members_forwarder()),
            auditor: Arc::new(OnceLock::new()),
        }
    }

    /// Installs `auditor`; a second one is ignored with a warning.
    pub(super) fn set_auditor(&self, auditor: Arc<dyn MembershipAuditor>) {
        if self.auditor.set(auditor).is_err() {
            warn!("membership auditor already set; ignoring second registration");
        }
    }

    /// Each peer's latest acknowledgement of this node as leader.
    pub(super) fn acks(&self) -> &PeerAcks {
        &self.acks
    }

    /// The client that forwards a members call to the leader.
    pub(super) fn forwarder(&self) -> &MembersForwarder {
        &self.forwarder
    }

    /// Finishes, in its own task, a joint configuration this node finds as
    /// the leader of `term` (design decision 8): once the joint entry has
    /// committed, it proposes the joint configuration's newest voter set,
    /// never the older one. Each proposal waits at most `bound` for its
    /// commit. The task holds this node's change permit, so an operator
    /// change meanwhile answers [`Refusal::InProgress`]. It ends when the
    /// configuration is uniform or this node no longer leads in `term`.
    ///
    /// Once its entry commits, it records the change with the installed
    /// [`MembershipAuditor`] as [`ChangeOrigin::Finisher`] (owner decision
    /// 2026-11-30): the call that started the change answered that its
    /// outcome is unknown and recorded nothing.
    pub(super) fn finish_joint(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        term: u64,
        bound: Duration,
    ) {
        tokio::spawn(finish_joint_configuration(
            raft.clone(),
            term,
            Arc::clone(&self.permit),
            bound,
            Arc::clone(&self.auditor),
        ));
    }
}

impl ClusterEngine {
    /// Adds `node_id`, at peer address `addr`, as a learner
    /// (`add_learner(.., blocking: false)`, design decision 6). Returns once
    /// the membership entry that adds it commits; the learner then catches
    /// up by snapshot, then by log. A leader whose Raft log was never purged
    /// first takes a snapshot and purges its log up to it, so the learner
    /// also gets the rows written before the log began (design decision 10).
    /// An add of a member at the same address answers
    /// [`MembershipChange::Unchanged`].
    ///
    /// # Errors
    ///
    /// [`ClusterError::MembershipRefused`] when a refusal rule fails (design
    /// decision 7), another change is running on this node, or the snapshot
    /// and purge an add needs first were not done within
    /// `cluster.write_timeout_ms` ([`Refusal::Unavailable`]; nothing was
    /// proposed); [`ClusterError::MembershipOutcomeUnknown`] when the change
    /// was proposed and its commit was not seen within
    /// `cluster.write_timeout_ms` or leadership changed during it.
    pub async fn add_learner(
        &self,
        node_id: u64,
        addr: String,
    ) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Add { node_id, addr }, None)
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
        self.change_membership(MembershipRequest::Promote { node_id }, None)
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
        self.change_membership(MembershipRequest::Remove { node_id }, None)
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
        self.change_membership(MembershipRequest::Replace { dead, new }, None)
            .await
    }

    /// Plans `request` and runs the plan. The plan runs in its own task:
    /// openraft drives a voter change's second step (the uniform
    /// configuration) from the caller's future, so a caller that stops
    /// waiting must not leave the cluster joint.
    ///
    /// With a `caller`, the task then records the committed change with the
    /// installed [`MembershipAuditor`] (task 3.3), so a change whose caller
    /// stopped waiting is recorded too. A change that proposed nothing
    /// records nothing.
    pub(super) async fn change_membership(
        &self,
        request: MembershipRequest,
        caller: Option<String>,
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
        // The snapshot an add may need first and the commit wait share one
        // bound, so a follower that forwarded the call still hears this
        // node's answer before it gives up (`members_forward_timeout`).
        let deadline = Instant::now() + self.write_timeout;
        if matches!(plan, Plan::AddLearner { .. }) {
            purge_before_add(raft, deadline).await?;
        }
        info!(?request, ?plan, "membership change: proposing");

        let audit = caller.and_then(|caller| {
            let auditor = Arc::clone(ops.auditor.get()?);
            Some((auditor, caller, request.clone()))
        });
        let task = tokio::spawn(run_plan_and_audit(raft.clone(), plan, permit, audit));
        let timeout_ms = u64::try_from(self.write_timeout.as_millis()).unwrap_or(u64::MAX);
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, task).await {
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

/// Whether this node's Raft log was never purged. openraft 0.9.25 reports in
/// `RaftMetrics::purged` the last log ID removed from the log; `raft.db`
/// persists it (`HearthLogStore::purge`) and openraft reads it back at
/// start-up. `None` means the log still starts at the cluster's first entry:
/// a learner with an empty data directory is sent that log, never a
/// snapshot, and gets no row written before the log began (a cluster formed
/// from copies of a seeded or restored store). `Some` means openraft sends a
/// learner that lacks the purged entries a snapshot, and every snapshot holds
/// the whole store.
fn log_never_purged(report: &RaftMetrics<u64, HearthNode>) -> bool {
    report.purged.is_none()
}

/// Before an add (design decision 10, owner decision 2026-11-30): when this
/// node's log was never purged ([`log_never_purged`]), takes a snapshot,
/// waits until it is built, and purges the log up to it, so the learner
/// installs a snapshot that holds every row of the store, including rows
/// written before the log began. A log purged already needs nothing.
///
/// A snapshot this node already holds is used as it is: every snapshot
/// holds the whole store, and a retry then finishes once a build that
/// outlasted an earlier call's bound is done, without starting another.
///
/// # Errors
///
/// [`Refusal::Unavailable`] when the snapshot or the purge is not seen by
/// `deadline` (the learner is not added; the build and the purge go on, so a
/// retry finds them done); [`ClusterError::Raft`] when the Raft core stopped.
async fn purge_before_add(
    raft: &openraft::Raft<HearthRaftConfig>,
    deadline: Instant,
) -> Result<(), ClusterError> {
    let report = raft.metrics().borrow().clone();
    if !log_never_purged(&report) {
        return Ok(());
    }
    info!(
        snapshot = ?report.snapshot,
        "membership change: the Raft log was never purged; purging it up to a snapshot before \
         the add"
    );
    if report.snapshot.is_none() {
        raft.trigger()
            .snapshot()
            .await
            .map_err(|e| ClusterError::Raft(e.to_string()))?;
    }
    let left = || deadline.saturating_duration_since(Instant::now());
    let upto = raft
        .wait(Some(left()))
        .metrics(
            |m| m.snapshot.is_some(),
            "a snapshot to purge the log up to",
        )
        .await
        .map_err(not_prepared)?
        .snapshot
        .map(|s| s.index)
        .ok_or_else(|| ClusterError::Raft("the snapshot to purge up to is gone".to_string()))?;
    raft.trigger()
        .purge_log(upto)
        .await
        .map_err(|e| ClusterError::Raft(e.to_string()))?;
    raft.wait(Some(left()))
        .metrics(
            |m| m.purged.is_some_and(|p| p.index >= upto),
            "the log purged up to the snapshot",
        )
        .await
        .map_err(not_prepared)?;
    info!(
        upto,
        "membership change: log purged up to the snapshot; the learner will install it"
    );
    Ok(())
}

/// The answer for an add whose snapshot or purge was not seen in time
/// ([`purge_before_add`]). Nothing was proposed, so the add is refused as
/// unavailable and the learner is not added.
fn not_prepared(e: WaitError) -> ClusterError {
    match &e {
        WaitError::Timeout(..) => {
            warn!(
                error = %e,
                "membership change: the snapshot and log purge an add needs were not done \
                 within the write bound; nothing was added. They go on: retry the add"
            );
            ClusterError::MembershipRefused(Refusal::Unavailable)
        }
        WaitError::ShuttingDown => ClusterError::Raft(e.to_string()),
    }
}

/// Runs `plan` ([`run_plan`]) and, once it has committed, records it with
/// `audit`'s auditor under its caller, on the blocking pool (an audit append
/// syncs to disk).
async fn run_plan_and_audit(
    raft: openraft::Raft<HearthRaftConfig>,
    plan: Plan,
    permit: OwnedSemaphorePermit,
    audit: Option<(Arc<dyn MembershipAuditor>, String, MembershipRequest)>,
) -> Result<MembershipChange, ClusterError> {
    let outcome = run_plan(raft, plan, permit).await;
    if let (Ok(MembershipChange::Committed { log_index }), Some((auditor, caller, request))) =
        (&outcome, audit)
    {
        let change = MembershipAudit {
            origin: ChangeOrigin::Call { caller },
            request,
            log_index: *log_index,
        };
        if let Err(e) = tokio::task::spawn_blocking(move || auditor.record(&change)).await {
            warn!(error = %e, "membership change: the audit task failed");
        }
    }
    outcome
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

/// What the leader finds of its newest membership when it comes to finish a
/// joint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JointState {
    /// The newest configuration is uniform: nothing to finish.
    Uniform,
    /// The newest configuration is joint and not committed yet. The first
    /// entry of the leader's term commits it.
    Uncommitted,
    /// The newest configuration is joint and committed: `newest` is its
    /// newest voter set, the one the change was heading for.
    Committed {
        /// The voter set the change started from.
        previous: BTreeSet<u64>,
        /// The voter set to propose.
        newest: BTreeSet<u64>,
    },
}

/// Reads [`JointState`] from the leader's newest membership `effective`, and
/// whether that membership is the committed one.
fn joint_state(effective: &Membership<u64, HearthNode>, committed: bool) -> JointState {
    match effective.get_joint_config().as_slice() {
        [.., previous, newest] if committed => JointState::Committed {
            previous: previous.clone(),
            newest: newest.clone(),
        },
        [_, _, ..] => JointState::Uncommitted,
        _ => JointState::Uniform,
    }
}

/// The change a joint configuration from `previous` to `newest` makes, for
/// its audit event: one voter added is a promote, one removed a remove, one
/// of each a replace. `None` for any other shape, which no Hearth call
/// makes: each changes one voter (design decision 6).
fn finished_change(previous: &BTreeSet<u64>, newest: &BTreeSet<u64>) -> Option<MembershipRequest> {
    let added: Vec<u64> = newest.difference(previous).copied().collect();
    let removed: Vec<u64> = previous.difference(newest).copied().collect();
    match (added.as_slice(), removed.as_slice()) {
        ([node_id], []) => Some(MembershipRequest::Promote { node_id: *node_id }),
        ([], [node_id]) => Some(MembershipRequest::Remove { node_id: *node_id }),
        ([new], [dead]) => Some(MembershipRequest::Replace {
            dead: *dead,
            new: *new,
        }),
        _ => None,
    }
}

/// The body of [`MembershipOps::finish_joint`]. Reads the membership on
/// every metrics report of this node until there is nothing left to do.
async fn finish_joint_configuration(
    raft: openraft::Raft<HearthRaftConfig>,
    term: u64,
    permit: Arc<Semaphore>,
    bound: Duration,
    auditor: Arc<OnceLock<Arc<dyn MembershipAuditor>>>,
) {
    let leads = |m: &RaftMetrics<u64, HearthNode>| m.state.is_leader() && m.current_term == term;
    let mut reports = raft.metrics();
    if !leads(&reports.borrow_and_update()) {
        return;
    }
    // An operator change of an earlier term may still hold the permit.
    let _permit = loop {
        tokio::select! {
            held = Arc::clone(&permit).acquire_owned() => match held {
                Ok(held) => break held,
                Err(_) => return,
            },
            changed = reports.changed() => {
                if changed.is_err() || !leads(&reports.borrow_and_update()) {
                    return;
                }
            }
        }
    };
    loop {
        if !leads(&reports.borrow_and_update()) {
            return;
        }
        let Ok(state) = raft
            .with_raft_state(|st| {
                let effective = st.membership_state.effective();
                joint_state(
                    effective.membership(),
                    effective.log_id() == st.membership_state.committed().log_id(),
                )
            })
            .await
        else {
            return;
        };
        match state {
            JointState::Uniform => return,
            JointState::Uncommitted => {}
            JointState::Committed { previous, newest } => {
                info!(
                    term,
                    voters = ?newest,
                    "membership change: finishing the joint configuration a previous leader left"
                );
                let change = ChangeMembers::ReplaceAllVoters(newest.clone());
                match tokio::time::timeout(bound, raft.change_membership(change, false)).await {
                    Ok(Ok(resp)) => {
                        info!(
                            log_index = resp.log_id.index,
                            "membership change: joint configuration finished"
                        );
                        audit_finished(&auditor, &previous, newest, resp.log_id.index).await;
                        return;
                    }
                    Ok(Err(e)) => match change_failed(e) {
                        // A proposal of this term is still uncommitted: read
                        // again on the next report.
                        ClusterError::MembershipRefused(Refusal::InProgress) => {}
                        // No longer leading: the next leader finishes it.
                        ClusterError::MembershipOutcomeUnknown { .. } => return,
                        other => {
                            warn!(
                                error = %other,
                                "membership change: finishing the joint configuration failed"
                            );
                            return;
                        }
                    },
                    // The uniform entry, once proposed, is read on the next
                    // report: it commits, or a later leader finishes it.
                    Err(_) => warn!(
                        timeout_ms = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX),
                        "membership change: the finishing entry was not committed within the \
                         write bound"
                    ),
                }
            }
        }
        if reports.changed().await.is_err() {
            return;
        }
    }
}

/// Records, with the installed auditor, the change whose joint configuration
/// from `previous` to `voters` this leader finished, its entry committed at
/// `log_index` (owner decision 2026-11-30). The system made it: the call
/// that started it answered that its outcome is unknown. On the blocking
/// pool, as an operator's change is recorded.
async fn audit_finished(
    auditor: &OnceLock<Arc<dyn MembershipAuditor>>,
    previous: &BTreeSet<u64>,
    voters: BTreeSet<u64>,
    log_index: u64,
) {
    let Some(auditor) = auditor.get().map(Arc::clone) else {
        return;
    };
    let Some(request) = finished_change(previous, &voters) else {
        warn!(
            ?previous,
            ?voters,
            log_index,
            "membership change: the finished joint configuration changes more than one voter; \
             no audit event names it"
        );
        return;
    };
    let change = MembershipAudit {
        origin: ChangeOrigin::Finisher { voters },
        request,
        log_index,
    };
    if let Err(e) = tokio::task::spawn_blocking(move || auditor.record(&change)).await {
        warn!(error = %e, "membership change: the audit task failed");
    }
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

    /// Design decision 8: a new leader proposes the newest voter set of a
    /// committed joint configuration, never the older one, and waits while
    /// the joint entry is uncommitted.
    #[test]
    fn a_committed_joint_configuration_is_finished_with_its_newest_voter_set() {
        let nodes = || {
            (1..=4)
                .map(|n| (n, HearthNode::default()))
                .collect::<BTreeMap<_, _>>()
        };
        let old = BTreeSet::from([1, 2, 3]);
        let new = BTreeSet::from([1, 3, 4]);
        let joint = Membership::new(vec![old.clone(), new.clone()], nodes());
        let uniform = Membership::new(vec![new.clone()], nodes());
        assert_eq!(
            joint_state(&joint, true),
            JointState::Committed {
                previous: old.clone(),
                newest: new,
            },
            "the newest voter set is proposed, not {old:?}"
        );
        assert_eq!(joint_state(&joint, false), JointState::Uncommitted);
        assert_eq!(joint_state(&uniform, true), JointState::Uniform);
        assert_eq!(joint_state(&uniform, false), JointState::Uniform);
    }

    /// Owner decision 2026-11-30: the finisher audits the change a joint
    /// configuration was heading for, read from its two voter sets. One
    /// voter added is a promote, one removed is a remove, one of each is a
    /// replace. No Hearth call makes any other joint configuration.
    #[test]
    fn a_joint_configuration_names_the_change_it_finishes() {
        let set = |ids: &[u64]| ids.iter().copied().collect::<BTreeSet<u64>>();
        assert_eq!(
            finished_change(&set(&[1, 2, 3]), &set(&[1, 2, 3, 4])),
            Some(MembershipRequest::Promote { node_id: 4 })
        );
        assert_eq!(
            finished_change(&set(&[1, 2, 3, 4]), &set(&[1, 3, 4])),
            Some(MembershipRequest::Remove { node_id: 2 })
        );
        assert_eq!(
            finished_change(&set(&[1, 2, 3]), &set(&[1, 3, 4])),
            Some(MembershipRequest::Replace { dead: 2, new: 4 })
        );
        for (previous, newest) in [
            (set(&[1, 2, 3]), set(&[1, 4, 5])),
            (set(&[1, 2, 3]), set(&[1, 2, 3, 4, 5])),
            (set(&[1, 2, 3, 4, 5]), set(&[1, 2, 3])),
            (set(&[1, 2, 3]), set(&[1, 2, 3])),
        ] {
            assert_eq!(
                finished_change(&previous, &newest),
                None,
                "{previous:?} to {newest:?}"
            );
        }
    }

    /// Design decision 10 (owner decision 2026-11-30): a leader whose report
    /// names no purged log ID purges its log up to a snapshot before an add;
    /// a leader that purged any entry, even only the first, does not.
    #[test]
    fn only_a_log_never_purged_is_purged_before_an_add() {
        let mut m = report(50, None);
        assert!(log_never_purged(&m));
        m.purged = Some(log_id(0));
        assert!(!log_never_purged(&m));
    }

    /// An add whose snapshot or purge was not seen in time proposed nothing:
    /// it is refused as unavailable, not answered as an unknown outcome.
    #[test]
    fn an_add_whose_snapshot_was_not_ready_in_time_is_refused_as_unavailable() {
        let timeout = WaitError::Timeout(Duration::from_secs(10), "a snapshot".to_string());
        assert!(matches!(
            not_prepared(timeout),
            ClusterError::MembershipRefused(Refusal::Unavailable)
        ));
        assert!(matches!(
            not_prepared(WaitError::ShuttingDown),
            ClusterError::Raft(_)
        ));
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
