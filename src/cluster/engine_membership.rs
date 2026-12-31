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
use crate::core::Clock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MembershipChange {
    Unchanged,
    Committed { log_index: u64 },
}

const CAUGHT_UP_ENTRIES: u64 = 100;

const ACK_WINDOW: Duration = Duration::from_millis(2 * ELECTION_TIMEOUT_MAX_MS);

const NEXT_REPORT_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

#[derive(Clone)]
pub(super) struct MembershipOps {
    acks: Arc<PeerAcks>,
    permit: Arc<Semaphore>,
    forwarder: Arc<MembersForwarder>,
    auditor: Arc<OnceLock<Arc<dyn MembershipAuditor>>>,
}

impl MembershipOps {
    pub(super) fn new(network: &HearthNetworkFactory) -> Self {
        Self {
            acks: network.peer_acks(),
            permit: Arc::new(Semaphore::new(1)),
            forwarder: Arc::new(network.members_forwarder()),
            auditor: Arc::new(OnceLock::new()),
        }
    }

    pub(super) fn set_auditor(&self, auditor: Arc<dyn MembershipAuditor>) {
        if self.auditor.set(auditor).is_err() {
            warn!("membership auditor already set; ignoring second registration");
        }
    }

    pub(super) fn acks(&self) -> &PeerAcks {
        &self.acks
    }

    pub(super) fn forwarder(&self) -> &MembersForwarder {
        &self.forwarder
    }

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
    pub async fn add_learner(
        &self,
        node_id: u64,
        addr: String,
    ) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Add { node_id, addr }, None, || true)
            .await
    }

    pub async fn promote(&self, node_id: u64) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Promote { node_id }, None, || true)
            .await
    }

    pub async fn remove(&self, node_id: u64) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Remove { node_id }, None, || true)
            .await
    }

    pub async fn replace(&self, dead: u64, new: u64) -> Result<MembershipChange, ClusterError> {
        self.change_membership(MembershipRequest::Replace { dead, new }, None, || true)
            .await
    }

    pub(super) async fn change_membership(
        &self,
        request: MembershipRequest,
        caller: Option<String>,
        in_time: impl Fn() -> bool + Send,
    ) -> Result<MembershipChange, ClusterError> {
        let (Some(raft), Some(ops)) = (self.raft.as_ref(), self.membership.as_ref()) else {
            return Err(ClusterError::Raft(
                "membership changes need cluster mode".to_string(),
            ));
        };
        let Ok(permit) = Arc::clone(&ops.permit).try_acquire_owned() else {
            return Err(ClusterError::MembershipRefused(Refusal::InProgress));
        };
        if self.is_stepping_down() {
            return Err(ClusterError::MembershipRefused(Refusal::Unavailable));
        }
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
        let deadline = Instant::now() + self.write_timeout;
        if matches!(plan, Plan::AddLearner { .. }) {
            purge_before_add(raft, deadline).await?;
        }
        if !in_time() {
            warn!(
                ?request,
                "membership change: the forwarded call came too late; nothing was proposed"
            );
            return Err(ClusterError::MembershipRefused(Refusal::Unavailable));
        }
        info!(?request, ?plan, "membership change: proposing");

        let audit = caller.and_then(|caller| {
            let auditor = Arc::clone(ops.auditor.get()?);
            Some((auditor, caller, request.clone()))
        });
        let task = tokio::spawn(run_plan_and_audit(
            raft.clone(),
            plan,
            permit,
            audit,
            Arc::clone(&self.clock),
        ));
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

fn is_caught_up(report: &RaftMetrics<u64, HearthNode>, id: u64) -> bool {
    let matched = report
        .replication
        .as_ref()
        .and_then(|r| r.get(&id))
        .and_then(|log_id| log_id.map(|l| l.index));
    let last = report.last_log_index.unwrap_or(0);
    matched.is_some_and(|m| last.saturating_sub(m) <= CAUGHT_UP_ENTRIES)
}

fn log_never_purged(report: &RaftMetrics<u64, HearthNode>) -> bool {
    report.purged.is_none()
}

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
        .map_err(|e| not_prepared(&e))?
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
        .map_err(|e| not_prepared(&e))?;
    info!(
        upto,
        "membership change: log purged up to the snapshot; the learner will install it"
    );
    Ok(())
}

fn not_prepared(e: &WaitError) -> ClusterError {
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

async fn run_plan_and_audit(
    raft: openraft::Raft<HearthRaftConfig>,
    plan: Plan,
    permit: OwnedSemaphorePermit,
    audit: Option<(Arc<dyn MembershipAuditor>, String, MembershipRequest)>,
    clock: Arc<dyn Clock>,
) -> Result<MembershipChange, ClusterError> {
    let outcome = run_plan(raft, plan, permit, clock.as_ref()).await;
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

async fn run_plan(
    raft: openraft::Raft<HearthRaftConfig>,
    plan: Plan,
    _permit: OwnedSemaphorePermit,
    clock: &dyn Clock,
) -> Result<MembershipChange, ClusterError> {
    if let Some(node_id) = plan.retires() {
        let retire = RaftCommand::RetireNode {
            leader_timestamp: clock.now().as_micros(),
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum JointState {
    Uniform,
    Uncommitted,
    Committed {
        previous: BTreeSet<u64>,
        newest: BTreeSet<u64>,
    },
}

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
                        ClusterError::MembershipRefused(Refusal::InProgress) => {}
                        ClusterError::MembershipOutcomeUnknown { .. } => return,
                        other => {
                            warn!(
                                error = %other,
                                "membership change: finishing the joint configuration failed"
                            );
                            return;
                        }
                    },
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

    #[test]
    fn only_a_log_never_purged_is_purged_before_an_add() {
        let mut m = report(50, None);
        assert!(log_never_purged(&m));
        m.purged = Some(log_id(0));
        assert!(!log_never_purged(&m));
    }

    #[test]
    fn an_add_whose_snapshot_was_not_ready_in_time_is_refused_as_unavailable() {
        let timeout = WaitError::Timeout(Duration::from_secs(10), "a snapshot".to_string());
        assert!(matches!(
            not_prepared(&timeout),
            ClusterError::MembershipRefused(Refusal::Unavailable)
        ));
        assert!(matches!(
            not_prepared(&WaitError::ShuttingDown),
            ClusterError::Raft(_)
        ));
    }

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
