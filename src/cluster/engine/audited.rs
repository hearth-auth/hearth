use tracing::warn;

use crate::cluster::network::{ForwardFailure, ForwardedCall};
use crate::cluster::types::{AuditedWrite, ForwardDeadline, ForwardedAuditOutcome};
use crate::cluster::wire;
use crate::metrics::ForwardedWriteOutcomeLabel as Label;
use crate::storage::{LeaderChain, StorageError};

use super::{ClusterEngine, ClusterError, FORWARD_GRACE};

const MAX_LEADERS_TRIED: usize = 2;

impl ClusterEngine {
    pub(super) async fn chain_on_leader(
        &self,
        write: &AuditedWrite,
    ) -> Result<LeaderChain, ClusterError> {
        let (Some(raft), Some(forwarding)) = (self.raft.as_ref(), self.forwarding.as_ref()) else {
            return Ok(LeaderChain::NoCluster);
        };
        let deadline = tokio::time::Instant::now() + self.write_timeout + FORWARD_GRACE;
        let mut payload: Option<Vec<u8>> = None;
        let mut refused_by = None;
        for _ in 0..MAX_LEADERS_TRIED {
            let known = raft.metrics().borrow().current_leader;
            let leader = match known.filter(|l| Some(*l) != refused_by) {
                Some(leader) => leader,
                None => self.await_leader(raft, refused_by, deadline).await?,
            };
            if Some(leader) == self.self_node_id {
                return Ok(LeaderChain::ThisNode);
            }
            self.await_cluster_id(deadline).await?;
            let sent = match &payload {
                Some(encoded) => encoded.clone(),
                None => payload
                    .insert(wire::encode(write).map_err(|e| {
                        ClusterError::Raft(format!("could not encode a write to forward: {e}"))
                    })?)
                    .clone(),
            };
            let Some(stamp) = forwarding.stamps.next(leader, None, deadline).await else {
                continue;
            };
            let leader_addr = self.node_addr(leader);
            let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
            let answer = forwarding
                .client
                .forward(
                    ForwardedCall::AuditedWrite,
                    leader,
                    &leader_addr,
                    sent,
                    ForwardDeadline::after(stamp, timeout),
                    timeout,
                )
                .await;
            match self.audited_outcome(raft, &leader_addr, answer).await {
                Some(outcome) => return outcome,
                None => refused_by = Some(leader),
            }
        }
        Err(ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        })
    }

    async fn audited_outcome(
        &self,
        raft: &openraft::Raft<crate::cluster::types::HearthRaftConfig>,
        leader_addr: &str,
        answer: Result<Vec<u8>, ForwardFailure>,
    ) -> Option<Result<LeaderChain, ClusterError>> {
        use ForwardedAuditOutcome as Outcome;
        let leader_addr = leader_addr.to_string();
        let answer = match answer {
            Ok(answer) => wire::decode::<Outcome>(&answer).unwrap_or(Outcome::Unknown {
                reason: "the leader's answer could not be decoded".to_string(),
            }),
            Err(ForwardFailure::NotSent(e)) => {
                warn!(leader_addr, error = %e, "could not reach the leader with an audited write");
                crate::metrics::metrics().record_forwarded_write(Label::Unreachable);
                return None;
            }
            Err(ForwardFailure::Unsupported(_)) => Outcome::NotReady,
            Err(ForwardFailure::Unknown(e)) => Outcome::Unknown {
                reason: e.to_string(),
            },
        };
        let (label, outcome) = match answer {
            Outcome::Written { log_index, event } => {
                let applied = self.await_applied(raft, log_index).await;
                (
                    applied_label(&applied),
                    applied.map(|()| LeaderChain::Written(event)),
                )
            }
            Outcome::ConditionUnmet { log_index } => {
                let applied = self.await_applied(raft, log_index).await;
                (
                    applied_label(&applied),
                    applied.map(|()| LeaderChain::ConditionUnmet),
                )
            }
            Outcome::NotReady => (
                Label::Rejected,
                Err(ClusterError::NotLeader { leader_addr }),
            ),
            Outcome::NotLeader => {
                crate::metrics::metrics().record_forwarded_write(Label::NotLeader);
                return None;
            }
            Outcome::Busy => (Label::Busy, Err(ClusterError::LeaderBusy { leader_addr })),
            Outcome::Rejected { reason } => (
                Label::Rejected,
                Err(ClusterError::ForwardRejected {
                    leader_addr,
                    reason,
                }),
            ),
            Outcome::Unknown { reason } => (
                Label::OutcomeUnknown,
                Err(ClusterError::ForwardOutcomeUnknown {
                    leader_addr,
                    reason,
                }),
            ),
        };
        crate::metrics::metrics().record_forwarded_write(label);
        Some(outcome)
    }

    pub(super) async fn serve_audited_write(&self, payload: &[u8]) -> ForwardedAuditOutcome {
        use ForwardedAuditOutcome as Outcome;
        let (Some(raft), Some(forwarding)) = (self.raft.as_ref(), self.forwarding.as_ref()) else {
            return Outcome::Rejected {
                reason: "this node does not run in cluster mode".to_string(),
            };
        };
        let Ok(_permit) = forwarding.permits.try_acquire() else {
            return Outcome::Busy;
        };
        let Ok(write) = wire::decode::<AuditedWrite>(payload) else {
            return Outcome::Rejected {
                reason: "the audited write could not be decoded".to_string(),
            };
        };
        let leads = {
            let metrics = raft.metrics().borrow().clone();
            metrics.running_state.is_ok() && metrics.current_leader == self.self_node_id
        };
        if !leads {
            return Outcome::NotLeader;
        }
        let Some(writer) = forwarding.chain_writer.get().cloned() else {
            return Outcome::NotReady;
        };
        let written = match writer.write(write).await {
            Ok(written) => written,
            Err(StorageError::ClusterUnavailable { .. }) => return Outcome::NotLeader,
            Err(e @ StorageError::ClusterWriteOutcomeUnknown { .. }) => {
                return Outcome::Unknown {
                    reason: e.to_string(),
                }
            }
            Err(e) => {
                return Outcome::Rejected {
                    reason: e.to_string(),
                }
            }
        };
        let committed = raft
            .with_raft_state(|state| state.committed.map(|id| id.index))
            .await;
        match (committed, written) {
            (Ok(log_index), Some(event)) => Outcome::Written {
                log_index: log_index.unwrap_or(0),
                event,
            },
            (Ok(log_index), None) => Outcome::ConditionUnmet {
                log_index: log_index.unwrap_or(0),
            },
            (Err(e), _) => Outcome::Unknown {
                reason: e.to_string(),
            },
        }
    }
}

fn applied_label(applied: &Result<(), ClusterError>) -> Label {
    if applied.is_ok() {
        Label::Committed
    } else {
        Label::NotAppliedLocally
    }
}
