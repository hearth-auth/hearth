use std::sync::{Arc, Weak};

use tracing::{debug, warn};

use crate::cluster::network::{ForwardFailure, ForwardedCall};
use crate::cluster::types::{
    AuditedWrite, ChainedAnswer, FollowerStamp, ForwardDeadline, ForwardedAuditOutcome,
};
use crate::cluster::wire;
use crate::metrics::ForwardedWriteOutcomeLabel as Label;
use crate::storage::{ClusterUnavailableCause, LeaderChain, StorageError};

use super::forwarding::{Leadership, MAX_ROUTING_ROUNDS};
use super::{ClusterEngine, ClusterError, FORWARD_GRACE};

const MAX_LEADERS_TRIED: usize = 2;

enum Sent {
    Done(Result<LeaderChain, ClusterError>),
    TooLate,
    AskNext,
}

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
        let mut stale: Option<FollowerStamp> = None;
        let mut tried = 0;
        for _ in 0..MAX_ROUTING_ROUNDS {
            let known = Leadership::in_report(&raft.metrics().borrow());
            let leadership = match known.filter(|known| Some(*known) != refused_by) {
                Some(leadership) => leadership,
                None => self.await_leader(raft, refused_by, deadline).await?,
            };
            let leader = leadership.node;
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
            let Some(stamp) = forwarding.stamps.next(leader, stale, deadline).await else {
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
                Sent::Done(outcome) => return outcome,
                Sent::TooLate => stale = Some(stamp),
                Sent::AskNext => {
                    refused_by = Some(leadership);
                    tried += 1;
                    if tried == MAX_LEADERS_TRIED {
                        break;
                    }
                }
            }
        }
        Err(ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        })
    }

    fn leads_on(&self, raft: &openraft::Raft<crate::cluster::types::HearthRaftConfig>) -> bool {
        let metrics = raft.metrics().borrow().clone();
        metrics.running_state.is_ok() && metrics.current_leader == self.self_node_id
    }

    async fn audited_outcome(
        &self,
        raft: &openraft::Raft<crate::cluster::types::HearthRaftConfig>,
        leader_addr: &str,
        answer: Result<Vec<u8>, ForwardFailure>,
    ) -> Sent {
        use ForwardedAuditOutcome as Outcome;
        let leader_addr = leader_addr.to_string();
        let answer = match answer {
            Ok(answer) => wire::decode::<Outcome>(&answer).unwrap_or(Outcome::Unknown {
                reason: "the leader's answer could not be decoded".to_string(),
            }),
            Err(ForwardFailure::NotSent(e)) => {
                warn!(leader_addr, error = %e, "could not reach the leader with an audited write");
                crate::metrics::metrics().record_forwarded_write(Label::Unreachable);
                return Sent::AskNext;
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
                return Sent::AskNext;
            }
            Outcome::TooLate => return Sent::TooLate,
            Outcome::Busy => (Label::Busy, Err(ClusterError::LeaderBusy { leader_addr })),
            Outcome::DiskFull => (
                Label::Rejected,
                Err(ClusterError::Storage(StorageError::DiskFull)),
            ),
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
        Sent::Done(outcome)
    }

    pub(super) async fn serve_audited_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> ForwardedAuditOutcome {
        use ForwardedAuditOutcome as Outcome;
        let (Some(raft), Some(forwarding), Some(gate)) = (
            self.raft.as_ref(),
            self.forwarding.as_ref(),
            self.read_gate.clone(),
        ) else {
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
        if !self.leads_on(raft) {
            return Outcome::NotLeader;
        }
        let Some(writer) = forwarding.chain_writer.get().and_then(Weak::upgrade) else {
            return Outcome::NotReady;
        };
        let written = match writer
            .write(write, Arc::new(move || gate.in_time(deadline)))
            .await
        {
            Ok(ChainedAnswer::Written(event)) => Some(event),
            Ok(ChainedAnswer::ConditionUnmet) => None,
            Ok(ChainedAnswer::TooLate) => {
                warn!(
                    "a forwarded audited write arrived too late to be proposed; it was not written"
                );
                crate::metrics::metrics().record_forwarded_write(Label::TooLate);
                return Outcome::TooLate;
            }
            Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::LeaderBusy,
                ..
            }) => return Outcome::Busy,
            Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::NotInContact,
                ..
            }) if self.leads_on(raft) => {
                debug!("a new leader waits for its followers; the audited write is sent again");
                return Outcome::TooLate;
            }
            Err(StorageError::ClusterUnavailable { .. }) => return Outcome::NotLeader,
            Err(e @ StorageError::ClusterWriteOutcomeUnknown { .. }) => {
                return Outcome::Unknown {
                    reason: e.to_string(),
                }
            }
            Err(StorageError::DiskFull) => return Outcome::DiskFull,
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
