use std::sync::atomic::Ordering;

use openraft::error::{ClientWriteError, RaftError};
use openraft::metrics::WaitError;
use openraft::raft::ClientWriteResponse;
use openraft::RaftMetrics;
use tracing::warn;

use crate::cluster::network::{ForwardFailure, ForwardedCall};
use crate::cluster::types::{
    FollowerStamp, ForwardDeadline, ForwardedWrite, ForwardedWriteOutcome, HearthLogResponse,
    HearthNode, HearthRaftConfig, RaftCommand,
};
use crate::cluster::wire::{self, MAX_COMMAND_BYTES};
use crate::core::RealmId;
use crate::metrics::ForwardedWriteOutcomeLabel;
use crate::storage::{InTimeWrite, RowWrite, StorageError};

use super::{ClusterEngine, ClusterError, Forwarding, FORWARD_GRACE};

fn check_command_size(cmd: &RaftCommand) -> Result<(), ClusterError> {
    let size = cmd.wire_size_estimate();
    if size > MAX_COMMAND_BYTES {
        return Err(ClusterError::CommandTooLarge {
            size,
            limit: MAX_COMMAND_BYTES,
        });
    }
    Ok(())
}
enum LocalProposal {
    NotLeader(Option<u64>),
    Failed(ClusterError),
}
enum ForwardAttempt {
    Committed {
        log_index: u64,
        response: HearthLogResponse,
    },
    Retryable(Option<u64>),
    TooLate,
    Failed(ClusterError),
}
struct PlaceInFlight<'a> {
    _permit: Option<tokio::sync::SemaphorePermit<'a>>,
    deadline: tokio::time::Instant,
}

pub(super) const MAX_ROUTING_ROUNDS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Leadership {
    pub(super) node: u64,
    pub(super) term: u64,
}

impl Leadership {
    pub(super) fn in_report(report: &RaftMetrics<u64, HearthNode>) -> Option<Self> {
        report.current_leader.map(|node| Self {
            node,
            term: report.current_term,
        })
    }
}

impl ClusterEngine {
    pub(super) async fn propose(&self, cmd: RaftCommand) -> Result<(), ClusterError> {
        self.propose_with_response(cmd).await.map(|_| ())
    }

    pub(super) async fn propose_with_response(
        &self,
        cmd: RaftCommand,
    ) -> Result<HearthLogResponse, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(|| {
            ClusterError::Raft("propose called on single-node engine".to_string())
        })?;
        check_command_size(&cmd)?;
        let ends_access = crate::storage::is_ending_access();
        let deadline = tokio::time::Instant::now() + self.write_timeout + FORWARD_GRACE;
        let mut forwards = 0_u8;
        let mut refused_by: Option<Leadership> = None;
        let mut named: Option<u64> = None;
        let mut stale: Option<FollowerStamp> = None;

        for _ in 0..MAX_ROUTING_ROUNDS {
            if !self.await_step_down(deadline).await {
                return Err(ClusterError::NotLeader {
                    leader_addr: self.current_leader_addr(),
                });
            }
            let place = self.place_in_flight().await?;
            let hint = match self
                .propose_local(raft, cmd.clone(), ends_access, place)
                .await
            {
                Ok(resp) => return Ok(resp.data),
                Err(LocalProposal::NotLeader(hint)) => hint,
                Err(LocalProposal::Failed(e)) => return Err(e),
            };
            let Some(forwarding) = self.forwarding.as_ref() else {
                return Err(ClusterError::NotLeader {
                    leader_addr: self.current_leader_addr(),
                });
            };
            let known = {
                let report = raft.metrics();
                let report = report.borrow();
                let term = report.current_term;
                let named = named.take().map(|node| Leadership { node, term });
                named.or_else(|| Leadership::in_report(&report).filter(|l| Some(l.node) == hint))
            };
            let leadership = match known.filter(|known| Some(*known) != refused_by) {
                Some(leadership) => leadership,
                None => self.await_leader(raft, refused_by, deadline).await?,
            };
            let leader = leadership.node;
            if Some(leader) == self.self_node_id {
                continue;
            }
            self.await_cluster_id(deadline).await?;
            let Some(stamp) = forwarding.stamps.next(leader, stale, deadline).await else {
                continue;
            };
            let leader_addr = self.node_addr(leader);
            let write = ForwardedWrite {
                command: &cmd,
                ends_access,
            };
            match self
                .forward_once(forwarding, (leader, stamp), &leader_addr, &write, deadline)
                .await
            {
                ForwardAttempt::Committed {
                    log_index,
                    response,
                } => {
                    let applied = self.await_applied(raft, log_index).await;
                    crate::metrics::metrics().record_forwarded_write(if applied.is_ok() {
                        ForwardedWriteOutcomeLabel::Committed
                    } else {
                        ForwardedWriteOutcomeLabel::NotAppliedLocally
                    });
                    applied?;
                    return Ok(response);
                }
                ForwardAttempt::TooLate => {
                    stale = Some(stamp);
                    named = Some(leader);
                }
                ForwardAttempt::Retryable(next) if forwards == 0 => {
                    forwards += 1;
                    refused_by = Some(leadership);
                    named = next;
                }
                ForwardAttempt::Retryable(_) => {
                    return Err(ClusterError::NotLeader { leader_addr });
                }
                ForwardAttempt::Failed(e) => return Err(e),
            }
        }
        Err(ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        })
    }

    pub(super) async fn write_batch_in_time(
        &self,
        realm_id: &RealmId,
        rows: RowWrite<'_>,
        in_time: &(dyn Fn() -> bool + Sync),
    ) -> Result<InTimeWrite, ClusterError> {
        let not_leader = || ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        };
        let raft = self.raft.as_ref().ok_or_else(not_leader)?;
        let ends_access = crate::storage::is_ending_access();
        let mut cmd = RaftCommand::WriteBatchIf {
            leader_timestamp: self.leader_timestamp_now(),
            realm: realm_id.clone(),
            conditions: rows.conditions.to_vec(),
            puts: rows.puts.to_vec(),
            deletes: rows.deletes.to_vec(),
        };
        check_command_size(&cmd)?;
        if self.is_stepping_down() {
            return Err(not_leader());
        }
        let place = self.place_in_flight().await?;
        cmd = cmd.restamped(self.leader_timestamp_now());
        if !in_time() {
            return Ok(InTimeWrite::TooLate);
        }
        match self.propose_local(raft, cmd, ends_access, place).await {
            Ok(resp) if resp.data.success => Ok(InTimeWrite::Written),
            Ok(_) => Ok(InTimeWrite::ConditionUnmet),
            Err(LocalProposal::NotLeader(_)) => Err(not_leader()),
            Err(LocalProposal::Failed(e)) => Err(e),
        }
    }

    async fn place_in_flight(&self) -> Result<PlaceInFlight<'_>, ClusterError> {
        let deadline = tokio::time::Instant::now() + self.write_timeout;
        let permit = match self.forwarding.as_ref() {
            None => None,
            Some(forwarding) => {
                match tokio::time::timeout_at(deadline, forwarding.proposals.acquire()).await {
                    Ok(permit) => permit.ok(),
                    Err(_) => {
                        return Err(ClusterError::LeaderBusy {
                            leader_addr: self.current_leader_addr(),
                        })
                    }
                }
            }
        };
        Ok(PlaceInFlight {
            _permit: permit,
            deadline,
        })
    }

    async fn propose_local(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        cmd: RaftCommand,
        ends_access: bool,
        place: PlaceInFlight<'_>,
    ) -> Result<ClientWriteResponse<HearthRaftConfig>, LocalProposal> {
        if self.is_stepping_down() {
            return Err(LocalProposal::NotLeader(None));
        }
        let leads = raft.metrics().borrow().current_leader == self.self_node_id;
        if leads && !ends_access && cmd.stores_data() {
            self.inner
                .refuse_if_disk_full()
                .map_err(|e| LocalProposal::Failed(ClusterError::Storage(e)))?;
        }
        let log_cuts = || {
            self.forwarding
                .as_ref()
                .map_or(0, |f| f.log_cuts.load(Ordering::SeqCst))
        };
        let cuts_before = log_cuts();
        let Ok(outcome) = tokio::time::timeout_at(place.deadline, raft.client_write(cmd)).await
        else {
            let timeout_ms = u64::try_from(self.write_timeout.as_millis()).unwrap_or(u64::MAX);
            let leader_addr = self.current_leader_addr();
            warn!(
                timeout_ms,
                leader_addr = %leader_addr,
                "replicated write did not reach quorum commit within the configured bound"
            );
            return Err(LocalProposal::Failed(ClusterError::WriteTimeout {
                timeout_ms,
                leader_addr,
            }));
        };
        outcome.map_err(|e| match e {
            RaftError::APIError(ClientWriteError::ForwardToLeader(_))
                if log_cuts() != cuts_before =>
            {
                LocalProposal::Failed(ClusterError::CutOffFromLog)
            }
            RaftError::APIError(ClientWriteError::ForwardToLeader(fwd)) => {
                LocalProposal::NotLeader(fwd.leader_id)
            }
            RaftError::Fatal(e) => {
                let reason = e.to_string();
                LocalProposal::Failed(ClusterError::StoppedDuringWrite { reason })
            }
            RaftError::APIError(e) => LocalProposal::Failed(ClusterError::Raft(e.to_string())),
        })
    }

    pub(super) async fn await_leader(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        exclude: Option<Leadership>,
        deadline: tokio::time::Instant,
    ) -> Result<Leadership, ClusterError> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let found = raft
            .wait(Some(remaining))
            .metrics(
                |m| Leadership::in_report(m).is_some_and(|l| Some(l) != exclude),
                "a leader to forward a write to",
            )
            .await;
        match found.ok().as_ref().and_then(Leadership::in_report) {
            Some(leadership) => Ok(leadership),
            None => Err(ClusterError::NotLeader {
                leader_addr: self.current_leader_addr(),
            }),
        }
    }

    pub(super) async fn await_cluster_id(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), ClusterError> {
        let Some(identity) = self.cluster_identity.as_ref() else {
            return Ok(());
        };
        if identity.await_forwardable(deadline).await {
            return Ok(());
        }
        warn!(
            "a leader offered this node a cluster ID that it has not adopted within the write \
             bound; no write was forwarded"
        );
        Err(ClusterError::NotLeader {
            leader_addr: self.current_leader_addr(),
        })
    }

    pub(super) fn node_addr(&self, node: u64) -> String {
        let Some(raft) = &self.raft else {
            return "unknown".to_string();
        };
        let metrics = raft.metrics().borrow().clone();
        let addr = metrics
            .membership_config
            .nodes()
            .find(|(id, _)| **id == node)
            .map_or_else(|| "unknown".to_string(), |(_, n)| n.addr.clone());
        addr
    }

    async fn forward_once(
        &self,
        forwarding: &Forwarding,
        (leader, leader_stamp): (u64, FollowerStamp),
        leader_addr: &str,
        write: &ForwardedWrite<&RaftCommand>,
        deadline: tokio::time::Instant,
    ) -> ForwardAttempt {
        let (attempt, label) = self
            .forward_once_unrecorded(
                forwarding,
                (leader, leader_stamp),
                leader_addr,
                write,
                deadline,
            )
            .await;
        if let Some(label) = label {
            crate::metrics::metrics().record_forwarded_write(label);
        }
        attempt
    }

    async fn forward_once_unrecorded(
        &self,
        forwarding: &Forwarding,
        (leader, leader_stamp): (u64, FollowerStamp),
        leader_addr: &str,
        write: &ForwardedWrite<&RaftCommand>,
        deadline: tokio::time::Instant,
    ) -> (ForwardAttempt, Option<ForwardedWriteOutcomeLabel>) {
        use ForwardedWriteOutcomeLabel as L;
        let payload = match wire::encode(write) {
            Ok(p) => p,
            Err(e) => {
                return (
                    ForwardAttempt::Failed(ClusterError::Raft(format!(
                        "could not encode a write to forward: {e}"
                    ))),
                    Some(L::Rejected),
                )
            }
        };
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        let unknown = |reason: String| {
            ForwardAttempt::Failed(ClusterError::ForwardOutcomeUnknown {
                leader_addr: leader_addr.to_string(),
                reason,
            })
        };
        let answer = match forwarding
            .client
            .forward(
                ForwardedCall::Write,
                leader,
                leader_addr,
                payload,
                ForwardDeadline::after(leader_stamp, timeout),
                timeout,
            )
            .await
        {
            Ok(answer) => answer,
            Err(ForwardFailure::NotSent(e)) => {
                warn!(leader, leader_addr, error = %e, "could not reach the leader to forward a write");
                return (ForwardAttempt::Retryable(None), Some(L::Unreachable));
            }
            Err(ForwardFailure::Unsupported(e)) => {
                return (
                    ForwardAttempt::Failed(ClusterError::ForwardRejected {
                        leader_addr: leader_addr.to_string(),
                        reason: format!(
                            "the leader runs a Hearth build without follower write forwarding \
                             ({e}); mixed-version clusters are not supported"
                        ),
                    }),
                    Some(L::Rejected),
                );
            }
            Err(ForwardFailure::Unknown(e)) => {
                warn!(
                    leader,
                    leader_addr,
                    error = %e,
                    "lost the leader's answer to a forwarded write; its outcome is unknown"
                );
                return (unknown(e.to_string()), Some(L::OutcomeUnknown));
            }
        };
        match wire::decode::<ForwardedWriteOutcome>(&answer) {
            Ok(ForwardedWriteOutcome::Committed {
                log_index,
                response,
            }) => (
                ForwardAttempt::Committed {
                    log_index,
                    response,
                },
                None,
            ),
            Ok(ForwardedWriteOutcome::NotLeader { leader_id }) => {
                (ForwardAttempt::Retryable(leader_id), Some(L::NotLeader))
            }
            Ok(ForwardedWriteOutcome::TooLate) => (ForwardAttempt::TooLate, None),
            Ok(ForwardedWriteOutcome::Busy) => (
                ForwardAttempt::Failed(ClusterError::LeaderBusy {
                    leader_addr: leader_addr.to_string(),
                }),
                Some(L::Busy),
            ),
            Ok(ForwardedWriteOutcome::DiskFull) => (
                ForwardAttempt::Failed(ClusterError::Storage(StorageError::DiskFull)),
                Some(L::Rejected),
            ),
            Ok(ForwardedWriteOutcome::Rejected { reason }) => (
                ForwardAttempt::Failed(ClusterError::ForwardRejected {
                    leader_addr: leader_addr.to_string(),
                    reason,
                }),
                Some(L::Rejected),
            ),
            Ok(ForwardedWriteOutcome::Unknown { reason }) => {
                (unknown(reason), Some(L::OutcomeUnknown))
            }
            Err(_) => (
                unknown("the leader's answer could not be decoded".to_string()),
                Some(L::OutcomeUnknown),
            ),
        }
    }

    pub(super) async fn await_applied(
        &self,
        raft: &openraft::Raft<HearthRaftConfig>,
        log_index: u64,
    ) -> Result<(), ClusterError> {
        match raft
            .wait(Some(self.write_timeout))
            .applied_index_at_least(Some(log_index), "a forwarded write to apply locally")
            .await
        {
            Ok(_) => Ok(()),
            Err(WaitError::Timeout(..)) => Err(ClusterError::NotAppliedLocally {
                log_index,
                timeout_ms: u64::try_from(self.write_timeout.as_millis()).unwrap_or(u64::MAX),
            }),
            Err(WaitError::ShuttingDown) => Err(ClusterError::StoppedDuringWrite {
                reason: "this node's Raft core stopped before it applied a write of the leader"
                    .to_string(),
            }),
        }
    }

    pub(super) async fn serve_forwarded_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> ForwardedWriteOutcome {
        let (Some(raft), Some(forwarding), Some(gate)) = (
            self.raft.as_ref(),
            self.forwarding.as_ref(),
            self.read_gate.as_ref(),
        ) else {
            return ForwardedWriteOutcome::Rejected {
                reason: "this node does not run in cluster mode".to_string(),
            };
        };
        let Ok(_permit) = forwarding.permits.try_acquire() else {
            return ForwardedWriteOutcome::Busy;
        };
        let Ok(write) = wire::decode::<ForwardedWrite<RaftCommand>>(payload) else {
            return ForwardedWriteOutcome::Rejected {
                reason: "the forwarded command could not be decoded (are all nodes on the same \
                         Hearth build?)"
                    .to_string(),
            };
        };
        if let Err(e) = check_command_size(&write.command) {
            return ForwardedWriteOutcome::Rejected {
                reason: e.to_string(),
            };
        }
        if self.is_stepping_down() || raft.metrics().borrow().running_state.is_err() {
            return ForwardedWriteOutcome::NotLeader { leader_id: None };
        }
        let Ok(place) = self.place_in_flight().await else {
            return ForwardedWriteOutcome::Busy;
        };
        let cmd = write.command.restamped(self.leader_timestamp_now());
        if !gate.in_time(deadline) {
            warn!("a forwarded write arrived too late to be proposed; it was not written");
            crate::metrics::metrics().record_forwarded_write(ForwardedWriteOutcomeLabel::TooLate);
            return ForwardedWriteOutcome::TooLate;
        }
        match self
            .propose_local(raft, cmd, write.ends_access, place)
            .await
        {
            Ok(resp) => ForwardedWriteOutcome::Committed {
                log_index: resp.log_id.index,
                response: resp.data,
            },
            Err(LocalProposal::NotLeader(leader_id)) => ForwardedWriteOutcome::NotLeader {
                leader_id: leader_id.filter(|l| Some(*l) != self.self_node_id),
            },
            Err(LocalProposal::Failed(ClusterError::Storage(StorageError::DiskFull))) => {
                ForwardedWriteOutcome::DiskFull
            }
            Err(LocalProposal::Failed(e)) => ForwardedWriteOutcome::Unknown {
                reason: e.to_string(),
            },
        }
    }
}
