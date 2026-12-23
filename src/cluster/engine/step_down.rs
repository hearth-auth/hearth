use std::time::Duration;

use openraft::ServerState;
use tokio::sync::watch;

use super::{ClusterEngine, ClusterError};
use crate::cluster::types::HearthRaftConfig;

const STEP_DOWN_WAIT: Duration = Duration::from_secs(20);

struct SteppingDown<'a> {
    raft: &'a openraft::Raft<HearthRaftConfig>,
    flag: &'a watch::Sender<bool>,
}

impl<'a> SteppingDown<'a> {
    fn begin(
        raft: &'a openraft::Raft<HearthRaftConfig>,
        flag: &'a watch::Sender<bool>,
    ) -> Option<Self> {
        if flag.send_replace(true) {
            return None;
        }
        raft.runtime_config().heartbeat(false);
        raft.runtime_config().elect(false);
        Some(Self { raft, flag })
    }
}

impl Drop for SteppingDown<'_> {
    fn drop(&mut self) {
        self.raft.runtime_config().elect(true);
        self.raft.runtime_config().heartbeat(true);
        self.flag.send_replace(false);
    }
}

impl ClusterEngine {
    pub async fn transfer_leadership(&self) -> Result<u64, ClusterError> {
        let raft = self.raft.as_ref().ok_or_else(|| {
            ClusterError::Raft("transfer_leadership called on single-node engine".to_string())
        })?;
        let mut reports = raft.metrics();
        let my_id = {
            let metrics = reports.borrow();
            if metrics.state != ServerState::Leader {
                drop(metrics);
                return Err(ClusterError::NotLeader {
                    leader_addr: self.current_leader_addr(),
                });
            }
            metrics.id
        };

        let _stepping_down = SteppingDown::begin(raft, &self.stepping_down)
            .ok_or(ClusterError::StepDownInProgress)?;
        let replaced = async {
            loop {
                {
                    let m = reports.borrow_and_update();
                    if m.state != ServerState::Leader {
                        if let Some(leader) = m.current_leader.filter(|l| *l != my_id) {
                            return Some(leader);
                        }
                    }
                }
                if reports.changed().await.is_err() {
                    return None;
                }
            }
        };
        match tokio::time::timeout(STEP_DOWN_WAIT, replaced).await {
            Ok(Some(leader)) => Ok(leader),
            Ok(None) => Err(ClusterError::Raft(
                "this node's Raft core stopped during the step-down".to_string(),
            )),
            Err(_) => Err(ClusterError::Raft(format!(
                "leadership step-down did not complete within {} s: this node is still the \
                 leader and no replacement was elected. A voter must be reachable and \
                 up-to-date enough to win an election; check /admin/cluster/status for \
                 unhealthy peers",
                STEP_DOWN_WAIT.as_secs()
            ))),
        }
    }

    pub(super) async fn await_step_down(&self, deadline: tokio::time::Instant) -> bool {
        let mut flag = self.stepping_down.subscribe();
        let ended = async {
            let _ = flag.wait_for(|stepping_down| !stepping_down).await;
        };
        tokio::time::timeout_at(deadline, ended).await.is_ok()
    }

    pub(super) fn is_stepping_down(&self) -> bool {
        *self.stepping_down.borrow()
    }
}
