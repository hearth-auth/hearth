use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tracing::warn;

use super::{ClusterEngine, ELECTION_TIMEOUT_MAX_MS};
use crate::cluster::membership_plan::{Leadership, MembershipRequest, NotReady, Readiness};
use crate::cluster::network::{NodeInfoClient, NodeInfoFailure};
use crate::cluster::node_info::{NodeInfo, SigningKeyCheck, BUILD_VERSION};
use crate::cluster::peer_identity::PeerRefusal;
use crate::cluster::settings::CLUSTER_WITHOUT_AN_ID;
use crate::cluster::types::ClusterId;
use crate::cluster::SigningKeyProbe;

const NODE_INFO_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

pub(super) struct Preflight {
    client: NodeInfoClient,
    probe: OnceLock<Arc<dyn SigningKeyProbe>>,
}

impl Preflight {
    pub(super) fn new(client: NodeInfoClient) -> Self {
        Self {
            client,
            probe: OnceLock::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Expected {
    node_id: u64,
    cluster_id: Option<ClusterId>,
    build_version: &'static str,
}

impl ClusterEngine {
    pub fn set_signing_key_probe(&self, probe: Arc<dyn SigningKeyProbe>) {
        if let Some(preflight) = &self.preflight {
            if preflight.probe.set(probe).is_err() {
                warn!("signing-key probe already set; ignoring second registration");
            }
        }
    }

    pub(in crate::cluster) async fn local_node_info(&self) -> Result<NodeInfo, String> {
        let (Some(node_id), Some(preflight)) = (self.self_node_id, self.preflight.as_ref()) else {
            return Err("Raft not initialised".to_string());
        };
        let signing_key = match preflight.probe.get() {
            None => SigningKeyCheck::NotChecked,
            Some(probe) => {
                let probe = Arc::clone(probe);
                let store = Arc::clone(&self.inner);
                tokio::task::spawn_blocking(move || probe.check(&*store))
                    .await
                    .unwrap_or(SigningKeyCheck::NotChecked)
            }
        };
        let holds_raft_log = match self.raft.as_ref() {
            Some(raft) => Some(raft.is_initialized().await.map_err(|e| e.to_string())?),
            None => None,
        };
        Ok(NodeInfo {
            node_id,
            cluster_id: self.cluster_id(),
            build_version: BUILD_VERSION.to_string(),
            signing_key,
            store_digest: match self.cluster_id() {
                None => self.forming.as_ref().and_then(|forming| forming.digest()),
                Some(_) => None,
            },
            holds_raft_log,
            settings: self.settings.keyed(self.settings_key(holds_raft_log)),
        })
    }

    fn settings_key(&self, holds_raft_log: Option<bool>) -> Option<ClusterId> {
        let waits_for_an_id = || {
            self.cluster_identity
                .as_ref()
                .is_some_and(|identity| !identity.forwardable())
        };
        self.cluster_id().or_else(|| {
            (holds_raft_log == Some(true) && !waits_for_an_id()).then_some(CLUSTER_WITHOUT_AN_ID)
        })
    }

    pub(in crate::cluster) async fn info_of(
        &self,
        node: u64,
        addr: &str,
    ) -> Result<NodeInfo, NodeInfoFailure> {
        let Some(preflight) = &self.preflight else {
            return Err(NodeInfoFailure::Unsupported);
        };
        preflight.client.get(node, addr, NODE_INFO_WAIT).await
    }

    pub(super) async fn preflight(
        &self,
        request: &MembershipRequest,
        leadership: Leadership,
    ) -> Leadership {
        let target = match request {
            MembershipRequest::Promote { node_id } => *node_id,
            MembershipRequest::Replace { new, .. } => *new,
            MembershipRequest::Add { .. } | MembershipRequest::Remove { .. } => return leadership,
        };
        let mut view = match leadership {
            Leadership::Leader(view) => view,
            follower @ Leadership::Follower { .. } => return follower,
        };
        let (Some(raft), Some(preflight)) = (self.raft.as_ref(), self.preflight.as_ref()) else {
            return Leadership::Leader(view);
        };
        if view.learners.get(&target) != Some(&Readiness::Ready) {
            return Leadership::Leader(view);
        }
        let addr = raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .get_node(&target)
            .map(|node| node.addr.clone());
        let answer = match addr {
            Some(addr) => preflight.client.get(target, &addr, NODE_INFO_WAIT).await,
            None => Err(NodeInfoFailure::NoAnswer(
                "the learner left the membership".to_string(),
            )),
        };
        let expected = Expected {
            node_id: target,
            cluster_id: self.cluster_id(),
            build_version: BUILD_VERSION,
        };
        let readiness = judge(&expected, &answer);
        if let Readiness::NotReady(reason) = readiness {
            match &answer {
                Ok(info) => warn!(
                    node_id = target,
                    ?reason,
                    ?info,
                    expected_build_version = BUILD_VERSION,
                    "membership change: the learner failed its preflight"
                ),
                Err(e) => warn!(
                    node_id = target,
                    ?reason,
                    error = %e,
                    "membership change: no preflight answer from the learner"
                ),
            }
        }
        view.learners.insert(target, readiness);
        Leadership::Leader(view)
    }
}

fn judge(expected: &Expected, answer: &Result<NodeInfo, NodeInfoFailure>) -> Readiness {
    let not = Readiness::NotReady;
    let info = match answer {
        Ok(info) => info,
        Err(NodeInfoFailure::Refused(PeerRefusal::WrongNode)) => return not(NotReady::WrongNodeId),
        Err(NodeInfoFailure::Refused(PeerRefusal::WrongCluster)) => {
            return not(NotReady::WrongCluster)
        }
        Err(NodeInfoFailure::Unsupported) => return not(NotReady::BuildMismatch),
        Err(NodeInfoFailure::Refused(_) | NodeInfoFailure::NoAnswer(_)) => {
            return not(NotReady::NotCaughtUp)
        }
    };
    if info.node_id != expected.node_id {
        return not(NotReady::WrongNodeId);
    }
    if info.cluster_id != expected.cluster_id {
        return not(NotReady::WrongCluster);
    }
    if info.build_version != expected.build_version {
        return not(NotReady::BuildMismatch);
    }
    match info.signing_key {
        SigningKeyCheck::Unwrapped => Readiness::Ready,
        SigningKeyCheck::Failed => not(NotReady::KekMismatch),
        SigningKeyCheck::NotHeld | SigningKeyCheck::NotChecked => not(NotReady::NotCaughtUp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xA));
    const B: ClusterId = ClusterId::new(uuid::Uuid::from_u128(0xB));

    fn expected() -> Expected {
        Expected {
            node_id: 4,
            cluster_id: Some(A),
            build_version: "4.16.0",
        }
    }

    fn good() -> NodeInfo {
        NodeInfo {
            node_id: 4,
            cluster_id: Some(A),
            build_version: "4.16.0".to_string(),
            signing_key: SigningKeyCheck::Unwrapped,
            store_digest: None,
            holds_raft_log: Some(true),
            settings: None,
        }
    }

    fn judged(info: NodeInfo) -> Readiness {
        judge(&expected(), &Ok(info))
    }

    #[test]
    fn each_preflight_check_fails_with_its_own_reason() {
        assert_eq!(judged(good()), Readiness::Ready);
        let cases = [
            (
                NodeInfo {
                    node_id: 5,
                    ..good()
                },
                NotReady::WrongNodeId,
            ),
            (
                NodeInfo {
                    cluster_id: Some(B),
                    ..good()
                },
                NotReady::WrongCluster,
            ),
            (
                NodeInfo {
                    cluster_id: None,
                    ..good()
                },
                NotReady::WrongCluster,
            ),
            (
                NodeInfo {
                    build_version: "4.15.2".to_string(),
                    ..good()
                },
                NotReady::BuildMismatch,
            ),
            (
                NodeInfo {
                    build_version: "4.16.0-1-gabcdef0".to_string(),
                    ..good()
                },
                NotReady::BuildMismatch,
            ),
            (
                NodeInfo {
                    signing_key: SigningKeyCheck::Failed,
                    ..good()
                },
                NotReady::KekMismatch,
            ),
        ];
        for (info, reason) in cases {
            assert_eq!(
                judged(info.clone()),
                Readiness::NotReady(reason),
                "{info:?}"
            );
        }
    }

    #[test]
    fn the_first_failed_check_is_the_reason() {
        let all_wrong = NodeInfo {
            node_id: 5,
            cluster_id: Some(B),
            build_version: "4.15.2".to_string(),
            signing_key: SigningKeyCheck::Failed,
            store_digest: None,
            holds_raft_log: Some(true),
            settings: None,
        };
        assert_eq!(
            judged(all_wrong.clone()),
            Readiness::NotReady(NotReady::WrongNodeId)
        );
        let right_node = NodeInfo {
            node_id: 4,
            ..all_wrong
        };
        assert_eq!(
            judged(right_node.clone()),
            Readiness::NotReady(NotReady::WrongCluster)
        );
        let right_cluster = NodeInfo {
            cluster_id: Some(A),
            ..right_node
        };
        assert_eq!(
            judged(right_cluster),
            Readiness::NotReady(NotReady::BuildMismatch)
        );
    }

    #[test]
    fn a_learner_without_the_key_is_not_ready_yet() {
        for signing_key in [SigningKeyCheck::NotHeld, SigningKeyCheck::NotChecked] {
            assert_eq!(
                judged(NodeInfo {
                    signing_key,
                    ..good()
                }),
                Readiness::NotReady(NotReady::NotCaughtUp),
                "{signing_key:?}"
            );
        }
    }

    #[test]
    fn a_failed_call_maps_to_the_check_it_shows() {
        let cases = [
            (
                NodeInfoFailure::Refused(PeerRefusal::WrongNode),
                NotReady::WrongNodeId,
            ),
            (
                NodeInfoFailure::Refused(PeerRefusal::WrongCluster),
                NotReady::WrongCluster,
            ),
            (NodeInfoFailure::Unsupported, NotReady::BuildMismatch),
            (
                NodeInfoFailure::Refused(PeerRefusal::NotAMember),
                NotReady::NotCaughtUp,
            ),
            (
                NodeInfoFailure::NoAnswer("connection refused".to_string()),
                NotReady::NotCaughtUp,
            ),
        ];
        for (failure, reason) in cases {
            let label = format!("{failure:?}");
            assert_eq!(
                judge(&expected(), &Err(failure)),
                Readiness::NotReady(reason),
                "{label}"
            );
        }
    }
}
