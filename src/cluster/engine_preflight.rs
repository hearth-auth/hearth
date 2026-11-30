//! The promotion preflight (`cluster-membership-changes` design decision 3,
//! task 2.10).
//!
//! Before a learner becomes a voter (a promote, or a replace that brings it
//! in), the leader asks it over the `GetNodeInfo` peer RPC for its configured
//! node ID, its cluster ID, its build version, and whether it could unwrap
//! the system realm's global signing key with its own key-encryption key
//! (KEK). The learner is ready only when all four match. The learner's side
//! of the RPC is here too: [`ClusterEngine::local_node_info`].
//!
//! A child module of the engine, so it reads the engine's own storage and
//! Raft handle. Not on the hot path: an operator call.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tracing::warn;

use super::{ClusterEngine, ELECTION_TIMEOUT_MAX_MS};
use crate::cluster::membership_plan::{Leadership, MembershipRequest, NotReady, Readiness};
use crate::cluster::network::{NodeInfoClient, NodeInfoFailure};
use crate::cluster::node_info::{NodeInfo, SigningKeyCheck, BUILD_VERSION};
use crate::cluster::peer_identity::PeerRefusal;
use crate::cluster::types::ClusterId;
use crate::cluster::SigningKeyProbe;

/// How long the leader waits for a learner's `GetNodeInfo` answer,
/// connection included: one election timeout, as for the second metrics
/// report a promote waits for.
const NODE_INFO_WAIT: Duration = Duration::from_millis(ELECTION_TIMEOUT_MAX_MS);

/// The preflight state of a cluster node. Absent in single-node mode.
pub(super) struct Preflight {
    /// Asks a learner about itself (the leader's side).
    client: NodeInfoClient,
    /// Checks this node's KEK against the global signing key (the learner's
    /// side). The identity layer installs it at start-up
    /// ([`ClusterEngine::set_signing_key_probe`]); until then the node
    /// answers [`SigningKeyCheck::NotChecked`].
    probe: OnceLock<Arc<dyn SigningKeyProbe>>,
}

impl Preflight {
    /// The preflight state of a node whose peer clients `client` belongs to.
    pub(super) fn new(client: NodeInfoClient) -> Self {
        Self {
            client,
            probe: OnceLock::new(),
        }
    }
}

/// What the leader expects a learner to report.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expected {
    /// The node ID the learner was added under.
    node_id: u64,
    /// The leader's cluster ID.
    cluster_id: Option<ClusterId>,
    /// The leader's build version.
    build_version: &'static str,
}

impl ClusterEngine {
    /// Installs the check this node answers `GetNodeInfo`'s KEK question
    /// with (see [`SigningKeyProbe`]). Called by the server composition root
    /// once the KEK is known. A no-op in single-node mode; a second call is
    /// ignored with a warning.
    pub fn set_signing_key_probe(&self, probe: Arc<dyn SigningKeyProbe>) {
        if let Some(preflight) = &self.preflight {
            if preflight.probe.set(probe).is_err() {
                warn!("signing-key probe already set; ignoring second registration");
            }
        }
    }

    /// This node's answer to `GetNodeInfo`. The KEK check reads this node's
    /// own storage, not gated by the read gate, on the blocking pool.
    ///
    /// # Errors
    ///
    /// A message in single-node mode, which has no peers to answer.
    pub(super) async fn local_node_info(&self) -> Result<NodeInfo, String> {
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
        Ok(NodeInfo {
            node_id,
            cluster_id: self.cluster_id(),
            build_version: BUILD_VERSION.to_string(),
            signing_key,
        })
    }

    /// Runs the preflight on the learner a promote or a replace would make a
    /// voter, once the leader counts it caught up, and records the outcome
    /// in `leadership`. Any other request, a learner that is not caught up,
    /// or a node that does not lead is returned as it came.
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
            // The answer holds no secret: IDs, a version and a yes or no.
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

/// Whether a learner's `GetNodeInfo` answer lets it become a voter: its node
/// ID, cluster ID and build version must be the expected ones, in that
/// order, and it must have unwrapped the global signing key.
///
/// A learner that does not hold the key yet, has not checked it, or gives
/// no answer is not ready yet ([`NotReady::NotCaughtUp`]): a later call may
/// pass. A learner that refuses the call for another node ID or cluster ID
/// fails that check; one that does not serve the RPC runs an older build.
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

    /// What learner 4 of cluster `A` on build 4.16.0 answers after it
    /// unwrapped the key.
    fn good() -> NodeInfo {
        NodeInfo {
            node_id: 4,
            cluster_id: Some(A),
            build_version: "4.16.0".to_string(),
            signing_key: SigningKeyCheck::Unwrapped,
        }
    }

    fn judged(info: NodeInfo) -> Readiness {
        judge(&expected(), &Ok(info))
    }

    /// Task 2.10: a learner that reports the node ID it was added under, the
    /// leader's cluster ID and build version, and an unwrapped key is
    /// ready; each wrong field fails its own check.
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

    /// The node ID is checked before the cluster, the cluster before the
    /// build, and the build before the key, so the reason names the first
    /// check that failed.
    #[test]
    fn the_first_failed_check_is_the_reason() {
        let all_wrong = NodeInfo {
            node_id: 5,
            cluster_id: Some(B),
            build_version: "4.15.2".to_string(),
            signing_key: SigningKeyCheck::Failed,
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

    /// A learner that has not got the key, or has not checked it, is not
    /// ready yet: a later call may pass.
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

    /// A refusal for another node ID or cluster fails that check, a node
    /// that does not serve the RPC runs another build, and no answer is
    /// not ready yet.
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
