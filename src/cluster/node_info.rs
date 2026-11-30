//! What a node says about itself when the leader asks it before a promotion
//! (the `GetNodeInfo` peer RPC, `cluster-membership-changes` design decision
//! 3). The leader's side, which judges the answer, is the preflight in
//! `engine_preflight.rs`.
//!
//! Not on the hot path: an operator's promote or replace asks once.

use crate::cluster::rpc;
use crate::cluster::types::ClusterId;

/// This build's version, as `hearth --version` prints it: `build.rs` sets it
/// from the release tag or from `git describe`. A learner must report the
/// leader's, since nodes of two builds cannot form one cluster (the
/// upgrading guide asks for a full-cluster restart).
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The outcome of a node's attempt to unwrap the system realm's global
/// signing key with its own key-encryption key (KEK). A yes or a no, never
/// the key: nothing secret crosses the peer channel (design decision 3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyCheck {
    /// The node did not check: no [`SigningKeyProbe`](crate::cluster::SigningKeyProbe)
    /// is installed yet (it is still starting), or it could not read its
    /// storage.
    NotChecked,
    /// The node does not hold the key's row yet.
    NotHeld,
    /// The node unwrapped the key.
    Unwrapped,
    /// The node holds the key and could not unwrap it: its KEK is not the
    /// one that wrapped the key, or only one of the two is set.
    Failed,
}

impl SigningKeyCheck {
    /// The value on the wire.
    const fn to_wire(self) -> rpc::SigningKeyCheck {
        match self {
            Self::NotChecked => rpc::SigningKeyCheck::Unspecified,
            Self::NotHeld => rpc::SigningKeyCheck::NotHeld,
            Self::Unwrapped => rpc::SigningKeyCheck::Unwrapped,
            Self::Failed => rpc::SigningKeyCheck::Failed,
        }
    }

    /// The value a wire value stands for. A value this build does not know
    /// is no check.
    const fn from_wire(wire: rpc::SigningKeyCheck) -> Self {
        match wire {
            rpc::SigningKeyCheck::Unspecified => Self::NotChecked,
            rpc::SigningKeyCheck::NotHeld => Self::NotHeld,
            rpc::SigningKeyCheck::Unwrapped => Self::Unwrapped,
            rpc::SigningKeyCheck::Failed => Self::Failed,
        }
    }
}

/// A node's answer to `GetNodeInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// The node ID in the node's own configuration (`cluster.node_id`).
    pub node_id: u64,
    /// The node's cluster ID; `None` while it holds none.
    pub cluster_id: Option<ClusterId>,
    /// The node's build version ([`BUILD_VERSION`] on that node).
    pub build_version: String,
    /// Whether it could unwrap the system realm's global signing key.
    pub signing_key: SigningKeyCheck,
}

impl NodeInfo {
    /// The answer as it travels.
    pub(crate) fn to_response(&self) -> rpc::GetNodeInfoResponse {
        rpc::GetNodeInfoResponse {
            node_id: self.node_id,
            cluster_id: self.cluster_id.map(|id| id.as_uuid().to_string()),
            build_version: self.build_version.clone(),
            signing_key_check: self.signing_key.to_wire().into(),
        }
    }

    /// The answer a peer sent.
    ///
    /// # Errors
    ///
    /// A message when its cluster ID is not a UUID.
    pub(crate) fn from_response(response: rpc::GetNodeInfoResponse) -> Result<Self, String> {
        let signing_key = SigningKeyCheck::from_wire(response.signing_key_check());
        let cluster_id = response
            .cluster_id
            .map(|id| {
                uuid::Uuid::parse_str(&id)
                    .map(ClusterId::new)
                    .map_err(|e| format!("the cluster ID in the answer is not a UUID: {e}"))
            })
            .transpose()?;
        Ok(Self {
            node_id: response.node_id,
            cluster_id,
            build_version: response.build_version,
            signing_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every field survives the wire, and each key check keeps its meaning.
    #[test]
    fn a_node_info_survives_the_wire() {
        let checks = [
            SigningKeyCheck::NotChecked,
            SigningKeyCheck::NotHeld,
            SigningKeyCheck::Unwrapped,
            SigningKeyCheck::Failed,
        ];
        for (n, signing_key) in (1..).zip(checks) {
            for cluster_id in [None, Some(ClusterId::new(uuid::Uuid::from_u128(n)))] {
                let info = NodeInfo {
                    node_id: 4,
                    cluster_id,
                    build_version: "4.16.0-3-gabcdef0".to_string(),
                    signing_key,
                };
                assert_eq!(NodeInfo::from_response(info.to_response()), Ok(info));
            }
        }
    }

    /// A key check value this build does not know is no check, and a cluster
    /// ID that is not a UUID is refused.
    #[test]
    fn an_unknown_key_check_is_no_check_and_a_bad_cluster_id_is_refused() {
        let unknown = rpc::GetNodeInfoResponse {
            signing_key_check: 99,
            ..rpc::GetNodeInfoResponse::default()
        };
        assert_eq!(
            NodeInfo::from_response(unknown).map(|i| i.signing_key),
            Ok(SigningKeyCheck::NotChecked)
        );
        let bad = rpc::GetNodeInfoResponse {
            cluster_id: Some("not-a-uuid".to_string()),
            ..rpc::GetNodeInfoResponse::default()
        };
        let refused = NodeInfo::from_response(bad).expect_err("a bad cluster ID was taken");
        assert!(refused.contains("not a UUID"), "{refused}");
    }
}
