use crate::cluster::rpc;
use crate::cluster::settings::KeyedSettings;
use crate::cluster::types::ClusterId;

pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyCheck {
    NotChecked,
    NotHeld,
    Unwrapped,
    Failed,
}

impl SigningKeyCheck {
    const fn to_wire(self) -> rpc::SigningKeyCheck {
        match self {
            Self::NotChecked => rpc::SigningKeyCheck::Unspecified,
            Self::NotHeld => rpc::SigningKeyCheck::NotHeld,
            Self::Unwrapped => rpc::SigningKeyCheck::Unwrapped,
            Self::Failed => rpc::SigningKeyCheck::Failed,
        }
    }

    const fn from_wire(wire: rpc::SigningKeyCheck) -> Self {
        match wire {
            rpc::SigningKeyCheck::Unspecified => Self::NotChecked,
            rpc::SigningKeyCheck::NotHeld => Self::NotHeld,
            rpc::SigningKeyCheck::Unwrapped => Self::Unwrapped,
            rpc::SigningKeyCheck::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    pub node_id: u64,
    pub cluster_id: Option<ClusterId>,
    pub build_version: String,
    pub signing_key: SigningKeyCheck,
    pub store_digest: Option<Vec<u8>>,
    pub holds_raft_log: Option<bool>,
    pub settings: Option<KeyedSettings>,
}

impl NodeInfo {
    pub(crate) fn belongs_to_a_cluster(&self) -> Option<bool> {
        match (self.cluster_id, self.holds_raft_log) {
            (Some(_), _) => Some(true),
            (None, said) => said,
        }
    }

    pub(crate) fn to_response(&self) -> rpc::GetNodeInfoResponse {
        rpc::GetNodeInfoResponse {
            node_id: self.node_id,
            cluster_id: self.cluster_id.map(|id| id.as_uuid().to_string()),
            build_version: self.build_version.clone(),
            signing_key_check: self.signing_key.to_wire().into(),
            store_digest: self.store_digest.clone(),
            holds_raft_log: self.holds_raft_log,
            settings: self.settings.as_ref().map(KeyedSettings::to_wire),
        }
    }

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
            store_digest: response.store_digest,
            holds_raft_log: response.holds_raft_log,
            settings: response.settings.map(KeyedSettings::from_wire),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    store_digest: cluster_id.is_none().then(|| vec![7; 32]),
                    holds_raft_log: [None, Some(false), Some(true)]
                        [usize::try_from(n % 3).expect("small")],
                    settings: cluster_id.map(|_| KeyedSettings::default()),
                };
                assert_eq!(NodeInfo::from_response(info.to_response()), Ok(info));
            }
        }
    }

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
