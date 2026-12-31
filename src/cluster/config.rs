use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub id: u64,
    pub address: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub node_id: u64,
    #[serde(default = "ClusterConfig::default_peer_address")]
    pub peer_address: String,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub join_existing: bool,
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
    pub tls_ca_cert_path: PathBuf,
    #[serde(default)]
    pub read_lag_threshold_ms: Option<u64>,
    #[serde(default)]
    pub write_timeout_ms: Option<u64>,
    #[serde(default)]
    pub experimental_opt_in: bool,
}

impl ClusterConfig {
    #[must_use]
    pub fn tls_files(&self) -> [(&'static str, &std::path::Path); 3] {
        [
            ("cluster.tls_cert_path", &self.tls_cert_path),
            ("cluster.tls_key_path", &self.tls_key_path),
            ("cluster.tls_ca_cert_path", &self.tls_ca_cert_path),
        ]
    }

    pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 10_000;

    pub const FORWARD_GRACE_MS: u64 = 2_000;

    pub const RAFT_HEARTBEAT_INTERVAL_MS: u64 = 250;

    pub const RAFT_TICK_INTERVAL_MS: u64 = Self::RAFT_HEARTBEAT_INTERVAL_MS * 3 / 2;

    pub const DEFAULT_READ_LAG_THRESHOLD_MS: u64 = Self::MIN_READ_LAG_THRESHOLD_MS;

    pub const READ_LAG_MARGIN_MS: u64 = 125;

    pub const MIN_READ_LAG_THRESHOLD_MS: u64 =
        3 * Self::RAFT_TICK_INTERVAL_MS + Self::READ_LAG_MARGIN_MS;

    #[must_use]
    pub fn min_request_timeout_secs(&self) -> u64 {
        let write_bound_ms = self
            .write_timeout_ms
            .unwrap_or(Self::DEFAULT_WRITE_TIMEOUT_MS)
            .saturating_add(Self::FORWARD_GRACE_MS);
        let start_of_the_request_ms = 1_000;
        write_bound_ms.saturating_add(start_of_the_request_ms) / 1_000 + 1
    }

    fn default_peer_address() -> String {
        "127.0.0.1:8421".to_string()
    }
}

#[must_use]
pub fn is_wildcard_address(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.ip().to_canonical().is_unspecified())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str =
        "node_id: 1\ntls_cert_path: n.crt\ntls_key_path: n.key\ntls_ca_cert_path: ca.crt\n";

    #[test]
    fn a_minimal_cluster_section_takes_the_defaults() {
        let cfg: ClusterConfig = serde_norway::from_str(MINIMAL).expect("minimal section parses");
        assert_eq!(cfg.node_id, 1);
        assert_eq!(cfg.peer_address, "127.0.0.1:8421");
        assert!(cfg.peers.is_empty());
        assert!(!cfg.join_existing);
        assert_eq!(cfg.tls_ca_cert_path, PathBuf::from("ca.crt"));
        assert_eq!(cfg.read_lag_threshold_ms, None);
        assert_eq!(cfg.write_timeout_ms, None);
        assert!(!cfg.experimental_opt_in);
    }

    #[test]
    fn a_cluster_section_rejects_unknown_keys() {
        let yaml = format!("{MINIMAL}peers:\n  - id: 2\n    address: b:8421\n    weight: 1\n");
        assert!(serde_norway::from_str::<ClusterConfig>(&yaml).is_err());
        let yaml = format!("{MINIMAL}node_name: a\n");
        assert!(serde_norway::from_str::<ClusterConfig>(&yaml).is_err());
    }

    #[test]
    fn the_read_lag_floor_is_three_ticks_plus_the_margin() {
        assert_eq!(ClusterConfig::RAFT_TICK_INTERVAL_MS, 375);
        assert_eq!(ClusterConfig::MIN_READ_LAG_THRESHOLD_MS, 1250);
        assert_eq!(ClusterConfig::DEFAULT_READ_LAG_THRESHOLD_MS, 1250);
        assert_eq!(ClusterConfig::DEFAULT_WRITE_TIMEOUT_MS, 10_000);
    }
}
