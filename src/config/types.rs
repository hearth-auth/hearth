use serde::Deserialize;
use std::path::PathBuf;

use crate::cluster::ClusterConfig;
use crate::identity::email::transport::EmailConfig;
use crate::telemetry::ObservabilityConfig;

mod realm;
mod realm_conversion;
mod realm_settings;
mod security;

pub use realm::*;
pub use security::*;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "ServerConfig::default_bind_address")]
    pub bind_address: String,
    #[serde(default = "ServerConfig::default_port")]
    pub port: u16,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub tls_client_ca_path: Option<PathBuf>,
    #[serde(default)]
    pub tls_require_client_cert: bool,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub default_realm: Option<String>,
    #[serde(default)]
    pub assets_dir: Option<PathBuf>,
    #[serde(default)]
    pub trust_forwarded_proto: bool,
}

impl ServerConfig {
    fn default_bind_address() -> String {
        "127.0.0.1".to_string()
    }

    const fn default_port() -> u16 {
        8420
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: Self::default_bind_address(),
            port: Self::default_port(),
            tls_cert_path: None,
            tls_key_path: None,
            tls_client_ca_path: None,
            tls_require_client_cert: false,
            trusted_proxies: Vec::new(),
            default_realm: None,
            assets_dir: None,
            trust_forwarded_proto: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionSection {
    #[serde(default = "CompactionSection::default_enabled")]
    pub enabled: bool,
    #[serde(default = "CompactionSection::default_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "CompactionSection::default_min_sst_count")]
    pub min_sst_count: usize,
    #[serde(default = "CompactionSection::default_max_sst_count")]
    pub max_sst_count: usize,
    #[serde(default = "CompactionSection::default_merge_min")]
    pub merge_min: usize,
}

impl Default for CompactionSection {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 3600,
            min_sst_count: 3,
            max_sst_count: 12,
            merge_min: 4,
        }
    }
}

impl CompactionSection {
    const fn default_enabled() -> bool {
        true
    }
    const fn default_interval_secs() -> u64 {
        3600
    }
    const fn default_min_sst_count() -> usize {
        3
    }
    const fn default_max_sst_count() -> usize {
        12
    }
    const fn default_merge_min() -> usize {
        4
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSection {
    #[serde(default = "StorageSection::default_data_dir")]
    pub data_dir: String,
    #[serde(default = "StorageSection::default_wal_max_size_bytes")]
    pub wal_max_size_bytes: u64,
    #[serde(default = "StorageSection::default_memtable_flush_bytes")]
    pub memtable_flush_bytes: u64,
    #[serde(default)]
    pub hot_tier_capacity: Option<usize>,
    #[serde(default)]
    pub hot_tier_max_memory: Option<usize>,
    #[serde(default = "StorageSection::default_hot_tier_per_realm_metrics")]
    pub hot_tier_per_realm_metrics: bool,
    #[serde(default)]
    pub fsync: Option<bool>,
    #[serde(default = "StorageSection::default_block_cache_bytes")]
    pub block_cache_bytes: usize,
    #[serde(default = "StorageSection::default_max_writes_in_flight")]
    pub max_writes_in_flight: usize,
    #[serde(default)]
    pub compaction: CompactionSection,
}

impl StorageSection {
    pub const DEFAULT_DATA_DIR: &'static str = "./data";

    fn default_data_dir() -> String {
        Self::DEFAULT_DATA_DIR.to_string()
    }

    const fn default_wal_max_size_bytes() -> u64 {
        256 * 1024 * 1024
    }

    const fn default_memtable_flush_bytes() -> u64 {
        64 * 1024 * 1024
    }

    #[must_use]
    pub const fn fsync_enabled(&self, dev_mode: bool) -> bool {
        match self.fsync {
            Some(explicit) => explicit,
            None => !dev_mode,
        }
    }

    const fn default_block_cache_bytes() -> usize {
        256 * 1024 * 1024
    }

    const fn default_hot_tier_per_realm_metrics() -> bool {
        true
    }

    const fn default_max_writes_in_flight() -> usize {
        crate::cluster::DEFAULT_MAX_WRITES_IN_FLIGHT
    }
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            data_dir: Self::default_data_dir(),
            wal_max_size_bytes: Self::default_wal_max_size_bytes(),
            memtable_flush_bytes: Self::default_memtable_flush_bytes(),
            hot_tier_capacity: None,
            hot_tier_max_memory: None,
            hot_tier_per_realm_metrics: Self::default_hot_tier_per_realm_metrics(),
            fsync: None,
            block_cache_bytes: Self::default_block_cache_bytes(),
            max_writes_in_flight: Self::default_max_writes_in_flight(),
            compaction: CompactionSection::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    #[serde(default = "MetricsConfig::default_enabled")]
    pub enabled: bool,

    #[serde(default)]
    pub bearer_token: Option<String>,
}

impl MetricsConfig {
    const fn default_enabled() -> bool {
        false
    }
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: Self::default_enabled(),
            bearer_token: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationalConfig {
    #[serde(default = "OperationalConfig::default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "OperationalConfig::default_shutdown_timeout_secs")]
    pub shutdown_timeout_secs: u64,
    #[serde(default = "OperationalConfig::default_max_connections")]
    pub max_connections: u32,
    #[serde(default = "OperationalConfig::default_queue_depth")]
    pub queue_depth: u32,
    #[serde(default = "OperationalConfig::default_header_read_timeout_secs")]
    pub header_read_timeout_secs: u64,
    #[serde(default = "OperationalConfig::default_tls_handshake_timeout_secs")]
    pub tls_handshake_timeout_secs: u64,
    #[serde(default = "OperationalConfig::default_max_connections_per_ip")]
    pub max_connections_per_ip: u32,
    #[serde(default = "OperationalConfig::default_http2_keepalive_interval_secs")]
    pub http2_keepalive_interval_secs: u64,
    #[serde(default = "OperationalConfig::default_max_restore_upload_mb")]
    pub max_restore_upload_mb: u32,
    #[serde(default)]
    pub user_create: UserCreateAdmissionConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCreateAdmissionConfig {
    #[serde(default = "UserCreateAdmissionConfig::default_max_in_flight")]
    pub max_in_flight: usize,
    #[serde(default = "UserCreateAdmissionConfig::default_max_queue_wait_ms")]
    pub max_queue_wait_ms: u64,
    #[serde(default = "UserCreateAdmissionConfig::default_retry_after_secs")]
    pub retry_after_secs: u64,
}

impl UserCreateAdmissionConfig {
    const fn default_max_in_flight() -> usize {
        crate::identity::DEFAULT_USER_CREATE_MAX_IN_FLIGHT
    }

    const fn default_max_queue_wait_ms() -> u64 {
        crate::identity::DEFAULT_USER_CREATE_MAX_QUEUE_WAIT_MS
    }

    const fn default_retry_after_secs() -> u64 {
        1
    }

    #[must_use]
    pub fn resolve(&self) -> crate::identity::UserCreateGateConfig {
        crate::identity::UserCreateGateConfig {
            max_in_flight: self.max_in_flight,
            max_queue_wait: std::time::Duration::from_millis(self.max_queue_wait_ms),
            retry_after: std::time::Duration::from_secs(self.retry_after_secs),
        }
    }
}

impl Default for UserCreateAdmissionConfig {
    fn default() -> Self {
        Self {
            max_in_flight: Self::default_max_in_flight(),
            max_queue_wait_ms: Self::default_max_queue_wait_ms(),
            retry_after_secs: Self::default_retry_after_secs(),
        }
    }
}

impl OperationalConfig {
    const fn default_header_read_timeout_secs() -> u64 {
        10
    }

    const fn default_tls_handshake_timeout_secs() -> u64 {
        10
    }

    const fn default_max_connections_per_ip() -> u32 {
        64
    }

    const fn default_http2_keepalive_interval_secs() -> u64 {
        30
    }

    const fn default_max_restore_upload_mb() -> u32 {
        1024
    }

    const fn default_request_timeout_secs() -> u64 {
        30
    }

    const fn default_shutdown_timeout_secs() -> u64 {
        10
    }

    const fn default_max_connections() -> u32 {
        1024
    }

    const fn default_queue_depth() -> u32 {
        4096
    }
}

impl Default for OperationalConfig {
    fn default() -> Self {
        Self {
            request_timeout_secs: Self::default_request_timeout_secs(),
            shutdown_timeout_secs: Self::default_shutdown_timeout_secs(),
            max_connections: Self::default_max_connections(),
            queue_depth: Self::default_queue_depth(),
            header_read_timeout_secs: Self::default_header_read_timeout_secs(),
            tls_handshake_timeout_secs: Self::default_tls_handshake_timeout_secs(),
            max_connections_per_ip: Self::default_max_connections_per_ip(),
            http2_keepalive_interval_secs: Self::default_http2_keepalive_interval_secs(),
            max_restore_upload_mb: Self::default_max_restore_upload_mb(),
            user_create: UserCreateAdmissionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandingConfig {
    #[serde(default)]
    pub product_name: Option<String>,
    #[serde(default)]
    pub logo_url: Option<String>,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub custom_css: Option<String>,
}

impl BrandingConfig {
    pub fn product_name_or_default(&self) -> &str {
        self.product_name.as_deref().unwrap_or("Hearth")
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmWebYaml {
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub custom_css: Option<String>,
    #[serde(default)]
    pub product_name: Option<String>,
    #[serde(default)]
    pub logo_file: Option<String>,
    #[serde(default)]
    pub primary_color: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardingConfig {
    #[serde(default = "OnboardingConfig::default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub notification_email: Option<String>,
}

impl OnboardingConfig {
    const fn default_enabled() -> bool {
        true
    }
}

impl Default for OnboardingConfig {
    fn default() -> Self {
        Self {
            enabled: Self::default_enabled(),
            base_url: None,
            notification_email: None,
        }
    }
}

fn issuer_without_end_slash<'de, D: serde::Deserializer<'de>>(
    from: D,
) -> Result<Option<String>, D::Error> {
    let issuer = Option::<String>::deserialize(from)?;
    Ok(issuer.map(|issuer| issuer.trim_end_matches('/').to_string()))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcYamlConfig {
    #[serde(default, deserialize_with = "issuer_without_end_slash")]
    pub issuer: Option<String>,
    #[serde(default)]
    pub authorization_code_ttl: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenYamlConfig {
    #[serde(default, deserialize_with = "issuer_without_end_slash")]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub access_token_ttl: Option<String>,
    #[serde(default)]
    pub refresh_token_ttl: Option<String>,
    #[serde(default)]
    pub claims_cache_max: Option<usize>,
}

const MAX_DURATION_MICROS: i64 = 36_500 * 86_400_000_000;

pub fn parse_duration_to_micros(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration string".to_string());
    }

    let (num_str, multiplier) = if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000_000i64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000_000i64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000_000i64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1_000_000i64)
    } else {
        return Err(format!(
            "unknown duration suffix in '{s}', expected s/m/h/d"
        ));
    };

    let value: i64 = num_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid duration number '{num_str}': {e}"))?;

    value
        .checked_mul(multiplier)
        .filter(|micros| (-MAX_DURATION_MICROS..=MAX_DURATION_MICROS).contains(micros))
        .ok_or_else(|| format!("duration '{s}' is longer than 100 years"))
}

impl Config {
    #[must_use]
    pub fn public_base_url(&self) -> String {
        [&self.onboarding.base_url, &self.oidc.issuer]
            .into_iter()
            .flatten()
            .map(|url| url.trim().trim_end_matches('/'))
            .find(|url| !url.is_empty())
            .map_or_else(|| self.listener_url(), str::to_string)
    }

    fn listener_url(&self) -> String {
        let host = match self.server.bind_address.as_str() {
            "0.0.0.0" | "::" | "[::]" => "localhost".to_string(),
            h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
            h => h.to_string(),
        };
        let scheme = if self.server.tls_cert_path.is_some() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}:{}", self.server.port)
    }
}

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ValidationIssue {
    pub field: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageSection,
    #[serde(default)]
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub operational: OperationalConfig,
    #[serde(default)]
    pub email: EmailConfig,
    #[serde(default)]
    pub onboarding: OnboardingConfig,
    #[serde(default)]
    pub branding: BrandingConfig,
    #[serde(default)]
    pub oidc: OidcYamlConfig,
    #[serde(default)]
    pub token: TokenYamlConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub security: SecurityYaml,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub realms: Option<std::collections::HashMap<String, RealmYamlConfig>>,
    #[serde(default)]
    pub cluster: Option<ClusterConfig>,
    #[serde(default)]
    pub agent_auth: AgentAuthConfig,
    #[serde(default)]
    pub demo: DemoConfig,
    #[serde(default)]
    pub dev_mode: bool,
    #[serde(skip)]
    pub config_warnings: Vec<super::env::EnvVarWarning>,
    #[serde(skip)]
    pub key_liveness_issues: Vec<ValidationIssue>,
}

impl Config {
    #[must_use]
    pub fn effective_allowed_hosts(&self) -> Vec<String> {
        if !self.security.allowed_hosts.is_empty() {
            return self.security.allowed_hosts.clone();
        }
        if let Some(host) = self.oidc.issuer.as_deref().and_then(url_host) {
            return vec![host.to_string()];
        }
        vec!["localhost".to_string()]
    }
}

fn url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if host_port.starts_with('[') {
        host_port.split_inclusive(']').next().unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    (!host.is_empty()).then_some(host)
}
