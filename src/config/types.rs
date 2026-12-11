use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

use crate::identity::claims_config::ClaimMapping;
use crate::identity::email::EmailBranding;
use crate::identity::{AccessTokenAuthorization, ClientTrustLevel};
use crate::rbac::{
    Permission, PermissionDefinition, ProtectedResource, Role, RoleId, RoleScopeKind, ScopeBundle,
};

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

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtlpProtocol {
    #[default]
    Grpc,
    Http,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpConfig {
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub protocol: OtlpProtocol,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default = "OtlpConfig::default_service_name")]
    pub service_name: String,
}

impl OtlpConfig {
    fn default_service_name() -> String {
        "hearth".to_string()
    }

    pub fn effective_endpoint(&self) -> String {
        if let Some(ep) = &self.endpoint {
            return ep.clone();
        }
        match self.protocol {
            OtlpProtocol::Grpc => "http://localhost:4317".to_string(),
            OtlpProtocol::Http => "http://localhost:4318".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    #[serde(default = "ObservabilityConfig::default_log_level")]
    pub log_level: String,
    #[serde(default = "ObservabilityConfig::default_log_format")]
    pub log_format: String,
    #[serde(default)]
    pub otlp: Option<OtlpConfig>,
    #[serde(skip)]
    pub dev_mode: bool,
}

impl ObservabilityConfig {
    fn default_log_level() -> String {
        "info".to_string()
    }

    fn default_log_format() -> String {
        "text".to_string()
    }

    pub(crate) const VALID_LOG_LEVELS: &'static [&'static str] =
        &["trace", "debug", "info", "warn", "error"];

    pub(crate) const VALID_LOG_FORMATS: &'static [&'static str] = &["text", "json"];
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_level: Self::default_log_level(),
            log_format: Self::default_log_format(),
            otlp: None,
            dev_mode: false,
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
            user_create: UserCreateAdmissionConfig::default(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailTransport {
    #[default]
    Log,
    Smtp,
    Sendgrid,
    Postmark,
    Mailgun,
    Mailtrap,
    Mailcatcher,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SmtpEncryption {
    None,
    #[default]
    Starttls,
    Tls,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub encryption: SmtpEncryption,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendgridConfig {
    pub api_key: String,
}

impl std::fmt::Debug for SendgridConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendgridConfig")
            .field("api_key", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostmarkConfig {
    pub server_token: String,
}

impl std::fmt::Debug for PostmarkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostmarkConfig")
            .field("server_token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailgunRegion {
    #[default]
    Us,
    Eu,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailgunConfig {
    pub api_key: String,
    pub domain: String,
    #[serde(default)]
    pub region: MailgunRegion,
}

impl std::fmt::Debug for MailgunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailgunConfig")
            .field("api_key", &"<redacted>")
            .field("domain", &self.domain)
            .field("region", &self.region)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailtrapConfig {
    pub api_key: String,
    pub inbox_id: Option<u64>,
}

impl std::fmt::Debug for MailtrapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailtrapConfig")
            .field("api_key", &"<redacted>")
            .field("inbox_id", &self.inbox_id)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    #[serde(default)]
    pub transport: EmailTransport,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
    #[serde(default)]
    pub sendgrid: Option<SendgridConfig>,
    #[serde(default)]
    pub postmark: Option<PostmarkConfig>,
    #[serde(default)]
    pub mailgun: Option<MailgunConfig>,
    #[serde(default)]
    pub mailtrap: Option<MailtrapConfig>,
    #[serde(default)]
    pub branding: Option<EmailBranding>,
    #[serde(default)]
    pub templates_dir: Option<String>,
    #[serde(default)]
    pub allow_log_transport_in_production: bool,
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcYamlConfig {
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub authorization_code_ttl: Option<String>,
    #[serde(default)]
    pub enforce_nonces: Option<bool>,
    #[serde(default)]
    pub require_pkce_for_confidential_clients: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenYamlConfig {
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub access_token_ttl: Option<String>,
    #[serde(default)]
    pub refresh_token_ttl: Option<String>,
    #[serde(default)]
    pub signing_key_rotation_grace_period: Option<String>,
    #[serde(default)]
    pub claims_cache_max: Option<usize>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityYaml {
    #[serde(default)]
    pub rate_limiting: Option<GlobalRateLimitYaml>,
    #[serde(default)]
    pub dpop_nonce_secret: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub http2: Http2SecurityYaml,
    #[serde(default)]
    pub request_shaper: Option<RequestShaperYaml>,
    #[serde(default)]
    pub load_test_unthrottled: Option<bool>,
    #[serde(default)]
    pub allowed_return_to_origins: Vec<String>,
    #[serde(default)]
    pub captcha: Option<CaptchaYaml>,
    #[serde(default)]
    pub tls: TlsSecurityYaml,
    #[serde(default)]
    pub backup: BackupSecurityYaml,
    #[serde(default = "SecurityYaml::default_reserved_slugs")]
    pub reserved_slugs: Vec<String>,
    #[serde(default = "SecurityYaml::default_slug_cooldown_days")]
    pub slug_cooldown_days: u32,
    #[serde(default = "SecurityYaml::default_max_act_chain_depth")]
    pub max_act_chain_depth: u8,
    #[serde(default = "SecurityYaml::default_jwks_rps_limit")]
    pub jwks_rps_limit: u32,
    #[serde(default)]
    pub key_encryption_key: Option<String>,
    #[serde(default)]
    pub password: PasswordSecurityYaml,
    #[serde(default)]
    pub distributed_attack_detector: DistributedAttackDetectorYaml,
    #[serde(default)]
    pub outbound_volume_shield: OutboundVolumeShieldYaml,
    #[serde(default)]
    pub cross_realm_aggregation_cap: CrossRealmAggCapYaml,
    #[serde(default)]
    pub adaptive_backoff: AdaptiveBackoffYaml,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributedAttackDetectorYaml {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "DistributedAttackDetectorYaml::default_window")]
    pub window: String,
    #[serde(default = "DistributedAttackDetectorYaml::default_threshold")]
    pub username_per_ip_threshold: usize,
    #[serde(default = "DistributedAttackDetectorYaml::default_threshold")]
    pub ip_per_username_threshold: usize,
}

impl DistributedAttackDetectorYaml {
    fn default_window() -> String {
        "300s".to_string()
    }
    const fn default_threshold() -> usize {
        20
    }
}

impl Default for DistributedAttackDetectorYaml {
    fn default() -> Self {
        Self {
            enabled: false,
            window: Self::default_window(),
            username_per_ip_threshold: Self::default_threshold(),
            ip_per_username_threshold: Self::default_threshold(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundVolumeShieldYaml {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "OutboundVolumeShieldYaml::default_window")]
    pub window: String,
    #[serde(default = "OutboundVolumeShieldYaml::default_email_soft_cap")]
    pub email_soft_cap: usize,
    #[serde(default = "OutboundVolumeShieldYaml::default_email_hard_cap")]
    pub email_hard_cap: usize,
}

impl OutboundVolumeShieldYaml {
    fn default_window() -> String {
        "3600s".to_string()
    }
    const fn default_email_soft_cap() -> usize {
        1_000
    }
    const fn default_email_hard_cap() -> usize {
        5_000
    }
}

impl Default for OutboundVolumeShieldYaml {
    fn default() -> Self {
        Self {
            enabled: false,
            window: Self::default_window(),
            email_soft_cap: Self::default_email_soft_cap(),
            email_hard_cap: Self::default_email_hard_cap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossRealmAggCapYaml {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "CrossRealmAggCapYaml::default_window")]
    pub window: String,
    #[serde(default = "CrossRealmAggCapYaml::default_alert_threshold")]
    pub alert_threshold: usize,
    #[serde(default = "CrossRealmAggCapYaml::default_email_realm_soft_cap")]
    pub email_realm_soft_cap: usize,
    #[serde(default = "CrossRealmAggCapYaml::default_email_realm_hard_cap")]
    pub email_realm_hard_cap: usize,
}

impl CrossRealmAggCapYaml {
    fn default_window() -> String {
        "3600s".to_string()
    }
    const fn default_alert_threshold() -> usize {
        3
    }
    const fn default_email_realm_soft_cap() -> usize {
        5
    }
    const fn default_email_realm_hard_cap() -> usize {
        10
    }
}

impl Default for CrossRealmAggCapYaml {
    fn default() -> Self {
        Self {
            enabled: false,
            window: Self::default_window(),
            alert_threshold: Self::default_alert_threshold(),
            email_realm_soft_cap: Self::default_email_realm_soft_cap(),
            email_realm_hard_cap: Self::default_email_realm_hard_cap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveBackoffYaml {
    #[serde(default = "AdaptiveBackoffYaml::default_durations")]
    pub durations: Vec<String>,
    #[serde(default = "AdaptiveBackoffYaml::default_offense_cooldown")]
    pub offense_cooldown: String,
}

impl AdaptiveBackoffYaml {
    fn default_durations() -> Vec<String> {
        vec![
            "1m".to_string(),
            "5m".to_string(),
            "30m".to_string(),
            "24h".to_string(),
        ]
    }
    fn default_offense_cooldown() -> String {
        "7d".to_string()
    }
}

impl Default for AdaptiveBackoffYaml {
    fn default() -> Self {
        Self {
            durations: Self::default_durations(),
            offense_cooldown: Self::default_offense_cooldown(),
        }
    }
}

impl std::fmt::Debug for SecurityYaml {
    #[allow(clippy::missing_fields_in_debug)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityYaml")
            .field("rate_limiting", &self.rate_limiting)
            .field(
                "dpop_nonce_secret",
                &self.dpop_nonce_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_hosts", &self.allowed_hosts)
            .field("http2", &self.http2)
            .field("request_shaper", &self.request_shaper)
            .field("load_test_unthrottled", &self.load_test_unthrottled)
            .field("allowed_return_to_origins", &self.allowed_return_to_origins)
            .field("captcha", &self.captcha)
            .field("tls", &self.tls)
            .field("backup", &self.backup)
            .field("reserved_slugs", &self.reserved_slugs)
            .field("slug_cooldown_days", &self.slug_cooldown_days)
            .field("max_act_chain_depth", &self.max_act_chain_depth)
            .field("jwks_rps_limit", &self.jwks_rps_limit)
            .field(
                "key_encryption_key",
                &self.key_encryption_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password", &self.password)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordSecurityYaml {
    #[serde(default)]
    pub pepper: Option<PepperYaml>,
    #[serde(default)]
    pub kdf: KdfAdmissionYaml,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfAdmissionYaml {
    #[serde(default)]
    pub max_in_flight: Option<usize>,
    #[serde(default)]
    pub admin_max_in_flight: Option<usize>,
    #[serde(default = "KdfAdmissionYaml::default_max_queue_wait_ms")]
    pub max_queue_wait_ms: u64,
    #[serde(default)]
    pub admin_max_queue_wait_ms: Option<u64>,
    #[serde(default = "KdfAdmissionYaml::default_retry_after_seconds")]
    pub retry_after_seconds: u64,
}

impl Default for KdfAdmissionYaml {
    fn default() -> Self {
        Self {
            max_in_flight: None,
            admin_max_in_flight: None,
            max_queue_wait_ms: Self::default_max_queue_wait_ms(),
            admin_max_queue_wait_ms: None,
            retry_after_seconds: Self::default_retry_after_seconds(),
        }
    }
}

impl KdfAdmissionYaml {
    const fn default_max_queue_wait_ms() -> u64 {
        250
    }

    const fn default_retry_after_seconds() -> u64 {
        1
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PepperYaml {
    pub version: u32,
    pub key_hex: String,
    #[serde(default)]
    pub previous_version: Option<u32>,
    #[serde(default)]
    pub previous_key_hex: Option<String>,
}

impl std::fmt::Debug for PepperYaml {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PepperYaml")
            .field("version", &self.version)
            .field("key_hex", &"[REDACTED]")
            .field("previous_version", &self.previous_version)
            .field(
                "previous_key_hex",
                &self.previous_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Default for SecurityYaml {
    fn default() -> Self {
        Self {
            rate_limiting: None,
            dpop_nonce_secret: None,
            allowed_hosts: Vec::new(),
            http2: Http2SecurityYaml::default(),
            request_shaper: None,
            load_test_unthrottled: None,
            allowed_return_to_origins: Vec::new(),
            captcha: None,
            tls: TlsSecurityYaml::default(),
            backup: BackupSecurityYaml::default(),
            reserved_slugs: Self::default_reserved_slugs(),
            slug_cooldown_days: Self::default_slug_cooldown_days(),
            max_act_chain_depth: Self::default_max_act_chain_depth(),
            jwks_rps_limit: Self::default_jwks_rps_limit(),
            key_encryption_key: None,
            password: PasswordSecurityYaml::default(),
            distributed_attack_detector: DistributedAttackDetectorYaml::default(),
            outbound_volume_shield: OutboundVolumeShieldYaml::default(),
            cross_realm_aggregation_cap: CrossRealmAggCapYaml::default(),
            adaptive_backoff: AdaptiveBackoffYaml::default(),
        }
    }
}

impl SecurityYaml {
    const fn default_jwks_rps_limit() -> u32 {
        60
    }

    fn default_reserved_slugs() -> Vec<String> {
        [
            "admin",
            "api",
            "support",
            "www",
            "mail",
            "help",
            "status",
            "blog",
            "app",
            "auth",
            "login",
            "logout",
            "signup",
            "register",
            "account",
            "profile",
            "settings",
            "dashboard",
            "billing",
            "security",
            "webhook",
            "callback",
            "oauth",
            "oidc",
            "saml",
            "scim",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
    }

    const fn default_slug_cooldown_days() -> u32 {
        30
    }

    const fn default_max_act_chain_depth() -> u8 {
        3
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptchaYaml {
    pub provider: CaptchaProviderKind,
    #[serde(default)]
    pub turnstile: Option<TurnstileYaml>,
    #[serde(default)]
    pub challenge_threshold: Option<u32>,
    #[serde(default = "CaptchaYaml::default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "CaptchaYaml::default_challenge_ttl_secs")]
    pub challenge_ttl_secs: u64,
}

impl CaptchaYaml {
    const fn default_window_secs() -> u64 {
        60
    }
    const fn default_challenge_ttl_secs() -> u64 {
        1_800
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CaptchaProviderKind {
    Turnstile,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnstileYaml {
    pub site_key: String,
    #[serde(default)]
    pub secret_key: Option<String>,
    #[serde(default)]
    pub verify_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSecurityYaml {
    #[serde(default)]
    pub verify_key: Option<String>,
    #[serde(default)]
    pub export_rate_limit: Option<u32>,
}

impl BackupSecurityYaml {
    pub fn verify_key_bytes(&self) -> Result<Option<[u8; 32]>, String> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let Some(encoded) = self.verify_key.as_ref() else {
            return Ok(None);
        };
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|e| format!("must be base64url (URL-safe, no padding); decode failed: {e}"))?;
        let len = raw.len();
        <[u8; 32]>::try_from(raw.as_slice()).map(Some).map_err(|_| {
            format!("must decode to exactly 32 bytes (an Ed25519 public key), got {len}")
        })
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub enum TlsMinVersionYaml {
    #[default]
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSecurityYaml {
    #[serde(default)]
    pub min_version: TlsMinVersionYaml,
    #[serde(default)]
    pub crl_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http2SecurityYaml {
    #[serde(default = "Http2SecurityYaml::default_max_concurrent_streams")]
    pub max_concurrent_streams: u32,
    #[serde(default = "Http2SecurityYaml::default_max_pending_reset_streams")]
    pub max_pending_reset_streams: usize,
}

impl Http2SecurityYaml {
    fn default_max_concurrent_streams() -> u32 {
        100
    }
    fn default_max_pending_reset_streams() -> usize {
        10
    }
}

impl Default for Http2SecurityYaml {
    fn default() -> Self {
        Self {
            max_concurrent_streams: Self::default_max_concurrent_streams(),
            max_pending_reset_streams: Self::default_max_pending_reset_streams(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestShaperYaml {
    #[serde(default = "RequestShaperYaml::default_ip_rps")]
    pub ip_rps: u32,
    #[serde(default = "RequestShaperYaml::default_realm_rps")]
    pub realm_rps: u32,
}

impl RequestShaperYaml {
    fn default_ip_rps() -> u32 {
        100
    }
    fn default_realm_rps() -> u32 {
        1_000
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalRateLimitYaml {
    #[serde(default)]
    pub login_per_ip: Option<IpRateLimitYaml>,
    #[serde(default)]
    pub login_per_account: Option<AccountRateLimitYaml>,
    #[serde(default)]
    pub admin_per_minute: Option<u32>,
    #[serde(default)]
    pub token_per_minute: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpRateLimitYaml {
    #[serde(default)]
    pub max_attempts: Option<u32>,
    #[serde(default)]
    pub window_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRateLimitYaml {
    #[serde(default)]
    pub max_failures: Option<u32>,
    #[serde(default)]
    pub lockout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub session_ttl: Option<String>,
    #[serde(default)]
    pub password_memory_cost: Option<u32>,
    #[serde(default)]
    pub password_time_cost: Option<u32>,
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub mfa_methods: Option<Vec<String>>,
    #[serde(default)]
    pub passkey_requires_mfa: Option<bool>,
    #[serde(default)]
    pub session_max_concurrent: Option<u32>,
    #[serde(default)]
    pub session_over_limit_policy: Option<String>,
    #[serde(default)]
    pub session_idle_timeout_secs: Option<u32>,
    #[serde(default)]
    pub session_absolute_timeout_secs: Option<u32>,
    #[serde(default)]
    pub webauthn_required: Option<bool>,
    #[serde(default)]
    pub webauthn_resident_key: Option<String>,
    #[serde(default)]
    pub webauthn_user_verification: Option<String>,
}

pub(crate) const VALID_WEBAUTHN_PREFERENCES: &[&str] = &["required", "preferred", "discouraged"];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuthYaml {
    #[serde(default)]
    pub mfa_required: Option<bool>,
    #[serde(default)]
    pub mfa_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_auth_methods: Option<Vec<String>>,
    #[serde(default)]
    pub password_policy: Option<PasswordPolicyYaml>,
    #[serde(default)]
    pub token: Option<RealmTokenYaml>,
    #[serde(default)]
    pub passkey_requires_mfa: Option<bool>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitYaml>,
    #[serde(default)]
    pub registration: Option<RegistrationPolicyYaml>,
    #[serde(default)]
    pub dcr: Option<DcrPolicyYaml>,
    #[serde(default)]
    pub webauthn_attestation: Option<WebAuthnAttestationYaml>,
    #[serde(default)]
    pub webauthn_required: Option<bool>,
    #[serde(default)]
    pub webauthn_resident_key: Option<String>,
    #[serde(default)]
    pub webauthn_user_verification: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAttestationYaml {
    #[serde(default = "WebAuthnAttestationYaml::default_allow_none")]
    pub allow_none: bool,
    #[serde(default)]
    pub aaguid_allowlist: Vec<String>,
    #[serde(default)]
    pub require_prf: bool,
    #[serde(default)]
    pub require_large_blob: bool,
}

impl WebAuthnAttestationYaml {
    fn default_allow_none() -> bool {
        true
    }

    pub(crate) fn to_domain(&self) -> crate::identity::WebAuthnAttestationPolicy {
        crate::identity::WebAuthnAttestationPolicy {
            allow_none: self.allow_none,
            aaguid_allowlist: self.aaguid_allowlist.clone(),
            require_prf: self.require_prf,
            require_large_blob: self.require_large_blob,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationPolicyYaml {
    #[serde(default)]
    pub mode: RegistrationModeYaml,
    #[serde(default)]
    pub allowed_domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationModeYaml {
    #[default]
    Disabled,
    Open,
    InviteOnly,
    DomainRestricted,
}

impl RegistrationPolicyYaml {
    pub(crate) fn to_domain(&self) -> crate::identity::RegistrationPolicy {
        match self.mode {
            RegistrationModeYaml::Disabled => crate::identity::RegistrationPolicy::Disabled,
            RegistrationModeYaml::Open => crate::identity::RegistrationPolicy::Open,
            RegistrationModeYaml::InviteOnly => crate::identity::RegistrationPolicy::InviteOnly,
            RegistrationModeYaml::DomainRestricted => {
                crate::identity::RegistrationPolicy::DomainRestricted(
                    self.allowed_domains.clone().unwrap_or_default(),
                )
            }
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcrPolicyYaml {
    #[serde(default)]
    pub mode: DcrModeYaml,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DcrModeYaml {
    #[default]
    Disabled,
    Open,
    Authenticated,
}

impl DcrPolicyYaml {
    pub(crate) fn to_domain(&self) -> crate::identity::DcrPolicy {
        match self.mode {
            DcrModeYaml::Disabled => crate::identity::DcrPolicy::Disabled,
            DcrModeYaml::Open => crate::identity::DcrPolicy::Open,
            DcrModeYaml::Authenticated => crate::identity::DcrPolicy::Authenticated,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicyYaml {
    #[serde(default)]
    pub min_length: Option<usize>,
    #[serde(default)]
    pub require_uppercase: Option<bool>,
    #[serde(default)]
    pub require_number: Option<bool>,
    #[serde(default)]
    pub require_special: Option<bool>,
    #[serde(default)]
    pub not_username: Option<bool>,
    #[serde(default)]
    pub not_email: Option<bool>,
    #[serde(default)]
    pub history_depth: Option<usize>,
    #[serde(default)]
    pub max_age_days: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmTokenYaml {
    #[serde(default)]
    pub access_token_ttl: Option<String>,
    #[serde(default)]
    pub refresh_token_ttl: Option<String>,
    #[serde(default)]
    pub password_reset_token_ttl: Option<String>,
    #[serde(default)]
    pub magic_link_ttl: Option<String>,
    #[serde(default)]
    pub set_password_token_ttl: Option<String>,
    #[serde(default)]
    pub allow_unsafe_ttl: bool,
    #[serde(default)]
    pub device_code_ttl: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitYaml {
    #[serde(default)]
    pub max_failed_logins: Option<u32>,
    #[serde(default)]
    pub lockout_duration: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeTypeYaml {
    #[default]
    String,
    Number,
    Boolean,
    Enum,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeDefinitionYaml {
    pub key: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default, rename = "type")]
    pub type_: AttributeTypeYaml,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeDefinitionsYaml {
    #[serde(default)]
    pub users: Vec<AttributeDefinitionYaml>,
    #[serde(default)]
    pub organizations: Vec<AttributeDefinitionYaml>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationYamlConfig {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub config: Option<OrgConfigYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgConfigYaml {
    #[serde(default)]
    pub max_members: Option<u32>,
    #[serde(default)]
    pub mfa_required: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationYamlConfig {
    pub name: String,
    #[serde(default)]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    pub confidential: Option<bool>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub require_consent: Option<bool>,
    #[serde(default)]
    pub client_logo_url: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub trust_level: Option<ClientTrustLevel>,
    #[serde(default)]
    pub declared_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub consent_spans_orgs: Option<bool>,
    #[serde(default)]
    pub dpop_bound_access_tokens: Option<bool>,
    #[serde(default)]
    pub access_token_authorization: Option<AccessTokenAuthorization>,
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    #[serde(default)]
    pub id_token_signed_response_alg: Option<String>,
    #[serde(default)]
    pub require_pkce: Option<bool>,
}

impl ApplicationYamlConfig {
    pub fn jwks_json(&self) -> Option<String> {
        match self.jwks.as_ref()? {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionYamlConfig {
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleYamlConfig {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub scope_kind: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeBundleYamlConfig {
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedResourceYamlConfig {
    pub resource_uri: String,
    pub display_name: String,
    #[serde(default)]
    pub scopes: Vec<ScopeBundleYamlConfig>,
    #[serde(default)]
    pub introspection_client: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMappingYaml {
    pub claim: String,
    pub source: crate::identity::claims_config::ClaimSource,
    #[serde(default)]
    pub include_in_access_token: Option<bool>,
    #[serde(default)]
    pub include_in_id_token: Option<bool>,
    #[serde(default)]
    pub include_in_userinfo: Option<bool>,
    #[serde(default)]
    pub first_party_only: Option<bool>,
    #[serde(default)]
    pub required_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_clients: Option<Vec<String>>,
}

impl ClaimMappingYaml {
    pub fn to_domain(
        &self,
        managed_clients: &std::collections::HashMap<String, crate::core::ClientId>,
    ) -> Result<ClaimMapping, String> {
        let allowed_clients = match &self.allowed_clients {
            None => None,
            Some(slugs) => Some(
                slugs
                    .iter()
                    .map(|slug| {
                        managed_clients
                            .get(slug)
                            .cloned()
                            .ok_or_else(|| slug.clone())
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        };
        Ok(ClaimMapping {
            claim: self.claim.clone(),
            source: self.source.clone(),
            include_in_access_token: self.include_in_access_token.unwrap_or(true),
            include_in_id_token: self.include_in_id_token.unwrap_or(true),
            include_in_userinfo: self.include_in_userinfo.unwrap_or(false),
            first_party_only: self.first_party_only.unwrap_or_else(|| {
                crate::identity::claims_config::default_first_party_only_for(&self.claim)
            }),
            required_scopes: self.required_scopes.clone(),
            allowed_clients,
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsYamlConfig {
    #[serde(default)]
    pub mappings: Vec<ClaimMappingYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmEmailYaml {
    #[serde(default)]
    pub branding: Option<EmailBranding>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupYamlConfig {
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MigrateConflictPolicy {
    #[default]
    Error,
    Skip,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmMigrateYaml {
    #[serde(default = "default_true")]
    pub users: bool,
    #[serde(default = "default_true")]
    pub orgs: bool,
    #[serde(default)]
    pub applications: bool,
    #[serde(default)]
    pub on_conflict: MigrateConflictPolicy,
}

impl Default for RealmMigrateYaml {
    fn default() -> Self {
        Self {
            users: true,
            orgs: true,
            applications: false,
            on_conflict: MigrateConflictPolicy::default(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedUserYamlConfig {
    pub email: String,
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default = "SeedUserYamlConfig::default_email_verified")]
    pub email_verified: bool,
}

impl SeedUserYamlConfig {
    const fn default_email_verified() -> bool {
        true
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DemoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub password: Option<String>,
}

impl DemoConfig {
    pub const DEFAULT_PASSWORD: &'static str = "DemoPassw0rd!";

    #[must_use]
    pub fn password_or_default(&self) -> &str {
        self.password.as_deref().unwrap_or(Self::DEFAULT_PASSWORD)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedingYamlConfig {
    pub users: u64,
    #[serde(default)]
    pub email_domain: Option<String>,
    #[serde(default)]
    pub display_name_prefix: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSecurityYaml {
    #[serde(default)]
    pub cidr_policy: Option<CidrPolicyYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CidrPolicyYaml {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmQuotaYaml {
    #[serde(default)]
    pub max_users: Option<u64>,
    #[serde(default)]
    pub max_orgs: Option<u64>,
    #[serde(default)]
    pub max_clients: Option<u64>,
    #[serde(default)]
    pub max_agents: Option<u64>,
    #[serde(default)]
    pub max_sessions: Option<u64>,
    #[serde(default)]
    pub max_audit_rows: Option<u64>,
    #[serde(default)]
    pub max_disk_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmYamlConfig {
    #[serde(default)]
    pub session_ttl: Option<String>,
    #[serde(default)]
    pub security: Option<RealmSecurityYaml>,
    #[serde(default)]
    pub quotas: Option<RealmQuotaYaml>,
    #[serde(default)]
    pub session_max_concurrent: Option<u32>,
    #[serde(default)]
    pub session_over_limit_policy: Option<String>,
    #[serde(default)]
    pub session_idle_timeout_secs: Option<u32>,
    #[serde(default)]
    pub session_absolute_timeout_secs: Option<u32>,
    #[serde(default)]
    pub password_memory_cost: Option<u32>,
    #[serde(default)]
    pub password_time_cost: Option<u32>,
    #[serde(default)]
    pub email: Option<RealmEmailYaml>,
    #[serde(default)]
    pub web: Option<RealmWebYaml>,
    #[serde(default)]
    pub auth: Option<RealmAuthYaml>,
    #[serde(default)]
    pub scim: Option<RealmScimYaml>,
    #[serde(default)]
    pub applications: Option<std::collections::HashMap<String, ApplicationYamlConfig>>,
    #[serde(default)]
    pub organizations: Option<std::collections::HashMap<String, OrganizationYamlConfig>>,
    #[serde(default)]
    pub federation: Option<FederationYamlConfig>,
    #[serde(default)]
    pub permissions: Option<Vec<PermissionYamlConfig>>,
    #[serde(default)]
    pub roles: Option<Vec<RoleYamlConfig>>,
    #[serde(default)]
    pub scopes: Option<Vec<ScopeBundleYamlConfig>>,
    #[serde(default)]
    pub protected_resources: Option<Vec<ProtectedResourceYamlConfig>>,
    #[serde(default)]
    pub claims: Option<ClaimsYamlConfig>,
    #[serde(default)]
    pub oauth_clients: Option<std::collections::HashMap<String, ApplicationYamlConfig>>,
    #[serde(default)]
    pub groups: Option<Vec<GroupYamlConfig>>,
    #[serde(default)]
    pub migrate_from: Option<String>,
    #[serde(default)]
    pub copy_from: Option<String>,
    #[serde(default)]
    pub migrate: Option<RealmMigrateYaml>,
    #[serde(default)]
    pub attribute_definitions: Option<AttributeDefinitionsYaml>,
    #[serde(default)]
    pub archive_drop: Option<bool>,
    #[serde(default)]
    pub rotate_signing_key: Option<bool>,
    #[serde(default)]
    pub seed_users: Option<Vec<SeedUserYamlConfig>>,
    #[serde(default)]
    pub seeding: Option<SeedingYamlConfig>,
    #[serde(default)]
    pub tool_registry: Option<ToolRegistryYamlConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRegistryYamlConfig {
    #[serde(default)]
    pub groups: std::collections::HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmScimYaml {
    #[serde(default)]
    pub bearer_token: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationYamlConfig {
    #[serde(default)]
    pub link_existing_accounts: Option<LinkModeYaml>,
    #[serde(default)]
    pub providers: std::collections::HashMap<String, FederationProviderYaml>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkModeYaml {
    Disabled,
    Confirm,
    Auto,
}

impl LinkModeYaml {
    pub fn to_domain(self) -> crate::identity::federation::LinkMode {
        match self {
            Self::Disabled => crate::identity::federation::LinkMode::Disabled,
            Self::Confirm => crate::identity::federation::LinkMode::Confirm,
            Self::Auto => crate::identity::federation::LinkMode::Auto,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationProviderYaml {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub claim_mappings: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    pub leeway_seconds: Option<u32>,

    #[serde(default)]
    pub apple_team_id: Option<String>,
    #[serde(default)]
    pub apple_key_id: Option<String>,
    #[serde(default)]
    pub apple_private_key_pem: Option<String>,

    #[serde(default)]
    pub entity_id: Option<String>,
    #[serde(default)]
    pub sso_url: Option<String>,
    #[serde(default)]
    pub slo_url: Option<String>,
    #[serde(default)]
    pub idp_certificate_pem: Option<String>,
    #[serde(default)]
    pub sign_authn_requests: Option<bool>,
    #[serde(default)]
    pub want_assertions_signed: Option<bool>,
    #[serde(default)]
    pub trust_asserted_email: Option<bool>,
    #[serde(default)]
    pub attribute_map: Option<std::collections::BTreeMap<String, String>>,
}

impl FederationProviderYaml {
    pub fn default_oidc() -> Self {
        Self {
            kind: "oidc".to_string(),
            display_name: None,
            issuer: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            client_id: None,
            client_secret: None,
            scopes: None,
            claim_mappings: None,
            leeway_seconds: None,
            apple_team_id: None,
            apple_key_id: None,
            apple_private_key_pem: None,
            entity_id: None,
            sso_url: None,
            slo_url: None,
            idp_certificate_pem: None,
            sign_authn_requests: None,
            want_assertions_signed: None,
            trust_asserted_email: None,
            attribute_map: None,
        }
    }
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuthCapabilities {
    #[serde(default)]
    pub identity: bool,
    #[serde(default)]
    pub approval: bool,
    #[serde(default)]
    pub advanced: bool,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuthConfig {
    #[serde(default)]
    pub capabilities: AgentAuthCapabilities,
}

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

    Ok(value * multiplier)
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

impl RealmYamlConfig {
    pub(crate) fn managed_client_ids(
        &self,
        realm_name: &str,
        errors: &mut Vec<crate::rbac::RegistryError>,
    ) -> std::collections::HashMap<String, crate::core::ClientId> {
        let mut by_slug: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        if let Some(apps) = self.applications.as_ref().or(self.oauth_clients.as_ref()) {
            for (key, app) in apps {
                let slug = app.slug.clone().unwrap_or_else(|| key.clone());
                by_slug.entry(slug).or_default().push(key.clone());
            }
        }
        let mut ids = std::collections::HashMap::new();
        for (slug, mut keys) in by_slug {
            if let [key] = keys.as_slice() {
                let id = crate::identity::reconcile::deterministic_client_id(realm_name, key);
                ids.insert(slug, id);
            } else {
                keys.sort();
                errors.push(crate::rbac::RegistryError::DuplicateClientSlug {
                    slug,
                    clients: keys,
                });
            }
        }
        ids
    }

    #[allow(clippy::too_many_lines)]
    pub fn to_realm_config(
        &self,
        realm_name: &str,
        global: &AuthConfig,
        global_branding: Option<&EmailBranding>,
    ) -> Result<crate::identity::RealmConfig, Vec<crate::rbac::RegistryError>> {
        use crate::rbac::registry::RegistryError;
        use std::collections::HashMap;
        use uuid::Uuid;

        let session_ttl_micros = self
            .session_ttl
            .as_deref()
            .or(global.session_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let max_concurrent_sessions = self
            .session_max_concurrent
            .or(global.session_max_concurrent);
        let idle_timeout_secs = self
            .session_idle_timeout_secs
            .or(global.session_idle_timeout_secs);
        let absolute_timeout_secs = self
            .session_absolute_timeout_secs
            .or(global.session_absolute_timeout_secs);

        let raw_policy = self
            .session_over_limit_policy
            .as_deref()
            .or(global.session_over_limit_policy.as_deref());
        let session_over_limit_policy = match raw_policy {
            None | Some("reject_new") => raw_policy
                .map_or_else(crate::identity::SessionLimitPolicy::default, |_| {
                    crate::identity::SessionLimitPolicy::RejectNew
                }),
            Some("evict_oldest") => crate::identity::SessionLimitPolicy::EvictOldest,
            Some(unknown) => {
                return Err(vec![RegistryError::InvalidRealmConfigField {
                    field: "session_over_limit_policy".to_string(),
                    value: unknown.to_string(),
                    reason: "must be \"reject_new\" or \"evict_oldest\"".to_string(),
                }]);
            }
        };

        let password_memory_cost = self.password_memory_cost.or(global.password_memory_cost);
        let password_time_cost = self.password_time_cost.or(global.password_time_cost);

        let email_branding = self
            .email
            .as_ref()
            .and_then(|e| e.branding.clone())
            .or_else(|| global_branding.cloned());

        let auth = self.auth.as_ref();
        let scim_bearer_token_hash = self
            .scim
            .as_ref()
            .and_then(|s| s.bearer_token.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sha256_hex);

        let mfa_required = Some(
            auth.and_then(|a| a.mfa_required)
                .or(global.mfa_required)
                .unwrap_or(true),
        );
        let mfa_methods = auth
            .and_then(|a| a.mfa_methods.clone())
            .or_else(|| global.mfa_methods.clone());
        let allowed_auth_methods = auth.and_then(|a| a.allowed_auth_methods.clone());
        let passkey_requires_mfa = auth
            .and_then(|a| a.passkey_requires_mfa)
            .or(global.passkey_requires_mfa);

        let password_policy = auth.and_then(|a| a.password_policy.as_ref()).map(|pp| {
            crate::identity::PasswordPolicy {
                min_length: pp.min_length,
                require_uppercase: pp.require_uppercase,
                require_number: pp.require_number,
                require_special: pp.require_special,
                not_username: pp.not_username,
                not_email: pp.not_email,
                history_depth: pp.history_depth,
                max_age_days: pp.max_age_days,
            }
        });

        let access_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.access_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let refresh_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.refresh_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let password_reset_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.password_reset_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let magic_link_ttl_micros_parsed = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.magic_link_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let set_password_token_ttl_micros = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.set_password_token_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let device_code_ttl_secs_parsed = auth
            .and_then(|a| a.token.as_ref())
            .and_then(|t| t.device_code_ttl.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok())
            .map(|us| us / 1_000_000);

        let allow_unsafe_ttl = auth
            .and_then(|a| a.token.as_ref())
            .map(|t| t.allow_unsafe_ttl)
            .unwrap_or(false);

        let webauthn_attestation_policy = auth
            .and_then(|a| a.webauthn_attestation.as_ref())
            .map(WebAuthnAttestationYaml::to_domain);

        let max_failed_logins = auth
            .and_then(|a| a.rate_limit.as_ref())
            .and_then(|r| r.max_failed_logins);

        let lockout_duration_micros = auth
            .and_then(|a| a.rate_limit.as_ref())
            .and_then(|r| r.lockout_duration.as_deref())
            .and_then(|s| parse_duration_to_micros(s).ok());

        let registration_policy = auth
            .and_then(|a| a.registration.as_ref())
            .map(RegistrationPolicyYaml::to_domain);

        let dcr_policy = auth
            .and_then(|a| a.dcr.as_ref())
            .map(DcrPolicyYaml::to_domain);

        let mut errors: Vec<RegistryError> = Vec::new();

        const PASSWORD_RESET_TTL_CAP_MICROS: i64 = 3_600 * 1_000_000;
        const MAGIC_LINK_TTL_CAP_MICROS: i64 = 1_800 * 1_000_000;
        const SET_PASSWORD_TTL_CAP_MICROS: i64 = 7 * 24 * 3_600 * 1_000_000;

        if let Some(pr_ttl) = password_reset_token_ttl_micros {
            if pr_ttl > PASSWORD_RESET_TTL_CAP_MICROS && !allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                    field: "auth.token.password_reset_token_ttl".to_string(),
                    value: format!("{pr_ttl}µs"),
                    reason: "exceeds 1h hard cap (A-14); set auth.token.allow_unsafe_ttl: true to override"
                        .to_string(),
                });
            }
        }
        if let Some(sp_ttl) = set_password_token_ttl_micros {
            if sp_ttl > SET_PASSWORD_TTL_CAP_MICROS && !allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                    field: "auth.token.set_password_token_ttl".to_string(),
                    value: format!("{sp_ttl}µs"),
                    reason: "exceeds 7d hard cap (A-14); set auth.token.allow_unsafe_ttl: true to override"
                        .to_string(),
                });
            }
        }
        if let Some(ml_ttl) = magic_link_ttl_micros_parsed {
            if ml_ttl > MAGIC_LINK_TTL_CAP_MICROS && !allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                    field: "auth.token.magic_link_ttl".to_string(),
                    value: format!("{ml_ttl}µs"),
                    reason: "exceeds 30m hard cap (A-14); set auth.token.allow_unsafe_ttl: true to override"
                        .to_string(),
                });
            }
        }
        const DEVICE_CODE_TTL_CAP_SECS: i64 = 1_800;
        if let Some(dc_ttl) = device_code_ttl_secs_parsed {
            if dc_ttl > DEVICE_CODE_TTL_CAP_SECS && !allow_unsafe_ttl {
                errors.push(RegistryError::InvalidRealmConfigField {
                    field: "auth.token.device_code_ttl".to_string(),
                    value: format!("{dc_ttl}s"),
                    reason: "exceeds 30m hard cap (HSEC-008); set auth.token.allow_unsafe_ttl: true to override"
                        .to_string(),
                });
            }
        }

        let permissions: Vec<PermissionDefinition> = self
            .permissions
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter_map(
                |permission| match Permission::new(permission.name.clone()) {
                    Ok(name) => Some(PermissionDefinition {
                        name,
                        display_name: permission.display_name,
                        description: permission.description,
                        category: permission.category,
                    }),
                    Err(reason) => {
                        errors.push(RegistryError::InvalidPermissionName {
                            name: permission.name,
                            reason,
                        });
                        None
                    }
                },
            )
            .collect();

        let scopes: Vec<ScopeBundle> = self
            .scopes
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|bundle| ScopeBundle {
                name: bundle.name,
                display_name: bundle.display_name,
                description: bundle.description,
                permissions: bundle
                    .permissions
                    .into_iter()
                    .filter_map(|permission| match Permission::new(permission.clone()) {
                        Ok(p) => Some(p),
                        Err(reason) => {
                            errors.push(RegistryError::InvalidPermissionName {
                                name: permission,
                                reason,
                            });
                            None
                        }
                    })
                    .collect(),
            })
            .collect();

        let yaml_roles = self.roles.clone().unwrap_or_default();
        let name_to_id: HashMap<String, RoleId> = yaml_roles
            .iter()
            .map(|r| (r.name.clone(), RoleId::generate()))
            .collect();

        let roles: Vec<Role> = yaml_roles
            .into_iter()
            .map(|role| {
                let scope_kind = match role.scope_kind.as_deref() {
                    Some("organization") => RoleScopeKind::Organization,
                    Some("any") => RoleScopeKind::Any,
                    _ => RoleScopeKind::Realm,
                };

                let id = name_to_id[role.name.as_str()].clone();

                let role_permissions: Vec<Permission> = role
                    .permissions
                    .into_iter()
                    .filter_map(|permission| match Permission::new(permission.clone()) {
                        Ok(p) => Some(p),
                        Err(reason) => {
                            errors.push(RegistryError::InvalidPermissionName {
                                name: permission,
                                reason,
                            });
                            None
                        }
                    })
                    .collect();

                let parent_roles: Vec<RoleId> = role
                    .parents
                    .into_iter()
                    .filter_map(|parent_name| name_to_id.get(parent_name.as_str()).cloned())
                    .collect();

                Role {
                    id,
                    realm_id: crate::core::RealmId::new(Uuid::nil()),
                    name: role.name,
                    description: role.description,
                    permissions: role_permissions,
                    parent_roles,
                    scope_kind,
                    status: crate::rbac::RoleStatus::Active,
                    yaml_managed: true,
                    created_at: crate::core::Timestamp::from_micros(0),
                    updated_at: crate::core::Timestamp::from_micros(0),
                }
            })
            .collect();

        let mut seen_uris: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (i, resource) in self
            .protected_resources
            .as_deref()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let uri = resource.resource_uri.as_str();
            let canonical = crate::core::Uri::try_from(uri.to_string())
                .ok()
                .filter(|_| uri == uri.trim());
            match canonical {
                None => errors.push(RegistryError::InvalidRealmConfigField {
                    field: format!("protected_resources[{i}].resource_uri"),
                    value: uri.to_string(),
                    reason: "must be an absolute URI with a scheme and host, no userinfo, no \
                             fragment and no surrounding whitespace (RFC 8707 resource indicator)"
                        .to_string(),
                }),
                Some(canonical) => {
                    if !seen_uris.insert(canonical.as_str().to_string()) {
                        errors.push(RegistryError::InvalidRealmConfigField {
                            field: format!("protected_resources[{i}].resource_uri"),
                            value: uri.to_string(),
                            reason: format!(
                                "declared more than once in this realm (canonical form `{}`)",
                                canonical.as_str()
                            ),
                        });
                    }
                }
            }
            let bundle_names: Vec<String> =
                resource.scopes.iter().map(|b| b.name.clone()).collect();
            if let Err(reason) = crate::identity::mcp::validate_mcp_scope_vocabulary(&bundle_names)
            {
                errors.push(RegistryError::InvalidRealmConfigField {
                    field: format!("protected_resources[{i}].scopes"),
                    value: bundle_names.join(" "),
                    reason,
                });
            }
        }

        let protected_resources: Vec<ProtectedResource> = self
            .protected_resources
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|resource| ProtectedResource {
                resource_uri: crate::core::Uri::try_from(resource.resource_uri.clone())
                    .map_or(resource.resource_uri, |uri| uri.as_str().to_string()),
                display_name: resource.display_name,
                scopes: resource
                    .scopes
                    .into_iter()
                    .map(|bundle| ScopeBundle {
                        name: bundle.name,
                        display_name: bundle.display_name,
                        description: bundle.description,
                        permissions: bundle
                            .permissions
                            .into_iter()
                            .filter_map(|permission| match Permission::new(permission.clone()) {
                                Ok(p) => Some(p),
                                Err(reason) => {
                                    errors.push(RegistryError::InvalidPermissionName {
                                        name: permission,
                                        reason,
                                    });
                                    None
                                }
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();

        let managed_clients = self.managed_client_ids(realm_name, &mut errors);
        let claim_profile =
            self.claims
                .as_ref()
                .map(|claims| crate::identity::claims_config::ClaimProfile {
                    mappings: claims
                        .mappings
                        .iter()
                        .filter_map(|m| match m.to_domain(&managed_clients) {
                            Ok(mapping) => Some(mapping),
                            Err(slug) => {
                                errors.push(RegistryError::UnknownAllowedClient {
                                    claim: m.claim.clone(),
                                    slug,
                                });
                                None
                            }
                        })
                        .collect(),
                    updated_at: None,
                });

        let groups: Vec<crate::rbac::Group> = self
            .groups
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|g| crate::rbac::Group {
                id: crate::rbac::GroupId::generate(),
                realm_id: crate::core::RealmId::new(uuid::Uuid::nil()),
                name: g.name.clone(),
                slug: g.slug.unwrap_or_else(|| make_group_slug(&g.name)),
                description: g.description.clone(),
                created_at: crate::core::Timestamp::from_micros(0),
                updated_at: crate::core::Timestamp::from_micros(0),
                yaml_managed: true,
            })
            .collect();

        if !errors.is_empty() {
            return Err(errors);
        }

        let registry = crate::rbac::registry::RealmPermissionRegistry {
            permissions: permissions.clone(),
            roles: roles.clone(),
            scopes: scopes.clone(),
            protected_resources: protected_resources.clone(),
            claim_profile: claim_profile.clone(),
        };
        registry.validate()?;

        Ok(crate::identity::RealmConfig {
            session_ttl_micros,
            password_memory_cost,
            password_time_cost,
            email_branding,
            web_theme_css: None,
            web_theme_name: self
                .web
                .as_ref()
                .and_then(|w| w.theme.as_ref())
                .map(|t| t.trim().to_string())
                .filter(|s| !s.is_empty()),
            mfa_required: mfa_required.into(),
            mfa_methods,
            allowed_auth_methods,
            password_policy,
            access_token_ttl_micros,
            refresh_token_ttl_micros,
            password_reset_token_ttl_micros,
            magic_link_ttl_micros: magic_link_ttl_micros_parsed,
            set_password_token_ttl_micros,
            device_code_ttl_secs: device_code_ttl_secs_parsed,
            max_failed_logins,
            lockout_duration_micros,
            passkey_requires_mfa,
            webauthn_required: self
                .auth
                .as_ref()
                .and_then(|a| a.webauthn_required)
                .or(global.webauthn_required),
            webauthn_resident_key: self
                .auth
                .as_ref()
                .and_then(|a| a.webauthn_resident_key.clone())
                .or_else(|| global.webauthn_resident_key.clone()),
            webauthn_user_verification: self
                .auth
                .as_ref()
                .and_then(|a| a.webauthn_user_verification.clone())
                .or_else(|| global.webauthn_user_verification.clone()),
            webauthn_attestation: webauthn_attestation_policy,
            registration_policy,
            dcr_policy,
            federation_link_mode: self
                .federation
                .as_ref()
                .and_then(|f| f.link_existing_accounts)
                .map(LinkModeYaml::to_domain),
            permissions,
            roles,
            scopes,
            protected_resources,
            claim_profile,
            groups,
            scim_bearer_token_hash,
            logo_url: None,
            primary_color: None,
            email_templates: std::collections::HashMap::new(),
            attribute_definitions: self.attribute_definitions.as_ref().map(|defs| {
                crate::identity::AttributeDefinitions {
                    users: defs
                        .users
                        .iter()
                        .map(|d| crate::identity::AttributeDefinition {
                            key: d.key.clone(),
                            label: d.label.clone(),
                            type_: match d.type_ {
                                AttributeTypeYaml::String => crate::identity::AttributeType::String,
                                AttributeTypeYaml::Number => crate::identity::AttributeType::Number,
                                AttributeTypeYaml::Boolean => {
                                    crate::identity::AttributeType::Boolean
                                }
                                AttributeTypeYaml::Enum => crate::identity::AttributeType::Enum,
                            },
                            required: d.required,
                            description: d.description.clone(),
                            enum_values: d.enum_values.clone(),
                        })
                        .collect(),
                    organizations: defs
                        .organizations
                        .iter()
                        .map(|d| crate::identity::AttributeDefinition {
                            key: d.key.clone(),
                            label: d.label.clone(),
                            type_: match d.type_ {
                                AttributeTypeYaml::String => crate::identity::AttributeType::String,
                                AttributeTypeYaml::Number => crate::identity::AttributeType::Number,
                                AttributeTypeYaml::Boolean => {
                                    crate::identity::AttributeType::Boolean
                                }
                                AttributeTypeYaml::Enum => crate::identity::AttributeType::Enum,
                            },
                            required: d.required,
                            description: d.description.clone(),
                            enum_values: d.enum_values.clone(),
                        })
                        .collect(),
                }
            }),
            default_required_actions: Vec::new(),
            breach_check: crate::identity::BreachCheckConfig::default(),
            email_otp_expiry_seconds: None,
            email_otp_max_attempts: None,
            session_version: crate::identity::SessionVersionConfig::default(),
            max_concurrent_sessions,
            session_over_limit_policy,
            idle_timeout_secs,
            absolute_timeout_secs,
            cidr_policy: self
                .security
                .as_ref()
                .and_then(|s| s.cidr_policy.as_ref())
                .map(|p| crate::identity::CidrPolicy {
                    allow: p.allow.clone(),
                    deny: p.deny.clone(),
                })
                .filter(|p| !p.is_empty()),
            quotas: self
                .quotas
                .as_ref()
                .map(|q| crate::identity::RealmQuotaConfig {
                    max_users: q.max_users,
                    max_orgs: q.max_orgs,
                    max_clients: q.max_clients,
                    max_agents: q.max_agents,
                    max_sessions: q.max_sessions,
                    max_audit_rows: q.max_audit_rows,
                    max_disk_bytes: q.max_disk_bytes,
                }),
            pre_token_webhook: None,
            approval_webhook: None,
            mfa_required_roles: None,
            tool_groups: self
                .tool_registry
                .as_ref()
                .map(|r| r.groups.clone())
                .unwrap_or_default(),
        })
    }
}

fn make_group_slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_hyphen = true;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_hyphen = false;
        } else if !last_hyphen {
            out.push('-');
            last_hyphen = true;
        }
    }
    if out.len() > 63 {
        out.truncate(63);
    }
    if out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out = "group".to_string();
    }
    out
}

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
    pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 10_000;

    pub const RAFT_HEARTBEAT_INTERVAL_MS: u64 = 250;

    pub const RAFT_TICK_INTERVAL_MS: u64 = Self::RAFT_HEARTBEAT_INTERVAL_MS * 3 / 2;

    pub const DEFAULT_READ_LAG_THRESHOLD_MS: u64 = Self::MIN_READ_LAG_THRESHOLD_MS;

    pub const READ_LAG_MARGIN_MS: u64 = 125;

    pub const MIN_READ_LAG_THRESHOLD_MS: u64 =
        3 * Self::RAFT_TICK_INTERVAL_MS + Self::READ_LAG_MARGIN_MS;

    fn default_peer_address() -> String {
        "127.0.0.1:8421".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_takes_only_the_host_of_an_issuer() {
        assert_eq!(
            url_host("https://auth.example.com"),
            Some("auth.example.com")
        );
        assert_eq!(
            url_host("https://auth.example.com:8443/realms/x?a=b"),
            Some("auth.example.com")
        );
        assert_eq!(url_host("http://user@10.0.0.1:80/"), Some("10.0.0.1"));
        assert_eq!(url_host("https://[::1]:8420/"), Some("[::1]"));
        assert_eq!(url_host("https:///path"), None);
        assert_eq!(url_host("ftp://auth.example.com"), None);
    }

    #[test]
    fn server_config_defaults() {
        let cfg = ServerConfig::default();
        assert_eq!(cfg.bind_address, "127.0.0.1");
        assert_eq!(cfg.port, 8420);
        assert!(cfg.tls_cert_path.is_none());
        assert!(cfg.tls_key_path.is_none());
    }

    fn resource(uri: &str, bundles: &[&str]) -> ProtectedResourceYamlConfig {
        ProtectedResourceYamlConfig {
            resource_uri: uri.to_string(),
            display_name: "RS".to_string(),
            scopes: bundles
                .iter()
                .map(|name| ScopeBundleYamlConfig {
                    name: (*name).to_string(),
                    display_name: (*name).to_string(),
                    description: None,
                    permissions: Vec::new(),
                })
                .collect(),
            introspection_client: None,
        }
    }

    fn protected_resource_errors(resources: Vec<ProtectedResourceYamlConfig>) -> Vec<String> {
        let yaml = RealmYamlConfig {
            protected_resources: Some(resources),
            ..RealmYamlConfig::default()
        };
        match yaml.to_realm_config("test", &AuthConfig::default(), None) {
            Ok(_) => Vec::new(),
            Err(errors) => errors
                .into_iter()
                .map(|e| match e {
                    crate::rbac::RegistryError::InvalidRealmConfigField { field, .. } => field,
                    other => panic!("unexpected error {other:?}"),
                })
                .collect(),
        }
    }

    #[test]
    fn protected_resource_uri_must_be_a_valid_resource_indicator() {
        for bad in [
            "/relative/path",
            "rs.example.com",
            "https://rs.example.com/api#frag",
            " https://rs.example.com/api",
            "",
        ] {
            assert_eq!(
                protected_resource_errors(vec![resource(bad, &[])]),
                vec!["protected_resources[0].resource_uri".to_string()],
                "{bad:?}"
            );
        }
        assert_eq!(
            protected_resource_errors(vec![resource("https://rs.example.com/api", &[])]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn protected_resource_uri_must_be_unique_within_the_realm() {
        assert_eq!(
            protected_resource_errors(vec![
                resource("https://rs.example.com/api", &[]),
                resource("https://other.example.com", &[]),
                resource("https://rs.example.com/api", &[]),
            ]),
            vec!["protected_resources[2].resource_uri".to_string()]
        );
    }

    #[test]
    fn protected_resource_uri_is_canonical_and_duplicates_compare_canonically() {
        assert_eq!(
            protected_resource_errors(vec![
                resource("https://rs.example.com/api", &[]),
                resource("HTTPS://RS.example.com:443/api/", &[]),
            ]),
            vec!["protected_resources[1].resource_uri".to_string()]
        );
        let cfg = RealmYamlConfig {
            protected_resources: Some(vec![resource("HTTPS://RS.example.com:443/api/", &[])]),
            ..RealmYamlConfig::default()
        }
        .to_realm_config("test", &AuthConfig::default(), None)
        .expect("valid");
        assert_eq!(
            cfg.protected_resources[0].resource_uri,
            "https://rs.example.com/api"
        );
    }

    #[test]
    fn protected_resource_mcp_bundle_names_must_have_three_parts() {
        assert_eq!(
            protected_resource_errors(vec![resource(
                "https://mcp.example.com",
                &["mcp:tools:invoke", "mcp:tools"]
            )]),
            vec!["protected_resources[0].scopes".to_string()]
        );
    }

    #[test]
    fn to_realm_config_reads_webauthn_policies_from_realm_auth() {
        let yaml = RealmYamlConfig {
            auth: Some(RealmAuthYaml {
                webauthn_required: Some(true),
                webauthn_resident_key: Some("required".to_string()),
                webauthn_user_verification: Some("required".to_string()),
                ..RealmAuthYaml::default()
            }),
            ..RealmYamlConfig::default()
        };
        let cfg = yaml
            .to_realm_config("test", &AuthConfig::default(), None)
            .expect("to_realm_config");
        assert_eq!(cfg.webauthn_required, Some(true));
        assert_eq!(cfg.webauthn_resident_key.as_deref(), Some("required"));
        assert_eq!(cfg.webauthn_user_verification.as_deref(), Some("required"));
    }

    #[test]
    fn to_realm_config_inherits_webauthn_policies_from_global_auth() {
        let global = AuthConfig {
            webauthn_required: Some(true),
            webauthn_resident_key: Some("discouraged".to_string()),
            webauthn_user_verification: Some("required".to_string()),
            ..AuthConfig::default()
        };
        let cfg = RealmYamlConfig::default()
            .to_realm_config("test", &global, None)
            .expect("to_realm_config");
        assert_eq!(cfg.webauthn_required, Some(true));
        assert_eq!(cfg.webauthn_resident_key.as_deref(), Some("discouraged"));
        assert_eq!(cfg.webauthn_user_verification.as_deref(), Some("required"));
    }

    #[test]
    fn to_realm_config_realm_webauthn_policy_overrides_global() {
        let global = AuthConfig {
            webauthn_user_verification: Some("discouraged".to_string()),
            ..AuthConfig::default()
        };
        let yaml = RealmYamlConfig {
            auth: Some(RealmAuthYaml {
                webauthn_user_verification: Some("required".to_string()),
                ..RealmAuthYaml::default()
            }),
            ..RealmYamlConfig::default()
        };
        let cfg = yaml
            .to_realm_config("test", &global, None)
            .expect("to_realm_config");
        assert_eq!(cfg.webauthn_user_verification.as_deref(), Some("required"));
    }

    #[test]
    fn to_realm_config_populates_web_theme_name_from_yaml() {
        let yaml = RealmYamlConfig {
            web: Some(RealmWebYaml {
                theme: Some("ocean".to_string()),
                custom_css: None,
                product_name: None,
            }),
            ..RealmYamlConfig::default()
        };
        let cfg = yaml
            .to_realm_config("test", &AuthConfig::default(), None)
            .expect("to_realm_config");
        assert_eq!(cfg.web_theme_name.as_deref(), Some("ocean"));
        assert!(cfg.web_theme_css.is_none());
    }

    #[test]
    fn to_realm_config_treats_blank_theme_as_unset() {
        let yaml = RealmYamlConfig {
            web: Some(RealmWebYaml {
                theme: Some("   ".to_string()),
                custom_css: None,
                product_name: None,
            }),
            ..RealmYamlConfig::default()
        };
        let cfg = yaml
            .to_realm_config("test", &AuthConfig::default(), None)
            .expect("to_realm_config");
        assert!(cfg.web_theme_name.is_none());
    }

    #[test]
    fn to_realm_config_no_web_block_yields_none_theme_name() {
        let yaml = RealmYamlConfig::default();
        let cfg = yaml
            .to_realm_config("test", &AuthConfig::default(), None)
            .expect("to_realm_config");
        assert!(cfg.web_theme_name.is_none());
    }

    #[test]
    fn to_realm_config_hashes_scim_bearer_token() {
        let yaml = RealmYamlConfig {
            scim: Some(RealmScimYaml {
                bearer_token: Some("scim-secret-token".to_string()),
            }),
            ..RealmYamlConfig::default()
        };
        let cfg = yaml
            .to_realm_config("test", &AuthConfig::default(), None)
            .expect("to_realm_config");
        assert_eq!(
            cfg.scim_bearer_token_hash.as_deref(),
            Some("31c5b57bb0a5e7b9a064b0d08eaa2a74d532e36a261d02510120e45466187272")
        );
    }

    #[test]
    fn storage_section_defaults() {
        let cfg = StorageSection::default();
        assert_eq!(cfg.data_dir, "./data");
        assert_eq!(cfg.wal_max_size_bytes, 256 * 1024 * 1024);
        assert_eq!(cfg.memtable_flush_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.hot_tier_capacity, None);
        assert_eq!(cfg.hot_tier_max_memory, None);
        assert_eq!(cfg.fsync, None, "absent means 'resolve from the run mode'");
        assert!(cfg.fsync_enabled(false), "production resolves to fsync on");
        assert!(!cfg.fsync_enabled(true), "dev resolves to fsync off");
    }

    #[test]
    fn observability_config_defaults() {
        let cfg = ObservabilityConfig::default();
        assert_eq!(cfg.log_level, "info");
        assert_eq!(cfg.log_format, "text");
    }

    #[test]
    fn operational_config_defaults() {
        let cfg = OperationalConfig::default();
        assert_eq!(cfg.request_timeout_secs, 30);
        assert_eq!(cfg.shutdown_timeout_secs, 10);
        assert_eq!(cfg.max_connections, 1024);
        assert_eq!(cfg.queue_depth, 4096);
        assert_eq!(cfg.user_create.max_in_flight, 64);
        assert_eq!(cfg.user_create.max_queue_wait_ms, 250);
        assert_eq!(cfg.user_create.retry_after_secs, 1);
    }

    #[test]
    fn email_config_defaults() {
        let cfg = EmailConfig::default();
        assert_eq!(cfg.transport, EmailTransport::Log);
        assert!(cfg.from.is_none());
    }

    #[test]
    fn onboarding_config_defaults() {
        let cfg = OnboardingConfig::default();
        assert!(cfg.enabled);
        assert!(cfg.base_url.is_none());
    }

    #[test]
    fn parse_duration_seconds() {
        assert_eq!(parse_duration_to_micros("30s").expect("ok"), 30_000_000);
    }

    #[test]
    fn parse_duration_minutes() {
        assert_eq!(parse_duration_to_micros("5m").expect("ok"), 300_000_000);
    }

    #[test]
    fn parse_duration_hours() {
        assert_eq!(parse_duration_to_micros("24h").expect("ok"), 86_400_000_000);
    }

    #[test]
    fn parse_duration_days() {
        assert_eq!(parse_duration_to_micros("1d").expect("ok"), 86_400_000_000);
    }

    #[test]
    fn parse_duration_invalid_suffix() {
        assert!(parse_duration_to_micros("10x").is_err());
    }

    #[test]
    fn parse_duration_empty() {
        assert!(parse_duration_to_micros("").is_err());
    }

    #[test]
    fn auth_config_yaml_parsing() {
        let yaml = "session_ttl: '24h'\npassword_memory_cost: 65536\n";
        let cfg: AuthConfig = serde_norway::from_str(yaml).expect("parse");
        assert_eq!(cfg.session_ttl.as_deref(), Some("24h"));
        assert_eq!(cfg.password_memory_cost, Some(65536));
    }

    #[test]
    fn realm_yaml_config_merge() {
        let global = AuthConfig {
            session_ttl: Some("24h".to_string()),
            password_memory_cost: Some(65536),
            password_time_cost: Some(3),
            mfa_required: None,
            mfa_methods: None,
            passkey_requires_mfa: None,
            session_max_concurrent: None,
            session_over_limit_policy: None,
            session_idle_timeout_secs: None,
            session_absolute_timeout_secs: None,
            webauthn_required: None,
            webauthn_resident_key: None,
            webauthn_user_verification: None,
        };
        let realm_cfg = RealmYamlConfig {
            session_ttl: Some("12h".to_string()),
            ..RealmYamlConfig::default()
        };
        let merged = realm_cfg
            .to_realm_config("test", &global, None)
            .expect("default realm config must be valid");
        assert_eq!(merged.session_ttl_micros, Some(43_200_000_000));
        assert_eq!(merged.password_memory_cost, Some(65536));
        assert_eq!(merged.password_time_cost, Some(3));
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[allow(dead_code)]
pub struct ValidationIssue {
    pub field: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, clippy::struct_field_names)]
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
