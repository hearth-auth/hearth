use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::config::ConfigError;
use crate::core::hide_backup_tokens;
use crate::webhook::OutboundPolicy;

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
    #[serde(default)]
    pub system_realm_audit_retention_days: Option<u32>,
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
    #[serde(default)]
    pub device_cookies: DeviceCookiesYaml,
    #[serde(default)]
    pub login_providers: LoginProvidersYaml,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginProvidersYaml {
    #[serde(default)]
    pub allowed_networks: Vec<String>,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

fn read_ca_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::metadata(path)?;
    if !file.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if file.len() > MAX_CA_FILE_BYTES {
        return Err(std::io::Error::other("the file is larger than 1 MiB"));
    }
    std::fs::read(path)
}

impl LoginProvidersYaml {
    pub fn policy(&self) -> Result<OutboundPolicy, ConfigError> {
        let refused = |key: &str, reason: String| ConfigError::ValidationError {
            field: format!("security.login_providers.{key}"),
            reason,
        };
        OutboundPolicy::new(&self.allowed_networks, None)
            .map_err(|e| refused("allowed_networks", e))?;
        let ca =
            match &self.ca_file {
                None => None,
                Some(path) => Some(read_ca_file(path).map_err(|e| {
                    refused("ca_file", format!("cannot read {}: {e}", path.display()))
                })?),
            };
        OutboundPolicy::new(&self.allowed_networks, ca.as_deref())
            .map_err(|e| refused("ca_file", e))
    }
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
            .field(
                "system_realm_audit_retention_days",
                &self.system_realm_audit_retention_days,
            )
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
    #[serde(default = "KdfAdmissionYaml::default_trusted_max_queue_wait_ms")]
    pub trusted_max_queue_wait_ms: u64,
    #[serde(default)]
    pub admin_max_queue_wait_ms: Option<u64>,
    #[serde(default = "KdfAdmissionYaml::default_retry_after_seconds")]
    pub retry_after_seconds: u64,
    #[serde(default = "KdfAdmissionYaml::default_pressure_window_secs")]
    pub pressure_window_secs: u64,
    #[serde(default = "KdfAdmissionYaml::default_nice")]
    pub nice: u8,
}

impl Default for KdfAdmissionYaml {
    fn default() -> Self {
        Self {
            max_in_flight: None,
            admin_max_in_flight: None,
            max_queue_wait_ms: Self::default_max_queue_wait_ms(),
            trusted_max_queue_wait_ms: Self::default_trusted_max_queue_wait_ms(),
            admin_max_queue_wait_ms: None,
            retry_after_seconds: Self::default_retry_after_seconds(),
            pressure_window_secs: Self::default_pressure_window_secs(),
            nice: Self::default_nice(),
        }
    }
}

impl KdfAdmissionYaml {
    const fn default_max_queue_wait_ms() -> u64 {
        250
    }

    const fn default_trusted_max_queue_wait_ms() -> u64 {
        crate::identity::DEFAULT_TRUSTED_MAX_QUEUE_WAIT_MS
    }

    const fn default_retry_after_seconds() -> u64 {
        1
    }

    const fn default_pressure_window_secs() -> u64 {
        crate::identity::DEFAULT_PRESSURE_WINDOW_SECS
    }

    const fn default_nice() -> u8 {
        crate::identity::DEFAULT_KDF_NICE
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
            system_realm_audit_retention_days: None,
            max_act_chain_depth: Self::default_max_act_chain_depth(),
            jwks_rps_limit: Self::default_jwks_rps_limit(),
            key_encryption_key: None,
            password: PasswordSecurityYaml::default(),
            distributed_attack_detector: DistributedAttackDetectorYaml::default(),
            outbound_volume_shield: OutboundVolumeShieldYaml::default(),
            cross_realm_aggregation_cap: CrossRealmAggCapYaml::default(),
            adaptive_backoff: AdaptiveBackoffYaml::default(),
            device_cookies: DeviceCookiesYaml::default(),
            login_providers: LoginProvidersYaml::default(),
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
#[serde(deny_unknown_fields, default)]
pub struct DeviceCookiesYaml {
    pub enabled: bool,
    pub ttl_days: u32,
    pub max_failures: usize,
    pub deny_list_capacity: usize,
}

impl Default for DeviceCookiesYaml {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_days: 90,
            max_failures: 5,
            deny_list_capacity: 100_000,
        }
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
    #[serde(default = "CaptchaYaml::default_kdf_pressure")]
    pub kdf_pressure: bool,
}

impl CaptchaYaml {
    const fn default_window_secs() -> u64 {
        60
    }
    const fn default_challenge_ttl_secs() -> u64 {
        1_800
    }
    const fn default_kdf_pressure() -> bool {
        true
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

impl TurnstileYaml {
    #[must_use]
    pub fn secret(&self) -> Option<String> {
        let from_env = std::env::var("HEARTH_TURNSTILE_SECRET_KEY").ok();
        [from_env, self.secret_key.clone()]
            .into_iter()
            .flatten()
            .find(|secret| !secret.is_empty())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSecurityYaml {
    #[serde(default)]
    pub verify_key: Option<String>,
    #[serde(default)]
    pub export_rate_limit: Option<u32>,
    #[serde(default)]
    pub tokens: BTreeMap<String, String>,
}

impl BackupSecurityYaml {
    pub fn token_hash(name: &str, sha256: &str) -> Result<[u8; 32], &'static str> {
        let word = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
        if name.is_empty() || name.len() > 64 || !name.bytes().all(word) {
            return Err("the name takes 1 to 64 letters, digits, '.', '_' and '-'");
        }
        if hide_backup_tokens(name, "") != name {
            return Err("the name must not be the token itself; choose a name for it");
        }
        hex::decode(sha256)
            .ok()
            .and_then(|hash| hash.try_into().ok())
            .ok_or(
                "must be the 64 hex characters that `hearth backup token` printed: the SHA-256 \
                 of the token, never the token itself",
            )
    }

    #[must_use]
    pub fn token_hashes(&self) -> BTreeMap<String, [u8; 32]> {
        self.tokens
            .iter()
            .filter_map(|(name, sha256)| Some((name.clone(), Self::token_hash(name, sha256).ok()?)))
            .collect()
    }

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
    #[serde(default)]
    pub registration_per_hour: Option<u32>,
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
