use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use super::editor::hidden_secret_issue;
use super::env;
use super::error::ConfigError;
use super::removed::{removed_key_issue, REMOVED_KEYS};
use super::types::{
    parse_duration_to_micros, AgentAuthConfig, AuthConfig, BrandingConfig, CompactionSection,
    Config, DemoConfig, MetricsConfig, OidcYamlConfig, OnboardingConfig, OperationalConfig,
    RealmYamlConfig, RegistrationModeYaml, SecurityYaml, ServerConfig, StorageSection,
    TokenYamlConfig, ValidationIssue,
};
use crate::cluster::ClusterConfig;
use crate::identity::credentials::{CredentialConfig, PepperConfig, PepperKey};
use crate::identity::email::transport::{EmailConfig, EmailTransport};
use crate::identity::mfa_can_be_met;
use crate::telemetry::ObservabilityConfig;

mod config_checks;
mod email;
mod realm_auth;

use email::validate_email_all;
use realm_auth::validate_realm_auth_configs_all;

#[derive(serde::Deserialize)]
struct DevModeYaml {
    #[serde(default)]
    dev_mode: bool,
}

pub fn yaml_declares_dev_mode(yaml: &str) -> bool {
    serde_norway::from_str::<DevModeYaml>(yaml).is_ok_and(|dm| dm.dev_mode)
}

pub(super) const VALID_UI_THEMES: &[&str] =
    &["ember", "ocean", "midnight", "forest", "cloud", "slate"];

const KEK_REQUIRED_IN_PROD: &str =
    "production mode requires a key-encryption key; without one, realm signing keys are \
     stored in plaintext. Set the HEARTH_KEK environment variable (recommended) or \
     security.key_encryption_key to a random 64-hex-char value (openssl rand -hex 32). \
     Dev mode (--dev) does not require this.";

const EMAIL_LOG_TRANSPORT_IN_PROD: &str =
    "email.transport = log (the default) delivers no email: every message is dropped, \
     including the system realm's admin password-reset mail and the mail of every realm \
     created at runtime. Configure a real transport (smtp, sendgrid, postmark, mailgun or \
     mailtrap), or set email.allow_log_transport_in_production: true for an evaluation \
     deployment that knowingly runs without email. Dev mode (--dev) does not require this.";

const TLS_REQUIRED_IN_PROD: &str =
    "production mode requires HTTPS — without it, session cookies are issued without the \
     Secure attribute and can be intercepted over plain HTTP. Set server.tls_cert_path + \
     server.tls_key_path for direct TLS, or server.trust_forwarded_proto: true when behind \
     a TLS-terminating reverse proxy. Dev mode (--dev) does not require this.";

const DEMO_FORBIDDEN_IN_PROD: &str =
    "demo.enabled = true mass-seeds accounts that all share a well-known default password \
     and is only permitted in dev mode (--dev). Remove the demo block from a production \
     config.";

const VALID_MFA_METHODS: &[&str] = &["totp", "webauthn", "email_otp"];

pub fn check_mfa_methods(methods: &[String]) -> Result<(), String> {
    if let Some(unknown) = methods
        .iter()
        .find(|m| !VALID_MFA_METHODS.contains(&m.as_str()))
    {
        return Err(format!(
            "unknown MFA method '{unknown}'; valid methods are: {}",
            VALID_MFA_METHODS.join(", ")
        ));
    }
    Ok(())
}

const VALID_AUTH_METHODS: &[&str] = &["password", "magic_link", "passkey", "federation"];

const VALID_GRANT_TYPES: &[&str] = &[
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

fn invalid(field: &str, reason: impl Into<String>) -> ConfigError {
    ConfigError::ValidationError {
        field: field.to_string(),
        reason: reason.into(),
    }
}

fn config_error_to_issue(err: &ConfigError) -> ValidationIssue {
    match err {
        ConfigError::ValidationError { field, reason } => ValidationIssue {
            field: field.clone(),
            reason: reason.clone(),
        },
        other => ValidationIssue {
            field: "config".to_string(),
            reason: other.to_string(),
        },
    }
}

fn security_key_issues(substituted_yaml: &str) -> Vec<ValidationIssue> {
    let mut issues = super::security_keys::liveness_issues(substituted_yaml);
    issues.extend(super::security_keys::empty_secret_issues(substituted_yaml));
    issues
}

impl Config {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, ConfigError> {
        let (substituted, warnings) = env::substitute_env_vars(yaml);
        if let Some(err) = removed_key_issue(&substituted, REMOVED_KEYS)
            .or_else(|| hidden_secret_issue(&substituted))
        {
            return Err(err);
        }
        if yaml_declares_dev_mode(&substituted) {
            return Err(ConfigError::ValidationError {
                field: "dev_mode".to_string(),
                reason: "cannot be set in a config file; use `hearth serve --dev` instead"
                    .to_string(),
            });
        }
        let mut config: Self = serde_norway::from_str(&substituted)
            .map_err(|e| ConfigError::ParseError(e.to_string()))?;
        config.config_warnings = warnings;
        config.key_liveness_issues = security_key_issues(&substituted);
        config.validate()?;
        Ok(config)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        if let Some(dir) = path.parent() {
            env::load_dotenv(&dir.join(".env"))?;
        }
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&content)
    }

    pub fn dev() -> Self {
        Self {
            server: ServerConfig {
                bind_address: "127.0.0.1".to_string(),
                port: 8420,
                tls_cert_path: None,
                tls_key_path: None,
                tls_client_ca_path: None,
                tls_require_client_cert: false,
                trusted_proxies: Vec::new(),
                default_realm: None,
                assets_dir: None,
                trust_forwarded_proto: false,
            },
            storage: StorageSection {
                data_dir: String::new(),
                wal_max_size_bytes: 64 * 1024 * 1024,
                memtable_flush_bytes: 16 * 1024 * 1024,
                hot_tier_capacity: Some(1_000),
                hot_tier_max_memory: None,
                hot_tier_per_realm_metrics: true,
                fsync: Some(false),
                block_cache_bytes: 4 * 1024 * 1024,
                max_writes_in_flight: crate::cluster::DEFAULT_MAX_WRITES_IN_FLIGHT,
                compaction: CompactionSection::default(),
            },
            observability: ObservabilityConfig {
                log_level: "debug".to_string(),
                log_format: "text".to_string(),
                otlp: None,
                dev_mode: true,
            },
            operational: OperationalConfig::default(),
            email: EmailConfig::default(),
            onboarding: OnboardingConfig::default(),
            branding: BrandingConfig::default(),
            oidc: OidcYamlConfig::default(),
            token: TokenYamlConfig::default(),
            auth: AuthConfig::default(),
            metrics: MetricsConfig::default(),
            realms: None,
            cluster: None,
            security: SecurityYaml::default(),
            agent_auth: AgentAuthConfig::default(),
            demo: DemoConfig::default(),
            dev_mode: true,
            config_warnings: Vec::new(),
            key_liveness_issues: Vec::new(),
        }
    }

    pub fn from_file_unchecked(path: &Path) -> Result<Self, ConfigError> {
        if let Some(dir) = path.parent() {
            env::load_dotenv(&dir.join(".env"))?;
        }
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml_str_unchecked(&content)
    }

    pub fn from_file_as_dev(path: &Path) -> Result<Self, ConfigError> {
        let mut config = Self::from_file_unchecked(path)?;
        config.dev_mode = true;
        config.validate()?;
        Ok(config)
    }

    pub fn from_yaml_str_unchecked(yaml: &str) -> Result<Self, ConfigError> {
        Self::parse_with(env::substitute_env_vars(yaml))
    }

    pub(super) fn parse_with(
        (substituted, warnings): (String, Vec<env::EnvVarWarning>),
    ) -> Result<Self, ConfigError> {
        if let Some(err) = removed_key_issue(&substituted, REMOVED_KEYS)
            .or_else(|| hidden_secret_issue(&substituted))
        {
            return Err(err);
        }
        let mut config: Self = serde_norway::from_str(&substituted)
            .map_err(|e| ConfigError::ParseError(e.to_string()))?;
        config.config_warnings = warnings;
        config.key_liveness_issues = security_key_issues(&substituted);
        if let Ok(dm) = serde_norway::from_str::<DevModeYaml>(&substituted) {
            config.dev_mode = dm.dev_mode;
        }
        Ok(config)
    }

    pub fn validate_all(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();

        self.validate_server_and_storage(&mut issues);
        self.validate_observability_and_limits(&mut issues);

        validate_oidc_all(&self.oidc, self.dev_mode, &mut issues);
        validate_token_all(&self.token, &mut issues);
        validate_email_all(&self.email, &mut issues);
        validate_branding_all(&self.branding, &mut issues);
        if let Some(realms) = self.realms.as_ref() {
            if realms.contains_key("system") {
                issues.push(ValidationIssue {
                    field: "realms.system".to_string(),
                    reason: "\"system\" is a reserved realm name; managed by Hearth".to_string(),
                });
            }
        }
        validate_migration_sources(self.realms.as_ref(), &mut issues);
        validate_realm_web_configs_all(self.realms.as_ref(), &mut issues);
        if let Some(methods) = &self.auth.mfa_methods {
            if let Err(reason) = check_mfa_methods(methods) {
                issues.push(ValidationIssue {
                    field: "auth.mfa_methods".to_string(),
                    reason,
                });
            }
        }
        super::durations::validate_durations(self, &mut issues);
        validate_realm_auth_configs_all(self.realms.as_ref(), &mut issues);
        validate_mfa_is_satisfiable(&self.auth, self.realms.as_ref(), &mut issues);
        validate_realm_applications_all(self.realms.as_ref(), &mut issues);
        validate_realm_federation_keys_all(self.realms.as_ref(), &mut issues);
        validate_realm_protected_resources_all(self.realms.as_ref(), self.dev_mode, &mut issues);
        validate_realm_introspection_clients_all(self.realms.as_ref(), &mut issues);
        validate_realms_convert_all(self, &mut issues);

        if !self.dev_mode
            && self.email.transport == EmailTransport::Log
            && !self.email.allow_log_transport_in_production
        {
            validate_email_transport_log_prod_all(self.realms.as_ref(), &mut issues);
        }

        self.validate_onboarding_and_security(&mut issues);

        if !self.dev_mode {
            let mut env_issues = Vec::new();
            for warning in &self.config_warnings {
                env_issues.push(ValidationIssue {
                    field: format!("${{{}}}", warning.var_name),
                    reason: format!(
                        "environment variable {} is {} — the reference was substituted with \
                         the empty string. An empty value is accepted as a credential by the \
                         /metrics guard and by client_secret_basic, so this fails closed. Set \
                         the variable, or write ${{{}:-}} to declare the empty value \
                         intentional.",
                        warning.var_name,
                        warning.kind_label(),
                        warning.var_name,
                    ),
                });
            }
            issues.splice(0..0, env_issues);
        }

        issues.extend(self.key_liveness_issues.iter().cloned());

        if !self.dev_mode
            && self.email.transport == EmailTransport::Log
            && !self.email.allow_log_transport_in_production
        {
            issues.push(ValidationIssue {
                field: "email.transport".to_string(),
                reason: EMAIL_LOG_TRANSPORT_IN_PROD.to_string(),
            });
        }

        issues
    }

    #[must_use]
    pub const fn fsync_effective(&self) -> bool {
        self.storage.fsync_enabled(self.dev_mode)
    }

    #[must_use]
    pub fn base_credential_config(&self, pepper: Option<PepperConfig>) -> CredentialConfig {
        let mut cfg = if self.dev_mode {
            CredentialConfig::fast_for_testing()
        } else {
            CredentialConfig::default()
        };
        if let Some(memory_cost) = self.auth.password_memory_cost {
            cfg.memory_cost_kib = memory_cost;
        }
        if let Some(time_cost) = self.auth.password_time_cost {
            cfg.time_cost = time_cost;
        }
        cfg.pepper = pepper;
        cfg
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        match self.validate_all().into_iter().next() {
            Some(issue) => Err(ConfigError::ValidationError {
                field: issue.field,
                reason: issue.reason,
            }),
            None => Ok(()),
        }
    }
}

impl SecurityYaml {
    pub fn validate_kdf_admission(&self) -> Result<(), ConfigError> {
        if self.password.kdf.max_in_flight == Some(0) {
            return Err(invalid(
                "security.password.kdf.max_in_flight",
                "must be >= 1 (a bound of 0 would shed every password verification); \
                 omit the key to default to the host core count",
            ));
        }
        if self.password.kdf.admin_max_in_flight == Some(0) {
            return Err(invalid(
                "security.password.kdf.admin_max_in_flight",
                "must be >= 1 (a bound of 0 would shed every admin login); \
                 omit the key to default to the small reserved admin pool",
            ));
        }
        if self.password.kdf.max_queue_wait_ms == 0 {
            return Err(invalid(
                "security.password.kdf.max_queue_wait_ms",
                "must be >= 1 (a 0 ms wait would shed every contended login with 503); \
                 omit the key to default to 250 ms",
            ));
        }
        if self.password.kdf.admin_max_queue_wait_ms == Some(0) {
            return Err(invalid(
                "security.password.kdf.admin_max_queue_wait_ms",
                "must be >= 1 (a 0 ms wait would shed every queued admin login); \
                 omit the key to default to the longer admin queue-wait",
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve_kdf_gate(&self) -> crate::identity::KdfGateConfig {
        let yaml = &self.password.kdf;
        let default = crate::identity::KdfGateConfig::default();
        crate::identity::KdfGateConfig {
            max_in_flight: yaml.max_in_flight.unwrap_or(default.max_in_flight),
            max_queue_wait: std::time::Duration::from_millis(yaml.max_queue_wait_ms),
            retry_after: std::time::Duration::from_secs(yaml.retry_after_seconds),
        }
    }

    #[must_use]
    pub fn resolve_admin_kdf_gate(&self) -> crate::identity::KdfGateConfig {
        let yaml = &self.password.kdf;
        crate::identity::KdfGateConfig {
            max_in_flight: yaml
                .admin_max_in_flight
                .unwrap_or(crate::identity::DEFAULT_ADMIN_MAX_IN_FLIGHT),
            max_queue_wait: std::time::Duration::from_millis(
                yaml.admin_max_queue_wait_ms
                    .unwrap_or(crate::identity::DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS),
            ),
            retry_after: std::time::Duration::from_secs(yaml.retry_after_seconds),
        }
    }

    pub fn resolve_pepper(&self) -> Result<Option<PepperConfig>, ConfigError> {
        let Some(pepper) = self.password.pepper.as_ref() else {
            return Ok(None);
        };

        let active_key = decode_pepper_key("security.password.pepper.key_hex", &pepper.key_hex)?;

        let (previous_version, previous_key) =
            match (pepper.previous_version, pepper.previous_key_hex.as_ref()) {
                (None, None) => (None, None),
                (Some(v), Some(hex)) => {
                    if v == pepper.version {
                        return Err(invalid(
                            "security.password.pepper.previous_version",
                            "must differ from the active version — credentials hashed under \
                             the previous key would only be verified against the active key \
                             and fail to log in",
                        ));
                    }
                    let key = decode_pepper_key("security.password.pepper.previous_key_hex", hex)?;
                    (Some(v), Some(key))
                }
                (Some(_), None) => {
                    return Err(invalid(
                        "security.password.pepper.previous_key_hex",
                        "previous_key_hex is required when previous_version is set",
                    ));
                }
                (None, Some(_)) => {
                    return Err(invalid(
                        "security.password.pepper.previous_version",
                        "previous_version is required when previous_key_hex is set",
                    ));
                }
            };

        Ok(Some(PepperConfig {
            active_version: pepper.version,
            active_key,
            previous_version,
            previous_key,
        }))
    }
}

fn decode_pepper_key(field: &str, hex: &str) -> Result<PepperKey, ConfigError> {
    let bytes =
        hex::decode(hex).map_err(|e| invalid(field, format!("must be lowercase hex: {e}")))?;
    if bytes.len() < 32 {
        return Err(invalid(
            field,
            format!(
                "must be at least 32 bytes (64 hex chars); got {} bytes",
                bytes.len()
            ),
        ));
    }
    if bytes.iter().all(|b| *b == 0) {
        return Err(invalid(
            field,
            "must not be the all-zero key — generate a random 32-byte (64 hex char) value",
        ));
    }
    PepperKey::new(bytes).map_err(|e| invalid(field, e.to_string()))
}

fn is_loopback_str(addr: &str) -> bool {
    addr.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_public_listener(bind_address: &str) -> bool {
    !is_loopback_str(bind_address)
}

fn validate_webauthn_preference(
    field: &str,
    value: Option<&str>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(value) = value else { return };
    if !crate::config::types::VALID_WEBAUTHN_PREFERENCES.contains(&value) {
        issues.push(ValidationIssue {
            field: field.to_string(),
            reason: format!(
                "unknown WebAuthn preference '{}'; valid values are: {}. An unrecognised value \
                 is silently ignored by the browser, which falls back to 'preferred'.",
                value,
                crate::config::types::VALID_WEBAUTHN_PREFERENCES.join(", ")
            ),
        });
    }
}

fn validate_auth_password_costs(auth: &AuthConfig, issues: &mut Vec<ValidationIssue>) {
    if let Some(memory_cost) = auth.password_memory_cost {
        if memory_cost < argon2::Params::MIN_M_COST {
            issues.push(ValidationIssue {
                field: "auth.password_memory_cost".to_string(),
                reason: format!(
                    "must be at least {} KiB — Argon2id rejects anything outside that range, \
                     and the failure would surface as a 500 on every login rather than at \
                     start-up",
                    argon2::Params::MIN_M_COST,
                ),
            });
        }
    }
    if let Some(time_cost) = auth.password_time_cost {
        if time_cost < argon2::Params::MIN_T_COST {
            issues.push(ValidationIssue {
                field: "auth.password_time_cost".to_string(),
                reason: format!(
                    "must be at least {} — Argon2id rejects a zero iteration count, and the \
                     failure would surface as a 500 on every login rather than at start-up",
                    argon2::Params::MIN_T_COST,
                ),
            });
        }
    }
}

fn validate_argon2_ceilings(
    auth: &AuthConfig,
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let mut check = |field: String, memory: Option<u32>, time: Option<u32>| {
        if let Some(m) = memory.filter(|m| *m > crate::identity::ARGON2_MAX_MEMORY_KIB) {
            issues.push(ValidationIssue {
                field: format!("{field}.password_memory_cost"),
                reason: format!(
                    "{m} KiB is above the Argon2 memory ceiling of {} KiB (1 GiB) that every \
                     stored-hash verifier enforces: credentials hashed with it could never be \
                     verified",
                    crate::identity::ARGON2_MAX_MEMORY_KIB
                ),
            });
        }
        if let Some(t) = time.filter(|t| *t > crate::identity::ARGON2_MAX_TIME_COST) {
            issues.push(ValidationIssue {
                field: format!("{field}.password_time_cost"),
                reason: format!(
                    "{t} is above the Argon2 time-cost ceiling of {} passes that every \
                     stored-hash verifier enforces: credentials hashed with it could never be \
                     verified",
                    crate::identity::ARGON2_MAX_TIME_COST
                ),
            });
        }
    };
    check(
        "auth".to_string(),
        auth.password_memory_cost,
        auth.password_time_cost,
    );
    for (name, realm) in realms.into_iter().flatten() {
        check(
            format!("realms.{name}"),
            realm.password_memory_cost,
            realm.password_time_cost,
        );
    }
}

#[must_use]
pub fn deferred_server_warnings(server: &ServerConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    if server.trusted_proxies.is_empty() {
        warnings.push(format!(
            "server.trusted_proxies is empty (listener {}): Hearth uses the address of the direct \
             connection for rate limits and audit records. Behind a reverse proxy that is one \
             address for everybody, so a stranger's requests can make Hearth answer every app of \
             a realm with 429. If a proxy stands in front of Hearth, set server.trusted_proxies \
             to its IP(s) so that the client address is read from X-Forwarded-For.",
            server.bind_address
        ));
    }
    warnings
}

#[must_use]
pub fn cluster_join_existing_warning(cluster: &ClusterConfig) -> Option<String> {
    (cluster.join_existing && !cluster.peers.is_empty()).then(|| {
        "cluster.join_existing is true and cluster.peers is set: a joining node takes its \
         membership from the leader and does not use cluster.peers to form a cluster. Once \
         this node has joined, cluster.join_existing has no effect; remove it, and keep \
         cluster.peers naming the cluster's voters"
            .to_string()
    })
}

fn validate_argon2_costs_all(
    auth: &crate::config::AuthConfig,
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    dev_mode: bool,
    issues: &mut Vec<ValidationIssue>,
) {
    if dev_mode {
        return;
    }
    let base = crate::identity::CredentialConfig::default();
    let global_m = auth.password_memory_cost.unwrap_or(base.memory_cost_kib);
    let global_t = auth.password_time_cost.unwrap_or(base.time_cost);

    if auth.password_memory_cost.is_some() || auth.password_time_cost.is_some() {
        if let Err(reason) = crate::identity::validate_argon2_cost(global_m, global_t) {
            issues.push(ValidationIssue {
                field: "auth.password_memory_cost".to_string(),
                reason,
            });
        }
    }

    let Some(realms) = realms else { return };
    for (name, realm) in realms {
        if realm.password_memory_cost.is_none() && realm.password_time_cost.is_none() {
            continue;
        }
        let m = realm.password_memory_cost.unwrap_or(global_m);
        let t = realm.password_time_cost.unwrap_or(global_t);
        if let Err(reason) = crate::identity::validate_argon2_cost(m, t) {
            issues.push(ValidationIssue {
                field: format!("realms.{name}.password_memory_cost"),
                reason,
            });
        }
    }
}

fn validate_cidr_policies(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    let mut names: Vec<&String> = realms.keys().collect();
    names.sort();
    for name in names {
        let Some(policy) = realms[name]
            .security
            .as_ref()
            .and_then(|s| s.cidr_policy.as_ref())
        else {
            continue;
        };
        for (list, entries) in [("allow", &policy.allow), ("deny", &policy.deny)] {
            for (i, entry) in entries.iter().enumerate() {
                if let Err(reason) = entry.parse::<crate::core::IpRange>() {
                    issues.push(ValidationIssue {
                        field: format!("realms.{name}.security.cidr_policy.{list}[{i}]"),
                        reason: format!("'{entry}' {reason}."),
                    });
                }
            }
        }
    }
}

fn validate_cluster_all(
    cluster: Option<&ClusterConfig>,
    request_timeout_secs: u64,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(cluster) = cluster else {
        return;
    };
    if !cluster.experimental_opt_in {
        issues.push(ValidationIssue {
            field: "cluster.experimental_opt_in".to_string(),
            reason: "cluster mode is experimental and not supported in production: a node \
                     cut off from the leader can serve revoked sessions, lockout counts are \
                     per node, and the audit chain can fork (docs/dev/CONSISTENCY.md G1-G9). \
                     The supported deployment is one node: remove the `cluster:` section. To \
                     run a cluster anyway, read docs/guides/clustering.md and set \
                     `cluster.experimental_opt_in: true`"
                .to_string(),
        });
    }
    let min_request_timeout_secs = cluster.min_request_timeout_secs();
    if request_timeout_secs < min_request_timeout_secs {
        issues.push(ValidationIssue {
            field: "operational.request_timeout_secs".to_string(),
            reason: format!(
                "must be at least {min_request_timeout_secs} with this `cluster:` section: a \
                 request must outlast the write it makes, so its limit has to be more than \
                 3 s longer than cluster.write_timeout_ms"
            ),
        });
    }
    if let Some(threshold) = cluster.read_lag_threshold_ms {
        if threshold < ClusterConfig::MIN_READ_LAG_THRESHOLD_MS {
            issues.push(ValidationIssue {
                field: "cluster.read_lag_threshold_ms".to_string(),
                reason: format!(
                    "{threshold} ms is below the minimum of {} ms (three {} ms Raft ticks \
                     plus {} ms): a healthy follower would fall out of contact and refuse \
                     reads whenever one heartbeat answer is lost",
                    ClusterConfig::MIN_READ_LAG_THRESHOLD_MS,
                    ClusterConfig::RAFT_TICK_INTERVAL_MS,
                    ClusterConfig::READ_LAG_MARGIN_MS
                ),
            });
        }
    }
    validate_cluster_addresses(cluster, issues);
}

fn validate_cluster_addresses(cluster: &ClusterConfig, issues: &mut Vec<ValidationIssue>) {
    let forms_the_cluster =
        !cluster.join_existing && cluster.peers.iter().all(|p| cluster.node_id <= p.id);
    if forms_the_cluster && crate::cluster::is_wildcard_address(&cluster.peer_address) {
        issues.push(ValidationIssue {
            field: "cluster.peer_address".to_string(),
            reason: format!(
                "'{}' is a wildcard. This node has the lowest node ID, so it forms the cluster \
                 and stores this address as the one that the other nodes dial, and it cannot be \
                 changed later. Set the IP address on which the other nodes reach this node",
                cluster.peer_address
            ),
        });
    }
    for (i, peer) in cluster.peers.iter().enumerate() {
        if crate::cluster::is_wildcard_address(&peer.address) {
            issues.push(ValidationIssue {
                field: format!("cluster.peers[{i}].address"),
                reason: format!(
                    "'{}' is a wildcard, which no node can dial. Set the address on which this \
                     node reaches node {}",
                    peer.address, peer.id
                ),
            });
        }
    }
    if cluster
        .peer_address
        .parse::<std::net::SocketAddr>()
        .is_err()
    {
        issues.push(ValidationIssue {
            field: "cluster.peer_address".to_string(),
            reason: format!(
                "'{}' is not an IP address and port (for example \"10.0.0.1:8421\" or \
                 \"[fd00::1]:8421\"); this node's peer server binds it, so a host name \
                 is not accepted",
                cluster.peer_address
            ),
        });
    }
}

fn validate_trusted_proxies(server: &ServerConfig, issues: &mut Vec<ValidationIssue>) {
    if server.trust_forwarded_proto && server.trusted_proxies.is_empty() {
        issues.push(ValidationIssue {
            field: "server.trust_forwarded_proto".to_string(),
            reason: "server.trust_forwarded_proto = true requires a non-empty \
                     server.trusted_proxies. X-Forwarded-Proto is honoured only from a \
                     peer in that list, so with no list the flag has no effect: session \
                     cookies would never carry the Secure attribute and HSTS would never be \
                     sent. List the reverse-proxy IP(s) in server.trusted_proxies, or \
                     configure direct TLS with server.tls_cert_path + server.tls_key_path \
                     instead."
                .to_string(),
        });
    }

    for (i, entry) in server.trusted_proxies.iter().enumerate() {
        let field = format!("server.trusted_proxies[{i}]");

        let proxy = match entry.parse::<crate::core::TrustedProxy>() {
            Ok(proxy) => proxy,
            Err(reason) => {
                issues.push(ValidationIssue {
                    field,
                    reason: format!("'{entry}' {reason}."),
                });
                continue;
            }
        };

        if proxy.is_loopback() && is_public_listener(&server.bind_address) {
            issues.push(ValidationIssue {
                field,
                reason: format!(
                    "'{entry}' is a loopback address but the server is bound to '{}' \
                     (a public listener). Loopback proxies cannot reach a public listener; \
                     this entry is likely a misconfiguration. \
                     If your proxy truly runs on localhost, bind the server to 127.0.0.1.",
                    server.bind_address
                ),
            });
        }
    }
}

fn realm_requires_email_delivery(realm: &RealmYamlConfig) -> Option<&'static str> {
    let auth = realm.auth.as_ref();

    let has_magic_link = auth
        .and_then(|a| a.allowed_auth_methods.as_ref())
        .is_some_and(|methods| methods.iter().any(|m| m == "magic_link"));
    if has_magic_link {
        return Some("magic_link auth is enabled");
    }

    let has_self_reg = auth
        .and_then(|a| a.registration.as_ref())
        .is_some_and(|r| !matches!(r.mode, RegistrationModeYaml::Disabled));
    if has_self_reg {
        return Some("self-registration is enabled");
    }

    let has_password = auth
        .and_then(|a| a.allowed_auth_methods.as_ref())
        .is_none_or(|methods| methods.iter().any(|m| m == "password"));
    if has_password {
        return Some("password authentication is enabled, so password reset needs email");
    }

    None
}

fn email_transport_log_reason(realm_name: &str, why: &str) -> String {
    format!(
        "realm '{realm_name}' requires email delivery ({why}) but \
         email.transport = log — no emails will be delivered in production. \
         Configure a real transport: smtp, sendgrid, postmark, mailgun, or \
         mailtrap."
    )
}

fn validate_email_transport_log_prod_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (name, realm) in realms {
        if let Some(why) = realm_requires_email_delivery(realm) {
            issues.push(ValidationIssue {
                field: "email.transport".to_string(),
                reason: email_transport_log_reason(name, why),
            });
        }
    }
}

fn validate_realm_protected_resources_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    dev_mode: bool,
    issues: &mut Vec<ValidationIssue>,
) {
    if dev_mode {
        return;
    }
    let Some(realms) = realms else { return };
    for (name, cfg) in realms {
        for (i, resource) in cfg
            .protected_resources
            .as_deref()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let Ok(uri) = crate::core::Uri::try_from(resource.resource_uri.clone()) else {
                continue;
            };
            if !uri.as_str().starts_with("https://") {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.protected_resources[{i}].resource_uri"),
                    reason: format!(
                        "'{}' must use https outside --dev mode (openspec/specs/mcp-authorization/spec.md)",
                        resource.resource_uri
                    ),
                });
            }
        }
    }
}

fn check_realm_name(name: &str, config: &Config) -> Result<(), crate::identity::IdentityError> {
    crate::identity::validate_realm_name(name)?;
    let reserved = &config.security.reserved_slugs;
    if reserved.iter().any(|slug| slug.eq_ignore_ascii_case(name)) {
        return Err(crate::identity::IdentityError::ReservedSlug {
            slug: name.to_string(),
        });
    }
    Ok(())
}

fn validate_realms_convert_all(config: &Config, issues: &mut Vec<ValidationIssue>) {
    for (name, realm) in config.realms.iter().flatten() {
        if name == "system" || realm.archive_drop.unwrap_or(false) {
            continue;
        }
        if let Err(e) = check_realm_name(name, config) {
            issues.push(ValidationIssue {
                field: format!("realms.{name}"),
                reason: e.to_string(),
            });
        }
        for issue in super::reconcile::check_realm(name, realm) {
            let covered = issues.iter().any(|known| {
                known
                    .field
                    .strip_prefix(&issue.field)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
            });
            if !covered {
                issues.push(issue);
            }
        }
        let converted = realm.to_realm_config(name, &config.auth, config.email.branding.as_ref());
        for error in converted.err().into_iter().flatten() {
            issues.push(ValidationIssue {
                field: format!("realms.{name}"),
                reason: error.to_string(),
            });
        }
    }
}

fn validate_realm_introspection_clients_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (name, cfg) in realms {
        let declared = |key: &str| {
            [cfg.applications.as_ref(), cfg.oauth_clients.as_ref()]
                .into_iter()
                .flatten()
                .any(|apps| apps.contains_key(key))
        };
        for (i, resource) in cfg
            .protected_resources
            .as_deref()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let Some(key) = resource.introspection_client.as_deref() else {
                continue;
            };
            if !declared(key) {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.protected_resources[{i}].introspection_client"),
                    reason: format!(
                        "'{key}' is not an application of realm '{name}' \
                         (applications / oauth_clients)"
                    ),
                });
            }
        }
    }
}

fn validate_realm_federation_keys_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (realm, cfg) in realms {
        let Some(federation) = &cfg.federation else {
            continue;
        };
        for (idp, provider) in &federation.providers {
            let base = format!("realms.{realm}.federation.providers.{idp}");
            if matches!(idp.as_str(), "" | "." | "..") {
                issues.push(ValidationIssue {
                    field: base.clone(),
                    reason: "a provider key is part of the callback address, so it cannot be \
                             empty, `.` or `..`"
                        .to_string(),
                });
            }
            let present = |v: &Option<String>| v.clone().filter(|p| !p.trim().is_empty());
            match provider.kind.as_str() {
                "saml" => match present(&provider.idp_certificate_pem) {
                    None => issues.push(ValidationIssue {
                        field: format!("{base}.idp_certificate_pem"),
                        reason: format!(
                            "SAML connector '{idp}' in realm '{realm}' has no \
                             `idp_certificate_pem`: without the IdP's signing \
                             certificate no assertion can be verified"
                        ),
                    }),
                    Some(pem) => {
                        if let Err(e) =
                            crate::identity::federation::saml::validate_idp_certificate_bundle(&pem)
                        {
                            issues.push(ValidationIssue {
                                field: format!("{base}.idp_certificate_pem"),
                                reason: format!(
                                    "SAML connector '{idp}' in realm '{realm}': \
                                     `idp_certificate_pem` is not a usable RSA signing \
                                     certificate (or bundle of them): {e}"
                                ),
                            });
                        }
                    }
                },
                "apple" => {
                    let usable = present(&provider.apple_private_key_pem).is_some_and(|pem| {
                        crate::identity::federation::apple::validate_private_key_pem(&pem).is_ok()
                    });
                    if !usable {
                        issues.push(ValidationIssue {
                            field: format!("{base}.apple_private_key_pem"),
                            reason: format!(
                                "Apple connector '{idp}' in realm '{realm}': \
                                 `apple_private_key_pem` is missing or is not a P-256 \
                                 private key in PKCS#8 PEM form \
                                 (`-----BEGIN PRIVATE KEY-----`)"
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

const ACCESS_TOKEN_TTL_MAX_MICROS: i64 = 3_600 * 1_000_000;
const REFRESH_TOKEN_TTL_MAX_MICROS: i64 = 30 * 86_400 * 1_000_000;
const ACCESS_TOKEN_TTL_WARN_MICROS: i64 = 900 * 1_000_000;
const REFRESH_TOKEN_TTL_WARN_MICROS: i64 = 86_400 * 1_000_000;

fn validate_oidc_all(oidc: &OidcYamlConfig, dev_mode: bool, issues: &mut Vec<ValidationIssue>) {
    if oidc.issuer.is_none() && !dev_mode {
        issues.push(ValidationIssue {
            field: "oidc.issuer".to_string(),
            reason: "required for production; set it to your public HTTPS URL \
                     (e.g. https://auth.example.com)"
                .to_string(),
        });
    }
    if let Some(issuer) = &oidc.issuer {
        if issuer.is_empty() {
            issues.push(ValidationIssue {
                field: "oidc.issuer".to_string(),
                reason: "must not be empty".to_string(),
            });
        } else if !issuer.starts_with("https://") && !issuer.starts_with("http://") {
            issues.push(ValidationIssue {
                field: "oidc.issuer".to_string(),
                reason: "must be a URL starting with https:// or http://".to_string(),
            });
        } else if issuer.contains(".local") {
            issues.push(ValidationIssue {
                field: "oidc.issuer".to_string(),
                reason: "uses a .local hostname which is not publicly reachable; \
                         set it to your public HTTPS URL (e.g. https://auth.example.com)"
                    .to_string(),
            });
        }
    }
    if oidc.enforce_nonces == Some(false) {
        issues.push(ValidationIssue {
            field: "oidc.enforce_nonces".to_string(),
            reason: "this opt-out has been removed (HEA-SEC-29). Nonce replay protection is \
                     now unconditional per OIDC Core §3.1.2.1. Remove the key from your config."
                .to_string(),
        });
    }
    if oidc.require_pkce_for_confidential_clients == Some(false) {
        issues.push(ValidationIssue {
            field: "oidc.require_pkce_for_confidential_clients".to_string(),
            reason: "this opt-out has been removed (HEA-SEC-29). PKCE is now unconditional \
                     for all clients per RFC 9700 §2.1.1. Remove the key from your config."
                .to_string(),
        });
    }
}

fn validate_token_all(token: &TokenYamlConfig, issues: &mut Vec<ValidationIssue>) {
    if let Some(issuer) = &token.issuer {
        if issuer.is_empty() {
            issues.push(ValidationIssue {
                field: "token.issuer".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
    }
    if let Some(ttl) = &token.access_token_ttl {
        match parse_duration_to_micros(ttl) {
            Ok(micros) if micros > ACCESS_TOKEN_TTL_MAX_MICROS => issues.push(ValidationIssue {
                field: "token.access_token_ttl".to_string(),
                reason: "access token TTL must not exceed 1 hour (HEA-SEC-27); \
                         long-lived access tokens significantly widen the stolen-token window"
                    .to_string(),
            }),
            Ok(micros) if micros > ACCESS_TOKEN_TTL_WARN_MICROS => {
                tracing::warn!(
                    field = "token.access_token_ttl",
                    "access token TTL exceeds 15 minutes; consider reducing it (HEA-SEC-27)"
                );
            }
            _ => {}
        }
    }
    if let Some(ttl) = &token.refresh_token_ttl {
        match parse_duration_to_micros(ttl) {
            Ok(micros) if micros > REFRESH_TOKEN_TTL_MAX_MICROS => issues.push(ValidationIssue {
                field: "token.refresh_token_ttl".to_string(),
                reason: "refresh token TTL must not exceed 30 days (HEA-SEC-27)".to_string(),
            }),
            Ok(micros) if micros > REFRESH_TOKEN_TTL_WARN_MICROS => {
                tracing::warn!(
                    field = "token.refresh_token_ttl",
                    "refresh token TTL exceeds 24 hours; consider enabling rotation (HEA-SEC-27)"
                );
            }
            _ => {}
        }
    }
    if let Some(grace) = &token.signing_key_rotation_grace_period {
        match parse_duration_to_micros(grace) {
            Ok(micros) if micros > REFRESH_TOKEN_TTL_MAX_MICROS => issues.push(ValidationIssue {
                field: "token.signing_key_rotation_grace_period".to_string(),
                reason: "signing-key rotation grace period must not exceed 30 days; \
                         the retired key stays trusted for the whole window"
                    .to_string(),
            }),
            _ => {}
        }
    }
}

fn validate_branding_all(branding: &BrandingConfig, issues: &mut Vec<ValidationIssue>) {
    if let Some(theme) = &branding.theme {
        let lower = theme.to_ascii_lowercase();
        if !VALID_UI_THEMES.contains(&lower.as_str()) {
            issues.push(ValidationIssue {
                field: "branding.theme".to_string(),
                reason: format!(
                    "unknown theme '{}'; valid themes are: {}",
                    theme,
                    VALID_UI_THEMES.join(", ")
                ),
            });
        }
    }
    if let Some(path) = &branding.custom_css {
        if let Err(e) = super::custom_css::load_custom_css(path) {
            issues.push(ValidationIssue {
                field: "branding.custom_css".to_string(),
                reason: format!("{path}: {e}"),
            });
        }
    }
}

fn validate_realm_web_configs_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (name, cfg) in realms {
        let Some(web) = &cfg.web else { continue };
        if let Some(theme) = &web.theme {
            let lower = theme.to_ascii_lowercase();
            if !VALID_UI_THEMES.contains(&lower.as_str()) {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.web.theme"),
                    reason: format!(
                        "unknown theme '{}'; valid themes are: {}",
                        theme,
                        VALID_UI_THEMES.join(", ")
                    ),
                });
            }
        }
        if let Some(path) = &web.custom_css {
            if let Err(e) = super::custom_css::load_custom_css(path) {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.web.custom_css"),
                    reason: format!("{path}: {e}"),
                });
            }
        }
        if let Some(path) = &web.logo_file {
            if let Err(e) = super::logo::load_logo_file(path) {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.web.logo_file"),
                    reason: format!("{path}: {e}"),
                });
            }
        }
    }
}

fn validate_migration_sources(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let mut destinations: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, realm) in realms.into_iter().flatten() {
        if let Some(source) = realm.migrate_from.as_ref().or(realm.copy_from.as_ref()) {
            destinations.entry(source).or_default().push(name);
        }
    }
    for (source, mut names) in destinations {
        names.sort_unstable();
        if let [first, second, ..] = names[..] {
            issues.push(ValidationIssue {
                field: format!("realms.{second}"),
                reason: format!(
                    "the realms '{first}' and '{second}' both take their users from the realm \
                     '{source}'; a source realm is migrated once, so the second one would get \
                     no users. Remove `migrate_from` or `copy_from` from one of them"
                ),
            });
        }
    }
}

fn validate_mfa_is_satisfiable(
    global: &AuthConfig,
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (name, cfg) in realms {
        let auth = cfg.auth.as_ref();
        let required = auth
            .and_then(|a| a.mfa_required)
            .or(global.mfa_required)
            .unwrap_or(true);
        let (source, methods) = match auth.and_then(|a| a.mfa_methods.as_ref()) {
            Some(m) => ("", Some(m)),
            None => (
                " (inherited from auth.mfa_methods)",
                global.mfa_methods.as_ref(),
            ),
        };
        let methods = methods.map(Vec::as_slice);
        let passkey_required = auth
            .and_then(|a| a.webauthn_required)
            .or(global.webauthn_required)
            .unwrap_or(false);
        let mut refuse = |field: String, why: &str, needed: &str| {
            issues.push(ValidationIssue {
                field: format!("realms.{name}.{field}"),
                reason: format!("{why}, so mfa_methods{source} must include {needed}"),
            });
        };
        let on_list = || "auth.mfa_methods".to_string();
        if passkey_required && !mfa_can_be_met(methods, true) {
            refuse(on_list(), "webauthn_required is set", "webauthn");
        }
        if mfa_can_be_met(methods, false) {
            continue;
        }
        let strong = "totp or webauthn: email OTP does not satisfy MFA";
        if required {
            refuse(on_list(), "this realm requires MFA", strong);
            continue;
        }
        let roles = auth.and_then(|a| a.mfa_required_roles.as_ref());
        if roles.is_some_and(|roles| !roles.is_empty()) {
            refuse(
                on_list(),
                "mfa_required_roles names roles that need MFA",
                strong,
            );
        }
        for (key, app) in cfg.applications.iter().flatten() {
            if app.mfa_required == Some(true) {
                let field = format!("applications.{key}.mfa_required");
                refuse(field, "this application requires MFA", strong);
            }
        }
    }
}

fn validate_app_id_token_alg(
    prefix: &str,
    app: &super::types::ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(alg) = &app.id_token_signed_response_alg else {
        return;
    };
    let reason = match crate::identity::IdTokenSigningAlg::parse(alg) {
        Err(_) => {
            "must be \"RS256\" or \"EdDSA\" (case-sensitive); \"none\" and symmetric HS* \
             algorithms are never supported"
        }
        Ok(_) => return,
    };
    issues.push(ValidationIssue {
        field: format!("{prefix}.id_token_signed_response_alg"),
        reason: reason.to_string(),
    });
}

fn validate_app_require_pkce(
    prefix: &str,
    app: &super::types::ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    let confidential = app.confidential == Some(true) || app.jwks_json().is_some();
    if app.require_pkce == Some(false) && !confidential {
        issues.push(ValidationIssue {
            field: format!("{prefix}.require_pkce"),
            reason: "false is allowed only for a confidential application \
                     (confidential: true, or an inline jwks for private_key_jwt)"
                .to_string(),
        });
    }
}

fn validate_app_uris(
    prefix: &str,
    app: &super::types::ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    for (key, uri, loopback) in [
        ("backchannel_logout_uri", &app.backchannel_logout_uri, false),
        (
            "frontchannel_logout_uri",
            &app.frontchannel_logout_uri,
            true,
        ),
    ] {
        if let Some(Err(e)) = uri
            .as_deref()
            .map(|uri| crate::identity::validate_logout_uri(key, uri, loopback))
        {
            issues.push(ValidationIssue {
                field: format!("{prefix}.{key}"),
                reason: e.to_string(),
            });
        }
    }
    for origin in app.cors_origins.iter().flatten() {
        if let Err(e) = crate::identity::validate_cors_origin(origin) {
            issues.push(ValidationIssue {
                field: format!("{prefix}.cors_origins"),
                reason: e.to_string(),
            });
        }
    }
}

fn validate_app_consent(
    prefix: &str,
    app: &super::types::ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    use crate::identity::ClientTrustLevel::{FirstParty, ThirdParty};
    let reason = match (app.trust_level, app.require_consent) {
        (Some(ThirdParty), Some(false)) => {
            "false is not possible for a third_party application: Hearth always asks the user"
        }
        (Some(FirstParty), Some(true)) => {
            "true is not possible for a first_party application: set trust_level: third_party"
        }
        _ => return,
    };
    issues.push(ValidationIssue {
        field: format!("{prefix}.require_consent"),
        reason: reason.to_string(),
    });
}

fn validate_app_jwks(
    prefix: &str,
    app: &super::types::ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(jwks) = app.jwks_json() {
        if let Err(reason) = crate::identity::validate_client_jwks(&jwks) {
            issues.push(ValidationIssue {
                field: format!("{prefix}.jwks"),
                reason,
            });
        }
    }
}

fn validate_realm_applications_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (realm_name, cfg) in realms {
        let Some(apps) = cfg.oauth_clients.as_ref().or(cfg.applications.as_ref()) else {
            continue;
        };
        for (app_key, app) in apps {
            let prefix = format!("realms.{realm_name}.applications.{app_key}");
            if app.name.trim().is_empty() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.name"),
                    reason: "must not be empty".to_string(),
                });
            }
            if let Some(grant_types) = &app.grant_types {
                for gt in grant_types {
                    if !VALID_GRANT_TYPES.contains(&gt.as_str()) {
                        issues.push(ValidationIssue {
                            field: format!("{prefix}.grant_types"),
                            reason: format!(
                                "unknown grant type '{}'; valid types are: {}",
                                gt,
                                VALID_GRANT_TYPES.join(", ")
                            ),
                        });
                    }
                }
            }
            validate_app_id_token_alg(&prefix, app, issues);
            validate_app_jwks(&prefix, app, issues);
            validate_app_require_pkce(&prefix, app, issues);
            validate_app_uris(&prefix, app, issues);
            validate_app_consent(&prefix, app, issues);
            if app.confidential == Some(true) {
                if let Some(secret) = &app.client_secret {
                    if secret.trim().is_empty() {
                        issues.push(ValidationIssue {
                            field: format!("{prefix}.client_secret"),
                            reason: "must not be empty on a confidential client. An empty \
                                     secret is accepted by `client_secret_basic` as \
                                     `Basic base64(\"<client_id>:\")`, so anyone who knows \
                                     the client id can authenticate as it. Set a real \
                                     secret, or set `confidential: false`."
                                .to_string(),
                        });
                    }
                }
            }
            let needs_redirect_uri = app.grant_types.as_ref().is_none_or(|gts| {
                gts.iter()
                    .any(|gt| gt == "authorization_code" || gt == "implicit")
            });
            match &app.redirect_uris {
                None if needs_redirect_uri => {
                    issues.push(ValidationIssue {
                        field: format!("{prefix}.redirect_uris"),
                        reason: "at least one redirect URI is required for a client that uses \
                                 the authorization_code grant"
                            .to_string(),
                    });
                }
                Some(uris) if uris.is_empty() && needs_redirect_uri => {
                    issues.push(ValidationIssue {
                        field: format!("{prefix}.redirect_uris"),
                        reason: "at least one redirect URI is required for a client that uses \
                                 the authorization_code grant"
                            .to_string(),
                    });
                }
                None => {}
                Some(uris) => {
                    for uri in uris {
                        if uri.is_empty() {
                            issues.push(ValidationIssue {
                                field: format!("{prefix}.redirect_uris"),
                                reason: "redirect URIs must not be empty strings".to_string(),
                            });
                        }
                    }
                }
            }
            let is_confidential = app.confidential.unwrap_or(false);
            if is_confidential && app.client_secret.is_none() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.client_secret"),
                    reason: "client_secret is required when confidential is true".to_string(),
                });
            }
            if !is_confidential && app.client_secret.is_some() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.confidential"),
                    reason: "confidential must be true when client_secret is provided".to_string(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
