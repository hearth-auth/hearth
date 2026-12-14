use std::path::Path;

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
use crate::telemetry::ObservabilityConfig;

#[derive(serde::Deserialize)]
struct DevModeYaml {
    #[serde(default)]
    dev_mode: bool,
}

pub fn yaml_declares_dev_mode(yaml: &str) -> bool {
    serde_norway::from_str::<DevModeYaml>(yaml)
        .map(|dm| dm.dev_mode)
        .unwrap_or(false)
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

const VALID_AUTH_METHODS: &[&str] = &["password", "magic_link", "passkey"];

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
        if let Some(err) = removed_key_issue(&substituted, REMOVED_KEYS) {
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
        let (substituted, warnings) = env::substitute_env_vars(yaml);
        if let Some(err) = removed_key_issue(&substituted, REMOVED_KEYS) {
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

    #[allow(clippy::too_many_lines)]
    pub fn validate_all(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();

        if self.server.port == 0 {
            issues.push(ValidationIssue {
                field: "server.port".to_string(),
                reason: "must be between 1 and 65535".to_string(),
            });
        }

        if self.dev_mode && !is_loopback_str(&self.server.bind_address) {
            issues.push(ValidationIssue {
                field: "server.bind_address".to_string(),
                reason: format!(
                    "dev_mode = true is only permitted with a loopback bind address; \
                     '{}' is not loopback. Use 127.0.0.1 or ::1, or disable dev_mode.",
                    self.server.bind_address
                ),
            });
        }

        match (&self.server.tls_cert_path, &self.server.tls_key_path) {
            (Some(_), None) => issues.push(ValidationIssue {
                field: "server.tls_key_path".to_string(),
                reason: "tls_key_path is required when tls_cert_path is set".to_string(),
            }),
            (None, Some(_)) => issues.push(ValidationIssue {
                field: "server.tls_cert_path".to_string(),
                reason: "tls_cert_path is required when tls_key_path is set".to_string(),
            }),
            _ => {}
        }

        if self.server.tls_require_client_cert && self.server.tls_client_ca_path.is_none() {
            issues.push(ValidationIssue {
                field: "server.tls_client_ca_path".to_string(),
                reason: "tls_client_ca_path is required when tls_require_client_cert is true"
                    .to_string(),
            });
        }

        if !self.dev_mode && self.storage.data_dir.is_empty() {
            issues.push(ValidationIssue {
                field: "storage.data_dir".to_string(),
                reason: "must not be empty".to_string(),
            });
        }

        if let Err(reason) = self.security.backup.verify_key_bytes() {
            issues.push(ValidationIssue {
                field: "security.backup.verify_key".to_string(),
                reason,
            });
        }

        if std::env::var_os("HEARTH_KEK").is_some_and(|v| v.to_str().is_none()) {
            issues.push(ValidationIssue {
                field: "security.key_encryption_key".to_string(),
                reason: "HEARTH_KEK is set but is not valid UTF-8; it must be 64 hex \
                         characters (openssl rand -hex 32)"
                    .to_string(),
            });
        }

        if !self.dev_mode {
            if self.security.key_encryption_key.is_none()
                && std::env::var_os("HEARTH_KEK").is_none()
            {
                issues.push(ValidationIssue {
                    field: "security.key_encryption_key".to_string(),
                    reason: KEK_REQUIRED_IN_PROD.to_string(),
                });
            }
            if self.server.tls_cert_path.is_none() && !self.server.trust_forwarded_proto {
                issues.push(ValidationIssue {
                    field: "server.tls_cert_path".to_string(),
                    reason: TLS_REQUIRED_IN_PROD.to_string(),
                });
            }
            if self.demo.enabled {
                issues.push(ValidationIssue {
                    field: "demo.enabled".to_string(),
                    reason: DEMO_FORBIDDEN_IN_PROD.to_string(),
                });
            }
        }

        if !ObservabilityConfig::VALID_LOG_LEVELS.contains(&self.observability.log_level.as_str()) {
            issues.push(ValidationIssue {
                field: "observability.log_level".to_string(),
                reason: format!(
                    "must be one of: {}",
                    ObservabilityConfig::VALID_LOG_LEVELS.join(", ")
                ),
            });
        }

        if !ObservabilityConfig::VALID_LOG_FORMATS.contains(&self.observability.log_format.as_str())
        {
            issues.push(ValidationIssue {
                field: "observability.log_format".to_string(),
                reason: format!(
                    "must be one of: {}",
                    ObservabilityConfig::VALID_LOG_FORMATS.join(", ")
                ),
            });
        }

        if self.operational.request_timeout_secs == 0 {
            issues.push(ValidationIssue {
                field: "operational.request_timeout_secs".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.shutdown_timeout_secs == 0 {
            issues.push(ValidationIssue {
                field: "operational.shutdown_timeout_secs".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.max_connections == 0 {
            issues.push(ValidationIssue {
                field: "operational.max_connections".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.queue_depth == 0 {
            issues.push(ValidationIssue {
                field: "operational.queue_depth".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.user_create.max_in_flight == 0 {
            issues.push(ValidationIssue {
                field: "operational.user_create.max_in_flight".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.user_create.max_queue_wait_ms == 0 {
            issues.push(ValidationIssue {
                field: "operational.user_create.max_queue_wait_ms".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.storage.max_writes_in_flight == 0 {
            issues.push(ValidationIssue {
                field: "storage.max_writes_in_flight".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.header_read_timeout_secs == 0 {
            issues.push(ValidationIssue {
                field: "operational.header_read_timeout_secs".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.tls_handshake_timeout_secs == 0 {
            issues.push(ValidationIssue {
                field: "operational.tls_handshake_timeout_secs".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }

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
        validate_realm_web_configs_all(self.realms.as_ref(), &mut issues);
        if let Some(methods) = &self.auth.mfa_methods {
            if let Err(reason) = check_mfa_methods(methods) {
                issues.push(ValidationIssue {
                    field: "auth.mfa_methods".to_string(),
                    reason,
                });
            }
        }
        validate_realm_auth_configs_all(self.realms.as_ref(), &mut issues);
        validate_mfa_is_satisfiable(&self.auth, self.realms.as_ref(), &mut issues);
        validate_realm_applications_all(self.realms.as_ref(), &mut issues);
        validate_realm_organizations_all(self.realms.as_ref(), &mut issues);
        validate_realm_federation_keys_all(self.realms.as_ref(), &mut issues);
        validate_realm_protected_resources_all(self.realms.as_ref(), self.dev_mode, &mut issues);
        validate_realm_introspection_clients_all(self.realms.as_ref(), &mut issues);

        if !self.dev_mode
            && self.email.transport == EmailTransport::Log
            && !self.email.allow_log_transport_in_production
        {
            validate_email_transport_log_prod_all(self.realms.as_ref(), &mut issues);
        }

        if let Some(addr) = &self.onboarding.notification_email {
            if addr.parse::<lettre::message::Mailbox>().is_err() {
                issues.push(ValidationIssue {
                    field: "onboarding.notification_email".to_string(),
                    reason: "could not parse as an RFC 5322 mailbox".to_string(),
                });
            }
        }

        if self.onboarding.notification_email.is_some() && self.onboarding.base_url.is_none() {
            issues.push(ValidationIssue {
                field: "onboarding.base_url".to_string(),
                reason: "onboarding.base_url is required when onboarding.notification_email is \
                         set; without it the emailed setup URL uses the bind address which may \
                         not be reachable from outside the server"
                    .to_string(),
            });
        }

        validate_trusted_proxies(&self.server, &mut issues);
        validate_cluster_all(self.cluster.as_ref(), &mut issues);
        validate_cidr_policies(self.realms.as_ref(), &mut issues);
        validate_argon2_costs_all(&self.auth, self.realms.as_ref(), self.dev_mode, &mut issues);

        if let Err(e) = self.security.resolve_pepper() {
            issues.push(config_error_to_issue(&e));
        }
        if let Err(e) = self.security.validate_kdf_admission() {
            issues.push(config_error_to_issue(&e));
        }
        if !(1..=32).contains(&self.security.max_act_chain_depth) {
            issues.push(ValidationIssue {
                field: "security.max_act_chain_depth".to_string(),
                reason: format!(
                    "must be 1–32, got {} (32 keeps a delegated token under common \
                     8 KB request-header limits)",
                    self.security.max_act_chain_depth
                ),
            });
        }

        validate_auth_password_costs(&self.auth, &mut issues);
        validate_argon2_ceilings(&self.auth, self.realms.as_ref(), &mut issues);
        validate_webauthn_preference(
            "auth.webauthn_resident_key",
            self.auth.webauthn_resident_key.as_deref(),
            &mut issues,
        );
        validate_webauthn_preference(
            "auth.webauthn_user_verification",
            self.auth.webauthn_user_verification.as_deref(),
            &mut issues,
        );

        if !self.dev_mode && self.storage.fsync == Some(false) {
            issues.push(ValidationIssue {
                field: "storage.fsync".to_string(),
                reason: "must not be false outside dev mode — WAL durability is not optional, \
                         and this key was previously accepted and then ignored. Remove the key \
                         to keep fsync on, or run with `--dev` if you genuinely want it off."
                    .to_string(),
            });
        }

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
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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
    if server.trusted_proxies.is_empty() && is_public_listener(&server.bind_address) {
        warnings.push(format!(
            "server.trusted_proxies is empty on a public listener ({}) — all requests will use \
             the direct socket IP for per-IP rate limiting and audit records. \
             If Hearth is behind a reverse proxy, set server.trusted_proxies to the \
             proxy IP(s) so the real client IP is read from X-Forwarded-For.",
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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

fn validate_cluster_all(cluster: Option<&ClusterConfig>, issues: &mut Vec<ValidationIssue>) {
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
        .map(|methods| methods.iter().any(|m| m == "magic_link"))
        .unwrap_or(false);
    if has_magic_link {
        return Some("magic_link auth is enabled");
    }

    let has_self_reg = auth
        .and_then(|a| a.registration.as_ref())
        .map(|r| !matches!(r.mode, RegistrationModeYaml::Disabled))
        .unwrap_or(false);
    if has_self_reg {
        return Some("self-registration is enabled");
    }

    let has_password = auth
        .and_then(|a| a.allowed_auth_methods.as_ref())
        .map_or(true, |methods| methods.iter().any(|m| m == "password"));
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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

fn validate_realm_introspection_clients_all(
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (realm, cfg) in realms {
        let Some(federation) = &cfg.federation else {
            continue;
        };
        for (idp, provider) in &federation.providers {
            let base = format!("realms.{realm}.federation.providers.{idp}");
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
    if let Some(ttl) = &oidc.authorization_code_ttl {
        if parse_duration_to_micros(ttl).is_err() {
            issues.push(ValidationIssue {
                field: "oidc.authorization_code_ttl".to_string(),
                reason: "invalid duration format".to_string(),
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
            Err(_) => issues.push(ValidationIssue {
                field: "token.access_token_ttl".to_string(),
                reason: "invalid duration format".to_string(),
            }),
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
            Ok(_) => {}
        }
    }
    if let Some(ttl) = &token.refresh_token_ttl {
        match parse_duration_to_micros(ttl) {
            Err(_) => issues.push(ValidationIssue {
                field: "token.refresh_token_ttl".to_string(),
                reason: "invalid duration format".to_string(),
            }),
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
            Ok(_) => {}
        }
    }
    if let Some(grace) = &token.signing_key_rotation_grace_period {
        match parse_duration_to_micros(grace) {
            Err(e) => issues.push(ValidationIssue {
                field: "token.signing_key_rotation_grace_period".to_string(),
                reason: format!("invalid duration: {e}"),
            }),
            Ok(micros) if micros < 0 => issues.push(ValidationIssue {
                field: "token.signing_key_rotation_grace_period".to_string(),
                reason: "signing-key rotation grace period must not be negative; \
                         a negative window is applied as an effectively infinite grace \
                         (audit 2026-08-28 §4.15#2)"
                    .to_string(),
            }),
            Ok(micros) if micros > REFRESH_TOKEN_TTL_MAX_MICROS => issues.push(ValidationIssue {
                field: "token.signing_key_rotation_grace_period".to_string(),
                reason: "signing-key rotation grace period must not exceed 30 days; \
                         the retired key stays trusted for the whole window"
                    .to_string(),
            }),
            Ok(_) => {}
        }
    }
}

#[allow(clippy::too_many_lines)]
fn validate_email_all(email: &EmailConfig, issues: &mut Vec<ValidationIssue>) {
    if matches!(
        email.transport,
        EmailTransport::Log | EmailTransport::Mailcatcher
    ) {
        return;
    }

    match &email.from {
        None => issues.push(ValidationIssue {
            field: "email.from".to_string(),
            reason: format!(
                "from address is required when email.transport is {:?}",
                email.transport
            ),
        }),
        Some(addr) => {
            if addr.parse::<lettre::message::Mailbox>().is_err() {
                issues.push(ValidationIssue {
                    field: "email.from".to_string(),
                    reason: "could not parse as an RFC 5322 mailbox".to_string(),
                });
            }
        }
    }

    match email.transport {
        EmailTransport::Smtp => {
            if let Some(smtp) = &email.smtp {
                if smtp.host.is_empty() {
                    issues.push(ValidationIssue {
                        field: "email.smtp.host".to_string(),
                        reason: "must not be empty".to_string(),
                    });
                }
                if smtp.port == 0 {
                    issues.push(ValidationIssue {
                        field: "email.smtp.port".to_string(),
                        reason: "must be between 1 and 65535".to_string(),
                    });
                }
                match (&smtp.username, &smtp.password) {
                    (Some(u), _) if u.is_empty() => {
                        issues.push(ValidationIssue {
                            field: "email.smtp.username".to_string(),
                            reason: "must not be empty".to_string(),
                        });
                    }
                    (Some(_), None) => {
                        issues.push(ValidationIssue {
                            field: "email.smtp.password".to_string(),
                            reason: "password is required when username is set".to_string(),
                        });
                    }
                    (None, Some(_)) => {
                        issues.push(ValidationIssue {
                            field: "email.smtp.username".to_string(),
                            reason: "username is required when password is set".to_string(),
                        });
                    }
                    _ => {}
                }
            } else {
                issues.push(ValidationIssue {
                    field: "email.smtp".to_string(),
                    reason: "smtp block is required when email.transport is smtp".to_string(),
                });
            }
        }
        EmailTransport::Sendgrid => {
            if let Some(sg) = &email.sendgrid {
                if sg.api_key.is_empty() {
                    issues.push(ValidationIssue {
                        field: "email.sendgrid.api_key".to_string(),
                        reason: "must not be empty".to_string(),
                    });
                }
            } else {
                issues.push(ValidationIssue {
                    field: "email.sendgrid".to_string(),
                    reason: "sendgrid block is required when email.transport is sendgrid"
                        .to_string(),
                });
            }
        }
        EmailTransport::Postmark => {
            if let Some(pm) = &email.postmark {
                if pm.server_token.is_empty() {
                    issues.push(ValidationIssue {
                        field: "email.postmark.server_token".to_string(),
                        reason: "must not be empty".to_string(),
                    });
                }
            } else {
                issues.push(ValidationIssue {
                    field: "email.postmark".to_string(),
                    reason: "postmark block is required when email.transport is postmark"
                        .to_string(),
                });
            }
        }
        EmailTransport::Mailgun => {
            if let Some(mg) = &email.mailgun {
                if mg.api_key.is_empty() {
                    issues.push(ValidationIssue {
                        field: "email.mailgun.api_key".to_string(),
                        reason: "must not be empty".to_string(),
                    });
                }
                if mg.domain.is_empty() {
                    issues.push(ValidationIssue {
                        field: "email.mailgun.domain".to_string(),
                        reason: "must not be empty".to_string(),
                    });
                }
            } else {
                issues.push(ValidationIssue {
                    field: "email.mailgun".to_string(),
                    reason: "mailgun block is required when email.transport is mailgun".to_string(),
                });
            }
        }
        EmailTransport::Mailtrap => {
            if let Some(mt) = &email.mailtrap {
                if mt.api_key.is_empty() {
                    issues.push(ValidationIssue {
                        field: "email.mailtrap.api_key".to_string(),
                        reason: "must not be empty".to_string(),
                    });
                }
            } else {
                issues.push(ValidationIssue {
                    field: "email.mailtrap".to_string(),
                    reason: "mailtrap block is required when email.transport is mailtrap"
                        .to_string(),
                });
            }
        }
        EmailTransport::Log | EmailTransport::Mailcatcher => {}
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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
    }
}

fn validate_mfa_is_satisfiable(
    global: &AuthConfig,
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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
        let Some(methods) = methods else { continue };
        if required && !methods.iter().any(|m| m == "totp" || m == "webauthn") {
            issues.push(ValidationIssue {
                field: format!("realms.{name}.auth.mfa_methods"),
                reason: format!(
                    "this realm requires MFA, so mfa_methods{source} must include totp or \
                     webauthn: email OTP does not satisfy MFA"
                ),
            });
        }
    }
}

#[allow(clippy::too_many_lines)]
fn validate_realm_auth_configs_all(
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (name, cfg) in realms {
        if let Some(scim) = &cfg.scim {
            if let Some(token) = &scim.bearer_token {
                if token.trim().is_empty() {
                    issues.push(ValidationIssue {
                        field: format!("realms.{name}.scim.bearer_token"),
                        reason: "must not be empty when SCIM is configured".to_string(),
                    });
                }
            }
        }
        let Some(auth) = &cfg.auth else { continue };
        validate_webauthn_preference(
            &format!("realms.{name}.auth.webauthn_resident_key"),
            auth.webauthn_resident_key.as_deref(),
            issues,
        );
        validate_webauthn_preference(
            &format!("realms.{name}.auth.webauthn_user_verification"),
            auth.webauthn_user_verification.as_deref(),
            issues,
        );
        if let Some(methods) = &auth.mfa_methods {
            if let Err(reason) = check_mfa_methods(methods) {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.auth.mfa_methods"),
                    reason,
                });
            }
        }
        if let Some(methods) = &auth.allowed_auth_methods {
            for m in methods {
                if !VALID_AUTH_METHODS.contains(&m.as_str()) {
                    issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.allowed_auth_methods"),
                        reason: format!(
                            "unknown auth method '{}'; valid methods are: {}",
                            m,
                            VALID_AUTH_METHODS.join(", ")
                        ),
                    });
                }
            }
        }
        if let Some(pp) = &auth.password_policy {
            if let Some(len) = pp.min_length {
                if len == 0 {
                    issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.password_policy.min_length"),
                        reason: "must be >= 1".to_string(),
                    });
                }
            }
        }
        if let Some(token) = &auth.token {
            if let Some(ttl) = &token.access_token_ttl {
                match parse_duration_to_micros(ttl) {
                    Err(_) => issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.token.access_token_ttl"),
                        reason: "invalid duration format".to_string(),
                    }),
                    Ok(micros) if micros > ACCESS_TOKEN_TTL_MAX_MICROS => {
                        issues.push(ValidationIssue {
                            field: format!("realms.{name}.auth.token.access_token_ttl"),
                            reason: "access token TTL must not exceed 1 hour (HEA-SEC-27)"
                                .to_string(),
                        });
                    }
                    Ok(micros) if micros > ACCESS_TOKEN_TTL_WARN_MICROS => {
                        tracing::warn!(
                            field = format!("realms.{name}.auth.token.access_token_ttl"),
                            "access token TTL exceeds 15 minutes (HEA-SEC-27)"
                        );
                    }
                    Ok(_) => {}
                }
            }
            if let Some(ttl) = &token.refresh_token_ttl {
                match parse_duration_to_micros(ttl) {
                    Err(_) => issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.token.refresh_token_ttl"),
                        reason: "invalid duration format".to_string(),
                    }),
                    Ok(micros) if micros > REFRESH_TOKEN_TTL_MAX_MICROS => {
                        issues.push(ValidationIssue {
                            field: format!("realms.{name}.auth.token.refresh_token_ttl"),
                            reason: "refresh token TTL must not exceed 30 days (HEA-SEC-27)"
                                .to_string(),
                        });
                    }
                    Ok(micros) if micros > REFRESH_TOKEN_TTL_WARN_MICROS => {
                        tracing::warn!(
                            field = format!("realms.{name}.auth.token.refresh_token_ttl"),
                            "refresh token TTL exceeds 24 hours (HEA-SEC-27)"
                        );
                    }
                    Ok(_) => {}
                }
            }
            if let Some(ttl) = &token.password_reset_token_ttl {
                match parse_duration_to_micros(ttl) {
                    Err(_) => issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.token.password_reset_token_ttl"),
                        reason: "invalid duration format".to_string(),
                    }),
                    Ok(v) if v <= 0 => issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.token.password_reset_token_ttl"),
                        reason: "must be > 0".to_string(),
                    }),
                    Ok(_) => {}
                }
            }
        }
        if let Some(rl) = &auth.rate_limit {
            if let Some(dur) = &rl.lockout_duration {
                if parse_duration_to_micros(dur).is_err() {
                    issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.rate_limit.lockout_duration"),
                        reason: "invalid duration format".to_string(),
                    });
                }
            }
        }
        if let Some(reg) = &auth.registration {
            if matches!(
                reg.mode,
                super::types::RegistrationModeYaml::DomainRestricted
            ) {
                let missing = reg
                    .allowed_domains
                    .as_ref()
                    .map_or(true, std::vec::Vec::is_empty);
                if missing {
                    issues.push(ValidationIssue {
                        field: format!("realms.{name}.auth.registration.allowed_domains"),
                        reason:
                            "mode = domain_restricted requires a non-empty allowed_domains list"
                                .to_string(),
                    });
                }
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
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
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

fn validate_realm_organizations_all(
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (realm_name, cfg) in realms {
        let Some(orgs) = &cfg.organizations else {
            continue;
        };
        for (slug, org) in orgs {
            let prefix = format!("realms.{realm_name}.organizations.{slug}");
            if org.name.trim().is_empty() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.name"),
                    reason: "must not be empty".to_string(),
                });
            }
            if slug.len() < 3 || slug.len() > 63 {
                issues.push(ValidationIssue {
                    field: prefix.clone(),
                    reason: format!("slug '{slug}' must be 3-63 characters"),
                });
            }
            if !slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                issues.push(ValidationIssue {
                    field: prefix.clone(),
                    reason: format!(
                        "slug '{slug}' must contain only lowercase letters, digits, and hyphens"
                    ),
                });
            }
            if slug.starts_with('-') || slug.ends_with('-') {
                issues.push(ValidationIssue {
                    field: prefix,
                    reason: format!("slug '{slug}' must not start or end with a hyphen"),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {

    fn validate_oidc(oidc: &OidcYamlConfig, dev_mode: bool) -> Result<(), ConfigError> {
        let mut issues = Vec::new();
        super::validate_oidc_all(oidc, dev_mode, &mut issues);
        first_error(issues)
    }

    fn validate_token(token: &TokenYamlConfig) -> Result<(), ConfigError> {
        let mut issues = Vec::new();
        super::validate_token_all(token, &mut issues);
        first_error(issues)
    }

    fn validate_realm_auth_configs(
        realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
    ) -> Result<(), ConfigError> {
        let mut issues = Vec::new();
        super::validate_realm_auth_configs_all(realms, &mut issues);
        first_error(issues)
    }

    fn first_error(issues: Vec<ValidationIssue>) -> Result<(), ConfigError> {
        match issues.into_iter().next() {
            Some(i) => Err(ConfigError::ValidationError {
                field: i.field,
                reason: i.reason,
            }),
            None => Ok(()),
        }
    }
    use super::*;
    use crate::config::types::{PasswordSecurityYaml, PepperYaml, RealmAuthYaml, RealmYamlConfig};

    fn realm_with_mfa(methods: &[&str]) -> RealmYamlConfig {
        RealmYamlConfig {
            auth: Some(RealmAuthYaml {
                mfa_methods: Some(methods.iter().map(|s| (*s).to_string()).collect()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn dev_mode_true_in_config_file_is_refused() {
        let yaml = "dev_mode: true\nstorage:\n  data_dir: \"/tmp/hea-10-2\"\n";
        let err = Config::from_yaml_str(yaml)
            .expect_err("dev_mode: true in a config file must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("dev_mode"),
            "error must name the key; got: {msg}"
        );
    }

    fn prod_preamble() -> String {
        "security:\n  key_encryption_key: \"".to_string()
            + &"ab".repeat(32)
            + "\"\nserver:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"10.0.0.1\"]\n\
               storage:\n  data_dir: \"/tmp/hea-19-11\"\n"
    }

    fn argon2_issues(yaml: &str) -> Vec<ValidationIssue> {
        let config = Config::from_yaml_str_unchecked(yaml).expect("parses");
        config
            .validate_all()
            .into_iter()
            .filter(|i| i.reason.contains("OWASP"))
            .collect()
    }

    #[test]
    fn yaml_argon2_cost_below_the_owasp_floor_is_refused() {
        let yaml =
            prod_preamble() + "auth:\n  password_memory_cost: 1024\n  password_time_cost: 1\n";
        let issues = argon2_issues(&yaml);
        assert_eq!(
            issues.len(),
            1,
            "expected exactly one OWASP issue, got: {issues:?}"
        );
        assert_eq!(issues[0].field, "auth.password_memory_cost");
    }

    #[test]
    fn yaml_per_realm_argon2_override_below_the_floor_is_refused() {
        let yaml = prod_preamble()
            + "auth:\n  password_memory_cost: 19456\n  password_time_cost: 2\n\
               realms:\n  acme:\n    password_memory_cost: 512\n";
        let issues = argon2_issues(&yaml);
        assert_eq!(issues.len(), 1, "expected one OWASP issue, got: {issues:?}");
        assert_eq!(issues[0].field, "realms.acme.password_memory_cost");
    }

    #[test]
    fn yaml_argon2_cost_at_the_owasp_floor_is_accepted() {
        for pair in [
            "  password_memory_cost: 19456\n  password_time_cost: 2\n",
            "  password_memory_cost: 47104\n  password_time_cost: 1\n",
            "  password_memory_cost: 65536\n  password_time_cost: 3\n",
        ] {
            let yaml = prod_preamble() + "auth:\n" + pair;
            let issues = argon2_issues(&yaml);
            assert!(issues.is_empty(), "{pair} must be accepted, got {issues:?}");
        }
    }

    #[test]
    fn yaml_with_no_argon2_override_is_accepted() {
        let issues = argon2_issues(&prod_preamble());
        assert!(
            issues.is_empty(),
            "the compiled-in default is already OWASP-compliant; got {issues:?}"
        );
    }

    #[test]
    fn dev_mode_does_not_enforce_the_argon2_floor() {
        let yaml = "dev_mode: true\nauth:\n  password_memory_cost: 256\n  password_time_cost: 1\n";
        let issues = argon2_issues(yaml);
        assert!(
            issues.is_empty(),
            "dev mode runs fast_for_testing parameters on purpose; got {issues:?}"
        );
    }

    fn trusted_proxy_issues(entries: &[&str]) -> Vec<ValidationIssue> {
        let list = entries
            .iter()
            .map(|e| format!("\"{e}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let yaml = "security:\n  key_encryption_key: \"".to_string()
            + &"ab".repeat(32)
            + "\"\nserver:\n  bind_address: \"0.0.0.0\"\n  trust_forwarded_proto: true\n  \
               trusted_proxies: ["
            + &list
            + "]\nstorage:\n  data_dir: \"/tmp/hea-g3\"\n";
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        config
            .validate_all()
            .into_iter()
            .filter(|i| i.field.starts_with("server.trusted_proxies"))
            .collect()
    }

    #[test]
    fn cidr_trusted_proxies_are_accepted() {
        let issues = trusted_proxy_issues(&["10.42.0.0/16", "2001:db8:42::/48", "10.0.0.7"]);
        assert!(issues.is_empty(), "valid ranges and addresses: {issues:?}");
    }

    #[test]
    fn a_malformed_trusted_proxy_is_refused() {
        for bad in [
            "proxy.internal",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/33",
            "10.0.0.7:443",
        ] {
            let issues = trusted_proxy_issues(&[bad]);
            assert_eq!(issues.len(), 1, "'{bad}' must be refused: {issues:?}");
            assert_eq!(issues[0].field, "server.trusted_proxies[0]");
            assert!(
                issues[0].reason.contains(bad),
                "reason names the entry: {issues:?}"
            );
        }
    }

    #[test]
    fn a_trusted_proxy_cidr_with_host_bits_is_refused_and_the_network_named() {
        let issues = trusted_proxy_issues(&["10.0.0.1", "10.42.1.7/16"]);
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].field, "server.trusted_proxies[1]");
        assert!(
            issues[0].reason.contains("10.42.0.0/16"),
            "the refusal must name the network form; got: {}",
            issues[0].reason
        );
    }

    #[test]
    fn catch_all_and_overly_broad_trusted_proxies_are_refused() {
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0",
            "::",
            "0.0.0.0/8",
            "8.0.0.0/7",
            "2000::/3",
        ] {
            let issues = trusted_proxy_issues(&[bad]);
            assert_eq!(issues.len(), 1, "'{bad}' must be refused: {issues:?}");
        }
    }

    fn peer_address_issues(addr: &str) -> Vec<ValidationIssue> {
        let yaml = format!(
            "cluster:\n  node_id: 1\n  experimental_opt_in: true\n  \
             peer_address: \"{addr}\"\n  peers:\n    \
             - id: 2\n      address: \"hearth-2.internal:8421\"\n  \
             tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
             tls_key_path: \"/etc/hearth/peer.key\"\n  \
             tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
        );
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        config
            .validate_all()
            .into_iter()
            .filter(|i| i.field.starts_with("cluster."))
            .collect()
    }

    fn cluster_opt_in_issues(extra: &str) -> Vec<ValidationIssue> {
        let yaml = format!(
            "cluster:\n  node_id: 1\n{extra}  peer_address: \"10.0.0.1:8421\"\n  peers:\n    \
             - id: 2\n      address: \"hearth-2.internal:8421\"\n  \
             tls_cert_path: \"/etc/hearth/peer.crt\"\n  \
             tls_key_path: \"/etc/hearth/peer.key\"\n  \
             tls_ca_cert_path: \"/etc/hearth/ca.crt\"\n"
        );
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        config
            .validate_all()
            .into_iter()
            .filter(|i| i.field == "cluster.experimental_opt_in")
            .collect()
    }

    #[test]
    fn a_cluster_without_the_experimental_opt_in_is_refused() {
        for extra in ["", "  experimental_opt_in: false\n"] {
            let issues = cluster_opt_in_issues(extra);
            assert_eq!(issues.len(), 1, "{extra:?} must be refused: {issues:?}");
            let reason = &issues[0].reason;
            assert!(
                reason.contains("experimental") && reason.contains("docs/guides/clustering.md"),
                "the reason says why and where to read: {reason}"
            );
        }
        let issues = cluster_opt_in_issues("  experimental_opt_in: true\n");
        assert!(issues.is_empty(), "the opt-in is accepted: {issues:?}");
    }

    #[test]
    fn a_peer_address_that_cannot_be_bound_is_refused() {
        for good in [
            "10.0.0.1:8421",
            "0.0.0.0:8421",
            "[::1]:8421",
            "[fd00::7]:7443",
        ] {
            let issues = peer_address_issues(good);
            assert!(issues.is_empty(), "'{good}' is bindable: {issues:?}");
        }
        for bad in [
            "n1:7443",
            "hearth-1.internal:8421",
            "10.0.0.1",
            "::1:8421",
            "",
        ] {
            let issues = peer_address_issues(bad);
            assert_eq!(issues.len(), 1, "'{bad}' must be refused: {issues:?}");
            assert_eq!(issues[0].field, "cluster.peer_address");
            assert!(
                issues[0].reason.contains(&format!("'{bad}'")),
                "the reason names the value: {issues:?}"
            );
        }
    }

    #[test]
    fn a_loopback_cidr_is_refused_on_a_public_listener() {
        let issues = trusted_proxy_issues(&["127.0.0.0/8"]);
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert!(issues[0].reason.contains("loopback"), "{issues:?}");
    }

    #[test]
    fn validation_agrees_with_the_runtime_parser() {
        for entry in [
            "10.0.0.7",
            "10.42.0.0/16",
            "2001:db8::/32",
            "::ffff:10.0.0.7",
            "10.0.0.7/8",
            "0.0.0.0/0",
            "10.0.0.0/08",
            "junk",
            " 10.0.0.7",
        ] {
            let validated = trusted_proxy_issues(&[entry]).is_empty();
            let parsed = crate::core::TrustedProxies::parse([entry]).is_ok();
            assert_eq!(
                validated, parsed,
                "'{entry}': validate={validated} runtime={parsed}"
            );
        }
    }

    fn cidr_policy_issues(allow: &[&str], deny: &[&str]) -> Vec<ValidationIssue> {
        let list = |v: &[&str]| {
            v.iter()
                .map(|e| format!("\"{e}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let yaml = format!(
            "realms:\n  acme:\n    security:\n      cidr_policy:\n        allow: [{}]\n        \
             deny: [{}]\n",
            list(allow),
            list(deny)
        );
        Config::from_yaml_str_unchecked(&yaml)
            .expect("parses")
            .validate_all()
            .into_iter()
            .filter(|i| i.field.contains("cidr_policy"))
            .collect()
    }

    #[test]
    fn cidr_policy_entries_the_runtime_refuses_are_refused_naming_realm_and_entry() {
        let issues = cidr_policy_issues(
            &["10.0.0.0/8", "10.1.2.255/24"],
            &["198.51.100.0/+24", "fe80::1%eth0"],
        );
        let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
        assert_eq!(
            fields,
            [
                "realms.acme.security.cidr_policy.allow[1]",
                "realms.acme.security.cidr_policy.deny[0]",
                "realms.acme.security.cidr_policy.deny[1]",
            ],
            "{issues:?}"
        );
        assert!(issues[0].reason.contains("'10.1.2.255/24'"), "{issues:?}");
        assert!(
            issues[0].reason.contains("10.1.2.0/24"),
            "host bits: the refusal names the network form; got {}",
            issues[0].reason
        );
        assert!(
            issues[1].reason.contains("'198.51.100.0/+24'"),
            "{issues:?}"
        );
    }

    #[test]
    fn cidr_policy_accepts_broad_ranges_and_bare_addresses() {
        let issues = cidr_policy_issues(
            &["10.0.0.0/8", "2001:db8::/32", "192.0.2.7", "::/0"],
            &["0.0.0.0/0", "198.51.100.0/24"],
        );
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn cidr_policy_validation_agrees_with_the_runtime_parser() {
        for entry in [
            "10.0.0.0/8",
            "192.0.2.7",
            "0.0.0.0/0",
            "::/0",
            "::ffff:192.0.2.0/120",
            "10.1.2.255/24",
            "10.0.0.0/+8",
            "10.0.0.0/08",
            "[2001:db8::]/32",
            "10.0.0.0:443/8",
            "fe80::1%eth0",
            "junk",
        ] {
            let validated = cidr_policy_issues(&[entry], &[]).is_empty();
            let parsed = crate::abuse::cidr::parse_entry(entry).is_ok();
            assert_eq!(
                validated, parsed,
                "'{entry}': validate={validated} runtime={parsed}"
            );
        }
    }

    #[test]
    fn a_plain_ip_trusted_proxy_is_still_accepted() {
        let yaml = "security:\n  key_encryption_key: \"".to_string()
            + &"ab".repeat(32)
            + "\"\nserver:\n  trusted_proxies: [\"10.0.0.1\", \"2001:db8::1\"]\n\
               storage:\n  data_dir: \"/tmp/hea-26-24b\"\n";
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        let issues = config.validate_all();
        assert!(
            !issues
                .iter()
                .any(|i| i.field.starts_with("server.trusted_proxies")),
            "a list of plain IPv4 and IPv6 addresses must be accepted: {issues:?}"
        );
    }

    #[test]
    fn trust_forwarded_proto_without_trusted_proxies_is_refused_in_production() {
        let yaml = "security:\n  key_encryption_key: \"".to_string()
            + &"ab".repeat(32)
            + "\"\nserver:\n  trust_forwarded_proto: true\n\
               storage:\n  data_dir: \"/tmp/hea-19-12\"\n";
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        let issues = config.validate_all();
        let hit = issues
            .iter()
            .find(|i| i.field == "server.trust_forwarded_proto")
            .unwrap_or_else(|| {
                panic!("trust_forwarded_proto with no trusted_proxies must be refused: {issues:?}")
            });
        assert!(
            hit.reason.contains("trusted_proxies"),
            "the refusal must name the key that fixes it; got: {}",
            hit.reason
        );
        assert!(config.validate().is_err(), "validate() must refuse it too");
    }

    #[test]
    fn trust_forwarded_proto_with_trusted_proxies_is_accepted() {
        let yaml = "security:\n  key_encryption_key: \"".to_string()
            + &"ab".repeat(32)
            + "\"\nserver:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"10.0.0.1\"]\n\
               storage:\n  data_dir: \"/tmp/hea-19-12b\"\n";
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        let issues = config.validate_all();
        assert!(
            !issues
                .iter()
                .any(|i| i.field == "server.trust_forwarded_proto"),
            "a proxy list makes the header trustworthy; got {issues:?}"
        );
    }

    #[test]
    fn empty_trusted_proxies_warning_is_deferred_not_logged_during_validation() {
        let server = ServerConfig {
            bind_address: "0.0.0.0".to_string(),
            trusted_proxies: Vec::new(),
            ..ServerConfig::default()
        };
        let warnings = super::deferred_server_warnings(&server);
        assert_eq!(warnings.len(), 1, "got: {warnings:?}");
        assert!(
            warnings[0].contains("trusted_proxies"),
            "got: {}",
            warnings[0]
        );

        let loopback = ServerConfig {
            bind_address: "127.0.0.1".to_string(),
            trusted_proxies: Vec::new(),
            ..ServerConfig::default()
        };
        assert_eq!(
            super::deferred_server_warnings(&loopback),
            [] as [std::string::String; 0]
        );
    }

    #[test]
    fn yaml_declares_dev_mode_true_only_on_explicit_true() {
        assert!(super::yaml_declares_dev_mode("dev_mode: true\n"));
        assert!(!super::yaml_declares_dev_mode("dev_mode: false\n"));
        assert!(!super::yaml_declares_dev_mode(
            "storage:\n  data_dir: \"/tmp/x\"\n"
        ));
    }

    #[test]
    fn omitted_security_block_keeps_documented_defaults() {
        let config = Config::from_yaml_str_unchecked(
            "storage:\n  data_dir: \"/tmp/hea-omitted-security\"\n",
        )
        .expect("config with no security: block parses");
        assert_eq!(
            config.security.jwks_rps_limit, 60,
            "JWKS/discovery rate limit must default to 60 rps, not 0, \
             when security: is absent"
        );
        assert!(
            config.security.reserved_slugs.iter().any(|s| s == "admin"),
            "reserved_slugs must keep its documented default list"
        );
        assert_eq!(
            config.security.slug_cooldown_days, 30,
            "slug_cooldown_days must default to 30"
        );
    }

    #[test]
    fn from_file_as_dev_preserves_configured_data_dir() {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().expect("temp config file");
        write!(
            f,
            "storage:\n  data_dir: \"/tmp/hea1805-regression\"\n  hot_tier_capacity: 100000\n"
        )
        .expect("write config");
        let config = Config::from_file_as_dev(f.path()).expect("dev config loads");
        assert!(config.dev_mode);
        assert!(
            !config.storage.fsync_enabled(true),
            "dev mode defaults fsync off"
        );
        assert_eq!(
            config.storage.data_dir, "/tmp/hea1805-regression",
            "configured data_dir must be preserved in dev mode"
        );
    }

    #[test]
    fn totp_and_webauthn_are_accepted() {
        let mut realms = std::collections::HashMap::new();
        realms.insert("default".to_string(), realm_with_mfa(&["totp", "webauthn"]));
        let result = validate_realm_auth_configs(Some(&realms));
        assert!(result.is_ok(), "expected Ok but got: {result:?}");
    }

    #[test]
    fn unknown_mfa_method_is_rejected() {
        let mut realms = std::collections::HashMap::new();
        realms.insert(
            "default".to_string(),
            realm_with_mfa(&["totp", "carrier_pigeon"]),
        );
        let result = validate_realm_auth_configs(Some(&realms));
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError but got: {result:?}");
        };
        assert_eq!(field, "realms.default.auth.mfa_methods");
        assert!(reason.contains("carrier_pigeon"), "{reason}");
    }

    fn methods(ms: &[&str]) -> Vec<String> {
        ms.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn shared_mfa_rule_refuses_unknown_methods() {
        let err = check_mfa_methods(&methods(&["carrier_pigeon"])).expect_err("unknown method");
        assert!(err.contains("carrier_pigeon"), "{err}");
    }

    #[test]
    fn shared_mfa_rule_refuses_sms() {
        let err = check_mfa_methods(&methods(&["totp", "sms"])).expect_err("sms was removed");
        assert!(err.contains("unknown MFA method 'sms'"), "{err}");
    }

    #[test]
    fn shared_mfa_rule_accepts_the_kept_methods() {
        assert_eq!(
            check_mfa_methods(&methods(&["totp", "webauthn", "email_otp"])),
            Ok(())
        );
    }

    #[test]
    fn global_auth_mfa_methods_with_an_unknown_method_is_refused() {
        let yaml = "security:\n  key_encryption_key: \"".to_string()
            + &"ab".repeat(32)
            + "\"\nauth:\n  mfa_methods: [\"carrier_pigeon\"]\n\
               storage:\n  data_dir: \"/tmp/ga-sms-global2\"\n";
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        let issues = config.validate_all();
        assert!(
            issues
                .iter()
                .any(|i| i.field == "auth.mfa_methods" && i.reason.contains("carrier_pigeon")),
            "an unknown global MFA method must be refused: {issues:?}"
        );
    }

    #[test]
    fn protected_resource_uri_must_be_https_outside_dev_mode() {
        let yaml = "realms:\n  acme:\n    protected_resources:\n      \
                    - resource_uri: \"http://rs.example.com/api\"\n        display_name: RS\n      \
                    - resource_uri: \"https://ok.example.com\"\n        display_name: OK\n      \
                    - resource_uri: \"http://127.0.0.1:9000/mcp\"\n        display_name: Local\n      \
                    - resource_uri: \"HTTP://upper.example.com\"\n        display_name: Upper\n";
        let mut cfg = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let fields = |cfg: &Config| -> Vec<String> {
            let mut f: Vec<String> = cfg
                .validate_all()
                .into_iter()
                .map(|i| i.field)
                .filter(|f| f.contains("protected_resources"))
                .collect();
            f.sort();
            f
        };
        cfg.dev_mode = false;
        assert_eq!(
            fields(&cfg),
            vec![
                "realms.acme.protected_resources[0].resource_uri".to_string(),
                "realms.acme.protected_resources[2].resource_uri".to_string(),
                "realms.acme.protected_resources[3].resource_uri".to_string(),
            ]
        );
        cfg.dev_mode = true;
        assert_eq!(fields(&cfg), Vec::<String>::new());
    }

    use crate::config::types::TokenYamlConfig;

    #[test]
    fn sec27_access_token_ttl_over_1h_is_rejected() {
        let token = TokenYamlConfig {
            access_token_ttl: Some("2h".to_string()),
            ..Default::default()
        };
        let result = validate_token(&token);
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError; got: {result:?}");
        };
        assert_eq!(field, "token.access_token_ttl");
        assert!(
            reason.contains("1 hour"),
            "reason should mention 1 hour: {reason}"
        );
    }

    #[test]
    fn sec27_refresh_token_ttl_over_30d_is_rejected() {
        let token = TokenYamlConfig {
            refresh_token_ttl: Some("31d".to_string()),
            ..Default::default()
        };
        let result = validate_token(&token);
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError; got: {result:?}");
        };
        assert_eq!(field, "token.refresh_token_ttl");
        assert!(
            reason.contains("30 days"),
            "reason should mention 30 days: {reason}"
        );
    }

    #[test]
    fn sec27_access_token_ttl_at_cap_is_accepted() {
        let token = TokenYamlConfig {
            access_token_ttl: Some("1h".to_string()),
            ..Default::default()
        };
        assert!(
            validate_token(&token).is_ok(),
            "TTL exactly at cap must be accepted"
        );
    }

    #[test]
    fn sec27_refresh_token_ttl_at_cap_is_accepted() {
        let token = TokenYamlConfig {
            refresh_token_ttl: Some("30d".to_string()),
            ..Default::default()
        };
        assert!(
            validate_token(&token).is_ok(),
            "TTL exactly at cap must be accepted"
        );
    }

    #[test]
    fn grace_period_negative_is_rejected() {
        let token = TokenYamlConfig {
            signing_key_rotation_grace_period: Some("-1h".to_string()),
            ..Default::default()
        };
        let result = validate_token(&token);
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError; got: {result:?}");
        };
        assert_eq!(field, "token.signing_key_rotation_grace_period");
        assert!(
            reason.contains("negative"),
            "reason should mention negative: {reason}"
        );
    }

    #[test]
    fn grace_period_unparseable_is_rejected() {
        let token = TokenYamlConfig {
            signing_key_rotation_grace_period: Some("not-a-duration".to_string()),
            ..Default::default()
        };
        let result = validate_token(&token);
        let Err(ConfigError::ValidationError { field, .. }) = result else {
            panic!("expected ValidationError; got: {result:?}");
        };
        assert_eq!(field, "token.signing_key_rotation_grace_period");
    }

    #[test]
    fn grace_period_over_30d_is_rejected() {
        let token = TokenYamlConfig {
            signing_key_rotation_grace_period: Some("31d".to_string()),
            ..Default::default()
        };
        let result = validate_token(&token);
        let Err(ConfigError::ValidationError { field, .. }) = result else {
            panic!("expected ValidationError; got: {result:?}");
        };
        assert_eq!(field, "token.signing_key_rotation_grace_period");
    }

    #[test]
    fn grace_period_valid_is_accepted() {
        let token = TokenYamlConfig {
            signing_key_rotation_grace_period: Some("24h".to_string()),
            ..Default::default()
        };
        assert!(
            validate_token(&token).is_ok(),
            "a 24h grace period must be accepted"
        );
    }

    #[test]
    fn sec27_per_realm_access_token_ttl_over_1h_is_rejected() {
        let mut realms = std::collections::HashMap::new();
        realms.insert(
            "default".to_string(),
            RealmYamlConfig {
                auth: Some(RealmAuthYaml {
                    token: Some(crate::config::types::RealmTokenYaml {
                        access_token_ttl: Some("2h".to_string()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let result = validate_realm_auth_configs(Some(&realms));
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError; got: {result:?}");
        };
        assert!(
            field.contains("access_token_ttl"),
            "field should mention access_token_ttl: {field}"
        );
        assert!(
            reason.contains("1 hour"),
            "reason should mention 1 hour: {reason}"
        );
    }

    #[test]
    fn sec27_validate_all_accumulates_ttl_cap_violations() {
        let token = TokenYamlConfig {
            access_token_ttl: Some("90m".to_string()),
            refresh_token_ttl: Some("45d".to_string()),
            ..Default::default()
        };
        let mut issues = Vec::new();
        validate_token_all(&token, &mut issues);
        assert!(
            issues.iter().any(|i| i.field == "token.access_token_ttl"),
            "expected access_token_ttl issue; got: {issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.field == "token.refresh_token_ttl"),
            "expected refresh_token_ttl issue; got: {issues:?}"
        );
    }

    #[test]
    fn sec29_enforce_nonces_false_rejected() {
        use crate::config::types::OidcYamlConfig;
        let oidc = OidcYamlConfig {
            enforce_nonces: Some(false),
            ..Default::default()
        };
        let result = validate_oidc(&oidc, true);
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError, got: {result:?}");
        };
        assert_eq!(field, "oidc.enforce_nonces");
        assert!(
            reason.contains("HEA-SEC-29"),
            "error must reference HEA-SEC-29; got: {reason}"
        );
    }

    #[test]
    fn sec29_enforce_nonces_true_accepted() {
        use crate::config::types::OidcYamlConfig;
        let oidc = OidcYamlConfig {
            enforce_nonces: Some(true),
            ..Default::default()
        };
        assert!(validate_oidc(&oidc, true).is_ok());
    }

    #[test]
    fn sec29_require_pkce_false_rejected() {
        use crate::config::types::OidcYamlConfig;
        let oidc = OidcYamlConfig {
            require_pkce_for_confidential_clients: Some(false),
            ..Default::default()
        };
        let result = validate_oidc(&oidc, true);
        let Err(ConfigError::ValidationError { field, reason }) = result else {
            panic!("expected ValidationError, got: {result:?}");
        };
        assert_eq!(field, "oidc.require_pkce_for_confidential_clients");
        assert!(
            reason.contains("HEA-SEC-29"),
            "error must reference HEA-SEC-29; got: {reason}"
        );
    }

    #[test]
    fn sec29_validate_oidc_all_collects_opt_out_violations() {
        use crate::config::types::OidcYamlConfig;
        let oidc = OidcYamlConfig {
            enforce_nonces: Some(false),
            require_pkce_for_confidential_clients: Some(false),
            ..Default::default()
        };
        let mut issues = Vec::new();
        validate_oidc_all(&oidc, true, &mut issues);
        assert!(
            issues.iter().any(|i| i.field == "oidc.enforce_nonces"),
            "expected enforce_nonces issue; got: {issues:?}"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.field == "oidc.require_pkce_for_confidential_clients"),
            "expected require_pkce_for_confidential_clients issue; got: {issues:?}"
        );
    }

    const PEPPER_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const PEPPER_HEX_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn security_with_pepper(pepper: Option<PepperYaml>) -> SecurityYaml {
        SecurityYaml {
            password: PasswordSecurityYaml {
                pepper,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn auth_password_costs_reach_the_base_credential_config() {
        let yaml = "\
storage:
  data_dir: \"/tmp/hea-20-12\"
auth:
  password_memory_cost: 131072
  password_time_cost: 4
";
        let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let resolved = config.base_credential_config(None);
        assert_eq!(
            resolved.memory_cost_kib, 131_072,
            "auth.password_memory_cost must set the base Argon2 memory cost"
        );
        assert_eq!(
            resolved.time_cost, 4,
            "auth.password_time_cost must set the base Argon2 time cost"
        );
    }

    #[test]
    fn auth_password_costs_absent_keeps_engine_defaults() {
        let yaml = "storage:\n  data_dir: \"/tmp/hea-20-12b\"\n";
        let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let resolved = config.base_credential_config(None);
        let default = crate::identity::CredentialConfig::default();
        assert_eq!(resolved.memory_cost_kib, default.memory_cost_kib);
        assert_eq!(resolved.time_cost, default.time_cost);
    }

    #[test]
    fn auth_password_time_cost_zero_is_refused() {
        let yaml = "\
storage:
  data_dir: \"/tmp/hea-20-12c\"
auth:
  password_time_cost: 0
";
        let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let issues = config.validate_all();
        assert!(
            issues.iter().any(|i| i.field == "auth.password_time_cost"
                && i.reason.contains("Argon2id rejects a zero iteration count")),
            "a zero Argon2 time cost must be refused by the algorithm-bounds check — the \
             OWASP floor is dev-mode-exempt, so this arm is the only one that covers it; \
             got: {issues:?}"
        );
    }

    #[test]
    fn argon2_costs_above_the_verifier_ceilings_are_refused() {
        let cases = [
            (
                "auth:\n  password_time_cost: 65\n",
                "auth.password_time_cost",
                "64",
            ),
            (
                "auth:\n  password_memory_cost: 1048577\n",
                "auth.password_memory_cost",
                "1048576",
            ),
            (
                "realms:\n  acme:\n    password_time_cost: 100\n",
                "realms.acme.password_time_cost",
                "64",
            ),
            (
                "realms:\n  acme:\n    password_memory_cost: 2097152\n",
                "realms.acme.password_memory_cost",
                "1048576",
            ),
        ];
        for dev in [false, true] {
            for (block, field, ceiling) in cases {
                let yaml = format!(
                    "{}storage:\n  data_dir: \"/tmp/hea-argon2-ceiling\"\n{block}",
                    if dev { "dev_mode: true\n" } else { "" }
                );
                let config = Config::from_yaml_str_unchecked(&yaml).expect("parse");
                let issues = config.validate_all();
                assert!(
                    issues
                        .iter()
                        .any(|i| i.field == field && i.reason.contains(ceiling)),
                    "dev={dev}: {field} above the ceiling must be refused naming {ceiling}; \
                     got: {issues:?}"
                );
            }
        }
    }

    #[test]
    fn argon2_costs_at_the_verifier_ceilings_are_accepted() {
        let yaml = "\
storage:
  data_dir: \"/tmp/hea-argon2-ceiling-ok\"
auth:
  password_memory_cost: 1048576
  password_time_cost: 64
realms:
  acme:
    password_memory_cost: 1048576
    password_time_cost: 64
";
        let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let issues: Vec<_> = config
            .validate_all()
            .into_iter()
            .filter(|i| i.field.contains("password_"))
            .collect();
        assert!(
            issues.is_empty(),
            "the ceilings are inclusive; got {issues:?}"
        );
    }

    #[test]
    fn auth_password_memory_cost_below_argon2_minimum_is_refused() {
        let yaml = "\
storage:
  data_dir: \"/tmp/hea-20-12d\"
auth:
  password_memory_cost: 4
";
        let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let issues = config.validate_all();
        assert!(
            issues.iter().any(|i| i.field == "auth.password_memory_cost"
                && i.reason
                    .contains("Argon2id rejects anything outside that range")),
            "an Argon2 memory cost below the algorithm minimum must be refused by the \
             algorithm-bounds check, not only by the dev-mode-exempt OWASP floor; \
             got: {issues:?}"
        );
    }

    #[test]
    fn resolve_pepper_absent_is_none() {
        let sec = SecurityYaml::default();
        assert!(sec.resolve_pepper().expect("valid").is_none());
    }

    #[test]
    fn resolve_pepper_active_only_wires_config() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 3,
            key_hex: PEPPER_HEX.to_string(),
            previous_version: None,
            previous_key_hex: None,
        }));
        let resolved = sec.resolve_pepper().expect("valid").expect("some");
        assert_eq!(resolved.active_version, 3);
        assert_eq!(resolved.active_key.as_bytes(), &[0x11u8; 32]);
        assert!(resolved.previous_version.is_none());
        assert!(resolved.previous_key.is_none());
    }

    #[test]
    fn resolve_pepper_rotation_pair_wires_both_keys() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 4,
            key_hex: PEPPER_HEX.to_string(),
            previous_version: Some(3),
            previous_key_hex: Some(PEPPER_HEX_2.to_string()),
        }));
        let resolved = sec.resolve_pepper().expect("valid").expect("some");
        assert_eq!(resolved.previous_version, Some(3));
        assert_eq!(
            resolved.previous_key.as_ref().expect("prev key").as_bytes(),
            &[0x22u8; 32]
        );
    }

    #[test]
    fn resolve_pepper_rejects_zero_key() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 1,
            key_hex: "0".repeat(64),
            previous_version: None,
            previous_key_hex: None,
        }));
        let err = sec.resolve_pepper().expect_err("zero key rejected");
        let msg = err.to_string();
        assert!(msg.contains("all-zero"), "unexpected error: {msg}");
    }

    #[test]
    fn kdf_admission_absent_resolves_to_core_count_default() {
        let sec = SecurityYaml::default();
        sec.validate_kdf_admission().expect("default is valid");
        let resolved = sec.resolve_kdf_gate();
        let expected_cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        assert_eq!(resolved.max_in_flight, expected_cores);
        assert_eq!(
            resolved.max_queue_wait,
            std::time::Duration::from_millis(250)
        );
        assert_eq!(resolved.retry_after, std::time::Duration::from_secs(1));
    }

    #[test]
    fn kdf_admission_rejects_zero_max_in_flight() {
        let mut sec = SecurityYaml::default();
        sec.password.kdf.max_in_flight = Some(0);
        let err = sec
            .validate_kdf_admission()
            .expect_err("zero bound rejected");
        assert!(
            err.to_string().contains("must be >= 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn kdf_admission_explicit_values_resolve_through() {
        let mut sec = SecurityYaml::default();
        sec.password.kdf.max_in_flight = Some(8);
        sec.password.kdf.max_queue_wait_ms = 100;
        sec.password.kdf.retry_after_seconds = 2;
        sec.validate_kdf_admission().expect("valid");
        let resolved = sec.resolve_kdf_gate();
        assert_eq!(resolved.max_in_flight, 8);
        assert_eq!(
            resolved.max_queue_wait,
            std::time::Duration::from_millis(100)
        );
        assert_eq!(resolved.retry_after, std::time::Duration::from_secs(2));
    }

    #[test]
    fn kdf_admin_gate_absent_resolves_to_small_default() {
        let sec = SecurityYaml::default();
        sec.validate_kdf_admission().expect("default is valid");
        let admin = sec.resolve_admin_kdf_gate();
        assert_eq!(
            admin.max_in_flight,
            crate::identity::DEFAULT_ADMIN_MAX_IN_FLIGHT
        );
        assert_eq!(
            admin.max_queue_wait,
            std::time::Duration::from_millis(crate::identity::DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS)
        );
        assert!(
            admin.max_queue_wait
                > std::time::Duration::from_millis(
                    sec.resolve_kdf_gate().max_queue_wait.as_millis() as u64
                ),
            "admin queue-wait must exceed the shared gate's"
        );
        assert_eq!(admin.retry_after, std::time::Duration::from_secs(1));
    }

    #[test]
    fn kdf_admin_queue_wait_explicit_and_zero_rejected() {
        let mut sec = SecurityYaml::default();
        sec.password.kdf.max_queue_wait_ms = 250;
        sec.password.kdf.admin_max_queue_wait_ms = Some(5_000);
        sec.validate_kdf_admission().expect("valid");
        assert_eq!(
            sec.resolve_admin_kdf_gate().max_queue_wait,
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            sec.resolve_kdf_gate().max_queue_wait,
            std::time::Duration::from_millis(250)
        );

        sec.password.kdf.admin_max_queue_wait_ms = Some(0);
        let err = sec
            .validate_kdf_admission()
            .expect_err("zero admin queue-wait rejected");
        assert!(
            err.to_string().contains("must be >= 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn kdf_admin_gate_rejects_zero_and_resolves_explicit() {
        let mut sec = SecurityYaml::default();
        sec.password.kdf.admin_max_in_flight = Some(0);
        let err = sec
            .validate_kdf_admission()
            .expect_err("zero admin bound rejected");
        assert!(
            err.to_string().contains("must be >= 1"),
            "unexpected error: {err}"
        );

        sec.password.kdf.admin_max_in_flight = Some(3);
        sec.password.kdf.max_in_flight = Some(16);
        sec.validate_kdf_admission().expect("valid");
        assert_eq!(sec.resolve_admin_kdf_gate().max_in_flight, 3);
        assert_eq!(sec.resolve_kdf_gate().max_in_flight, 16);
    }

    #[test]
    fn resolve_pepper_rejects_short_key() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 1,
            key_hex: "11".repeat(16),
            previous_version: None,
            previous_key_hex: None,
        }));
        let err = sec.resolve_pepper().expect_err("short key rejected");
        assert!(
            err.to_string().contains("at least 32 bytes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_pepper_rejects_non_hex_key() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 1,
            key_hex: "zz".repeat(32),
            previous_version: None,
            previous_key_hex: None,
        }));
        let err = sec.resolve_pepper().expect_err("non-hex rejected");
        assert!(err.to_string().contains("hex"), "unexpected error: {err}");
    }

    #[test]
    fn resolve_pepper_rejects_unpaired_previous_version() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 2,
            key_hex: PEPPER_HEX.to_string(),
            previous_version: Some(1),
            previous_key_hex: None,
        }));
        let err = sec
            .resolve_pepper()
            .expect_err("unpaired previous rejected");
        assert!(
            err.to_string().contains("previous_key_hex is required"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_pepper_rejects_previous_version_equal_to_active() {
        let sec = security_with_pepper(Some(PepperYaml {
            version: 2,
            key_hex: PEPPER_HEX.to_string(),
            previous_version: Some(2),
            previous_key_hex: Some(PEPPER_HEX_2.to_string()),
        }));
        let err = sec
            .resolve_pepper()
            .expect_err("colliding versions rejected");
        assert!(
            err.to_string().contains("differ from the active version"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn pepper_yaml_debug_redacts_keys() {
        let pepper = PepperYaml {
            version: 1,
            key_hex: PEPPER_HEX.to_string(),
            previous_version: Some(0),
            previous_key_hex: Some(PEPPER_HEX_2.to_string()),
        };
        let dbg = format!("{pepper:?}");
        assert!(!dbg.contains(PEPPER_HEX), "active key leaked: {dbg}");
        assert!(!dbg.contains(PEPPER_HEX_2), "previous key leaked: {dbg}");
        assert!(
            dbg.contains("[REDACTED]"),
            "expected redaction marker: {dbg}"
        );
    }

    #[test]
    fn security_yaml_debug_redacts_secret_key_material() {
        let sec = SecurityYaml {
            key_encryption_key: Some(PEPPER_HEX.to_string()),
            dpop_nonce_secret: Some(PEPPER_HEX_2.to_string()),
            ..SecurityYaml::default()
        };
        let dbg = format!("{sec:?}");
        assert!(
            !dbg.contains(PEPPER_HEX),
            "key_encryption_key leaked: {dbg}"
        );
        assert!(
            !dbg.contains(PEPPER_HEX_2),
            "dpop_nonce_secret leaked: {dbg}"
        );
        assert!(
            dbg.contains("[REDACTED]"),
            "expected redaction marker: {dbg}"
        );
        assert!(
            !dbg.contains("key_encryption_key: None"),
            "configured KEK must not render as None: {dbg}"
        );
    }

    #[test]
    fn config_from_yaml_parses_and_validates_pepper() {
        let ok_yaml = format!(
            "security:\n  password:\n    pepper:\n      version: 7\n      key_hex: \"{PEPPER_HEX}\"\n"
        );
        let mut cfg = Config::from_yaml_str_unchecked(&ok_yaml).expect("parse");
        cfg.dev_mode = true;
        cfg.validate().expect("valid pepper config validates");
        let resolved = cfg.security.resolve_pepper().expect("valid").expect("some");
        assert_eq!(resolved.active_version, 7);

        let bad_yaml =
            "security:\n  password:\n    pepper:\n      version: 1\n      key_hex: \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
        let mut bad_cfg = Config::from_yaml_str_unchecked(bad_yaml).expect("parse");
        bad_cfg.dev_mode = true;
        assert!(
            bad_cfg.validate().is_err(),
            "zero-key pepper must be rejected at Config::validate"
        );
    }

    #[test]
    fn valid_grant_types_does_not_contain_password_ropc() {
        assert!(
            !VALID_GRANT_TYPES.contains(&"password"),
            "SECURITY: 'password' (ROPC, RFC 6749 §4.3) must not appear in \
             VALID_GRANT_TYPES — remove it and use client_credentials or auth-code+PKCE instead"
        );
    }

    #[test]
    fn config_validates_application_id_token_signed_response_alg() {
        let yaml = |alg: &str| {
            format!(
                r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        redirect_uris: ["https://app.example.com/cb"]
        id_token_signed_response_alg: "{alg}"
"#
            )
        };
        let alg_issues = |alg: &str| {
            Config::from_yaml_str_unchecked(&yaml(alg))
                .expect("fixture parses")
                .validate_all()
                .into_iter()
                .filter(|issue| {
                    issue.field == "realms.myrealm.applications.my-app.id_token_signed_response_alg"
                })
                .count()
        };
        for ok in ["RS256", "EdDSA"] {
            assert_eq!(alg_issues(ok), 0, "{ok} must be accepted");
        }
        for bad in ["HS256", "none", "rs256", "ES256", ""] {
            assert_eq!(
                alg_issues(bad),
                1,
                "{bad:?} must be refused by `hearth config validate`, not first at reconcile"
            );
        }
    }

    #[test]
    fn config_refuses_require_pkce_false_for_a_public_application() {
        let yaml = |app: &str| {
            format!(
                r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        redirect_uris: ["https://app.example.com/cb"]
{app}
"#
            )
        };
        let pkce_issues = |app: &str| {
            Config::from_yaml_str_unchecked(&yaml(app))
                .expect("fixture parses")
                .validate_all()
                .into_iter()
                .filter(|issue| issue.field == "realms.myrealm.applications.my-app.require_pkce")
                .count()
        };
        let secret = "        confidential: true\n        client_secret: \"s3cr3t-s3cr3t\"\n";
        let jwks = "        jwks: {keys: [{kty: OKP, crv: Ed25519, x: \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}\n";
        assert_eq!(
            pkce_issues("        require_pkce: false"),
            1,
            "a public app"
        );
        assert_eq!(
            pkce_issues(&format!("{secret}        require_pkce: false")),
            0
        );
        assert_eq!(
            pkce_issues(&format!("{jwks}        require_pkce: false")),
            0
        );
        assert_eq!(pkce_issues("        require_pkce: true"), 0);
        assert_eq!(pkce_issues(""), 0);
    }

    #[test]
    fn config_rejects_ropc_password_grant_in_applications() {
        let yaml = r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        grant_types:
          - "password"
"#;
        let err = Config::from_yaml_str(yaml)
            .expect_err("ROPC 'password' grant must be rejected by config validation");
        let display = format!("{err}");
        assert!(
            display.contains("grant_types"),
            "error must name the grant_types field; got: {display}"
        );
        assert!(
            display.contains("password"),
            "error must name the rejected grant 'password'; got: {display}"
        );
    }

    #[test]
    fn config_rejects_ropc_password_grant_in_oauth_clients() {
        let yaml = r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
email:
  transport: smtp
  from: "noreply@example.com"
  smtp:
    host: "smtp.example.com"
    port: 587
realms:
  myrealm:
    oauth_clients:
      my-client:
        name: "My Client"
        grant_types:
          - "password"
"#;
        let err = Config::from_yaml_str(yaml)
            .expect_err("ROPC 'password' grant must be rejected via oauth_clients alias");
        let display = format!("{err}");
        assert!(
            display.contains("grant_types"),
            "error must name the grant_types field; got: {display}"
        );
        assert!(
            display.contains("password"),
            "error must name the rejected grant 'password'; got: {display}"
        );
    }

    #[test]
    fn config_accepts_client_credentials_grant() {
        let yaml = r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
email:
  transport: smtp
  from: "noreply@example.com"
  smtp:
    host: "smtp.example.com"
    port: 587
realms:
  myrealm:
    applications:
      my-service:
        name: "My Service"
        grant_types:
          - "client_credentials"
        confidential: true
        client_secret: "a-sufficiently-long-secret-value"
"#;
        Config::from_yaml_str(yaml)
            .expect("client_credentials grant must remain a valid configuration");
    }

    fn yaml_with_federation_provider(provider: &str) -> String {
        format!(
            r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
email:
  transport: smtp
  from: "noreply@example.com"
  smtp:
    host: "smtp.example.com"
    port: 587
realms:
  acme:
    federation:
      providers:
        corp:
{provider}"#
        )
    }

    fn saml_provider(idp_certificate_pem: Option<&str>) -> String {
        let mut out = String::from(concat!(
            "          type: saml\n",
            "          entity_id: \"https://idp.corp.example\"\n",
            "          sso_url: \"https://idp.corp.example/sso\"\n",
        ));
        if let Some(pem) = idp_certificate_pem {
            out.push_str(&format!("          idp_certificate_pem: {pem:?}\n"));
        }
        out
    }

    fn apple_provider(private_key_pem: &str) -> String {
        format!(
            concat!(
                "          type: apple\n",
                "          client_id: \"com.example.web\"\n",
                "          apple_team_id: \"A1B2C3D4E5\"\n",
                "          apple_key_id: \"ABCDE12345\"\n",
                "          apple_private_key_pem: {:?}\n",
            ),
            private_key_pem
        )
    }

    fn test_certificate_pem(name: &str) -> String {
        use crate::core::{Clock, SystemClock};
        use base64::Engine as _;
        let key = crate::identity::tokens::RsaSigningKey::generate(name, 365, SystemClock.now())
            .expect("key");
        let b64 = base64::engine::general_purpose::STANDARD.encode(key.cert_der());
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    fn federation_issue(yaml: &str, key: &str) -> Option<ValidationIssue> {
        let field = format!("realms.acme.federation.providers.corp.{key}");
        Config::from_yaml_str_unchecked(yaml)
            .expect("parse")
            .validate_all()
            .into_iter()
            .find(|i| i.field == field)
    }

    #[test]
    fn saml_idp_certificate_must_be_usable_at_load() {
        let yaml = yaml_with_federation_provider(&saml_provider(Some(
            "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
        )));
        let issue = federation_issue(&yaml, "idp_certificate_pem")
            .expect("an unusable IdP certificate must be reported at load");
        assert!(
            issue.reason.contains("'corp'") && issue.reason.contains("'acme'"),
            "the reason must name the IdP and the realm: {}",
            issue.reason
        );
        let err = Config::from_yaml_str(&yaml).expect_err("boot must fail closed");
        assert!(err.to_string().contains("idp_certificate_pem"), "{err}");
    }

    #[test]
    fn saml_idp_certificate_is_required() {
        let yaml = yaml_with_federation_provider(&saml_provider(None));
        let issue = federation_issue(&yaml, "idp_certificate_pem")
            .expect("a SAML connector without a certificate must be reported at load");
        assert!(issue.reason.contains("'corp'"), "{}", issue.reason);
    }

    #[test]
    fn saml_idp_certificate_bundle_is_accepted() {
        let bundle = format!(
            "{}{}",
            test_certificate_pem("old"),
            test_certificate_pem("new")
        );
        let yaml = yaml_with_federation_provider(&saml_provider(Some(&bundle)));
        assert!(
            federation_issue(&yaml, "idp_certificate_pem").is_none(),
            "a two-certificate bundle must be accepted"
        );
    }

    #[test]
    fn saml_idp_certificate_bundle_with_an_unusable_block_is_refused() {
        let bundle = format!(
            "{}-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
            test_certificate_pem("old")
        );
        let yaml = yaml_with_federation_provider(&saml_provider(Some(&bundle)));
        let issue = federation_issue(&yaml, "idp_certificate_pem")
            .expect("a bundle with an unusable block must be reported");
        assert!(
            issue.reason.contains("certificate 2 of 2"),
            "the reason must say which block: {}",
            issue.reason
        );
    }

    #[test]
    fn apple_private_key_must_be_a_usable_p256_key_at_load() {
        let garbage = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n";
        let yaml = yaml_with_federation_provider(&apple_provider(garbage));
        let issue = federation_issue(&yaml, "apple_private_key_pem")
            .expect("an unusable Apple key must be reported at load");
        assert!(
            issue.reason.contains("'corp'") && issue.reason.contains("'acme'"),
            "{}",
            issue.reason
        );
        assert!(
            !issue.reason.contains("bm90IGEga2V5"),
            "the reason must not echo key material: {}",
            issue.reason
        );

        use base64::Engine as _;
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .expect("generate");
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        let yaml = yaml_with_federation_provider(&apple_provider(&pem));
        assert!(
            federation_issue(&yaml, "apple_private_key_pem").is_none(),
            "a real P-256 PKCS#8 key must be accepted"
        );
    }

    #[test]
    fn zero_connection_budgets_are_refused() {
        let mut config = Config::dev();
        config.operational.header_read_timeout_secs = 0;
        config.operational.tls_handshake_timeout_secs = 0;
        let fields: Vec<String> = config.validate_all().into_iter().map(|i| i.field).collect();
        for field in [
            "operational.header_read_timeout_secs",
            "operational.tls_handshake_timeout_secs",
        ] {
            assert!(
                fields.iter().any(|f| f == field),
                "{field} = 0 must be refused; issues: {fields:?}"
            );
        }
    }

    #[test]
    fn a_zero_write_limit_is_refused_and_the_default_is_32() {
        assert_eq!(Config::dev().storage.max_writes_in_flight, 32);
        let mut config = Config::dev();
        config.storage.max_writes_in_flight = 0;
        let fields: Vec<String> = config.validate_all().into_iter().map(|i| i.field).collect();
        assert!(
            fields.iter().any(|f| f == "storage.max_writes_in_flight"),
            "storage.max_writes_in_flight = 0 must be refused; issues: {fields:?}"
        );
    }

    #[test]
    fn a_zero_user_create_bound_or_queue_wait_is_refused() {
        let mut config = Config::dev();
        config.operational.user_create.max_in_flight = 0;
        config.operational.user_create.max_queue_wait_ms = 0;
        let fields: Vec<String> = config.validate_all().into_iter().map(|i| i.field).collect();
        for field in [
            "operational.user_create.max_in_flight",
            "operational.user_create.max_queue_wait_ms",
        ] {
            assert!(
                fields.iter().any(|f| f == field),
                "{field} = 0 must be refused; issues: {fields:?}"
            );
        }
    }

    #[test]
    fn operational_user_create_parses_and_resolves() {
        let yaml = "operational:\n  user_create:\n    max_in_flight: 8\n    \
                    max_queue_wait_ms: 40\n    retry_after_secs: 5\n";
        let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
        let gate = config.operational.user_create.resolve();
        assert_eq!(gate.max_in_flight, 8);
        assert_eq!(gate.max_queue_wait, std::time::Duration::from_millis(40));
        assert_eq!(gate.retry_after, std::time::Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_hearth_kek_is_refused_by_validation() {
        use std::os::unix::ffi::OsStrExt;
        std::env::set_var(
            "HEARTH_KEK",
            std::ffi::OsStr::from_bytes(&[0xff, 0xfe, 0x41]),
        );
        let issues = Config::from_yaml_str_unchecked("{}")
            .expect("parse")
            .validate_all();
        std::env::remove_var("HEARTH_KEK");
        assert!(
            issues
                .iter()
                .any(|i| i.field == "security.key_encryption_key" && i.reason.contains("UTF-8")),
            "a HEARTH_KEK that is not valid UTF-8 must be reported; got {issues:?}"
        );
    }

    fn email_transport_issues(config: &Config) -> Vec<ValidationIssue> {
        config
            .validate_all()
            .into_iter()
            .filter(|i| i.field == "email.transport")
            .collect()
    }

    #[test]
    fn log_transport_is_refused_in_production_with_no_realms_declared() {
        let config = Config::from_yaml_str_unchecked("{}").expect("parse");
        assert!(!config.dev_mode);
        let issues = email_transport_issues(&config);
        assert!(
            issues.iter().any(|i| i.reason.contains("system realm")),
            "the default `log` transport must be refused in production even with no \
             realms declared — admin password-reset mail is silently dropped; got {issues:?}"
        );
    }

    #[test]
    fn the_explicit_opt_in_allows_log_transport_in_production() {
        let config = Config::from_yaml_str_unchecked(
            "email:\n  transport: log\n  allow_log_transport_in_production: true\n",
        )
        .expect("the opt-in key must parse");
        let issues = email_transport_issues(&config);
        assert!(
            issues.is_empty(),
            "the opt-in must lift the refusal; got {issues:?}"
        );
    }

    #[test]
    fn log_transport_stays_allowed_in_dev_mode() {
        let config = Config::dev();
        let issues = email_transport_issues(&config);
        assert!(
            issues.is_empty(),
            "dev mode keeps the log transport; got {issues:?}"
        );
    }

    #[test]
    fn a_real_transport_needs_no_opt_in() {
        let config = Config::from_yaml_str_unchecked(
            "email:\n  transport: smtp\n  from: auth@example.com\n  smtp:\n    host: mail.example.com\n    port: 587\n",
        )
        .expect("parse");
        let issues = email_transport_issues(&config);
        assert!(
            issues.is_empty(),
            "smtp must not trip the log-transport rule; got {issues:?}"
        );
    }

    #[test]
    fn the_connection_budgets_have_safe_defaults() {
        let config = Config::from_yaml_str_unchecked("{}").expect("empty config parses");
        assert_eq!(config.operational.header_read_timeout_secs, 10);
        assert_eq!(config.operational.tls_handshake_timeout_secs, 10);
        assert_eq!(config.operational.max_connections_per_ip, 64);
        assert_eq!(config.operational.http2_keepalive_interval_secs, 30);
    }
}
