use crate::config::types::{BackupSecurityYaml, Config, ValidationIssue};
use crate::telemetry::ObservabilityConfig;

use super::{
    config_error_to_issue, is_loopback_str, validate_argon2_ceilings, validate_argon2_costs_all,
    validate_auth_password_costs, validate_cidr_policies, validate_cluster_all,
    validate_passkey_prompt_interval, validate_trusted_proxies, validate_webauthn_preference,
    DEMO_FORBIDDEN_IN_PROD, KEK_REQUIRED_IN_PROD, TLS_REQUIRED_IN_PROD,
};

const MAX_TIMEOUT_SECS: u64 = 36_500 * 86_400;

impl Config {
    fn validate_captcha(&self, issues: &mut Vec<ValidationIssue>) {
        let Some(captcha) = &self.security.captcha else {
            return;
        };
        let mut refuse = |field: &str, reason: &str| {
            issues.push(ValidationIssue {
                field: format!("security.captcha.turnstile{field}"),
                reason: reason.to_string(),
            });
        };
        let Some(turnstile) = &captcha.turnstile else {
            return refuse(
                "",
                "is required with provider: turnstile: it holds the site key and the secret key",
            );
        };
        if turnstile.site_key.trim().is_empty() {
            refuse(".site_key", "must not be empty");
        }
        if turnstile.secret_key.is_none() && turnstile.secret().is_none() {
            refuse(
                ".secret_key",
                "is required, here or in HEARTH_TURNSTILE_SECRET_KEY: without it every \
                 challenge fails",
            );
        }
    }

    pub(super) fn validate_server_and_storage(&self, issues: &mut Vec<ValidationIssue>) {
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
        for (name, sha256) in &self.security.backup.tokens {
            if let Err(reason) = BackupSecurityYaml::token_hash(name, sha256) {
                issues.push(ValidationIssue {
                    field: format!("security.backup.tokens.{name}"),
                    reason: reason.to_string(),
                });
            }
        }

        self.validate_captcha(issues);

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
    }

    pub(super) fn validate_observability_and_limits(&self, issues: &mut Vec<ValidationIssue>) {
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
        let ops = &self.operational;
        for (key, seconds) in [
            ("request_timeout_secs", ops.request_timeout_secs),
            ("shutdown_timeout_secs", ops.shutdown_timeout_secs),
            ("header_read_timeout_secs", ops.header_read_timeout_secs),
            ("tls_handshake_timeout_secs", ops.tls_handshake_timeout_secs),
            (
                "http2_keepalive_interval_secs",
                ops.http2_keepalive_interval_secs,
            ),
        ] {
            if seconds > MAX_TIMEOUT_SECS {
                issues.push(ValidationIssue {
                    field: format!("operational.{key}"),
                    reason: "must be at most 100 years".to_string(),
                });
            }
        }
        if self.operational.max_connections == 0 {
            issues.push(ValidationIssue {
                field: "operational.max_connections".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.operational.max_restore_upload_mb == 0 {
            issues.push(ValidationIssue {
                field: "operational.max_restore_upload_mb".to_string(),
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
    }

    pub(super) fn validate_onboarding_and_security(&self, issues: &mut Vec<ValidationIssue>) {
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

        validate_trusted_proxies(&self.server, issues);
        validate_cluster_all(
            self.cluster.as_ref(),
            self.operational.request_timeout_secs,
            issues,
        );
        validate_cidr_policies(self.realms.as_ref(), issues);
        validate_argon2_costs_all(&self.auth, self.realms.as_ref(), self.dev_mode, issues);

        if let Err(e) = self.security.resolve_pepper() {
            issues.push(config_error_to_issue(&e));
        }
        if let Err(e) = self.security.validate_kdf_admission() {
            issues.push(config_error_to_issue(&e));
        }
        if let Err(e) = self.security.validate_device_cookies() {
            issues.push(config_error_to_issue(&e));
        }
        if let Err(e) = self.security.login_providers.policy() {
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

        if let Some(days) = self.security.system_realm_audit_retention_days {
            if days > crate::identity::realm_limits::MAX_DAYS {
                issues.push(ValidationIssue {
                    field: "security.system_realm_audit_retention_days".to_string(),
                    reason: format!(
                        "must be at most {}, got {days}; 0 keeps audit events for ever",
                        crate::identity::realm_limits::MAX_DAYS
                    ),
                });
            }
        }

        validate_auth_password_costs(&self.auth, issues);
        validate_argon2_ceilings(&self.auth, issues);
        validate_webauthn_preference(
            "auth.webauthn_resident_key",
            self.auth.webauthn_resident_key.as_deref(),
            issues,
        );
        validate_webauthn_preference(
            "auth.webauthn_user_verification",
            self.auth.webauthn_user_verification.as_deref(),
            issues,
        );
        validate_passkey_prompt_interval(
            "auth.passkey_prompt_interval_days",
            self.auth.passkey_prompt_interval_days,
            issues,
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
    }
}
