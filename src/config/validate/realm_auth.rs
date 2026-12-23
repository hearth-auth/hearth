use crate::config::types::{
    parse_duration_to_micros, RealmAuthYaml, RealmTokenYaml, RealmYamlConfig, ValidationIssue,
};

use super::{
    check_mfa_methods, validate_webauthn_preference, ACCESS_TOKEN_TTL_MAX_MICROS,
    ACCESS_TOKEN_TTL_WARN_MICROS, REFRESH_TOKEN_TTL_MAX_MICROS, REFRESH_TOKEN_TTL_WARN_MICROS,
    VALID_AUTH_METHODS,
};

const HUNDRED_YEARS_IN_DAYS: u32 = 36_500;

pub(super) fn validate_realm_auth_configs_all(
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
        validate_realm_audit_retention(name, cfg, issues);
        let Some(auth) = &cfg.auth else { continue };
        validate_realm_auth_methods(name, auth, issues);
        if let Some(token) = &auth.token {
            validate_realm_token_ttls(name, token, issues);
        }
        validate_realm_registration(name, auth, issues);
    }
}

fn validate_realm_audit_retention(
    name: &str,
    cfg: &RealmYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    let days = cfg.audit.as_ref().and_then(|audit| audit.retention_days);
    if let Some(days) = days.filter(|days| *days > HUNDRED_YEARS_IN_DAYS) {
        issues.push(ValidationIssue {
            field: format!("realms.{name}.audit.retention_days"),
            reason: format!(
                "must be at most {HUNDRED_YEARS_IN_DAYS}, got {days}; \
                 0 keeps audit events for ever"
            ),
        });
    }
}

fn validate_realm_auth_methods(
    name: &str,
    auth: &RealmAuthYaml,
    issues: &mut Vec<ValidationIssue>,
) {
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
        if pp
            .max_age_days
            .is_some_and(|days| days > HUNDRED_YEARS_IN_DAYS)
        {
            issues.push(ValidationIssue {
                field: format!("realms.{name}.auth.password_policy.max_age_days"),
                reason: "must be at most 100 years".to_string(),
            });
        }
    }
}

fn validate_realm_token_ttls(
    name: &str,
    token: &RealmTokenYaml,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(ttl) = &token.access_token_ttl {
        match parse_duration_to_micros(ttl) {
            Ok(micros) if micros > ACCESS_TOKEN_TTL_MAX_MICROS => {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.auth.token.access_token_ttl"),
                    reason: "access token TTL must not exceed 1 hour (HEA-SEC-27)".to_string(),
                });
            }
            Ok(micros) if micros > ACCESS_TOKEN_TTL_WARN_MICROS => {
                tracing::warn!(
                    field = format!("realms.{name}.auth.token.access_token_ttl"),
                    "access token TTL exceeds 15 minutes (HEA-SEC-27)"
                );
            }
            _ => {}
        }
    }
    if let Some(ttl) = &token.refresh_token_ttl {
        match parse_duration_to_micros(ttl) {
            Ok(micros) if micros > REFRESH_TOKEN_TTL_MAX_MICROS => {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.auth.token.refresh_token_ttl"),
                    reason: "refresh token TTL must not exceed 30 days (HEA-SEC-27)".to_string(),
                });
            }
            Ok(micros) if micros > REFRESH_TOKEN_TTL_WARN_MICROS => {
                tracing::warn!(
                    field = format!("realms.{name}.auth.token.refresh_token_ttl"),
                    "refresh token TTL exceeds 24 hours (HEA-SEC-27)"
                );
            }
            _ => {}
        }
    }
}

fn validate_realm_registration(
    name: &str,
    auth: &RealmAuthYaml,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(reg) = &auth.registration {
        if matches!(
            reg.mode,
            crate::config::types::RegistrationModeYaml::DomainRestricted
        ) {
            let missing = reg.allowed_domains.as_ref().is_none_or(Vec::is_empty);
            if missing {
                issues.push(ValidationIssue {
                    field: format!("realms.{name}.auth.registration.allowed_domains"),
                    reason: "mode = domain_restricted requires a non-empty allowed_domains list"
                        .to_string(),
                });
            }
        }
    }
}
