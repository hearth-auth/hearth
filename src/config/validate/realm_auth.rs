use crate::config::types::{
    parse_duration_to_micros, RealmAuthYaml, RealmTokenYaml, RealmYamlConfig, ValidationIssue,
};

use super::{
    check_mfa_methods, validate_webauthn_preference, ACCESS_TOKEN_TTL_MAX_MICROS,
    ACCESS_TOKEN_TTL_WARN_MICROS, REFRESH_TOKEN_TTL_MAX_MICROS, REFRESH_TOKEN_TTL_WARN_MICROS,
    VALID_AUTH_METHODS,
};

pub(super) fn validate_realm_auth_configs_all(
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (name, cfg) in realms {
        let token = cfg.auth.as_ref().and_then(|auth| auth.token.as_ref());
        for (key, ttl) in [
            ("session_ttl", cfg.session_ttl.as_ref()),
            (
                "auth.token.magic_link_ttl",
                token.and_then(|t| t.magic_link_ttl.as_ref()),
            ),
            (
                "auth.token.set_password_token_ttl",
                token.and_then(|t| t.set_password_token_ttl.as_ref()),
            ),
            (
                "auth.token.device_code_ttl",
                token.and_then(|t| t.device_code_ttl.as_ref()),
            ),
        ] {
            check_duration(&format!("realms.{name}.{key}"), ttl, issues);
        }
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
        validate_realm_auth_methods(name, auth, issues);
        if let Some(token) = &auth.token {
            validate_realm_token_ttls(name, token, issues);
        }
        validate_realm_lockout_and_registration(name, auth, issues);
    }
}

pub(super) fn check_duration(
    field: &str,
    value: Option<&String>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(Err(reason)) = value.map(|text| parse_duration_to_micros(text)) {
        issues.push(ValidationIssue {
            field: field.to_string(),
            reason,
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
    }
}

fn validate_realm_token_ttls(
    name: &str,
    token: &RealmTokenYaml,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(ttl) = &token.access_token_ttl {
        match parse_duration_to_micros(ttl) {
            Err(_) => issues.push(ValidationIssue {
                field: format!("realms.{name}.auth.token.access_token_ttl"),
                reason: "invalid duration format".to_string(),
            }),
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
                    reason: "refresh token TTL must not exceed 30 days (HEA-SEC-27)".to_string(),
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

fn validate_realm_lockout_and_registration(
    name: &str,
    auth: &RealmAuthYaml,
    issues: &mut Vec<ValidationIssue>,
) {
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
