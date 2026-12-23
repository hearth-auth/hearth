use std::collections::HashMap;

use super::{parse_duration_to_micros, RealmYamlConfig};
use crate::identity::email::{validate_email_template, EmailTemplateBody, LocalizedEmailTemplate};
use crate::identity::BreachCheckConfig;
use crate::rbac::RegistryError;

const EMAIL_CODE_TTL_MAX_SECS: u64 = 3_600;
const EMAIL_CODE_ATTEMPTS_MAX: u32 = 10;

pub(super) struct RealmFileSettings {
    pub mfa_required_roles: Option<Vec<String>>,
    pub email_code_ttl_secs: Option<u64>,
    pub email_code_max_attempts: Option<u32>,
    pub breach_check: BreachCheckConfig,
    pub email_templates: HashMap<String, LocalizedEmailTemplate>,
    pub logo_file: Option<String>,
    pub primary_color: Option<String>,
}

impl RealmFileSettings {
    pub(super) fn of(realm: &RealmYamlConfig, errors: &mut Vec<RegistryError>) -> Self {
        let auth = realm.auth.as_ref();
        let web = realm.web.as_ref();
        let email_code = auth.and_then(|a| a.email_code.as_ref());

        let mfa_required_roles = auth.and_then(|a| a.mfa_required_roles.clone());
        if mfa_required_roles
            .iter()
            .flatten()
            .any(|role| role.trim().is_empty())
        {
            errors.push(invalid(
                "auth.mfa_required_roles",
                "",
                "a role name must not be empty",
            ));
        }

        let email_templates = realm
            .email
            .as_ref()
            .map(|e| e.templates.clone())
            .unwrap_or_default();
        for (kind, template) in &email_templates {
            check_email_template(kind, template, errors);
        }

        let primary_color = web.and_then(|w| w.primary_color.clone());
        if let Some(color) = primary_color.as_deref().filter(|c| !is_hex_color(c)) {
            errors.push(invalid(
                "web.primary_color",
                color,
                "must be a CSS hex color, #RGB or #RRGGBB",
            ));
        }

        Self {
            mfa_required_roles,
            email_code_ttl_secs: email_code
                .and_then(|c| c.ttl.as_deref())
                .and_then(|ttl| email_code_ttl_secs(ttl, errors)),
            email_code_max_attempts: email_code
                .and_then(|c| c.max_attempts)
                .and_then(|n| email_code_max_attempts(n, errors)),
            breach_check: BreachCheckConfig {
                enabled: auth
                    .and_then(|a| a.password_policy.as_ref())
                    .and_then(|p| p.breach_check)
                    .unwrap_or(true),
                ..BreachCheckConfig::default()
            },
            email_templates,
            logo_file: web.and_then(|w| w.logo_file.clone()),
            primary_color,
        }
    }
}

fn invalid(field: &str, value: &str, reason: &str) -> RegistryError {
    RegistryError::InvalidRealmConfigField {
        field: field.to_string(),
        value: value.to_string(),
        reason: reason.to_string(),
    }
}

fn email_code_ttl_secs(ttl: &str, errors: &mut Vec<RegistryError>) -> Option<u64> {
    let secs = parse_duration_to_micros(ttl)
        .ok()
        .and_then(|micros| u64::try_from(micros / 1_000_000).ok())
        .filter(|secs| (1..=EMAIL_CODE_TTL_MAX_SECS).contains(secs));
    if secs.is_none() {
        errors.push(invalid(
            "auth.email_code.ttl",
            ttl,
            "must be a duration from \"1s\" to \"1h\"",
        ));
    }
    secs
}

fn email_code_max_attempts(attempts: u32, errors: &mut Vec<RegistryError>) -> Option<u32> {
    if (1..=EMAIL_CODE_ATTEMPTS_MAX).contains(&attempts) {
        return Some(attempts);
    }
    errors.push(invalid(
        "auth.email_code.max_attempts",
        &attempts.to_string(),
        "must be from 1 to 10",
    ));
    None
}

fn is_hex_color(color: &str) -> bool {
    color
        .strip_prefix('#')
        .is_some_and(|hex| matches!(hex.len(), 3 | 6) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn required_link(kind: &str) -> Option<&'static str> {
    match kind {
        "verification" => Some("{{verification_url}}"),
        "password_reset" => Some("{{reset_url}}"),
        "invitation" => Some("{{accept_url}}"),
        _ => None,
    }
}

fn check_email_template(
    kind: &str,
    template: &LocalizedEmailTemplate,
    errors: &mut Vec<RegistryError>,
) {
    check_email_template_body(kind, "default", &template.default, errors);
    for (locale, body) in &template.locales {
        check_email_template_body(kind, &format!("locales.{locale}"), body, errors);
    }
}

fn check_email_template_body(
    kind: &str,
    place: &str,
    body: &EmailTemplateBody,
    errors: &mut Vec<RegistryError>,
) {
    for (part, text, carries_link) in [
        ("subject", &body.subject, false),
        ("html_body", &body.html_body, true),
        ("text_body", &body.text_body, true),
    ] {
        let Some(text) = text else { continue };
        let field = format!("email.templates.{kind}.{place}.{part}");
        if let Err(e) = validate_email_template(kind, text) {
            errors.push(invalid(&field, text, &e.to_string()));
        } else if let Some(link) =
            required_link(kind).filter(|link| carries_link && !text.contains(link))
        {
            errors.push(invalid(
                &field,
                text,
                &format!("must contain {link}, or the mail has no link to follow"),
            ));
        }
    }
}
