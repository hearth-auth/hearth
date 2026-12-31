use unicode_normalization::UnicodeNormalization;

use crate::identity::error::IdentityError;
use crate::identity::types::PasswordPolicy;

fn is_reverse_dns_scheme(scheme: &str) -> bool {
    let parts: Vec<&str> = scheme.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let tld = parts[0];
    tld.len() >= 2 && tld.len() <= 6 && tld.chars().all(|c| c.is_ascii_lowercase())
}

const MAX_EMAIL_LENGTH: usize = 254;

const MAX_DISPLAY_NAME_LENGTH: usize = 256;

const MAX_PASSWORD_LENGTH: usize = 1024;

pub(crate) const MIN_PASSWORD_LENGTH_FLOOR: usize = 12;

const MAX_CLIENT_NAME_LENGTH: usize = 256;

const MAX_REDIRECT_URI_LENGTH: usize = 2048;

pub(crate) fn validate_email(email: &str) -> Result<String, IdentityError> {
    let normalized: String = email.trim().nfc().collect::<String>().to_lowercase();

    if normalized.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "email must not be empty".to_string(),
        });
    }

    if contains_null_or_control(&normalized) {
        return Err(IdentityError::InvalidInput {
            reason: "email must not contain null bytes or control characters".to_string(),
        });
    }

    if normalized.contains(':') {
        return Err(IdentityError::InvalidInput {
            reason: "email must not contain ':'".to_string(),
        });
    }

    if normalized.len() > MAX_EMAIL_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!("email exceeds maximum length of {MAX_EMAIL_LENGTH} characters"),
        });
    }

    let at_pos = normalized
        .find('@')
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: "email must contain '@'".to_string(),
        })?;

    let local = &normalized[..at_pos];
    let domain = &normalized[at_pos + 1..];

    if local.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "email local part must not be empty".to_string(),
        });
    }

    if domain.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "email domain must not be empty".to_string(),
        });
    }

    if !domain.contains('.') {
        return Err(IdentityError::InvalidInput {
            reason: "email domain must contain '.'".to_string(),
        });
    }

    if normalized.matches('@').count() > 1 {
        return Err(IdentityError::InvalidInput {
            reason: "email must contain exactly one '@'".to_string(),
        });
    }

    Ok(normalized)
}

pub(crate) fn validate_display_name(name: &str) -> Result<String, IdentityError> {
    let normalized: String = name.trim().nfc().collect();

    if normalized.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "display name must not be empty".to_string(),
        });
    }

    if normalized.contains('\0') {
        return Err(IdentityError::InvalidInput {
            reason: "display name must not contain null bytes".to_string(),
        });
    }

    if normalized.len() > MAX_DISPLAY_NAME_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "display name exceeds maximum length of {MAX_DISPLAY_NAME_LENGTH} characters"
            ),
        });
    }

    Ok(normalized)
}

pub(crate) fn validate_name_part(name: &str, field: &str) -> Result<String, IdentityError> {
    let normalized: String = name.trim().nfc().collect();

    if normalized.contains('\0') {
        return Err(IdentityError::InvalidInput {
            reason: format!("{field} must not contain null bytes"),
        });
    }

    if normalized.len() > MAX_DISPLAY_NAME_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "{field} exceeds maximum length of {MAX_DISPLAY_NAME_LENGTH} characters"
            ),
        });
    }

    Ok(normalized)
}

pub(crate) fn validate_password_floor(password_bytes: &[u8]) -> Result<(), IdentityError> {
    if password_bytes.len() < MIN_PASSWORD_LENGTH_FLOOR {
        return Err(IdentityError::InvalidInput {
            reason: format!("password must be at least {MIN_PASSWORD_LENGTH_FLOOR} characters"),
        });
    }
    Ok(())
}

pub(crate) fn validate_password_against_policy(
    password_bytes: &[u8],
    policy: &PasswordPolicy,
    username: Option<&str>,
    email: Option<&str>,
) -> Result<(), IdentityError> {
    let effective_min = policy
        .min_length
        .unwrap_or(0)
        .max(MIN_PASSWORD_LENGTH_FLOOR);
    if password_bytes.len() < effective_min {
        return Err(IdentityError::InvalidInput {
            reason: format!("password must be at least {effective_min} characters"),
        });
    }
    let as_str = std::str::from_utf8(password_bytes).map_err(|_| IdentityError::InvalidInput {
        reason: "password must be valid UTF-8".to_string(),
    })?;
    if matches!(policy.require_uppercase, Some(true))
        && !as_str.chars().any(|c| c.is_ascii_uppercase())
    {
        return Err(IdentityError::InvalidInput {
            reason: "password must contain an uppercase letter".to_string(),
        });
    }
    if matches!(policy.require_number, Some(true)) && !as_str.chars().any(|c| c.is_ascii_digit()) {
        return Err(IdentityError::InvalidInput {
            reason: "password must contain a digit".to_string(),
        });
    }
    if matches!(policy.require_special, Some(true))
        && !as_str.chars().any(|c| !c.is_ascii_alphanumeric())
    {
        return Err(IdentityError::InvalidInput {
            reason: "password must contain a special character".to_string(),
        });
    }
    let pw_lower = as_str.to_lowercase();
    if matches!(policy.not_username, Some(true)) {
        if let Some(uname) = username {
            let uname_lower = uname.to_lowercase();
            if !uname_lower.is_empty()
                && (pw_lower == uname_lower || pw_lower.contains(uname_lower.as_str()))
            {
                return Err(IdentityError::InvalidInput {
                    reason: "password must not contain or match your username".to_string(),
                });
            }
        }
    }
    if matches!(policy.not_email, Some(true)) {
        if let Some(addr) = email {
            let addr_lower = addr.to_lowercase();
            let local_lower = addr_lower
                .split('@')
                .next()
                .unwrap_or(&addr_lower)
                .to_string();
            if !local_lower.is_empty()
                && (pw_lower == addr_lower
                    || pw_lower.contains(addr_lower.as_str())
                    || pw_lower.contains(local_lower.as_str()))
            {
                return Err(IdentityError::InvalidInput {
                    reason: "password must not contain or match your email address".to_string(),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_password_length(password_bytes: &[u8]) -> Result<(), IdentityError> {
    if password_bytes.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "password must not be empty".to_string(),
        });
    }
    if password_bytes.len() > MAX_PASSWORD_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!("password exceeds maximum length of {MAX_PASSWORD_LENGTH} bytes"),
        });
    }
    Ok(())
}

pub(crate) fn validate_client_name(name: &str) -> Result<String, IdentityError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "client name must not be empty".to_string(),
        });
    }
    if trimmed.len() > MAX_CLIENT_NAME_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "client name exceeds maximum length of {MAX_CLIENT_NAME_LENGTH} characters"
            ),
        });
    }
    Ok(trimmed.to_string())
}

const MAX_AGENT_ENDPOINT_URL_LENGTH: usize = 2048;

pub(crate) fn agent_endpoint_url(url: Option<&str>) -> Result<Option<String>, IdentityError> {
    match url {
        None | Some("") => Ok(None),
        Some(url) => {
            validate_agent_endpoint_url(url)?;
            Ok(Some(url.to_string()))
        }
    }
}

fn validate_agent_endpoint_url(url: &str) -> Result<(), IdentityError> {
    let invalid = |reason: &str| IdentityError::InvalidInput {
        reason: format!("endpoint_url {reason}"),
    };
    if url.len() > MAX_AGENT_ENDPOINT_URL_LENGTH {
        return Err(invalid(&format!(
            "exceeds maximum length of {MAX_AGENT_ENDPOINT_URL_LENGTH} characters"
        )));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("must not contain whitespace or control characters"));
    }
    let rest = url
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .and_then(|_| url.get(8..))
        .ok_or_else(|| invalid("must be an absolute https URL"))?;
    if url.contains('#') {
        return Err(invalid("must not contain a fragment"));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid("must name a host and no user information"));
    }
    Ok(())
}

pub(crate) fn loopback_redirect(uri: &str) -> Option<(&'static str, &str)> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let host = ["localhost", "127.0.0.1", "[::1]"]
        .into_iter()
        .find(|host| rest.starts_with(host))?;
    let after_host = &rest[host.len()..];
    let path = match after_host.strip_prefix(':') {
        None => after_host,
        Some(port) => port.trim_start_matches(|c: char| c.is_ascii_digit()),
    };
    (path.is_empty() || path.starts_with(['/', '?'])).then_some((host, path))
}

pub(crate) fn validate_redirect_uri(uri: &str) -> Result<(), IdentityError> {
    if uri.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "redirect URI must not be empty".to_string(),
        });
    }
    if uri.len() > MAX_REDIRECT_URI_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "redirect URI exceeds maximum length of {MAX_REDIRECT_URI_LENGTH} characters"
            ),
        });
    }
    if uri.contains('#') {
        return Err(IdentityError::InvalidInput {
            reason: "redirect URI must not contain a fragment component".to_string(),
        });
    }
    if uri.contains('*') {
        return Err(IdentityError::InvalidInput {
            reason: "redirect URI must not contain wildcards".to_string(),
        });
    }
    let no_scheme = || IdentityError::InvalidInput {
        reason: "redirect URI must contain a scheme (e.g. https://)".to_string(),
    };
    let (scheme, rest) = uri.split_once(':').ok_or_else(no_scheme)?;
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return Err(no_scheme());
    }
    let scheme = scheme.to_ascii_lowercase();
    let has_address =
        rest.starts_with("//") || (rest.starts_with('/') && is_reverse_dns_scheme(&scheme));
    if !has_address {
        return Err(no_scheme());
    }
    let authority = rest
        .strip_prefix("//")
        .and_then(|address| address.split(['/', '?']).next())
        .unwrap_or_default();
    if authority.contains('@') || uri.contains('\\') {
        return Err(IdentityError::InvalidInput {
            reason: "redirect URI must not contain a user name or a backslash".to_string(),
        });
    }
    match scheme.as_str() {
        "https" => {}
        "http" => {
            if loopback_redirect(uri).is_none() {
                return Err(IdentityError::InvalidInput {
                    reason: "http redirect URIs are only permitted for loopback addresses \
                             (localhost, 127.0.0.1, [::1])"
                        .to_string(),
                });
            }
        }
        "javascript" | "data" | "vbscript" => {
            return Err(IdentityError::InvalidInput {
                reason: format!("redirect URI scheme '{scheme}' is not permitted"),
            });
        }
        _ => {
            if !is_reverse_dns_scheme(&scheme) {
                tracing::warn!(
                    scheme = %scheme,
                    uri = %uri,
                    "redirect URI uses a non-reverse-DNS custom scheme; \
                     prefer reverse-DNS format (e.g. com.example.myapp) per RFC 8252 §7.1"
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_cors_origin(origin: &str) -> Result<(), IdentityError> {
    let as_a_browser_sends_it = || {
        let (scheme, authority) = origin.split_once("://")?;
        let default_port = match scheme {
            "https" => ":443",
            "http" => ":80",
            _ => return None,
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, Some(port)),
            _ => (authority, None),
        };
        let port_ok = port.is_none_or(|p| {
            p.parse::<u16>().is_ok_and(|n| n.to_string() == p) && !authority.ends_with(default_port)
        });
        let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|ip| ip.to_string() == v6),
            None => {
                !host.is_empty()
                    && host.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._".contains(&b)
                    })
            }
        };
        (port_ok && host_ok).then_some(())
    };
    as_a_browser_sends_it().ok_or_else(|| IdentityError::InvalidInput {
        reason: format!(
            "'{origin}' is not an origin as a browser sends it: write the scheme, the host in \
             lower case, and the port only if it is not the default, for example \
             https://app.example.com"
        ),
    })
}

pub(crate) fn validate_logout_uri(
    field: &str,
    uri: &str,
    allow_loopback_http: bool,
) -> Result<(), IdentityError> {
    if uri.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: format!("{field} must not be empty"),
        });
    }
    if uri.len() > MAX_REDIRECT_URI_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "{field} exceeds maximum length of {MAX_REDIRECT_URI_LENGTH} characters"
            ),
        });
    }
    if uri.contains('#') {
        return Err(IdentityError::InvalidInput {
            reason: format!("{field} must not contain a fragment component"),
        });
    }
    if uri.contains('*') {
        return Err(IdentityError::InvalidInput {
            reason: format!("{field} must not contain wildcards"),
        });
    }
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("{field} must contain a scheme (https://)"),
        })?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.starts_with(':') {
        return Err(IdentityError::InvalidInput {
            reason: format!("{field} must name a host"),
        });
    }
    if authority.contains('@') || uri.contains('\\') {
        return Err(IdentityError::InvalidInput {
            reason: format!("{field} must not contain a user name or a backslash"),
        });
    }
    match scheme.as_str() {
        "https" => Ok(()),
        "http" if allow_loopback_http && loopback_redirect(uri).is_some() => Ok(()),
        "http" if allow_loopback_http => Err(IdentityError::InvalidInput {
            reason: format!(
                "http {field} is only permitted for loopback addresses \
                 (localhost, 127.0.0.1, [::1])"
            ),
        }),
        _ => Err(IdentityError::InvalidInput {
            reason: format!("{field} scheme '{scheme}' is not permitted; use https"),
        }),
    }
}

#[must_use]
pub(crate) fn is_allowed_frontchannel_logout_uri(uri: &str) -> bool {
    validate_logout_uri("frontchannel_logout_uri", uri, true).is_ok()
}

#[must_use]
pub(crate) fn is_allowed_backchannel_logout_uri(uri: &str) -> bool {
    validate_logout_uri("backchannel_logout_uri", uri, false).is_ok()
}

pub(crate) fn validate_scope_tokens(scope: &str) -> Result<(), IdentityError> {
    for token in scope.split_whitespace() {
        if token.is_empty() {
            continue;
        }
        for ch in token.chars() {
            if !ch.is_ascii_graphic() || ch == '"' || ch == '\\' {
                return Err(IdentityError::InvalidInput {
                    reason: format!(
                        "invalid scope token '{token}': scope tokens must be printable ASCII \
                         excluding '\"' and '\\'"
                    ),
                });
            }
        }
    }
    Ok(())
}

const MIN_SLUG_LENGTH: usize = 3;

const MAX_SLUG_LENGTH: usize = 63;

pub(crate) fn validate_slug(slug: &str) -> Result<String, IdentityError> {
    if slug.len() < MIN_SLUG_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!("slug must be at least {MIN_SLUG_LENGTH} characters"),
        });
    }

    if slug.len() > MAX_SLUG_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!("slug must not exceed {MAX_SLUG_LENGTH} characters"),
        });
    }

    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(IdentityError::InvalidInput {
            reason: "slug must contain only lowercase letters, digits, and hyphens".to_string(),
        });
    }

    if slug.starts_with('-') || slug.ends_with('-') {
        return Err(IdentityError::InvalidInput {
            reason: "slug must not start or end with a hyphen".to_string(),
        });
    }

    if slug.contains("--") {
        return Err(IdentityError::InvalidInput {
            reason: "slug must not contain consecutive hyphens".to_string(),
        });
    }

    Ok(slug.to_string())
}

pub(super) fn validate_organization(
    slug: &str,
    name: &str,
) -> Result<(String, String), IdentityError> {
    Ok((validate_slug(slug)?, validate_display_name(name)?))
}

const RESERVED_REALM_NAMES: &[&str] = &[
    "abuse",
    "admins",
    "agents",
    "api",
    "applications",
    "approvals",
    "audit",
    "claims",
    "config",
    "delete",
    "groups",
    "identity-providers",
    "new",
    "organizations",
    "permissions",
    "rbac",
    "sessions",
    "settings",
    "status",
    "test-email",
    "users",
    "webhooks",
];

const MAX_REALM_NAME_LENGTH: usize = 63;

fn validate_realm_name_form(name: &str) -> Result<(), IdentityError> {
    if name.is_empty() {
        return Err(IdentityError::InvalidInput {
            reason: "realm name must not be empty".to_string(),
        });
    }
    if name.len() > MAX_REALM_NAME_LENGTH {
        return Err(IdentityError::InvalidInput {
            reason: format!("realm name must not exceed {MAX_REALM_NAME_LENGTH} characters"),
        });
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(IdentityError::InvalidInput {
            reason: "realm name must contain only ASCII letters, digits, hyphens, and underscores"
                .to_string(),
        });
    }
    Ok(())
}

pub(crate) fn validate_realm_name(name: &str) -> Result<String, IdentityError> {
    validate_realm_name_form(name)?;
    if RESERVED_REALM_NAMES.contains(&name) {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "realm name '{name}' collides with an admin URL keyword and is reserved"
            ),
        });
    }
    Ok(name.to_string())
}

fn contains_null_or_control(s: &str) -> bool {
    s.chars()
        .any(|c| c == '\0' || (c.is_control() && c != '\t'))
}

pub fn fuzz_validate_redirect_uri(data: &[u8]) {
    let input = String::from_utf8_lossy(data);
    let _ = validate_redirect_uri(&input);
    let _ = validate_scope_tokens(&input);
}

pub(crate) const MAX_ATTRIBUTE_COUNT: usize = 50;

const MAX_ATTRIBUTE_KEY_LENGTH: usize = 64;

const MAX_ATTRIBUTE_VALUE_LENGTH: usize = 1024;

const MAX_ATTRIBUTE_TOTAL_BYTES: usize = 16 * 1024;

pub(crate) fn validate_attributes(
    attrs: &std::collections::BTreeMap<String, String>,
    definitions: Option<&[crate::identity::types::AttributeDefinition]>,
) -> Result<(), crate::identity::error::IdentityError> {
    use crate::identity::error::IdentityError;

    if attrs.len() > MAX_ATTRIBUTE_COUNT {
        return Err(IdentityError::InvalidAttribute {
            reason: format!("attribute map exceeds maximum of {MAX_ATTRIBUTE_COUNT} entries"),
        });
    }

    let total_bytes: usize = attrs.iter().map(|(k, v)| k.len() + v.len()).sum();
    if total_bytes > MAX_ATTRIBUTE_TOTAL_BYTES {
        return Err(IdentityError::InvalidAttribute {
            reason: format!(
                "attribute map total size {total_bytes} bytes exceeds maximum of \
                 {MAX_ATTRIBUTE_TOTAL_BYTES} bytes"
            ),
        });
    }

    for (key, value) in attrs {
        if key.is_empty() {
            return Err(IdentityError::InvalidAttribute {
                reason: "attribute key must not be empty".to_string(),
            });
        }
        if key.len() > MAX_ATTRIBUTE_KEY_LENGTH {
            return Err(IdentityError::InvalidAttribute {
                reason: format!(
                    "attribute key '{key}' exceeds maximum length of {MAX_ATTRIBUTE_KEY_LENGTH} bytes"
                ),
            });
        }
        if !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(IdentityError::InvalidAttribute {
                reason: format!(
                    "attribute key '{key}' contains invalid characters \
                     (only ASCII alphanumeric, '.', '_', '-' are allowed)"
                ),
            });
        }
        if value.len() > MAX_ATTRIBUTE_VALUE_LENGTH {
            return Err(IdentityError::InvalidAttribute {
                reason: format!(
                    "attribute value for key '{key}' exceeds maximum length of \
                     {MAX_ATTRIBUTE_VALUE_LENGTH} bytes"
                ),
            });
        }
        if let Some(defs) = definitions {
            let def = defs.iter().find(|d| d.key == *key).ok_or_else(|| {
                IdentityError::InvalidAttribute {
                    reason: format!("attribute key '{key}' is not defined for this realm"),
                }
            })?;
            check_attribute_type(def, value)?;
        }
    }

    if let Some(defs) = definitions {
        for def in defs.iter().filter(|d| d.required && !d.ask_user) {
            if !attrs.contains_key(&def.key) {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("required attribute '{}' is missing", def.key),
                });
            }
        }
    }

    Ok(())
}

pub(crate) fn is_invisible(c: char) -> bool {
    (c.is_whitespace() && c != ' ')
        || c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

pub(crate) fn is_blank(value: &str) -> bool {
    value.chars().all(|c| c == ' ' || is_invisible(c))
}

fn check_attribute_type(
    def: &crate::identity::types::AttributeDefinition,
    value: &str,
) -> Result<(), IdentityError> {
    use crate::identity::types::AttributeType;

    let (fits, wanted) = match def.type_ {
        AttributeType::String => return Ok(()),
        AttributeType::Number => (value.parse().is_ok_and(f64::is_finite), "a number"),
        AttributeType::Boolean => (matches!(value, "true" | "false"), "'true' or 'false'"),
        AttributeType::Enum => (
            def.enum_values.is_empty() || def.enum_values.iter().any(|v| v == value),
            "one of the allowed enum values",
        ),
    };
    if fits {
        return Ok(());
    }
    Err(IdentityError::InvalidAttribute {
        reason: format!(
            "the value '{value}' of attribute '{}' is not {wanted}",
            def.key
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_email_passes() {
        let result = validate_email("Alice@Example.COM").expect("should be valid");
        assert_eq!(result, "alice@example.com");
    }

    #[test]
    fn email_trimmed() {
        let result = validate_email("  alice@example.com  ").expect("should be valid");
        assert_eq!(result, "alice@example.com");
    }

    #[test]
    fn empty_email_rejected() {
        let err = validate_email("").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn whitespace_only_email_rejected() {
        let err = validate_email("   ").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_missing_at_rejected() {
        let err = validate_email("aliceexample.com").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_empty_local_rejected() {
        let err = validate_email("@example.com").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_empty_domain_rejected() {
        let err = validate_email("alice@").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_domain_without_dot_rejected() {
        let err = validate_email("alice@localhost").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_multiple_at_rejected() {
        let err = validate_email("alice@bob@example.com").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_colon_rejected() {
        let err = validate_email("alice:tag@example.com").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_null_byte_rejected() {
        let err = validate_email("alice\0@example.com").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_control_char_rejected() {
        let err = validate_email("alice\x01@example.com").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_oversized_rejected() {
        let local = "a".repeat(250);
        let email = format!("{local}@example.com");
        let err = validate_email(&email).expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn email_unicode_normalized() {
        let decomposed = "caf\u{0065}\u{0301}@example.com";
        let composed = "caf\u{00E9}@example.com";
        let result1 = validate_email(decomposed).expect("valid");
        let result2 = validate_email(composed).expect("valid");
        assert_eq!(result1, result2, "NFC normalization should make them equal");
    }

    #[test]
    fn valid_display_name_passes() {
        let result = validate_display_name("Alice Smith").expect("should be valid");
        assert_eq!(result, "Alice Smith");
    }

    #[test]
    fn display_name_trimmed() {
        let result = validate_display_name("  Alice  ").expect("should be valid");
        assert_eq!(result, "Alice");
    }

    #[test]
    fn empty_display_name_rejected() {
        let err = validate_display_name("").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn whitespace_only_display_name_rejected() {
        let err = validate_display_name("   ").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn display_name_null_byte_rejected() {
        let err = validate_display_name("Alice\0Bob").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn display_name_oversized_rejected() {
        let name = "A".repeat(257);
        let err = validate_display_name(&name).expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn display_name_max_length_accepted() {
        let name = "A".repeat(256);
        let result = validate_display_name(&name).expect("should be valid");
        assert_eq!(result.len(), 256);
    }

    #[test]
    fn display_name_unicode_normalized() {
        let decomposed = "Caf\u{0065}\u{0301}";
        let composed = "Caf\u{00E9}";
        let result1 = validate_display_name(decomposed).expect("valid");
        let result2 = validate_display_name(composed).expect("valid");
        assert_eq!(result1, result2);
    }

    #[test]
    fn display_name_preserves_case() {
        let result = validate_display_name("Alice McSmith").expect("valid");
        assert_eq!(result, "Alice McSmith");
    }

    #[test]
    fn valid_slug_passes() {
        let result = validate_slug("acme-corp").expect("should be valid");
        assert_eq!(result, "acme-corp");
    }

    #[test]
    fn slug_minimum_length() {
        let result = validate_slug("abc").expect("should be valid");
        assert_eq!(result, "abc");
    }

    #[test]
    fn slug_maximum_length() {
        let slug = "a".repeat(63);
        let result = validate_slug(&slug).expect("should be valid");
        assert_eq!(result.len(), 63);
    }

    #[test]
    fn slug_too_short_rejected() {
        let err = validate_slug("ab").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_too_long_rejected() {
        let slug = "a".repeat(64);
        let err = validate_slug(&slug).expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_uppercase_rejected() {
        let err = validate_slug("Acme-Corp").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_spaces_rejected() {
        let err = validate_slug("acme corp").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_leading_hyphen_rejected() {
        let err = validate_slug("-acme").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_trailing_hyphen_rejected() {
        let err = validate_slug("acme-").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_consecutive_hyphens_rejected() {
        let err = validate_slug("acme--corp").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn slug_with_digits_accepted() {
        let result = validate_slug("acme-123").expect("should be valid");
        assert_eq!(result, "acme-123");
    }

    #[test]
    fn slug_all_digits_accepted() {
        let result = validate_slug("123").expect("should be valid");
        assert_eq!(result, "123");
    }

    #[test]
    fn slug_special_chars_rejected() {
        let err = validate_slug("acme_corp").expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    use crate::identity::error::IdentityError;
    use crate::identity::types::{AttributeDefinition, AttributeType};
    use std::collections::BTreeMap;

    fn make_def(
        key: &str,
        required: bool,
        type_: AttributeType,
        enum_values: Vec<String>,
    ) -> AttributeDefinition {
        AttributeDefinition {
            key: key.to_string(),
            label: None,
            type_,
            required,
            ask_user: false,
            description: None,
            enum_values,
        }
    }

    #[test]
    fn attributes_free_form_accepted() {
        let mut attrs = BTreeMap::new();
        attrs.insert("department".to_string(), "engineering".to_string());
        attrs.insert("employee_id".to_string(), "E-1234".to_string());
        validate_attributes(&attrs, None).expect("free-form should be accepted");
    }

    #[test]
    fn attributes_empty_map_accepted() {
        validate_attributes(&BTreeMap::new(), None).expect("empty map is valid");
    }

    #[test]
    fn attributes_schema_defined_known_key_accepted() {
        let defs = vec![make_def("dept", false, AttributeType::String, vec![])];
        let mut attrs = BTreeMap::new();
        attrs.insert("dept".to_string(), "eng".to_string());
        validate_attributes(&attrs, Some(&defs)).expect("known key accepted");
    }

    #[test]
    fn attributes_schema_defined_unknown_key_rejected() {
        let defs = vec![make_def("dept", false, AttributeType::String, vec![])];
        let mut attrs = BTreeMap::new();
        attrs.insert("unknown_key".to_string(), "value".to_string());
        let err = validate_attributes(&attrs, Some(&defs)).expect_err("unknown key rejected");
        assert!(matches!(err, IdentityError::InvalidAttribute { .. }));
    }

    #[test]
    fn attributes_required_key_missing_rejected() {
        let defs = vec![make_def("employee_id", true, AttributeType::String, vec![])];
        let err = validate_attributes(&BTreeMap::new(), Some(&defs)).expect_err("missing required");
        assert!(matches!(err, IdentityError::InvalidAttribute { .. }));
    }

    #[test]
    fn attributes_required_key_present_accepted() {
        let defs = vec![make_def("employee_id", true, AttributeType::String, vec![])];
        let mut attrs = BTreeMap::new();
        attrs.insert("employee_id".to_string(), "E-001".to_string());
        validate_attributes(&attrs, Some(&defs)).expect("required key present");
    }

    #[test]
    fn attributes_enum_valid_value_accepted() {
        let defs = vec![make_def(
            "tier",
            false,
            AttributeType::Enum,
            vec!["free".to_string(), "pro".to_string()],
        )];
        let mut attrs = BTreeMap::new();
        attrs.insert("tier".to_string(), "pro".to_string());
        validate_attributes(&attrs, Some(&defs)).expect("valid enum value");
    }

    #[test]
    fn attributes_enum_invalid_value_rejected() {
        let defs = vec![make_def(
            "tier",
            false,
            AttributeType::Enum,
            vec!["free".to_string(), "pro".to_string()],
        )];
        let mut attrs = BTreeMap::new();
        attrs.insert("tier".to_string(), "enterprise".to_string());
        let err = validate_attributes(&attrs, Some(&defs)).expect_err("invalid enum value");
        assert!(matches!(err, IdentityError::InvalidAttribute { .. }));
    }

    #[test]
    fn number_and_boolean_attributes_take_only_values_of_their_type() {
        let defs = [
            make_def("level", false, AttributeType::Number, vec![]),
            make_def("contractor", false, AttributeType::Boolean, vec![]),
        ];
        let check = |key: &str, value: &str| {
            let attrs = BTreeMap::from([(key.to_string(), value.to_string())]);
            validate_attributes(&attrs, Some(&defs)).map_err(|e| e.to_string())
        };
        for value in ["3", "-1.5"] {
            assert_eq!(check("level", value), Ok(()), "{value}");
        }
        for value in ["true", "false"] {
            assert_eq!(check("contractor", value), Ok(()), "{value}");
        }
        for (key, value) in [
            ("level", "abc"),
            ("level", "NaN"),
            ("level", ""),
            ("contractor", "maybe"),
            ("contractor", ""),
        ] {
            let refused = check(key, value).expect_err(value);
            assert!(refused.contains(key), "{refused}");
        }
    }

    #[test]
    fn attributes_value_too_long_rejected() {
        let long_value = "x".repeat(MAX_ATTRIBUTE_VALUE_LENGTH + 1);
        let mut attrs = BTreeMap::new();
        attrs.insert("key".to_string(), long_value);
        let err = validate_attributes(&attrs, None).expect_err("value too long");
        assert!(matches!(err, IdentityError::InvalidAttribute { .. }));
    }

    #[test]
    fn attributes_empty_key_rejected() {
        let mut attrs = BTreeMap::new();
        attrs.insert(String::new(), "value".to_string());
        let err = validate_attributes(&attrs, None).expect_err("empty key rejected");
        assert!(matches!(err, IdentityError::InvalidAttribute { .. }));
    }
}
