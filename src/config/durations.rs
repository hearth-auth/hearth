use super::types::{parse_duration_to_micros, ValidationIssue};
use super::Config;

const ZERO_IS_ALLOWED: &[&str] = &["token.signing_key_rotation_grace_period"];

pub(crate) fn positive_duration_micros(text: &str) -> Result<i64, String> {
    match parse_duration_to_micros(text)? {
        micros if micros > 0 => Ok(micros),
        0 => Err(format!("duration '{text}' must be more than zero")),
        _ => Err(format!("duration '{text}' must not be negative")),
    }
}

pub(super) fn validate_durations(config: &Config, issues: &mut Vec<ValidationIssue>) {
    for (field, text) in duration_settings(config) {
        let checked = match parse_duration_to_micros(text) {
            Ok(0) if ZERO_IS_ALLOWED.contains(&field.as_str()) => continue,
            _ => positive_duration_micros(text),
        };
        if let Err(reason) = checked {
            issues.push(ValidationIssue { field, reason });
        }
    }
}

fn duration_settings(config: &Config) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let Config {
        oidc,
        token,
        auth,
        security,
        ..
    } = config;
    for (field, text) in [
        (
            "oidc.authorization_code_ttl",
            oidc.authorization_code_ttl.as_ref(),
        ),
        ("token.access_token_ttl", token.access_token_ttl.as_ref()),
        ("token.refresh_token_ttl", token.refresh_token_ttl.as_ref()),
        (
            "token.signing_key_rotation_grace_period",
            token.signing_key_rotation_grace_period.as_ref(),
        ),
        ("auth.session_ttl", auth.session_ttl.as_ref()),
        (
            "security.distributed_attack_detector.window",
            Some(&security.distributed_attack_detector.window),
        ),
        (
            "security.outbound_volume_shield.window",
            Some(&security.outbound_volume_shield.window),
        ),
        (
            "security.cross_realm_aggregation_cap.window",
            Some(&security.cross_realm_aggregation_cap.window),
        ),
        (
            "security.adaptive_backoff.offense_cooldown",
            Some(&security.adaptive_backoff.offense_cooldown),
        ),
    ] {
        out.extend(text.map(|text| (field.to_string(), text.as_str())));
    }
    for (i, text) in security.adaptive_backoff.durations.iter().enumerate() {
        out.push((format!("security.adaptive_backoff.durations[{i}]"), text));
    }
    for (name, realm) in config.realms.iter().flatten() {
        let auth = realm.auth.as_ref();
        let token = auth.and_then(|a| a.token.as_ref());
        for (key, text) in [
            ("session_ttl", realm.session_ttl.as_ref()),
            (
                "auth.rate_limit.lockout_duration",
                auth.and_then(|a| a.rate_limit.as_ref())
                    .and_then(|r| r.lockout_duration.as_ref()),
            ),
            (
                "auth.email_code.ttl",
                auth.and_then(|a| a.email_code.as_ref())
                    .and_then(|c| c.ttl.as_ref()),
            ),
            (
                "auth.token.access_token_ttl",
                token.and_then(|t| t.access_token_ttl.as_ref()),
            ),
            (
                "auth.token.refresh_token_ttl",
                token.and_then(|t| t.refresh_token_ttl.as_ref()),
            ),
            (
                "auth.token.password_reset_token_ttl",
                token.and_then(|t| t.password_reset_token_ttl.as_ref()),
            ),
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
            out.extend(text.map(|text| (format!("realms.{name}.{key}"), text.as_str())));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_norway::Value;

    use super::*;

    fn maximal() -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/hearth.maximal.yaml");
        let text = std::fs::read_to_string(path).expect("hearth.maximal.yaml is readable");
        serde_norway::from_str(&text).expect("hearth.maximal.yaml is YAML")
    }

    fn parse(doc: &Value) -> Config {
        let yaml = serde_norway::to_string(doc).expect("serialize");
        Config::from_yaml_str_unchecked(&yaml).expect("the file parses")
    }

    fn for_each_duration(value: &mut Value, path: &str, act: &mut dyn FnMut(&str, &mut Value)) {
        match value {
            Value::String(text) => {
                let digits = text.trim_end_matches(['s', 'm', 'h', 'd']);
                let is_duration = digits.len() + 1 == text.len()
                    && !digits.is_empty()
                    && digits.bytes().all(|b| b.is_ascii_digit());
                if is_duration {
                    act(path, value);
                }
            }
            Value::Mapping(map) => {
                for (key, inner) in map.iter_mut() {
                    let key = key.as_str().unwrap_or_default();
                    let dot = if path.is_empty() { "" } else { "." };
                    for_each_duration(inner, &format!("{path}{dot}{key}"), act);
                }
            }
            Value::Sequence(items) => {
                for (i, inner) in items.iter_mut().enumerate() {
                    for_each_duration(inner, &format!("{path}[{i}]"), act);
                }
            }
            _ => {}
        }
    }

    fn durations_in_the_file(doc: &mut Value) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for_each_duration(doc, "", &mut |path, _| {
            found.insert(path.to_string());
        });
        found
    }

    #[test]
    fn the_list_names_every_duration_of_the_maximal_file() {
        let mut doc = maximal();
        let listed: BTreeSet<String> = duration_settings(&parse(&doc))
            .into_iter()
            .map(|(field, _)| field)
            .collect();
        assert_eq!(listed, durations_in_the_file(&mut doc));
    }

    #[test]
    fn a_duration_that_cannot_be_applied_is_refused_for_every_key() {
        for field in durations_in_the_file(&mut maximal()) {
            for bad in ["soon", "", "-5m", "0s", "36501d", "999999999999d"] {
                if bad == "0s" && ZERO_IS_ALLOWED.contains(&field.as_str()) {
                    continue;
                }
                let mut doc = maximal();
                for_each_duration(&mut doc, "", &mut |path, value| {
                    if path == field {
                        *value = bad.into();
                    }
                });
                let issues = parse(&doc).validate_all();
                assert!(
                    issues.iter().any(|issue| issue.field == field),
                    "{field}: '{bad}' must be refused, got {issues:?}"
                );
            }
        }
    }

    #[test]
    fn a_zero_grace_period_is_accepted() {
        let config = parse(
            &serde_norway::from_str("token: { signing_key_rotation_grace_period: 0s }")
                .expect("YAML"),
        );
        let mut issues = Vec::new();
        validate_durations(&config, &mut issues);
        assert!(issues.is_empty(), "{issues:?}");
    }
}
