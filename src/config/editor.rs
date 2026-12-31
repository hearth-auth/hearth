use std::cell::RefCell;
use std::collections::HashSet;

use serde_norway::Value;

use super::env;
use super::error::ConfigError;
use super::types::{Config, ValidationIssue};
use crate::core::hide_backup_tokens;

pub const HIDDEN_SECRET: &str = "<hidden-secret>";

const UNREADABLE: &str = "# hearth.yaml is not valid YAML, so the console does not show it.\n";

const FROM_ENVIRONMENT: &str =
    "is not valid with the values that the server fills in (environment \
     variables and hidden secrets). Run `hearth config validate` on the server for the details";

pub(super) const SECRET_NAMES: &[&str] = &[
    "api_key",
    "apple_private_key_pem",
    "bearer_token",
    "client_secret",
    "dpop_nonce_secret",
    "key_encryption_key",
    "key_hex",
    "password",
    "previous_key_hex",
    "secret_key",
    "server_token",
    "verify_key",
];

const SECRET_MAPS: &[&str] = &["headers", "tokens"];

const SHORTEST_SECRET_TO_SEARCH: usize = 8;

#[must_use]
pub fn hide_secrets(yaml: &str) -> String {
    let Ok(mut tree) = serde_norway::from_str::<Value>(yaml) else {
        return UNREADABLE.to_string();
    };
    let mut hidden = Vec::new();
    hide_in_tree(&mut tree, false, &mut hidden);
    let text = hide_url_users(&hide_in_text(yaml), &mut hidden);
    let same = serde_norway::from_str::<Value>(&text).is_ok_and(|parsed| parsed == tree);
    let mut text = if same {
        text
    } else {
        serde_norway::to_string(&tree).unwrap_or_else(|_| UNREADABLE.to_string())
    };
    for secret in hidden {
        if secret.len() >= SHORTEST_SECRET_TO_SEARCH && secret != HIDDEN_SECRET {
            text = text.replace(&secret, HIDDEN_SECRET);
        }
    }
    hide_backup_tokens(&text, HIDDEN_SECRET)
}

#[must_use]
pub fn check_edited(document: &str, on_disk: &str) -> Vec<ValidationIssue> {
    let filled_in = RefCell::new(Vec::new());
    let complete = restore_secrets(document, on_disk, &mut filled_in.borrow_mut());
    let found = issues(&complete, |name| {
        let value = std::env::var(name).ok()?;
        filled_in.borrow_mut().push(value.clone());
        Some(value)
    });
    let mut without_values = issues(document, |_| None);
    without_values.extend(issues(&document.replace(HIDDEN_SECRET, ""), |_| None));
    let filled_in = filled_in.into_inner();
    found
        .into_iter()
        .map(|issue| {
            if without_values
                .iter()
                .any(|i| i.field == issue.field && i.reason == issue.reason)
            {
                return issue;
            }
            let names_a_value = filled_in
                .iter()
                .any(|v| !v.is_empty() && issue.field.contains(v.as_str()));
            ValidationIssue {
                field: if names_a_value {
                    "_yaml".to_string()
                } else {
                    issue.field
                },
                reason: FROM_ENVIRONMENT.to_string(),
            }
        })
        .collect()
}

#[must_use]
pub fn declared_realm_names(yaml: &str) -> Option<HashSet<String>> {
    let tree = serde_norway::from_str::<Value>(&env::substitute_env_vars(yaml).0).ok()?;
    let realms = tree.get("realms")?.as_mapping()?;
    let names = realms.keys().filter_map(Value::as_str);
    Some(names.map(str::to_string).collect())
}

pub(super) fn hidden_secret_issue(yaml: &str) -> Option<ConfigError> {
    if !yaml.contains(HIDDEN_SECRET) {
        return None;
    }
    let tree = serde_norway::from_str::<Value>(yaml).ok()?;
    let field = path_of_hidden(&tree)?;
    Some(ConfigError::ValidationError {
        field,
        reason: format!(
            "is {HIDDEN_SECRET}: the console hides secrets in the file that it shows. Put the \
             real value or a ${{VAR}} reference here"
        ),
    })
}

fn issues(yaml: &str, lookup: impl Fn(&str) -> Option<String>) -> Vec<ValidationIssue> {
    let config = match Config::parse_with(env::substitute_with(yaml, lookup)) {
        Ok(config) => config,
        Err(ConfigError::RemovedKeys(keys)) => return keys.iter().map(load_error_issue).collect(),
        Err(e) => return vec![load_error_issue(&e)],
    };
    if config.dev_mode {
        return vec![ValidationIssue {
            field: "dev_mode".to_string(),
            reason: "cannot be set in a config file; use `hearth serve --dev` instead".to_string(),
        }];
    }
    config.validate_all()
}

fn load_error_issue(err: &ConfigError) -> ValidationIssue {
    let (field, reason) = match err {
        ConfigError::ValidationError { field, reason } => (field.as_str(), reason.clone()),
        ConfigError::RemovedKey { key, .. } => (key.as_str(), err.to_string()),
        ConfigError::ParseError(message) => (field_from_parse_error(message), err.to_string()),
        _ => ("_yaml", err.to_string()),
    };
    ValidationIssue {
        field: field.to_string(),
        reason,
    }
}

fn field_from_parse_error(message: &str) -> &str {
    match message.split_once(": ") {
        Some((path, _))
            if path.contains('.')
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_') =>
        {
            path
        }
        _ => "_yaml",
    }
}

fn is_secret_name(name: &str) -> bool {
    SECRET_NAMES.contains(&name)
}

fn is_reference(value: &str) -> bool {
    value
        .strip_prefix("${")
        .and_then(|v| v.strip_suffix('}'))
        .is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn literal(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    (!text.is_empty() && !is_reference(&text)).then_some(text)
}

fn hide_in_tree(node: &mut Value, all_secret: bool, hidden: &mut Vec<String>) {
    match node {
        Value::Mapping(map) => {
            for (key, value) in map.iter_mut() {
                let name = key.as_str().unwrap_or_default();
                match literal(value) {
                    Some(text) if all_secret || is_secret_name(name) => {
                        hidden.push(text);
                        *value = Value::String(HIDDEN_SECRET.to_string());
                    }
                    _ => hide_in_tree(value, all_secret || SECRET_MAPS.contains(&name), hidden),
                }
            }
        }
        Value::Sequence(items) => items
            .iter_mut()
            .for_each(|i| hide_in_tree(i, all_secret, hidden)),
        Value::Tagged(tagged) => hide_in_tree(&mut tagged.value, all_secret, hidden),
        Value::String(text) => *text = hide_url_users(text, hidden),
        _ => {}
    }
}

fn hide_url_users(text: &str, hidden: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("://") {
        out.push_str(before);
        out.push_str("://");
        let end = after
            .find(|c: char| c.is_whitespace() || "/?#\"'<>,".contains(c))
            .unwrap_or(after.len());
        rest = after;
        if let Some((user, _)) = after[..end].rsplit_once('@') {
            if !user
                .split(':')
                .all(|part| part.is_empty() || is_reference(part))
            {
                hidden.push(user.to_string());
                out.push_str(HIDDEN_SECRET);
                rest = &after[user.len()..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn hide_in_text(yaml: &str) -> String {
    let mut out = String::with_capacity(yaml.len());
    let mut block_of: Option<usize> = None;
    let mut secrets_under: Option<usize> = None;
    for line in yaml.split_inclusive('\n') {
        let body = line.trim_start_matches([' ', '#', '-']);
        let lead = &line[..line.len() - body.len()];
        let commented = lead.contains('#');
        let indent = if commented {
            lead.len()
        } else {
            line.len() - line.trim_start_matches(' ').len()
        };
        if let Some(parent) = block_of {
            if line.trim().is_empty() || indent > parent {
                continue;
            }
            block_of = None;
        }
        if !body.trim().is_empty() && secrets_under.is_some_and(|parent| lead.len() <= parent) {
            secrets_under = None;
        }
        let Some((name, value)) = body.split_once(':') else {
            out.push_str(line);
            continue;
        };
        let plain_name = name.trim_matches(['"', '\'']);
        let secret_map = SECRET_MAPS.contains(&plain_name);
        if (secret_map || secrets_under.is_some() || is_secret_name(plain_name))
            && is_literal_text(value)
        {
            if value.trim_start().starts_with(['|', '>']) {
                block_of = Some(lead.len());
            }
            out.push_str(lead);
            out.push_str(name);
            out.push_str(": \"");
            out.push_str(HIDDEN_SECRET);
            out.push_str("\"\n");
            continue;
        }
        if secret_map {
            secrets_under = Some(lead.len());
        }
        out.push_str(line);
    }
    out
}

fn is_literal_text(value: &str) -> bool {
    let value = value.split(" #").next().unwrap_or_default().trim();
    let value = value.trim_matches(['"', '\'']);
    !value.is_empty() && !matches!(value, "null" | "~") && !is_reference(value)
}

fn restore_secrets(document: &str, on_disk: &str, restored: &mut Vec<String>) -> String {
    if !document.contains(HIDDEN_SECRET) {
        return document.to_string();
    }
    let (Ok(mut tree), Ok(source)) = (
        serde_norway::from_str::<Value>(document),
        serde_norway::from_str::<Value>(on_disk),
    ) else {
        return document.to_string();
    };
    restore_in_tree(&mut tree, &source, restored);
    serde_norway::to_string(&tree).unwrap_or_else(|_| document.to_string())
}

fn restore_in_tree(node: &mut Value, source: &Value, restored: &mut Vec<String>) {
    match (node, source) {
        (Value::Mapping(map), Value::Mapping(source)) => {
            for (key, value) in map.iter_mut() {
                if let Some(original) = source.get(key) {
                    restore_in_tree(value, original, restored);
                }
            }
        }
        (Value::Sequence(items), Value::Sequence(source)) => {
            for (item, original) in items.iter_mut().zip(source) {
                restore_in_tree(item, original, restored);
            }
        }
        (value, original) => {
            let (Some(shown), Some(text)) = (value.as_str(), literal(original)) else {
                return;
            };
            let same_url =
                shown.contains(HIDDEN_SECRET) && hide_url_users(&text, &mut Vec::new()) == shown;
            if shown == HIDDEN_SECRET || same_url {
                restored.push(text);
                *value = original.clone();
            }
        }
    }
}

fn path_of_hidden(node: &Value) -> Option<String> {
    let join = |name: String, rest: String| {
        if rest.is_empty() {
            name
        } else {
            format!("{name}.{rest}")
        }
    };
    match node {
        Value::String(s) if s.contains(HIDDEN_SECRET) => Some(String::new()),
        Value::Mapping(map) => map.iter().find_map(|(key, value)| {
            path_of_hidden(key)
                .or_else(|| path_of_hidden(value))
                .map(|rest| join(key.as_str().unwrap_or("?").to_string(), rest))
        }),
        Value::Sequence(items) => items
            .iter()
            .enumerate()
            .find_map(|(i, item)| path_of_hidden(item).map(|rest| join(i.to_string(), rest))),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
