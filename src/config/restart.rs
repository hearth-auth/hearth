use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_norway::Value;
use sha2::{Digest, Sha256};

use super::env;

#[derive(Default)]
pub struct RestartSettings(BTreeMap<String, [u8; 32]>);

impl RestartSettings {
    #[must_use]
    pub fn read(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|text| Self::of(&env::substitute_env_vars(&text).0))
            .unwrap_or_default()
    }

    fn of(yaml: &str) -> Self {
        Self(settings(yaml, |path| !applied_by_a_reload(path)))
    }

    #[must_use]
    pub fn changed_since(&self, running: &Self) -> Vec<String> {
        let keys: BTreeSet<&String> = self.0.keys().chain(running.0.keys()).collect();
        keys.into_iter()
            .filter(|key| self.0.get(*key) != running.0.get(*key))
            .cloned()
            .collect()
    }
}

pub fn shared_digest(path: &Path) -> std::io::Result<String> {
    let yaml = env::substitute_env_vars(&std::fs::read_to_string(path)?).0;
    Ok(digest_of(&yaml))
}

fn digest_of(yaml: &str) -> String {
    let mut hasher = Sha256::new();
    for (key, value) in settings(yaml, applied_by_a_reload) {
        hasher.update(Sha256::digest(key));
        hasher.update(value);
    }
    hex::encode(hasher.finalize())
}

fn settings(yaml: &str, wanted: fn(&[String]) -> bool) -> BTreeMap<String, [u8; 32]> {
    let mut found = BTreeMap::new();
    if let Ok(tree) = serde_norway::from_str::<Value>(yaml) {
        collect(&tree, &mut Vec::new(), wanted, &mut found);
    }
    found
}

fn collect(
    value: &Value,
    path: &mut Vec<String>,
    wanted: fn(&[String]) -> bool,
    found: &mut BTreeMap<String, [u8; 32]>,
) {
    let is_realm = matches!(path.as_slice(), [block, _] if block == "realms");
    if is_realm && wanted(path) {
        found.insert(path.join("."), [0; 32]);
    }
    if let Value::Mapping(map) = value {
        for (key, child) in map {
            let name = key.as_str().map_or_else(
                || {
                    serde_norway::to_string(key)
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                },
                str::to_string,
            );
            path.push(name);
            collect(child, path, wanted, found);
            path.pop();
        }
        if !map.is_empty() {
            return;
        }
    }
    if wanted(path) && !is_realm {
        let text = serde_norway::to_string(value).unwrap_or_default();
        found.insert(path.join("."), Sha256::digest(text).into());
    }
}

fn applied_by_a_reload(path: &[String]) -> bool {
    let at = |i: usize| path.get(i).map(String::as_str);
    match at(0) {
        Some("realms") => at(2) != Some("web"),
        Some("auth") | None => true,
        Some("email") => at(1) == Some("branding"),
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{digest_of, RestartSettings};

    const RUNNING: &str = "
token: { access_token_ttl: 15m }
security: { allowed_hosts: [a.example.com], key_encryption_key: old }
email: { from: a@example.com, branding: { support_email: a@example.com } }
auth: { mfa_required: true }
realms: { acme: { session_ttl: 1h, web: { product_name: One } } }
";

    fn changed(from: &str, to: &str) -> Vec<String> {
        let edited = RUNNING.replace(from, to);
        assert_ne!(edited, RUNNING);
        RestartSettings::of(&edited).changed_since(&RestartSettings::of(RUNNING))
    }

    #[test]
    fn a_setting_that_a_reload_does_not_apply_is_named_without_its_value() {
        for (from, to, key) in [
            ("15m", "5m", "token.access_token_ttl"),
            (
                "[a.example.com]",
                "[a.example.com, b]",
                "security.allowed_hosts",
            ),
            (
                "key_encryption_key: old",
                "key_encryption_key: new",
                "security.key_encryption_key",
            ),
            (
                "token: { access_token_ttl: 15m }",
                "",
                "token.access_token_ttl",
            ),
            (
                "product_name: One",
                "product_name: Two",
                "realms.acme.web.product_name",
            ),
        ] {
            assert_eq!(changed(from, to), [key]);
        }
    }

    #[test]
    fn a_name_that_is_a_number_counts_like_any_other() {
        let file = |acme: &str, more: &str| format!("realms:\n  acme: {{{acme}}}\n{more}");
        let base = digest_of(&file("", ""));
        for edited in [
            file("", "  123: {}\n"),
            file("applications: { 1: { name: One } }", ""),
            file("federation: { providers: { 7: { type: google } } }", ""),
        ] {
            assert_ne!(digest_of(&edited), base, "{edited}");
        }
    }

    #[test]
    fn the_shared_digest_covers_what_the_store_takes_and_nothing_of_the_node() {
        let digest = digest_of(RUNNING);
        for (from, to) in [
            ("15m", "5m"),
            ("[a.example.com]", "[b.example.com]"),
            ("product_name: One", "product_name: Two"),
        ] {
            assert_eq!(digest_of(&RUNNING.replace(from, to)), digest);
        }
        for (from, to) in [
            ("session_ttl: 1h", "session_ttl: 2h"),
            ("mfa_required: true", "mfa_required: false"),
            ("acme: {", "late: {}, acme: {"),
        ] {
            assert_ne!(digest_of(&RUNNING.replace(from, to)), digest, "{to}");
        }
    }

    #[test]
    fn the_shared_digest_names_a_realm_that_only_has_web_settings() {
        let with = |realm: &str| digest_of(&RUNNING.replace("acme: {", realm));
        let bare = with("late: {}, acme: {");
        assert_eq!(with("late: { web: { product_name: Two } }, acme: {"), bare);
        assert_ne!(
            with("late: { web: { product_name: Two } }, acme: {"),
            digest_of(RUNNING)
        );
    }

    #[test]
    fn a_setting_that_a_reload_applies_is_not_named() {
        for (from, to) in [
            ("1h", "2h"),
            ("mfa_required: true", "mfa_required: false"),
            ("support_email: a@", "support_email: b@"),
        ] {
            assert_eq!(changed(from, to), Vec::<String>::new());
        }
    }
}
