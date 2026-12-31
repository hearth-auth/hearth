use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_norway::Value;
use sha2::{Digest, Sha256};

use super::{env, Config, ConfigError};
use crate::cluster::NodeSettings;
use crate::core::hide_backup_tokens;
use crate::identity::PepperKey;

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
            .map(|key| hide_backup_tokens(key, "***"))
            .collect()
    }

    pub fn of_node(&self, config: &Config) -> Result<NodeSettings, ConfigError> {
        let issuer = config.oidc.issuer.as_deref().unwrap_or_default();
        let mut must_match = BTreeMap::from([("oidc.issuer".to_string(), digest(issuer))]);
        if let Some(own) = config.token.issuer.as_deref().filter(|own| *own != issuer) {
            must_match.insert("token.issuer".to_string(), digest(own));
        }
        let pepper = config.security.resolve_pepper()?;
        let written = pepper.as_ref().map_or(NO_PEPPER, |p| {
            pepper_digest(p.active_version, &p.active_key)
        });
        let previous = pepper
            .as_ref()
            .and_then(|p| Some(pepper_digest(p.previous_version?, p.previous_key.as_ref()?)));
        let shared = self.0.iter().filter(|(name, _)| !belongs_to_the_node(name));
        Ok(NodeSettings {
            must_match,
            pepper_written: written,
            pepper_read: [Some(NO_PEPPER), Some(written), previous]
                .into_iter()
                .flatten()
                .collect(),
            others: shared.map(|(name, value)| (name.clone(), *value)).collect(),
        })
    }
}

const NO_PEPPER: [u8; 32] = [0; 32];

const COMPARED_ON_THEIR_OWN: [&str; 4] = [
    "oidc.issuer",
    "token.issuer",
    "security.key_encryption_key",
    "security.password.pepper",
];

const OF_THE_NODE: [&str; 11] = [
    "cluster",
    "storage",
    "observability",
    "metrics",
    "operational",
    "server.bind_address",
    "server.port",
    "server.tls_cert_path",
    "server.tls_key_path",
    "server.tls_client_ca_path",
    "server.assets_dir",
];

fn belongs_to_the_node(name: &str) -> bool {
    COMPARED_ON_THEIR_OWN.iter().chain(&OF_THE_NODE).any(|own| {
        name.strip_prefix(own)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value).into()
}

fn pepper_digest(version: u32, key: &PepperKey) -> [u8; 32] {
    let version = Sha256::new_with_prefix(version.to_be_bytes());
    version.chain_update(key.as_bytes()).finalize().into()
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
        Some("security") => at(1) == Some("backup") && at(2) == Some("tokens"),
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{digest_of, Config, RestartSettings};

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
    fn the_settings_for_the_other_nodes_leave_out_what_belongs_to_the_node() {
        let pepper = |version: u8, previous: &str| {
            format!(
                "{{ version: {version}, key_hex: '{}'{previous} }}",
                format!("0{version}").repeat(32)
            )
        };
        let node = |pepper: &str, more: &str| {
            let yaml = format!(
                "oidc: {{ issuer: 'https://a.example' }}\n\
                 token: {{ access_token_ttl: 15m }}\n\
                 server: {{ port: 8420, default_realm: acme }}\n\
                 storage: {{ data_dir: /one }}\n\
                 security: {{ password: {{ pepper: {pepper} }}{more} }}\n"
            );
            let config = Config::from_yaml_str_unchecked(&yaml).expect("config");
            RestartSettings::of(&yaml).of_node(&config).expect("node")
        };
        let one = node(&pepper(1, ""), ", key_encryption_key: old");
        let others: Vec<_> = one.others.keys().map(String::as_str).collect();
        assert_eq!(others, ["server.default_realm", "token.access_token_ttl"]);
        assert_eq!(one.must_match.keys().collect::<Vec<_>>(), ["oidc.issuer"]);

        let previous = format!(
            ", previous_version: 1, previous_key_hex: '{}'",
            "01".repeat(32)
        );
        let two = node(&pepper(2, &previous), "");
        assert_ne!(two.pepper_written, one.pepper_written);
        assert!(two.pepper_read.contains(&one.pepper_written));
        assert!(!one.pepper_read.contains(&two.pepper_written));
    }

    #[test]
    fn a_token_issuer_of_its_own_must_be_the_same_on_each_node() {
        let names = |token: &str| {
            let yaml = format!("oidc: {{ issuer: 'https://a.example' }}\ntoken: {{ {token} }}\n");
            let config = Config::from_yaml_str_unchecked(&yaml).expect("config");
            let node = RestartSettings::of(&yaml).of_node(&config).expect("node");
            node.must_match.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(names("issuer: 'https://a.example'"), ["oidc.issuer"]);
        let own = names("issuer: 'https://b.example'");
        assert_eq!(own, ["oidc.issuer", "token.issuer"]);
    }

    #[test]
    fn the_digest_of_a_file_follows_the_text_of_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("hearth.yaml");
        let of = |text: &str| {
            std::fs::write(&path, text).expect("write");
            super::shared_digest(&path).expect("digest")
        };
        assert_eq!(of(RUNNING), digest_of(RUNNING));
        let changed = RUNNING.replace("session_ttl: 1h", "session_ttl: 2h");
        assert_eq!(of(&changed), digest_of(&changed));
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
