use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{Config, EmailTransport};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFingerprint {
    pub hash: String,
}

impl SecretFingerprint {
    #[must_use]
    pub fn of(value: &str) -> Self {
        let digest = Sha256::digest(value.as_bytes());
        let hex = hex::encode(digest);
        Self {
            hash: hex[..16].to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TokenSnapshot {
    pub issuer: Option<String>,
    pub audience: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmSnapshot {
    pub present: bool,
    #[serde(default)]
    pub settings_hash: String,
    #[serde(default)]
    pub org_slugs: BTreeSet<String>,
    #[serde(default)]
    pub app_keys: BTreeSet<String>,
    #[serde(default)]
    pub role_names: BTreeSet<String>,
    #[serde(default)]
    pub group_names: BTreeSet<String>,
    #[serde(default)]
    pub rotate_signing_key: bool,
}

impl RealmSnapshot {
    #[must_use]
    pub fn from_yaml(name: &str, yaml: &crate::config::RealmYamlConfig) -> Self {
        let settings_input = format!(
            "realm={name}\
             session_ttl={}\
             mfa_required={}\
             theme={}\
             access_token_ttl={}\
             refresh_token_ttl={}",
            yaml.session_ttl.as_deref().unwrap_or(""),
            yaml.auth
                .as_ref()
                .and_then(|a| a.mfa_required)
                .map_or("", |b| if b { "true" } else { "false" }),
            yaml.web
                .as_ref()
                .and_then(|w| w.theme.as_deref())
                .unwrap_or(""),
            yaml.auth
                .as_ref()
                .and_then(|a| a.token.as_ref())
                .and_then(|t| t.access_token_ttl.as_deref())
                .unwrap_or(""),
            yaml.auth
                .as_ref()
                .and_then(|a| a.token.as_ref())
                .and_then(|t| t.refresh_token_ttl.as_deref())
                .unwrap_or(""),
        );
        let digest = Sha256::digest(settings_input.as_bytes());
        let settings_hash = hex::encode(digest)[..16].to_string();

        let org_slugs = yaml
            .organizations
            .as_ref()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();

        let app_keys = {
            let mut keys = BTreeSet::new();
            if let Some(m) = yaml.applications.as_ref() {
                keys.extend(m.keys().cloned());
            }
            if let Some(m) = yaml.oauth_clients.as_ref() {
                keys.extend(m.keys().cloned());
            }
            keys
        };

        let role_names = yaml
            .roles
            .as_ref()
            .map(|v| v.iter().map(|r| r.name.clone()).collect())
            .unwrap_or_default();

        let group_names = yaml
            .groups
            .as_ref()
            .map(|v| v.iter().map(|g| g.name.clone()).collect())
            .unwrap_or_default();

        Self {
            present: true,
            settings_hash,
            org_slugs,
            app_keys,
            role_names,
            group_names,
            rotate_signing_key: yaml.rotate_signing_key.unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub version: u8,
    pub captured_at: String,
    pub oidc_issuer: Option<String>,
    pub token: TokenSnapshot,
    pub email_transport: String,
    pub smtp_password_fingerprint: Option<SecretFingerprint>,
    pub storage_data_dir: String,
    pub realms: Option<BTreeMap<String, RealmSnapshot>>,
}

fn email_transport_label(t: EmailTransport) -> &'static str {
    match t {
        EmailTransport::Log => "log",
        EmailTransport::Smtp => "smtp",
        EmailTransport::Sendgrid => "sendgrid",
        EmailTransport::Postmark => "postmark",
        EmailTransport::Mailgun => "mailgun",
        EmailTransport::Mailtrap => "mailtrap",
        EmailTransport::Mailcatcher => "mailcatcher",
    }
}

impl ConfigSnapshot {
    #[must_use]
    pub fn from_config(config: &Config, captured_at: crate::core::Timestamp) -> Self {
        Self {
            captured_at: format_unix_secs_as_rfc3339(
                u64::try_from(captured_at.as_secs()).unwrap_or_default(),
            ),
            ..Self::of(config)
        }
    }

    fn of(config: &Config) -> Self {
        let smtp_password_fingerprint = config
            .email
            .smtp
            .as_ref()
            .and_then(|s| s.password.as_deref())
            .map(SecretFingerprint::of);

        let realms = config.realms.as_ref().map(|map| {
            map.iter()
                .map(|(k, v)| (k.clone(), RealmSnapshot::from_yaml(k, v)))
                .collect::<BTreeMap<_, _>>()
        });

        Self {
            version: 1,
            captured_at: String::new(),
            oidc_issuer: config.oidc.issuer.clone(),
            token: TokenSnapshot {
                issuer: config.token.issuer.clone(),
                audience: config.token.audience.clone(),
            },
            email_transport: email_transport_label(config.email.transport).to_string(),
            smtp_password_fingerprint,
            storage_data_dir: config.storage.data_dir.clone(),
            realms,
        }
    }

    pub fn to_canonical_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

pub(crate) fn format_unix_secs_as_rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3_600;
    let min = (time_of_day % 3_600) / 60;
    let sec = time_of_day % 60;

    let z = i64::try_from(days + 719_468).unwrap_or(i64::MAX);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };

    format!("{y:04}-{mo:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigDiff {
    RealmAdded(String),
    RealmRemoved(String),
    EmailTransportChanged {
        old: String,
        new: String,
    },
    SmtpPasswordRotated,
    TokenIssuerChanged {
        old: Option<String>,
        new: Option<String>,
    },
    TokenAudienceChanged {
        old: Option<String>,
        new: Option<String>,
    },
    OidcIssuerChanged {
        old: Option<String>,
        new: Option<String>,
    },
    StorageDataDirChanged {
        old: String,
        new: String,
    },
    RealmSettingsChanged {
        realm: String,
    },
    OrgAdded {
        realm: String,
        slug: String,
    },
    OrgRemoved {
        realm: String,
        slug: String,
    },
    ApplicationAdded {
        realm: String,
        key: String,
    },
    ApplicationRemoved {
        realm: String,
        key: String,
    },
    RoleAdded {
        realm: String,
        name: String,
    },
    RoleRemoved {
        realm: String,
        name: String,
    },
    GroupAdded {
        realm: String,
        name: String,
    },
    GroupRemoved {
        realm: String,
        name: String,
    },
    RealmSigningKeyRotationRequested {
        realm: String,
    },
}

#[must_use]
pub fn compute_diff(old: &ConfigSnapshot, new: &Config) -> Vec<ConfigDiff> {
    let new_snap = ConfigSnapshot::of(new);
    let mut diffs = Vec::new();

    diff_realm_presence(old, &new_snap, &mut diffs);
    diff_global_settings(old, &new_snap, &mut diffs);

    if let (Some(old_realms), Some(new_realms)) = (&old.realms, &new_snap.realms) {
        for (realm_name, new_rs) in new_realms {
            let Some(old_rs) = old_realms.get(realm_name) else {
                continue;
            };
            diff_realm_contents(realm_name, old_rs, new_rs, &mut diffs);
        }
    }

    diffs
}

fn diff_realm_presence(
    old: &ConfigSnapshot,
    new_snap: &ConfigSnapshot,
    diffs: &mut Vec<ConfigDiff>,
) {
    match (&old.realms, &new_snap.realms) {
        (Some(prev), Some(curr)) => {
            for name in curr.keys() {
                if !prev.contains_key(name) {
                    diffs.push(ConfigDiff::RealmAdded(name.clone()));
                }
            }
            for name in prev.keys() {
                if !curr.contains_key(name) {
                    diffs.push(ConfigDiff::RealmRemoved(name.clone()));
                }
            }
        }
        (None, Some(curr)) => {
            for name in curr.keys() {
                diffs.push(ConfigDiff::RealmAdded(name.clone()));
            }
        }
        (Some(prev), None) => {
            for name in prev.keys() {
                diffs.push(ConfigDiff::RealmRemoved(name.clone()));
            }
        }
        (None, None) => {}
    }
}

fn diff_global_settings(
    old: &ConfigSnapshot,
    new_snap: &ConfigSnapshot,
    diffs: &mut Vec<ConfigDiff>,
) {
    if old.email_transport != new_snap.email_transport {
        diffs.push(ConfigDiff::EmailTransportChanged {
            old: old.email_transport.clone(),
            new: new_snap.email_transport.clone(),
        });
    }

    if old.email_transport == "smtp"
        && new_snap.email_transport == "smtp"
        && old.smtp_password_fingerprint != new_snap.smtp_password_fingerprint
    {
        diffs.push(ConfigDiff::SmtpPasswordRotated);
    }

    if old.token.issuer != new_snap.token.issuer {
        diffs.push(ConfigDiff::TokenIssuerChanged {
            old: old.token.issuer.clone(),
            new: new_snap.token.issuer.clone(),
        });
    }

    if old.token.audience != new_snap.token.audience {
        diffs.push(ConfigDiff::TokenAudienceChanged {
            old: old.token.audience.clone(),
            new: new_snap.token.audience.clone(),
        });
    }

    if old.oidc_issuer != new_snap.oidc_issuer {
        diffs.push(ConfigDiff::OidcIssuerChanged {
            old: old.oidc_issuer.clone(),
            new: new_snap.oidc_issuer.clone(),
        });
    }

    if old.storage_data_dir != new_snap.storage_data_dir
        && !old.storage_data_dir.is_empty()
        && !new_snap.storage_data_dir.is_empty()
    {
        diffs.push(ConfigDiff::StorageDataDirChanged {
            old: old.storage_data_dir.clone(),
            new: new_snap.storage_data_dir.clone(),
        });
    }
}

fn diff_realm_contents(
    realm_name: &str,
    old_rs: &RealmSnapshot,
    new_rs: &RealmSnapshot,
    diffs: &mut Vec<ConfigDiff>,
) {
    if old_rs.settings_hash != new_rs.settings_hash {
        diffs.push(ConfigDiff::RealmSettingsChanged {
            realm: realm_name.to_string(),
        });
    }

    for slug in new_rs.org_slugs.difference(&old_rs.org_slugs) {
        diffs.push(ConfigDiff::OrgAdded {
            realm: realm_name.to_string(),
            slug: slug.clone(),
        });
    }
    for slug in old_rs.org_slugs.difference(&new_rs.org_slugs) {
        diffs.push(ConfigDiff::OrgRemoved {
            realm: realm_name.to_string(),
            slug: slug.clone(),
        });
    }

    for key in new_rs.app_keys.difference(&old_rs.app_keys) {
        diffs.push(ConfigDiff::ApplicationAdded {
            realm: realm_name.to_string(),
            key: key.clone(),
        });
    }
    for key in old_rs.app_keys.difference(&new_rs.app_keys) {
        diffs.push(ConfigDiff::ApplicationRemoved {
            realm: realm_name.to_string(),
            key: key.clone(),
        });
    }

    for name in new_rs.role_names.difference(&old_rs.role_names) {
        diffs.push(ConfigDiff::RoleAdded {
            realm: realm_name.to_string(),
            name: name.clone(),
        });
    }
    for name in old_rs.role_names.difference(&new_rs.role_names) {
        diffs.push(ConfigDiff::RoleRemoved {
            realm: realm_name.to_string(),
            name: name.clone(),
        });
    }

    for name in new_rs.group_names.difference(&old_rs.group_names) {
        diffs.push(ConfigDiff::GroupAdded {
            realm: realm_name.to_string(),
            name: name.clone(),
        });
    }
    for name in old_rs.group_names.difference(&new_rs.group_names) {
        diffs.push(ConfigDiff::GroupRemoved {
            realm: realm_name.to_string(),
            name: name.clone(),
        });
    }

    if !old_rs.rotate_signing_key && new_rs.rotate_signing_key {
        diffs.push(ConfigDiff::RealmSigningKeyRotationRequested {
            realm: realm_name.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::core::{Clock, SystemClock};

    fn base_config() -> Config {
        let mut c = Config::default();
        c.oidc.issuer = Some("https://auth.example.com".to_string());
        c.token.issuer = Some("https://auth.example.com".to_string());
        c.token.audience = Some("myapp".to_string());
        c.storage.data_dir = "/data/hearth".to_string();
        c
    }

    #[test]
    fn snapshot_round_trip() {
        let config = base_config();
        let snap = ConfigSnapshot::from_config(&config, SystemClock.now());
        let json = snap.to_canonical_json().expect("serialise");
        let restored = ConfigSnapshot::from_json(&json).expect("deserialise");
        assert_eq!(snap, restored);
    }

    #[test]
    fn empty_diff_when_config_unchanged() {
        let config = base_config();
        let snap = ConfigSnapshot::from_config(&config, SystemClock.now());
        let diffs = compute_diff(&snap, &config);
        assert!(diffs.is_empty(), "expected no diffs, got: {diffs:?}");
    }

    #[test]
    fn diff_detects_realm_added() {
        let config = base_config();
        let old_snap = ConfigSnapshot::from_config(&config, SystemClock.now());

        let mut new_config = base_config();
        let mut realms = std::collections::HashMap::new();
        realms.insert(
            "production".to_string(),
            crate::config::RealmYamlConfig::default(),
        );
        new_config.realms = Some(realms);

        let diffs = compute_diff(&old_snap, &new_config);
        assert_eq!(diffs.len(), 1);
        assert!(matches!(&diffs[0], ConfigDiff::RealmAdded(n) if n == "production"));
    }

    #[test]
    fn diff_detects_realm_removed() {
        let mut old_config = base_config();
        let mut realms = std::collections::HashMap::new();
        realms.insert(
            "staging".to_string(),
            crate::config::RealmYamlConfig::default(),
        );
        old_config.realms = Some(realms);
        let old_snap = ConfigSnapshot::from_config(&old_config, SystemClock.now());

        let new_config = base_config();
        let diffs = compute_diff(&old_snap, &new_config);
        assert_eq!(diffs.len(), 1);
        assert!(matches!(&diffs[0], ConfigDiff::RealmRemoved(n) if n == "staging"));
    }

    #[test]
    fn diff_detects_oidc_issuer_change() {
        let config = base_config();
        let old_snap = ConfigSnapshot::from_config(&config, SystemClock.now());

        let mut new_config = base_config();
        new_config.oidc.issuer = Some("https://new-auth.example.com".to_string());

        let diffs = compute_diff(&old_snap, &new_config);
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, ConfigDiff::OidcIssuerChanged { .. })),
            "expected OidcIssuerChanged, got: {diffs:?}"
        );
    }

    #[test]
    fn diff_detects_token_issuer_change() {
        let config = base_config();
        let old_snap = ConfigSnapshot::from_config(&config, SystemClock.now());

        let mut new_config = base_config();
        new_config.token.issuer = Some("https://tokens.example.com".to_string());

        let diffs = compute_diff(&old_snap, &new_config);
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, ConfigDiff::TokenIssuerChanged { .. })),
            "expected TokenIssuerChanged, got: {diffs:?}"
        );
    }

    #[test]
    fn diff_detects_email_transport_change() {
        let config = base_config();
        let old_snap = ConfigSnapshot::from_config(&config, SystemClock.now());

        let mut new_config = base_config();
        new_config.email.transport = EmailTransport::Smtp;

        let diffs = compute_diff(&old_snap, &new_config);
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, ConfigDiff::EmailTransportChanged { .. })),
            "expected EmailTransportChanged, got: {diffs:?}"
        );
    }

    #[test]
    fn secret_fingerprint_stable_and_truncated() {
        let fp = SecretFingerprint::of("supersecret");
        assert_eq!(fp.hash.len(), 16, "fingerprint must be 16 hex chars");
        assert_eq!(
            fp,
            SecretFingerprint::of("supersecret"),
            "stable across calls"
        );
    }

    #[test]
    fn secret_fingerprint_differs_for_different_values() {
        let fp1 = SecretFingerprint::of("password1");
        let fp2 = SecretFingerprint::of("password2");
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn rfc3339_formatter_smoke() {
        let s = format_unix_secs_as_rfc3339(0);
        assert_eq!(s, "1970-01-01T00:00:00Z");

        let s = format_unix_secs_as_rfc3339(1_705_322_096);
        assert_eq!(s, "2024-01-15T12:34:56Z");
    }

    #[test]
    fn snapshot_version_is_one() {
        let snap = ConfigSnapshot::from_config(&base_config(), SystemClock.now());
        assert_eq!(snap.version, 1);
    }

    #[test]
    fn snapshot_data_dir_matches_config() {
        let config = base_config();
        let snap = ConfigSnapshot::from_config(&config, SystemClock.now());
        assert_eq!(snap.storage_data_dir, "/data/hearth");
    }
}
