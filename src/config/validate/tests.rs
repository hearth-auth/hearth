fn validate_oidc(oidc: &OidcYamlConfig, dev_mode: bool) -> Result<(), ConfigError> {
    let mut issues = Vec::new();
    super::validate_oidc_all(oidc, dev_mode, &mut issues);
    first_error(issues)
}

fn validate_token(token: &TokenYamlConfig) -> Result<(), ConfigError> {
    let mut issues = Vec::new();
    super::validate_token_all(token, &mut issues);
    let config = Config {
        token: token.clone(),
        ..Config::default()
    };
    crate::config::durations::validate_durations(&config, &mut issues);
    first_error(issues)
}

fn validate_realm_auth_configs(
    realms: Option<&std::collections::HashMap<String, RealmYamlConfig>>,
) -> Result<(), ConfigError> {
    let mut issues = Vec::new();
    super::validate_realm_auth_configs_all(realms, &mut issues);
    first_error(issues)
}

fn first_error(issues: Vec<ValidationIssue>) -> Result<(), ConfigError> {
    match issues.into_iter().next() {
        Some(i) => Err(ConfigError::ValidationError {
            field: i.field,
            reason: i.reason,
        }),
        None => Ok(()),
    }
}
use super::*;
use crate::config::types::{PasswordSecurityYaml, PepperYaml, RealmAuthYaml, RealmYamlConfig};

fn realm_with_mfa(methods: &[&str]) -> RealmYamlConfig {
    RealmYamlConfig {
        auth: Some(RealmAuthYaml {
            mfa_methods: Some(methods.iter().map(|s| (*s).to_string()).collect()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn prod_preamble() -> String {
    "security:\n  key_encryption_key: \"".to_string()
        + &"ab".repeat(32)
        + "\"\nserver:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"10.0.0.1\"]\n\
           storage:\n  data_dir: \"/tmp/hea-19-11\"\n"
}

use crate::config::types::TokenYamlConfig;

mod argon2;
mod credentials;
mod defaults_and_mfa;
mod federation;
mod grants;
mod network;
mod operational;
mod token_and_oidc;
