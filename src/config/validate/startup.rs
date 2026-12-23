use std::net::SocketAddr;

use crate::config::{Config, EmailTransport, ValidationIssue};

pub fn parse_key_32(hex_text: &str) -> Result<[u8; 32], &'static str> {
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_text, &mut key)
        .map_err(|_| "must be 64 hex characters (32 bytes): openssl rand -hex 32")?;
    if key == [0u8; 32] {
        return Err("must not be all zeros: openssl rand -hex 32");
    }
    Ok(key)
}

pub(super) fn validate_startup_all(config: &Config, issues: &mut Vec<ValidationIssue>) {
    let mut refuse = |field: &str, reason: String| {
        issues.push(ValidationIssue {
            field: field.to_string(),
            reason,
        });
    };

    let address = format!("{}:{}", config.server.bind_address, config.server.port);
    if address.parse::<SocketAddr>().is_err() {
        refuse(
            "server.bind_address",
            format!(
                "'{}' is not an IP address; write an IPv6 address in brackets, for example [::]",
                config.server.bind_address
            ),
        );
    }
    if let Some(name) = &config.server.default_realm {
        let declared = match &config.realms {
            Some(realms) => realms.contains_key(name),
            None => name == "default",
        };
        if !declared {
            refuse(
                "server.default_realm",
                format!("'{name}' is not a realm of this file"),
            );
        }
    }
    if config.email.transport == EmailTransport::Mailcatcher && !config.dev_mode {
        refuse(
            "email.transport",
            "mailcatcher is only for `hearth serve --dev`".to_string(),
        );
    }
    let nonce_secret = config.security.dpop_nonce_secret.as_deref();
    for (field, value) in [
        (
            "security.dpop_nonce_secret",
            nonce_secret.filter(|value| *value != "auto"),
        ),
        (
            "security.key_encryption_key",
            config.security.key_encryption_key.as_deref(),
        ),
    ] {
        if let Some(Err(reason)) = value.map(parse_key_32) {
            refuse(field, reason.to_string());
        }
    }

    for (realm, cfg) in config.realms.iter().flatten() {
        if cfg.applications.is_some() && cfg.oauth_clients.is_some() {
            refuse(
                &format!("realms.{realm}.oauth_clients"),
                "is another name for `applications`; write all applications of the realm under \
                 `applications`"
                    .to_string(),
            );
        }
    }
}
