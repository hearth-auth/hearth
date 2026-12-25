use std::collections::HashMap;

use crate::config::types::{ApplicationYamlConfig, RealmYamlConfig, ValidationIssue};

use super::VALID_GRANT_TYPES;

fn validate_app_id_token_alg(
    prefix: &str,
    app: &ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(alg) = &app.id_token_signed_response_alg else {
        return;
    };
    let reason = match crate::identity::IdTokenSigningAlg::parse(alg) {
        Err(_) => {
            "must be \"RS256\" or \"EdDSA\" (case-sensitive); \"none\" and symmetric HS* \
             algorithms are never supported"
        }
        Ok(_) => return,
    };
    issues.push(ValidationIssue {
        field: format!("{prefix}.id_token_signed_response_alg"),
        reason: reason.to_string(),
    });
}

fn validate_app_require_pkce(
    prefix: &str,
    app: &ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    let confidential = app.confidential == Some(true) || app.jwks_json().is_some();
    if app.require_pkce == Some(false) && !confidential {
        issues.push(ValidationIssue {
            field: format!("{prefix}.require_pkce"),
            reason: "false is allowed only for a confidential application \
                     (confidential: true, or an inline jwks for private_key_jwt)"
                .to_string(),
        });
    }
}

fn validate_app_uris(prefix: &str, app: &ApplicationYamlConfig, issues: &mut Vec<ValidationIssue>) {
    for (key, uri, loopback) in [
        ("backchannel_logout_uri", &app.backchannel_logout_uri, false),
        (
            "frontchannel_logout_uri",
            &app.frontchannel_logout_uri,
            true,
        ),
    ] {
        if let Some(Err(e)) = uri
            .as_deref()
            .map(|uri| crate::identity::validate_logout_uri(key, uri, loopback))
        {
            issues.push(ValidationIssue {
                field: format!("{prefix}.{key}"),
                reason: e.to_string(),
            });
        }
    }
    for uri in app.post_logout_redirect_uris.iter().flatten() {
        if let Err(e) = crate::identity::validate_redirect_uri(uri) {
            issues.push(ValidationIssue {
                field: format!("{prefix}.post_logout_redirect_uris"),
                reason: e.to_string(),
            });
        }
    }
    for origin in app.cors_origins.iter().flatten() {
        if let Err(e) = crate::identity::validate_cors_origin(origin) {
            issues.push(ValidationIssue {
                field: format!("{prefix}.cors_origins"),
                reason: e.to_string(),
            });
        }
    }
}

fn validate_app_consent(
    prefix: &str,
    app: &ApplicationYamlConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    use crate::identity::ClientTrustLevel::{FirstParty, ThirdParty};
    let reason = match (app.trust_level, app.require_consent) {
        (Some(ThirdParty), Some(false)) => {
            "false is not possible for a third_party application: Hearth always asks the user"
        }
        (Some(FirstParty), Some(true)) => {
            "true is not possible for a first_party application: set trust_level: third_party"
        }
        _ => return,
    };
    issues.push(ValidationIssue {
        field: format!("{prefix}.require_consent"),
        reason: reason.to_string(),
    });
}

fn validate_app_exchange_clients(
    prefix: &str,
    app: &ApplicationYamlConfig,
    apps: &std::collections::HashMap<String, ApplicationYamlConfig>,
    issues: &mut Vec<ValidationIssue>,
) {
    for entry in app.token_exchange_clients.iter().flatten() {
        if !apps.contains_key(entry) && entry.parse::<crate::core::ClientId>().is_err() {
            issues.push(ValidationIssue {
                field: format!("{prefix}.token_exchange_clients"),
                reason: format!(
                    "'{entry}' is neither an application of this realm nor a client ID"
                ),
            });
        }
    }
}

fn validate_app_jwks(prefix: &str, app: &ApplicationYamlConfig, issues: &mut Vec<ValidationIssue>) {
    if let Some(jwks) = app.jwks_json() {
        if let Err(reason) = crate::identity::validate_client_jwks(&jwks) {
            issues.push(ValidationIssue {
                field: format!("{prefix}.jwks"),
                reason,
            });
        }
    }
}

pub(super) fn validate_realm_applications_all(
    realms: Option<&HashMap<String, RealmYamlConfig>>,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(realms) = realms else { return };
    for (realm_name, cfg) in realms {
        let Some(apps) = cfg.oauth_clients.as_ref().or(cfg.applications.as_ref()) else {
            continue;
        };
        for (app_key, app) in apps {
            let prefix = format!("realms.{realm_name}.applications.{app_key}");
            if app.name.trim().is_empty() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.name"),
                    reason: "must not be empty".to_string(),
                });
            }
            if let Some(grant_types) = &app.grant_types {
                for gt in grant_types {
                    if !VALID_GRANT_TYPES.contains(&gt.as_str()) {
                        issues.push(ValidationIssue {
                            field: format!("{prefix}.grant_types"),
                            reason: format!(
                                "unknown grant type '{}'; valid types are: {}",
                                gt,
                                VALID_GRANT_TYPES.join(", ")
                            ),
                        });
                    }
                }
            }
            validate_app_exchange_clients(&prefix, app, apps, issues);
            validate_app_id_token_alg(&prefix, app, issues);
            validate_app_jwks(&prefix, app, issues);
            validate_app_require_pkce(&prefix, app, issues);
            validate_app_uris(&prefix, app, issues);
            validate_app_consent(&prefix, app, issues);
            if app.confidential == Some(true) {
                if let Some(secret) = &app.client_secret {
                    if secret.trim().is_empty() {
                        issues.push(ValidationIssue {
                            field: format!("{prefix}.client_secret"),
                            reason: "must not be empty on a confidential client. An empty \
                                     secret is accepted by `client_secret_basic` as \
                                     `Basic base64(\"<client_id>:\")`, so anyone who knows \
                                     the client id can authenticate as it. Set a real \
                                     secret, or set `confidential: false`."
                                .to_string(),
                        });
                    }
                }
            }
            let needs_redirect_uri = app.grant_types.as_ref().is_none_or(|gts| {
                gts.iter()
                    .any(|gt| gt == "authorization_code" || gt == "implicit")
            });
            match &app.redirect_uris {
                None if needs_redirect_uri => {
                    issues.push(ValidationIssue {
                        field: format!("{prefix}.redirect_uris"),
                        reason: "at least one redirect URI is required for a client that uses \
                                 the authorization_code grant"
                            .to_string(),
                    });
                }
                Some(uris) if uris.is_empty() && needs_redirect_uri => {
                    issues.push(ValidationIssue {
                        field: format!("{prefix}.redirect_uris"),
                        reason: "at least one redirect URI is required for a client that uses \
                                 the authorization_code grant"
                            .to_string(),
                    });
                }
                None => {}
                Some(uris) => {
                    for uri in uris {
                        if uri.is_empty() {
                            issues.push(ValidationIssue {
                                field: format!("{prefix}.redirect_uris"),
                                reason: "redirect URIs must not be empty strings".to_string(),
                            });
                        }
                    }
                }
            }
            let is_confidential = app.confidential.unwrap_or(false);
            if is_confidential && app.client_secret.is_none() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.client_secret"),
                    reason: "client_secret is required when confidential is true".to_string(),
                });
            }
            if !is_confidential && app.client_secret.is_some() {
                issues.push(ValidationIssue {
                    field: format!("{prefix}.confidential"),
                    reason: "confidential must be true when client_secret is provided".to_string(),
                });
            }
        }
    }
}
