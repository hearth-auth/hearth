use tracing::info;
use uuid::Uuid;

use super::failures::Failures;
use crate::config::{FederationProviderYaml, FederationYamlConfig};
use crate::core::{IdpId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::IdentityEngine;

pub(super) fn reconcile_federation_for_realm(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    fed: Option<&FederationYamlConfig>,
    failures: &mut Failures,
) {
    let ns = Uuid::new_v5(&Uuid::NAMESPACE_OID, b"hearth.federation.connector.id");
    let mut yaml_ids: std::collections::HashSet<IdpId> = std::collections::HashSet::new();

    for (idp_name, provider) in fed.iter().flat_map(|fed| &fed.providers) {
        let seed = format!("{realm_name}:{idp_name}");
        let idp_id = IdpId::new(Uuid::new_v5(&ns, seed.as_bytes()));
        yaml_ids.insert(idp_id.clone());

        let applied = apply_connector(engine, realm_id, &idp_id, idp_name, provider);
        let what = format!("federation.providers.{idp_name}");
        if failures.keep(realm_name, &what, applied) == Some(true) {
            info!(realm = %realm_name, idp = %idp_name, "applied federation connector");
        }
    }

    let disabled = disable_undeclared_idps(engine, realm_id, realm_name, &yaml_ids);
    failures.keep(realm_name, "federation", disabled);
}

fn apply_connector(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    idp_id: &IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<bool, IdentityError> {
    let cfg = build_idp_config(realm_id, idp_id, idp_name, provider)?;
    let changed = engine.get_idp(realm_id, idp_id)?.as_ref() != Some(&cfg);
    if changed {
        engine.register_idp(&cfg)?;
    }
    Ok(changed)
}

fn disable_undeclared_idps(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_ids: &std::collections::HashSet<IdpId>,
) -> Result<(), IdentityError> {
    for cfg in engine.list_idps(realm_id)? {
        if !yaml_ids.contains(&cfg.id) {
            engine.disable_idp(realm_id, &cfg.id)?;
            info!(realm = %realm_name, idp = %cfg.name, "federation connector is no longer in hearth.yaml; switched off, the links of its users stay");
        }
    }
    Ok(())
}

#[must_use]
pub fn cap_federation_leeway(requested: Option<u32>) -> u32 {
    requested.map_or_else(
        crate::identity::federation::IdpConfig::default_leeway_seconds,
        |s| s.min(300),
    )
}

pub(super) fn check_provider(
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<(), IdentityError> {
    build_idp_config(
        &RealmId::new(Uuid::nil()),
        &IdpId::new(Uuid::nil()),
        idp_name,
        provider,
    )
    .map(|_| ())
}

fn refuse_microsoft(
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<(), IdentityError> {
    if provider.kind == "microsoft" {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "federation connector '{idp_name}': `type: microsoft` is not available, because \
                 it accepts every Microsoft tenant. Name your tenant with `type: oidc` and its \
                 issuer, endpoints and jwks_uri; keep the key '{idp_name}', so that the links of \
                 your users stay"
            ),
        });
    }
    Ok(())
}

fn build_idp_config(
    realm_id: &RealmId,
    idp_id: &IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
    use crate::core::Timestamp;
    use crate::identity::federation::{preset_lookup, FederationSecret, IdpConfig, IdpKind};

    if provider.kind == "saml" {
        return build_saml_idp_config(realm_id, idp_id, idp_name, provider);
    }

    refuse_microsoft(idp_name, provider)?;
    let preset = preset_lookup(&provider.kind);
    let kind = match (preset, provider.kind.as_str()) {
        (Some(p), _) => p.kind,
        (None, "oidc") => IdpKind::Oidc,
        (None, other) => {
            return Err(IdentityError::InvalidInput {
                reason: format!(
                    "unknown federation provider type '{other}' \
                     (expected: oidc|google|apple|github|saml)"
                ),
            });
        }
    };

    let display_name = provider
        .display_name
        .clone()
        .or_else(|| preset.map(|p| p.display_name.to_string()))
        .unwrap_or_else(|| idp_name.to_string());

    let required = |key: &str, value: &Option<String>, default: Option<&str>| {
        value
            .clone()
            .or_else(|| default.map(str::to_string))
            .ok_or_else(|| IdentityError::InvalidInput {
                reason: format!("federation connector '{idp_name}' is missing `{key}`"),
            })
    };
    let issuer = required("issuer", &provider.issuer, preset.map(|p| p.issuer))?;
    let authorization_endpoint = required(
        "authorization_endpoint",
        &provider.authorization_endpoint,
        preset.map(|p| p.authorization_endpoint),
    )?;
    let token_endpoint = required(
        "token_endpoint",
        &provider.token_endpoint,
        preset.map(|p| p.token_endpoint),
    )?;
    let userinfo_endpoint = provider
        .userinfo_endpoint
        .clone()
        .or_else(|| preset.and_then(|p| p.userinfo_endpoint.map(str::to_string)));
    let jwks_uri = provider
        .jwks_uri
        .clone()
        .or_else(|| preset.and_then(|p| p.jwks_uri.map(str::to_string)));
    if kind == IdpKind::Oidc {
        required("jwks_uri", &jwks_uri, None)?;
    }
    let client_id = required("client_id", &provider.client_id, None)?;
    if kind != IdpKind::Apple && provider.client_secret.is_none() {
        required("client_secret", &None, None)?;
    }

    let scopes = provider
        .scopes
        .clone()
        .or_else(|| preset.map(|p| p.default_scopes.iter().map(|s| (*s).to_string()).collect()))
        .unwrap_or_else(|| ["openid", "email", "profile"].map(str::to_string).to_vec());

    let apple_cfg = if kind == IdpKind::Apple {
        build_apple_config(idp_name, provider)?
    } else {
        None
    };

    let now = Timestamp::from_micros(0);

    Ok(IdpConfig {
        id: idp_id.clone(),
        realm_id: realm_id.clone(),
        name: idp_name.to_string(),
        kind,
        display_name,
        issuer,
        authorization_endpoint,
        token_endpoint,
        userinfo_endpoint,
        jwks_uri,
        scopes,
        client_id,
        client_secret: FederationSecret::new(
            provider
                .client_secret
                .as_ref()
                .map_or_else(String::new, |s| s.expose().to_string()),
        ),
        claim_mappings: provider.claim_mappings.clone().unwrap_or_default(),
        leeway_seconds: cap_federation_leeway(provider.leeway_seconds),
        sign_authn_requests: false,
        portal_sign_in: false,
        disabled: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        apple: apple_cfg,
        created_at: now,
        updated_at: now,
    })
}

fn build_apple_config(
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<Option<crate::identity::federation::AppleConfig>, IdentityError> {
    use crate::identity::federation::{AppleConfig, FederationSecret};

    let missing = |field: &str| IdentityError::InvalidInput {
        reason: format!(
            "federation connector '{idp_name}' has `type: apple` but is missing `{field}` \
             (Sign In with Apple authenticates with an ES256 private_key_jwt assertion, \
             not a static client_secret)"
        ),
    };
    let team_id = provider
        .apple_team_id
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing("apple_team_id"))?;
    let key_id = provider
        .apple_key_id
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing("apple_key_id"))?;
    let private_key_pem = provider
        .apple_private_key_pem
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing("apple_private_key_pem"))?;
    if !private_key_pem.contains("-----BEGIN") {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "federation connector '{idp_name}': `apple_private_key_pem` is not PEM \
                 (expected a `-----BEGIN PRIVATE KEY-----` block)"
            ),
        });
    }
    Ok(Some(AppleConfig {
        team_id,
        key_id,
        private_key_pem: FederationSecret::new(private_key_pem),
    }))
}

fn build_saml_idp_config(
    realm_id: &RealmId,
    idp_id: &IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
    use crate::core::Timestamp;
    use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};

    let entity_id = provider
        .entity_id
        .clone()
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("SAML federation connector '{idp_name}' missing `entity_id`"),
        })?;
    let sso_url = provider
        .sso_url
        .clone()
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("SAML federation connector '{idp_name}' missing `sso_url`"),
        })?;
    let cert = provider
        .idp_certificate_pem
        .clone()
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("SAML federation connector '{idp_name}' missing `idp_certificate_pem`"),
        })?;

    let display_name = provider
        .display_name
        .clone()
        .unwrap_or_else(|| idp_name.to_string());
    let attribute_map = provider.attribute_map.clone().unwrap_or_default();

    let now = Timestamp::from_micros(0);
    Ok(IdpConfig {
        id: idp_id.clone(),
        realm_id: realm_id.clone(),
        name: idp_name.to_string(),
        kind: IdpKind::Saml,
        display_name,
        issuer: entity_id,
        authorization_endpoint: sso_url,
        token_endpoint: String::new(),
        userinfo_endpoint: provider.slo_url.clone(),
        jwks_uri: None,
        scopes: Vec::new(),
        client_id: String::new(),
        client_secret: FederationSecret::new(cert),
        claim_mappings: attribute_map,
        leeway_seconds: crate::identity::federation::IdpConfig::default_leeway_seconds(),
        sign_authn_requests: provider.sign_authn_requests.unwrap_or(false),
        portal_sign_in: provider.portal_sign_in.unwrap_or(false),
        disabled: false,
        want_assertions_signed: provider.want_assertions_signed.unwrap_or(false),
        trust_asserted_email: provider.trust_asserted_email.unwrap_or(false),
        apple: None,
        created_at: now,
        updated_at: now,
    })
}

#[cfg(test)]
mod apple_connector_tests;
