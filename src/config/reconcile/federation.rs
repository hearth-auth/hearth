use tracing::{info, warn};
use uuid::Uuid;

use super::failures::Failures;
use crate::config::{FederationProviderYaml, FederationYamlConfig};
use crate::core::{IdpId, RealmId, Uri};
use crate::identity::error::IdentityError;
use crate::identity::{IdentityEngine, RegistrationPolicy};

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
        if let Some((cfg, changed)) = failures.keep(realm_name, &what, applied) {
            warn_about_certificates(realm_name, &cfg);
            if changed {
                info!(realm = %realm_name, idp = %idp_name, "applied federation connector");
            }
        }
    }

    if let Some(fed) = fed {
        let told = warn_of_closed_providers(engine, realm_id, realm_name, fed);
        failures.keep(realm_name, "federation", told);
    }

    let disabled = disable_undeclared_idps(engine, realm_id, realm_name, &yaml_ids, failures);
    failures.keep(realm_name, "federation", disabled);
}

fn apply_connector(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    idp_id: &IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<(crate::identity::federation::IdpConfig, bool), IdentityError> {
    let cfg = build_idp_config(realm_id, idp_id, idp_name, provider)?;
    let changed = engine.get_idp(realm_id, idp_id)?.as_ref() != Some(&cfg);
    if changed {
        engine.register_idp(&cfg)?;
    }
    Ok((cfg, changed))
}

fn warn_of_closed_providers(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    fed: &FederationYamlConfig,
) -> Result<(), IdentityError> {
    let policy = engine
        .get_realm(realm_id)?
        .and_then(|realm| realm.config().registration_policy.clone());
    let closed = providers_closed_to_new_users(policy.as_ref(), fed);
    if !closed.is_empty() {
        warn!(
            realm = %realm_name,
            providers = closed.join(", "),
            "registration is closed, so these providers sign in existing users only; to let new \
             users in, set `allow_new_users: true` on the provider or change `auth.registration`"
        );
    }
    Ok(())
}

fn disable_undeclared_idps(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
    realm_name: &str,
    yaml_ids: &std::collections::HashSet<IdpId>,
    failures: &mut Failures,
) -> Result<(), IdentityError> {
    for cfg in engine.list_idps(realm_id)? {
        if yaml_ids.contains(&cfg.id) {
            continue;
        }
        let disabled = engine.disable_idp(realm_id, &cfg.id);
        let what = format!("federation.providers.{}", cfg.name);
        if failures.keep(realm_name, &what, disabled).is_some() {
            info!(realm = %realm_name, idp = %cfg.name, "federation connector is no longer in hearth.yaml; switched off, the links of its users stay");
        }
    }
    Ok(())
}

fn warn_about_certificates(realm: &str, cfg: &crate::identity::federation::IdpConfig) {
    use crate::core::Clock as _;
    use crate::identity::federation::{saml::certificate_expiry_notices, IdpKind};

    if cfg.kind != IdpKind::Saml {
        return;
    }
    let now = crate::core::SystemClock.now();
    for notice in certificate_expiry_notices(cfg.client_secret.expose_secret(), now) {
        tracing::warn!(%realm, idp = %cfg.name, "{notice}; sign-in still works: Hearth trusts the key");
    }
}

const MICROSOFT_REFUSAL: &str = "`type: microsoft` is not supported yet. Use \
     `type: oidc` with the endpoints of your own tenant";

#[must_use]
fn providers_closed_to_new_users<'a>(
    policy: Option<&RegistrationPolicy>,
    fed: &'a FederationYamlConfig,
) -> Vec<&'a str> {
    if let Some(RegistrationPolicy::Open | RegistrationPolicy::DomainRestricted(_)) = policy {
        return Vec::new();
    }
    fed.providers
        .iter()
        .filter(|(_, provider)| !provider.allow_new_users)
        .map(|(name, _)| name.as_str())
        .collect()
}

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

fn build_idp_config(
    realm_id: &RealmId,
    idp_id: &IdpId,
    idp_name: &str,
    provider: &FederationProviderYaml,
) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
    let config = read_idp_config(realm_id, idp_id, idp_name, provider)?;
    refuse_unusable(&config)?;
    Ok(config)
}

fn refuse_unusable(config: &crate::identity::federation::IdpConfig) -> Result<(), IdentityError> {
    use crate::identity::federation::IdpKind;

    let refused = |key: &str, reason: &str| {
        Err(IdentityError::InvalidInput {
            reason: format!("federation connector '{}': `{key}` {reason}", config.name),
        })
    };
    let saml = config.kind == IdpKind::Saml;
    if !saml && config.client_id.trim().is_empty() {
        return refused("client_id", "must not be empty");
    }
    let (sign_in, other) = if saml {
        ("sso_url", "slo_url")
    } else {
        ("authorization_endpoint", "userinfo_endpoint")
    };
    let endpoints = [
        (sign_in, Some(&config.authorization_endpoint)),
        ("token_endpoint", (!saml).then_some(&config.token_endpoint)),
        (other, config.userinfo_endpoint.as_ref()),
        ("jwks_uri", config.jwks_uri.as_ref()),
    ];
    for (key, url) in endpoints {
        let Some(url) = url else { continue };
        let web = url.starts_with("https://") || url.starts_with("http://");
        if !web || url.contains(char::is_whitespace) || Uri::try_from(url.clone()).is_err() {
            return refused(key, "must be an http or https URL");
        }
    }
    let shared = ["common", "organizations", "consumers"]
        .map(|tenant| format!("https://login.microsoftonline.com/{tenant}/"));
    for (key, url) in [
        ("issuer", &config.issuer),
        ("authorization_endpoint", &config.authorization_endpoint),
        ("token_endpoint", &config.token_endpoint),
    ] {
        if shared.iter().any(|prefix| url.starts_with(prefix)) {
            return refused(
                key,
                "must name one Microsoft tenant; Hearth does not accept the sign-ins of every \
                 tenant",
            );
        }
    }
    Ok(())
}

fn provider_kind(kind: &str) -> Result<crate::identity::federation::IdpKind, IdentityError> {
    use crate::identity::federation::{preset_lookup, IdpKind};

    if let Some(preset) = preset_lookup(kind) {
        return Ok(preset.kind);
    }
    match kind {
        "oidc" => Ok(IdpKind::Oidc),
        "microsoft" => Err(IdentityError::InvalidInput {
            reason: MICROSOFT_REFUSAL.to_string(),
        }),
        other => Err(IdentityError::InvalidInput {
            reason: format!(
                "unknown federation provider type '{other}' \
                 (expected: oidc|google|apple|github|saml)"
            ),
        }),
    }
}

fn read_idp_config(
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

    let preset = preset_lookup(&provider.kind);
    let kind = provider_kind(&provider.kind)?;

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
        allow_new_users: provider.allow_new_users,
        apple: apple_cfg,
        created_at: Timestamp::from_micros(0),
        updated_at: Timestamp::from_micros(0),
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
        allow_new_users: provider.allow_new_users,
        apple: None,
        created_at: now,
        updated_at: now,
    })
}

#[cfg(test)]
mod apple_connector_tests;

#[cfg(test)]
mod new_user_tests {
    use super::{providers_closed_to_new_users, FederationProviderYaml, FederationYamlConfig};
    use crate::identity::RegistrationPolicy;

    #[test]
    fn a_closed_realm_names_the_providers_that_let_nobody_new_in() {
        let mut fed = FederationYamlConfig::default();
        fed.providers
            .insert("google".to_string(), FederationProviderYaml::default_oidc());
        fed.providers.insert(
            "okta".to_string(),
            FederationProviderYaml {
                allow_new_users: true,
                ..FederationProviderYaml::default_oidc()
            },
        );
        for closed in [
            None,
            Some(RegistrationPolicy::Disabled),
            Some(RegistrationPolicy::InviteOnly),
        ] {
            assert_eq!(
                providers_closed_to_new_users(closed.as_ref(), &fed),
                ["google"],
                "{closed:?}"
            );
        }
        let open = providers_closed_to_new_users(Some(&RegistrationPolicy::Open), &fed);
        assert!(open.is_empty(), "{open:?}");
    }
}
