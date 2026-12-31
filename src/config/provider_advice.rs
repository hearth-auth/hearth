use std::collections::BTreeMap;
use std::net::IpAddr;

use axum::http::Uri;

use super::types::{Config, FederationProviderYaml};
use crate::webhook::OutboundPolicy;

const OIDC_FIELDS: [&str; 7] = [
    "sub",
    "email",
    "email_verified",
    "name",
    "given_name",
    "family_name",
    "picture",
];
const SAML_FIELDS: [&str; 5] = [
    "email",
    "display_name",
    "first_name",
    "last_name",
    "external_sub",
];
const MAX_LEEWAY_SECONDS: u32 = 300;

#[must_use]
pub fn provider_warnings(config: &Config) -> Vec<String> {
    let named = config.security.login_providers.policy().ok();
    let policy = named.as_ref().unwrap_or(OutboundPolicy::public_only());
    let mut warnings = Vec::new();
    for (realm_name, realm) in config.realms.iter().flatten() {
        for (name, provider) in realm.federation.iter().flat_map(|f| &f.providers) {
            let place = format!("realms.{realm_name}.federation.providers.{name}");
            let found = unused_keys(provider)
                .into_iter()
                .chain(unknown_fields(provider))
                .chain(unreachable_endpoints(provider, policy));
            warnings.extend(found.map(|(key, text)| format!("{place}.{key}: {text}")));
        }
        for (name, app) in realm.applications.iter().flatten() {
            let uri = app.backchannel_logout_uri.as_deref();
            if uri.is_some_and(|uri| is_refused(uri, OutboundPolicy::public_only())) {
                warnings.push(format!(
                    "realms.{realm_name}.applications.{name}.backchannel_logout_uri: Hearth does \
                     not call private addresses here, so this application gets no logout notice"
                ));
            }
        }
    }
    warnings.sort();
    warnings
}

fn unused_keys(p: &FederationProviderYaml) -> Vec<(&'static str, String)> {
    let saml = p.kind == "saml";
    let mut found: Vec<(&str, String)> = if saml {
        [
            ("issuer", p.issuer.is_some()),
            ("authorization_endpoint", p.authorization_endpoint.is_some()),
            ("token_endpoint", p.token_endpoint.is_some()),
            ("userinfo_endpoint", p.userinfo_endpoint.is_some()),
            ("jwks_uri", p.jwks_uri.is_some()),
            ("client_id", p.client_id.is_some()),
            ("client_secret", p.client_secret.is_some()),
            ("scopes", p.scopes.is_some()),
            ("claim_mappings", p.claim_mappings.is_some()),
            ("leeway_seconds", p.leeway_seconds.is_some()),
        ]
        .to_vec()
    } else {
        [
            ("entity_id", p.entity_id.is_some()),
            ("sso_url", p.sso_url.is_some()),
            ("idp_certificate_pem", p.idp_certificate_pem.is_some()),
            ("portal_sign_in", p.portal_sign_in.is_some()),
            ("sign_authn_requests", p.sign_authn_requests.is_some()),
            ("want_assertions_signed", p.want_assertions_signed.is_some()),
            ("trust_asserted_email", p.trust_asserted_email.is_some()),
            ("attribute_map", p.attribute_map.is_some()),
        ]
        .to_vec()
    }
    .into_iter()
    .filter(|(_, set)| *set)
    .map(|(key, _)| (key, format!("is not used for `type: {}`", p.kind)))
    .collect();
    if matches!(p.kind.as_str(), "github" | "apple") && p.claim_mappings.is_some() {
        let text = format!("is not used for `type: {}`", p.kind);
        found.push(("claim_mappings", text));
    }
    if p.slo_url.is_some() {
        let text =
            "has no effect: signing out of Hearth does not sign the user out of the provider";
        found.push(("slo_url", text.to_string()));
    }
    if p.leeway_seconds.is_some_and(|s| s > MAX_LEEWAY_SECONDS) {
        let text = format!("is above the limit, so {MAX_LEEWAY_SECONDS} seconds are used");
        found.push(("leeway_seconds", text));
    }
    found
}

fn unknown_fields(p: &FederationProviderYaml) -> Vec<(&'static str, String)> {
    let (key, map, fields): (_, &Option<BTreeMap<_, _>>, &[&str]) = match p.kind.as_str() {
        "saml" => ("attribute_map", &p.attribute_map, &SAML_FIELDS),
        "github" | "apple" => return Vec::new(),
        _ => ("claim_mappings", &p.claim_mappings, &OIDC_FIELDS),
    };
    map.iter()
        .flat_map(BTreeMap::keys)
        .filter(|field| !fields.contains(&field.as_str()))
        .map(|field| {
            let known = fields.join(", ");
            let text = format!(
                "`{field}` is not a field that Hearth fills in, so this line has no effect. The \
                 key is the Hearth field ({known}), and the value is the provider's name for it"
            );
            (key, text)
        })
        .collect()
}

fn unreachable_endpoints(
    p: &FederationProviderYaml,
    policy: &OutboundPolicy,
) -> Vec<(&'static str, String)> {
    if p.kind == "saml" {
        return Vec::new();
    }
    [
        ("token_endpoint", &p.token_endpoint),
        ("userinfo_endpoint", &p.userinfo_endpoint),
        ("jwks_uri", &p.jwks_uri),
    ]
    .into_iter()
    .filter_map(|(key, url)| Some((key, unreachable(url.as_deref()?, policy)?)))
    .collect()
}

fn is_refused(url: &str, policy: &OutboundPolicy) -> bool {
    let url = url.parse::<Uri>().ok();
    let host = url.as_ref().and_then(Uri::host).unwrap_or_default();
    let host = host.trim_matches(['[', ']']);
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| !policy.allows(ip))
}

fn unreachable(url: &str, policy: &OutboundPolicy) -> Option<String> {
    if url.starts_with("http://") {
        return Some("Hearth calls this address only over https, so it cannot be used".to_string());
    }
    is_refused(url, policy).then(|| {
        "Hearth does not call this private address. If it is inside your own network, name the \
         network under `security.login_providers.allowed_networks`; loopback addresses are never called"
            .to_string()
    })
}

#[cfg(test)]
mod tests;
