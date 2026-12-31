use super::provider_warnings;
use crate::config::Config;

fn warnings(security: &str, realm: &str) -> Vec<String> {
    let yaml = format!("security: {security}\nrealms:\n  acme: {realm}\n");
    provider_warnings(&Config::from_yaml_str_unchecked(&yaml).expect("config"))
}

fn of_provider(provider: &str) -> Vec<String> {
    let realm = format!("{{federation: {{providers: {{corp: {{{provider}}}}}}}}}");
    warnings("{}", &realm)
}

fn one(found: &[String], key: &str, said: &str) {
    let [only] = found else {
        panic!("{key}: one warning, got {found:?}");
    };
    let place = format!("realms.acme.federation.providers.corp.{key}: ");
    assert!(only.starts_with(&place) && only.contains(said), "{only}");
}

#[test]
fn a_provider_at_a_private_address_is_named_until_its_network_is_allowed() {
    let realm = r#"{federation: {providers: {corp: {type: oidc,
        token_endpoint: "https://10.1.2.3/token", userinfo_endpoint: "https://idp.example/me",
        jwks_uri: "https://[fd00::7]:8443/jwks"}}}}"#;
    let found = warnings("{}", realm);
    assert_eq!(found.len(), 2, "{found:?}");
    let places = [
        "realms.acme.federation.providers.corp.jwks_uri: ",
        "realms.acme.federation.providers.corp.token_endpoint: ",
    ];
    for (warning, place) in found.iter().zip(places) {
        assert!(warning.starts_with(place), "{warning}");
        assert!(
            warning.contains("security.login_providers.allowed_networks"),
            "{warning}"
        );
    }
    let named = r#"{login_providers: {allowed_networks: ["10.1.0.0/16", "fd00::/8"]}}"#;
    assert_eq!(warnings(named, realm), Vec::<String>::new());
}

#[test]
fn a_private_logout_address_is_named_whatever_networks_the_providers_have() {
    let realm =
        r#"{applications: {crm: {name: CRM, backchannel_logout_uri: "https://10.1.9.9/out"}}}"#;
    for security in [
        "{}",
        r#"{login_providers: {allowed_networks: ["10.1.0.0/16"]}}"#,
    ] {
        let found = warnings(security, realm);
        let [only] = found.as_slice() else {
            panic!("one warning, got {found:?}");
        };
        let place = "realms.acme.applications.crm.backchannel_logout_uri: ";
        assert!(only.starts_with(place), "{only}");
        assert!(!only.contains("allowed_networks"), "{only}");
    }
}

#[test]
fn an_address_that_can_never_work_is_named() {
    for url in ["https://127.0.0.1/token", "https://localhost:8443/token"] {
        let found = of_provider(&format!("type: oidc, token_endpoint: \"{url}\""));
        one(&found, "token_endpoint", "loopback");
    }
    let found = of_provider(r#"type: oidc, token_endpoint: "http://idp.example/token""#);
    one(&found, "token_endpoint", "https");
}

#[test]
fn keys_and_fields_without_an_effect_are_named() {
    one(
        &of_provider(r#"type: saml, slo_url: "https://idp.example/slo""#),
        "slo_url",
        "no effect",
    );
    one(
        &of_provider("type: saml, attribute_map: {mail: email, email: mail}"),
        "attribute_map",
        "`mail`",
    );
    one(
        &of_provider("type: oidc, claim_mappings: {upn: email, email: upn}"),
        "claim_mappings",
        "`upn`",
    );
    let swapped = "type: saml, claim_mappings: {email: mail}";
    one(&of_provider(swapped), "claim_mappings", "`type: saml`");
    let swapped = "type: google, attribute_map: {email: mail}";
    one(&of_provider(swapped), "attribute_map", "`type: google`");
    let unused = "type: github, claim_mappings: {email: mail}";
    one(&of_provider(unused), "claim_mappings", "`type: github`");
    let long = "type: oidc, leeway_seconds: 301";
    one(&of_provider(long), "leeway_seconds", "300 seconds");
}

#[test]
fn a_provider_in_order_has_no_warning() {
    let oidc = r#"type: oidc, issuer: "https://idp.example", leeway_seconds: 300,
        token_endpoint: "https://idp.example/token", jwks_uri: "https://8.8.8.8/jwks",
        claim_mappings: {email: upn, sub: oid, name: full_name}"#;
    let saml = r#"type: saml, entity_id: "https://idp.example", portal_sign_in: true,
        attribute_map: {email: mail, display_name: cn, external_sub: NameID}"#;
    for provider in [oidc, saml, "type: google, client_id: a"] {
        assert_eq!(of_provider(provider), Vec::<String>::new());
    }
}
