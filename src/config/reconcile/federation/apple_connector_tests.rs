use super::build_idp_config;
use crate::config::FederationProviderYaml;
use crate::core::{IdpId, RealmId};
use crate::identity::federation::IdpKind;
use crate::identity::IdentityError;

fn apple_yaml() -> FederationProviderYaml {
    FederationProviderYaml {
        kind: "apple".to_string(),
        client_id: Some("com.example.service".to_string()),
        apple_team_id: Some("A1B2C3D4E5".to_string()),
        apple_key_id: Some("ABCDE12345".to_string()),
        apple_private_key_pem: Some(
            "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----".to_string(),
        ),
        ..FederationProviderYaml::default_oidc()
    }
}

fn build(
    provider: &FederationProviderYaml,
) -> Result<crate::identity::federation::IdpConfig, IdentityError> {
    build_idp_config(
        &RealmId::new(uuid::Uuid::nil()),
        &IdpId::new(uuid::Uuid::nil()),
        "apple",
        provider,
    )
}

#[test]
fn apple_type_yields_the_apple_kind() {
    let cfg = build(&apple_yaml()).expect("apple config");
    assert_eq!(
        cfg.kind,
        IdpKind::Apple,
        "apple must not become generic OIDC"
    );
}

#[test]
fn apple_signing_key_reaches_the_config() {
    let cfg = build(&apple_yaml()).expect("apple config");
    let apple = cfg.apple.as_ref().expect("apple block must be populated");
    assert_eq!(apple.team_id, "A1B2C3D4E5");
    assert_eq!(apple.key_id, "ABCDE12345");
    assert!(apple
        .private_key_pem
        .expose_secret()
        .contains("BEGIN PRIVATE KEY"));
}

#[test]
fn apple_config_constructs_an_apple_connector() {
    use crate::identity::federation::{AppleConnector, StubFederationTransport};
    use std::sync::Arc;

    let cfg = build(&apple_yaml()).expect("apple config");
    AppleConnector::new(
        cfg,
        Arc::new(StubFederationTransport::new()),
        "https://auth.example.com/ui/realms/demo/federation/callback".to_string(),
    )
    .expect("AppleConnector must accept a reconciled apple IdpConfig");
}

#[test]
fn missing_apple_credentials_are_named() {
    for (field, mutate) in [
        ("apple_team_id", 0usize),
        ("apple_key_id", 1),
        ("apple_private_key_pem", 2),
    ] {
        let mut y = apple_yaml();
        match mutate {
            0 => y.apple_team_id = None,
            1 => y.apple_key_id = None,
            _ => y.apple_private_key_pem = None,
        }
        let err = build(&y).expect_err("missing credential must be refused");
        let msg = err.to_string();
        assert!(msg.contains(field), "error must name `{field}`, got: {msg}");
    }
}

#[test]
fn non_pem_apple_key_is_refused() {
    let mut y = apple_yaml();
    y.apple_private_key_pem = Some("not-a-pem-blob".to_string());
    let err = build(&y).expect_err("non-PEM key must be refused");
    assert!(err.to_string().contains("PEM"), "got: {err}");
}

#[test]
fn other_presets_keep_their_kinds() {
    for (kind, expected) in [("google", IdpKind::Oidc), ("github", IdpKind::GitHub)] {
        let y = FederationProviderYaml {
            kind: kind.to_string(),
            client_id: Some("cid".to_string()),
            client_secret: Some(crate::core::FormSecret::new("secret".to_string())),
            ..FederationProviderYaml::default_oidc()
        };
        let cfg = build(&y).unwrap_or_else(|e| panic!("{kind} config: {e}"));
        assert_eq!(cfg.kind, expected, "{kind}");
        assert!(cfg.apple.is_none(), "{kind} must carry no apple block");
    }
}

#[test]
fn unknown_type_is_still_refused() {
    let y = FederationProviderYaml {
        kind: "facebook".to_string(),
        ..FederationProviderYaml::default_oidc()
    };
    let err = build(&y).expect_err("unknown type must be refused");
    assert!(err.to_string().contains("unknown federation provider type"));
}

#[test]
fn microsoft_is_refused_until_it_is_tested() {
    let y = FederationProviderYaml {
        kind: "microsoft".to_string(),
        client_id: Some("cid".to_string()),
        ..FederationProviderYaml::default_oidc()
    };
    let err = build(&y).expect_err("not in the launch set");
    assert!(err.to_string().contains("type: oidc"), "got: {err}");
}
