use hearth_test_support::common;

use std::collections::HashMap;

use hearth::config::reconcile::{cap_federation_leeway, reconcile_realms, AppReconcileAction};
use hearth::config::{AuthConfig, Config, RealmYamlConfig};
use hearth::core::{PageRequest, MAX_PAGE_LIMIT};
use hearth::identity::{
    AccessTokenAuthorization, ApplicationStatus, ClientTrustLevel, CreateOrganizationRequest,
    CreateRealmRequest, OrganizationStatus, RealmConfig, RealmStatus,
};

fn config_with_realms(realms: Option<HashMap<String, RealmYamlConfig>>) -> Config {
    let mut config = Config::dev();
    config.realms = realms;
    config
}

#[tokio::test]
async fn creates_default_realm_when_no_yaml_and_no_storage() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let config = config_with_realms(None);
    let report = reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    assert_eq!(report.created, vec!["default"]);
    assert_eq!(report.updated, [] as [std::string::String; 0]);
    assert_eq!(report.archived, [] as [std::string::String; 0]);

    let realm = identity
        .get_realm_by_name("default")
        .expect("get_realm_by_name")
        .expect("default realm should exist");
    assert_eq!(realm.name(), "default");
    assert_eq!(realm.status(), RealmStatus::Active);

    let role = harness
        .rbac()
        .get_role_by_name(realm.id(), "realm.admin")
        .expect("get_role_by_name")
        .expect("seed role must be installed on the default realm");
    assert_eq!(role.name, "realm.admin");
}

#[tokio::test]
async fn the_default_realm_follows_the_auth_block_of_a_file_without_realms() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let mut config = config_with_realms(None);
    config.auth.mfa_required = Some(true);
    config.auth.session_ttl = Some("12h".to_string());
    reconcile_realms(harness.identity(), harness.authz(), &config).expect("reconcile");

    let realm = harness.identity().get_realm_by_name("default").unwrap();
    let stored = realm.expect("the default realm").config().clone();
    assert_eq!(stored.mfa_required, Some(true).into());
    assert_eq!(stored.session_ttl_micros, Some(43_200_000_000));
}

#[tokio::test]
async fn the_admin_console_follows_the_global_passkey_prompt() {
    use hearth::identity::PasskeyPrompt;
    let harness = common::TestHarness::in_process().await.expect("harness");
    let console = || {
        let id = hearth::core::RealmId::new(uuid::Uuid::nil());
        let realm = harness.identity().get_realm(&id).expect("get_realm");
        realm.expect("system realm").config().passkey_prompt
    };
    let mut config = config_with_realms(None);
    reconcile_realms(harness.identity(), harness.authz(), &config).expect("reconcile");
    assert_eq!(console(), Some(PasskeyPrompt::EveryLogin));

    config.auth = serde_norway::from_str("passkey_prompt: off").expect("auth");
    reconcile_realms(harness.identity(), harness.authz(), &config).expect("reconcile");
    assert_eq!(console(), Some(PasskeyPrompt::Off));
}

#[tokio::test]
async fn the_admin_console_follows_the_file_when_a_realm_in_it_fails() {
    use hearth::identity::PasskeyPrompt;
    let harness = common::TestHarness::in_process().await.expect("harness");
    let user = hearth::config::SeedUserYamlConfig {
        email: "not an address".to_string(),
        display_name: "Clerk".to_string(),
        password: "correct horse battery staple".to_string(),
        email_verified: true,
        roles: vec!["viewer".to_string()],
        attributes: std::collections::BTreeMap::default(),
    };
    let realm = RealmYamlConfig {
        seed_users: Some(vec![user]),
        ..RealmYamlConfig::default()
    };
    let realms = HashMap::from([("portal".to_string(), realm)]);
    let mut config = config_with_realms(Some(realms));
    config.auth = serde_norway::from_str("passkey_prompt: off").expect("auth");
    let applied = reconcile_realms(harness.identity(), harness.authz(), &config);
    let failure = applied.expect_err("a bad address").to_string();
    assert!(failure.contains("portal"), "{failure}");

    let console = hearth::core::RealmId::new(uuid::Uuid::nil());
    let realm = harness.identity().get_realm(&console).expect("get_realm");
    let prompt = realm.expect("system realm").config().passkey_prompt;
    assert_eq!(prompt, Some(PasskeyPrompt::Off));
}

#[tokio::test]
async fn the_default_realm_follows_the_global_passkey_prompt() {
    use hearth::identity::PasskeyPrompt;
    let harness = common::TestHarness::in_process().await.expect("harness");
    let prompt = || {
        let realm = harness.identity().get_realm_by_name("default");
        let realm = realm.expect("lookup").expect("default realm");
        realm.config().passkey_prompt
    };
    let mut config = config_with_realms(None);
    reconcile_realms(harness.identity(), harness.authz(), &config).expect("reconcile");
    assert_eq!(prompt(), Some(PasskeyPrompt::EveryLogin));

    config.auth = serde_norway::from_str("passkey_prompt: off").expect("auth");
    reconcile_realms(harness.identity(), harness.authz(), &config).expect("reconcile");
    assert_eq!(prompt(), Some(PasskeyPrompt::Off));
}

#[tokio::test]
async fn skips_reconciliation_when_realms_exist_and_no_yaml_key() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    identity
        .create_realm(&CreateRealmRequest {
            name: "existing".to_string(),
            config: None,
        })
        .expect("create existing realm");

    let config = config_with_realms(None);
    let report = reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    assert_eq!(report.created, [] as [std::string::String; 0]);
    assert_eq!(report.updated, [] as [std::string::String; 0]);
    assert_eq!(report.archived, [] as [std::string::String; 0]);

    assert!(identity
        .get_realm_by_name("existing")
        .expect("get")
        .is_some());
}

#[tokio::test]
async fn creates_realm_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let mut realms = HashMap::new();
    realms.insert("portal".to_string(), RealmYamlConfig::default());

    let config = config_with_realms(Some(realms));
    let report = reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    assert_eq!(report.created, vec!["portal"]);

    let realm = identity
        .get_realm_by_name("portal")
        .expect("get")
        .expect("portal should exist");
    assert_eq!(realm.status(), RealmStatus::Active);
}

#[tokio::test]
async fn updates_realm_config_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    identity
        .create_realm(&CreateRealmRequest {
            name: "portal".to_string(),
            config: Some(RealmConfig {
                session_ttl_micros: Some(3_600_000_000),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");

    let mut realms = HashMap::new();
    realms.insert(
        "portal".to_string(),
        RealmYamlConfig {
            session_ttl: Some("12h".to_string()),
            ..RealmYamlConfig::default()
        },
    );

    let mut config = config_with_realms(Some(realms));
    config.auth = AuthConfig::default();

    let report = reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    assert_eq!(report.updated, vec!["portal"]);
    assert_eq!(report.unarchived, [] as [std::string::String; 0]);
    assert_eq!(report.created, [] as [std::string::String; 0]);

    let realm = identity
        .get_realm_by_name("portal")
        .expect("get")
        .expect("portal should exist");
    assert_eq!(realm.config().session_ttl_micros, Some(43_200_000_000));
}

#[tokio::test]
async fn archives_realm_removed_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    identity
        .create_realm(&CreateRealmRequest {
            name: "keep".to_string(),
            config: None,
        })
        .expect("create keep");
    identity
        .create_realm(&CreateRealmRequest {
            name: "remove-me".to_string(),
            config: None,
        })
        .expect("create remove-me");

    let mut realms = HashMap::new();
    realms.insert("keep".to_string(), RealmYamlConfig::default());

    let config = config_with_realms(Some(realms));
    let report = reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    assert_eq!(report.archived, vec!["remove-me"]);

    let archived = identity
        .get_realm_by_name("remove-me")
        .expect("get")
        .expect("should still exist");
    assert_eq!(archived.status(), RealmStatus::Archived);

    let kept = identity
        .get_realm_by_name("keep")
        .expect("get")
        .expect("should exist");
    assert_eq!(kept.status(), RealmStatus::Active);
}

#[tokio::test]
async fn unarchives_realm_that_reappears_in_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "comeback".to_string(),
            config: None,
        })
        .expect("create");
    identity
        .update_realm(
            realm.id(),
            &hearth::identity::UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..Default::default()
            },
        )
        .expect("archive");

    let mut realms = HashMap::new();
    realms.insert("comeback".to_string(), RealmYamlConfig::default());

    let config = config_with_realms(Some(realms));
    let report = reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    assert_eq!(report.unarchived, vec!["comeback"]);

    let realm = identity
        .get_realm_by_name("comeback")
        .expect("get")
        .expect("should exist");
    assert_eq!(realm.status(), RealmStatus::Active);
}

#[tokio::test]
async fn idempotent_reconciliation() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let mut realms = HashMap::new();
    realms.insert("stable".to_string(), RealmYamlConfig::default());

    let config = config_with_realms(Some(realms));

    let report1 = reconcile_realms(identity, harness.authz(), &config).expect("reconcile 1");
    assert_eq!(report1.created, vec!["stable"]);

    let report2 = reconcile_realms(identity, harness.authz(), &config).expect("reconcile 2");
    assert!(report2.created.is_empty(), "no creates on second run");
    assert!(report2.updated.is_empty(), "no updates on second run");
    assert!(report2.archived.is_empty(), "no archives on second run");
    assert!(report2.unarchived.is_empty(), "no unarchives on second run");
}

#[tokio::test]
async fn reconcile_federation_wires_claim_mappings_to_idp() {
    use hearth::config::{FederationProviderYaml, FederationYamlConfig};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let mut claim_mappings = std::collections::BTreeMap::new();
    claim_mappings.insert("email".to_string(), "upn".to_string());
    claim_mappings.insert("name".to_string(), "displayName".to_string());

    let mut providers = std::collections::HashMap::new();
    providers.insert(
        "entra".to_string(),
        FederationProviderYaml {
            kind: "oidc".to_string(),
            apple_team_id: None,
            apple_key_id: None,
            apple_private_key_pem: None,
            display_name: Some("Microsoft Entra".to_string()),
            issuer: Some("https://login.microsoftonline.com/tenant-id/v2.0".to_string()),
            authorization_endpoint: Some(
                "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/authorize".to_string(),
            ),
            token_endpoint: Some(
                "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token".to_string(),
            ),
            userinfo_endpoint: None,
            jwks_uri: Some(
                "https://login.microsoftonline.com/tenant-id/discovery/v2.0/keys".to_string(),
            ),
            client_id: Some("app-id".to_string()),
            client_secret: Some(hearth::core::FormSecret::new("app-secret".to_string())),
            scopes: None,
            claim_mappings: Some(claim_mappings.clone()),
            leeway_seconds: None,
            entity_id: None,
            sso_url: None,
            slo_url: None,
            idp_certificate_pem: None,
            portal_sign_in: None,
            sign_authn_requests: None,
            want_assertions_signed: None,
            trust_asserted_email: None,
            allow_new_users: false,
            attribute_map: None,
        },
    );

    let mut realms = HashMap::new();
    realms.insert(
        "corp".to_string(),
        RealmYamlConfig {
            federation: Some(FederationYamlConfig {
                providers,
                link_existing_accounts: None,
            }),
            ..RealmYamlConfig::default()
        },
    );

    let config = config_with_realms(Some(realms));
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    let realm = identity
        .get_realm_by_name("corp")
        .expect("lookup realm")
        .expect("corp realm exists");
    let idps = identity.list_idps(realm.id()).expect("list idps");
    let entra = idps.iter().find(|c| c.name == "entra").expect("entra idp");

    assert_eq!(
        entra.claim_mappings.get("email").map(String::as_str),
        Some("upn")
    );
    assert_eq!(
        entra.claim_mappings.get("name").map(String::as_str),
        Some("displayName")
    );
}

#[tokio::test]
async fn reconcile_saml_federation_wires_the_connector_switches_to_idp() {
    use hearth::config::{FederationProviderYaml, FederationYamlConfig};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let mut providers = std::collections::HashMap::new();
    providers.insert(
        "strict".to_string(),
        FederationProviderYaml {
            kind: "saml".to_string(),
            display_name: Some("Strict IdP".to_string()),
            entity_id: Some("https://idp.example.com/strict".to_string()),
            sso_url: Some("https://idp.example.com/strict/sso".to_string()),
            idp_certificate_pem: Some(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            ),
            want_assertions_signed: Some(true),
            sign_authn_requests: Some(true),
            portal_sign_in: Some(true),
            ..FederationProviderYaml::default_oidc()
        },
    );
    providers.insert(
        "lax".to_string(),
        FederationProviderYaml {
            kind: "saml".to_string(),
            display_name: Some("Lax IdP".to_string()),
            entity_id: Some("https://idp.example.com/lax".to_string()),
            sso_url: Some("https://idp.example.com/lax/sso".to_string()),
            idp_certificate_pem: Some(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            ),
            want_assertions_signed: None,
            ..FederationProviderYaml::default_oidc()
        },
    );

    let mut realms = HashMap::new();
    realms.insert(
        "corp".to_string(),
        RealmYamlConfig {
            federation: Some(FederationYamlConfig {
                providers,
                link_existing_accounts: None,
            }),
            ..RealmYamlConfig::default()
        },
    );

    let config = config_with_realms(Some(realms));
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    let realm = identity
        .get_realm_by_name("corp")
        .expect("lookup realm")
        .expect("corp realm exists");
    let idps = identity.list_idps(realm.id()).expect("list idps");

    let strict = idps
        .iter()
        .find(|c| c.name == "strict")
        .expect("strict idp");
    assert!(
        strict.want_assertions_signed,
        "want_assertions_signed: true must survive reconcile"
    );
    assert!(strict.sign_authn_requests, "sign_authn_requests is applied");
    assert!(strict.portal_sign_in, "portal_sign_in is applied");

    let lax = idps.iter().find(|c| c.name == "lax").expect("lax idp");
    assert!(
        !lax.want_assertions_signed,
        "omitted want_assertions_signed must default to false"
    );
    assert!(!lax.sign_authn_requests && !lax.portal_sign_in);
}

#[tokio::test]
async fn reconcile_applies_post_logout_redirect_uris_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hearth.yaml");
    std::fs::write(
        &path,
        r#"
realms:
  demo:
    applications:
      demo-spa:
        name: "Demo SPA"
        confidential: false
        redirect_uris:
          - "http://localhost:5173/callback"
        grant_types:
          - authorization_code
        post_logout_redirect_uris:
          - "http://localhost:5173"
"#,
    )
    .expect("write config");

    let config = Config::from_file_as_dev(&path).expect("config must parse");
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    let realm = identity
        .get_realm_by_name("demo")
        .expect("lookup realm")
        .expect("demo realm exists");
    let clients = identity
        .list_clients(realm.id(), &hearth::core::PageRequest::new(0, 10))
        .expect("list clients");
    let client = clients
        .items
        .iter()
        .find(|c| c.client_name() == "Demo SPA")
        .expect("demo-spa client exists");

    assert_eq!(
        client.post_logout_redirect_uris(),
        ["http://localhost:5173"],
        "YAML post_logout_redirect_uris must land on the reconciled client"
    );
}

#[tokio::test]
async fn reconcile_applies_id_token_signed_response_alg_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hearth.yaml");
    let config_with = |alg_line: &str| {
        std::fs::write(
            &path,
            format!(
                r#"
realms:
  rs256demo:
    applications:
      legacy-rp:
        name: "Legacy RP"
        redirect_uris:
          - "https://rp.example.com/callback"
        grant_types:
          - authorization_code
{alg_line}
"#
            ),
        )
        .expect("write config");
        Config::from_file_as_dev(&path).expect("config must parse")
    };
    let find_client = || {
        let realm = identity
            .get_realm_by_name("rs256demo")
            .expect("lookup realm")
            .expect("realm exists");
        let client = identity
            .list_clients(realm.id(), &hearth::core::PageRequest::new(0, 10))
            .expect("list clients")
            .items
            .into_iter()
            .find(|c| c.client_name() == "Legacy RP")
            .expect("client exists");
        (realm, client)
    };

    let config = config_with("        id_token_signed_response_alg: RS256");
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile");
    let (realm, client) = find_client();
    assert_eq!(
        client.id_token_signed_response_alg(),
        hearth::identity::IdTokenSigningAlg::Rs256
    );
    assert_eq!(
        identity
            .realm_jwks(realm.id())
            .expect("jwks")
            .keys
            .iter()
            .filter(|k| k.kty == "RSA" && k.alg == "RS256")
            .count(),
        1,
        "an RS256 application provisions and publishes the realm's RSA key"
    );

    let config = config_with("");
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile again");
    let (_realm, client) = find_client();
    assert_eq!(
        client.id_token_signed_response_alg(),
        hearth::identity::IdTokenSigningAlg::EdDsa,
        "YAML is authoritative: without the key the client reverts to EdDSA"
    );
}

#[tokio::test]
async fn reconcile_federation_carries_trust_asserted_email_to_the_idp() {
    use hearth::config::{FederationProviderYaml, FederationYamlConfig};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let mut providers = std::collections::HashMap::new();
    for (name, trust) in [("corp-okta", Some(true)), ("corp-adfs", None)] {
        providers.insert(
            name.to_string(),
            FederationProviderYaml {
                kind: "saml".to_string(),
                display_name: Some(name.to_string()),
                entity_id: Some("https://idp.example".to_string()),
                sso_url: Some("https://idp.example/sso".to_string()),
                idp_certificate_pem: Some(
                    "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----".to_string(),
                ),
                trust_asserted_email: trust,
                allow_new_users: name == "corp-okta",
                ..FederationProviderYaml::default_oidc()
            },
        );
    }

    let mut realms = HashMap::new();
    realms.insert(
        "trustcorp".to_string(),
        RealmYamlConfig {
            federation: Some(FederationYamlConfig {
                providers,
                link_existing_accounts: None,
            }),
            ..RealmYamlConfig::default()
        },
    );

    let config = config_with_realms(Some(realms));
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile");

    let realm = identity
        .get_realm_by_name("trustcorp")
        .expect("lookup realm")
        .expect("trustcorp realm exists");
    let idps = identity.list_idps(realm.id()).expect("list idps");

    let okta = idps
        .iter()
        .find(|c| c.name == "corp-okta")
        .expect("corp-okta idp");
    assert!(
        okta.trust_asserted_email,
        "trust_asserted_email: true in YAML must reach the connector, or the \
         operator's opt-in is a no-op and SAML account linking stays unreachable"
    );

    let adfs = idps
        .iter()
        .find(|c| c.name == "corp-adfs")
        .expect("corp-adfs idp");
    assert!(
        !adfs.trust_asserted_email,
        "an omitted trust_asserted_email must default to false: turning it on \
         lets the upstream IdP claim any address in the realm"
    );
    assert!(
        okta.allow_new_users,
        "allow_new_users reaches the connector"
    );
    assert!(!adfs.allow_new_users);
}

#[tokio::test]
async fn reconcile_application_carries_its_jwks_and_dpop_flag() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hearth.yaml");
    let write = |app_lines: &str| {
        std::fs::write(
            &path,
            format!(
                r#"
realms:
  jwksdemo:
    applications:
      bank-rp:
        name: "Bank RP"
        redirect_uris:
          - "https://rp.example.com/callback"
        grant_types:
          - authorization_code
        dpop_bound_access_tokens: true
{app_lines}
"#
            ),
        )
        .expect("write config");
        Config::from_file_as_dev(&path)
    };

    let config = write(
        r"        jwks:
          keys:
            - kty: OKP
              crv: Ed25519
              kid: k1
              alg: EdDSA
              use: sig
              x: 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    )
    .expect("an inline JWKS is valid");
    reconcile_realms(identity, harness.authz(), &config).expect("reconcile");
    let realm = identity
        .get_realm_by_name("jwksdemo")
        .expect("lookup realm")
        .expect("realm exists");
    let client = identity
        .list_clients(realm.id(), &hearth::core::PageRequest::new(0, 10))
        .expect("list clients")
        .items
        .into_iter()
        .find(|c| c.client_name() == "Bank RP")
        .expect("client exists");
    assert!(
        client.dpop_bound_access_tokens(),
        "dpop_bound_access_tokens is stored"
    );
    let jwks: serde_json::Value =
        serde_json::from_str(client.jwks().expect("the JWKS is stored")).expect("JSON");
    assert_eq!(jwks["keys"][0]["kid"], "k1");
    assert!(!client.is_public(), "a client holding keys is never public");

    reconcile_realms(identity, harness.authz(), &config).expect("reconcile again");
}

#[tokio::test]
async fn reconcile_applies_require_pkce_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hearth.yaml");
    let write = |require_pkce: &str| {
        std::fs::write(
            &path,
            format!(
                r#"
realms:
  pkcedemo:
    applications:
      conf-rp:
        name: "Confidential RP"
        redirect_uris:
          - "https://rp.example.com/callback"
        grant_types:
          - authorization_code
        confidential: true
        client_secret: "a-confidential-rp-secret-780"
{require_pkce}
"#
            ),
        )
        .expect("write config");
        Config::from_file_as_dev(&path).expect("config")
    };
    let stored = || {
        let realm = identity
            .get_realm_by_name("pkcedemo")
            .expect("lookup realm")
            .expect("realm exists");
        identity
            .list_clients(realm.id(), &hearth::core::PageRequest::new(0, 10))
            .expect("list clients")
            .items
            .into_iter()
            .find(|c| c.client_name() == "Confidential RP")
            .expect("client exists")
            .require_pkce()
    };

    reconcile_realms(
        identity,
        harness.authz(),
        &write("        require_pkce: false"),
    )
    .expect("reconcile");
    assert!(!stored(), "require_pkce: false is stored at create");
    reconcile_realms(identity, harness.authz(), &write("")).expect("reconcile");
    assert!(stored(), "an absent key means require_pkce: true");
    reconcile_realms(
        identity,
        harness.authz(),
        &write("        require_pkce: false"),
    )
    .expect("reconcile");
    assert!(
        !stored(),
        "a reconcile applies require_pkce: false to an existing client"
    );
}

#[tokio::test]
async fn a_reload_moves_a_role_to_the_other_end_of_the_longest_chain() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let config = |names: &[String]| {
        let mut roles: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| hearth::config::RoleYamlConfig {
                name: name.clone(),
                description: None,
                permissions: vec![],
                parents: i
                    .checked_sub(1)
                    .map(|p| names[p].clone())
                    .into_iter()
                    .collect(),
                scope_kind: None,
            })
            .collect();
        if names[0] != "r00" {
            roles.reverse();
        }
        let realm = RealmYamlConfig {
            roles: Some(roles),
            ..RealmYamlConfig::default()
        };
        config_with_realms(Some(HashMap::from([("portal".to_string(), realm)])))
    };
    let mut names: Vec<String> = (0..10).map(|i| format!("r{i:02}")).collect();
    reconcile_realms(harness.identity(), harness.authz(), &config(&names)).expect("first");
    names.rotate_right(1);
    reconcile_realms(harness.identity(), harness.authz(), &config(&names)).expect("reload");

    let realm = harness
        .identity()
        .get_realm_by_name("portal")
        .expect("get")
        .expect("portal");
    let role = |name: &str| {
        harness
            .rbac()
            .get_role_by_name(realm.id(), name)
            .expect("lookup")
            .expect("role")
    };
    assert_eq!(role("r09").parent_roles, []);
    assert_eq!(role("r00").parent_roles, [role("r09").id]);
}

#[tokio::test]
async fn no_file_can_archive_an_organization_that_was_created_at_runtime() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("create realm");
    let org = identity
        .create_organization(
            realm.id(),
            &CreateOrganizationRequest {
                name: "Customer".to_string(),
                slug: "customer".to_string(),
                ..Default::default()
            },
        )
        .expect("create organization");

    for file in [
        "realms: { acme: { organizations: { corp: { name: Corp } } } }",
        "realms: { acme: { organizations: {} } }",
        "realms: { acme: {} }",
    ] {
        if let Ok(mut config) = Config::from_yaml_str_unchecked(file) {
            config.dev_mode = true;
            reconcile_realms(identity, harness.authz(), &config).expect("reconcile");
        }
        let stored = identity
            .get_organization(realm.id(), org.id())
            .expect("read organization")
            .expect("the organization is still there");
        assert_eq!(stored.status(), OrganizationStatus::Active, "{file}");
    }
}

#[tokio::test]
async fn reconcile_applies_token_exchange_clients_from_yaml() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hearth.yaml");
    let agent = "7ac9423f-1e63-44ea-8f27-868f0c4dd612";
    let reconcile = |list: &str| {
        let yaml = format!(
            "realms:\n  exchange:\n    applications:\n      app:\n        name: App\n        \
             redirect_uris: [\"https://app.example.com/cb\"]\n{list}      service:\n        \
             name: Service\n        redirect_uris: [\"https://service.example.com/cb\"]\n"
        );
        std::fs::write(&path, yaml).expect("write config");
        let config = Config::from_file_as_dev(&path).expect("config must parse");
        reconcile_realms(identity, harness.authz(), &config).expect("reconcile");
        let realm = identity.get_realm_by_name("exchange").unwrap().unwrap();
        let clients = identity
            .list_clients(realm.id(), &hearth::core::PageRequest::new(0, 10))
            .unwrap()
            .items;
        let by_name = |name: &str| clients.iter().find(|c| c.client_name() == name).unwrap();
        (
            by_name("App").token_exchange_clients().to_vec(),
            by_name("Service").client_id().clone(),
        )
    };
    assert_eq!(reconcile("").0, []);
    let list = format!("        token_exchange_clients: [service, {agent}]\n");
    let (listed, service) = reconcile(&list);
    assert_eq!(listed, [service, agent.parse().unwrap()]);
    assert_eq!(reconcile("").0, [], "a list removed from the file is empty");
}

#[tokio::test]
async fn a_long_group_name_outside_ascii_gets_a_shorter_slug() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let ascii = "a".repeat(70);
    let accented = "\u{e9}".repeat(40);
    let yaml = format!(
        "realms:\n  acme:\n    groups:\n      - name: \"{ascii}\"\n      - name: \"{accented}\"\n"
    );
    let config = hearth::config::Config::from_yaml_str_unchecked(&yaml).expect("config");
    reconcile_realms(harness.identity(), harness.rbac(), &config).expect("reconcile");
    let realm = harness
        .identity()
        .get_realm_by_name("acme")
        .expect("get realm")
        .expect("realm exists");
    let slugs: std::collections::BTreeSet<String> = harness
        .rbac()
        .list_groups(realm.id(), &hearth::core::PageRequest::default())
        .expect("list groups")
        .items
        .into_iter()
        .map(|group| group.slug)
        .collect();
    assert_eq!(
        slugs,
        std::collections::BTreeSet::from(["a".repeat(63), "\u{e9}".repeat(31)])
    );
}

#[tokio::test]
async fn a_role_made_by_hand_with_other_rights_is_a_named_failure() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let role = |name: &str, permission: &str| hearth::config::RoleYamlConfig {
        name: name.to_string(),
        description: None,
        permissions: vec![permission.to_string()],
        parents: vec![],
        scope_kind: None,
    };
    let start = |roles: Vec<hearth::config::RoleYamlConfig>| {
        let declared = |name: &str| hearth::config::PermissionYamlConfig {
            name: name.to_string(),
            display_name: name.to_string(),
            description: None,
            category: None,
        };
        let realm = RealmYamlConfig {
            permissions: Some(vec![declared("payments.refund"), declared("till.open")]),
            roles: Some(roles),
            ..RealmYamlConfig::default()
        };
        let realms = HashMap::from([("portal".to_string(), realm)]);
        reconcile_realms(
            harness.identity(),
            harness.authz(),
            &config_with_realms(Some(realms)),
        )
    };
    start(vec![]).expect("first start");
    let realm = harness.identity().get_realm_by_name("portal").unwrap();
    let realm = realm.expect("portal").id().clone();
    let by_hand = harness
        .rbac()
        .create_role(
            &realm,
            &hearth::rbac::CreateRoleRequest {
                name: "cashier".to_string(),
                ..Default::default()
            },
        )
        .expect("role made by hand");

    let refused = start(vec![
        role("cashier", "payments.refund"),
        role("clerk", "till.open"),
    ])
    .expect_err("the file and the role differ")
    .to_string();

    for part in ["portal", "roles.cashier", "rename", "delete"] {
        assert!(refused.contains(part), "{part}: {refused}");
    }
    let named = |name: &str| harness.rbac().get_role_by_name(&realm, name).unwrap();
    assert_eq!(named("cashier"), Some(by_hand.clone()));
    assert!(named("clerk").is_some(), "the other roles are applied");

    harness
        .rbac()
        .delete_role(&realm, &by_hand.id, false)
        .expect("the way out that the message names");
    start(vec![role("cashier", "payments.refund")]).expect("the role comes from the file");
}

#[tokio::test]
async fn nothing_in_the_file_uses_a_role_of_the_same_name_that_was_made_by_hand() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let role = |name: &str, parents: &[&str]| hearth::config::RoleYamlConfig {
        name: name.to_string(),
        description: None,
        permissions: vec!["docs.read".to_string()],
        parents: parents.iter().map(ToString::to_string).collect(),
        scope_kind: None,
    };
    let start = |roles: Vec<hearth::config::RoleYamlConfig>, with_user: bool| {
        let declared = |name: &str| hearth::config::PermissionYamlConfig {
            name: name.to_string(),
            display_name: name.to_string(),
            description: None,
            category: None,
        };
        let user = hearth::config::SeedUserYamlConfig {
            email: "clerk@example.com".to_string(),
            display_name: "Clerk".to_string(),
            password: "correct horse battery staple".to_string(),
            email_verified: true,
            attributes: std::collections::BTreeMap::default(),
            roles: vec!["viewer".to_string()],
        };
        let realm = RealmYamlConfig {
            permissions: Some(vec![declared("docs.read"), declared("payments.refund")]),
            roles: Some(roles),
            seed_users: with_user.then(|| vec![user]),
            ..RealmYamlConfig::default()
        };
        let realms = HashMap::from([("portal".to_string(), realm)]);
        reconcile_realms(
            harness.identity(),
            harness.authz(),
            &config_with_realms(Some(realms)),
        )
    };
    start(vec![role("editor", &[])], false).expect("first start");
    let realm = harness.identity().get_realm_by_name("portal").unwrap();
    let realm = realm.expect("portal").id().clone();
    let by_hand = |name: &str| {
        let request = hearth::rbac::CreateRoleRequest {
            name: name.to_string(),
            permissions: vec![hearth::rbac::Permission::new("payments.refund").unwrap()],
            ..Default::default()
        };
        harness.rbac().create_role(&realm, &request).unwrap()
    };
    let viewer = by_hand("viewer");
    let named = |name: &str| harness.rbac().get_role_by_name(&realm, name).unwrap();
    let editor = named("editor");
    let file = || {
        vec![
            role("chief", &["editor"]),
            role("editor", &["viewer"]),
            role("viewer", &[]),
            role("inspector", &["realm.member"]),
        ]
    };

    let refused = start(file(), true).expect_err("viewer differs").to_string();

    for part in [
        "roles.viewer",
        "roles.editor: ",
        "parent 'viewer'",
        "roles.chief: ",
        "parent 'editor'",
        "seed_users",
    ] {
        assert!(refused.contains(part), "{part}: {refused}");
    }
    assert!(!refused.contains("clerk@example.com"), "{refused}");
    assert_eq!(named("editor"), editor, "the child stays as it was");
    assert_eq!(named("chief"), None, "and so does a grandchild");
    assert!(
        named("inspector").is_some(),
        "a built-in parent needs no entry in the file"
    );
    let clerk = || {
        harness
            .identity()
            .get_user_by_email(&realm, "clerk@example.com")
    };
    assert_eq!(clerk().unwrap().map(|user| user.id().clone()), None);

    harness
        .rbac()
        .delete_role(&realm, &viewer.id, false)
        .unwrap();
    start(file(), true).expect("children are applied after their parents in any order");
    let chief = named("chief").expect("chief");
    assert_eq!(chief.parent_roles, [named("editor").expect("editor").id]);
    let clerk = clerk().unwrap().expect("the seed user");
    let held = harness.rbac().list_user_assignments(&realm, clerk.id());
    let held: Vec<_> = held.unwrap().into_iter().map(|a| a.role_id).collect();
    assert_eq!(held, [named("viewer").expect("viewer").id]);
}

#[derive(Clone, Default)]
struct CapturedLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_reload_logs_how_many_holders_it_takes_over_a_token_limit() {
    use hearth::core::{OrganizationId, UserId};
    use hearth::rbac::{AssignRoleRequest, CreateGroupRequest, GroupMember, Scope, Subject};

    let harness = common::TestHarness::in_process().await.expect("harness");
    let reload = |permissions: usize| {
        let names: Vec<String> = (0..permissions).map(|n| format!("docs.p{n}")).collect();
        let role =
            |name: &str, permissions: &[String], parents: &[&str]| hearth::config::RoleYamlConfig {
                name: name.to_string(),
                description: None,
                permissions: permissions.to_vec(),
                parents: parents.iter().map(ToString::to_string).collect(),
                scope_kind: Some("any".to_string()),
            };
        let realm = RealmYamlConfig {
            permissions: Some(
                names
                    .iter()
                    .map(|name| hearth::config::PermissionYamlConfig {
                        name: name.clone(),
                        display_name: name.clone(),
                        description: None,
                        category: None,
                    })
                    .collect(),
            ),
            roles: Some(vec![
                role("base", &names, &[]),
                role("editor", &[], &["base"]),
                role("other", &names[..1], &[]),
            ]),
            ..RealmYamlConfig::default()
        };
        let config = config_with_realms(Some(HashMap::from([("portal".to_string(), realm)])));
        let log = CapturedLog::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            reconcile_realms(harness.identity(), harness.authz(), &config).expect("reload");
        });
        let bytes = log.0.lock().expect("log").clone();
        let text = String::from_utf8(bytes).expect("utf8");
        text.lines()
            .filter(|line| line.contains("over a token limit"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(reload(50), [] as [&str; 0]);

    let realm = harness.identity().get_realm_by_name("portal");
    let realm = realm.expect("get").expect("portal").id().clone();
    let rbac = harness.rbac();
    let assign = |subject: Subject, role: &str| {
        let role = rbac.get_role_by_name(&realm, role).expect("lookup");
        let req = AssignRoleRequest {
            subject,
            role_id: role.expect("role").id,
            scope: Scope::Realm,
            assigned_by: None,
        };
        rbac.assign_role(&realm, &req).expect("assign");
    };
    let users: Vec<UserId> = (0..4).map(|_| UserId::generate()).collect();
    assign(Subject::User(users[0].clone()), "editor");
    let req = CreateGroupRequest {
        name: "staff".to_string(),
        slug: "staff".to_string(),
        description: None,
    };
    let group = rbac.create_group(&realm, &req).expect("group").id;
    let member = GroupMember::User(users[1].clone());
    rbac.add_group_member(&realm, &group, &member)
        .expect("member");
    assign(Subject::Group(group), "base");
    rbac.add_additional_role(
        &realm,
        &OrganizationId::generate(),
        &users[2],
        "editor",
        None,
    )
    .expect("extra role");
    assign(Subject::User(users[3].clone()), "other");

    let logged = reload(101);
    assert_eq!(logged.len(), 1, "{logged:?}");
    for part in ["users=3", "limit=permissions_per_token", "limit_value=100"] {
        assert!(logged[0].contains(part), "{part}: {logged:?}");
    }
    for user in &users[..3] {
        assert!(!logged[0].contains(&user.to_string()), "{logged:?}");
    }
    assert_eq!(
        reload(101),
        [] as [&str; 0],
        "an unchanged file says nothing"
    );
}

const FROZEN: &str = "frozen";

fn file_with(names: &[&str]) -> Config {
    config_with_realms(Some(
        names
            .iter()
            .map(|name| ((*name).to_string(), RealmYamlConfig::default()))
            .collect(),
    ))
}

struct Frozen {
    harness: common::TestHarness,
    realm: hearth::core::RealmId,
}

impl Frozen {
    async fn new() -> Self {
        let harness = common::TestHarness::in_process().await.expect("harness");
        let created = harness.identity().create_realm(&CreateRealmRequest {
            name: FROZEN.to_string(),
            config: None,
        });
        let realm = created.expect("create").id().clone();
        let frozen = Self { harness, realm };
        frozen.set(RealmStatus::Suspended);
        frozen
    }

    fn set(&self, status: RealmStatus) {
        let request = hearth::identity::UpdateRealmRequest {
            status: Some(status),
            ..Default::default()
        };
        let identity = self.harness.identity();
        identity.update_realm(&self.realm, &request).expect("set");
    }

    fn apply(&self, names: &[&str]) -> hearth::config::reconcile::ReconcileReport {
        let config = file_with(names);
        reconcile_realms(self.harness.identity(), self.harness.authz(), &config).expect("reconcile")
    }

    fn status(&self) -> RealmStatus {
        let realm = self.harness.identity().get_realm(&self.realm);
        realm.expect("get").expect("realm").status()
    }
}

#[tokio::test]
async fn a_suspended_realm_that_comes_back_into_the_file_is_still_suspended() {
    let frozen = Frozen::new().await;
    for round in 0..2 {
        assert_eq!(frozen.apply(&["other"]).archived, [FROZEN], "round {round}");
        assert_eq!(frozen.apply(&["other"]).archived, [] as [String; 0]);
        assert_eq!(frozen.status(), RealmStatus::Archived);

        let back = frozen.apply(&["other", FROZEN]);
        assert_eq!(back.still_suspended, [FROZEN], "round {round}");
        assert_eq!(back.unarchived, [] as [String; 0]);
        assert_eq!(frozen.status(), RealmStatus::Suspended, "round {round}");

        let again = frozen.apply(&["other", FROZEN]);
        assert_eq!(again.still_suspended, [] as [String; 0]);
        assert_eq!(frozen.status(), RealmStatus::Suspended);
    }
}

#[tokio::test]
async fn unsuspend_ends_the_suspension_of_a_realm_that_came_back() {
    let frozen = Frozen::new().await;
    frozen.apply(&["other"]);
    frozen.apply(&["other", FROZEN]);
    let identity = frozen.harness.identity();
    let actor = hearth::audit::AuditContext {
        actor: hearth::audit::Actor::System,
        metadata: None,
    };
    identity
        .set_realm_suspended(&frozen.realm, false, &actor)
        .expect("unsuspend");
    assert_eq!(frozen.status(), RealmStatus::Active);

    frozen.apply(&["other"]);
    let back = frozen.apply(&["other", FROZEN]);
    assert_eq!(back.unarchived, [FROZEN]);
    assert_eq!(frozen.status(), RealmStatus::Active);
}

#[tokio::test]
async fn suspend_and_unsuspend_change_nothing_while_the_realm_is_out_of_the_file() {
    for suspended in [true, false] {
        let frozen = Frozen::new().await;
        frozen.apply(&["other"]);
        let identity = frozen.harness.identity();
        let actor = hearth::audit::AuditContext {
            actor: hearth::audit::Actor::System,
            metadata: None,
        };
        let refused = identity.set_realm_suspended(&frozen.realm, suspended, &actor);
        assert!(
            matches!(refused, Err(hearth::identity::IdentityError::RealmArchived)),
            "{refused:?}"
        );
        assert_eq!(frozen.status(), RealmStatus::Archived);
        frozen.apply(&["other", FROZEN]);
        assert_eq!(frozen.status(), RealmStatus::Suspended);
    }
}

#[tokio::test]
async fn a_suspended_realm_that_left_the_file_can_be_deleted() {
    let frozen = Frozen::new().await;
    frozen.apply(&["other"]);
    let identity = frozen.harness.identity();
    identity.delete_realm(&frozen.realm).expect("delete");
    assert!(identity.get_realm(&frozen.realm).expect("get").is_none());
}

const EVERY_SETTING: &str = r#"
        name: App
        slug: the-app
        redirect_uris: ["https://app.example.com/cb"]
        trust_level: first_party
        declared_scopes: [openid, email]
        consent_spans_orgs: true
        client_logo_url: "https://app.example.com/logo.png"
        access_token_authorization: introspection
        token_exchange_clients: [service]
        backchannel_logout_uri: "https://app.example.com/back"
        frontchannel_logout_uri: "https://app.example.com/front"
        mfa_required: true
        cors_origins: ["https://spa.example.com"]
"#;

fn file_with_apps(apps: &str) -> Config {
    let yaml = format!("shop:\n    applications:\n{apps}");
    config_with_realms(Some(serde_norway::from_str(&yaml).expect("realms")))
}

#[tokio::test]
async fn an_application_has_every_setting_of_the_file_from_its_first_start() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let service =
        "      service: { name: Service, redirect_uris: [\"https://s.example.com/cb\"] }\n";
    let both = file_with_apps(&format!("      app:{EVERY_SETTING}{service}"));
    let only_service = file_with_apps(service);
    let apply = |config: &Config| {
        let report = reconcile_realms(h.identity(), h.authz(), config).expect("reconcile");
        let actions = report.applications.into_iter();
        actions.map(|a| (a.app_key, a.action)).collect::<Vec<_>>()
    };
    let id = |key: &str| hearth::config::reconcile::deterministic_client_id("shop", key);
    let app = || {
        let realm = h.identity().get_realm_by_name("shop").unwrap().unwrap();
        let app = h.identity().get_client(realm.id(), &id("app")).unwrap();
        app.expect("the application")
    };

    assert_eq!(apply(&both).len(), 2);
    let first = app();
    assert_eq!(first.slug(), "the-app");
    assert_eq!(first.trust_level(), ClientTrustLevel::FirstParty);
    assert!(!first.require_consent());
    assert_eq!(first.declared_scopes(), ["openid", "email"]);
    assert!(first.consent_spans_orgs());
    assert_eq!(
        first.client_logo_url(),
        Some("https://app.example.com/logo.png")
    );
    assert_eq!(
        first.access_token_authorization(),
        AccessTokenAuthorization::Introspection
    );
    assert_eq!(first.token_exchange_clients(), [id("service")]);
    assert_eq!(
        first.backchannel_logout_uri(),
        Some("https://app.example.com/back")
    );
    assert_eq!(
        first.frontchannel_logout_uri(),
        Some("https://app.example.com/front")
    );
    assert_eq!(first.mfa_required(), Some(true).into());
    assert_eq!(first.cors_origins(), ["https://spa.example.com"]);
    assert!(first.is_yaml_managed());

    assert_eq!(apply(&both), [], "the second start changes nothing");
    assert_eq!(
        apply(&only_service),
        [("App".to_string(), AppReconcileAction::Archived)]
    );
    assert_eq!(app().status(), ApplicationStatus::Archived);
    assert_eq!(
        apply(&both),
        [("app".to_string(), AppReconcileAction::Restored)]
    );
    assert_eq!(app().status(), ApplicationStatus::Active);
}

#[tokio::test]
async fn an_application_past_the_first_page_that_left_the_file_is_archived() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = |i| {
        format!("      a{i}: {{ name: A{i}, redirect_uris: [\"https://a.example.com/cb\"] }}\n")
    };
    let count = u64::from(MAX_PAGE_LIMIT) + 1;
    let all: String = (0..count).map(app).collect();
    reconcile_realms(h.identity(), h.authz(), &file_with_apps(&all)).expect("first");
    reconcile_realms(h.identity(), h.authz(), &file_with_apps(&app(0))).expect("reload");

    let realm = h.identity().get_realm_by_name("shop").unwrap().unwrap();
    let mut active = Vec::new();
    for offset in [0, count - 1] {
        let page = PageRequest::new(offset, MAX_PAGE_LIMIT);
        let page = h.identity().list_clients(realm.id(), &page).unwrap();
        assert_eq!(page.total, count);
        let clients = page.items.into_iter();
        active.extend(clients.filter(|c| c.status() == ApplicationStatus::Active));
    }
    let names: Vec<_> = active
        .iter()
        .map(hearth::identity::OAuthClient::client_name)
        .collect();
    assert_eq!(names, ["A0"]);
}

#[tokio::test]
async fn a_realm_past_the_first_page_that_left_the_file_is_archived() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let count = u64::from(MAX_PAGE_LIMIT) + 1;
    for i in 0..count {
        let request = CreateRealmRequest {
            name: format!("r{i}"),
            config: None,
        };
        h.identity().create_realm(&request).expect("create");
    }
    let before = h.identity().list_realms(&PageRequest::new(0, 1)).unwrap();
    let report = reconcile_realms(h.identity(), h.authz(), &file_with(&["r0"])).expect("reload");
    assert_eq!(u64::try_from(report.archived.len()).unwrap(), count - 1);
    assert_eq!(before.total, count);
    for i in 1..count {
        let realm = h.identity().get_realm_by_name(&format!("r{i}")).unwrap();
        assert_eq!(realm.unwrap().status(), RealmStatus::Archived, "r{i}");
    }
}

#[test]
fn the_leeway_of_a_connector_has_a_default_and_a_ceiling() {
    assert_eq!(cap_federation_leeway(None), 60);
    for (asked, given) in [(0, 0), (300, 300), (301, 300), (u32::MAX, 300)] {
        assert_eq!(cap_federation_leeway(Some(asked)), given, "{asked}");
    }
}
