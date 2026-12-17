use hearth_test_support::common;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use hearth::config::Config;
use hearth::identity::oidc::{ClientCredentialsRequest, RegisterClientRequest};

#[tokio::test]
async fn a38_a38a_dpop_bound_client_credentials_without_dpop_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm_id = harness.create_realm();

    let client = harness
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "m2m-dpop-bound-test".to_string(),
                redirect_uris: vec![],
                client_secret: Some("super-secret-123!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                dpop_bound_access_tokens: true,
                ..Default::default()
            },
        )
        .expect("register client");

    let err = harness
        .identity()
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("super-secret-123!".to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect_err("must fail without dpop_jkt for a dpop_bound_access_tokens client");

    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::InvalidDPopProof { .. }
        ),
        "expected InvalidDPopProof, got: {err:?}"
    );
}

#[tokio::test]
async fn a38_a38a_dpop_bound_client_credentials_with_dpop_jkt_accepted() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm_id = harness.create_realm();

    let client = harness
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "m2m-with-dpop".to_string(),
                redirect_uris: vec![],
                client_secret: Some("super-secret-456!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                dpop_bound_access_tokens: true,
                ..Default::default()
            },
        )
        .expect("register client");

    const DUMMY_JKT: &str = "OKVsYiUkGsOrgWxWpGpzDRzZpISBgekj0RvDqxNYors";

    let resp = harness
        .identity()
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("super-secret-456!".to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: Some(DUMMY_JKT.to_string()),
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect(
            "client_credentials with dpop_jkt must succeed for a dpop_bound_access_tokens client",
        );

    assert!(
        !resp.access_token().is_empty(),
        "access token must be non-empty"
    );

    let parts: Vec<&str> = resp.access_token().split('.').collect();
    assert_eq!(parts.len(), 3, "access token must be a 3-part JWS");
    let claims_json = BASE64_URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("base64 decode claims");
    let claims: serde_json::Value =
        serde_json::from_slice(&claims_json).expect("parse claims JSON");
    assert_eq!(
        claims["cnf"]["jkt"].as_str(),
        Some(DUMMY_JKT),
        "token must carry cnf.jkt binding the supplied thumbprint; got: {claims}"
    );
}

#[tokio::test]
async fn a38_a38c_unbound_client_credentials_without_dpop_ok() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm_id = harness.create_realm();

    let client = harness
        .identity()
        .register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "unbound-m2m".to_string(),
                redirect_uris: vec![],
                client_secret: Some("super-secret-000!".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register client");

    let resp = harness
        .identity()
        .client_credentials_token(
            &realm_id,
            &ClientCredentialsRequest {
                client_id: client.client_id().clone(),
                client_secret: Some("super-secret-000!".to_string()),
                scope: Some("openid".to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        )
        .expect("client_credentials without dpop_jkt must succeed for an unbound client");

    assert!(
        !resp.access_token().is_empty(),
        "access token must be non-empty"
    );
}

fn prod_yaml(security_extra: &str) -> String {
    format!(
        "server:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"127.0.0.1\"]\n\
         storage:\n  data_dir: \"/tmp/hearth-a38d\"\n\
         security:\n  key_encryption_key: \"\
         1111111111111111111111111111111111111111111111111111111111111111\"\n{security_extra}\
         oidc:\n  issuer: \"https://auth.example.test\"\n\
         email:\n  allow_log_transport_in_production: true\n"
    )
}

#[test]
fn a38_a38d_the_default_ceiling_is_3() {
    let config = Config::from_yaml_str(&prod_yaml("")).expect("config without the key loads");
    assert_eq!(config.security.max_act_chain_depth, 3);
}

#[test]
fn a38_a38d_a_ceiling_out_of_range_is_refused() {
    for bad in [0, 33] {
        let err = Config::from_yaml_str(&prod_yaml(&format!("  max_act_chain_depth: {bad}\n")))
            .expect_err("a ceiling outside 1..=32 is refused");
        assert!(
            err.to_string().contains("security.max_act_chain_depth"),
            "value {bad}: the error must name the key; got: {err}"
        );
    }
    for good in [1_u8, 32] {
        let config = Config::from_yaml_str(&prod_yaml(&format!("  max_act_chain_depth: {good}\n")))
            .expect("a ceiling inside 1..=32 loads");
        assert_eq!(config.security.max_act_chain_depth, good);
    }
}
