use super::*;
use crate::config::validate::applications::VALID_GRANT_TYPES;

#[test]
fn valid_grant_types_does_not_contain_password_ropc() {
    assert!(
        !VALID_GRANT_TYPES.contains(&"password"),
        "SECURITY: 'password' (ROPC, RFC 6749 §4.3) must not appear in \
         VALID_GRANT_TYPES — remove it and use client_credentials or auth-code+PKCE instead"
    );
}

#[test]
fn config_validates_application_id_token_signed_response_alg() {
    let yaml = |alg: &str| {
        format!(
            r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        redirect_uris: ["https://app.example.com/cb"]
        id_token_signed_response_alg: "{alg}"
"#
        )
    };
    let alg_issues = |alg: &str| {
        Config::from_yaml_str_unchecked(&yaml(alg))
            .expect("fixture parses")
            .validate_all()
            .into_iter()
            .filter(|issue| {
                issue.field == "realms.myrealm.applications.my-app.id_token_signed_response_alg"
            })
            .count()
    };
    for ok in ["RS256", "EdDSA"] {
        assert_eq!(alg_issues(ok), 0, "{ok} must be accepted");
    }
    for bad in ["HS256", "none", "rs256", "ES256", ""] {
        assert_eq!(
            alg_issues(bad),
            1,
            "{bad:?} must be refused by `hearth config validate`, not first at reconcile"
        );
    }
}

#[test]
fn config_refuses_require_pkce_false_for_a_public_application() {
    let yaml = |app: &str| {
        format!(
            r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        redirect_uris: ["https://app.example.com/cb"]
{app}
"#
        )
    };
    let pkce_issues = |app: &str| {
        Config::from_yaml_str_unchecked(&yaml(app))
            .expect("fixture parses")
            .validate_all()
            .into_iter()
            .filter(|issue| issue.field == "realms.myrealm.applications.my-app.require_pkce")
            .count()
    };
    let secret = "        confidential: true\n        client_secret: \"s3cr3t-s3cr3t\"\n";
    let jwks = "        jwks: {keys: [{kty: OKP, crv: Ed25519, x: \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}\n";
    assert_eq!(
        pkce_issues("        require_pkce: false"),
        1,
        "a public app"
    );
    assert_eq!(
        pkce_issues(&format!("{secret}        require_pkce: false")),
        0
    );
    assert_eq!(
        pkce_issues(&format!("{jwks}        require_pkce: false")),
        0
    );
    assert_eq!(pkce_issues("        require_pkce: true"), 0);
    assert_eq!(pkce_issues(""), 0);
}

#[test]
fn config_rejects_ropc_password_grant_in_applications() {
    let yaml = r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        grant_types:
          - "password"
"#;
    let err = Config::from_yaml_str(yaml)
        .expect_err("ROPC 'password' grant must be rejected by config validation");
    let display = format!("{err}");
    assert!(
        display.contains("grant_types"),
        "error must name the grant_types field; got: {display}"
    );
    assert!(
        display.contains("password"),
        "error must name the rejected grant 'password'; got: {display}"
    );
}

#[test]
fn config_rejects_ropc_password_grant_in_oauth_clients() {
    let yaml = r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
email:
  transport: smtp
  from: "noreply@example.com"
  smtp:
    host: "smtp.example.com"
    port: 587
realms:
  myrealm:
    oauth_clients:
      my-client:
        name: "My Client"
        grant_types:
          - "password"
"#;
    let err = Config::from_yaml_str(yaml)
        .expect_err("ROPC 'password' grant must be rejected via oauth_clients alias");
    let display = format!("{err}");
    assert!(
        display.contains("grant_types"),
        "error must name the grant_types field; got: {display}"
    );
    assert!(
        display.contains("password"),
        "error must name the rejected grant 'password'; got: {display}"
    );
}

#[test]
fn config_accepts_client_credentials_grant() {
    let yaml = r#"
oidc:
  issuer: "https://auth.example.com"
server:
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
email:
  transport: smtp
  from: "noreply@example.com"
  smtp:
    host: "smtp.example.com"
    port: 587
realms:
  myrealm:
    applications:
      my-service:
        name: "My Service"
        grant_types:
          - "client_credentials"
        confidential: true
        client_secret: "a-sufficiently-long-secret-value"
"#;
    Config::from_yaml_str(yaml)
        .expect("client_credentials grant must remain a valid configuration");
}

#[test]
fn config_refuses_an_exchange_client_that_is_no_application() {
    let config = Config::from_yaml_str_unchecked(
        r#"
realms:
  myrealm:
    applications:
      my-app:
        name: "My App"
        redirect_uris: ["https://app.example.com/cb"]
        token_exchange_clients: [service, 7ac9423f-1e63-44ea-8f27-868f0c4dd612, servcie]
      service:
        name: "Service"
        redirect_uris: ["https://service.example.com/cb"]
"#,
    )
    .expect("fixture parses");
    let refused: Vec<String> = config
        .validate_all()
        .into_iter()
        .filter(|i| i.field == "realms.myrealm.applications.my-app.token_exchange_clients")
        .map(|i| i.reason)
        .collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("'servcie'"), "{refused:?}");
}
