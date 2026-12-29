use super::*;
use std::fmt::Write as _;

fn yaml_with_federation_provider(provider: &str) -> String {
    format!(
        r#"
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
  acme:
    federation:
      providers:
        corp:
{provider}"#
    )
}

fn saml_provider(idp_certificate_pem: Option<&str>) -> String {
    let mut out = String::from(concat!(
        "          type: saml\n",
        "          entity_id: \"https://idp.corp.example\"\n",
        "          sso_url: \"https://idp.corp.example/sso\"\n",
    ));
    if let Some(pem) = idp_certificate_pem {
        let _ = writeln!(out, "          idp_certificate_pem: {pem:?}");
    }
    out
}

fn apple_provider(private_key_pem: &str) -> String {
    format!(
        concat!(
            "          type: apple\n",
            "          client_id: \"com.example.web\"\n",
            "          apple_team_id: \"A1B2C3D4E5\"\n",
            "          apple_key_id: \"ABCDE12345\"\n",
            "          apple_private_key_pem: {:?}\n",
        ),
        private_key_pem
    )
}

fn test_certificate_pem(name: &str) -> String {
    use crate::core::{Clock, SystemClock};
    use base64::Engine as _;
    let key = crate::identity::tokens::RsaSigningKey::generate(name, 365, SystemClock.now())
        .expect("key");
    let b64 = base64::engine::general_purpose::STANDARD.encode(key.cert_der());
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn federation_issue(yaml: &str, key: &str) -> Option<ValidationIssue> {
    let field = format!("realms.acme.federation.providers.corp.{key}");
    Config::from_yaml_str_unchecked(yaml)
        .expect("parse")
        .validate_all()
        .into_iter()
        .find(|i| i.field == field)
}

#[test]
fn saml_idp_certificate_must_be_usable_at_load() {
    let yaml = yaml_with_federation_provider(&saml_provider(Some(
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
    )));
    let issue = federation_issue(&yaml, "idp_certificate_pem")
        .expect("an unusable IdP certificate must be reported at load");
    assert!(
        issue.reason.contains("'corp'") && issue.reason.contains("'acme'"),
        "the reason must name the IdP and the realm: {}",
        issue.reason
    );
    let err = Config::from_yaml_str(&yaml).expect_err("boot must fail closed");
    assert!(err.to_string().contains("idp_certificate_pem"), "{err}");
}

#[test]
fn saml_idp_certificate_is_required() {
    let yaml = yaml_with_federation_provider(&saml_provider(None));
    let issue = federation_issue(&yaml, "idp_certificate_pem")
        .expect("a SAML connector without a certificate must be reported at load");
    assert!(issue.reason.contains("'corp'"), "{}", issue.reason);
}

#[test]
fn saml_idp_certificate_bundle_is_accepted() {
    let bundle = format!(
        "{}{}",
        test_certificate_pem("old"),
        test_certificate_pem("new")
    );
    let yaml = yaml_with_federation_provider(&saml_provider(Some(&bundle)));
    assert!(
        federation_issue(&yaml, "idp_certificate_pem").is_none(),
        "a two-certificate bundle must be accepted"
    );
}

#[test]
fn saml_idp_certificate_bundle_with_an_unusable_block_is_refused() {
    let bundle = format!(
        "{}-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
        test_certificate_pem("old")
    );
    let yaml = yaml_with_federation_provider(&saml_provider(Some(&bundle)));
    let issue = federation_issue(&yaml, "idp_certificate_pem")
        .expect("a bundle with an unusable block must be reported");
    assert!(
        issue.reason.contains("certificate 2 of 2"),
        "the reason must say which block: {}",
        issue.reason
    );
}

#[test]
fn apple_private_key_must_be_a_usable_p256_key_at_load() {
    let garbage = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n";
    let yaml = yaml_with_federation_provider(&apple_provider(garbage));
    let issue = federation_issue(&yaml, "apple_private_key_pem")
        .expect("an unusable Apple key must be reported at load");
    assert!(
        issue.reason.contains("'corp'") && issue.reason.contains("'acme'"),
        "{}",
        issue.reason
    );
    assert!(
        !issue.reason.contains("bm90IGEga2V5"),
        "the reason must not echo key material: {}",
        issue.reason
    );

    use base64::Engine as _;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .expect("generate");
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
    );
    let yaml = yaml_with_federation_provider(&apple_provider(&pem));
    assert!(
        federation_issue(&yaml, "apple_private_key_pem").is_none(),
        "a real P-256 PKCS#8 key must be accepted"
    );
}

#[test]
fn federation_is_a_sign_in_method_that_a_realm_can_allow() {
    let provider = "          type: google\n          client_id: a\n          client_secret: b\n";
    let yaml = |method: &str| {
        let auth = format!("    auth:\n      allowed_auth_methods: [password, {method}]\n");
        yaml_with_federation_provider(&format!("{provider}{auth}"))
    };
    let refused = |method: &str| Config::from_yaml_str(&yaml(method)).err();
    assert!(
        refused("federation").is_none(),
        "{:?}",
        refused("federation")
    );
    assert!(refused("google").is_some(), "one name for all providers");
}

#[test]
fn a_realm_with_providers_must_allow_them_if_it_lists_its_methods() {
    let yaml = |providers: &str, auth: &str| {
        yaml_with_federation_provider(
            "          type: google\n          client_id: a\n          client_secret: b\n",
        )
        .replace("      providers:\n        corp:\n", providers)
            + auth
    };
    let corp = "      providers:\n        corp:\n";
    let list = "    auth:\n      allowed_auth_methods: [password]\n";
    let refused = |yaml: &str| Config::from_yaml_str(yaml).err().map(|e| e.to_string());

    let error = refused(&yaml(corp, list)).expect("refused");
    for part in ["realms.acme.auth.allowed_auth_methods", "`federation`"] {
        assert!(error.contains(part), "{part}: {error}");
    }
    assert_eq!(
        refused(&yaml(corp, "")),
        None,
        "no list allows every method"
    );
    let complete = list.replace("password", "password, federation");
    assert_eq!(refused(&yaml(corp, &complete)), None);
    let none = yaml_with_federation_provider("").replace(corp, "      providers: {}\n") + list;
    assert_eq!(refused(&none), None, "no provider, nothing to allow");
}

#[test]
fn microsoft_and_an_unusable_provider_key_are_refused() {
    let provider = |kind: &str| {
        yaml_with_federation_provider(&format!(
            "          type: {kind}\n          client_id: a\n          client_secret: b\n"
        ))
    };
    let refused = |yaml: &str| Config::from_yaml_str(yaml).err().map(|e| e.to_string());

    assert_eq!(refused(&provider("google")), None);
    let microsoft = refused(&provider("microsoft")).expect("refused");
    assert!(microsoft.contains("providers.corp"), "{microsoft}");
    assert!(microsoft.contains("type: oidc"), "{microsoft}");
    for key in ["", ".", ".."] {
        let yaml = provider("google").replace("        corp:", &format!("        {key:?}:"));
        let error = refused(&yaml).expect("refused");
        assert!(error.contains("provider key"), "{key:?}: {error}");
    }
}
