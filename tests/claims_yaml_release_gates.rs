use hearth::config::Config;
use hearth::identity::claims_config::ClaimMapping;

const PREAMBLE: &str = r#"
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
"#;

fn config_with_claims(mappings_yaml: &str) -> Result<Config, String> {
    let yaml = format!("{PREAMBLE}realms:\n  acme:\n    claims:\n      mappings:\n{mappings_yaml}");
    Config::from_yaml_str(&yaml).map_err(|e| e.to_string())
}

fn effective_mappings(config: &Config) -> Vec<ClaimMapping> {
    let realms = config.realms.as_ref().expect("realms block");
    let realm = realms.get("acme").expect("acme realm");
    realm
        .to_realm_config("test", &config.auth, None)
        .expect("realm config")
        .claim_profile
        .expect("claim profile")
        .mappings
}

fn claims_error(mappings_yaml: &str, why: &str) -> String {
    match config_with_claims(mappings_yaml) {
        Ok(_) => panic!("{why}"),
        Err(e) => e,
    }
}

fn mapping<'a>(mappings: &'a [ClaimMapping], claim: &str) -> &'a ClaimMapping {
    mappings
        .iter()
        .find(|m| m.claim == claim)
        .unwrap_or_else(|| panic!("no mapping for claim `{claim}`"))
}

#[test]
fn misspelled_first_party_only_is_refused() {
    let err = claims_error(
        "        - claim: dept_code\n\
         \x20         source:\n\
         \x20           source: user_attribute\n\
         \x20           attribute: dept\n\
         \x20         first_party_onlyy: true\n",
        "a misspelled release gate must be refused, not discarded",
    );
    assert!(
        err.contains("first_party_onlyy"),
        "the error must name the unknown key so the operator can find the \
         typo; got: {err}"
    );
}

#[test]
fn misspelled_required_scopes_is_refused() {
    let err = claims_error(
        "        - claim: dept_code\n\
         \x20         source:\n\
         \x20           source: user_attribute\n\
         \x20           attribute: dept\n\
         \x20         required_scope:\n\
         \x20           - profile\n",
        "a misspelled required_scopes gate must be refused",
    );
    assert!(
        err.contains("required_scope"),
        "the error must name the unknown key; got: {err}"
    );
}

#[test]
fn misspelled_allowed_clients_is_refused() {
    let err = claims_error(
        "        - claim: dept_code\n\
         \x20         source:\n\
         \x20           source: user_attribute\n\
         \x20           attribute: dept\n\
         \x20         allowed_client:\n\
         \x20           - portal\n",
        "a misspelled allowed_clients gate must be refused",
    );
    assert!(
        err.contains("allowed_client"),
        "the error must name the unknown key; got: {err}"
    );
}

#[test]
fn tier3_custom_claim_defaults_to_first_party_only() {
    let config = config_with_claims(
        "        - claim: dept_code\n\
         \x20         source:\n\
         \x20           source: user_attribute\n\
         \x20           attribute: dept\n",
    )
    .expect("a custom claim with no gates is a valid configuration");
    let mappings = effective_mappings(&config);
    assert!(
        mapping(&mappings, "dept_code").first_party_only,
        "a Tier-3 custom claim with no declared gates must default to \
         first_party_only: true (openspec/specs/custom-permissions/spec.md § Safe defaults)"
    );
}

#[test]
fn explicit_first_party_only_false_is_honored() {
    let config = config_with_claims(
        "        - claim: dept_code\n\
         \x20         source:\n\
         \x20           source: user_attribute\n\
         \x20           attribute: dept\n\
         \x20         first_party_only: false\n",
    )
    .expect("an explicit opt-out is a valid configuration");
    let mappings = effective_mappings(&config);
    assert!(
        !mapping(&mappings, "dept_code").first_party_only,
        "an explicit first_party_only: false must be honored"
    );
}

#[test]
fn overriding_a_default_claim_inherits_its_gate() {
    let config = config_with_claims(
        "        - claim: email\n\
         \x20         source:\n\
         \x20           source: user_attribute\n\
         \x20           attribute: work_email\n",
    )
    .expect("overriding a default claim is a valid configuration");
    let mappings = effective_mappings(&config);
    assert!(
        !mapping(&mappings, "email").first_party_only,
        "overriding `email` must inherit the default mapping's \
         first_party_only: false, not pick up the Tier-3 default"
    );
}

#[test]
fn overriding_roles_inherits_its_first_party_gate() {
    let config = config_with_claims(
        "        - claim: roles\n\
         \x20         source:\n\
         \x20           source: role_subset\n\
         \x20           prefix: \"app.\"\n",
    )
    .expect("overriding roles is a valid configuration");
    let mappings = effective_mappings(&config);
    assert!(
        mapping(&mappings, "roles").first_party_only,
        "overriding `roles` must inherit the default mapping's \
         first_party_only: true"
    );
}

fn config_with_apps(apps_yaml: &str, mappings_yaml: &str) -> Result<Config, String> {
    let yaml = format!(
        "{PREAMBLE}realms:\n  acme:\n    applications:\n{apps_yaml}    claims:\n      mappings:\n{mappings_yaml}"
    );
    Config::from_yaml_str(&yaml).map_err(|e| e.to_string())
}

fn realm_refusal(apps_yaml: &str) -> String {
    config_with_apps(apps_yaml, PORTAL_GATE).expect_err("the file must be refused when it loads")
}

const PORTAL_GATE: &str = "        - claim: portal_tier\n\
     \x20         source:\n\
     \x20           source: constant\n\
     \x20           value: gold\n\
     \x20         allowed_clients:\n\
     \x20           - customer-portal\n";

fn app(key: &str, slug: Option<&str>) -> String {
    let slug = slug.map_or(String::new(), |s| format!("        slug: {s}\n"));
    format!(
        "      {key}:\n        name: {key}\n{slug}        redirect_uris: [\"https://rp.example.com/cb\"]\n"
    )
}

#[test]
fn managed_client_slugs_are_unique() {
    let apps = app("portal-a", Some("customer-portal")) + &app("portal-b", Some("customer-portal"));
    let err = realm_refusal(&apps);
    assert!(
        err.contains("customer-portal"),
        "two managed clients with one slug must be refused, naming it; got: {err:?}"
    );
}

#[test]
fn an_allowed_clients_entry_must_name_a_managed_client() {
    let err = realm_refusal(&app("billing", None));
    assert!(
        err.contains("customer-portal"),
        "a gate naming no managed client must be refused, naming the entry; got: {err:?}"
    );
}

#[test]
fn a_client_slug_defaults_to_its_yaml_key() {
    let config = config_with_apps(&app("customer-portal", None), PORTAL_GATE).expect("parses");
    let realm = config
        .realms
        .as_ref()
        .and_then(|r| r.get("acme"))
        .expect("acme");
    let mappings = realm
        .to_realm_config("acme", &config.auth, None)
        .expect("the key is the slug, so the gate resolves")
        .claim_profile
        .expect("claim profile")
        .mappings;
    let gate = mappings
        .iter()
        .find(|m| m.claim == "portal_tier")
        .and_then(|m| m.allowed_clients.clone())
        .expect("gate");
    assert_eq!(
        gate,
        vec![hearth::config::reconcile::deterministic_client_id(
            "acme",
            "customer-portal"
        )],
        "the gate holds the managed client's ID"
    );
}

#[test]
fn a_mapping_cannot_take_the_name_of_a_claim_that_hearth_writes() {
    for name in ["token_type", "fid", "org_groups"] {
        let config = config_with_claims(&format!(
            "        - claim: {name}\n\
             \x20         source:\n\
             \x20           source: constant\n\
             \x20           value: mine\n"
        ));
        let refused = config.and_then(|config| {
            let realm = &config.realms.as_ref().expect("realms")["acme"];
            realm
                .to_realm_config("test", &config.auth, None)
                .map(|_| ())
                .map_err(|e| format!("{e:?}"))
        });
        let why = refused.expect_err("a token cannot carry the name twice");
        assert!(why.contains(name), "{why}");
    }
}
