use std::path::PathBuf;

use hearth::config::{AuthConfig, Config, RealmYamlConfig};
use serde_norway::{Mapping, Value};

const PROBE: &str = "zz_not_a_setting";

const NAMED_ENTRY_MAPS: &[&str] = &[
    "observability.otlp.headers",
    "realms",
    "realms.*.applications",
    "realms.*.oauth_clients",
    "realms.*.organizations",
    "realms.*.email.templates",
    "realms.*.email.templates.*.locales",
    "realms.*.federation.providers",
    "realms.*.federation.providers.*.attribute_map",
    "realms.*.federation.providers.*.claim_mappings",
    "realms.*.tool_registry.groups",
];

const APPLIED_OUTSIDE_THE_REALM_RECORD: &[&str] = &[
    "applications",
    "archive_drop",
    "copy_from",
    "federation.providers",
    "migrate",
    "migrate_from",
    "oauth_clients",
    "organizations",
    "rotate_signing_key",
    "seed_users",
    "seeding",
    "web.custom_css",
    "web.product_name",
];

const EVERY_REALM_SETTING: &str = r##"
session_ttl: "12h"
session_max_concurrent: 3
session_over_limit_policy: evict_oldest
session_idle_timeout_secs: 1800
session_absolute_timeout_secs: 43200
password_memory_cost: 65536
password_time_cost: 3
email:
  branding: { accent_color: "#2563EB", support_email: help@example.com, custom_footer_text: Bye }
  templates:
    verification:
      default:
        subject: Confirm
        html_body: "<a href='{{verification_url}}'>x</a>"
        text_body: "{{verification_url}}"
      locales: { fr: { subject: Confirmez } }
web:
  theme: cloud
  custom_css: /etc/hearth/a.css
  product_name: Portal
  logo_file: /etc/hearth/a.svg
  primary_color: "#2563EB"
audit: { retention_days: 365 }
security:
  cidr_policy: { allow: ["10.0.0.0/8"], deny: ["198.51.100.0/24"] }
quotas:
  max_users: 1
  max_orgs: 2
  max_clients: 3
  max_agents: 4
  max_sessions: 5
  max_audit_rows: 6
  max_disk_bytes: 7
auth:
  mfa_required: false
  mfa_required_roles: [reader]
  default_required_actions: [VERIFY_EMAIL]
  email_code: { ttl: "5m", max_attempts: 3 }
  mfa_methods: [totp]
  passkey_requires_mfa: true
  allowed_auth_methods: [password]
  webauthn_required: true
  webauthn_resident_key: required
  webauthn_user_verification: required
  webauthn_attestation:
    allow_none: false
    aaguid_allowlist: [00000000-0000-0000-0000-000000000001]
    require_prf: true
    require_large_blob: true
  registration: { mode: domain_restricted, allowed_domains: [example.com] }
  dcr: { mode: open }
  password_policy:
    min_length: 12
    require_uppercase: true
    require_number: true
    require_special: true
    not_username: true
    not_email: true
    history_depth: 5
    max_age_days: 90
    breach_check: false
  token:
    access_token_ttl: "30m"
    refresh_token_ttl: "14d"
    password_reset_token_ttl: "30m"
    magic_link_ttl: "5m"
    set_password_token_ttl: "72h"
    device_code_ttl: "5m"
  rate_limit: { max_failed_logins: 4, lockout_duration: "15m" }
scim: { bearer_token: not-a-real-token }
attribute_definitions:
  users: [{ key: tier, label: Tier, type: enum, required: true, description: d, enum_values: [a] }]
  organizations: [{ key: crm, label: CRM, type: number, required: true, description: d }]
permissions: [{ name: docs.read, display_name: Read, description: d, category: c }]
roles:
  - { name: reader, description: d, scope_kind: organization, permissions: [docs.read] }
scopes: [{ name: "docs:read", display_name: Read, description: d, permissions: [docs.read] }]
protected_resources:
  - resource_uri: https://api.example.com
    display_name: API
    scopes: [{ name: "api:read", display_name: Read, description: d, permissions: [docs.read] }]
claims:
  mappings:
    - claim: tier
      source: { source: constant, value: gold }
      include_in_access_token: false
      include_in_id_token: false
      include_in_userinfo: true
      first_party_only: false
      required_scopes: [openid]
      allowed_clients: []
groups: [{ name: Staff, slug: all-staff, description: d }]
federation: { link_existing_accounts: auto }
tool_registry: { groups: { files: [read] } }
"##;

fn maximal() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("hearth.maximal.yaml");
    let text = std::fs::read_to_string(&path).expect("hearth.maximal.yaml must be readable");
    serde_norway::from_str(&text).expect("hearth.maximal.yaml must be valid YAML")
}

fn mapping_paths(value: &Value, path: &mut Vec<Value>, out: &mut Vec<Vec<Value>>) {
    match value {
        Value::Mapping(map) => {
            out.push(path.clone());
            for (key, child) in map {
                path.push(key.clone());
                mapping_paths(child, path, out);
                path.pop();
            }
        }
        Value::Sequence(items) => {
            for (i, child) in items.iter().enumerate() {
                path.push(Value::from(i));
                mapping_paths(child, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn mapping_at<'a>(doc: &'a mut Value, path: &[Value]) -> &'a mut Mapping {
    let mut node = doc;
    for step in path {
        node = match step.as_u64() {
            Some(i) => &mut node[usize::try_from(i).expect("index fits")],
            None => &mut node[step],
        };
    }
    node.as_mapping_mut().expect("the path names a mapping")
}

fn dotted(path: &[Value]) -> String {
    path.iter()
        .map(|step| match step.as_u64() {
            Some(i) => i.to_string(),
            None => step.as_str().expect("keys are strings").to_string(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn matches_pattern(path: &str, pattern: &str) -> bool {
    let (path, pattern): (Vec<_>, Vec<_>) =
        (path.split('.').collect(), pattern.split('.').collect());
    path.len() == pattern.len()
        && path
            .iter()
            .zip(&pattern)
            .all(|(have, want)| *want == "*" || have == want)
}

fn parse(doc: &Value) -> Result<Config, String> {
    let yaml = serde_norway::to_string(doc).expect("serialize");
    Config::from_yaml_str_unchecked(&yaml).map_err(|e| e.to_string())
}

#[test]
fn an_unknown_key_is_refused_in_every_block_of_the_file() {
    let doc = maximal();
    parse(&doc).expect("the maximal example must parse before a key is added to it");
    let mut paths = Vec::new();
    mapping_paths(&doc, &mut Vec::new(), &mut paths);
    assert!(paths.len() > 100, "only {} blocks found", paths.len());

    let mut ignored = Vec::new();
    for path in &paths {
        let name = dotted(path);
        if NAMED_ENTRY_MAPS.iter().any(|p| matches_pattern(&name, p)) {
            continue;
        }
        let mut changed = doc.clone();
        mapping_at(&mut changed, path).insert(PROBE.into(), Value::from(1));
        match parse(&changed) {
            Err(e) if e.contains(PROBE) => {}
            Err(e) => ignored.push(format!("{name}: refused without naming the key: {e}")),
            Ok(_) => ignored.push(format!("{name}: accepted")),
        }
    }
    assert!(
        ignored.is_empty(),
        "an unknown key must be refused and named in every block:\n{}",
        ignored.join("\n")
    );
}

fn realm_record(realm: &Value) -> serde_json::Value {
    let realm: RealmYamlConfig = serde_norway::from_value(realm.clone()).expect("realm parses");
    let config = realm
        .to_realm_config("acme", &AuthConfig::default(), None)
        .expect("realm converts");
    let mut json = serde_json::to_value(config).expect("realm record serializes");
    drop_generated_ids(&mut json);
    json
}

fn drop_generated_ids(json: &mut serde_json::Value) {
    match json {
        serde_json::Value::Object(map) => {
            map.remove("id");
            map.values_mut().for_each(drop_generated_ids);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(drop_generated_ids),
        _ => {}
    }
}

fn setting_paths(value: &Value, path: &mut Vec<Value>, out: &mut Vec<Vec<Value>>) {
    let mut blocks = Vec::new();
    mapping_paths(value, path, &mut blocks);
    for block in blocks {
        let mut copy = value.clone();
        for key in mapping_at(&mut copy, &block).keys() {
            let mut full = block.clone();
            full.push(key.clone());
            out.push(full);
        }
    }
}

#[test]
fn every_realm_setting_in_the_file_reaches_the_realm() {
    let full: Value = serde_norway::from_str(EVERY_REALM_SETTING).expect("fixture parses");
    let expected = realm_record(&full);
    assert_eq!(
        expected,
        realm_record(&full),
        "two conversions of one block must agree, or this test proves nothing"
    );
    let mut paths = Vec::new();
    setting_paths(&full, &mut Vec::new(), &mut paths);

    let mut inert = Vec::new();
    for path in &paths {
        let name = dotted(path);
        if APPLIED_OUTSIDE_THE_REALM_RECORD.contains(&name.as_str()) {
            continue;
        }
        let mut without = full.clone();
        let (key, block) = path.split_last().expect("a setting has a key");
        mapping_at(&mut without, block).remove(key);
        let Ok(realm) = serde_norway::from_value::<RealmYamlConfig>(without.clone()) else {
            continue;
        };
        if realm
            .to_realm_config("acme", &AuthConfig::default(), None)
            .is_ok()
            && realm_record(&without) == expected
        {
            inert.push(name);
        }
    }
    assert!(
        inert.is_empty(),
        "these settings are accepted but change nothing:\n{}",
        inert.join("\n")
    );
}

fn known_realm_keys() -> Vec<String> {
    let error = serde_norway::from_str::<RealmYamlConfig>(&format!("{PROBE}: 1"))
        .expect_err("an unknown realm key is refused")
        .to_string();
    let list = error
        .split("expected one of")
        .nth(1)
        .expect("the error lists the known keys");
    list.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

#[test]
fn every_realm_block_is_covered_by_the_test_above() {
    let full: Value = serde_norway::from_str(EVERY_REALM_SETTING).expect("fixture parses");
    let known = known_realm_keys();
    assert!(known.len() > 25, "only {} realm keys found", known.len());
    let missing: Vec<&String> = known
        .iter()
        .filter(|key| {
            full.get(key.as_str()).is_none()
                && !APPLIED_OUTSIDE_THE_REALM_RECORD.contains(&key.as_str())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "add these realm keys to EVERY_REALM_SETTING: {missing:?}"
    );
}

fn first_issue_for(realm: &str) -> Vec<String> {
    let mut config =
        Config::from_yaml_str_unchecked(&format!("realms:\n  acme: {realm}\n")).expect("parses");
    config.dev_mode = true;
    config
        .validate_all()
        .into_iter()
        .map(|issue| format!("{}: {}", issue.field, issue.reason))
        .collect()
}

#[test]
fn a_realm_that_cannot_be_applied_fails_the_shared_check() {
    assert_eq!(
        first_issue_for("{ session_ttl: 1h }"),
        Vec::<String>::new(),
        "a correct realm must pass"
    );
    for (realm, names) in [
        ("{ session_over_limit_policy: sometimes }", "session_over_limit_policy"),
        (
            "{ permissions: [], roles: [{ name: r, permissions: [docs.purge] }] }",
            "docs.purge",
        ),
        (
            "{ claims: { mappings: [{ claim: t, source: { source: omit }, allowed_clients: [nobody] }] } }",
            "nobody",
        ),
        (
            "{ protected_resources: [{ resource_uri: not-a-uri, display_name: x }] }",
            "protected_resources[0].resource_uri",
        ),
        (
            "{ protected_resources: [{ resource_uri: https://a.example, display_name: x }, \
             { resource_uri: https://a.example, display_name: y }] }",
            "more than once",
        ),
        (
            "{ federation: { providers: { corp: { type: okta } } } }",
            "okta",
        ),
        (
            "{ applications: { web: { name: Web, redirect_uris: [\"http://app.example.com/cb\"] } } }",
            "applications.web",
        ),
        (
            "{ organizations: { acme--corp: { name: Acme } } }",
            "organizations.acme--corp",
        ),
        (
            "{ organizations: { corp: { name: ' ' } } }",
            "organizations.corp",
        ),
        (
            "{ quotas: { max_orgs: 1 }, organizations: { one: { name: One }, two: { name: Two } } }",
            "quotas.max_orgs",
        ),
        ("{ auth: { email_code: { ttl: 5 minutes } } }", "auth.email_code.ttl"),
        ("{ auth: { email_code: { ttl: 0s } } }", "auth.email_code.ttl"),
        ("{ auth: { email_code: { ttl: 2h } } }", "auth.email_code.ttl"),
        ("{ auth: { email_code: { max_attempts: 0 } } }", "auth.email_code.max_attempts"),
        ("{ auth: { email_code: { max_attempts: 11 } } }", "auth.email_code.max_attempts"),
        ("{ auth: { mfa_required_roles: [''] } }", "auth.mfa_required_roles"),
        ("{ web: { primary_color: blue } }", "web.primary_color"),
        ("{ web: { primary_color: '#12345' } }", "web.primary_color"),
        ("{ web: { logo_file: /nonexistent/logo.svg } }", "web.logo_file"),
        ("{ web: { logo_file: /etc/passwd } }", "web.logo_file"),
        (
            "{ email: { templates: { newsletter: { default: { subject: Hi } } } } }",
            "email.templates.newsletter",
        ),
        (
            "{ email: { templates: { password_reset: { default: { subject: '{{token}}' } } } } }",
            "{{token}}",
        ),
        (
            "{ email: { templates: { password_reset: { default: { html_body: Hello } } } } }",
            "{{reset_url}}",
        ),
        (
            "{ email: { templates: { invitation: { locales: { fr: { text_body: Bonjour } } } } } }",
            "{{accept_url}}",
        ),
    ] {
        let issues = first_issue_for(realm);
        assert!(
            issues
                .iter()
                .any(|i| i.starts_with("realms.acme") && i.contains(names)),
            "{realm} must be refused by Config::validate_all and name {names}; got {issues:?}"
        );
    }
}

fn issues_for_realm_named(name: &str) -> Vec<String> {
    let mut config = Config::from_yaml_str_unchecked(&format!("realms:\n  {name}: {{}}\n"))
        .expect("the file parses");
    config.dev_mode = true;
    let issues = config.validate_all();
    issues.into_iter().map(|issue| issue.field).collect()
}

#[test]
fn a_realm_name_with_a_space_fails_the_shared_check() {
    assert_eq!(issues_for_realm_named("two words"), ["realms.two words"]);
}

#[test]
fn a_realm_that_got_its_name_before_it_was_reserved_still_loads() {
    for name in ["webhooks", "login"] {
        assert!(issues_for_realm_named(name).is_empty(), "{name}");
    }
}

#[test]
fn a_stored_realm_with_a_newer_field_is_still_readable() {
    let full: Value = serde_norway::from_str(EVERY_REALM_SETTING).expect("fixture parses");
    let realm: RealmYamlConfig = serde_norway::from_value(full).expect("realm parses");
    let config = realm
        .to_realm_config("acme", &AuthConfig::default(), None)
        .expect("realm converts");
    let mut stored = serde_json::to_value(config).expect("serializes");
    add_a_newer_field(&mut stored["email_branding"]);
    add_a_newer_field(&mut stored["claim_profile"]["mappings"][0]["source"]);
    serde_json::from_value::<hearth::identity::RealmConfig>(stored)
        .expect("an older server must read a record that a newer one wrote");
}

fn add_a_newer_field(json: &mut serde_json::Value) {
    json.as_object_mut()
        .expect("the fixture sets this block")
        .insert(PROBE.to_string(), 1.into());
}

#[test]
fn every_box_of_the_settings_editor_writes_a_key_that_the_file_accepts() {
    let page = include_str!("../templates/ui/admin/settings/_editor_sections.html");
    let keys: Vec<&str> = page
        .split("data-bind")
        .skip(1)
        .filter_map(|rest| rest.split('"').nth(1))
        .filter(|key| key.contains('.'))
        .collect();
    assert!(keys.len() > 40, "only {} boxes found", keys.len());
    let refused: Vec<String> = keys
        .iter()
        .filter_map(|key| {
            let yaml = key.rsplit('.').fold("null".to_string(), |inner, part| {
                format!("{{ {part}: {inner} }}")
            });
            let error = Config::from_yaml_str_unchecked(&yaml).err()?.to_string();
            error.contains("unknown field").then_some(error)
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}
