use std::fmt::Write as _;

use hearth::config::Config;

fn prod_yaml(kek: bool, trust_forwarded_proto: bool, demo_enabled: bool) -> String {
    let mut yaml = format!(
        r#"
server:
  port: 8420
  bind_address: "127.0.0.1"
  trust_forwarded_proto: {trust_forwarded_proto}
  trusted_proxies: ["127.0.0.1"]
storage:
  data_dir: "/tmp/hearth-hea2166-test"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: log
  # Not the gate under test (GA audit M15 refuses `log` without this opt-in).
  allow_log_transport_in_production: true
"#,
    );
    if kek {
        yaml.push_str(
            "security:\n  key_encryption_key: \
             \"1111111111111111111111111111111111111111111111111111111111111111\"\n",
        );
    }
    if demo_enabled {
        yaml.push_str("demo:\n  enabled: true\n");
    }
    yaml
}

#[test]
fn prod_missing_kek_is_a_hard_validation_error() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = prod_yaml(false, true, false);
    let err = Config::from_yaml_str(&yaml)
        .expect_err("production config without a key-encryption key must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("security.key_encryption_key"),
        "error must identify the offending field; got: {msg}"
    );
    assert!(
        msg.contains("HEARTH_KEK"),
        "error must name the env-var fix; got: {msg}"
    );
    assert!(
        msg.contains("plaintext"),
        "error must state the consequence (plaintext key storage); got: {msg}"
    );
}

#[test]
fn prod_kek_via_env_var_passes_validation() {
    std::env::set_var(
        "HEARTH_KEK",
        "2222222222222222222222222222222222222222222222222222222222222222",
    );
    let yaml = prod_yaml(false, true, false);
    let result = Config::from_yaml_str(&yaml);
    std::env::remove_var("HEARTH_KEK");
    result.expect("HEARTH_KEK env var alone must satisfy the production KEK requirement");
}

#[test]
fn prod_no_tls_and_no_trusted_proxy_is_a_hard_validation_error() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = prod_yaml(true, false, false);
    let err = Config::from_yaml_str(&yaml).expect_err(
        "production config with neither TLS nor trust_forwarded_proto must refuse to start",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("server.tls_cert_path"),
        "error must name the direct-TLS fix; got: {msg}"
    );
    assert!(
        msg.contains("trust_forwarded_proto"),
        "error must name the reverse-proxy fix; got: {msg}"
    );
    assert!(
        msg.contains("Secure"),
        "error must state the consequence (cookies without Secure); got: {msg}"
    );
}

#[test]
fn prod_demo_enabled_is_a_hard_validation_error() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = prod_yaml(true, true, true);
    let err = Config::from_yaml_str(&yaml)
        .expect_err("demo.enabled = true outside dev mode must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("demo.enabled"),
        "error must identify the offending field; got: {msg}"
    );
    assert!(
        msg.contains("dev"),
        "error must point the operator at dev mode; got: {msg}"
    );
}

#[test]
fn bare_serve_without_config_refuses_to_start_in_prod() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = std::process::Command::new(hearth_bin())
        .arg("serve")
        .current_dir(dir.path())
        .env_remove("HEARTH_KEK")
        .output()
        .expect("spawn hearth serve");
    assert!(
        !output.status.success(),
        "bare `hearth serve` (no config, no --dev) must refuse to start"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("security.key_encryption_key"),
        "startup error must name the first failed gate; got: {combined}"
    );
}

fn hearth_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_hearth"))
}

#[test]
fn dev_mode_retains_permissive_behaviour_for_all_three() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = "demo:\n  enabled: true\n";
    let mut config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    config.dev_mode = true;
    config
        .validate()
        .expect("dev mode must allow missing KEK, missing TLS, and demo.enabled");
}

#[test]
fn validate_all_surfaces_all_three_gates() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = prod_yaml(false, false, true);
    let config =
        Config::from_yaml_str_unchecked(&yaml).expect("config must parse without validation");
    let issues = config.validate_all();
    let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
    assert!(
        fields.contains(&"security.key_encryption_key"),
        "validate_all must flag the missing KEK; got fields: {fields:?}"
    );
    assert!(
        fields.contains(&"server.tls_cert_path"),
        "validate_all must flag missing TLS; got fields: {fields:?}"
    );
    assert!(
        fields.contains(&"demo.enabled"),
        "validate_all must flag demo mode; got fields: {fields:?}"
    );
}

fn backup_verify_yaml(verify_key: Option<&str>) -> String {
    let mut yaml = String::from(
        r#"
server:
  port: 8420
  bind_address: "127.0.0.1"
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
storage:
  data_dir: "/tmp/hearth-hea-verify-key-test"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: log
  # Not the gate under test (GA audit M15 refuses `log` without this opt-in).
  allow_log_transport_in_production: true
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
"#,
    );
    if let Some(key) = verify_key {
        let _ = write!(yaml, "  backup:\n    verify_key: \"{key}\"\n");
    }
    yaml
}

#[test]
fn malformed_backup_verify_key_is_a_hard_validation_error() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = backup_verify_yaml(Some("not-a-valid-base64url-key!!"));
    let err = Config::from_yaml_str(&yaml)
        .expect_err("a malformed backup verify key must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("security.backup.verify_key"),
        "error must identify the offending field; got: {msg}"
    );
}

#[test]
fn short_backup_verify_key_is_a_hard_validation_error() {
    std::env::remove_var("HEARTH_KEK");
    let yaml = backup_verify_yaml(Some("AAAAAAAAAAAAAAAAAAAAAA"));
    let err =
        Config::from_yaml_str(&yaml).expect_err("a 16-byte backup verify key must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("security.backup.verify_key"),
        "error must identify the offending field; got: {msg}"
    );
    assert!(
        msg.contains("32"),
        "error must state the required length; got: {msg}"
    );
}

#[test]
fn valid_backup_verify_key_decodes_to_32_bytes() {
    std::env::remove_var("HEARTH_KEK");
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let config = Config::from_yaml_str(&backup_verify_yaml(Some(key))).expect("valid config");
    let bytes = config
        .security
        .backup
        .verify_key_bytes()
        .expect("a validated key decodes")
        .expect("the key is configured");
    assert_eq!(bytes, [0u8; 32]);
}

#[test]
fn absent_backup_verify_key_decodes_to_none() {
    std::env::remove_var("HEARTH_KEK");
    let config = Config::from_yaml_str(&backup_verify_yaml(None)).expect("valid config");
    assert!(config
        .security
        .backup
        .verify_key_bytes()
        .expect("no key decodes cleanly")
        .is_none());
}
