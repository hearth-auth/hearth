#[test]
fn metrics_default_is_disabled() {
    let cfg = hearth::config::MetricsConfig::default();
    assert!(
        !cfg.enabled,
        "MetricsConfig default must have enabled = false; got enabled = true"
    );
    assert!(
        cfg.bearer_token.is_none(),
        "MetricsConfig default must have bearer_token = None"
    );
}

fn prod_config_yaml(realm_auth_snippet: &str) -> String {
    format!(
        r#"
server:
  port: 8420
  bind_address: "127.0.0.1"
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
storage:
  data_dir: "/tmp/hearth-sec24-test"
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: log
realms:
  testrealm:
    auth:
{realm_auth_snippet}
"#
    )
}

#[test]
fn prod_log_transport_with_magic_link_is_error() {
    let yaml = prod_config_yaml("      allowed_auth_methods: [magic_link, password]");
    let result = hearth::config::Config::from_yaml_str(&yaml);
    let err = result.expect_err(
        "email.transport = log with magic_link in production must be a validation error",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("email.transport"),
        "error must identify the offending field 'email.transport'; got: {msg}"
    );
    assert!(
        msg.contains("magic_link") || msg.contains("email delivery"),
        "error must mention magic_link or email delivery; got: {msg}"
    );
}

#[test]
fn prod_log_transport_with_self_registration_open_is_error() {
    let yaml = prod_config_yaml("      registration:\n        mode: open");
    let result = hearth::config::Config::from_yaml_str(&yaml);
    let err = result.expect_err(
        "email.transport = log with open self-registration in production must be a validation error",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("email.transport"),
        "error must identify the offending field 'email.transport'; got: {msg}"
    );
}

#[test]
fn prod_log_transport_with_domain_restricted_reg_is_error() {
    let yaml = prod_config_yaml(
        "      registration:\n        mode: domain_restricted\n        allowed_domains: [example.com]",
    );
    let result = hearth::config::Config::from_yaml_str(&yaml);
    let err = result.expect_err(
        "email.transport = log with domain_restricted registration in production must be an error",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("email.transport"),
        "error must identify the offending field 'email.transport'; got: {msg}"
    );
}

#[test]
fn prod_log_transport_with_password_auth_is_error() {
    let yaml = prod_config_yaml("      allowed_auth_methods: [password, passkey]");
    let result = hearth::config::Config::from_yaml_str(&yaml);
    let err = result.expect_err(
        "email.transport = log with password auth in production must be a validation error \
         — password reset mail would be silently discarded (audit §4.24#9)",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("email.transport"),
        "error must identify the offending field 'email.transport'; got: {msg}"
    );
    assert!(
        msg.contains("password"),
        "error must explain that password reset needs email; got: {msg}"
    );
}

#[test]
fn prod_log_transport_with_default_auth_realm_is_error() {
    let yaml = r#"
server:
  port: 8420
  bind_address: "127.0.0.1"
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
storage:
  data_dir: "/tmp/hearth-sec24-test"
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: log
realms:
  testrealm:
    display_name: "Test"
"#;
    let result = hearth::config::Config::from_yaml_str(yaml);
    assert!(
        result.is_err(),
        "a realm with no auth block allows password auth, so log transport must be refused \
         in production (audit §4.24#9)"
    );
}

#[test]
fn prod_log_transport_without_email_features_needs_the_explicit_opt_in() {
    let yaml = |opt_in: &str| {
        format!(
            r#"
server:
  port: 8420
  bind_address: "127.0.0.1"
  trust_forwarded_proto: true
  trusted_proxies: ["127.0.0.1"]
storage:
  data_dir: "/tmp/hearth-sec24-test"
security:
  key_encryption_key: "1111111111111111111111111111111111111111111111111111111111111111"
oidc:
  issuer: "https://auth.example.com"
email:
  transport: log
{opt_in}
realms:
  testrealm:
    auth:
      allowed_auth_methods: [passkey]
"#
        )
    };
    let err = hearth::config::Config::from_yaml_str(&yaml(""))
        .expect_err("log transport must be refused in production without the opt-in");
    assert!(
        err.to_string().contains("email.transport"),
        "the error must name email.transport; got: {err}"
    );

    let result =
        hearth::config::Config::from_yaml_str(&yaml("  allow_log_transport_in_production: true"));
    assert!(
        result.is_ok(),
        "email.allow_log_transport_in_production: true must lift the refusal; got: {:?}",
        result.err()
    );
}

#[test]
fn dev_mode_log_transport_with_magic_link_is_ok() {
    let cfg = hearth::config::Config::dev();
    assert!(cfg.dev_mode, "Config::dev() must have dev_mode = true");
    assert!(
        cfg.validate().is_ok(),
        "dev mode config must pass validate() even with log transport"
    );
}
