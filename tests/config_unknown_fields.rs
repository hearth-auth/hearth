use hearth::config::Config;

#[test]
fn unknown_top_level_key_is_rejected() {
    let yaml = r#"
server:
  bind_address: "127.0.0.1"
  port: 8420
this_key_does_not_exist: "operator typo"
"#;
    let err = Config::from_yaml_str(yaml).expect_err("unknown top-level key must be rejected");
    let display = format!("{err}");
    assert!(
        display.contains("this_key_does_not_exist"),
        "error must name the unknown field; got: {display}"
    );
}

#[test]
fn unknown_nested_key_is_rejected() {
    let yaml = r#"
server:
  bind_address: "127.0.0.1"
  port: 8420
  porrt: 9999
"#;
    let err =
        Config::from_yaml_str(yaml).expect_err("typo'd nested key must produce a parse error");
    let display = format!("{err}");
    assert!(
        display.contains("porrt"),
        "error must name the typo'd field; got: {display}"
    );
}

#[test]
fn auth_audit_log_retention_is_rejected() {
    let yaml = r#"
auth:
  audit_log_retention: "90d"
"#;
    let err = Config::from_yaml_str(yaml)
        .expect_err("auth.audit_log_retention must be rejected — it is not implemented");
    let display = format!("{err}");
    assert!(
        display.contains("audit_log_retention"),
        "error must name the phantom field; got: {display}"
    );
}

#[test]
fn security_bearer_token_is_rejected() {
    let yaml = r#"
security:
  bearer_token: "believed-to-protect-metrics"
"#;
    let err = Config::from_yaml_str(yaml).expect_err(
        "security.bearer_token must be rejected — the real path is metrics.bearer_token",
    );
    let display = format!("{err}");
    assert!(
        display.contains("bearer_token"),
        "error must name the phantom field; got: {display}"
    );
}

#[test]
fn pepper_active_version_is_rejected() {
    let yaml = r#"
security:
  password:
    pepper:
      active_version: 1
      key_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;
    let err = Config::from_yaml_str(yaml)
        .expect_err("pepper.active_version must be rejected — the real field is `version`");
    let display = format!("{err}");
    assert!(
        display.contains("active_version"),
        "error must name the phantom field; got: {display}"
    );
}

#[test]
fn pepper_active_hex_is_rejected() {
    let yaml = r#"
security:
  password:
    pepper:
      version: 1
      active_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;
    let err = Config::from_yaml_str(yaml)
        .expect_err("pepper.active_hex must be rejected — the real field is `key_hex`");
    let display = format!("{err}");
    assert!(
        display.contains("active_hex"),
        "error must name the phantom field; got: {display}"
    );
}

#[test]
fn correct_pepper_keys_are_accepted() {
    let yaml = r#"
security:
  password:
    pepper:
      version: 1
      key_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;
    Config::from_yaml_str_unchecked(yaml)
        .expect("correct pepper key names must parse successfully");
}

#[test]
fn branding_documented_keys_round_trip() {
    let yaml = r#"
branding:
  product_name: "Acme Auth"
  logo_url: "https://cdn.example.com/logo.svg"
  theme: ocean
"#;
    let cfg = Config::from_yaml_str_unchecked(yaml)
        .expect("all documented branding keys must parse without error");
    assert_eq!(
        cfg.branding.product_name.as_deref(),
        Some("Acme Auth"),
        "branding.product_name must be parsed"
    );
    assert_eq!(
        cfg.branding.logo_url.as_deref(),
        Some("https://cdn.example.com/logo.svg"),
        "branding.logo_url must be parsed"
    );
    assert_eq!(
        cfg.branding.theme.as_deref(),
        Some("ocean"),
        "branding.theme must be parsed"
    );
}

#[test]
fn branding_custom_css_key_is_wired() {
    let yaml = r#"
branding:
  custom_css: "/does/not/exist/brand.css"
"#;
    let mut cfg = Config::from_yaml_str_unchecked(yaml).expect("parse");
    cfg.dev_mode = true;
    let err = cfg
        .validate()
        .expect_err("non-existent custom_css path must fail validation");
    let display = format!("{err}");
    assert!(
        !display.contains("unknown field"),
        "error must be a file-not-found validation error, not an unknown-field parse error; got: {display}"
    );
    assert!(
        display.contains("custom_css"),
        "error must mention custom_css; got: {display}"
    );
}

#[test]
fn branding_phantom_key_is_rejected() {
    let yaml = r##"
branding:
  accent_color: "#E85D04"
"##;
    let err = Config::from_yaml_str(yaml)
        .expect_err("branding.accent_color must be rejected — it belongs under email.branding");
    let display = format!("{err}");
    assert!(
        display.contains("accent_color"),
        "error must name the phantom field; got: {display}"
    );
}

#[test]
fn email_branding_documented_keys_round_trip() {
    let yaml = r##"
email:
  branding:
    accent_color: "#4F46E5"
    support_email: "support@example.com"
    custom_footer_text: "2026 Acme Corp. All rights reserved."
"##;
    let cfg = Config::from_yaml_str_unchecked(yaml)
        .expect("all documented email.branding keys must parse without error");
    let branding = cfg
        .email
        .branding
        .as_ref()
        .expect("email.branding must be present after parsing");
    assert_eq!(
        branding.accent_color.as_deref(),
        Some("#4F46E5"),
        "email.branding.accent_color must be parsed"
    );
    assert_eq!(
        branding.support_email.as_deref(),
        Some("support@example.com"),
        "email.branding.support_email must be parsed"
    );
    assert_eq!(
        branding.custom_footer_text.as_deref(),
        Some("2026 Acme Corp. All rights reserved."),
        "email.branding.custom_footer_text must be parsed"
    );
}
