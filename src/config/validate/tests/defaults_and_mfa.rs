use super::*;

#[test]
fn yaml_declares_dev_mode_true_only_on_explicit_true() {
    assert!(super::yaml_declares_dev_mode("dev_mode: true\n"));
    assert!(!super::yaml_declares_dev_mode("dev_mode: false\n"));
    assert!(!super::yaml_declares_dev_mode(
        "storage:\n  data_dir: \"/tmp/x\"\n"
    ));
}

#[test]
fn omitted_security_block_keeps_documented_defaults() {
    let config =
        Config::from_yaml_str_unchecked("storage:\n  data_dir: \"/tmp/hea-omitted-security\"\n")
            .expect("config with no security: block parses");
    assert_eq!(
        config.security.jwks_rps_limit, 60,
        "JWKS/discovery rate limit must default to 60 rps, not 0, \
         when security: is absent"
    );
    assert!(
        config.security.reserved_slugs.iter().any(|s| s == "admin"),
        "reserved_slugs must keep its documented default list"
    );
    assert_eq!(
        config.security.slug_cooldown_days, 30,
        "slug_cooldown_days must default to 30"
    );
}

#[test]
fn from_file_as_dev_preserves_configured_data_dir() {
    use std::io::Write;
    let mut f = tempfile::NamedTempFile::new().expect("temp config file");
    write!(
        f,
        "storage:\n  data_dir: \"/tmp/hea1805-regression\"\n  hot_tier_capacity: 100000\n"
    )
    .expect("write config");
    let config = Config::from_file_as_dev(f.path()).expect("dev config loads");
    assert!(config.dev_mode);
    assert!(
        !config.storage.fsync_enabled(true),
        "dev mode defaults fsync off"
    );
    assert_eq!(
        config.storage.data_dir, "/tmp/hea1805-regression",
        "configured data_dir must be preserved in dev mode"
    );
}

#[test]
fn totp_and_webauthn_are_accepted() {
    let mut realms = std::collections::HashMap::new();
    realms.insert("default".to_string(), realm_with_mfa(&["totp", "webauthn"]));
    let result = validate_realm_auth_configs(Some(&realms));
    assert!(result.is_ok(), "expected Ok but got: {result:?}");
}

#[test]
fn unknown_mfa_method_is_rejected() {
    let mut realms = std::collections::HashMap::new();
    realms.insert(
        "default".to_string(),
        realm_with_mfa(&["totp", "carrier_pigeon"]),
    );
    let result = validate_realm_auth_configs(Some(&realms));
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError but got: {result:?}");
    };
    assert_eq!(field, "realms.default.auth.mfa_methods");
    assert!(reason.contains("carrier_pigeon"), "{reason}");
}

fn methods(ms: &[&str]) -> Vec<String> {
    ms.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn shared_mfa_rule_refuses_unknown_methods() {
    let err = check_mfa_methods(&methods(&["carrier_pigeon"])).expect_err("unknown method");
    assert!(err.contains("carrier_pigeon"), "{err}");
}

#[test]
fn shared_mfa_rule_refuses_sms() {
    let err = check_mfa_methods(&methods(&["totp", "sms"])).expect_err("sms was removed");
    assert!(err.contains("unknown MFA method 'sms'"), "{err}");
}

#[test]
fn shared_mfa_rule_accepts_the_kept_methods() {
    assert_eq!(
        check_mfa_methods(&methods(&["totp", "webauthn", "email_otp"])),
        Ok(())
    );
}

#[test]
fn global_auth_mfa_methods_with_an_unknown_method_is_refused() {
    let yaml = "security:\n  key_encryption_key: \"".to_string()
        + &"ab".repeat(32)
        + "\"\nauth:\n  mfa_methods: [\"carrier_pigeon\"]\n\
           storage:\n  data_dir: \"/tmp/ga-sms-global2\"\n";
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
    let issues = config.validate_all();
    assert!(
        issues
            .iter()
            .any(|i| i.field == "auth.mfa_methods" && i.reason.contains("carrier_pigeon")),
        "an unknown global MFA method must be refused: {issues:?}"
    );
}

#[test]
fn protected_resource_uri_must_be_https_outside_dev_mode() {
    let yaml = "realms:\n  acme:\n    protected_resources:\n      \
                - resource_uri: \"http://rs.example.com/api\"\n        display_name: RS\n      \
                - resource_uri: \"https://ok.example.com\"\n        display_name: OK\n      \
                - resource_uri: \"http://127.0.0.1:9000/mcp\"\n        display_name: Local\n      \
                - resource_uri: \"HTTP://upper.example.com\"\n        display_name: Upper\n";
    let mut cfg = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let fields = |cfg: &Config| -> Vec<String> {
        let mut f: Vec<String> = cfg
            .validate_all()
            .into_iter()
            .map(|i| i.field)
            .filter(|f| f.contains("protected_resources"))
            .collect();
        f.sort();
        f
    };
    cfg.dev_mode = false;
    assert_eq!(
        fields(&cfg),
        vec![
            "realms.acme.protected_resources[0].resource_uri".to_string(),
            "realms.acme.protected_resources[2].resource_uri".to_string(),
            "realms.acme.protected_resources[3].resource_uri".to_string(),
        ]
    );
    cfg.dev_mode = true;
    assert_eq!(fields(&cfg), Vec::<String>::new());
}

#[test]
fn the_audit_retention_of_the_system_realm_is_limited() {
    let issues = |days: u32| {
        let yaml = format!("security:\n  system_realm_audit_retention_days: {days}\n");
        let config = Config::from_yaml_str_unchecked(&yaml).expect("parses");
        let all = config.validate_all();
        all.into_iter()
            .filter(|i| i.field == "security.system_realm_audit_retention_days")
            .count()
    };
    assert_eq!([0, 365, 36_500].map(issues), [0, 0, 0]);
    assert_eq!(issues(36_501), 1);
}
