use hearth::config::Config;

fn prod_yaml(storage_extra: &str, security_extra: &str, tail: &str) -> String {
    format!(
        "server:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"127.0.0.1\"]\n\
         storage:\n  data_dir: \"/tmp/hearth-config-fail-closed\"\n{storage_extra}\
         security:\n  key_encryption_key: \"\
         1111111111111111111111111111111111111111111111111111111111111111\"\n{security_extra}\
         oidc:\n  issuer: \"https://auth.example.test\"\n\
         {tail}"
    )
}

fn with_unset_var<T>(key: &str, f: impl FnOnce() -> T) -> T {
    std::env::remove_var(key);
    f()
}

#[test]
fn unset_env_var_in_metrics_bearer_token_is_refused() {
    let yaml = prod_yaml(
        "",
        "",
        "metrics:\n  enabled: true\n  bearer_token: \"${HEARTH_TEST_UNSET_METRICS_TOKEN}\"\n",
    );
    let err = with_unset_var("HEARTH_TEST_UNSET_METRICS_TOKEN", || {
        Config::from_yaml_str(&yaml)
    })
    .expect_err("an unset ${VAR} that becomes an empty credential must be refused");
    let msg = err.to_string();
    assert!(
        msg.contains("HEARTH_TEST_UNSET_METRICS_TOKEN"),
        "the error must name the variable that was not set; got: {msg}"
    );
}

#[test]
fn unset_env_var_in_client_secret_is_refused() {
    let yaml = prod_yaml(
        "",
        "",
        r#"email:
  transport: smtp
  from: "noreply@example.test"
  smtp:
    host: "smtp.example.test"
    port: 587
realms:
  acme:
    applications:
      portal:
        name: "portal"
        redirect_uris:
          - "https://portal.example.test/callback"
        confidential: true
        client_secret: "${HEARTH_TEST_UNSET_CLIENT_SECRET}"
"#,
    );
    let err = with_unset_var("HEARTH_TEST_UNSET_CLIENT_SECRET", || {
        Config::from_yaml_str(&yaml)
    })
    .expect_err("an unset ${VAR} used as a client secret must be refused");
    assert!(
        err.to_string().contains("HEARTH_TEST_UNSET_CLIENT_SECRET"),
        "the error must name the unset variable; got: {err}"
    );
}

#[test]
fn explicit_empty_default_opts_out_of_the_fail_closed_rule() {
    let yaml = prod_yaml(
        "",
        "  allowed_hosts:\n    - \"${HEARTH_TEST_UNSET_HOST:-example.test}\"\n",
        "",
    );
    let cfg = with_unset_var("HEARTH_TEST_UNSET_HOST", || {
        Config::from_yaml_str_unchecked(&yaml)
    })
    .expect("a ${VAR:-default} reference must still parse");
    assert_eq!(cfg.security.allowed_hosts, vec!["example.test".to_string()]);
}

#[test]
fn a_literal_empty_client_secret_is_refused_too() {
    let yaml = prod_yaml(
        "",
        "",
        r#"email:
  transport: smtp
  from: "noreply@example.test"
  smtp:
    host: "smtp.example.test"
    port: 587
realms:
  acme:
    applications:
      portal:
        name: "portal"
        redirect_uris:
          - "https://portal.example.test/callback"
        confidential: true
        client_secret: ""
"#,
    );
    let err = Config::from_yaml_str(&yaml)
        .expect_err("an empty client_secret on a confidential client must be refused");
    assert!(
        err.to_string().contains("client_secret"),
        "the error must name the field; got: {err}"
    );
}

#[test]
fn absent_security_block_keeps_the_abuse_controls_armed() {
    let cfg = Config::from_yaml_str_unchecked("storage:\n  data_dir: \"/tmp/hea-20-6\"\n")
        .expect("a config with no security: block parses");
    assert!(
        cfg.security.reserved_slugs.iter().any(|s| s == "admin"),
        "an absent security: block must not empty reserved_slugs"
    );
    assert_eq!(
        cfg.security.slug_cooldown_days, 30,
        "an absent security: block must not zero slug_cooldown_days"
    );
    assert_eq!(
        cfg.security.jwks_rps_limit, 60,
        "an absent security: block must not zero jwks_rps_limit"
    );
}

#[test]
fn fsync_false_is_refused_in_production() {
    let yaml = prod_yaml("  fsync: false\n", "", "");
    let err = Config::from_yaml_str(&yaml)
        .expect_err("storage.fsync: false must be refused outside dev mode");
    assert!(
        err.to_string().contains("storage.fsync"),
        "the error must name storage.fsync; got: {err}"
    );
}

#[test]
fn fsync_resolves_per_mode_and_honours_an_explicit_dev_override() {
    let cfg = Config::from_yaml_str_unchecked("storage:\n  data_dir: \"/tmp/hea-20-4\"\n")
        .expect("parses");
    assert!(
        cfg.storage.fsync_enabled(false),
        "production defaults to fsync on"
    );
    assert!(
        !cfg.storage.fsync_enabled(true),
        "dev defaults to fsync off"
    );

    let cfg = Config::from_yaml_str_unchecked(
        "dev_mode: true\nstorage:\n  data_dir: \"/tmp/hea-20-4\"\n  fsync: true\n",
    )
    .expect("parses");
    assert!(
        cfg.storage.fsync_enabled(true),
        "an explicit storage.fsync: true must be honoured in dev mode, not overwritten"
    );
}

#[test]
fn the_cli_validator_reports_the_rules_only_the_server_used_to_enforce() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "kdf bound of zero",
            "  password:\n    kdf:\n      max_in_flight: 0\n",
            "security.password.kdf.max_in_flight",
        ),
        (
            "malformed pepper key",
            "  password:\n    pepper:\n      version: 1\n      key_hex: \"nothex\"\n",
            "security.password.pepper.key_hex",
        ),
        (
            "zero admin kdf bound",
            "  password:\n    kdf:\n      admin_max_in_flight: 0\n",
            "security.password.kdf.admin_max_in_flight",
        ),
    ];

    for (label, fragment, expected_field) in cases {
        let yaml = prod_yaml("", fragment, "");
        let cfg = Config::from_yaml_str_unchecked(&yaml)
            .unwrap_or_else(|e| panic!("{label}: unchecked parse must succeed: {e}"));
        let issues = cfg.validate_all();
        assert!(
            issues.iter().any(|i| i.field == *expected_field),
            "{label}: `hearth config validate` (and the admin config editor, which writes \
             hearth.yaml through the same validator) reported nothing for {expected_field}, \
             a config the server refuses to start with; got {issues:?}"
        );
    }
}

#[test]
fn a_security_key_with_no_consumer_is_refused_at_startup() {
    let yaml = prod_yaml("", "  totally_made_up_control: true\n", "");
    let issues = hearth::config::security_key_liveness_issues(&yaml);
    assert!(
        issues
            .iter()
            .any(|i| i.field == "security.totally_made_up_control"),
        "a security key with no registered consumer must be reported; got {issues:?}"
    );

    let err = Config::from_yaml_str(&yaml)
        .expect_err("a config setting an unconsumed security key must not boot");
    assert!(
        err.to_string().contains("totally_made_up_control"),
        "the start-up error must name the offending key; got: {err}"
    );
}

#[test]
fn every_registered_security_key_is_reachable_from_yaml() {
    for path in hearth::config::registered_security_key_paths() {
        assert!(
            path.starts_with("security.") || path.starts_with("auth."),
            "registry paths are absolute from the config root; got {path}"
        );
        assert!(
            !path.ends_with('.') && !path.contains(".."),
            "malformed registry path: {path}"
        );
    }
    assert!(
        hearth::config::registered_security_key_paths().count() >= 40,
        "the registry lost entries — every security leaf key must stay registered"
    );
}

#[test]
fn a_lifetime_that_cannot_be_applied_is_refused() {
    for (field, tail) in [
        ("auth.session_ttl", "auth:\n  session_ttl: \"VALUE\"\n"),
        (
            "realms.acme.session_ttl",
            "realms:\n  acme:\n    session_ttl: \"VALUE\"\n",
        ),
        (
            "realms.acme.auth.token.magic_link_ttl",
            "realms:\n  acme:\n    auth:\n      token:\n        magic_link_ttl: \"VALUE\"\n",
        ),
        (
            "realms.acme.auth.token.set_password_token_ttl",
            "realms:\n  acme:\n    auth:\n      token:\n        set_password_token_ttl: \"VALUE\"\n",
        ),
        (
            "realms.acme.auth.token.device_code_ttl",
            "realms:\n  acme:\n    auth:\n      token:\n        device_code_ttl: \"VALUE\"\n",
        ),
    ] {
        let issues_for = |value: &str| {
            Config::from_yaml_str(&prod_yaml("", "", &tail.replace("VALUE", value)))
                .map_or_else(|e| e.to_string(), |_| String::new())
        };
        for value in ["106751992d", "10 minutes", "0s"] {
            let message = issues_for(value);
            assert!(message.contains(field), "{field}: {value}: {message:?}");
        }
        let message = issues_for("10m");
        assert!(!message.contains(field), "{field}: 10m: {message:?}");
    }
}

#[test]
fn a_timeout_that_no_timer_can_hold_is_refused() {
    for key in [
        "request_timeout_secs",
        "shutdown_timeout_secs",
        "header_read_timeout_secs",
        "tls_handshake_timeout_secs",
        "http2_keepalive_interval_secs",
    ] {
        let issues_for = |seconds: u64| {
            let tail = format!("operational:\n  {key}: {seconds}\n");
            Config::from_yaml_str(&prod_yaml("", "", &tail))
                .map_or_else(|e| e.to_string(), |_| String::new())
        };
        let field = format!("operational.{key}");
        let hundred_years = 36_500 * 86_400;
        for seconds in [hundred_years + 1, 9_223_372_036_854_775_807] {
            let message = issues_for(seconds);
            assert!(message.contains(&field), "{field}: {seconds}: {message:?}");
        }
        let message = issues_for(hundred_years);
        assert!(!message.contains(&field), "{field}: {message:?}");
    }
}

#[test]
fn a_password_age_above_100_years_is_refused() {
    let message = |days: u32| {
        let policy = format!("password_policy: {{ max_age_days: {days} }}");
        let realms = format!("realms:\n  acme:\n    auth:\n      {policy}\n");
        Config::from_yaml_str(&prod_yaml("", "", &realms))
            .map_or_else(|e| e.to_string(), |_| String::new())
    };
    let field = "realms.acme.auth.password_policy.max_age_days";
    for days in [36_501, 107_000_000, u32::MAX] {
        assert!(message(days).contains(field), "{days}: {}", message(days));
    }
    assert!(!message(36_500).contains(field), "{}", message(36_500));
}
