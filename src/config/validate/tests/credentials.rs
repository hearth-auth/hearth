use super::*;

const PEPPER_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

const PEPPER_HEX_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn security_with_pepper(pepper: Option<PepperYaml>) -> SecurityYaml {
    SecurityYaml {
        password: PasswordSecurityYaml {
            pepper,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn auth_password_costs_reach_the_base_credential_config() {
    let yaml = "\
storage:
  data_dir: \"/tmp/hea-20-12\"
auth:
  password_memory_cost: 131072
  password_time_cost: 4
";
    let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let resolved = config.base_credential_config(None);
    assert_eq!(
        resolved.memory_cost_kib, 131_072,
        "auth.password_memory_cost must set the base Argon2 memory cost"
    );
    assert_eq!(
        resolved.time_cost, 4,
        "auth.password_time_cost must set the base Argon2 time cost"
    );
}

#[test]
fn auth_password_costs_absent_keeps_engine_defaults() {
    let yaml = "storage:\n  data_dir: \"/tmp/hea-20-12b\"\n";
    let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let resolved = config.base_credential_config(None);
    let default = crate::identity::CredentialConfig::default();
    assert_eq!(resolved.memory_cost_kib, default.memory_cost_kib);
    assert_eq!(resolved.time_cost, default.time_cost);
}

#[test]
fn auth_password_time_cost_zero_is_refused() {
    let yaml = "\
storage:
  data_dir: \"/tmp/hea-20-12c\"
auth:
  password_time_cost: 0
";
    let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let issues = config.validate_all();
    assert!(
        issues.iter().any(|i| i.field == "auth.password_time_cost"
            && i.reason.contains("Argon2id rejects a zero iteration count")),
        "a zero Argon2 time cost must be refused by the algorithm-bounds check — the \
         OWASP floor is dev-mode-exempt, so this arm is the only one that covers it; \
         got: {issues:?}"
    );
}

#[test]
fn argon2_costs_above_the_verifier_ceilings_are_refused() {
    let cases = [
        (
            "auth:\n  password_time_cost: 65\n",
            "auth.password_time_cost",
            "64",
        ),
        (
            "auth:\n  password_memory_cost: 1048577\n",
            "auth.password_memory_cost",
            "1048576",
        ),
        (
            "realms:\n  acme:\n    password_time_cost: 100\n",
            "realms.acme.password_time_cost",
            "64",
        ),
        (
            "realms:\n  acme:\n    password_memory_cost: 2097152\n",
            "realms.acme.password_memory_cost",
            "1048576",
        ),
    ];
    for dev in [false, true] {
        for (block, field, ceiling) in cases {
            let yaml = format!(
                "{}storage:\n  data_dir: \"/tmp/hea-argon2-ceiling\"\n{block}",
                if dev { "dev_mode: true\n" } else { "" }
            );
            let config = Config::from_yaml_str_unchecked(&yaml).expect("parse");
            let issues = config.validate_all();
            assert!(
                issues
                    .iter()
                    .any(|i| i.field == field && i.reason.contains(ceiling)),
                "dev={dev}: {field} above the ceiling must be refused naming {ceiling}; \
                 got: {issues:?}"
            );
        }
    }
}

#[test]
fn argon2_costs_at_the_verifier_ceilings_are_accepted() {
    let yaml = "\
storage:
  data_dir: \"/tmp/hea-argon2-ceiling-ok\"
auth:
  password_memory_cost: 1048576
  password_time_cost: 64
realms:
  acme:
    password_memory_cost: 1048576
    password_time_cost: 64
";
    let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let issues: Vec<_> = config
        .validate_all()
        .into_iter()
        .filter(|i| i.field.contains("password_"))
        .collect();
    assert!(
        issues.is_empty(),
        "the ceilings are inclusive; got {issues:?}"
    );
}

#[test]
fn auth_password_memory_cost_below_argon2_minimum_is_refused() {
    let yaml = "\
storage:
  data_dir: \"/tmp/hea-20-12d\"
auth:
  password_memory_cost: 4
";
    let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let issues = config.validate_all();
    assert!(
        issues.iter().any(|i| i.field == "auth.password_memory_cost"
            && i.reason
                .contains("Argon2id rejects anything outside that range")),
        "an Argon2 memory cost below the algorithm minimum must be refused by the \
         algorithm-bounds check, not only by the dev-mode-exempt OWASP floor; \
         got: {issues:?}"
    );
}

#[test]
fn resolve_pepper_absent_is_none() {
    let sec = SecurityYaml::default();
    assert!(sec.resolve_pepper().expect("valid").is_none());
}

#[test]
fn resolve_pepper_active_only_wires_config() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 3,
        key_hex: PEPPER_HEX.to_string(),
        previous_version: None,
        previous_key_hex: None,
    }));
    let resolved = sec.resolve_pepper().expect("valid").expect("some");
    assert_eq!(resolved.active_version, 3);
    assert_eq!(resolved.active_key.as_bytes(), &[0x11u8; 32]);
    assert!(resolved.previous_version.is_none());
    assert!(resolved.previous_key.is_none());
}

#[test]
fn resolve_pepper_rotation_pair_wires_both_keys() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 4,
        key_hex: PEPPER_HEX.to_string(),
        previous_version: Some(3),
        previous_key_hex: Some(PEPPER_HEX_2.to_string()),
    }));
    let resolved = sec.resolve_pepper().expect("valid").expect("some");
    assert_eq!(resolved.previous_version, Some(3));
    assert_eq!(
        resolved.previous_key.as_ref().expect("prev key").as_bytes(),
        &[0x22u8; 32]
    );
}

#[test]
fn resolve_pepper_rejects_zero_key() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 1,
        key_hex: "0".repeat(64),
        previous_version: None,
        previous_key_hex: None,
    }));
    let err = sec.resolve_pepper().expect_err("zero key rejected");
    let msg = err.to_string();
    assert!(msg.contains("all-zero"), "unexpected error: {msg}");
}

#[test]
fn kdf_admission_absent_resolves_to_core_count_default() {
    let sec = SecurityYaml::default();
    sec.validate_kdf_admission().expect("default is valid");
    let resolved = sec.resolve_kdf_gate();
    let expected_cores =
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    assert_eq!(resolved.max_in_flight, expected_cores);
    assert_eq!(
        resolved.max_queue_wait,
        std::time::Duration::from_millis(250)
    );
    assert_eq!(resolved.retry_after, std::time::Duration::from_secs(1));
}

#[test]
fn kdf_admission_rejects_zero_max_in_flight() {
    let mut sec = SecurityYaml::default();
    sec.password.kdf.max_in_flight = Some(0);
    let err = sec
        .validate_kdf_admission()
        .expect_err("zero bound rejected");
    assert!(
        err.to_string().contains("must be >= 1"),
        "unexpected error: {err}"
    );
}

#[test]
fn kdf_admission_explicit_values_resolve_through() {
    let mut sec = SecurityYaml::default();
    sec.password.kdf.max_in_flight = Some(8);
    sec.password.kdf.max_queue_wait_ms = 100;
    sec.password.kdf.retry_after_seconds = 2;
    sec.validate_kdf_admission().expect("valid");
    let resolved = sec.resolve_kdf_gate();
    assert_eq!(resolved.max_in_flight, 8);
    assert_eq!(
        resolved.max_queue_wait,
        std::time::Duration::from_millis(100)
    );
    assert_eq!(resolved.retry_after, std::time::Duration::from_secs(2));
}

#[test]
fn kdf_admin_gate_absent_resolves_to_small_default() {
    let sec = SecurityYaml::default();
    sec.validate_kdf_admission().expect("default is valid");
    let admin = sec.resolve_admin_kdf_gate();
    assert_eq!(
        admin.max_in_flight,
        crate::identity::DEFAULT_ADMIN_MAX_IN_FLIGHT
    );
    assert_eq!(
        admin.max_queue_wait,
        std::time::Duration::from_millis(crate::identity::DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS)
    );
    assert!(
        admin.max_queue_wait
            > std::time::Duration::from_millis(
                u64::try_from(sec.resolve_kdf_gate().max_queue_wait.as_millis())
                    .expect("wait fits u64")
            ),
        "admin queue-wait must exceed the shared gate's"
    );
    assert_eq!(admin.retry_after, std::time::Duration::from_secs(1));
}

#[test]
fn kdf_admin_queue_wait_explicit_and_zero_rejected() {
    let mut sec = SecurityYaml::default();
    sec.password.kdf.max_queue_wait_ms = 250;
    sec.password.kdf.admin_max_queue_wait_ms = Some(5_000);
    sec.validate_kdf_admission().expect("valid");
    assert_eq!(
        sec.resolve_admin_kdf_gate().max_queue_wait,
        std::time::Duration::from_secs(5)
    );
    assert_eq!(
        sec.resolve_kdf_gate().max_queue_wait,
        std::time::Duration::from_millis(250)
    );

    sec.password.kdf.admin_max_queue_wait_ms = Some(0);
    let err = sec
        .validate_kdf_admission()
        .expect_err("zero admin queue-wait rejected");
    assert!(
        err.to_string().contains("must be >= 1"),
        "unexpected error: {err}"
    );
}

#[test]
fn kdf_admin_gate_rejects_zero_and_resolves_explicit() {
    let mut sec = SecurityYaml::default();
    sec.password.kdf.admin_max_in_flight = Some(0);
    let err = sec
        .validate_kdf_admission()
        .expect_err("zero admin bound rejected");
    assert!(
        err.to_string().contains("must be >= 1"),
        "unexpected error: {err}"
    );

    sec.password.kdf.admin_max_in_flight = Some(3);
    sec.password.kdf.max_in_flight = Some(16);
    sec.validate_kdf_admission().expect("valid");
    assert_eq!(sec.resolve_admin_kdf_gate().max_in_flight, 3);
    assert_eq!(sec.resolve_kdf_gate().max_in_flight, 16);
}

#[test]
fn resolve_pepper_rejects_short_key() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 1,
        key_hex: "11".repeat(16),
        previous_version: None,
        previous_key_hex: None,
    }));
    let err = sec.resolve_pepper().expect_err("short key rejected");
    assert!(
        err.to_string().contains("at least 32 bytes"),
        "unexpected error: {err}"
    );
}

#[test]
fn resolve_pepper_rejects_non_hex_key() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 1,
        key_hex: "zz".repeat(32),
        previous_version: None,
        previous_key_hex: None,
    }));
    let err = sec.resolve_pepper().expect_err("non-hex rejected");
    assert!(err.to_string().contains("hex"), "unexpected error: {err}");
}

#[test]
fn resolve_pepper_rejects_unpaired_previous_version() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 2,
        key_hex: PEPPER_HEX.to_string(),
        previous_version: Some(1),
        previous_key_hex: None,
    }));
    let err = sec
        .resolve_pepper()
        .expect_err("unpaired previous rejected");
    assert!(
        err.to_string().contains("previous_key_hex is required"),
        "unexpected error: {err}"
    );
}

#[test]
fn resolve_pepper_rejects_previous_version_equal_to_active() {
    let sec = security_with_pepper(Some(PepperYaml {
        version: 2,
        key_hex: PEPPER_HEX.to_string(),
        previous_version: Some(2),
        previous_key_hex: Some(PEPPER_HEX_2.to_string()),
    }));
    let err = sec
        .resolve_pepper()
        .expect_err("colliding versions rejected");
    assert!(
        err.to_string().contains("differ from the active version"),
        "unexpected error: {err}"
    );
}

#[test]
fn pepper_yaml_debug_redacts_keys() {
    let pepper = PepperYaml {
        version: 1,
        key_hex: PEPPER_HEX.to_string(),
        previous_version: Some(0),
        previous_key_hex: Some(PEPPER_HEX_2.to_string()),
    };
    let dbg = format!("{pepper:?}");
    assert!(!dbg.contains(PEPPER_HEX), "active key leaked: {dbg}");
    assert!(!dbg.contains(PEPPER_HEX_2), "previous key leaked: {dbg}");
    assert!(
        dbg.contains("[REDACTED]"),
        "expected redaction marker: {dbg}"
    );
}

#[test]
fn security_yaml_debug_redacts_secret_key_material() {
    let sec = SecurityYaml {
        key_encryption_key: Some(PEPPER_HEX.to_string()),
        dpop_nonce_secret: Some(PEPPER_HEX_2.to_string()),
        ..SecurityYaml::default()
    };
    let dbg = format!("{sec:?}");
    assert!(
        !dbg.contains(PEPPER_HEX),
        "key_encryption_key leaked: {dbg}"
    );
    assert!(
        !dbg.contains(PEPPER_HEX_2),
        "dpop_nonce_secret leaked: {dbg}"
    );
    assert!(
        dbg.contains("[REDACTED]"),
        "expected redaction marker: {dbg}"
    );
    assert!(
        !dbg.contains("key_encryption_key: None"),
        "configured KEK must not render as None: {dbg}"
    );
}

#[test]
fn config_from_yaml_parses_and_validates_pepper() {
    let ok_yaml = format!(
        "security:\n  password:\n    pepper:\n      version: 7\n      key_hex: \"{PEPPER_HEX}\"\n"
    );
    let mut cfg = Config::from_yaml_str_unchecked(&ok_yaml).expect("parse");
    cfg.dev_mode = true;
    cfg.validate().expect("valid pepper config validates");
    let resolved = cfg.security.resolve_pepper().expect("valid").expect("some");
    assert_eq!(resolved.active_version, 7);

    let bad_yaml =
        "security:\n  password:\n    pepper:\n      version: 1\n      key_hex: \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
    let mut bad_cfg = Config::from_yaml_str_unchecked(bad_yaml).expect("parse");
    bad_cfg.dev_mode = true;
    assert!(
        bad_cfg.validate().is_err(),
        "zero-key pepper must be rejected at Config::validate"
    );
}

#[test]
fn device_cookies_default_to_on_and_refuse_bounds_that_break_them() {
    let sec = SecurityYaml::default();
    sec.validate_device_cookies().expect("the default is valid");
    let yaml = &sec.device_cookies;
    assert!(yaml.enabled);
    assert_eq!((yaml.ttl_days, yaml.max_failures), (90, 5));
    assert_eq!(
        (yaml.failure_window_secs, yaml.deny_list_capacity),
        (900, 100_000)
    );

    for (field, value) in [
        ("ttl_days", "0"),
        ("ttl_days", "36501"),
        ("max_failures", "0"),
        ("failure_window_secs", "0"),
        ("deny_list_capacity", "0"),
    ] {
        let config: Config = serde_norway::from_str(&format!(
            "security: {{ device_cookies: {{ {field}: {value} }} }}"
        ))
        .expect("yaml");
        let refused = config.validate_all();
        let key = format!("security.device_cookies.{field}");
        assert!(
            refused.iter().any(|issue| issue.field == key),
            "{field}: {value} must be refused: {refused:?}"
        );
    }
}

#[test]
fn kdf_trusted_wait_pressure_window_and_nice_have_defaults() {
    let sec = SecurityYaml::default();
    let resolved = sec.resolve_kdf_gate();
    assert_eq!(
        resolved.trusted_max_queue_wait,
        std::time::Duration::from_millis(2_500)
    );
    assert_eq!(resolved.pressure_window, std::time::Duration::from_secs(10));
    assert_eq!(resolved.nice, 10);
    assert_eq!(sec.resolve_admin_kdf_gate().nice, 10);
}

#[test]
fn kdf_trusted_wait_pressure_window_and_nice_are_checked_at_startup() {
    type Break = fn(&mut SecurityYaml);
    let cases: [(&str, Break); 4] = [
        ("trusted_max_queue_wait_ms", |sec| {
            sec.password.kdf.trusted_max_queue_wait_ms = 0;
        }),
        ("pressure_window_secs", |sec| {
            sec.password.kdf.pressure_window_secs = 0;
        }),
        ("nice", |sec| sec.password.kdf.nice = 20),
        ("max_in_flight", |sec| {
            sec.password.kdf.max_in_flight = Some(1_025);
        }),
    ];
    for (key, break_it) in cases {
        let mut sec = SecurityYaml::default();
        break_it(&mut sec);
        let refused = sec.validate_kdf_admission().expect_err(key).to_string();
        assert!(refused.contains(key), "{key}: {refused}");
    }
    let mut widest = SecurityYaml::default();
    widest.password.kdf.nice = 19;
    widest.password.kdf.max_in_flight = Some(1_024);
    widest
        .validate_kdf_admission()
        .expect("19 and 1024 are valid");
}
