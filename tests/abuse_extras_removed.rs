use hearth::config::{Config, ConfigError};

const REMOVED: &[(&str, &str)] = &[
    (
        "security:\n  tarpit:\n    threshold: 5\n",
        "security.tarpit",
    ),
    (
        "security:\n  ip_reputation:\n    enabled: true\n",
        "security.ip_reputation",
    ),
    (
        "security:\n  providers:\n    bot_signal:\n      enabled: true\n",
        "security.providers",
    ),
    (
        "security:\n  providers:\n    email_reputation:\n      enabled: true\n",
        "security.providers",
    ),
];

fn assert_names_removed(err: &ConfigError, key: &str) {
    assert!(
        matches!(err, ConfigError::RemovedKey { .. }),
        "{key}: expected RemovedKey, got {err:?}"
    );
    let msg = err.to_string();
    assert!(msg.contains(&format!("'{key}'")), "{key}: {msg}");
    assert!(msg.contains("3.0.0"), "{key}: {msg}");
}

#[test]
fn a17_removed_abuse_keys_stop_the_checked_loader() {
    for (yaml, key) in REMOVED {
        let err = Config::from_yaml_str(yaml).expect_err("removed key must fail");
        assert_names_removed(&err, key);
    }
}

#[test]
fn a17_removed_abuse_keys_stop_the_dev_loader() {
    for (yaml, key) in REMOVED {
        let err = Config::from_yaml_str_unchecked(yaml).expect_err("removed key must fail");
        assert_names_removed(&err, key);
    }
}

#[test]
fn kept_abuse_guards_still_parse() {
    let yaml = "security:\n  outbound_volume_shield:\n    enabled: true\n  \
                cross_realm_aggregation_cap:\n    enabled: true\n  \
                distributed_attack_detector:\n    window: 300s\n";
    Config::from_yaml_str_unchecked(yaml).expect("kept guards parse");
}
