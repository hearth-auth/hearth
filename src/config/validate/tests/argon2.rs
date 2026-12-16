use super::*;

#[test]
fn dev_mode_true_in_config_file_is_refused() {
    let yaml = "dev_mode: true\nstorage:\n  data_dir: \"/tmp/hea-10-2\"\n";
    let err =
        Config::from_yaml_str(yaml).expect_err("dev_mode: true in a config file must be refused");
    let msg = err.to_string();
    assert!(
        msg.contains("dev_mode"),
        "error must name the key; got: {msg}"
    );
}

fn argon2_issues(yaml: &str) -> Vec<ValidationIssue> {
    let config = Config::from_yaml_str_unchecked(yaml).expect("parses");
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.reason.contains("OWASP"))
        .collect()
}

#[test]
fn yaml_argon2_cost_below_the_owasp_floor_is_refused() {
    let yaml = prod_preamble() + "auth:\n  password_memory_cost: 1024\n  password_time_cost: 1\n";
    let issues = argon2_issues(&yaml);
    assert_eq!(
        issues.len(),
        1,
        "expected exactly one OWASP issue, got: {issues:?}"
    );
    assert_eq!(issues[0].field, "auth.password_memory_cost");
}

#[test]
fn yaml_per_realm_argon2_override_below_the_floor_is_refused() {
    let yaml = prod_preamble()
        + "auth:\n  password_memory_cost: 19456\n  password_time_cost: 2\n\
           realms:\n  acme:\n    password_memory_cost: 512\n";
    let issues = argon2_issues(&yaml);
    assert_eq!(issues.len(), 1, "expected one OWASP issue, got: {issues:?}");
    assert_eq!(issues[0].field, "realms.acme.password_memory_cost");
}

#[test]
fn yaml_argon2_cost_at_the_owasp_floor_is_accepted() {
    for pair in [
        "  password_memory_cost: 19456\n  password_time_cost: 2\n",
        "  password_memory_cost: 47104\n  password_time_cost: 1\n",
        "  password_memory_cost: 65536\n  password_time_cost: 3\n",
    ] {
        let yaml = prod_preamble() + "auth:\n" + pair;
        let issues = argon2_issues(&yaml);
        assert!(issues.is_empty(), "{pair} must be accepted, got {issues:?}");
    }
}

#[test]
fn yaml_with_no_argon2_override_is_accepted() {
    let issues = argon2_issues(&prod_preamble());
    assert!(
        issues.is_empty(),
        "the compiled-in default is already OWASP-compliant; got {issues:?}"
    );
}

#[test]
fn dev_mode_does_not_enforce_the_argon2_floor() {
    let yaml = "dev_mode: true\nauth:\n  password_memory_cost: 256\n  password_time_cost: 1\n";
    let issues = argon2_issues(yaml);
    assert!(
        issues.is_empty(),
        "dev mode runs fast_for_testing parameters on purpose; got {issues:?}"
    );
}
