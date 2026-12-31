use super::*;

#[test]
fn zero_connection_budgets_are_refused() {
    let mut config = Config::dev();
    config.operational.header_read_timeout_secs = 0;
    config.operational.tls_handshake_timeout_secs = 0;
    let fields: Vec<String> = config.validate_all().into_iter().map(|i| i.field).collect();
    for field in [
        "operational.header_read_timeout_secs",
        "operational.tls_handshake_timeout_secs",
    ] {
        assert!(
            fields.iter().any(|f| f == field),
            "{field} = 0 must be refused; issues: {fields:?}"
        );
    }
}

#[test]
fn a_zero_write_limit_is_refused_and_the_default_is_32() {
    assert_eq!(Config::dev().storage.max_writes_in_flight, 128);
    let mut config = Config::dev();
    config.storage.max_writes_in_flight = 0;
    let fields: Vec<String> = config.validate_all().into_iter().map(|i| i.field).collect();
    assert!(
        fields.iter().any(|f| f == "storage.max_writes_in_flight"),
        "storage.max_writes_in_flight = 0 must be refused; issues: {fields:?}"
    );
}

#[test]
fn a_zero_user_create_bound_or_queue_wait_is_refused() {
    let mut config = Config::dev();
    config.operational.user_create.max_in_flight = 0;
    config.operational.user_create.max_queue_wait_ms = 0;
    let fields: Vec<String> = config.validate_all().into_iter().map(|i| i.field).collect();
    for field in [
        "operational.user_create.max_in_flight",
        "operational.user_create.max_queue_wait_ms",
    ] {
        assert!(
            fields.iter().any(|f| f == field),
            "{field} = 0 must be refused; issues: {fields:?}"
        );
    }
}

#[test]
fn operational_user_create_parses_and_resolves() {
    let yaml = "operational:\n  user_create:\n    max_in_flight: 8\n    \
                max_queue_wait_ms: 40\n    retry_after_secs: 5\n";
    let config = Config::from_yaml_str_unchecked(yaml).expect("parse");
    let gate = config.operational.user_create.resolve();
    assert_eq!(gate.max_in_flight, 8);
    assert_eq!(gate.max_queue_wait, std::time::Duration::from_millis(40));
    assert_eq!(gate.retry_after, std::time::Duration::from_secs(5));
}

#[cfg(unix)]
#[test]
fn a_non_utf8_hearth_kek_is_refused_by_validation() {
    use std::os::unix::ffi::OsStrExt;
    std::env::set_var(
        "HEARTH_KEK",
        std::ffi::OsStr::from_bytes(&[0xff, 0xfe, 0x41]),
    );
    let issues = Config::from_yaml_str_unchecked("{}")
        .expect("parse")
        .validate_all();
    std::env::remove_var("HEARTH_KEK");
    assert!(
        issues
            .iter()
            .any(|i| i.field == "security.key_encryption_key" && i.reason.contains("UTF-8")),
        "a HEARTH_KEK that is not valid UTF-8 must be reported; got {issues:?}"
    );
}

fn email_transport_issues(config: &Config) -> Vec<ValidationIssue> {
    config
        .validate_all()
        .into_iter()
        .filter(|i| i.field == "email.transport")
        .collect()
}

#[test]
fn log_transport_is_refused_in_production_with_no_realms_declared() {
    let config = Config::from_yaml_str_unchecked("{}").expect("parse");
    assert!(!config.dev_mode);
    let issues = email_transport_issues(&config);
    assert!(
        issues.iter().any(|i| i.reason.contains("system realm")),
        "the default `log` transport must be refused in production even with no \
         realms declared — admin password-reset mail is silently dropped; got {issues:?}"
    );
}

#[test]
fn the_explicit_opt_in_allows_log_transport_in_production() {
    let config = Config::from_yaml_str_unchecked(
        "email:\n  transport: log\n  allow_log_transport_in_production: true\n",
    )
    .expect("the opt-in key must parse");
    let issues = email_transport_issues(&config);
    assert!(
        issues.is_empty(),
        "the opt-in must lift the refusal; got {issues:?}"
    );
}

#[test]
fn log_transport_stays_allowed_in_dev_mode() {
    let config = Config::dev();
    let issues = email_transport_issues(&config);
    assert!(
        issues.is_empty(),
        "dev mode keeps the log transport; got {issues:?}"
    );
}

#[test]
fn a_real_transport_needs_no_opt_in() {
    let config = Config::from_yaml_str_unchecked(
        "email:\n  transport: smtp\n  from: auth@example.com\n  smtp:\n    host: mail.example.com\n    port: 587\n",
    )
    .expect("parse");
    let issues = email_transport_issues(&config);
    assert!(
        issues.is_empty(),
        "smtp must not trip the log-transport rule; got {issues:?}"
    );
}

#[test]
fn the_connection_budgets_have_safe_defaults() {
    let config = Config::from_yaml_str_unchecked("{}").expect("empty config parses");
    assert_eq!(config.operational.header_read_timeout_secs, 10);
    assert_eq!(config.operational.tls_handshake_timeout_secs, 10);
    assert_eq!(config.operational.max_connections_per_ip, 64);
    assert_eq!(config.operational.http2_keepalive_interval_secs, 30);
}

#[test]
fn an_audit_retention_of_more_than_a_hundred_years_is_refused() {
    let check = |days: u32| {
        let yaml = format!("acme:\n  audit:\n    retention_days: {days}\n");
        let mut config = Config::dev();
        config.realms = serde_norway::from_str(&yaml).expect("yaml");
        config
            .validate_all()
            .into_iter()
            .filter(|issue| issue.field == "realms.acme.audit.retention_days")
            .map(|issue| issue.reason)
            .collect::<Vec<_>>()
    };
    assert_eq!(check(0), Vec::<String>::new());
    assert_eq!(check(36_500), Vec::<String>::new());
    for days in [36_501, u32::MAX] {
        let reason = format!("must be at most 36500, got {days}; 0 keeps audit events for ever");
        assert_eq!(check(days), vec![reason]);
    }
}

fn ask_user_issues(attributes: &str) -> Vec<String> {
    let yaml = format!("realms:\n  acme:\n    attribute_definitions:\n{attributes}");
    let config = Config::from_yaml_str_unchecked(&yaml).expect("parse");
    let issues = config.validate_all().into_iter();
    issues
        .map(|i| i.field)
        .filter(|field| field.contains("ask_user"))
        .collect()
}

#[test]
fn ask_user_needs_a_required_user_attribute() {
    assert_eq!(
        ask_user_issues("      users: [{ key: phone, required: true, ask_user: true }]\n"),
        Vec::<String>::new()
    );
    assert_eq!(
        ask_user_issues("      users: [{ key: phone, ask_user: true }]\n"),
        ["realms.acme.attribute_definitions.users.phone.ask_user"]
    );
    assert_eq!(
        ask_user_issues("      organizations: [{ key: crm, required: true, ask_user: true }]\n"),
        ["realms.acme.attribute_definitions.organizations.crm.ask_user"]
    );
}

#[test]
fn ask_user_needs_a_question_that_a_user_can_answer() {
    let asked = |attribute: &str| {
        ask_user_issues(&format!(
            "      users: [{{ {attribute}, required: true, ask_user: true }}]\n"
        ))
        .len()
    };
    for good in [
        "key: phone",
        "key: a.b_c-1",
        "key: n, type: number",
        "key: b, type: boolean",
        "key: e, type: enum, enum_values: [free, on request]",
    ] {
        assert_eq!(asked(good), 0, "{good}");
    }
    let long_key = format!("key: {}", "k".repeat(65));
    let long_value = format!("key: e, type: enum, enum_values: [{}]", "v".repeat(1025));
    for bad in [
        "key: cost centre",
        "key: \"\"",
        long_key.as_str(),
        "key: e, type: enum",
        "key: e, type: enum, enum_values: [free, \"\"]",
        "key: e, type: enum, enum_values: [free, \" pro \"]",
        "key: e, type: enum, enum_values: [\"a\\nb\"]",
        "key: e, type: enum, enum_values: [\"\\u200b\"]",
        long_value.as_str(),
    ] {
        assert_eq!(asked(bad), 1, "{bad}");
    }
}

#[test]
fn ask_user_needs_keys_that_fit_in_one_account() {
    let twice = "      users: [{ key: a, type: number }, \
                 { key: a, required: true, ask_user: true }]\n";
    assert_eq!(ask_user_issues(twice).len(), 1);
    let many = |n: usize| {
        let more: Vec<String> = (1..n).map(|i| format!("{{ key: k{i} }}")).collect();
        format!(
            "      users: [{{ key: a, required: true, ask_user: true }}, {}]\n",
            more.join(", ")
        )
    };
    assert_eq!(ask_user_issues(&many(50)).len(), 0);
    assert_eq!(ask_user_issues(&many(51)).len(), 1);
}
