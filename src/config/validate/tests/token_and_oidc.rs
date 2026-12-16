use super::*;

#[test]
fn sec27_access_token_ttl_over_1h_is_rejected() {
    let token = TokenYamlConfig {
        access_token_ttl: Some("2h".to_string()),
        ..Default::default()
    };
    let result = validate_token(&token);
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError; got: {result:?}");
    };
    assert_eq!(field, "token.access_token_ttl");
    assert!(
        reason.contains("1 hour"),
        "reason should mention 1 hour: {reason}"
    );
}

#[test]
fn sec27_refresh_token_ttl_over_30d_is_rejected() {
    let token = TokenYamlConfig {
        refresh_token_ttl: Some("31d".to_string()),
        ..Default::default()
    };
    let result = validate_token(&token);
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError; got: {result:?}");
    };
    assert_eq!(field, "token.refresh_token_ttl");
    assert!(
        reason.contains("30 days"),
        "reason should mention 30 days: {reason}"
    );
}

#[test]
fn sec27_access_token_ttl_at_cap_is_accepted() {
    let token = TokenYamlConfig {
        access_token_ttl: Some("1h".to_string()),
        ..Default::default()
    };
    assert!(
        validate_token(&token).is_ok(),
        "TTL exactly at cap must be accepted"
    );
}

#[test]
fn sec27_refresh_token_ttl_at_cap_is_accepted() {
    let token = TokenYamlConfig {
        refresh_token_ttl: Some("30d".to_string()),
        ..Default::default()
    };
    assert!(
        validate_token(&token).is_ok(),
        "TTL exactly at cap must be accepted"
    );
}

#[test]
fn grace_period_negative_is_rejected() {
    let token = TokenYamlConfig {
        signing_key_rotation_grace_period: Some("-1h".to_string()),
        ..Default::default()
    };
    let result = validate_token(&token);
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError; got: {result:?}");
    };
    assert_eq!(field, "token.signing_key_rotation_grace_period");
    assert!(
        reason.contains("negative"),
        "reason should mention negative: {reason}"
    );
}

#[test]
fn grace_period_unparseable_is_rejected() {
    let token = TokenYamlConfig {
        signing_key_rotation_grace_period: Some("not-a-duration".to_string()),
        ..Default::default()
    };
    let result = validate_token(&token);
    let Err(ConfigError::ValidationError { field, .. }) = result else {
        panic!("expected ValidationError; got: {result:?}");
    };
    assert_eq!(field, "token.signing_key_rotation_grace_period");
}

#[test]
fn grace_period_over_30d_is_rejected() {
    let token = TokenYamlConfig {
        signing_key_rotation_grace_period: Some("31d".to_string()),
        ..Default::default()
    };
    let result = validate_token(&token);
    let Err(ConfigError::ValidationError { field, .. }) = result else {
        panic!("expected ValidationError; got: {result:?}");
    };
    assert_eq!(field, "token.signing_key_rotation_grace_period");
}

#[test]
fn grace_period_valid_is_accepted() {
    let token = TokenYamlConfig {
        signing_key_rotation_grace_period: Some("24h".to_string()),
        ..Default::default()
    };
    assert!(
        validate_token(&token).is_ok(),
        "a 24h grace period must be accepted"
    );
}

#[test]
fn sec27_per_realm_access_token_ttl_over_1h_is_rejected() {
    let mut realms = std::collections::HashMap::new();
    realms.insert(
        "default".to_string(),
        RealmYamlConfig {
            auth: Some(RealmAuthYaml {
                token: Some(crate::config::types::RealmTokenYaml {
                    access_token_ttl: Some("2h".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let result = validate_realm_auth_configs(Some(&realms));
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError; got: {result:?}");
    };
    assert!(
        field.contains("access_token_ttl"),
        "field should mention access_token_ttl: {field}"
    );
    assert!(
        reason.contains("1 hour"),
        "reason should mention 1 hour: {reason}"
    );
}

#[test]
fn sec27_validate_all_accumulates_ttl_cap_violations() {
    let token = TokenYamlConfig {
        access_token_ttl: Some("90m".to_string()),
        refresh_token_ttl: Some("45d".to_string()),
        ..Default::default()
    };
    let mut issues = Vec::new();
    validate_token_all(&token, &mut issues);
    assert!(
        issues.iter().any(|i| i.field == "token.access_token_ttl"),
        "expected access_token_ttl issue; got: {issues:?}"
    );
    assert!(
        issues.iter().any(|i| i.field == "token.refresh_token_ttl"),
        "expected refresh_token_ttl issue; got: {issues:?}"
    );
}

#[test]
fn sec29_enforce_nonces_false_rejected() {
    use crate::config::types::OidcYamlConfig;
    let oidc = OidcYamlConfig {
        enforce_nonces: Some(false),
        ..Default::default()
    };
    let result = validate_oidc(&oidc, true);
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError, got: {result:?}");
    };
    assert_eq!(field, "oidc.enforce_nonces");
    assert!(
        reason.contains("HEA-SEC-29"),
        "error must reference HEA-SEC-29; got: {reason}"
    );
}

#[test]
fn sec29_enforce_nonces_true_accepted() {
    use crate::config::types::OidcYamlConfig;
    let oidc = OidcYamlConfig {
        enforce_nonces: Some(true),
        ..Default::default()
    };
    assert!(validate_oidc(&oidc, true).is_ok());
}

#[test]
fn sec29_require_pkce_false_rejected() {
    use crate::config::types::OidcYamlConfig;
    let oidc = OidcYamlConfig {
        require_pkce_for_confidential_clients: Some(false),
        ..Default::default()
    };
    let result = validate_oidc(&oidc, true);
    let Err(ConfigError::ValidationError { field, reason }) = result else {
        panic!("expected ValidationError, got: {result:?}");
    };
    assert_eq!(field, "oidc.require_pkce_for_confidential_clients");
    assert!(
        reason.contains("HEA-SEC-29"),
        "error must reference HEA-SEC-29; got: {reason}"
    );
}

#[test]
fn sec29_validate_oidc_all_collects_opt_out_violations() {
    use crate::config::types::OidcYamlConfig;
    let oidc = OidcYamlConfig {
        enforce_nonces: Some(false),
        require_pkce_for_confidential_clients: Some(false),
        ..Default::default()
    };
    let mut issues = Vec::new();
    validate_oidc_all(&oidc, true, &mut issues);
    assert!(
        issues.iter().any(|i| i.field == "oidc.enforce_nonces"),
        "expected enforce_nonces issue; got: {issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|i| i.field == "oidc.require_pkce_for_confidential_clients"),
        "expected require_pkce_for_confidential_clients issue; got: {issues:?}"
    );
}
