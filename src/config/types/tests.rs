use super::*;

#[test]
fn url_host_takes_only_the_host_of_an_issuer() {
    assert_eq!(
        url_host("https://auth.example.com"),
        Some("auth.example.com")
    );
    assert_eq!(
        url_host("https://auth.example.com:8443/realms/x?a=b"),
        Some("auth.example.com")
    );
    assert_eq!(url_host("http://user@10.0.0.1:80/"), Some("10.0.0.1"));
    assert_eq!(url_host("https://[::1]:8420/"), Some("[::1]"));
    assert_eq!(url_host("https:///path"), None);
    assert_eq!(url_host("ftp://auth.example.com"), None);
}

#[test]
fn server_config_defaults() {
    let cfg = ServerConfig::default();
    assert_eq!(cfg.bind_address, "127.0.0.1");
    assert_eq!(cfg.port, 8420);
    assert!(cfg.tls_cert_path.is_none());
    assert!(cfg.tls_key_path.is_none());
}

fn resource(uri: &str, bundles: &[&str]) -> ProtectedResourceYamlConfig {
    ProtectedResourceYamlConfig {
        resource_uri: uri.to_string(),
        display_name: "RS".to_string(),
        scopes: bundles
            .iter()
            .map(|name| ScopeBundleYamlConfig {
                name: (*name).to_string(),
                display_name: (*name).to_string(),
                description: None,
                permissions: Vec::new(),
            })
            .collect(),
        introspection_client: None,
    }
}

fn protected_resource_errors(resources: Vec<ProtectedResourceYamlConfig>) -> Vec<String> {
    let yaml = RealmYamlConfig {
        protected_resources: Some(resources),
        ..RealmYamlConfig::default()
    };
    match yaml.to_realm_config("test", &AuthConfig::default(), None) {
        Ok(_) => Vec::new(),
        Err(errors) => errors
            .into_iter()
            .map(|e| match e {
                crate::rbac::RegistryError::InvalidRealmConfigField { field, .. } => field,
                other => panic!("unexpected error {other:?}"),
            })
            .collect(),
    }
}

#[test]
fn protected_resource_uri_must_be_a_valid_resource_indicator() {
    for bad in [
        "/relative/path",
        "rs.example.com",
        "https://rs.example.com/api#frag",
        " https://rs.example.com/api",
        "",
    ] {
        assert_eq!(
            protected_resource_errors(vec![resource(bad, &[])]),
            vec!["protected_resources[0].resource_uri".to_string()],
            "{bad:?}"
        );
    }
    assert_eq!(
        protected_resource_errors(vec![resource("https://rs.example.com/api", &[])]),
        Vec::<String>::new()
    );
}

#[test]
fn protected_resource_uri_must_be_unique_within_the_realm() {
    assert_eq!(
        protected_resource_errors(vec![
            resource("https://rs.example.com/api", &[]),
            resource("https://other.example.com", &[]),
            resource("https://rs.example.com/api", &[]),
        ]),
        vec!["protected_resources[2].resource_uri".to_string()]
    );
}

#[test]
fn protected_resource_uri_is_canonical_and_duplicates_compare_canonically() {
    assert_eq!(
        protected_resource_errors(vec![
            resource("https://rs.example.com/api", &[]),
            resource("HTTPS://RS.example.com:443/api/", &[]),
        ]),
        vec!["protected_resources[1].resource_uri".to_string()]
    );
    let cfg = RealmYamlConfig {
        protected_resources: Some(vec![resource("HTTPS://RS.example.com:443/api/", &[])]),
        ..RealmYamlConfig::default()
    }
    .to_realm_config("test", &AuthConfig::default(), None)
    .expect("valid");
    assert_eq!(
        cfg.protected_resources[0].resource_uri,
        "https://rs.example.com/api"
    );
}

#[test]
fn protected_resource_mcp_bundle_names_must_have_three_parts() {
    assert_eq!(
        protected_resource_errors(vec![resource(
            "https://mcp.example.com",
            &["mcp:tools:invoke", "mcp:tools"]
        )]),
        vec!["protected_resources[0].scopes".to_string()]
    );
}

#[test]
fn to_realm_config_reads_webauthn_policies_from_realm_auth() {
    let yaml = RealmYamlConfig {
        auth: Some(RealmAuthYaml {
            webauthn_required: Some(true),
            webauthn_resident_key: Some("required".to_string()),
            webauthn_user_verification: Some("required".to_string()),
            ..RealmAuthYaml::default()
        }),
        ..RealmYamlConfig::default()
    };
    let cfg = yaml
        .to_realm_config("test", &AuthConfig::default(), None)
        .expect("to_realm_config");
    assert_eq!(cfg.webauthn_required, Some(true));
    assert_eq!(cfg.webauthn_resident_key.as_deref(), Some("required"));
    assert_eq!(cfg.webauthn_user_verification.as_deref(), Some("required"));
}

#[test]
fn to_realm_config_inherits_webauthn_policies_from_global_auth() {
    let global = AuthConfig {
        webauthn_required: Some(true),
        webauthn_resident_key: Some("discouraged".to_string()),
        webauthn_user_verification: Some("required".to_string()),
        ..AuthConfig::default()
    };
    let cfg = RealmYamlConfig::default()
        .to_realm_config("test", &global, None)
        .expect("to_realm_config");
    assert_eq!(cfg.webauthn_required, Some(true));
    assert_eq!(cfg.webauthn_resident_key.as_deref(), Some("discouraged"));
    assert_eq!(cfg.webauthn_user_verification.as_deref(), Some("required"));
}

#[test]
fn to_realm_config_realm_webauthn_policy_overrides_global() {
    let global = AuthConfig {
        webauthn_user_verification: Some("discouraged".to_string()),
        ..AuthConfig::default()
    };
    let yaml = RealmYamlConfig {
        auth: Some(RealmAuthYaml {
            webauthn_user_verification: Some("required".to_string()),
            ..RealmAuthYaml::default()
        }),
        ..RealmYamlConfig::default()
    };
    let cfg = yaml
        .to_realm_config("test", &global, None)
        .expect("to_realm_config");
    assert_eq!(cfg.webauthn_user_verification.as_deref(), Some("required"));
}

#[test]
fn to_realm_config_populates_web_theme_name_from_yaml() {
    let yaml = RealmYamlConfig {
        web: Some(RealmWebYaml {
            theme: Some("ocean".to_string()),
            custom_css: None,
            product_name: None,
            ..Default::default()
        }),
        ..RealmYamlConfig::default()
    };
    let cfg = yaml
        .to_realm_config("test", &AuthConfig::default(), None)
        .expect("to_realm_config");
    assert_eq!(cfg.web_theme_name.as_deref(), Some("ocean"));
    assert!(cfg.web_theme_css.is_none());
}

#[test]
fn to_realm_config_treats_blank_theme_as_unset() {
    let yaml = RealmYamlConfig {
        web: Some(RealmWebYaml {
            theme: Some("   ".to_string()),
            custom_css: None,
            product_name: None,
            ..Default::default()
        }),
        ..RealmYamlConfig::default()
    };
    let cfg = yaml
        .to_realm_config("test", &AuthConfig::default(), None)
        .expect("to_realm_config");
    assert!(cfg.web_theme_name.is_none());
}

#[test]
fn to_realm_config_no_web_block_yields_none_theme_name() {
    let yaml = RealmYamlConfig::default();
    let cfg = yaml
        .to_realm_config("test", &AuthConfig::default(), None)
        .expect("to_realm_config");
    assert!(cfg.web_theme_name.is_none());
}

#[test]
fn to_realm_config_hashes_scim_bearer_token() {
    let yaml = RealmYamlConfig {
        scim: Some(RealmScimYaml {
            bearer_token: Some("scim-secret-token".to_string()),
        }),
        ..RealmYamlConfig::default()
    };
    let cfg = yaml
        .to_realm_config("test", &AuthConfig::default(), None)
        .expect("to_realm_config");
    assert_eq!(
        cfg.scim_bearer_token_hash.as_deref(),
        Some("31c5b57bb0a5e7b9a064b0d08eaa2a74d532e36a261d02510120e45466187272")
    );
}

#[test]
fn storage_section_defaults() {
    let cfg = StorageSection::default();
    assert_eq!(cfg.data_dir, "./data");
    assert_eq!(cfg.wal_max_size_bytes, 256 * 1024 * 1024);
    assert_eq!(cfg.memtable_flush_bytes, 64 * 1024 * 1024);
    assert_eq!(cfg.hot_tier_capacity, None);
    assert_eq!(cfg.hot_tier_max_memory, None);
    assert_eq!(cfg.fsync, None, "absent means 'resolve from the run mode'");
    assert!(cfg.fsync_enabled(false), "production resolves to fsync on");
    assert!(!cfg.fsync_enabled(true), "dev resolves to fsync off");
}

#[test]
fn observability_config_defaults() {
    let cfg = ObservabilityConfig::default();
    assert_eq!(cfg.log_level, "info");
    assert_eq!(cfg.log_format, "text");
}

#[test]
fn operational_config_defaults() {
    let cfg = OperationalConfig::default();
    assert_eq!(cfg.request_timeout_secs, 30);
    assert_eq!(cfg.shutdown_timeout_secs, 10);
    assert_eq!(cfg.max_connections, 1024);
    assert_eq!(cfg.queue_depth, 4096);
    assert_eq!(cfg.user_create.max_in_flight, 64);
    assert_eq!(cfg.user_create.max_queue_wait_ms, 250);
    assert_eq!(cfg.user_create.retry_after_secs, 1);
}

#[test]
fn onboarding_config_defaults() {
    let cfg = OnboardingConfig::default();
    assert!(cfg.enabled);
    assert!(cfg.base_url.is_none());
}

#[test]
fn parse_duration_seconds() {
    assert_eq!(parse_duration_to_micros("30s").expect("ok"), 30_000_000);
}

#[test]
fn parse_duration_minutes() {
    assert_eq!(parse_duration_to_micros("5m").expect("ok"), 300_000_000);
}

#[test]
fn parse_duration_hours() {
    assert_eq!(parse_duration_to_micros("24h").expect("ok"), 86_400_000_000);
}

#[test]
fn parse_duration_days() {
    assert_eq!(parse_duration_to_micros("1d").expect("ok"), 86_400_000_000);
}

#[test]
fn parse_duration_invalid_suffix() {
    assert!(parse_duration_to_micros("10x").is_err());
}

#[test]
fn parse_duration_empty() {
    assert!(parse_duration_to_micros("").is_err());
}

#[test]
fn auth_config_yaml_parsing() {
    let yaml = "session_ttl: '24h'\npassword_memory_cost: 65536\n";
    let cfg: AuthConfig = serde_norway::from_str(yaml).expect("parse");
    assert_eq!(cfg.session_ttl.as_deref(), Some("24h"));
    assert_eq!(cfg.password_memory_cost, Some(65536));
}

#[test]
fn realm_yaml_config_merge() {
    let global = AuthConfig {
        session_ttl: Some("24h".to_string()),
        password_memory_cost: Some(65536),
        password_time_cost: Some(3),
        mfa_required: None,
        mfa_methods: None,
        passkey_requires_mfa: None,
        session_max_concurrent: None,
        session_over_limit_policy: None,
        session_idle_timeout_secs: None,
        session_absolute_timeout_secs: None,
        webauthn_required: None,
        webauthn_resident_key: None,
        webauthn_user_verification: None,
    };
    let realm_cfg = RealmYamlConfig {
        session_ttl: Some("12h".to_string()),
        ..RealmYamlConfig::default()
    };
    let merged = realm_cfg
        .to_realm_config("test", &global, None)
        .expect("default realm config must be valid");
    assert_eq!(merged.session_ttl_micros, Some(43_200_000_000));
    assert_eq!(merged.password_memory_cost, Some(65536));
    assert_eq!(merged.password_time_cost, Some(3));
}

#[test]
fn the_public_base_url_names_a_reachable_host_and_the_listener_scheme() {
    let mut config = Config::default();
    config.server.bind_address = "0.0.0.0".to_string();
    config.server.port = 8420;
    assert_eq!(config.public_base_url(), "http://localhost:8420");
    config.server.bind_address = "10.1.2.3".to_string();
    config.server.tls_cert_path = Some("/etc/hearth/cert.pem".into());
    assert_eq!(config.public_base_url(), "https://10.1.2.3:8420");
    config.server.bind_address = "::1".to_string();
    assert_eq!(config.public_base_url(), "https://[::1]:8420");
    config.oidc.issuer = Some("https://auth.example.com/".to_string());
    assert_eq!(config.public_base_url(), "https://auth.example.com");
    config.onboarding.base_url = Some("https://id.example.com".to_string());
    assert_eq!(config.public_base_url(), "https://id.example.com");
}
