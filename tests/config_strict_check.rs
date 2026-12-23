use hearth::config::Config;

const PRODUCTION: &str = r#"
oidc: { issuer: "https://auth.example.com" }
email: { transport: log, allow_log_transport_in_production: true }
"#;

fn issues(yaml: &str) -> Vec<String> {
    match Config::from_yaml_str_unchecked(yaml) {
        Ok(config) => config
            .validate_all()
            .iter()
            .map(|i| format!("{}: {}", i.field, i.reason))
            .collect(),
        Err(e) => vec![e.to_string()],
    }
}

fn assert_refused(yaml: &str, expected: &str) {
    let found = issues(yaml);
    assert!(
        found.iter().any(|i| i.contains(expected)),
        "expected a line with {expected:?} for:\n{yaml}\nfound: {found:#?}"
    );
}

fn realm(blocks: &str) -> String {
    format!("{PRODUCTION}\nrealms:\n  acme:\n{blocks}")
}

fn provider(fields: &str) -> String {
    realm(&format!(
        "    federation:\n      providers:\n        corp: {{ {fields} }}\n"
    ))
}

#[test]
fn a_name_that_is_written_twice_is_refused() {
    for blocks in [
        "    session_ttl: 1h\n  acme:\n    session_ttl: 2h\n",
        "    applications:\n      web: { name: One }\n      web: { name: Two }\n",
        "    federation:\n      providers:\n        corp: { type: google }\n        corp: { type: github }\n",
    ] {
        assert_refused(&realm(blocks), "duplicate");
    }
}

#[test]
fn applications_and_oauth_clients_together_are_refused() {
    assert_refused(
        &realm(
            "    applications:\n      web: { name: Web }\n    oauth_clients:\n      other: { name: Other }\n",
        ),
        "realms.acme.oauth_clients",
    );
}

#[test]
fn a_connector_that_cannot_work_is_refused() {
    let endpoints = "issuer: 'https://idp.example.com', \
                     authorization_endpoint: 'https://idp.example.com/a', \
                     jwks_uri: 'https://idp.example.com/k'";
    for (fields, expected) in [
        ("type: gogle, client_id: a, client_secret: b", "gogle"),
        (
            "type: microsoft, client_id: a, client_secret: b",
            "microsoft",
        ),
        ("type: google, client_secret: b", "client_id"),
        ("type: google, client_id: a", "client_secret"),
        (
            &format!("type: oidc, client_id: a, client_secret: b, {endpoints}"),
            "token_endpoint",
        ),
        (
            "type: oidc, client_id: a, client_secret: b, issuer: 'https://idp.example.com', \
             authorization_endpoint: 'https://idp.example.com/a', \
             token_endpoint: 'https://idp.example.com/t'",
            "jwks_uri",
        ),
    ] {
        assert_refused(&provider(fields), expected);
    }
}

#[test]
fn a_claim_mapping_may_not_state_a_role_or_group_that_the_user_does_not_hold() {
    let check = |claim: &str, source: &str| {
        issues(&realm(&format!(
            "    claims:\n      mappings:\n        - claim: {claim}\n          source: {{ {source} }}\n"
        )))
        .into_iter()
        .filter(|issue| issue.contains("claim"))
        .collect::<Vec<_>>()
        .join("\n")
    };
    for (claim, source, allowed) in [
        ("roles", "source: constant, value: admin", "role_subset"),
        (
            "roles",
            "source: user_attribute, attribute: x",
            "role_subset",
        ),
        ("roles", "source: groups_from_memberships", "role_subset"),
        (
            "groups",
            "source: constant, value: staff",
            "groups_from_memberships",
        ),
        (
            "groups",
            "source: roles_from_assignments",
            "groups_from_memberships",
        ),
        ("permissions", "source: constant, value: x", "permissions"),
    ] {
        let found = check(claim, source);
        assert!(
            found.contains(claim) && found.contains(allowed) && found.contains("acme"),
            "{claim} from {source}: {found}"
        );
    }
    for (claim, source) in [
        ("roles", "source: roles_from_assignments"),
        ("roles", "source: role_subset, prefix: a."),
        ("roles", "source: omit"),
        ("groups", "source: groups_from_memberships"),
        ("groups", "source: omit"),
    ] {
        assert_eq!(check(claim, source), "", "{claim} from {source}");
    }
}

#[test]
fn a_setting_that_stops_the_server_at_its_start_fails_the_check() {
    let zero = "0".repeat(64);
    for (yaml, expected) in [
        (
            "security: { dpop_nonce_secret: abcd }".to_string(),
            "security.dpop_nonce_secret",
        ),
        (
            format!("security: {{ dpop_nonce_secret: '{zero}' }}"),
            "security.dpop_nonce_secret",
        ),
        (
            "security: { key_encryption_key: short }".to_string(),
            "security.key_encryption_key",
        ),
        (
            format!("security: {{ key_encryption_key: '{zero}' }}"),
            "security.key_encryption_key",
        ),
        (
            "server: { bind_address: localhost }".to_string(),
            "server.bind_address",
        ),
        (
            "server: { default_realm: nowhere }\nrealms: { acme: {} }".to_string(),
            "server.default_realm",
        ),
        (
            "server: { default_realm: nowhere }".to_string(),
            "server.default_realm",
        ),
        (
            "security: { password: { kdf: { max_in_flight: 4611686018427387904 } } }".to_string(),
            "security.password.kdf",
        ),
        (
            "server: { trusted_proxies: [nonsense] }".to_string(),
            "server.trusted_proxies",
        ),
    ] {
        assert_refused(&format!("{PRODUCTION}\n{yaml}\n"), expected);
    }
    assert_refused(
        "oidc: { issuer: 'https://auth.example.com' }\nemail: { transport: mailcatcher }\n",
        "email.transport",
    );
}

#[test]
fn a_realm_that_cannot_be_stored_fails_the_check() {
    assert_refused(
        &format!("{PRODUCTION}\nrealms:\n  'two words': {{ session_ttl: 1h }}\n"),
        "two words",
    );
    assert_refused(
        &realm("    applications:\n      web:\n        name: Web\n        redirect_uris: ['http://app.example.com/cb']\n"),
        "realms.acme.applications.web: invalid input: http redirect URIs",
    );
}
