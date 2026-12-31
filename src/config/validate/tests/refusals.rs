use super::*;

const BASE: [(&str, &str); 5] = [
    ("oidc", "{ issuer: 'https://auth.example.com' }"),
    ("storage", "{ data_dir: /tmp/hearth-refusals }"),
    (
        "security",
        "{ key_encryption_key: '1111111111111111111111111111111111111111111111111111111111111111' }",
    ),
    (
        "server",
        "{ trust_forwarded_proto: true, trusted_proxies: [10.0.0.1] }",
    ),
    (
        "email",
        "{ transport: smtp, from: a@example.com, smtp: { host: mail.example.com, port: 587 } }",
    ),
];

fn refused_fields(key: &str, value: &str) -> Vec<String> {
    let others = BASE.into_iter().filter(|(name, _)| *name != key);
    let blocks = others.chain([(key, value)]);
    let yaml: Vec<_> = blocks
        .map(|(name, block)| format!("{name}: {block}"))
        .collect();
    let config = Config::from_yaml_str_unchecked(&yaml.join("\n")).expect("YAML");
    let mut fields: Vec<_> = config.validate_all().into_iter().map(|i| i.field).collect();
    fields.sort();
    fields.dedup();
    fields
}

fn assert_fields(key: &str, cases: &[(&str, &[&str])]) {
    for (value, expected) in cases {
        assert_eq!(refused_fields(key, value), *expected, "{key}: {value}");
    }
}

#[test]
fn an_issuer_must_be_an_address_that_clients_can_reach() {
    assert_fields(
        "oidc",
        &[
            ("{ issuer: 'https://auth.example.com' }", &[]),
            ("{}", &["oidc.issuer"]),
            ("{ issuer: '' }", &["oidc.issuer"]),
            ("{ issuer: 'ftp://auth.example.com' }", &["oidc.issuer"]),
            ("{ issuer: 'https://auth.local' }", &["oidc.issuer"]),
        ],
    );
}

#[test]
fn an_empty_secret_is_refused_when_the_whole_file_is_checked() {
    assert_fields(
        "metrics",
        &[
            ("{ bearer_token: long-enough }", &[]),
            ("{ bearer_token: '' }", &["metrics.bearer_token"]),
        ],
    );
    let (_, security) = BASE[2];
    let captcha = "captcha: { provider: turnstile, turnstile: { site_key: a, secret_key: '' } }";
    let security = security.replace(" }", &format!(", {captcha} }}"));
    let found = refused_fields("security", &security);
    assert_eq!(found, ["security.captcha.turnstile.secret_key"]);
}

#[test]
fn a_captcha_block_that_could_not_work_is_refused() {
    let (_, security) = BASE[2];
    for (turnstile, expected) in [
        (", turnstile: { site_key: a, secret_key: b }", vec![]),
        ("", vec!["security.captcha.turnstile"]),
        (
            ", turnstile: { site_key: ' ', secret_key: b }",
            vec!["security.captcha.turnstile.site_key"],
        ),
        (
            ", turnstile: { site_key: a }",
            vec!["security.captcha.turnstile.secret_key"],
        ),
    ] {
        let captcha = format!(", captcha: {{ provider: turnstile{turnstile} }} }}");
        let found = refused_fields("security", &security.replace(" }", &captcha));
        assert_eq!(found, expected, "{turnstile}");
    }
}

#[test]
fn the_default_realm_of_a_file_without_realms_must_meet_its_second_factor() {
    let methods = "realms.default.auth.mfa_methods";
    assert_fields(
        "auth",
        &[
            ("{ mfa_methods: [totp] }", &[]),
            ("{ mfa_methods: [email_otp] }", &[methods]),
            ("{ mfa_required: false, mfa_methods: [email_otp] }", &[]),
        ],
    );
}

#[test]
fn half_of_a_tls_setup_is_refused() {
    let proxy = "trust_forwarded_proto: true, trusted_proxies: [10.0.0.1]";
    for (tls, expected) in [
        ("tls_cert_path: a", vec!["server.tls_key_path"]),
        ("tls_key_path: a", vec!["server.tls_cert_path"]),
        (
            "tls_cert_path: a, tls_key_path: a, tls_require_client_cert: true",
            vec!["server.tls_client_ca_path"],
        ),
        (
            "tls_cert_path: a, tls_key_path: a, tls_client_ca_path: a, tls_require_client_cert: true",
            vec![],
        ),
    ] {
        let server = format!("{{ {proxy}, {tls} }}");
        assert_eq!(refused_fields("server", &server), expected, "{tls}");
    }
}

#[test]
fn a_mail_service_without_its_sender_or_key_is_refused() {
    let smtp = |more: &str| {
        format!("{{ transport: smtp, from: a@example.com, smtp: {{ host: m, port: 25{more} }} }}")
    };
    for (login, expected) in [
        ("", vec![]),
        (", username: a, password: b", vec![]),
        (", username: a", vec!["email.smtp.password"]),
        (", password: b", vec!["email.smtp.username"]),
        (", username: '', password: b", vec!["email.smtp.username"]),
    ] {
        assert_eq!(refused_fields("email", &smtp(login)), expected, "{login}");
    }
    assert_fields(
        "email",
        &[
            (
                "{ transport: smtp, from: nobody, smtp: { host: m, port: 25 } }",
                &["email.from"],
            ),
            ("{ transport: smtp, from: a@example.com }", &["email.smtp"]),
            (
                "{ transport: sendgrid, sendgrid: { api_key: a } }",
                &["email.from"],
            ),
        ],
    );
    for service in ["sendgrid", "postmark", "mailgun", "mailtrap"] {
        let block = format!("{{ transport: {service}, from: a@example.com }}");
        assert_eq!(
            refused_fields("email", &block),
            [format!("email.{service}")]
        );
    }
}

#[test]
fn an_agent_capability_needs_agent_identities() {
    let approval = "agent_auth.capabilities.approval";
    let advanced = "agent_auth.capabilities.advanced";
    assert_fields(
        "agent_auth",
        &[
            ("{ capabilities: { identity: true, approval: true } }", &[]),
            (
                "{ capabilities: { approval: true, advanced: true } }",
                &[advanced, approval],
            ),
            ("{ capabilities: { approval: true } }", &[approval]),
            (
                "{ requests_per_minute: 0 }",
                &["agent_auth.requests_per_minute"],
            ),
            ("{ requests_per_minute: 1 }", &[]),
        ],
    );
}

#[test]
fn a_realm_whose_users_could_not_meet_its_second_factor_is_refused() {
    let web = "applications: { web: { name: Web, redirect_uris: ['https://a.example.com/cb'], ";
    let methods = "realms.acme.auth.mfa_methods";
    for (realm, expected) in [
        ("auth: { mfa_methods: [totp] }".to_string(), None),
        ("auth: { mfa_methods: [email_otp] }".into(), Some(methods)),
        (
            "auth: { mfa_required: false, mfa_methods: [email_otp] }".into(),
            None,
        ),
        (
            "auth: { mfa_required: false, mfa_methods: [email_otp], mfa_required_roles: [] }"
                .into(),
            None,
        ),
        (
            "auth: { mfa_required: false, mfa_methods: [email_otp], \
             mfa_required_roles: [realm.admin] }"
                .into(),
            Some(methods),
        ),
        (
            "auth: { mfa_methods: [totp], webauthn_required: true }".into(),
            Some(methods),
        ),
        (
            "auth: { mfa_methods: [webauthn], webauthn_required: true }".into(),
            None,
        ),
        (
            format!(
                "auth: {{ mfa_required: false, mfa_methods: [email_otp] }}, {web} \
                 mfa_required: true }} }}"
            ),
            Some("realms.acme.applications.web.mfa_required"),
        ),
        (
            format!(
                "auth: {{ mfa_required: false, mfa_methods: [email_otp] }}, {} \
                 mfa_required: true }} }}",
                web.replace("applications", "oauth_clients")
            ),
            Some("realms.acme.oauth_clients.web.mfa_required"),
        ),
        (
            format!(
                "auth: {{ mfa_required: false, mfa_methods: [email_otp] }}, {web} \
                 mfa_required: false }} }}"
            ),
            None,
        ),
    ] {
        let found = refused_fields("realms", &format!("{{ acme: {{ {realm} }} }}"));
        assert_eq!(found, Vec::from_iter(expected), "{realm}");
    }
}

#[test]
fn a_realm_policy_that_would_not_work_is_refused() {
    for (realm, expected) in [
        ("auth: { webauthn_resident_key: required }", None),
        ("auth: { passkey_prompt_interval_days: 1 }", None),
        (
            "auth: { passkey_prompt_interval_days: 0 }",
            Some("auth.passkey_prompt_interval_days"),
        ),
        (
            "auth: { webauthn_resident_key: always }",
            Some("auth.webauthn_resident_key"),
        ),
        (
            "auth: { webauthn_user_verification: always }",
            Some("auth.webauthn_user_verification"),
        ),
        ("auth: { password_policy: { min_length: 12 } }", None),
        (
            "auth: { password_policy: { min_length: 0 } }",
            Some("auth.password_policy.min_length"),
        ),
        (
            "auth: { registration: { mode: domain_restricted } }",
            Some("auth.registration.allowed_domains"),
        ),
        (
            "auth: { registration: { mode: domain_restricted, allowed_domains: [] } }",
            Some("auth.registration.allowed_domains"),
        ),
        (
            "auth: { registration: { mode: domain_restricted, allowed_domains: [a.example] } }",
            None,
        ),
        (
            "auth: { token: { access_token_ttl: 1h, refresh_token_ttl: 30d } }",
            None,
        ),
        (
            "auth: { token: { access_token_ttl: 3601s } }",
            Some("auth.token.access_token_ttl"),
        ),
        (
            "auth: { token: { refresh_token_ttl: 31d } }",
            Some("auth.token.refresh_token_ttl"),
        ),
        (
            "protected_resources: [{ resource_uri: 'https://api.example.com', display_name: A, \
             scopes: [], introspection_client: ghost }]",
            Some("protected_resources[0].introspection_client"),
        ),
        (
            "protected_resources: [{ resource_uri: 'https://api.example.com', display_name: A, \
             scopes: [], introspection_client: api }], \
             applications: { api: { name: Api, grant_types: [client_credentials] } }",
            None,
        ),
    ] {
        let found = refused_fields("realms", &format!("{{ acme: {{ {realm} }} }}"));
        let expected = expected.map(|field| format!("realms.acme.{field}"));
        assert_eq!(found, Vec::from_iter(expected), "{realm}");
    }
}

#[test]
fn an_application_that_is_open_to_misuse_is_refused() {
    const CB: &str = "redirect_uris: ['https://app.example.com/cb']";
    for (settings, expected) in [
        (CB.to_string(), None),
        (
            format!("{CB}, trust_level: third_party, require_consent: false"),
            Some("require_consent"),
        ),
        (
            format!("{CB}, trust_level: first_party, require_consent: true"),
            Some("require_consent"),
        ),
        (
            format!("{CB}, trust_level: third_party, require_consent: true"),
            None,
        ),
        (format!("{CB}, cors_origins: ['*']"), Some("cors_origins")),
        (
            format!("{CB}, post_logout_redirect_uris: ['javascript:a']"),
            Some("post_logout_redirect_uris"),
        ),
        (
            format!("{CB}, backchannel_logout_uri: 'ftp://a'"),
            Some("backchannel_logout_uri"),
        ),
        (format!("{CB}, jwks: {{ keys: nonsense }}"), Some("jwks")),
        (
            format!("{CB}, confidential: true, client_secret: ' '"),
            Some("client_secret"),
        ),
        (
            "grant_types: [authorization_code]".into(),
            Some("redirect_uris"),
        ),
        (
            "grant_types: [authorization_code], redirect_uris: []".into(),
            Some("redirect_uris"),
        ),
        ("grant_types: [client_credentials]".into(), None),
        (
            "grant_types: [client_credentials], redirect_uris: []".into(),
            None,
        ),
    ] {
        let app = format!("{{ acme: {{ applications: {{ web: {{ name: Web, {settings} }} }} }} }}");
        let expected = expected.map(|field| format!("realms.acme.applications.web.{field}"));
        assert_eq!(
            refused_fields("realms", &app),
            Vec::from_iter(expected),
            "{settings}"
        );
    }
}

#[test]
fn an_enum_attribute_without_values_is_refused() {
    for kind in ["users", "organizations"] {
        for (def, refused) in [
            ("type: enum", true),
            ("type: enum, enum_values: []", true),
            ("type: enum, enum_values: [a]", false),
            ("type: string", false),
        ] {
            let realms = format!(
                "{{ acme: {{ attribute_definitions: {{ {kind}: [{{ key: team, {def} }}] }} }} }}"
            );
            let field = format!("realms.acme.attribute_definitions.{kind}.team.enum_values");
            assert_eq!(
                refused_fields("realms", &realms),
                Vec::from_iter(refused.then_some(field)),
                "{def}"
            );
        }
    }
}
