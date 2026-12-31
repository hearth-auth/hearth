use hearth::config::reconcile::reconcile_realms;
use hearth::config::Config;

use hearth_test_support::common;

const HEAD: &str = r#"
oidc: { issuer: "https://auth.example.com" }
email: { transport: log, allow_log_transport_in_production: true }
security: { password: { kdf: { max_in_flight: 2 } } }
"#;

const OIDC: &str = "type: oidc, client_secret: s, issuer: 'https://idp.example.com', \
                    token_endpoint: 'https://idp.example.com/t', \
                    jwks_uri: 'https://idp.example.com/k'";

fn roles(count: usize, first_parent: &str) -> String {
    let mut parent = first_parent.to_string();
    let mut list = Vec::new();
    for i in 0..count {
        list.push(format!("{{ name: r{i}, parents: [{parent}] }}"));
        parent = format!("r{i}");
    }
    format!("roles: [{}]", list.join(", "))
}

fn faults() -> Vec<(String, &'static str)> {
    [rbac_faults(), other_faults()].concat()
}

fn rbac_faults() -> Vec<(String, &'static str)> {
    vec![
        ("roles: [{ name: '' }]".to_string(), "role name"),
        ("roles: [{ name: 'a b' }]".into(), "role name"),
        ("roles: [{ name: Käse }]".into(), "role name"),
        (
            format!("roles: [{{ name: {} }}]", "a".repeat(129)),
            "role name",
        ),
        ("roles: [{ name: realm.admin }]".into(), "roles.realm.admin"),
        ("roles: [{ name: org.owner }]".into(), "roles.org.owner"),
        (
            "roles: [{ name: realm.member }]".into(),
            "roles.realm.member",
        ),
        ("roles: [{ name: a }, { name: a }]".into(), "declared twice"),
        (
            "roles: [{ name: a, parents: [b] }]".into(),
            "roles.a.parents",
        ),
        ("roles: [{ name: a, scope_kind: all }]".into(), "scope_kind"),
        (
            "roles: [{ name: a, permissions: [hearth.admin] }]".into(),
            "hearth.",
        ),
        (
            "roles: [{ name: a, parents: [b] }, { name: b, parents: [a] }]".into(),
            "cycle",
        ),
        (roles(12, ""), "depth limit"),
        (roles(9, "org.owner"), "depth limit"),
        (
            "permissions: [{ name: 'A b', display_name: a }]".into(),
            "permission name",
        ),
        (
            "scopes: [{ name: openid, display_name: a, permissions: [] }]".into(),
            "scope bundle",
        ),
        ("groups: [{ name: '' }]".into(), "groups[0].name"),
        ("groups: [{ name: Ops, slug: '' }]".into(), "groups[0].slug"),
        (
            "groups: [{ name: Ops }, { name: ops }]".into(),
            "groups[1].slug",
        ),
    ]
}

fn other_faults() -> Vec<(String, &'static str)> {
    let provider =
        |fields: &str| format!("federation: {{ providers: {{ corp: {{ {fields} }} }} }}");
    let endpoint = |url: &str| {
        provider(&format!(
            "client_id: a, {OIDC}, authorization_endpoint: '{url}'"
        ))
    };
    let user = |fields: &str| {
        format!("seed_users: [{{ display_name: Ann, password: 'long enough 1', {fields} }}]")
    };
    let app = |fields: &str| format!("applications: {{ web: {{ name: Web, {fields} }} }}");
    vec![
        (
            "protected_resources: [{ resource_uri: x, display_name: a, scopes: [] }]".into(),
            "resource_uri",
        ),
        (user("email: nobody"), "seed_users[0].email"),
        (
            user("email: a@example.com, roles: [ghost]"),
            "seed_users[0].roles",
        ),
        (
            user("email: a@example.com, roles: [org.owner]"),
            "seed_users[0].roles",
        ),
        (
            format!(
                "roles: [{{ name: clerk, scope_kind: organization }}]\n    {}",
                user("email: a@example.com, roles: [clerk]")
            ),
            "seed_users[0].roles",
        ),
        (
            "seed_users: [{ email: a@example.com, display_name: '', password: 'long enough 1' }]"
                .into(),
            "seed_users[0].display_name",
        ),
        (
            "seed_users: [{ email: a@example.com, display_name: Ann, password: short }]".into(),
            "seed_users[0].password",
        ),
        (
            format!(
                "auth: {{ password_policy: {{ require_uppercase: true }} }}\n    {}",
                user("email: a@example.com")
            ),
            "seed_users[0].password",
        ),
        (
            attributes(&user("email: a@example.com")),
            "seed_users[0].attributes",
        ),
        (
            attributes(&user(
                "email: a@example.com, attributes: { staff: '7', level: high }",
            )),
            "seed_users[0].attributes",
        ),
        (
            app("redirect_uris: ['app.example.com/cb']"),
            "applications.web",
        ),
        (
            app("redirect_uris: ['https://app.example.com/*']"),
            "applications.web",
        ),
        (
            app("redirect_uris: ['https://app.example.com/cb'], backchannel_logout_uri: 'ftp://a'"),
            "applications.web",
        ),
        (
            provider("type: google, client_id: '', client_secret: s"),
            "client_id",
        ),
        (
            provider(&format!(
                "client_id: ' ', {OIDC}, authorization_endpoint: 'https://idp.example.com/a'"
            )),
            "client_id",
        ),
        (endpoint("not a url"), "authorization_endpoint"),
        (
            endpoint("ftp://idp.example.com/a"),
            "authorization_endpoint",
        ),
        (
            endpoint("https://login.microsoftonline.com/common/oauth2/v2.0/authorize"),
            "tenant",
        ),
        (
            provider("type: saml, entity_id: e, sso_url: nowhere, idp_certificate_pem: x"),
            "federation.providers.corp",
        ),
    ]
}

fn attributes(seed_users: &str) -> String {
    format!(
        "attribute_definitions: {{ users: [{{ key: staff, required: true }}, \
         {{ key: level, type: number }}] }}\n    {seed_users}"
    )
}

fn accepted() -> Vec<String> {
    vec![
        attributes(
            "seed_users: [{ email: a@example.com, display_name: Ann, password: 'long enough 1', \
             attributes: { staff: '7', level: '3' } }]",
        ),
        "roles: [{ name: a, parents: [b, realm.member] }, { name: b }]".to_string(),
        roles(11, ""),
        roles(7, "org.owner"),
        "permissions: [{ name: a.b, display_name: a }, { name: a.b, display_name: a }]".into(),
        format!("groups: [{{ name: '{}ü' }}, {{ name: Käse }}]", "a".repeat(62)),
        "groups: [{ name: Ops, slug: ops }, { name: Ops, slug: ops2 }]".into(),
        "seed_users: [{ email: a@example.com, display_name: Ann, password: 'long enough 1', roles: [realm.admin] }]".into(),
        format!(
            "federation: {{ providers: {{ corp: {{ client_id: a, {OIDC}, \
             authorization_endpoint: 'http://127.0.0.1:9/a' }} }} }}"
        ),
    ]
}

fn parse(body: &str) -> Result<Config, String> {
    let yaml = format!("{HEAD}\nrealms:\n  acme:\n    {body}\n");
    Config::from_yaml_str_unchecked(&yaml).map_err(|e| e.to_string())
}

fn issues(body: &str) -> String {
    match parse(body) {
        Ok(config) => config
            .validate_all()
            .iter()
            .filter(|i| i.field.starts_with("realms."))
            .map(|i| format!("{}: {}", i.field, i.reason))
            .collect::<Vec<_>>()
            .join("\n"),
        Err(e) => e,
    }
}

#[test]
fn the_check_names_each_entry_that_cannot_be_applied() {
    let mut passed = Vec::new();
    for (body, expected) in faults() {
        let found = issues(&body);
        if !found.contains(expected) || !found.contains("acme") {
            passed.push(format!("{body}\n  expected {expected:?}, found: {found}"));
        }
    }
    assert!(passed.is_empty(), "{}", passed.join("\n"));
}

#[tokio::test]
async fn a_file_that_passes_the_check_can_be_applied_to_an_empty_store() {
    let bodies = faults().into_iter().map(|(body, _)| body);
    let mut failed = Vec::new();
    for body in bodies.chain(accepted()) {
        if !issues(&body).is_empty() {
            continue;
        }
        let harness = common::TestHarness::in_process().await.expect("harness");
        let config = parse(&body).expect("it passed the check");
        if let Err(e) = reconcile_realms(harness.identity(), harness.authz(), &config) {
            failed.push(format!("{body}\n  {e}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn unusual_entries_that_work_pass_the_check() {
    for body in accepted() {
        assert_eq!(issues(&body), "", "{body}");
    }
}
