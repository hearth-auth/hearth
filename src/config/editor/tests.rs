use super::super::security_keys::{Sensitivity, SECURITY_KEYS};
use super::*;

#[test]
fn a_literal_secret_is_hidden_however_it_is_written() {
    for yaml in [
        "email:\n  smtp:\n    password: super-secret-value\n",
        "email:\n  smtp:\n    \"password\": 'super-secret-value' # note\n",
        "email: {smtp: {password: super-secret-value}}\n",
        "a:\n  apple_private_key_pem: |\n    -----BEGIN\n    super-secret-value\n  next: 1\n",
        "a:\n  password: >-\n    super-secret-value\nb: 1\n",
        "a:\n  password:\n    super-secret-value\nb: 1\n",
        "x: &x super-secret-value\na:\n  password: *x\n",
        "# password: super-secret-value\na: 1\n",
        "users:\n  - password: super-secret-value\n    email: a@example.com\n",
        "a:\n  password: ${NAME:-super-secret-value}\n",
        "a: [\n",
        "otlp:\n  headers:\n    x-team: super-secret-value\n  protocol: http\n",
        "otlp: {headers: {x-team: super-secret-value}}\n",
        "# headers:\n#   x-team: super-secret-value\na: 1\n",
        "# headers: {x-team: super-secret-value}\na: 1\n",
        "# key_hex: |\n#   super-secret-value\na: 1\n",
        "otlp:\n  endpoint: https://user:super-secret-value@otlp.example.com/v1\n",
        "otlp:\n  endpoint: \"https://super-secret-value@otlp.example.com\"\n",
        "a: [\"https://x.example\", \"https://u:super-secret-value@y.example\"]\n",
        "a: https://u:p%40super-secret-value@y.example\n",
        "a: >-\n  https://u:super-secret-value@y.example\n",
        "# endpoint: smtps://u:super-secret-value@mail.example.com\na: 1\n",
    ] {
        let shown = hide_secrets(yaml);
        assert!(!shown.contains("super-secret-value"), "{yaml} -> {shown}");
    }
}

#[test]
fn what_is_not_a_secret_stays_as_it_is() {
    let yaml = "# note\nsecurity:\n  password:\n    memory_cost: 19456\n\nemail:\n  smtp:\n    \
                password: ${SMTP_PASSWORD} # from the environment\n";
    assert_eq!(hide_secrets(yaml), yaml);

    let yaml =
        "a:\n  headers: # none yet\n  next: 1 # keep\nb: https://example.com/@team?to=a@b.c\nc: \
                https://${USER}:${PASS}@example.com\n";
    assert_eq!(hide_secrets(yaml), yaml);
}

#[test]
fn every_secret_of_the_security_block_is_hidden() {
    for key in SECURITY_KEYS {
        if key.sensitivity == Sensitivity::Secret {
            let name = key.path.rsplit('.').next().unwrap_or_default();
            assert!(SECRET_NAMES.contains(&name), "{}", key.path);
        }
    }
}

#[test]
fn a_hidden_secret_is_checked_with_the_value_on_disk_and_never_shown() {
    let on_disk = "security:\n  password:\n    pepper:\n      version: 1\n      key_hex: not-hex-but-secret\n";
    let shown = hide_secrets(on_disk);
    let found = check_edited(&shown, on_disk);
    let issue = found
        .iter()
        .find(|i| i.field.starts_with("security.password.pepper"))
        .expect("the value on disk is not valid");
    assert_eq!(issue.reason, FROM_ENVIRONMENT);
    assert!(found.iter().all(|i| !i.reason.contains("not-hex")));

    let moved = "server:\n  trusted_proxies: [\"<hidden-secret>\"]\n";
    let found = check_edited(moved, on_disk);
    assert!(
        found.iter().all(|i| !i.reason.contains("not-hex")),
        "{found:?}"
    );
}

#[test]
fn a_hidden_secret_does_not_hide_the_reason_of_another_error() {
    let on_disk = format!(
        "security:\n  dpop_nonce_secret: {}\nrealms:\n  acme:\n    auth: {{mfa_methods: [pigeon]}}\n",
        "ab".repeat(32)
    );
    let found = check_edited(&hide_secrets(&on_disk), &on_disk);
    assert!(
        found.iter().any(|i| i.reason.contains("'pigeon'")),
        "{found:?}"
    );

    let added = "security:\n  dpop_nonce_secret: <hidden-secret>\n";
    let found = check_edited(added, "server:\n  port: 8420\n");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].field, "security.dpop_nonce_secret");
    assert!(found[0].reason.contains(HIDDEN_SECRET), "{found:?}");
}

#[test]
fn every_key_of_the_full_example_that_sounds_secret_is_hidden_or_known_to_be_public() {
    const PUBLIC: &[&str] = &[
        "access_token_authorization",
        "access_token_ttl",
        "apple_key_id",
        "idp_certificate_pem",
        "key",
        "include_in_access_token",
        "passkey_prompt",
        "passkey_prompt_interval_days",
        "passkey_requires_mfa",
        "password",
        "password_memory_cost",
        "password_policy",
        "password_reset",
        "password_reset_token_ttl",
        "password_time_cost",
        "refresh_token_ttl",
        "set_password_token_ttl",
        "site_key",
        "tls_key_path",
        "token",
        "token_endpoint",
        "token_per_minute",
        "include_in_id_token",
        "id_token_signed_response_alg",
        "dpop_bound_access_tokens",
        "webauthn_resident_key",
    ];
    let mut names = Vec::new();
    collect_names(
        &serde_norway::from_str(include_str!("../../../hearth.maximal.yaml")).expect("example"),
        &mut names,
    );
    let unknown: Vec<&String> = names
        .iter()
        .filter(|name| {
            [
                "secret",
                "password",
                "token",
                "key",
                "pem",
                "header",
                "credential",
            ]
            .iter()
            .any(|word| name.contains(word))
        })
        .filter(|name| {
            !SECRET_NAMES.contains(&name.as_str())
                && !SECRET_MAPS.contains(&name.as_str())
                && !PUBLIC.contains(&name.as_str())
        })
        .collect();
    assert!(names.len() > 100, "{} names", names.len());
    assert_eq!(unknown, Vec::<&String>::new());
}

fn collect_names(node: &Value, names: &mut Vec<String>) {
    match node {
        Value::Mapping(map) => {
            for (key, value) in map {
                names.extend(key.as_str().map(str::to_string));
                collect_names(value, names);
            }
        }
        Value::Sequence(items) => items.iter().for_each(|i| collect_names(i, names)),
        _ => {}
    }
}

#[test]
fn a_url_with_a_hidden_user_is_checked_with_the_value_on_disk() {
    let on_disk =
        "observability:\n  otlp:\n    endpoint: https://u:not-shown@otlp.example.com\n    \
                   headers:\n      x-team: not-shown-either\n";
    let shown = hide_secrets(on_disk);
    assert!(!shown.contains("not-shown"), "{shown}");
    let mut restored = Vec::new();
    let complete = restore_secrets(&shown, on_disk, &mut restored);
    let parse = |yaml: &str| serde_norway::from_str::<Value>(yaml).expect("yaml");
    assert_eq!(parse(&complete), parse(on_disk));

    let moved = shown.replace("otlp.example.com", "other.example.com");
    let issue = hidden_secret_issue(&restore_secrets(&moved, on_disk, &mut restored));
    let message = issue.expect("the user part is not known").to_string();
    assert!(message.contains("observability.otlp.endpoint"), "{message}");
}

#[test]
fn a_placeholder_inside_a_list_is_never_taken_as_a_value() {
    let yaml = |secret: &str| {
        format!(
            "realms:\n  acme:\n    seed_users:\n      - email: a@example.com\n        \
             display_name: Ann\n        password: '{secret}'\n"
        )
    };
    let refused = Config::from_yaml_str_unchecked(&yaml(HIDDEN_SECRET));
    let Err(ConfigError::ValidationError { field, .. }) = refused else {
        panic!("the placeholder is not a password");
    };
    assert_eq!(field, "realms.acme.seed_users.0.password");
    Config::from_yaml_str_unchecked(&yaml("long enough 1")).expect("a real password");
}

#[test]
fn a_backup_token_in_the_wrong_place_is_not_shown() {
    let (token, sha256) = crate::backup::new_backup_token();
    let token = token.as_str();
    for block in [
        format!("tokens: {token}"),
        format!("tokens: {{{token}: {sha256}}}"),
        format!("{token}: x"),
        format!("verify_key: x # {token}"),
    ] {
        let on_disk = format!("security:\n  backup:\n    {block}\n");
        let shown = hide_secrets(&on_disk);
        assert!(shown.contains("backup"), "{shown}");
        assert!(!shown.contains(token), "{shown}");
        for issue in check_edited(&shown, &on_disk) {
            let said = format!("{issue:?}");
            assert!(!said.contains(token), "{said}");
        }
    }
}

#[test]
fn a_harmless_value_that_looks_like_a_backup_token_stays_and_a_hidden_key_is_refused() {
    let harmless = "storage:\n  data_dir: /srv/hearth_backup_store\nrealms:\n  acme:\n    \
                    applications:\n      hearth_backup_job:\n        name: Job\n";
    assert_eq!(hide_secrets(harmless), harmless);

    let token = crate::backup::new_backup_token().0;
    for key in ["realms", "security"] {
        let shown = hide_secrets(&format!("{key}:\n  {}: {{}}\n", token.as_str()));
        let issue = hidden_secret_issue(&shown).expect("a key that was hidden is not a name");
        assert!(issue.to_string().contains(key), "{issue}");
    }
}
