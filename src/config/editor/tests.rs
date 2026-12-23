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
