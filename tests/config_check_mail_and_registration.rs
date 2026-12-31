use std::path::Path;
use std::process::{Command, Output};

fn config(extra: &str) -> String {
    format!(
        "oidc: {{ issuer: \"https://auth.example.com\" }}\n\
         server: {{ trust_forwarded_proto: true, trusted_proxies: [\"10.0.0.1\"] }}\n\
         security: {{ key_encryption_key: \"{}\" }}\n{extra}",
        "ab".repeat(32)
    )
}

fn validate(dir: &Path, yaml: &str) -> (bool, String) {
    let file = dir.join("hearth.yaml");
    std::fs::write(&file, yaml).expect("write the file");
    let output: Output = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["config", "validate"])
        .arg(&file)
        .current_dir(dir)
        .output()
        .expect("run hearth");
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn with_templates(dir: &Path) -> String {
    config(&format!(
        "email: {{ transport: log, allow_log_transport_in_production: true, \
         templates_dir: \"{}\" }}\n",
        dir.display()
    ))
}

#[test]
fn the_file_check_names_the_mail_template_that_cannot_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mails = dir.path().join("mails");
    let yaml = with_templates(&mails);

    let (valid, said) = validate(dir.path(), &yaml);
    assert!(!valid, "{said}");
    assert!(said.contains("email.templates_dir"), "{said}");
    assert!(said.contains("not a directory"), "{said}");

    std::fs::create_dir(&mails).expect("create the directory");
    let write = |name: &str, text: &str| std::fs::write(mails.join(name), text).expect("write");
    write(
        "verification.html",
        "<a href=\"{{ verification_url }}\">Go</a>",
    );
    write("verification.txt", "Open {{ verify_url }}");
    let (valid, said) = validate(dir.path(), &yaml);
    assert!(!valid, "{said}");
    assert!(said.contains("verification.txt"), "{said}");
    assert!(said.contains("verify_url"), "{said}");

    write("verification.txt", "Open {{ verification_url }}");
    let (valid, said) = validate(dir.path(), &yaml);
    assert!(valid, "{said}");
}

#[test]
fn a_server_with_a_mail_template_that_cannot_work_does_not_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mails = dir.path().join("mails");
    std::fs::create_dir(&mails).expect("create the directory");
    std::fs::write(mails.join("magic_link.html"), "{% if %}").expect("write");
    let file = dir.path().join("hearth.yaml");
    let data = dir.path().join("data");
    let yaml = format!(
        "{}storage: {{ data_dir: \"{}\" }}\n",
        with_templates(&mails),
        data.display()
    );
    std::fs::write(&file, yaml).expect("write the file");
    let output = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["serve", "--config"])
        .arg(&file)
        .env("HEARTH_MASTER_KEY", "cd".repeat(32))
        .current_dir(dir.path())
        .output()
        .expect("run hearth");
    let said = [output.stdout, output.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    assert!(!output.status.success(), "{said}");
    assert!(said.contains("magic_link.html"), "{said}");
}

#[test]
fn the_file_check_warns_of_a_registration_that_cannot_succeed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let realm = |registration: &str, required: bool| {
        config(&format!(
            "email: {{ transport: log, allow_log_transport_in_production: true }}\n\
             realms:\n  shop:\n    auth: {{ registration: {{ mode: {registration} }} }}\n    \
             attribute_definitions: {{ users: [{{ key: staff, required: {required} }}] }}\n"
        ))
    };
    for (registration, required, warned) in [
        ("open", true, true),
        ("open", false, false),
        ("disabled", true, false),
    ] {
        let (valid, said) = validate(dir.path(), &realm(registration, required));
        assert!(valid, "{said}");
        assert_eq!(said.contains("! registration:"), warned, "{said}");
        assert_eq!(said.contains("realms.shop"), warned, "{said}");
    }
}

#[test]
fn the_file_check_warns_of_a_passkey_realm_that_admits_no_passkey() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (ways, factors, warned) in [
        ("[passkey]", "[totp]", true),
        ("[passkey]", "[totp, webauthn]", false),
        ("[passkey, magic_link]", "[totp]", false),
    ] {
        let file = config(&format!(
            "email: {{ transport: log, allow_log_transport_in_production: true }}\n\
             realms:\n  shop:\n    auth:\n      allowed_auth_methods: {ways}\n      \
             mfa_methods: {factors}\n"
        ));
        let (valid, said) = validate(dir.path(), &file);
        assert!(valid, "{said}");
        assert_eq!(
            said.contains("nobody can set up a passkey"),
            warned,
            "{said}"
        );
    }
}
