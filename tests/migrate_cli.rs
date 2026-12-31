use std::path::Path;
use std::process::Command;

fn command(source: &str, file: &Path, data_dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
    command
        .args(["migrate", source, "--file"])
        .arg(file)
        .arg("--data-dir")
        .arg(data_dir)
        .env("HEARTH_MASTER_KEY", "11".repeat(32))
        .env("NO_COLOR", "1")
        .env_remove("HEARTH_KEK");
    command
}

fn migrate(source: &str, file: &Path, data_dir: &Path, dry_run: bool) -> Vec<String> {
    let mut command = command(source, file, data_dir);
    if dry_run {
        command.arg("--dry-run");
    }
    let output = command.output().expect("run hearth");
    let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "one item of the export failed: {text}"
    );
    assert!(text.contains("1 item(s) of the export failed"), "{text}");
    text.lines()
        .skip_while(|line| !line.contains("Migration summary"))
        .filter_map(|line| line.split_once("INFO ").map(|(_, text)| text.to_string()))
        .collect()
}

#[test]
fn a_dry_run_shows_the_report_of_the_import_and_writes_nothing() {
    for (source, export, notes) in [
        (
            "keycloak",
            r#"{"realm": "acme", "id": "b0000000-0000-4000-8000-000000000001",
                "users": [
                    {"email": "alice@acme.test", "credentials": [{"type": "webauthn"}]},
                    {"username": "no-address"}
                ],
                "clients": [{"clientId": "shop", "publicClient": true,
                    "redirectUris": ["https://shop.acme.test/cb"], "consentRequired": false}]}"#,
            [
                "requires MFA",
                "alice@acme.test: credential 'webauthn'",
                "failed to import user 'no-address'",
                "no consent page",
            ],
        ),
        (
            "auth0",
            r#"{"tenant": {"name": "acme", "id": "b0000000-0000-4000-8000-000000000001"},
                "users": [
                    {"user_id": "auth0|1", "email": "alice@acme.test",
                     "custom_password_hash": {"algorithm": "md5", "hash": {"value": "x"}}},
                    {"user_id": "auth0|2"}
                ],
                "clients": [{"client_id": "shop", "app_type": "spa", "is_first_party": true,
                    "callbacks": ["https://shop.acme.test/cb"]}]}"#,
            [
                "requires MFA",
                "alice@acme.test: credential skipped",
                "failed to import user #1",
                "as first party",
            ],
        ),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let file = temp.path().join("export.json");
        std::fs::write(&file, export).expect("write export");
        let data_dir = temp.path().join("data");

        let dry = migrate(source, &file, &data_dir, true);
        assert!(!data_dir.exists(), "{source}: a dry run writes nothing");
        let real = migrate(source, &file, &data_dir, false);

        for note in notes {
            assert!(
                real.iter().any(|line| line.contains(note)),
                "{source}: '{note}' is missing: {real:#?}"
            );
        }
        let (last, report) = dry.split_last().expect("a report");
        assert!(last.contains("dry run: nothing was written"), "{last}");
        let only_once = |line: &&String| line.contains(": 'shop' ") || line.contains("/ui/setup");
        assert!(real.iter().any(|line| line.contains("/ui/setup")));
        assert!(
            report
                .iter()
                .any(|line| line.contains("'shop' gets a new one")),
            "{source}: a dry run names no client ID: {report:#?}"
        );
        assert!(real.iter().any(|line| line.contains("'shop' is now")));
        assert_eq!(
            report
                .iter()
                .filter(|line| !only_once(line))
                .collect::<Vec<_>>(),
            real.iter()
                .filter(|line| !only_once(line))
                .collect::<Vec<_>>(),
            "{source}"
        );
    }
}

#[test]
fn an_import_into_a_new_data_directory_leaves_setup_open() {
    for (source, export) in [
        ("keycloak", r#"{"realm": "NAME"}"#),
        ("auth0", r#"{"tenant": {"name": "NAME"}}"#),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let data_dir = temp.path().join("data");
        let token = |name: &str| {
            let file = temp.path().join(format!("{name}.json"));
            std::fs::write(&file, export.replace("NAME", name)).expect("write export");
            let output = command(source, &file, &data_dir).output().expect("run");
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{source}: {text}");
            assert!(text.contains("/ui/setup"), "{source}: {text}");
            let token = std::fs::read_to_string(data_dir.join(".setup_token")).expect("token");
            assert!(!text.contains(&token), "{source}: the token is in the log");
            token
        };
        assert_eq!(token("first"), token("second"), "{source}");

        let mut admin = Command::new(env!("CARGO_BIN_EXE_hearth"));
        admin
            .args(["admin", "create", "--user", "root@acme.test", "--data-dir"])
            .arg(&data_dir)
            .env("HEARTH_MASTER_KEY", "11".repeat(32))
            .env_remove("HEARTH_KEK");
        let made = admin.output().expect("run");
        let text = String::from_utf8_lossy(&made.stderr) + String::from_utf8_lossy(&made.stdout);
        assert!(made.status.success(), "{source}: {text}");
        let file = temp.path().join("third.json");
        std::fs::write(&file, export.replace("NAME", "third")).expect("write export");
        let third = command(source, &file, &data_dir).output().expect("run");
        let text = String::from_utf8_lossy(&third.stdout);
        assert!(third.status.success(), "{source}: {text}");
        assert!(!text.contains("/ui/setup"), "{source}: {text}");
        assert!(!data_dir.join(".setup_token").exists(), "{source}");
    }
}

#[test]
fn an_import_writes_no_setup_token_when_setup_is_switched_off() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    let file = temp.path().join("export.json");
    std::fs::write(&file, r#"{"realm": "acme"}"#).expect("write export");
    let config = temp.path().join("hearth.yaml");
    std::fs::write(&config, "onboarding:\n  enabled: false\n").expect("write config");

    let output = command("keycloak", &file, &data_dir)
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run");

    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(!text.contains("/ui/setup"), "{text}");
    assert!(!data_dir.join(".setup_token").exists());
}

#[test]
fn an_import_uses_the_key_encryption_key_of_the_data_directory() {
    let key = "22".repeat(32);
    for (source, export) in [
        ("keycloak", r#"{"realm": "NAME"}"#),
        ("auth0", r#"{"tenant": {"name": "NAME"}}"#),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let data_dir = temp.path().join("data");
        let import = |name: &str| {
            let file = temp.path().join(format!("{name}.json"));
            std::fs::write(&file, export.replace("NAME", name)).expect("write export");
            command(source, &file, &data_dir)
        };
        let run = |command: &mut Command| {
            let output = command.output().expect("run hearth");
            let text = String::from_utf8_lossy(&output.stderr).into_owned()
                + &String::from_utf8_lossy(&output.stdout);
            (output.status.success(), text)
        };

        let (ok, text) = run(import("first").env("HEARTH_KEK", &key));
        assert!(ok, "{source}: {text}");
        let (ok, text) = run(&mut import("second"));
        assert!(!ok && text.contains("HEARTH_KEK"), "{source}: {text}");

        let config = temp.path().join("hearth.yaml");
        std::fs::write(
            &config,
            format!("security:\n  key_encryption_key: \"{key}\"\n"),
        )
        .expect("write config");
        let (ok, text) = run(import("third").arg("--config").arg(&config));
        assert!(ok, "{source}: {text}");
    }
}
