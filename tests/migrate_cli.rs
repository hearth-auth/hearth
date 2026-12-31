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
                "failed to import user number ",
                "consentRequired: false",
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

#[test]
fn an_import_leaves_out_a_password_hash_above_the_import_limit() {
    let digest = "A".repeat(43);
    let argon2 = format!("$argon2id$v=19$m=131072,t=4,p=1$c2FsdHNhbHQ${digest}");
    let keycloak = serde_json::json!({
        "realm": "acme",
        "users": [{"email": "alice@acme.test", "credentials": [{
            "type": "password",
            "credentialData": r#"{"hashIterations": 1200001, "algorithm": "pbkdf2-sha256"}"#,
            "secretData": serde_json::json!({"value": digest, "salt": "c2FsdHNhbHQ"}).to_string(),
        }]}],
    });
    let auth0 = serde_json::json!({
        "tenant": {"name": "acme"},
        "users": [{"user_id": "auth0|1", "email": "alice@acme.test", "email_verified": true,
            "custom_password_hash": {"algorithm": "argon2", "hash": {"value": argon2}}}],
    });
    let temp = tempfile::tempdir().expect("tempdir");
    let global = "auth:\n  password_memory_cost: 131072\n  password_time_cost: 4\n";
    let of_realm =
        "realms:\n  acme:\n    password_memory_cost: 131072\n    password_time_cost: 4\n";
    let of_other =
        "realms:\n  other:\n    password_memory_cost: 131072\n    password_time_cost: 4\n";

    for (case, (source, export, config, left_out)) in [
        ("keycloak", &keycloak, None, true),
        ("auth0", &auth0, None, true),
        ("auth0", &auth0, Some(of_other), true),
        ("auth0", &auth0, Some(global), false),
        ("auth0", &auth0, Some(of_realm), false),
    ]
    .into_iter()
    .enumerate()
    {
        for dry_run in [true, false] {
            let data_dir = temp.path().join(format!("data-{case}"));
            let text = import_one_user(source, export, &data_dir, config, dry_run);
            let line = text
                .lines()
                .find(|line| line.contains("credential skipped"));
            assert_eq!(line.is_some(), left_out, "case {case}: {text}");
            for part in [
                "alice@acme.test",
                "above the import limit",
                "password email",
            ] {
                let named = line.is_none_or(|line| line.contains(part));
                assert!(named, "case {case}: no '{part}' in: {text}");
            }
            assert_eq!(data_dir.exists(), !dry_run, "case {case}");
        }
    }
}

fn import_one_user(
    source: &str,
    export: &serde_json::Value,
    data_dir: &Path,
    config: Option<&str>,
    dry_run: bool,
) -> String {
    let temp = tempfile::tempdir().expect("tempdir");
    let file = temp.path().join("export.json");
    std::fs::write(&file, export.to_string()).expect("write export");
    let mut run = command(source, &file, data_dir);
    if dry_run {
        run.arg("--dry-run");
    }
    if let Some(yaml) = config {
        let path = temp.path().join("hearth.yaml");
        std::fs::write(&path, yaml).expect("write config");
        run.arg("--config").arg(path);
    }
    let output = run.output().expect("run hearth");
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{source}: {text}");
    text
}

#[test]
fn an_import_refuses_a_config_with_an_invalid_password_cost() {
    let temp = tempfile::tempdir().expect("tempdir");
    let file = temp.path().join("export.json");
    std::fs::write(&file, r#"{"tenant": {"name": "acme"}}"#).expect("write export");
    let config = temp.path().join("hearth.yaml");
    for (yaml, reason) in [
        ("auth:\n  password_time_cost: 0\n", "time_cost 0"),
        (
            "auth:\n  password_memory_cost: 2097152\n",
            "auth.password_memory_cost",
        ),
        (
            "realms:\n  acme:\n    password_memory_cost: 1024\n",
            "realms.acme.password_memory_cost",
        ),
        (
            "dev_mode: true\nrealms:\n  acme:\n    password_memory_cost: 1\n",
            "password_memory_cost",
        ),
    ] {
        std::fs::write(&config, yaml).expect("write config");
        let data_dir = temp.path().join("data");
        let output = command("auth0", &file, &data_dir)
            .arg("--config")
            .arg(&config)
            .output()
            .expect("run hearth");
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{yaml}: {text}");
        assert!(text.contains(reason), "{yaml}: {text}");
        assert!(!text.contains("panicked"), "{yaml}: {text}");
        assert!(!data_dir.exists(), "{yaml}: nothing may be written");
    }
}
