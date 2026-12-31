use std::path::Path;
use std::process::Command;

const MASTER_KEY: &str = "a11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0dea11ce0de";

fn hearth(args: &[&str], data_dir: &Path) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(args)
        .arg("--data-dir")
        .arg(data_dir)
        .env_remove("HEARTH_KEK")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .output()
        .expect("run hearth");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| {
            e.expect("entry")
                .file_name()
                .into_string()
                .expect("utf-8 name")
        })
        .collect();
    names.sort();
    names
}

#[test]
fn offline_commands_that_write_refuse_a_cluster_node_data_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let input = dir.path().join("input.json");
    std::fs::write(&input, r#"{"realm":"imported","users":[]}"#).expect("input");
    let input = input.to_str().expect("utf-8 path");
    let data_dir = dir.path().join("data");
    std::fs::create_dir(&data_dir).expect("data dir");
    std::fs::write(data_dir.join("raft.db"), b"").expect("mark as a cluster node");

    for (command, args) in [
        (
            "hearth backup restore",
            vec!["backup", "restore", "--allow-unsigned", "--input", input],
        ),
        (
            "hearth migrate keycloak",
            vec!["migrate", "keycloak", "--file", input],
        ),
        (
            "hearth migrate auth0",
            vec!["migrate", "auth0", "--file", input],
        ),
        (
            "hearth rbac orphans purge",
            vec!["rbac", "orphans", "purge"],
        ),
    ] {
        let (ok, all) = hearth(&args, &data_dir);
        assert!(!ok, "{command} wrote into a cluster node's store: {all}");
        assert!(
            all.contains("raft.db") && all.contains(command),
            "the refusal names the file and the command: {all}"
        );
        assert_eq!(names_in(&data_dir), ["raft.db"], "{command} touched it");
    }
}

#[test]
fn a_dry_run_and_a_store_without_a_raft_log_are_not_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let export = dir.path().join("export.json");
    std::fs::write(&export, r#"{"realm":"imported","users":[]}"#).expect("export");
    let import = [
        "migrate",
        "keycloak",
        "--file",
        export.to_str().expect("path"),
    ];
    let (ok, all) = hearth(&import, &data_dir);
    assert!(ok, "a store to work on: {all}");
    let (ok, all) = hearth(&["rbac", "orphans", "purge"], &data_dir);
    assert!(ok, "a single node's store: {all}");

    std::fs::write(data_dir.join("raft.db"), b"").expect("mark as a cluster node");
    let (ok, all) = hearth(&["rbac", "orphans", "purge", "--dry-run"], &data_dir);
    assert!(ok, "a dry run writes nothing: {all}");
}
