use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::backup::{ArchiveReader, BackupArchive, BackupManifest};
use hearth::core::{Clock, PageRequest, SystemClock};
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityEngine,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const MASTER_KEY: &str = "5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e";
const KEY_OF_THE_4_18_7_ARCHIVE: &str = "Mf00UVMpd0ZpjI4NZcRKbwduXyUoCc6d_IoZw7l4A_k";
const OPEN: Option<&str> = Some("the backup passphrase of the command test");

fn open(dir: &Path) -> Arc<dyn IdentityEngine> {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    Arc::new(EmbeddedIdentityEngine::new(storage, clock, config, audit).expect("identity"))
}

fn store_with(dir: &Path, realms: &[&str]) -> PathBuf {
    let data = dir.join("source");
    let identity = open(&data);
    for name in realms {
        let realm = identity
            .create_realm(&CreateRealmRequest {
                name: (*name).to_string(),
                config: None,
            })
            .expect("realm");
        identity
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: format!("user@{name}.example"),
                    display_name: "User".to_string(),
                    ..Default::default()
                },
            )
            .expect("user");
    }
    data
}

fn realm_names(data: &Path) -> Vec<String> {
    let mut names: Vec<String> = open(data)
        .list_realms(&PageRequest::new(0, 100))
        .expect("realms")
        .items
        .iter()
        .map(|realm| realm.name().to_string())
        .collect();
    names.sort();
    names
}

fn hearth(passphrase: Option<&str>, args: &[&str], paths: &[(&str, &Path)]) -> (i32, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
    command
        .args(args)
        .env_remove("HEARTH_KEK")
        .env_remove("HEARTH_BACKUP_PASSPHRASE")
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .stdin(std::process::Stdio::null());
    for (flag, path) in paths {
        command.arg(flag).arg(path);
    }
    if let Some(passphrase) = passphrase {
        command.env("HEARTH_BACKUP_PASSPHRASE", passphrase);
    }
    let out = command.output().expect("run hearth");
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn create(passphrase: Option<&str>, data: &Path, output: &Path) -> (i32, String) {
    hearth(
        passphrase,
        &["backup", "create"],
        &[("--data-dir", data), ("--output", output)],
    )
}

fn restore(data: &Path, input: &Path) -> (i32, String) {
    hearth(
        OPEN,
        &["backup", "restore", "--allow-unsigned"],
        &[("--data-dir", data), ("--input", input)],
    )
}

fn members(reader: &ArchiveReader) -> Vec<(String, Vec<u8>)> {
    let mut members = Vec::new();
    for realm in reader.realms() {
        members.extend(reader.read_all_realm_files(&realm.slug).expect("members"));
    }
    members.sort();
    members
}

type Change = fn(&mut BackupManifest, &mut Vec<(String, Vec<u8>)>);

fn rewrite(
    input: &Path,
    output: &Path,
    change: impl FnOnce(&mut BackupManifest, &mut Vec<(String, Vec<u8>)>),
) {
    let reader = BackupArchive::open(input).expect("open");
    let mut members = members(&reader);
    let mut manifest = reader.manifest.clone();
    change(&mut manifest, &mut members);
    let encoder =
        zstd::Encoder::new(std::fs::File::create(output).expect("create"), 0).expect("encoder");
    let mut builder = tar::Builder::new(encoder);
    manifest
        .checksums
        .retain(|path, _| members.iter().any(|(member, _)| member == path));
    members.push((
        "manifest.json".to_string(),
        serde_json::to_vec(&manifest).expect("manifest"),
    ));
    for (path, bytes) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, bytes.as_slice())
            .expect("append");
    }
    builder.into_inner().expect("tar").finish().expect("finish");
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            let name = entry.expect("entry").file_name();
            name.to_string_lossy().into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn realms_whose_names_look_alike_are_all_restored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let names = ["ACME", "Acme-EU", "System", "acme", "acme-eu", "acme_eu"];
    let source = store_with(dir.path(), &names);
    let archive = dir.path().join("a.bak");

    let (code, text) = create(OPEN, &source, &archive);
    assert_eq!(code, 0, "{text}");
    let target = dir.path().join("target");
    let (code, text) = restore(&target, &archive);

    assert_eq!(code, 0, "{text}");
    assert_eq!(realm_names(&target), names);
}

#[test]
fn a_backup_that_fails_leaves_the_archive_that_was_there() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = store_with(dir.path(), &["acme"]);
    let out = dir.path().join("out");
    std::fs::create_dir(&out).expect("mkdir");
    let latest = out.join("latest.bak");
    std::fs::write(&latest, "the last good archive").expect("write");
    let missing = uuid::Uuid::new_v4().to_string();

    for (passphrase, realm) in [(None, None), (Some(""), None), (OPEN, Some(&missing))] {
        let mut args = vec!["backup", "create"];
        if let Some(realm) = realm {
            args.extend(["--realm", realm]);
        }
        let (code, text) = hearth(
            passphrase,
            &args,
            &[("--data-dir", &source), ("--output", &latest)],
        );
        assert_eq!(code, 2, "{text}");
        assert_eq!(
            std::fs::read_to_string(&latest).expect("read"),
            "the last good archive",
            "{passphrase:?} {realm:?}: {text}"
        );
        assert_eq!(files_in(&out), ["latest.bak"]);
    }
}

#[cfg(unix)]
#[test]
fn a_backup_to_a_link_replaces_the_link_and_not_the_older_archive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = store_with(dir.path(), &["acme"]);
    let out = dir.path().join("out");
    std::fs::create_dir(&out).expect("mkdir");
    let dated = out.join("2026-12-01.bak");
    std::fs::write(&dated, "the archive of 1 December").expect("write");
    let latest = out.join("latest.bak");
    std::os::unix::fs::symlink(&dated, &latest).expect("symlink");

    let (code, text) = create(OPEN, &source, &latest);

    assert_eq!(code, 0, "{text}");
    assert_eq!(
        std::fs::read_to_string(&dated).expect("read"),
        "the archive of 1 December"
    );
    let reader = BackupArchive::open(&latest).expect("the new archive");
    reader.verify_checksums().expect("a whole archive");
    assert_eq!(files_in(&out), ["2026-12-01.bak", "latest.bak"]);
}

#[test]
fn a_restore_checks_every_realm_of_the_archive_before_it_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = store_with(dir.path(), &["alpha", "beta"]);
    let archive = dir.path().join("a.bak");
    let (code, text) = create(OPEN, &source, &archive);
    assert_eq!(code, 0, "{text}");
    let damage: [(&str, Change); 4] = [
        ("signing key", |manifest, members| {
            let last = manifest.realms.last().expect("realm").slug.clone();
            members.retain(|(path, _)| *path != format!("realms/{last}/signing_key.json"));
        }),
        ("twice", |_, members| {
            let last = members.last().expect("member").clone();
            members.push(last);
        }),
        ("realm.json", |manifest, _| {
            let mut ghost = manifest.realms[0].clone();
            ghost.slug = "ghost".to_string();
            manifest.realms.push(ghost);
        }),
        ("realm id", |manifest, _| {
            manifest.realms.last_mut().expect("realm").realm_id = uuid::Uuid::new_v4().to_string();
        }),
    ];
    for (reason, change) in damage {
        let changed = dir.path().join("changed.bak");
        rewrite(&archive, &changed, change);
        let target = dir.path().join(format!("target {reason}"));

        let (code, text) = restore(&target, &changed);

        assert_eq!(code, 2, "{reason}: {text}");
        assert!(text.contains(reason), "{reason}: {text}");
        assert!(!target.exists(), "{reason}: {:?}", files_in(&target));
    }
}

#[test]
fn a_restore_says_when_the_archive_holds_fewer_records_than_its_manifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = store_with(dir.path(), &["acme"]);
    let archive = dir.path().join("a.bak");
    let (code, text) = create(OPEN, &source, &archive);
    assert_eq!(code, 0, "{text}");

    let (code, text) = restore(&dir.path().join("whole"), &archive);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("its manifest names"), "{text}");

    let changed = dir.path().join("changed.bak");
    rewrite(&archive, &changed, |manifest, _| {
        let acme = manifest.realms.iter_mut().find(|r| r.slug == "acme");
        acme.expect("acme").record_counts.users = 5;
    });
    let (code, text) = restore(&dir.path().join("short"), &changed);

    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("the archive holds 1 of the 5 records its manifest names"),
        "{text}"
    );
}

fn serve(data: &Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["serve", "--dev", "--port", "0"])
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("HEARTH_DEV_DATA_DIR", data)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run hearth serve")
}

#[test]
fn a_server_refuses_the_folder_of_a_restore_that_was_killed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let names: Vec<String> = (0..12).map(|n| format!("realm-{n:02}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let source = store_with(dir.path(), &names);
    let archive = dir.path().join("a.bak");
    let (code, text) = create(OPEN, &source, &archive);
    assert_eq!(code, 0, "{text}");
    let target = dir.path().join("target");
    let marker = target.join(".hearth-restore-unfinished");
    let (code, text) = hearth(
        OPEN,
        &["backup", "restore", "--allow-unsigned", "--dry-run"],
        &[("--data-dir", &target), ("--input", &archive)],
    );
    assert_eq!(code, 0, "{text}");
    assert!(!target.exists(), "a dry run writes nothing");

    let mut killed = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["backup", "restore", "--allow-unsigned", "--data-dir"])
        .arg(&target)
        .arg("--input")
        .arg(&archive)
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("HEARTH_BACKUP_PASSPHRASE", OPEN.expect("passphrase"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run hearth backup restore");
    while !marker.exists() && killed.try_wait().expect("status").is_none() {
        std::hint::spin_loop();
    }
    killed.kill().expect("kill");
    killed.wait().expect("wait");
    assert!(realm_names(&target).len() < names.len());

    let mut refused = serve(&target);
    let started = std::time::Instant::now();
    while refused.try_wait().expect("status").is_none() {
        if started.elapsed() > std::time::Duration::from_secs(30) {
            refused.kill().expect("kill");
        }
        std::thread::yield_now();
    }
    let out = refused.wait_with_output().expect("output");
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(text.contains("did not finish"), "{text}");

    let (code, text) = restore(&target, &archive);
    assert_eq!(code, 0, "{text}");
    assert!(!marker.exists(), "{text}");
    assert_eq!(realm_names(&target), names);
}

fn drop_one_event_of_each_audit_log(data: &Path) {
    let identity = open(data);
    let realms = identity
        .list_realms(&PageRequest::new(0, 100))
        .expect("realms")
        .items;
    drop(identity);
    let storage =
        EmbeddedStorageEngine::open(StorageConfig::dev(data.to_path_buf())).expect("storage");
    for realm in realms {
        let events = storage
            .scan(realm.id(), b"audit:evt:", b"audit:evt;")
            .expect("events");
        assert!(events.len() > 2, "an event with a neighbour on both sides");
        storage
            .delete(realm.id(), &events[1].key)
            .expect("drop an event");
    }
}

#[test]
fn an_archive_with_a_broken_audit_chain_says_so_and_needs_a_flag() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = store_with(dir.path(), &["broken"]);
    let identity = open(&data);
    let realm = identity
        .get_realm_by_name("broken")
        .expect("get")
        .expect("realm");
    for n in 0..3 {
        identity
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: format!("more{n}@broken.example"),
                    display_name: "User".to_string(),
                    ..Default::default()
                },
            )
            .expect("user");
    }
    drop(identity);
    drop_one_event_of_each_audit_log(&data);

    let archive = dir.path().join("broken.hearth-backup");
    let (code, output) = hearth(
        OPEN,
        &["backup", "create", "--include-audit"],
        &[("--data-dir", &data), ("--output", &archive)],
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("chain breaks at event 2 ("), "{output}");

    let (code, output) = hearth(OPEN, &["backup", "verify"], &[("--input", &archive)]);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("1 time(s), at event 2 ("), "{output}");
    let (code, output) = hearth(None, &["backup", "verify"], &[("--input", &archive)]);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("were not checked"), "{output}");

    let target = dir.path().join("target");
    let (code, output) = restore(&target, &archive);
    assert_eq!(code, 2, "{output}");
    assert!(output.contains("--accept-broken-audit-chain"), "{output}");
    assert!(output.contains("event 2 ("), "{output}");
    assert!(!target.exists(), "nothing is written");

    let (code, output) = hearth(
        OPEN,
        &[
            "backup",
            "restore",
            "--allow-unsigned",
            "--accept-broken-audit-chain",
        ],
        &[("--data-dir", &target), ("--input", &archive)],
    );
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("event 2 ("), "{output}");
    assert_eq!(realm_names(&target), ["broken"]);

    let storage =
        Arc::new(EmbeddedStorageEngine::open(StorageConfig::dev(target.clone())).expect("storage"))
            as Arc<dyn StorageEngine>;
    let audit = EmbeddedAuditEngine::new(storage, Arc::new(SystemClock));
    let accepted: Vec<String> = audit
        .query(&AuditQuery::for_realm(realm.id().clone()))
        .expect("audit")
        .iter()
        .filter(|event| event.action == AuditAction::BackupRestored)
        .map(|event| format!("{:?}", event.metadata))
        .collect();
    assert_eq!(accepted.len(), 1, "{accepted:?}");
    assert!(
        accepted[0].contains("broken_audit_chain_accepted") && accepted[0].contains("event 2 ("),
        "{accepted:?}"
    );
    assert!(
        audit
            .verify_integrity(realm.id(), None, None)
            .expect("verify"),
        "the restored log has a chain of its own"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_restore_to_a_volume_without_room_is_refused_before_it_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = store_with(dir.path(), &["acme"]);
    let archive = dir.path().join("a.bak");
    let (code, out) = create(OPEN, &source, &archive);
    assert_eq!(code, 0, "{out}");

    let (code, out) = restore(Path::new("/proc/hearth-restore"), &archive);

    assert_ne!(code, 0);
    assert!(
        out.contains("the volume of the data directory has too little free space")
            && out.contains("0 MiB free"),
        "{out}"
    );
}

fn with_kek(args: &[&str], paths: &[(&str, &Path)]) -> (i32, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hearth"));
    command
        .args(args)
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("HEARTH_BACKUP_PASSPHRASE", OPEN.expect("passphrase"))
        .env("HEARTH_KEK", "7b".repeat(32))
        .stdin(std::process::Stdio::null());
    for (flag, path) in paths {
        command.arg(flag).arg(path);
    }
    let out = command.output().expect("run hearth");
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[test]
fn a_dry_run_does_not_wrap_the_keys_of_a_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = store_with(dir.path(), &["acme"]);
    let archive = dir.path().join("a.bak");
    let (code, text) = create(OPEN, &data, &archive);
    assert_eq!(code, 0, "{text}");
    let restore_args = ["backup", "restore", "--allow-unsigned", "--dry-run"];
    let paths: [(&str, &Path); 2] = [("--data-dir", &data), ("--input", &archive)];

    let (code, text) = with_kek(&restore_args, &paths);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("the counts compare the archive with this data directory"),
        "{text}"
    );
    let orphans = ["rbac", "orphans", "purge", "--dry-run"];
    let (code, text) = with_kek(&orphans, &paths[..1]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(realm_names(&data), ["acme"], "opens without the key");

    let (code, text) = with_kek(&["rbac", "orphans", "purge"], &paths[..1]);
    assert_eq!(code, 0, "{text}");
    let (code, text) = with_kek(&restore_args, &paths);
    assert_eq!(code, 0, "a dry run opens a store with wrapped keys: {text}");
}

#[test]
fn a_dry_run_of_the_role_cleanup_does_not_create_a_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing");
    for args in [
        &["rbac", "orphans", "list"][..],
        &["rbac", "orphans", "purge", "--dry-run"],
    ] {
        let (code, text) = hearth(None, args, &[("--data-dir", &missing)]);
        assert_eq!(code, 1, "{text}");
        assert!(text.contains("holds no store"), "{text}");
        assert!(!missing.exists(), "{args:?}");
    }
}

#[test]
fn a_restore_says_that_old_passwords_and_deleted_users_come_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = store_with(dir.path(), &["acme"]);
    let archive = dir.path().join("a.bak");
    let (code, text) = create(OPEN, &data, &archive);
    assert_eq!(code, 0, "{text}");
    let (code, text) = restore(&dir.path().join("target"), &archive);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("Passwords and client secrets that were replaced since then"),
        "{text}"
    );
}

#[test]
fn an_archive_that_4_18_7_signed_is_restored_with_its_audit_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("restored");
    let archive = Path::new("tests/fixtures/backup-4.18.7/signed.hearth-backup");
    let (code, output) = hearth(
        OPEN,
        &[
            "backup",
            "restore",
            "--verify-key",
            KEY_OF_THE_4_18_7_ARCHIVE,
        ],
        &[("--data-dir", &data), ("--input", archive)],
    );
    assert_eq!(code, 0, "{output}");
    assert!(realm_names(&data).contains(&"acme".to_string()));
    assert!(
        output.contains(&format!("{:<30} — created: 7", "audit_events")),
        "{output}"
    );

    let (code, output) = hearth(OPEN, &["backup", "verify"], &[("--input", archive)]);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("the audit chains are intact"), "{output}");
}

fn webhook_rows(data: &Path) -> Vec<Vec<u8>> {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let storage =
        EmbeddedStorageEngine::open(StorageConfig::dev(data.to_path_buf())).expect("storage");
    let mut found = Vec::new();
    for realm in storage.list_realms().expect("realms") {
        for row in storage.scan(&realm, b"wh:sub:", b"wh:sub;").expect("scan") {
            found.push(row.value);
        }
    }
    found
}

#[test]
fn a_dry_run_does_not_wrap_the_webhooks_of_a_store_with_wrapped_keys() {
    use hearth::webhook::{CreateWebhookRequest, EmbeddedWebhookEngine, WebhookEngine};

    let dir = tempfile::tempdir().expect("tempdir");
    let data = store_with(dir.path(), &["acme"]);
    let archive = dir.path().join("a.bak");
    let (code, text) = create(OPEN, &data, &archive);
    assert_eq!(code, 0, "{text}");
    let realm = open(&data)
        .get_realm_by_name("acme")
        .expect("read")
        .expect("realm")
        .id()
        .clone();
    let (code, text) = with_kek(&["rbac", "orphans", "purge"], &[("--data-dir", &data)]);
    assert_eq!(code, 0, "wrap the keys, as 4.18.7 does: {text}");
    {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(data.clone())).expect("storage"),
        );
        EmbeddedWebhookEngine::new(storage, Arc::new(SystemClock))
            .create(&CreateWebhookRequest {
                realm_id: realm,
                url: "https://hooks.example.com/in".to_string(),
                secret: "a-webhook-secret-of-32-characters".to_string(),
                enabled: true,
                event_filters: Vec::new(),
            })
            .expect("a webhook in clear, as 4.18.7 stores it");
    }
    let before = webhook_rows(&data);
    assert_eq!(before.len(), 1, "setup");
    assert!(!before[0].starts_with(b"HKEY"), "setup: stored in clear");

    let inputs: [(&str, &Path); 2] = [("--data-dir", &data), ("--input", &archive)];
    let restore = ["backup", "restore", "--allow-unsigned", "--dry-run"];
    let purge = ["rbac", "orphans", "purge", "--dry-run"];
    let list = ["rbac", "orphans", "list"];
    for (args, paths) in [
        (&restore[..], &inputs[..]),
        (&purge[..], &inputs[..1]),
        (&list[..], &inputs[..1]),
    ] {
        let (code, text) = with_kek(args, paths);
        assert_eq!(code, 0, "{text}");
        assert!(
            webhook_rows(&data) == before,
            "{args:?} changed the webhook"
        );
    }
}
