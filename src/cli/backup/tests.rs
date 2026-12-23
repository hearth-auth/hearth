use super::*;
use crate::cli::args::Cli;
use crate::cli::keys::resolve_storage_kek;

#[test]
fn backup_create_refuses_a_data_dir_that_does_not_exist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("typo");
    let out = dir.path().join("out.hearth-backup");

    let err = run_backup_create(Some(&out), None, false, false, None, &missing, None)
        .expect_err("a nonexistent data directory must be refused");

    assert!(
        err.to_string().contains("does not exist"),
        "the error must say what is wrong with the path; got: {err}"
    );
    assert!(
        !missing.exists(),
        "the command must not CREATE the directory it was asked to read"
    );
    assert!(!out.exists(), "no archive may be written");
}

#[test]
fn backup_create_removes_the_partial_archive_when_it_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let out = dir.path().join("partial.hearth-backup");

    std::env::set_var("HEARTH_MASTER_KEY", "d4".repeat(32));
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    let err = run_backup_create(Some(&out), None, false, false, None, &data_dir, None)
        .expect_err("the export must fail");
    std::env::remove_var("HEARTH_MASTER_KEY");

    assert!(
        err.to_string().contains("nothing to export"),
        "the failure must be the one raised AFTER the archive file is \
         opened, or this test proves nothing; got: {err}"
    );
    assert!(
        !out.exists(),
        "a failed `backup create` must not leave a file at the operator's \
         --output path"
    );
}

fn repack_without(src: &std::path::Path, dst: &std::path::Path, drop_member: &str) {
    use std::io::Read as _;

    let decoder = zstd::Decoder::new(std::fs::File::open(src).expect("open src")).expect("dec");
    let mut archive = tar::Archive::new(decoder);
    let encoder =
        zstd::Encoder::new(std::fs::File::create(dst).expect("create dst"), 0).expect("enc");
    let mut builder = tar::Builder::new(encoder);
    let mut dropped = false;
    for entry in archive.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).expect("read");
        if path == drop_member {
            dropped = true;
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, &path, bytes.as_slice())
            .expect("append");
    }
    builder
        .into_inner()
        .expect("into_inner")
        .finish()
        .expect("finish");
    assert!(
        dropped,
        "the member '{drop_member}' was not in the archive — the mutation \
         this test depends on did not happen"
    );
}

#[test]
fn backup_create_exports_the_system_realm_in_a_full_export() {
    use hearth::identity::{CreateRealmRequest, CreateUserRequest};

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let master_key = "c3".repeat(32);
    std::env::set_var("HEARTH_MASTER_KEY", &master_key);
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

    let system_id = hearth::core::RealmId::new(uuid::Uuid::nil());
    {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let (identity, ..) = build_all_engines(&Arc::clone(&storage), None).expect("engines");
        identity
            .create_realm(&CreateRealmRequest {
                name: "tenant".to_string(),
                config: None,
            })
            .expect("tenant realm");
        identity
            .create_admin_user(&CreateUserRequest {
                email: "operator@hearth.test".to_string(),
                display_name: "Operator".to_string(),
                ..Default::default()
            })
            .expect("operator account in the system realm");
    }

    let copy = dir.path().join("copy");
    copy_dir_recursive(&data_dir, &copy).expect("copy data dir");
    let out = dir.path().join("full.hearth-backup");
    run_backup_create(Some(&out), None, false, false, None, &copy, None).expect("full export");

    let reader = hearth::backup::BackupArchive::open(&out).expect("open archive");
    let expected_id = system_id.to_string();
    let system = reader
        .realms()
        .iter()
        .find(|r| r.realm_id == expected_id)
        .expect(
            "an unfiltered backup must carry the system realm — it holds every \
             operator-console account, and a restore without it leaves nobody \
             able to log in",
        );
    assert!(
        reader.realms().len() >= 2,
        "the tenant realm must still be exported too"
    );

    let dek = hearth::backup::unwrap_dek(
        reader
            .manifest
            .wrapped_dek_b64
            .as_deref()
            .expect("wrapped DEK"),
        reader
            .manifest
            .dek_wrapping_params
            .as_ref()
            .expect("DEK wrapping params"),
        &secrecy::SecretString::from("backup passphrase of the tests".to_string()),
    )
    .expect("unwrap DEK");
    let member = format!("realms/{}/users.ndjson", system.slug);
    let raw = reader
        .read_file(&member)
        .expect("read member")
        .expect("the system realm's users.ndjson must be in the archive");
    let plain = hearth::backup::decrypt_member(&member, &raw, &dek).expect("decrypt");
    let text = String::from_utf8_lossy(&plain);
    assert!(
        text.contains("operator@hearth.test"),
        "the operator account must be IN the archive, not merely counted"
    );

    let empty_store = dir.path().join("empty-store");
    std::fs::create_dir_all(&empty_store).expect("empty store");
    let out_empty = dir.path().join("empty.hearth-backup");
    let err = run_backup_create(
        Some(&out_empty),
        None,
        false,
        false,
        None,
        &empty_store,
        None,
    )
    .expect_err("a store with no tenant realm must still be refused");
    assert!(
        err.to_string().contains("nothing to export"),
        "the system realm must not resurrect the empty-archive defect; got: {err}"
    );

    std::env::remove_var("HEARTH_MASTER_KEY");
}

#[test]
fn restore_verifies_the_archive_before_writing_anything() {
    use hearth::identity::{CreateRealmRequest, CreateUserRequest};

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    std::env::set_var("HEARTH_MASTER_KEY", "e5".repeat(32));
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

    {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let (identity, ..) = build_all_engines(&Arc::clone(&storage), None).expect("engines");
        let realm = identity
            .create_realm(&CreateRealmRequest {
                name: "tenant".to_string(),
                config: None,
            })
            .expect("realm");
        identity
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "someone@example.test".to_string(),
                    display_name: "Someone".to_string(),
                    ..Default::default()
                },
            )
            .expect("user");
    }

    let copy = dir.path().join("copy");
    copy_dir_recursive(&data_dir, &copy).expect("copy data dir");
    let good = dir.path().join("good.hearth-backup");
    run_backup_create(Some(&good), None, false, false, None, &copy, None).expect("export");

    let control_target = dir.path().join("control-target");
    run_backup_restore(
        &good,
        Some("tenant"),
        "skip",
        RestoreFlags {
            dry_run: true,
            skip_verify: false,
            allow_missing_signing_key: true,
            accept_broken_audit_chain: false,
            allow_unsigned: true,
            replace_system_signing_key: false,
        },
        None,
        &control_target,
        None,
    )
    .expect("the control archive must restore");

    let elided = dir.path().join("elided.hearth-backup");
    repack_without(&good, &elided, "realms/tenant/users.ndjson");

    let target = dir.path().join("target");
    let err = run_backup_restore(
        &elided,
        Some("tenant"),
        "skip",
        RestoreFlags {
            dry_run: false,
            skip_verify: false,
            allow_missing_signing_key: true,
            accept_broken_audit_chain: false,
            allow_unsigned: true,
            replace_system_signing_key: false,
        },
        None,
        &target,
        None,
    )
    .expect_err("a restore must refuse an archive that fails verification");
    assert!(
        err.to_string().contains("users.ndjson"),
        "the refusal must name the missing member; got: {err}"
    );
    assert!(
        !target.exists(),
        "the refusal must land BEFORE the target data directory is created, \
         or a fatal restore leaves a partial realm behind"
    );

    std::env::remove_var("HEARTH_MASTER_KEY");
}

#[test]
fn create_with_sign_key_writes_an_archive_restore_verifies() {
    use hearth::identity::CreateRealmRequest;

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    std::env::set_var("HEARTH_MASTER_KEY", "e5".repeat(32));
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let (identity, ..) = build_all_engines(&Arc::clone(&storage), None).expect("engines");
        identity
            .create_realm(&CreateRealmRequest {
                name: "tenant".to_string(),
                config: None,
            })
            .expect("realm");
    }

    let (key, pem) = hearth::backup::BackupSigningKey::generate().expect("generate");
    let key_file = dir.path().join("signing.pem");
    std::fs::write(&key_file, pem.as_bytes()).expect("write key");

    let copy = dir.path().join("copy");
    copy_dir_recursive(&data_dir, &copy).expect("copy data dir");
    let archive = dir.path().join("signed.hearth-backup");
    run_backup_create(
        Some(&archive),
        None,
        false,
        false,
        Some(&key_file),
        &copy,
        None,
    )
    .expect("signed export");

    let flags = |allow_unsigned| RestoreFlags {
        dry_run: true,
        skip_verify: false,
        allow_missing_signing_key: true,
        accept_broken_audit_chain: false,
        allow_unsigned,
        replace_system_signing_key: false,
    };
    let refused_target = dir.path().join("refused");
    let err = run_backup_restore(
        &archive,
        Some("tenant"),
        "skip",
        flags(false),
        None,
        &refused_target,
        None,
    )
    .expect_err("no verify key must refuse");
    assert!(
        err.to_string().contains("security.backup.verify_key"),
        "{err}"
    );
    assert!(!refused_target.exists(), "refusal must precede any write");

    run_backup_restore(
        &archive,
        Some("tenant"),
        "skip",
        flags(false),
        Some(&key.verify_key_b64()),
        &dir.path().join("target"),
        None,
    )
    .expect("the signed archive must verify and restore");

    std::env::remove_var("HEARTH_MASTER_KEY");
}

#[test]
fn restore_exit_code_counts_every_entity_bucket() {
    use hearth::backup::{EntityCounts, ImportReport};

    let errored = EntityCounts {
        created: 0,
        skipped: 0,
        overwritten: 0,
        errored: 1,
    };
    type BucketSetter = (&'static str, fn(&mut ImportReport, EntityCounts));

    let mutators: Vec<BucketSetter> = vec![
        ("realms", |r, c| r.realms = c),
        ("users", |r, c| r.users = c),
        ("mfa_factors", |r, c| r.mfa_factors = c),
        ("clients", |r, c| r.clients = c),
        ("roles", |r, c| r.roles = c),
        ("permissions", |r, c| r.permissions = c),
        ("groups", |r, c| r.groups = c),
        ("assignments", |r, c| r.assignments = c),
        ("user_permissions", |r, c| r.user_permissions = c),
        ("organization_roles", |r, c| r.organization_roles = c),
        ("scopes", |r, c| r.scopes = c),
        ("organizations", |r, c| r.organizations = c),
        ("audit_events", |r, c| r.audit_events = c),
    ];

    let clean = ImportReport::default();
    assert!(
        clean.errored() == 0,
        "a report with no failures must not report errors"
    );

    for (name, set) in mutators {
        let mut report = ImportReport::default();
        set(&mut report, errored.clone());
        assert!(
            report.errored() > 0,
            "a restore whose `{name}` bucket errored must set the partial \
             exit code; it was reported as a clean success"
        );
    }
}

#[test]
fn backup_create_refuses_a_store_with_no_realms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    std::env::set_var("HEARTH_MASTER_KEY", "b2".repeat(32));
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    let out = dir.path().join("empty.hearth-backup");

    let err = run_backup_create(Some(&out), None, false, false, None, &data_dir, None)
        .expect_err("an export with no realms must be refused");
    std::env::remove_var("HEARTH_MASTER_KEY");

    assert!(
        err.to_string().contains("nothing to export"),
        "the error must say the archive would be empty; got: {err}"
    );
}

#[test]
fn backup_create_exports_a_kek_encrypted_store() {
    use hearth::identity::{CreateRealmRequest, CreateUserRequest, SessionContext};

    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let kek_hex = "a1".repeat(32);
    std::env::set_var("HEARTH_MASTER_KEY", "b2".repeat(32));
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");

    {
        std::fs::create_dir_all(&data_dir).expect("data dir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(&data_dir)).expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let kek = resolve_storage_kek(Some(&kek_hex))
            .expect("valid kek")
            .expect("kek present");
        let (identity, ..) = build_all_engines(&Arc::clone(&storage), Some(kek)).expect("engines");
        let realm = identity
            .create_realm(&CreateRealmRequest {
                name: "kek-realm".to_string(),
                config: None,
            })
            .expect("create realm");
        let user = identity
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "kek@example.test".to_string(),
                    display_name: "Kek".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");
        let session = identity
            .create_session(realm.id(), user.id(), &SessionContext::default())
            .expect("session");
        identity
            .issue_tokens(realm.id(), user.id(), session.id())
            .expect("issue tokens");
    }

    let copy_of = |name: &str| {
        let dst = dir.path().join(name);
        copy_dir_recursive(&data_dir, &dst).expect("copy data dir");
        dst
    };

    std::env::remove_var("HEARTH_KEK");
    let out0 = dir.path().join("out0.hearth-backup");
    assert!(
        run_backup_create(Some(&out0), None, false, false, None, &copy_of("d0"), None).is_err(),
        "sanity: this store really is KEK-encrypted, so an export with no \
         KEK must fail"
    );

    let out = dir.path().join("out.hearth-backup");
    std::env::set_var("HEARTH_KEK", &kek_hex);
    run_backup_create(Some(&out), None, false, false, None, &copy_of("d1"), None)
        .expect("HEARTH_KEK must make the export work — the error says so");
    assert!(out.exists(), "the archive must be written");
    std::env::remove_var("HEARTH_KEK");

    let cfg_path = dir.path().join("hearth.yaml");
    std::fs::write(
        &cfg_path,
        format!("security:\n  key_encryption_key: \"{kek_hex}\"\n"),
    )
    .expect("write config");
    let out2 = dir.path().join("out2.hearth-backup");
    run_backup_create(
        Some(&out2),
        None,
        false,
        false,
        None,
        &copy_of("d2"),
        Some(cfg_path.as_path()),
    )
    .expect("--config must make the export work — the error says so too");
    assert!(out2.exists(), "the archive must be written");

    std::env::remove_var("HEARTH_MASTER_KEY");
}

fn start_and_read_tenant(
    data_dir: &std::path::Path,
    config: &Config,
) -> (hearth::core::RealmId, Vec<u8>, bool) {
    let storage =
        Arc::new(EmbeddedStorageEngine::open(cli_storage_config(data_dir)).expect("open storage"))
            as Arc<dyn StorageEngine>;
    let (identity, _audit, rbac) = build_all_engines(&Arc::clone(&storage), None).expect("engines");
    hearth::config::reconcile::reconcile_realms(identity.as_ref(), rbac.as_ref(), config)
        .expect("reconcile");
    let realm = identity
        .get_realm_by_name("tenant")
        .expect("lookup")
        .expect("the declared realm exists after start-up");
    let key = identity
        .export_realm_signing_key_pkcs8(realm.id())
        .expect("signing key");
    let has_user = identity
        .get_user_by_email(realm.id(), "survivor@example.test")
        .expect("user lookup")
        .is_some();
    (realm.id().clone(), key, has_user)
}

#[test]
fn a_rebuild_restores_offline_before_the_first_start() {
    use hearth::identity::CreateUserRequest;

    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("HEARTH_MASTER_KEY", "a7".repeat(32));
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    let config = Config {
        realms: Some(std::collections::HashMap::from([(
            "tenant".to_string(),
            hearth::config::RealmYamlConfig::default(),
        )])),
        ..Config::default()
    };

    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).expect("source dir");
    let (realm_id, key) = {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(cli_storage_config(&source)).expect("open storage"),
        ) as Arc<dyn StorageEngine>;
        let (identity, _audit, rbac) =
            build_all_engines(&Arc::clone(&storage), None).expect("engines");
        hearth::config::reconcile::reconcile_realms(identity.as_ref(), rbac.as_ref(), &config)
            .expect("reconcile");
        let realm = identity
            .get_realm_by_name("tenant")
            .expect("lookup")
            .expect("tenant");
        identity
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "survivor@example.test".to_string(),
                    display_name: "Survivor".to_string(),
                    ..Default::default()
                },
            )
            .expect("user");
        let key = identity
            .export_realm_signing_key_pkcs8(realm.id())
            .expect("signing key");
        (realm.id().clone(), key)
    };
    let copy = dir.path().join("copy");
    copy_dir_recursive(&source, &copy).expect("copy data dir");
    let archive = dir.path().join("pre-upgrade.hearth-backup");
    run_backup_create(
        Some(&archive),
        Some("tenant"),
        false,
        false,
        None,
        &copy,
        None,
    )
    .expect("export");
    let flags = || RestoreFlags {
        dry_run: false,
        skip_verify: false,
        allow_missing_signing_key: false,
        accept_broken_audit_chain: false,
        allow_unsigned: true,
        replace_system_signing_key: false,
    };

    let next_process = |from: &std::path::Path, name: &str| {
        let to = dir.path().join(name);
        copy_dir_recursive(from, &to).expect("copy data dir");
        to
    };

    let started_first = dir.path().join("started-first");
    std::fs::create_dir_all(&started_first).expect("dir");
    let (fresh_id, fresh_key, _) = start_and_read_tenant(&started_first, &config);
    let restored_after = next_process(&started_first, "restored-after-start");
    let _ = run_backup_restore(&archive, None, "skip", flags(), None, &restored_after, None);
    let (id, restored_key, has_user) =
        start_and_read_tenant(&next_process(&restored_after, "restarted"), &config);
    assert_eq!(id, fresh_id, "the realm start-up created stays in place");
    assert_ne!(
        id, realm_id,
        "precondition of the guide fix: restoring after the first start cannot bring \
         back the realm's id"
    );
    assert_eq!(restored_key, fresh_key, "nor its signing key");
    assert_ne!(restored_key, key);
    assert!(!has_user, "nor its users, under its name");

    let target = dir.path().join("restored");
    run_backup_restore(&archive, None, "skip", flags(), None, &target, None)
        .expect("offline restore into an empty data directory");
    let (id, restored_key, has_user) =
        start_and_read_tenant(&next_process(&target, "first-start"), &config);
    assert_eq!(id, realm_id, "the realm keeps its id");
    assert_eq!(
        restored_key, key,
        "and its signing key, so its tokens still validate"
    );
    assert!(has_user, "and its users");

    std::env::remove_var("HEARTH_MASTER_KEY");
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else {
            std::fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}

#[test]
fn an_unknown_restore_mode_is_an_error_not_skip() {
    assert!(
        restore_mode("overwirte", false).is_err(),
        "a typo of overwrite must be refused, not treated as skip"
    );
    for (input, expected) in [
        ("skip", hearth::backup::RestoreMode::Skip),
        ("overwrite", hearth::backup::RestoreMode::Overwrite),
        ("merge", hearth::backup::RestoreMode::Merge),
    ] {
        assert!(
            restore_mode(input, false).is_ok_and(|m| m == expected),
            "{input} must parse"
        );
    }
}

#[test]
fn the_cli_rejects_an_unknown_restore_mode() {
    use clap::Parser as _;
    let parsed = Cli::try_parse_from([
        "hearth",
        "backup",
        "restore",
        "--mode",
        "overwirte",
        "--input",
        "/tmp/archive.tar",
    ]);
    assert!(
        parsed.is_err(),
        "clap must refuse an unknown --mode before anything is restored"
    );
    let parsed = Cli::try_parse_from([
        "hearth",
        "backup",
        "restore",
        "--mode",
        "overwrite",
        "--input",
        "/tmp/archive.tar",
    ]);
    assert!(parsed.is_ok(), "a valid --mode must still parse");
}

#[cfg(unix)]
#[test]
fn restore_names_files_that_the_service_user_does_not_own() {
    let data_dir = std::path::Path::new("/var/lib/hearth/data");
    for quiet in [
        owner_warning(data_dir, &[999, 999], 999),
        owner_warning(data_dir, &[999, 999], 0),
        owner_warning(data_dir, &[0, 0], 0),
    ] {
        assert_eq!(quiet, None);
    }
    let created_by_root = owner_warning(data_dir, &[0, 0], 999).expect("a new directory of root");
    assert!(
        created_by_root.contains("chown -R 999 "),
        "{created_by_root}"
    );
    let warning = owner_warning(data_dir, &[999, 0], 0).expect("a file of another user");
    assert!(
        warning.contains("chown -R 999 '/var/lib/hearth/data'"),
        "{warning}"
    );
}
