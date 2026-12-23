use super::*;

#[test]
fn identity_store_webhooks_from_an_older_archive_are_skipped_and_counted() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();
    let realm_uuid = "00000000-0000-0000-0000-000000000654";
    let slug = "legacy-webhooks";
    let webhook = serde_json::json!({
        "id": "00000000-0000-0000-0000-0000000006a1",
        "realm_id": realm_uuid,
        "url": "https://ops.example/hearth-events",
        "secret": "hmac-signing-secret-value",
        "events": ["user.created"],
        "enabled": true,
        "created_at": 0,
        "updated_at": 0
    });
    let member = format!("{webhook}\n");
    let archive_path = make_test_archive_with(
        &archive_dir,
        slug,
        realm_uuid,
        &[("webhooks.ndjson", member.as_str())],
    );

    let reader = BackupArchive::open(&archive_path).expect("open");
    let report = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    )
    .import_realm(slug, &reader, &opts_with_passphrase())
    .expect("import");

    assert_eq!(report.webhooks.skipped, 1, "the old webhook is counted");
    assert_eq!(report.webhooks.created, 0);
    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    let listed = rig
        .identity
        .list_webhooks(&realm_id, &crate::core::PageRequest::default())
        .expect("list");
    assert!(listed.items.is_empty(), "the old webhook is not restored");
}

#[test]
fn skip_mode_is_idempotent() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000020";
    let slug = "idempotent-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );
    let opts = ImportOptions {
        mode: RestoreMode::Skip,
        dek_passphrase: Some(test_passphrase()),
        allow_missing_signing_key: true,
        ..Default::default()
    };

    let r1 = importer
        .import_realm(slug, &reader, &opts)
        .expect("first import");
    assert_eq!(r1.realms.created, 1);
    assert_eq!(r1.users.created, 2);

    let r2 = importer
        .import_realm(slug, &reader, &opts)
        .expect("second import");
    assert_eq!(r2.realms.skipped, 1, "realm should be skipped");
    assert_eq!(r2.users.skipped, 2, "users should be skipped on second run");
    assert_eq!(r2.conflicts.len(), 3, "1 realm + 2 user conflicts");
}

#[test]
fn overwrite_mode_refuses_over_a_live_realm() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000030";
    let slug = "overwrite-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    importer
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect("first import");
    let other_dir = TempDir::new().expect("archive tmpdir");
    let other = make_test_archive(&other_dir, slug, realm_uuid);
    let reader = BackupArchive::open(&other).expect("open");

    let opts = ImportOptions {
        mode: RestoreMode::Overwrite,
        dek_passphrase: Some(test_passphrase()),
        allow_missing_signing_key: true,
        ..Default::default()
    };
    let err = importer
        .import_realm(slug, &reader, &opts)
        .expect_err("overwrite over a live realm must be refused");
    assert!(
        matches!(err, BackupError::RealmExists { slug: ref s } if s == slug),
        "expected RealmExists, got: {err:?}"
    );

    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));
    assert!(
        rig.identity
            .get_realm(&realm_id)
            .expect("get realm")
            .is_some(),
        "a refused overwrite must leave the realm in place"
    );
}

#[test]
fn dry_run_overwrite_over_a_live_realm_predicts_the_refusal() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000031";
    let slug = "dry-run-overwrite-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    importer
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect("first import");
    let other_dir = TempDir::new().expect("archive tmpdir");
    let other = make_test_archive(&other_dir, slug, realm_uuid);
    let reader = BackupArchive::open(&other).expect("open");

    let opts = ImportOptions {
        mode: RestoreMode::Overwrite,
        dry_run: true,
        dek_passphrase: Some(test_passphrase()),
        allow_missing_signing_key: true,
        ..Default::default()
    };
    let err = importer
        .import_realm(slug, &reader, &opts)
        .expect_err("a dry-run overwrite over a live realm must predict the refusal");
    assert!(
        matches!(err, BackupError::RealmExists { .. }),
        "expected RealmExists, got: {err:?}"
    );
}

#[test]
fn dry_run_writes_nothing() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000040";
    let slug = "dry-run-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );
    let opts = ImportOptions {
        dry_run: true,
        dek_passphrase: Some(test_passphrase()),
        allow_missing_signing_key: true,
        ..Default::default()
    };

    let report = importer
        .import_realm(slug, &reader, &opts)
        .expect("dry run");
    assert_eq!(report.realms.created, 1);
    assert_eq!(report.users.created, 2);

    let r2 = importer
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect("real import after dry run");
    assert_eq!(
        r2.realms.created, 1,
        "dry run must not have written the realm"
    );
    assert_eq!(r2.users.created, 2, "dry run must not have written users");
}
