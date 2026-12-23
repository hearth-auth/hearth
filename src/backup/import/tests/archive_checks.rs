use super::*;
use crate::backup::DekWrappingParams;

#[test]
fn missing_passphrase_for_encrypted_archive_returns_error() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000050";
    let slug = "encrypted-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    let result = importer.import_realm(slug, &reader, &ImportOptions::default());
    result.expect_err("import of encrypted archive without passphrase must fail");
}

#[test]
fn wrong_passphrase_returns_error() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000060";
    let slug = "wrong-pass-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    let wrong_opts = ImportOptions {
        dek_passphrase: Some(SecretString::new("definitely-wrong-passphrase".into())),
        ..Default::default()
    };
    let result = importer.import_realm(slug, &reader, &wrong_opts);
    result.expect_err("import with wrong passphrase must fail");
}

#[test]
fn unrecognized_member_is_hard_error() {
    let dir = TempDir::new().expect("tmpdir");
    let archive_path = dir.path().join("surprise.hearth-backup");
    let slug = "surprise-realm";
    let realm_uuid = "00000000-0000-0000-0000-0000000000aa";

    let realm_json = serde_json::json!({
        "id": realm_uuid,
        "name": slug,
        "status": "Active",
        "config": {},
        "created_at": 0,
        "updated_at": 0
    });

    let dek = BackupExporter::generate_dek().expect("dek");
    let (wrapped_dek_b64, dek_wrapping_params) =
        wrap_dek(&dek, &test_passphrase()).expect("wrap dek");
    let realm_enc = encrypt_member(
        &format!("realms/{slug}/realm.json"),
        &serde_json::to_vec(&realm_json).expect("ser"),
        &dek,
    )
    .expect("enc realm");
    let surprise_enc = encrypt_member(
        &format!("realms/{slug}/future_feature.ndjson"),
        b"{}\n",
        &dek,
    )
    .expect("enc surprise");

    let manifest = BackupManifest {
        format_version: crate::backup::MANIFEST_VERSION,
        hearth_version: "0.0.0-test".to_string(),
        created_at: Timestamp::from_micros(0),
        realms: vec![RealmManifest {
            realm_id: format!("realm_{realm_uuid}"),
            slug: slug.to_string(),
            record_counts: RecordCounts::default(),
            audit_chain_included: false,
            direct_grants_included: false,
        }],
        checksums: std::collections::BTreeMap::new(),
        sections_encrypted: true,
        wrapped_dek_b64: Some(wrapped_dek_b64),
        signing_key_dek_b64: None,
        dek_wrapping_params: Some(dek_wrapping_params),
        detached_signature_b64: None,
    };

    let mut writer = BackupArchive::create(&archive_path).expect("create archive");
    writer
        .add_file(&format!("realms/{slug}/realm.json"), &realm_enc)
        .expect("add realm.json");
    writer
        .add_file(
            &format!("realms/{slug}/future_feature.ndjson"),
            &surprise_enc,
        )
        .expect("add unknown member");
    writer.finish(manifest).expect("finish");

    let rig = make_rig();
    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    let err = importer
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect_err("restore must fail closed on an unrecognized member");
    assert!(
        matches!(err, BackupError::UnrecognizedMember { ref path } if path.contains("future_feature.ndjson")),
        "expected UnrecognizedMember, got: {err:?}"
    );

    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));
    assert!(
        rig.identity
            .get_realm(&realm_id)
            .expect("get realm")
            .is_none(),
        "no realm must be created when the restore fails closed"
    );
}

fn make_archive_with_signing_key(
    tmp: &TempDir,
    slug: &str,
    realm_uuid: &str,
    signing_key_pkcs8: &[u8],
) -> std::path::PathBuf {
    let archive_path = tmp.path().join("with-key.hearth-backup");

    let realm_json = serde_json::json!({
        "id": realm_uuid,
        "name": slug,
        "status": "Active",
        "config": {},
        "created_at": 0,
        "updated_at": 0
    });

    let dek = BackupExporter::generate_dek().expect("generate DEK");
    let passphrase = test_passphrase();
    let (wrapped_dek_b64, dek_wrapping_params) = wrap_dek(&dek, &passphrase).expect("wrap DEK");

    let realm_encrypted = encrypt_member(
        &format!("realms/{slug}/realm.json"),
        &serde_json::to_vec(&realm_json).expect("ser realm"),
        &dek,
    )
    .expect("encrypt realm");
    let sk_encrypted = encrypt_member(
        &format!("realms/{slug}/signing_key.json"),
        signing_key_pkcs8,
        &dek,
    )
    .expect("encrypt signing key");

    let manifest = BackupManifest {
        format_version: crate::backup::MANIFEST_VERSION,
        hearth_version: "0.0.0-test".to_string(),
        created_at: Timestamp::from_micros(0),
        realms: vec![RealmManifest {
            realm_id: format!("realm_{realm_uuid}"),
            slug: slug.to_string(),
            record_counts: RecordCounts::default(),
            audit_chain_included: false,
            direct_grants_included: false,
        }],
        checksums: std::collections::BTreeMap::new(),
        sections_encrypted: true,
        wrapped_dek_b64: Some(wrapped_dek_b64),
        signing_key_dek_b64: None,
        dek_wrapping_params: Some(dek_wrapping_params),
        detached_signature_b64: None,
    };

    let mut writer = BackupArchive::create(&archive_path).expect("create archive");
    writer
        .add_file(&format!("realms/{slug}/realm.json"), &realm_encrypted)
        .expect("add realm.json");
    writer
        .add_file(&format!("realms/{slug}/signing_key.json"), &sk_encrypted)
        .expect("add signing_key.json");
    writer.finish(manifest).expect("finish archive");
    archive_path
}

#[test]
fn missing_signing_key_refused_by_default() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-0000000000b1";
    let slug = "no-key-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    let opts = ImportOptions {
        dek_passphrase: Some(test_passphrase()),
        ..Default::default()
    };

    let err = importer
        .import_realm(slug, &reader, &opts)
        .expect_err("restore must refuse an archive with no restorable signing key");
    assert!(
        matches!(err, BackupError::SigningKeyMissing { slug: ref s } if s == slug),
        "expected SigningKeyMissing, got: {err:?}"
    );

    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));
    assert!(
        rig.identity
            .get_realm(&realm_id)
            .expect("get realm")
            .is_none(),
        "no realm must be created when restore refuses on a missing signing key"
    );
}

#[test]
fn missing_signing_key_allowed_with_override() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-0000000000b2";
    let slug = "override-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    let opts = ImportOptions {
        dek_passphrase: Some(test_passphrase()),
        allow_missing_signing_key: true,
        ..Default::default()
    };

    let report = importer
        .import_realm(slug, &reader, &opts)
        .expect("override restore must succeed");
    assert_eq!(report.realms.created, 1, "realm should be created");
    assert_eq!(report.users.created, 2, "two users should be created");
}

#[test]
fn signing_key_round_trips_when_present() {
    let realm_uuid = "00000000-0000-0000-0000-0000000000c3";
    let slug = "key-roundtrip-realm";
    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("parse uuid"));

    let source = make_rig();
    let create_req = CreateRealmRequest {
        name: slug.to_string(),
        config: None,
    };
    source
        .identity
        .import_realm(&create_req, Some(realm_id.clone()), None, None)
        .expect("source realm");
    let original_pkcs8 = source
        .identity
        .export_realm_signing_key_pkcs8(&realm_id)
        .expect("export source signing key");

    let archive_dir = TempDir::new().expect("archive tmpdir");
    let archive_path =
        make_archive_with_signing_key(&archive_dir, slug, realm_uuid, &original_pkcs8);

    let dest = make_rig();
    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&dest.identity),
        Arc::clone(&dest.rbac),
        Arc::clone(&dest.audit),
        Arc::clone(&dest.webhooks),
    );

    let opts = ImportOptions {
        dek_passphrase: Some(test_passphrase()),
        ..Default::default()
    };
    let report = importer
        .import_realm(slug, &reader, &opts)
        .expect("restore with signing key present must succeed");
    assert_eq!(report.realms.created, 1, "realm should be created");

    let restored_pkcs8 = dest
        .identity
        .export_realm_signing_key_pkcs8(&realm_id)
        .expect("export restored signing key");
    assert_eq!(
        restored_pkcs8, original_pkcs8,
        "restored signing key must byte-for-byte equal the original"
    );
}
#[test]
fn every_recognized_member_is_kept_or_imported_once() {
    let mut covered: Vec<&str> = RESTORE_ORDER
        .iter()
        .chain(CHECKED_MEMBERS.iter())
        .copied()
        .collect();
    covered.sort_unstable();
    let before = covered.len();
    covered.dedup();
    assert_eq!(covered.len(), before, "a member is in both lists");
    let mut recognized = RECOGNIZED_MEMBERS.to_vec();
    recognized.sort_unstable();
    assert_eq!(covered, recognized);
}

#[test]
fn a_member_that_does_not_authenticate_is_refused_before_any_write() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();
    let realm_uuid = "00000000-0000-0000-0000-000000000867";
    let slug = "cut-scopes";
    let archive_path = make_test_archive_raw(
        &archive_dir,
        slug,
        realm_uuid,
        &[],
        &[("scopes.ndjson", b"not a sealed member".as_slice())],
    );
    let reader = BackupArchive::open(&archive_path).expect("open");

    let err = importer(&rig)
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect_err("a member that does not authenticate must be refused");

    assert!(matches!(err, BackupError::Crypto(_)), "got {err:?}");
    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    assert!(
        rig.identity
            .get_realm(&realm_id)
            .expect("get realm")
            .is_none(),
        "nothing may be written before the whole archive authenticated"
    );
}

#[test]
fn a_member_in_the_archive_twice_is_refused_before_any_write() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();
    let realm_uuid = "00000000-0000-0000-0000-000000000868";
    let slug = "twice";
    let mallory = serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000003",
        "email": "mallory@example.com",
        "display_name": "Mallory",
        "first_name": "Mallory",
        "last_name": "",
        "status": "Active",
        "created_at": 0,
        "updated_at": 0
    });
    let member = format!("{mallory}\n");
    let archive_path = make_test_archive_with(
        &archive_dir,
        slug,
        realm_uuid,
        &[("users.ndjson", member.as_str())],
    );
    let reader = BackupArchive::open(&archive_path).expect("open");

    let err = importer(&rig)
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect_err("a member in the archive twice must be refused");

    assert!(err.to_string().contains("twice"), "got {err}");
    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    assert!(rig
        .identity
        .get_realm(&realm_id)
        .expect("get realm")
        .is_none());
}

#[test]
fn the_check_pass_parses_every_record_member() {
    let own_arm = ["audit.ndjson", "clients.ndjson"];
    let not_records = ["saml_signing_key.json"];
    for name in RESTORE_ORDER {
        if own_arm.contains(name) || not_records.contains(name) {
            continue;
        }
        let mut line: &[u8] = b"{\"id\": [\n";
        assert!(
            super::super::check::check_records(
                name,
                &mut line,
                &mut RestoreProgress::new("check", RESTORE_PROGRESS_INTERVAL)
            )
            .is_err(),
            "the check pass accepts a broken line in {name}"
        );
    }
}

#[test]
fn a_malformed_record_line_is_refused_before_any_write() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();
    let realm_uuid = "00000000-0000-0000-0000-000000000869";
    let slug = "bad-scope-line";
    let archive_path = make_test_archive_with(
        &archive_dir,
        slug,
        realm_uuid,
        &[("scopes.ndjson", "{\"bogus\": true}\n")],
    );
    let reader = BackupArchive::open(&archive_path).expect("open");

    let err = importer(&rig)
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect_err("a malformed record line must be refused");

    assert!(matches!(err, BackupError::Serialization(_)), "got {err:?}");
    let realm_id = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    assert!(
        rig.identity
            .get_realm(&realm_id)
            .expect("get realm")
            .is_none(),
        "nothing may be written before every record line parsed"
    );
}

#[test]
fn a_record_longer_than_the_limit_is_refused_before_any_write() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();
    let realm_uuid = "00000000-0000-0000-0000-000000000869";
    let line = "x".repeat(17 * 1024 * 1024);
    let archive_path = make_test_archive_with(
        &archive_dir,
        "long",
        realm_uuid,
        &[("roles.ndjson", line.as_str())],
    );
    let reader = BackupArchive::open(&archive_path).expect("open");

    let err = importer(&rig)
        .import_realm("long", &reader, &opts_with_passphrase())
        .expect_err("a record of 17 MiB must be refused");

    assert!(err.to_string().contains("longer than"), "got {err}");
}

#[test]
fn key_derivation_costs_far_above_ours_are_refused_at_once() {
    let dek = BackupExporter::generate_dek().expect("dek");
    let (wrapped, params) =
        BackupExporter::wrap_dek_at_cost(&dek, &test_passphrase(), (8, 1, 1)).expect("wrap");
    for (m_cost, t_cost, p_cost) in [(u32::MAX, 1, 1), (8, u32::MAX, 1), (8, 1, u32::MAX)] {
        let params = DekWrappingParams {
            m_cost,
            t_cost,
            p_cost,
            ..params.clone()
        };
        let err = BackupExporter::unwrap_dek(&wrapped, &params, &test_passphrase())
            .expect_err("the costs are refused");
        assert!(err.to_string().contains("above the limits"), "{err}");
    }
}
