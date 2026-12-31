use super::*;

#[test]
fn roundtrip_import_creates_realm_and_users() {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let rig = make_rig();

    let realm_uuid = "00000000-0000-0000-0000-000000000010";
    let slug = "test-realm";
    let archive_path = make_test_archive(&archive_dir, slug, realm_uuid);

    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );

    let report = importer
        .import_realm(slug, &reader, &opts_with_passphrase())
        .expect("import");

    assert_eq!(report.realms.created, 1, "realm should be created");
    assert_eq!(report.users.created, 2, "two users should be created");
    assert_eq!(report.realms.errored, 0);
    assert_eq!(report.users.errored, 0);
    assert!(report.conflicts.is_empty());
}

fn restore_users(
    rig: &TestRig,
    users_ndjson: &str,
    mode: RestoreMode,
) -> (ImportReport, RealmId, u64) {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let realm_uuid = "00000000-0000-0000-0000-000000000887";
    let slug = "batched-restore";
    let archive_path = make_archive(&archive_dir, slug, realm_uuid, users_ndjson, &[], &[]);
    let reader = BackupArchive::open(&archive_path).expect("open");
    let opts = ImportOptions {
        mode,
        ..opts_with_passphrase()
    };
    let before = rig.storage.wal_sync_count();
    let report = importer(rig)
        .import_realm(slug, &reader, &opts)
        .expect("import");
    let syncs = rig.storage.wal_sync_count() - before;
    let realm = RealmId::new(uuid::Uuid::parse_str(realm_uuid).expect("uuid"));
    (report, realm, syncs)
}

#[test]
fn a_restore_shares_each_durable_write_among_many_users() {
    let rig = make_durable_rig();
    let batch = u32::try_from(RESTORE_USER_BATCH).expect("batch fits u32");
    let n: u32 = 3 * batch + 100;
    let users: String = (0..n).map(|i| numbered_user_line(i) + "\n").collect();

    let (report, realm, syncs) = restore_users(&rig, &users, RestoreMode::Skip);

    assert_eq!(report.users.created, u64::from(n), "every user is restored");
    assert_eq!(report.users.errored, 0);
    assert_eq!(report.users.skipped, 0);
    for i in 0..n {
        let email = format!("user{i:05}@example.com");
        let user = rig
            .identity
            .get_user_by_email(&realm, &email)
            .expect("get")
            .unwrap_or_else(|| panic!("{email} is not restored"));
        assert_eq!(
            user.id().as_uuid().to_string(),
            format!("00000000-0000-0000-0001-{i:012}"),
            "{email} keeps its archived id"
        );
    }
    let (_, _, one_user) = restore_users(
        &make_durable_rig(),
        &(numbered_user_line(0) + "\n"),
        RestoreMode::Skip,
    );
    let user_syncs = syncs - (one_user - 1);
    let batches = u64::from(n.div_ceil(batch));
    assert!(
        user_syncs <= batches,
        "{user_syncs} durable writes to restore {n} users in {batches} batches"
    );
}

pub(super) fn capture_info_logs(f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture mutex").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let writer = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = writer.0.lock().expect("capture mutex").clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn a_restore_logs_its_progress_at_a_fixed_interval() {
    let rig = make_rig();
    let n: u32 = 2 * u32::try_from(RESTORE_USER_BATCH).expect("batch fits u32") + 7;
    let users: String = (0..n).map(|i| numbered_user_line(i) + "\n").collect();
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let slug = "progress-restore";
    let archive_path = make_archive(
        &archive_dir,
        slug,
        "00000000-0000-0000-0000-000000000912",
        &users,
        &[],
        &[],
    );
    let reader = BackupArchive::open(&archive_path).expect("open");
    let importer = importer(&rig).with_progress_interval(std::time::Duration::ZERO);

    let logs = capture_info_logs(|| {
        let report = importer
            .import_realm(slug, &reader, &opts_with_passphrase())
            .expect("import");
        assert_eq!(report.users.created, u64::from(n));
    });

    let progress: Vec<&str> = logs
        .lines()
        .filter(|l| l.contains("restore progress"))
        .collect();
    let import_lines: Vec<&&str> = progress
        .iter()
        .filter(|l| l.contains("pass=\"import\"") && l.contains("member=\"users.ndjson\""))
        .collect();
    assert_eq!(
        import_lines.len(),
        3,
        "one import line per batch of users:\n{logs}"
    );
    let batch = RESTORE_USER_BATCH;
    for (line, records) in import_lines.iter().zip([batch, 2 * batch, 2 * batch + 7]) {
        assert!(line.contains(&format!("records={records}")), "{line}");
        assert!(line.contains("rate_per_s="), "{line}");
        assert!(line.contains("elapsed_s="), "{line}");
    }
    assert!(
        progress.iter().any(|l| l.contains("pass=\"check\"")),
        "the check pass logs its progress too:\n{logs}"
    );
    for pass in ["check", "import"] {
        assert!(
            logs.lines().any(|l| l.contains("restore pass done")
                && l.contains(&format!("pass=\"{pass}\""))
                && l.contains(&format!("records={n}"))),
            "the {pass} pass logs its totals:\n{logs}"
        );
    }
    assert!(
        !logs.contains("@example.com"),
        "a progress line names no user:\n{logs}"
    );
}

#[test]
fn a_repeated_email_in_the_archive_is_skipped_and_reported() {
    let mut lines: Vec<String> = (0..5).map(numbered_user_line).collect();
    let mut repeat: serde_json::Value = serde_json::from_str(&numbered_user_line(9)).expect("json");
    repeat["email"] = serde_json::json!("user00002@example.com");
    lines.insert(3, repeat.to_string());
    let users: String = lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect();

    for mode in [RestoreMode::Skip, RestoreMode::Overwrite] {
        let rig = make_rig();
        let (report, realm, _) = restore_users(&rig, &users, mode);

        assert_eq!(report.users.created, 5);
        assert_eq!(report.users.skipped, 1);
        assert_eq!(report.users.errored, 0);
        assert_eq!(report.conflicts.len(), 1, "{:?}", report.conflicts);
        assert_eq!(report.conflicts[0].entity_type, "user");
        assert_eq!(report.conflicts[0].identifier, "user00002@example.com");
        assert_eq!(report.conflicts[0].reason, "email already exists");
        let kept = rig
            .identity
            .get_user_by_email(&realm, "user00002@example.com")
            .expect("get")
            .expect("stored");
        assert_eq!(
            kept.id().as_uuid().to_string(),
            "00000000-0000-0000-0001-000000000002",
            "the first line with the email is kept"
        );
    }
}

#[test]
fn an_invalid_user_line_is_counted_and_the_rest_of_its_batch_restored() {
    let rig = make_rig();
    let mut lines: Vec<String> = (0..4).map(numbered_user_line).collect();
    let mut invalid: serde_json::Value =
        serde_json::from_str(&numbered_user_line(7)).expect("json");
    invalid["email"] = serde_json::json!("not-an-email");
    lines.insert(2, invalid.to_string());
    let users: String = lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect();

    let (report, realm, _) = restore_users(&rig, &users, RestoreMode::Skip);

    assert_eq!(report.users.created, 4);
    assert_eq!(report.users.errored, 1);
    for i in 0..4 {
        let email = format!("user{i:05}@example.com");
        assert!(
            rig.identity
                .get_user_by_email(&realm, &email)
                .expect("get")
                .is_some(),
            "{email} is restored"
        );
    }
}
#[test]
fn a_user_line_with_the_credential_of_another_user_is_refused() {
    let line: BackupUserLine = serde_json::from_value(serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "email": "alice@example.com",
        "display_name": "Alice",
        "first_name": "Alice",
        "last_name": "",
        "status": "Active",
        "created_at": 0,
        "updated_at": 0,
        "credential": {
            "user_id": "user_00000000-0000-0000-0000-000000000002",
            "phc_string": "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"
        }
    }))
    .expect("parse line");
    let credential = line.credential.expect("credential parsed");

    let err = credential
        .into_raw(&line.user)
        .expect_err("the credential of another user must be refused");

    assert!(err.to_string().contains("another user"), "got {err}");
}

#[test]
fn a_user_line_keeps_its_own_credential() {
    for owner in [
        "00000000-0000-0000-0000-000000000001",
        "user_00000000-0000-0000-0000-000000000001",
    ] {
        let line: BackupUserLine = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "email": "alice@example.com",
            "display_name": "Alice",
            "first_name": "Alice",
            "last_name": "",
            "status": "Active",
            "created_at": 0,
            "updated_at": 0,
            "credential": { "user_id": owner, "phc_string": "$argon2id$x", "created_at_micros": 7 }
        }))
        .expect("parse line");
        let credential = line.credential.expect("credential parsed");

        let raw = credential.into_raw(&line.user).expect("own credential");

        assert_eq!(raw.phc_string, "$argon2id$x");
        assert_eq!(raw.created_at_micros, Some(7));
    }
}

#[test]
fn a_restored_user_is_in_the_user_lists() {
    let rig = make_rig();
    let archives = TempDir::new().expect("tmpdir");
    let archive = make_test_archive(&archives, "lists", "11111111-1111-1111-1111-111111111111");
    let reader = BackupArchive::open(&archive).expect("open");
    let report = importer(&rig)
        .import_realm("lists", &reader, &opts_with_passphrase())
        .expect("import");
    assert!(report.users.created > 0, "{report:?}");

    let missing = crate::identity::migration::realm_with_unlisted_users(&*rig.storage);
    assert_eq!(missing.expect("read the store"), None);
}

#[test]
fn a_restore_names_the_user_whose_password_the_server_refuses_to_verify() {
    let user = |i: u32, hash: &str| {
        let mut line: serde_json::Value =
            serde_json::from_str(&numbered_user_line(i)).expect("user");
        line["credential"] = serde_json::json!({ "user_id": line["id"], "phc_string": hash });
        format!("{line}\n")
    };
    let digest = "A".repeat(43);
    let costly = format!("$argon2id$v=19$m=4194304,t=100,p=1$c29tZXNhbHQ${digest}");
    let normal = format!("$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ${digest}");
    let above_the_import_limit = [
        format!("$argon2id$v=19$m=262144,t=4,p=1$c29tZXNhbHQ${digest}"),
        format!("$scrypt$ln=18,r=8,p=1$c29tZXNhbHQ${digest}"),
        format!("$pbkdf2-sha256$i=1500000$c29tZXNhbHQ${digest}"),
        format!("$2b$14${}", "u".repeat(53)),
    ];
    let mut lines = user(1, &costly) + &user(2, &normal);
    for (i, hash) in (3..).zip(&above_the_import_limit) {
        lines += &user(i, hash);
    }
    let rig = make_rig();

    let (report, realm, _) = restore_users(&rig, &lines, RestoreMode::Skip);

    assert_eq!((report.users.created, report.users.errored), (6, 0));
    let listed: Vec<_> = report
        .conflicts
        .iter()
        .filter(|c| c.entity_type == "password")
        .collect();
    assert_eq!(listed.len(), 1, "{:?}", report.conflicts);
    assert_eq!(listed[0].identifier, "user00001@example.com");
    assert!(
        listed[0].reason.contains("must reset"),
        "{}",
        listed[0].reason
    );
    let realm = rig
        .identity
        .get_realm(&realm)
        .expect("read")
        .expect("realm");
    assert_eq!(realm.status(), crate::identity::RealmStatus::Active);
}
