use hearth_test_support::store_format_fixture as fixture;

use std::path::{Path, PathBuf};

use hearth::audit::AuditEngine as _;
use hearth::core::RealmId;
use hearth::identity::prelude::*;
use hearth::identity::CleartextPassword;
use hearth::storage::format::{FORMAT_FILE, STORE_FORMAT_VERSION};

const FORMAT_6_DIR: &str = "tests/fixtures/store-format-6";

const FORMAT_6_MANY_FILES_DIR: &str = "tests/fixtures/store-format-6-many-files";

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture::FIXTURE_DIR)
}

fn manifest() -> fixture::Manifest {
    manifest_of(&fixture_dir())
}

fn manifest_of(dir: &Path) -> fixture::Manifest {
    let text = std::fs::read_to_string(dir.join(fixture::MANIFEST_FILE))
        .expect("read the fixture manifest");
    serde_json::from_str(&text).expect("parse the fixture manifest")
}

fn copy_of_fixture() -> (tempfile::TempDir, PathBuf) {
    copy_of(fixture::FIXTURE_DIR)
}

fn copy_of(fixture_dir: &str) -> (tempfile::TempDir, PathBuf) {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture_dir);
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("data");
    std::fs::create_dir(&dir).expect("create data dir");
    for entry in std::fs::read_dir(fixture_dir).expect("read fixture dir") {
        let entry = entry.expect("entry");
        if entry.file_name() != fixture::MANIFEST_FILE {
            std::fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
        }
    }
    (tmp, dir)
}

#[test]
fn the_fixture_has_this_builds_store_format() {
    let format = std::fs::read_to_string(fixture_dir().join(FORMAT_FILE)).expect("read FORMAT");
    assert_eq!(
        format,
        format!("hearth-store-format {STORE_FORMAT_VERSION}\n"),
        "STORE_FORMAT_VERSION is {STORE_FORMAT_VERSION}, but the fixture has another \
         format: run scripts/regen-store-format-fixture.sh"
    );
    assert_eq!(manifest().store_format, STORE_FORMAT_VERSION);
}

#[test]
fn this_build_reads_the_fixture_store() {
    let (_tmp, dir) = copy_of_fixture();
    assert_fixture_data(&manifest(), &dir);
}

#[test]
fn this_build_reads_a_store_of_the_previous_format_and_upgrades_it() {
    let m = manifest_of(&Path::new(env!("CARGO_MANIFEST_DIR")).join(FORMAT_6_DIR));
    assert_eq!(m.store_format, 6);
    let (_tmp, dir) = copy_of(FORMAT_6_DIR);
    for _ in 0..2 {
        assert_fixture_data(&m, &dir);
        assert_eq!(
            std::fs::read_to_string(dir.join(FORMAT_FILE)).expect("read FORMAT"),
            format!("hearth-store-format {STORE_FORMAT_VERSION}\n")
        );
    }
}

#[test]
fn a_store_of_the_previous_format_with_many_files_keeps_every_row() {
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    let realm = hearth::core::RealmId::new(uuid::Uuid::from_u128(7));
    let mut expected = std::collections::BTreeMap::new();
    for step in 0..1000u32 {
        let value = (step % 5 != 4).then(|| vec![(step % 251) as u8; 100]);
        expected.insert(format!("k{:04}", step * 7 % 150), value);
    }
    assert!(expected.values().any(Option::is_none));

    let (_tmp, dir) = copy_of(FORMAT_6_MANY_FILES_DIR);
    let before = files_of(&dir);
    let looked =
        EmbeddedStorageEngine::look_before_upgrade(&StorageConfig::dev(dir.clone()), |copy| {
            for (key, value) in &expected {
                let row = copy.get(&realm, key.as_bytes()).expect("get");
                assert_eq!(&row, value, "the copy: {key}");
            }
            copy.put(&realm, b"in the copy", b"v").expect("put");
        });
    assert_eq!(looked.expect("look"), Some(()));
    assert_eq!(
        files_of(&dir),
        before,
        "a write to the copy reached the store"
    );
    for start in 1..=3 {
        let mut config = StorageConfig::dev(dir.clone());
        config.compaction.merge_min = 2;
        let engine = EmbeddedStorageEngine::open(config).expect("open");
        for (key, value) in &expected {
            assert_eq!(
                &engine.get(&realm, key.as_bytes()).expect("get"),
                value,
                "start {start}: {key}"
            );
        }
        if start == 1 {
            engine.compact_partial().expect("compact");
        } else {
            engine.compact_ssts(2).expect("compact");
        }
    }
}

fn assert_fixture_data(m: &fixture::Manifest, dir: &Path) {
    let (realm, users, session) = fixture::ids(m);
    let e = fixture::open(dir, fixture::T0_MICROS + 60_000_000).unwrap_or_else(|err| {
        panic!(
            "this build cannot open the fixture store: {err}. If the on-disk format changed, \
             bump STORE_FORMAT_VERSION and run scripts/regen-store-format-fixture.sh"
        )
    });

    assert!(
        e.identity.get_realm(&realm).expect("get realm").is_some(),
        "the fixture realm is missing"
    );
    for (email, id) in &users {
        let user = e
            .identity
            .get_user_by_email(&realm, email)
            .expect("get user")
            .unwrap_or_else(|| panic!("user {email} is missing"));
        assert_eq!(user.id(), id, "user {email} has another id");
        assert!(
            e.identity
                .verify_password(
                    &realm,
                    id,
                    &CleartextPassword::from_string(fixture::PASSWORD.to_string())
                )
                .expect("verify password"),
            "the password of {email} does not verify"
        );
    }
    let listed = e
        .identity
        .list_users(&realm, &hearth::core::PageRequest::new(0, 1))
        .expect("list users");
    assert_eq!(
        listed.total,
        users.len() as u64,
        "the kept user count is wrong"
    );
    let sorted = e
        .identity
        .search_users(
            &realm,
            "",
            &hearth::core::PageRequest::new(0, 100),
            Some(hearth::identity::search::UserSortField::Name),
            hearth::identity::search::SortDir::Desc,
        )
        .expect("sorted list");
    assert_eq!(
        sorted.items.len(),
        users.len(),
        "a sorted list misses users of the store"
    );
    let s = e
        .identity
        .get_session(&realm, &session)
        .expect("get session")
        .expect("the session (written to the WAL) is missing");
    assert_eq!(s.user_id(), &users[1].1);
    let live = e
        .identity
        .list_sessions_by_realm(&realm, &hearth::core::PageRequest::new(0, 10))
        .expect("list sessions");
    assert_eq!(live.total, 1, "the kept live-session count is wrong");
    assert_eq!(
        live.items
            .iter()
            .map(|s| s.id().clone())
            .collect::<Vec<_>>(),
        vec![session.clone()],
        "the realm session list misses the session of the store"
    );

    assert_eq!(
        fixture::permissions(e.rbac.as_ref(), &realm, &users[0].1).expect("permissions"),
        m.admin_permissions,
        "the admin's permissions changed"
    );
    assert_eq!(
        fixture::kids(e.identity.as_ref(), &realm).expect("kids"),
        m.kids,
        "the realm signing keys changed"
    );
    assert_eq!(
        e.audit.count_events(&realm).expect("count"),
        m.audit_events,
        "the audit event count changed"
    );
    assert!(
        e.audit
            .verify_integrity(&realm, None, None)
            .expect("verify the audit chain"),
        "the audit chain of the fixture does not verify"
    );
}

#[test]
fn the_fixture_store_holds_one_search_outbox_entry_per_user() {
    let m = manifest();
    let (realm, users, _session) = fixture::ids(&m);
    let (_tmp, dir) = copy_of_fixture();
    let e = fixture::open(&dir, fixture::T0_MICROS + 60_000_000).expect("open the fixture");
    let merges = [0, 1].map(|_| {
        e.identity
            .merge_search_index(&realm, 1_024)
            .expect("merge search index")
    });
    assert_eq!(merges, [users.len(), 0], "one search outbox entry per user");
}

#[test]
fn the_fixture_session_is_in_the_created_time_index() {
    use hearth::identity::search::{SessionPageCursor, SessionStatusFilter, SortDir};
    let m = manifest();
    let (realm, _users, session) = fixture::ids(&m);
    let (_tmp, dir) = copy_of_fixture();
    let e = fixture::open(&dir, fixture::T0_MICROS + 60_000_000).expect("open the fixture");
    for sort in [SortDir::Asc, SortDir::Desc] {
        let page = e
            .identity
            .session_page_by_cursor(
                &realm,
                sort,
                SessionStatusFilter::All,
                &SessionPageCursor::First,
                10,
            )
            .expect("session page");
        let ids: Vec<_> = page.sessions.iter().map(|s| s.id().clone()).collect();
        assert_eq!(ids, vec![session.clone()], "{sort:?}");
        assert_eq!(page.total, 1);
    }
}

#[test]
fn a_store_with_another_format_is_refused() {
    let (_tmp, dir) = copy_of_fixture();
    let other = STORE_FORMAT_VERSION + 1;
    std::fs::write(
        dir.join(FORMAT_FILE),
        format!("hearth-store-format {other}\n"),
    )
    .expect("write FORMAT");
    let Err(err) = fixture::open(&dir, fixture::T0_MICROS) else {
        panic!("a store of format {other} must be refused");
    };
    assert!(
        err.contains(&format!("store format {STORE_FORMAT_VERSION}")),
        "the error must name the supported format: {err}"
    );
}

#[test]
fn a_store_without_its_format_file_is_refused_and_left_unchanged() {
    let (_tmp, dir) = copy_of_fixture();
    std::fs::remove_file(dir.join(FORMAT_FILE)).expect("remove FORMAT");
    let wal_before = std::fs::read(dir.join("hearth.wal")).expect("read WAL");

    for attempt in 1..=2 {
        let Err(err) = fixture::open(&dir, fixture::T0_MICROS) else {
            panic!("start {attempt}: a store without FORMAT must be refused");
        };
        assert!(
            err.contains("no FORMAT file"),
            "start {attempt}: the error must name the cause: {err}"
        );
    }
    assert!(!dir.join(FORMAT_FILE).exists());
    assert_eq!(
        std::fs::read(dir.join("hearth.wal")).expect("read WAL"),
        wal_before
    );
}

fn files_of(dir: &Path) -> std::collections::BTreeMap<std::ffi::OsString, Vec<u8>> {
    std::fs::read_dir(dir)
        .expect("read data dir")
        .map(|entry| entry.expect("entry"))
        .filter(|entry| entry.file_name() != "LOCK")
        .map(|entry| {
            let bytes = std::fs::read(entry.path()).expect("read");
            (entry.file_name(), bytes)
        })
        .collect()
}

fn realm_missing_from_the_lists(dir: &Path) -> Option<Option<RealmId>> {
    use hearth::identity::migration::realm_with_unlisted_users;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig};

    let config = StorageConfig::dev(dir.to_path_buf());
    let before = files_of(dir);
    let found = EmbeddedStorageEngine::look_before_upgrade(&config, |store| {
        realm_with_unlisted_users(store).expect("read the copy")
    });
    assert_eq!(files_of(dir), before, "the look changed the data directory");
    found.expect("look")
}

fn store_with_users_missing_from_the_lists() -> (tempfile::TempDir, PathBuf, RealmId) {
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    let m = manifest_of(&Path::new(env!("CARGO_MANIFEST_DIR")).join(FORMAT_6_DIR));
    let realm = RealmId::new(m.realm_id);
    let (tmp, dir) = copy_of(FORMAT_6_DIR);
    {
        let store = EmbeddedStorageEngine::open(StorageConfig::dev(dir.clone())).expect("open");
        let listed = store
            .scan_keys(&realm, b"usr:sort:", b"usr:sort;")
            .expect("list rows");
        assert!(!listed.is_empty(), "the fixture has users in the lists");
        for key in &listed {
            store.delete(&realm, key).expect("remove a list row");
        }
    }
    assert_eq!(
        realm_missing_from_the_lists(&dir),
        None,
        "this release's own format needs no look"
    );
    std::fs::remove_file(dir.join("MANIFEST")).expect("back to format 6");
    std::fs::write(dir.join(FORMAT_FILE), "hearth-store-format 6\n").expect("write FORMAT");
    (tmp, dir, realm)
}

#[test]
fn users_missing_from_the_lists_are_found_before_anything_is_changed() {
    for fixture_dir in [FORMAT_6_DIR, FORMAT_6_MANY_FILES_DIR] {
        let (_tmp, dir) = copy_of(fixture_dir);
        assert_eq!(realm_missing_from_the_lists(&dir), Some(None));
    }

    let (_tmp, dir, realm) = store_with_users_missing_from_the_lists();
    assert_eq!(realm_missing_from_the_lists(&dir), Some(Some(realm)));
}

#[test]
fn no_command_upgrades_a_store_whose_user_lists_are_incomplete() {
    let (tmp, dir, realm) = store_with_users_missing_from_the_lists();
    let host_key = std::fs::read(dir.join("hearth.host_key")).expect("host key");
    let [first, second] = [8..24, 24..40].map(|half| {
        let bytes: [u8; 16] = host_key[half].try_into().expect("half a key");
        format!("{:032x}", u128::from_be_bytes(bytes))
    });
    let master_key = first + &second;
    let input = tmp.path().join("input.json");
    std::fs::write(
        &input,
        r#"{"realm":"imported","tenant":{"name":"imported"},"users":[]}"#,
    )
    .expect("input");
    let input = input.to_str().expect("utf-8 path");
    let archive = tmp.path().join("out.hearth-backup");
    let archive = archive.to_str().expect("utf-8 path");
    let pepper = tmp.path().join("pepper.yaml");
    let key = "01".repeat(32);
    std::fs::write(
        &pepper,
        format!("security:\n  password:\n    pepper: {{version: 1, key_hex: \"{key}\"}}\n"),
    )
    .expect("config");
    let pepper = pepper.to_str().expect("utf-8 path");
    let before = files_of(&dir);

    for args in [
        vec!["backup", "create", "--output", archive],
        vec!["migrate", "keycloak", "--file", input],
        vec!["migrate", "auth0", "--file", input],
        vec!["migrate", "rotate-pepper", "--config", pepper],
        vec!["rbac", "orphans", "list"],
        vec!["rbac", "orphans", "purge"],
        vec!["admin", "token", "--user", "ops@example.com"],
        vec!["admin", "create", "--user", "ops@example.com"],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(&args)
            .arg("--data-dir")
            .arg(&dir)
            .env_remove("HEARTH_KEK")
            .env("HEARTH_MASTER_KEY", &master_key)
            .output()
            .expect("run hearth");
        let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        assert!(!out.status.success(), "{args:?}: {said}");
        assert!(
            said.contains(&realm.as_uuid().to_string()) && said.contains("nothing was changed"),
            "{args:?}: {said}"
        );
        assert_eq!(
            files_of(&dir),
            before,
            "{args:?} changed the data directory"
        );
    }
}

#[test]
fn a_failed_look_names_the_data_directory_and_not_the_copy() {
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig};

    let failure = |dir: &Path| {
        let config = StorageConfig::dev(dir.to_path_buf());
        let looked = EmbeddedStorageEngine::look_before_upgrade(&config, |_| ());
        looked.expect_err("must fail").to_string()
    };
    let (_tmp, dir) = copy_of(FORMAT_6_DIR);
    let key_file = dir.join("hearth.keys");
    std::fs::remove_file(&key_file).expect("lose the key file");
    let message = failure(&dir);
    assert!(message.contains(&*key_file.to_string_lossy()), "{message}");
    assert!(!message.contains("upgrade-check"), "{message}");

    let (_tmp, dir) = copy_of(FORMAT_6_DIR);
    std::fs::write(dir.join("upgrade-check"), "mine").expect("a file of that name");
    let message = failure(&dir);
    assert!(message.contains(&*dir.to_string_lossy()), "{message}");
    assert!(
        message.contains("could not remove 'upgrade-check'"),
        "{message}"
    );
}

#[test]
fn a_copy_that_a_crash_left_behind_does_not_stop_the_next_look() {
    let (_tmp, dir) = copy_of(FORMAT_6_DIR);
    std::fs::create_dir(dir.join("upgrade-check")).expect("create");
    std::fs::write(dir.join("upgrade-check/hearth.wal"), b"half a copy").expect("write");
    let config = hearth::storage::StorageConfig::dev(dir.clone());

    let looked = hearth::storage::EmbeddedStorageEngine::look_before_upgrade(&config, |_| ());

    assert_eq!(looked.expect("look"), Some(()));
    assert!(!dir.join("upgrade-check").exists());

    drop(hearth::storage::EmbeddedStorageEngine::open(config.clone()).expect("upgrade"));
    std::fs::create_dir(dir.join("upgrade-check")).expect("create");
    let looked = hearth::storage::EmbeddedStorageEngine::look_before_upgrade(&config, |_| ());
    assert_eq!(looked.expect("look"), None, "the format is the current one");
    assert!(!dir.join("upgrade-check").exists());
}

#[cfg(unix)]
#[test]
fn the_copy_of_the_key_file_has_the_rights_of_the_original() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_tmp, dir) = copy_of(FORMAT_6_DIR);
    let keys = dir.join("hearth.keys");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let config = hearth::storage::StorageConfig::dev(dir.clone());

    let mode = hearth::storage::EmbeddedStorageEngine::look_before_upgrade(&config, |store| {
        assert_ne!(store.data_dir(), dir);
        let copy = std::fs::metadata(store.data_dir().join("hearth.keys")).expect("key file");
        copy.permissions().mode() & 0o777
    });

    assert_eq!(mode.expect("look"), Some(0o600));
}

#[test]
fn a_data_directory_in_use_is_not_copied() {
    let (_tmp, dir) = copy_of(FORMAT_6_DIR);
    let lock = std::fs::File::create(dir.join("LOCK")).expect("lock file");
    fs2::FileExt::try_lock_exclusive(&lock).expect("lock");
    let config = hearth::storage::StorageConfig::dev(dir.clone());

    let looked = hearth::storage::EmbeddedStorageEngine::look_before_upgrade(&config, |_| ());

    assert!(
        matches!(
            looked,
            Err(hearth::storage::StorageError::AlreadyLocked { .. })
        ),
        "{looked:?}"
    );
}
