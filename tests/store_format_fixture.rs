use hearth_test_support::store_format_fixture as fixture;

use std::path::{Path, PathBuf};

use hearth::audit::AuditEngine as _;
use hearth::identity::prelude::*;
use hearth::identity::CleartextPassword;
use hearth::storage::format::{FORMAT_FILE, STORE_FORMAT_VERSION};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture::FIXTURE_DIR)
}

fn manifest() -> fixture::Manifest {
    let text = std::fs::read_to_string(fixture_dir().join(fixture::MANIFEST_FILE))
        .expect("read the fixture manifest");
    serde_json::from_str(&text).expect("parse the fixture manifest")
}

fn copy_of_fixture() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("data");
    std::fs::create_dir(&dir).expect("create data dir");
    for entry in std::fs::read_dir(fixture_dir()).expect("read fixture dir") {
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
    let m = manifest();
    let (realm, users, session) = fixture::ids(&m);
    let (_tmp, dir) = copy_of_fixture();
    let e = fixture::open(&dir, fixture::T0_MICROS + 60_000_000).unwrap_or_else(|err| {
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
