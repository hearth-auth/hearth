use super::*;
use crate::identity::{RealmStatus, UpdateRealmRequest};

const REALM: &str = "00000000-0000-0000-0000-0000000000a7";
const SLUG: &str = "closed";

fn realm_id() -> RealmId {
    RealmId::new(REALM.parse().expect("uuid"))
}

fn status_of(rig: &TestRig) -> RealmStatus {
    rig.identity
        .get_realm(&realm_id())
        .expect("get realm")
        .expect("realm")
        .status()
}

fn archive_with_status(tmp: &TempDir, status: &str) -> std::path::PathBuf {
    make_archive_of(
        tmp,
        SLUG,
        &serde_json::json!({
            "id": REALM,
            "name": SLUG,
            "status": status,
            "config": {},
            "created_at": 0,
            "updated_at": 0
        }),
        &format!("{}\n", numbered_user_line(1)),
        &[],
        &[],
    )
}

fn start(archive: String) -> RealmRestoreStart {
    RealmRestoreStart {
        run: RestoreRunId::generate(),
        archive,
        status: RealmStatus::Active,
        suspended_before_archive: false,
        created_at: None,
    }
}

fn restore(
    rig: &TestRig,
    path: &std::path::Path,
    mode: RestoreMode,
    dry_run: bool,
) -> Result<ImportReport, BackupError> {
    importer(rig).import_realm(
        SLUG,
        &BackupArchive::open(path).expect("open"),
        &ImportOptions {
            mode,
            dry_run,
            ..opts_with_passphrase()
        },
    )
}

#[test]
fn a_restore_keeps_the_status_of_the_realm() {
    for (archived, expected) in [
        ("Active", RealmStatus::Active),
        ("Suspended", RealmStatus::Suspended),
        ("Archived", RealmStatus::Archived),
        ("DeletingInProgress", RealmStatus::Archived),
    ] {
        let tmp = TempDir::new().expect("tmpdir");
        let rig = make_rig();
        restore(
            &rig,
            &archive_with_status(&tmp, archived),
            RestoreMode::Skip,
            false,
        )
        .expect("restore");
        assert_eq!(status_of(&rig), expected, "archived as {archived}");
    }
}

fn after_a_return_to_the_file(rig: &TestRig) -> RealmStatus {
    let back = UpdateRealmRequest {
        status: Some(RealmStatus::Active),
        only_from_status: Some(RealmStatus::Archived),
        ..Default::default()
    };
    rig.identity.update_realm(&realm_id(), &back).expect("back");
    status_of(rig)
}

fn set_status(rig: &TestRig, status: RealmStatus) {
    let request = UpdateRealmRequest {
        status: Some(status),
        ..Default::default()
    };
    rig.identity
        .update_realm(&realm_id(), &request)
        .expect("set the status");
}

#[test]
fn a_restored_realm_keeps_its_creation_time() {
    for half_restored in [false, true] {
        let tmp = TempDir::new().expect("tmpdir");
        let rig = make_rig();
        if half_restored {
            let other = start("another archive".to_string());
            let request = CreateRealmRequest {
                name: SLUG.to_string(),
                config: None,
            };
            rig.identity
                .import_realm(&request, Some(realm_id()), None, Some(&other))
                .expect("begin");
            rig.identity
                .stop_realm_restore(&realm_id(), other.run)
                .expect("stop");
        }
        let backup = archive_with_status(&tmp, "Active");
        restore(&rig, &backup, RestoreMode::Overwrite, false).expect("restore");
        let realm = rig.identity.get_realm(&realm_id()).expect("get");
        let created_at = realm.expect("realm").created_at();
        assert_eq!(created_at.as_micros(), 0, "half restored: {half_restored}");
    }
}

#[test]
fn a_backup_of_an_archived_realm_keeps_that_it_was_suspended() {
    for (before, expected) in [
        (RealmStatus::Suspended, RealmStatus::Suspended),
        (RealmStatus::Active, RealmStatus::Active),
    ] {
        let tmp = TempDir::new().expect("tmpdir");
        let source = make_rig();
        restore(
            &source,
            &archive_with_status(&tmp, "Active"),
            RestoreMode::Skip,
            false,
        )
        .expect("the realm");
        set_status(&source, before);
        set_status(&source, RealmStatus::Archived);
        let realm = source.identity.get_realm(&realm_id());
        let record = realm.expect("get").expect("realm").without_restore_state();

        let copied = TempDir::new().expect("tmpdir");
        let backup = make_archive_of(
            &copied,
            SLUG,
            &serde_json::to_value(&record).expect("record"),
            &format!("{}\n", numbered_user_line(1)),
            &[],
            &[],
        );
        let target = make_rig();
        restore(&target, &backup, RestoreMode::Skip, false).expect("restore");
        assert_eq!(status_of(&target), RealmStatus::Archived);
        assert_eq!(after_a_return_to_the_file(&target), expected, "{before:?}");
    }
}

#[test]
fn a_realm_that_leaves_the_file_during_its_restore_keeps_the_suspension_of_the_backup() {
    let rig = make_rig();
    let start = RealmRestoreStart {
        status: RealmStatus::Suspended,
        ..start(String::new())
    };
    let request = CreateRealmRequest {
        name: SLUG.to_string(),
        config: None,
    };
    rig.identity
        .import_realm(&request, Some(realm_id()), None, Some(&start))
        .expect("begin");
    set_status(&rig, RealmStatus::Archived);
    rig.identity
        .finish_realm_restore(&realm_id(), start.run)
        .expect("finish");
    assert_eq!(status_of(&rig), RealmStatus::Archived);
    assert_eq!(after_a_return_to_the_file(&rig), RealmStatus::Suspended);
}

#[test]
fn a_backup_keeps_the_suspension_of_an_archived_realm_whose_restore_did_not_finish() {
    for (status, suspended_before_archive, expected) in [
        (RealmStatus::Suspended, false, true),
        (RealmStatus::Archived, true, true),
        (RealmStatus::Active, false, false),
    ] {
        let rig = make_rig();
        let start = RealmRestoreStart {
            status,
            suspended_before_archive,
            ..start(String::new())
        };
        let request = CreateRealmRequest {
            name: SLUG.to_string(),
            config: None,
        };
        rig.identity
            .import_realm(&request, Some(realm_id()), None, Some(&start))
            .expect("begin");
        let backed_up = || {
            let realm = rig.identity.get_realm(&realm_id()).expect("get");
            realm.expect("realm").without_restore_state()
        };
        assert!(!backed_up().suspended_before_archive(), "still suspended");
        set_status(&rig, RealmStatus::Archived);
        assert_eq!(backed_up().suspended_before_archive(), expected);
    }
}

#[test]
fn a_realm_name_that_belongs_to_another_id_is_refused_before_any_write() {
    let tmp = TempDir::new().expect("tmpdir");
    let archive = make_test_archive(&tmp, SLUG, REALM);
    for mode in [
        RestoreMode::Skip,
        RestoreMode::Merge,
        RestoreMode::Overwrite,
    ] {
        for dry_run in [true, false] {
            let rig = make_rig();
            rig.identity
                .create_realm(&CreateRealmRequest {
                    name: SLUG.to_string(),
                    config: None,
                })
                .expect("realm");
            let error = restore(&rig, &archive, mode.clone(), dry_run).expect_err("refused");
            assert!(
                matches!(error, BackupError::RealmNameTaken { .. }),
                "{mode:?}, dry run {dry_run}: {error}"
            );
            let rows = rig
                .storage
                .scan(&realm_id(), &[], &[0xFF; 32])
                .expect("scan");
            assert_eq!(rows.len(), 0);
        }
    }
}

#[test]
fn a_realm_with_a_refused_second_factor_or_revocation_stays_closed() {
    let factor = serde_json::json!({
        "kind": "passkey",
        "user_id": "00000000-0000-0000-0000-000000000001",
        "credential": {
            "credential_id_b64": "not base64!",
            "cose_public_key_b64": "AQID",
            "algorithm": -7,
            "sign_count": 0,
            "discoverable": false,
            "rp_id": "example.com",
            "created_at": 1
        }
    });
    let tmp = TempDir::new().expect("tmpdir");
    let rig = make_rig();
    let refused = make_test_archive_with(
        &tmp,
        SLUG,
        REALM,
        &[("mfa_factors.ndjson", &factor.to_string())],
    );
    let report = restore(&rig, &refused, RestoreMode::Skip, false).expect("restore");
    assert_eq!(report.mfa_factors.errored, 1);
    assert_eq!(status_of(&rig), RealmStatus::Suspended);

    let later = TempDir::new().expect("tmpdir");
    let complete = make_test_archive(&later, SLUG, REALM);
    restore(&rig, &complete, RestoreMode::Overwrite, false).expect("continue the restore");
    assert_eq!(status_of(&rig), RealmStatus::Active);
    let error = restore(&rig, &refused, RestoreMode::Overwrite, false).expect_err("live realm");
    assert!(matches!(error, BackupError::RealmExists { .. }), "{error}");
}

#[test]
fn an_operator_who_sets_the_status_ends_the_restore_state() {
    for status in [RealmStatus::Active, RealmStatus::Suspended] {
        let rig = make_rig();
        let start = start(String::new());
        rig.identity
            .import_realm(
                &CreateRealmRequest {
                    name: SLUG.to_string(),
                    config: None,
                },
                Some(realm_id()),
                None,
                Some(&start),
            )
            .expect("begin");
        assert_eq!(status_of(&rig), RealmStatus::Suspended);
        rig.identity
            .stop_realm_restore(&realm_id(), start.run)
            .expect("stop");
        rig.identity
            .update_realm(
                &realm_id(),
                &UpdateRealmRequest {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .expect("update");
        rig.identity
            .finish_realm_restore(&realm_id(), start.run)
            .expect("finish");
        assert_eq!(status_of(&rig), status);
    }
}

#[test]
fn a_realm_that_is_being_deleted_is_not_a_restore_target() {
    let tmp = TempDir::new().expect("tmpdir");
    let archive = make_test_archive(&tmp, SLUG, REALM);
    let rig = make_rig();
    restore(&rig, &archive, RestoreMode::Skip, false).expect("restore");
    rig.identity
        .update_realm(
            &realm_id(),
            &UpdateRealmRequest {
                status: Some(RealmStatus::DeletingInProgress),
                ..Default::default()
            },
        )
        .expect("mark");
    let error = restore(&rig, &archive, RestoreMode::Skip, false).expect_err("refused");
    assert!(
        matches!(error, BackupError::RealmBeingDeleted { .. }),
        "{error}"
    );
}

#[test]
fn second_factors_and_revocations_come_before_the_users_and_clients_they_limit() {
    let position = |member| {
        RESTORE_ORDER
            .iter()
            .position(|m| *m == member)
            .expect("restored")
    };
    for first in [SECOND_FACTORS_MEMBER, "revocations.ndjson"] {
        for second in ["users.ndjson", "clients.ndjson"] {
            assert!(
                position(first) < position(second),
                "{first} before {second}"
            );
        }
    }
}

#[test]
fn a_user_that_the_unfinished_restore_wrote_gets_the_second_factor_of_the_archive() {
    let factor = serde_json::json!({
        "kind": "totp",
        "user_id": "00000000-0000-0000-0000-000000000001",
        "state": {
            "secret_base32": "JBSWY3DPEHPK3PXP",
            "enabled": true,
            "recovery_code_hashes": [],
            "last_used_step": null,
            "enabled_at": 1
        }
    });
    let tmp = TempDir::new().expect("tmpdir");
    let archive = make_test_archive_with(
        &tmp,
        SLUG,
        REALM,
        &[("mfa_factors.ndjson", &factor.to_string())],
    );
    let rig = make_rig();
    let start = start(archive_fingerprint(
        &BackupArchive::open(&archive).expect("open"),
    ));
    rig.identity
        .import_realm(
            &CreateRealmRequest {
                name: SLUG.to_string(),
                config: None,
            },
            Some(realm_id()),
            None,
            Some(&start),
        )
        .expect("begin");
    let user: ImportUserRequest = serde_json::from_str::<BackupUserLine>(&numbered_user_line(1))
        .expect("line")
        .into_request()
        .expect("request");
    rig.identity
        .import_user(
            &realm_id(),
            &ImportUserRequest {
                id: Some(UserId::new(uuid::Uuid::from_u128(1))),
                email: "alice@example.com".to_string(),
                ..user
            },
        )
        .expect("user of the unfinished restore");
    rig.identity
        .stop_realm_restore(&realm_id(), start.run)
        .expect("stop");

    let report = restore(&rig, &archive, RestoreMode::Overwrite, false).expect("restore");

    assert_eq!((report.users.created, report.users.skipped), (1, 1));
    assert_eq!(status_of(&rig), RealmStatus::Active);
    let alice = rig
        .identity
        .get_user_by_email(&realm_id(), "alice@example.com")
        .expect("read")
        .expect("alice");
    assert!(rig
        .identity
        .mfa_enabled(&realm_id(), alice.id())
        .expect("mfa"));
}
