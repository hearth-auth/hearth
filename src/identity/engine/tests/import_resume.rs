use super::bulk_import::import_request;
use super::realm_move::{Portal, NEVER};
use super::*;

use std::sync::atomic::Ordering;

use crate::identity::migration::{KeycloakImporter, MigrationError};
use crate::identity::types::{RealmRestoreStart, RestoreRunId};

const EXPORT: &str = include_str!("../../../../tests/fixtures/keycloak/realm-export.json");

#[test]
fn an_interrupted_import_is_not_live_and_the_next_run_finishes_it() {
    let export = KeycloakImporter::parse(EXPORT.as_bytes()).expect("parse");
    let mut interrupted = 0;
    for write in 0.. {
        let portal = Portal::new();
        let importer = KeycloakImporter::new(
            Arc::clone(&portal.engine) as Arc<dyn IdentityEngine>,
            Arc::clone(&portal.rbac),
        );
        portal.storage.arm(write, false);
        let first = importer.import_realm(&export, None);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        let when = format!("stopped at write {write}: {first:?}");
        let live = portal.engine.get_realm_by_name("acme").expect("read");
        let live = live.filter(|realm| realm.status() == RealmStatus::Active);

        let second = importer.import_realm(&export, None);

        if live.is_some() {
            let refused = Err::<(), _>(MigrationError::RealmExists {
                name: "acme".to_string(),
            });
            assert_eq!(
                second.map(|_| ()).map_err(|e| e.to_string()),
                refused.map_err(|e| e.to_string()),
                "{when}"
            );
        } else {
            interrupted += 1;
            let report = second.unwrap_or_else(|e| panic!("{when}, then {e}"));
            assert_eq!((report.users_imported, report.failures), (2, 0), "{when}");
            assert_eq!(report.role_assignments_written, 3, "{when}");
        }
        let realm = portal.engine.get_realm_by_name("acme").expect("read");
        let realm = realm.unwrap_or_else(|| panic!("{when}"));
        assert_eq!(realm.status(), RealmStatus::Active, "{when}");
        let users = portal
            .engine
            .list_users(realm.id(), &crate::core::PageRequest::new(0, 10));
        assert_eq!(users.expect("users").total, 2, "{when}");
    }
    assert!(interrupted > 10, "only {interrupted} runs were interrupted");
}

fn importer(portal: &Portal) -> KeycloakImporter {
    KeycloakImporter::new(
        Arc::clone(&portal.engine) as Arc<dyn IdentityEngine>,
        Arc::clone(&portal.rbac),
    )
}

fn realm_with_a_user(portal: &Portal, name: &str, restore: Option<&RealmRestoreStart>) -> RealmId {
    let request = CreateRealmRequest {
        name: name.to_string(),
        config: None,
    };
    let realm = portal.engine.import_realm(&request, None, None, restore);
    let realm = realm.expect("create the realm").id().clone();
    let user = portal
        .engine
        .import_user(&realm, &import_request("kept@example.com"));
    user.expect("user");
    realm
}

fn has_its_user(portal: &Portal, realm: &RealmId) -> bool {
    let user = portal.engine.get_user_by_email(realm, "kept@example.com");
    user.expect("read").is_some()
}

#[test]
fn an_import_deletes_no_realm_because_of_its_name() {
    let export = KeycloakImporter::parse(EXPORT.as_bytes()).expect("parse");
    let portal = Portal::new();
    let named_like_an_import = realm_with_a_user(&portal, "acme-unfinished-import", None);

    importer(&portal)
        .import_realm(&export, None)
        .expect("import");

    assert!(has_its_user(&portal, &named_like_an_import));
}

#[test]
fn an_import_refuses_a_realm_that_it_did_not_leave_unfinished() {
    let export = KeycloakImporter::parse(EXPORT.as_bytes()).expect("parse");
    let restore = RealmRestoreStart {
        run: RestoreRunId::generate(),
        archive: "a backup".to_string(),
        status: RealmStatus::Active,
        suspended_before_archive: false,
        created_at: None,
    };
    for restore in [None, Some(&restore)] {
        let portal = Portal::new();
        let realm = realm_with_a_user(&portal, "acme", restore);

        let refused = importer(&portal).import_realm(&export, None);

        assert!(
            matches!(
                refused,
                Err(MigrationError::RealmExists { ref name }) if name == "acme"
            ),
            "{refused:?}"
        );
        assert!(has_its_user(&portal, &realm));
    }
}

#[test]
fn a_realm_of_an_unfinished_restore_takes_no_changes_that_an_import_makes() {
    let portal = Portal::new();
    let mut restore = RealmRestoreStart {
        run: RestoreRunId::generate(),
        archive: "a backup".to_string(),
        status: RealmStatus::Active,
        suspended_before_archive: false,
        created_at: None,
    };
    for (name, archive, accepted) in [
        ("restored", "a backup", false),
        ("imported", crate::identity::types::IMPORT_MARK, true),
    ] {
        restore.archive = archive.to_string();
        let realm = realm_with_a_user(&portal, name, Some(&restore));
        let organization = CreateOrganizationRequest {
            name: "Engineering".to_string(),
            slug: "engineering".to_string(),
            description: None,
            config: None,
            attributes: BTreeMap::new(),
        };

        let created = portal.engine.create_organization(&realm, &organization);

        if accepted {
            created.expect("organization");
        } else {
            assert!(matches!(created, Err(IdentityError::RealmSuspended)));
        }
    }
}

#[test]
fn an_unfinished_import_is_not_activated_and_can_be_run_again_or_deleted() {
    let export = KeycloakImporter::parse(EXPORT.as_bytes()).expect("parse");
    for delete in [false, true] {
        let portal = Portal::new();
        portal.storage.arm(12, false);
        assert!(importer(&portal).import_realm(&export, None).is_err());
        portal.storage.arm(NEVER, true);
        let engine = &portal.engine;
        let realm = engine.get_realm_by_name("acme").expect("read");
        let realm = realm.expect("the unfinished realm").id().clone();
        let set = |status| {
            let change = UpdateRealmRequest {
                status: Some(status),
                ..UpdateRealmRequest::default()
            };
            engine.update_realm(&realm, &change)
        };

        let activated = set(RealmStatus::Active);

        assert!(
            matches!(activated, Err(IdentityError::RealmImportUnfinished)),
            "{activated:?}"
        );
        let kept = engine.get_realm(&realm).expect("read").expect("realm");
        assert_eq!(kept.status(), RealmStatus::Suspended);
        if delete {
            set(RealmStatus::Archived).expect("archive");
            engine.delete_realm(&realm).expect("delete");
        }
        let report = importer(&portal).import_realm(&export, None);
        assert_eq!(report.expect("import again").users_imported, 2);
        let live = engine.get_realm_by_name("acme").expect("read");
        assert_eq!(live.expect("realm").status(), RealmStatus::Active);
    }
}

#[test]
fn an_unfinished_import_that_an_administrator_suspended_ends_suspended() {
    let export = KeycloakImporter::parse(EXPORT.as_bytes()).expect("parse");
    let mut interrupted_again = 0;
    for write in 0.. {
        let portal = Portal::new();
        portal.storage.arm(12, false);
        assert!(importer(&portal).import_realm(&export, None).is_err());
        portal.storage.arm(NEVER, true);
        let unfinished = || {
            let realm = portal.engine.get_realm_by_name("acme").expect("read");
            realm.map(|realm| realm.id().clone())
        };
        let set = |status| {
            let change = UpdateRealmRequest {
                status: Some(status),
                ..UpdateRealmRequest::default()
            };
            let realm = unfinished().expect("the realm");
            portal.engine.update_realm(&realm, &change)
        };
        set(RealmStatus::Suspended).expect("suspend");

        portal.storage.arm(write, false);
        let second = importer(&portal).import_realm(&export, None);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if second.is_err() {
            if unfinished().is_none() {
                continue;
            }
            interrupted_again += 1;
            let third = importer(&portal).import_realm(&export, None);
            assert_eq!(third.expect("import again").users_imported, 2);
        }

        let realm = portal.engine.get_realm_by_name("acme").expect("read");
        let status = realm.expect("realm").status();
        assert_eq!(status, RealmStatus::Suspended, "stopped at write {write}");
        let opened = set(RealmStatus::Active).expect("unsuspend");
        assert_eq!(opened.status(), RealmStatus::Active);
        if !reached {
            break;
        }
    }
    assert!(interrupted_again > 10, "only {interrupted_again} runs");
}
