use super::realm_move::{Portal, NEVER};
use super::*;

use std::sync::atomic::Ordering;

use crate::identity::migration::{KeycloakImporter, MigrationError};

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

        let second = importer.import_realm(&export, None);

        if live.is_some() {
            let refused = Err::<(), _>(MigrationError::Identity(IdentityError::DuplicateRealmName));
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
        let users = portal
            .engine
            .list_users(realm.id(), &crate::core::PageRequest::new(0, 10));
        assert_eq!(users.expect("users").total, 2, "{when}");
        let unfinished = portal.engine.get_realm_by_name("acme-unfinished-import");
        assert!(unfinished.expect("read").is_none(), "{when}");
    }
    assert!(interrupted > 10, "only {interrupted} runs were interrupted");
}
