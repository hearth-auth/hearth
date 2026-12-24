use super::*;

fn second_user(portal: &Portal) -> UserId {
    let request = CreateUserRequest {
        email: "bob@example.com".to_string(),
        display_name: "Bob".to_string(),
        ..Default::default()
    };
    let bob = portal.engine.create_user(&portal.source, &request);
    bob.expect("user").id().clone()
}

#[test]
fn a_move_out_of_a_realm_in_use_is_refused_and_a_copy_is_not() {
    let portal = Portal::new();

    let refused = portal.round(&portal.destination, true, None);

    let refused = refused.expect_err("the source is active").to_string();
    for part in ["in use", "/suspend", "hearth config reload"] {
        assert!(refused.contains(part), "{part}: {refused}");
    }
    assert!(portal.in_source() && !portal.arrived());
    let copy = portal.round(&portal.destination, false, None);
    assert_eq!(copy.expect("copy").migrated, 1);
    assert!(portal.in_source() && portal.arrived());
}

#[test]
fn a_move_needs_two_realms_and_an_active_destination() {
    let portal = Portal::new();
    let refusal = |destination: &RealmId| {
        let refused = portal.round(destination, false, None);
        refused.expect_err("refused").to_string()
    };
    assert!(refusal(&portal.source).contains("the same realm"));
    assert!(refusal(&keys::system_realm_id()).contains("operator accounts"));
    assert!(refusal(&RealmId::new(uuid::Uuid::new_v4())).contains("does not exist"));
    let suspend = crate::identity::UpdateRealmRequest {
        status: Some(RealmStatus::Suspended),
        ..Default::default()
    };
    portal
        .engine
        .update_realm(&portal.destination, &suspend)
        .expect("suspend");
    assert!(refusal(&portal.destination).contains("not active"));
    assert!(portal.in_source() && !portal.arrived());
}

#[test]
fn a_realm_that_is_resumed_between_two_rounds_stops_the_move() {
    let portal = Portal::new();
    let bob = second_user(&portal);
    portal.set_source(RealmStatus::Suspended);
    let first = portal
        .round(&portal.destination, true, None)
        .expect("round");
    assert_eq!(
        (first.migrated, first.next.is_some()),
        (1, true),
        "{first:?}"
    );

    portal.set_source(RealmStatus::Active);
    let second = portal.round(&portal.destination, true, first.next.clone());

    let refused = second.expect_err("the source is active again").to_string();
    assert!(refused.contains("in use"), "{refused}");
    let in_realm = |realm: &RealmId| {
        let users = [&portal.user, &bob].map(|id| portal.engine.get_user(realm, id));
        let found = users.into_iter().filter(|user| {
            let user = user.as_ref().expect("read");
            user.is_some()
        });
        found.count()
    };
    assert_eq!(
        (in_realm(&portal.source), in_realm(&portal.destination)),
        (1, 1)
    );

    portal.set_source(RealmStatus::Suspended);
    let third = portal
        .round(&portal.destination, true, None)
        .expect("round");
    assert_eq!(third.migrated, 1);
    assert_eq!(
        (in_realm(&portal.source), in_realm(&portal.destination)),
        (0, 2)
    );
}

#[test]
fn a_realm_that_is_resumed_during_the_copy_of_a_user_keeps_that_user() {
    let mut stopped = 0;
    for write in 0.. {
        let portal = Portal::with_every_access();
        let key = keys::encode_realm_id(&portal.source);
        let system = keys::system_realm_id();
        let active = portal.storage.get(&system, &key).expect("read");
        let active = active.expect("realm row");
        portal.set_source(RealmStatus::Suspended);
        portal.storage.arm(NEVER, true);
        *portal.storage.planted.lock().expect("planted") = Some((write, system, key, active));

        let report = portal
            .round(&portal.destination, true, None)
            .expect("round");

        let when = format!("resumed at write {write}: {report:?}");
        if portal.storage.writes.load(Ordering::SeqCst) <= write {
            break;
        }
        assert_ne!(portal.in_source(), portal.arrived(), "{when}");
        if portal.in_source() {
            stopped += 1;
            assert!(report.failed_users[0].contains("in use"), "{when}");
        }
    }
    assert!(stopped > 5, "only {stopped} moves were stopped");
}

#[test]
fn an_address_that_somebody_takes_during_the_copy_stays_with_them() {
    let mut met = 0;
    for write in 0..12 {
        let portal = Portal::with_every_access();
        portal.set_source(RealmStatus::Suspended);
        portal.storage.arm(NEVER, true);
        let key = keys::encode_user_email("alice@example.com");
        let another = uuid::Uuid::new_v4().as_bytes().to_vec();
        let row = (
            write,
            portal.destination.clone(),
            key.clone(),
            another.clone(),
        );
        *portal.storage.planted.lock().expect("planted") = Some(row);

        let report = portal
            .round(&portal.destination, true, None)
            .expect("round");

        if portal.arrived() {
            continue;
        }
        met += 1;
        let left = report.failed + report.skipped;
        assert_eq!((report.migrated, left), (0, 1), "{write}: {report:?}");
        let kept = portal.storage.get(&portal.destination, &key).expect("read");
        assert_eq!(kept, Some(another), "{write}");
        assert!(portal.in_source(), "{write}");
    }
    assert!(met > 1, "met {met}");
}

#[test]
fn a_copy_that_runs_again_makes_no_second_copy_and_brings_back_a_deleted_one() {
    let portal = Portal::new();
    for _ in 0..2 {
        let copy = portal.migrate(&portal.destination, false).expect("copy");
        assert_eq!((copy.migrated, copy.skipped), (1, 0), "{copy:?}");
    }
    portal
        .engine
        .delete_user(&portal.destination, &portal.user)
        .expect("delete the copy");

    let again = portal.migrate(&portal.destination, false).expect("copy");

    assert_eq!((again.migrated, again.failed), (1, 0), "{again:?}");
    assert!(portal.arrived());
    let other = portal.migrate(&portal.other, false).expect("copy");
    assert_eq!(
        other.migrated, 1,
        "a finished copy may go to another realm too"
    );
    assert!(portal.is_complete_in(&portal.other));
}

#[test]
fn a_change_in_the_source_during_the_copy_keeps_the_user_there() {
    let mut kept = 0;
    for write in 0.. {
        let portal = Portal::with_every_access();
        portal.set_source(RealmStatus::Suspended);
        portal.storage.arm(NEVER, true);
        let key = keys::encode_credential_key(&portal.user);
        let changed = b"another password".to_vec();
        let row = (write, portal.source.clone(), key.clone(), changed.clone());
        *portal.storage.planted.lock().expect("planted") = Some(row);

        let report = portal
            .round(&portal.destination, true, None)
            .expect("round");

        let when = format!("changed at write {write}: {report:?}");
        if portal.storage.writes.load(Ordering::SeqCst) <= write {
            break;
        }
        if portal.in_source() {
            kept += 1;
            assert!(!portal.arrived(), "{when}");
            assert!(report.failed_users[0].contains("was changed"), "{when}");
            let password = portal.storage.get(&portal.source, &key).expect("read");
            assert_eq!(password, Some(changed), "{when}");
        }
    }
    assert!(kept > 5, "only {kept} changes were seen");
}

fn update(portal: &Portal, realm: &RealmId, request: &crate::identity::UpdateRealmRequest) {
    let updated = portal.engine.update_realm(realm, request);
    updated.expect("update the realm");
}

fn move_everybody(portal: &Portal, from: &RealmId, to: &RealmId) -> CrossRealmMigrationReport {
    let suspend = crate::identity::UpdateRealmRequest {
        status: Some(RealmStatus::Suspended),
        ..Default::default()
    };
    update(portal, from, &suspend);
    let opts = CrossRealmMigrateOptions {
        move_semantics: true,
        ..CrossRealmMigrateOptions::default()
    };
    let report = portal.engine.move_realm_users(from, to, &opts);
    let activate = crate::identity::UpdateRealmRequest {
        status: Some(RealmStatus::Active),
        ..Default::default()
    };
    update(portal, from, &activate);
    report.expect("move")
}

#[test]
fn a_full_destination_takes_no_more_users_and_the_source_keeps_them() {
    let portal = Portal::new();
    second_user(&portal);
    let mut config = portal
        .engine
        .get_realm(&portal.destination)
        .expect("read")
        .expect("realm")
        .config()
        .clone();
    config.quotas = Some(crate::identity::RealmQuotaConfig {
        max_users: Some(1),
        ..Default::default()
    });
    let limit = crate::identity::UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    update(&portal, &portal.destination, &limit);

    let report = move_everybody(&portal, &portal.source, &portal.destination);

    assert_eq!((report.migrated, report.failed), (1, 1), "{report:?}");
    let [left] = &report.failed_users[..] else {
        panic!("{report:?}");
    };
    assert!(left.contains("quota"), "{left}");
    for realm in [&portal.source, &portal.destination] {
        let users = portal
            .engine
            .list_users(realm, &crate::core::PageRequest::new(0, 10))
            .expect("list");
        assert_eq!(users.items.len(), 1);
    }
}

#[test]
fn users_who_went_to_the_wrong_realm_can_move_back_at_once() {
    let portal = Portal::new();
    move_everybody(&portal, &portal.source, &portal.destination);
    assert!(portal.arrived() && !portal.in_source());

    let back = move_everybody(&portal, &portal.destination, &portal.source);

    assert_eq!((back.migrated, back.failed), (1, 0), "{back:?}");
    assert!(portal.in_source() && !portal.arrived());
}

#[test]
fn a_move_after_a_stopped_copy_is_not_undone_by_the_next_copy() {
    let mut lost = Vec::new();
    for stop in 0..40 {
        let portal = Portal::with_every_access();
        portal.storage.arm(stop, false);
        let _ = portal.round(&portal.destination, false, None);
        portal.storage.arm(NEVER, true);
        let moved = portal.migrate(&portal.destination, true);
        let after_move = (portal.in_source(), portal.arrived());
        let again = portal.round(&portal.destination, false, None);
        if !portal.in_source() && !portal.arrived() {
            lost.push((stop, after_move, format!("{moved:?} {again:?}")));
        }
    }
    assert!(lost.is_empty(), "lost: {lost:#?}");
}

#[test]
fn a_copy_after_a_stopped_move_is_not_replaced_by_the_next_move() {
    let mut lost = Vec::new();
    for stop in 0..40 {
        let portal = Portal::with_every_access();
        portal.set_source(RealmStatus::Suspended);
        portal.storage.arm(stop, false);
        let _ = portal.round(&portal.destination, true, None);
        portal.storage.arm(NEVER, true);
        let copied = portal.round(&portal.destination, false, None);
        if !portal.arrived() || !portal.in_source() {
            continue;
        }
        let new = CleartextPassword::from_string("second-Password-2!".to_string());
        portal
            .engine
            .set_password(&portal.destination, &portal.user, &new)
            .expect("new password in the destination");
        let moved = portal.round(&portal.destination, true, None);
        if copied.is_ok() && !portal.password_works("second-Password-2!") {
            lost.push((stop, format!("{copied:?} {moved:?}")));
        }
    }
    assert!(lost.is_empty(), "lost: {lost:#?}");
}

fn moves_that_stopped_after_the_removal() -> Vec<Portal> {
    let mut stopped = Vec::new();
    for write in 0.. {
        let portal = Portal::with_every_access();
        portal.set_source(RealmStatus::Suspended);
        portal.storage.arm(write, false);
        let _ = portal.round(&portal.destination, true, None);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        if !portal.in_source() {
            stopped.push(portal);
        }
    }
    assert!(!stopped.is_empty(), "no write stops a move at its end");
    stopped
}

#[test]
fn the_next_run_forgets_a_move_that_stopped_at_its_end() {
    for portal in moves_that_stopped_after_the_removal() {
        portal
            .round(&portal.destination, true, None)
            .expect("next run");

        let row = keys::realm_move_copy_key(&portal.user);
        let row = portal.storage.get(&portal.destination, &row);
        assert_eq!(row.expect("read"), None);
        let progress = portal.progress_key();
        let progress = portal.storage.get(&keys::system_realm_id(), &progress);
        assert_eq!(progress.expect("read"), None);
        assert!(portal.arrived());
    }
}

#[test]
fn a_user_who_moved_back_after_a_stopped_move_can_move_again() {
    for portal in moves_that_stopped_after_the_removal() {
        portal.set_source(RealmStatus::Active);
        move_everybody(&portal, &portal.destination, &portal.source);
        assert!(portal.in_source() && !portal.arrived());

        let first = move_everybody(&portal, &portal.source, &portal.destination);
        if first.failed > 0 {
            assert!(first.failed_users[0].contains("run the command again"));
            assert!(portal.in_source());
            move_everybody(&portal, &portal.source, &portal.destination);
        }

        assert!(portal.arrived() && !portal.in_source(), "{first:?}");
    }
}

#[test]
fn a_new_password_is_not_lost_to_the_mark_of_a_stopped_move() {
    for portal in moves_that_stopped_after_the_removal() {
        portal.set_source(RealmStatus::Active);
        move_everybody(&portal, &portal.destination, &portal.source);
        let copy = portal.round(&portal.destination, false, None);
        assert_eq!(copy.expect("copy").migrated, 1);
        portal.set_password("second-Password-2!");

        let report = portal.migrate(&portal.destination, true).expect("report");

        assert!(portal.in_source(), "{report:?}");
        assert_eq!((report.migrated, report.skipped), (0, 1), "{report:?}");
    }
}
