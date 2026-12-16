use super::*;

fn create_scim_user(engine: &EmbeddedIdentityEngine, realm: &RealmId, email: &str) -> UserId {
    engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Alice".to_string(),
                first_name: "Alice".to_string(),
                last_name: "Example".to_string(),
                attributes: Default::default(),
            },
        )
        .expect("create")
        .id()
        .clone()
}

#[test]
fn scim_external_id_set_and_find_roundtrip() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r1".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");

    engine
        .set_scim_external_id(realm.id(), &user, "okta-abc")
        .expect("set");
    let found = engine
        .find_user_by_scim_external_id(realm.id(), "okta-abc")
        .expect("find")
        .expect("some");
    assert_eq!(found.id(), &user);
    let ext = engine
        .get_scim_external_id(realm.id(), &user)
        .expect("get")
        .expect("some");
    assert_eq!(ext, "okta-abc");
}

#[test]
fn scim_external_id_duplicate_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r2".to_string(),
            config: None,
        })
        .expect("create realm");
    let alice = create_scim_user(&engine, realm.id(), "a@x.com");
    let bob = create_scim_user(&engine, realm.id(), "b@x.com");

    engine
        .set_scim_external_id(realm.id(), &alice, "okta-abc")
        .expect("set alice");
    let err = engine
        .set_scim_external_id(realm.id(), &bob, "okta-abc")
        .expect_err("bob collision");
    assert!(matches!(err, IdentityError::DuplicateScimExternalId));
}

#[test]
fn scim_external_id_reassigning_same_user_succeeds() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r3".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");

    engine
        .set_scim_external_id(realm.id(), &user, "v1")
        .expect("v1");
    engine
        .set_scim_external_id(realm.id(), &user, "v2")
        .expect("v2");
    assert!(engine
        .find_user_by_scim_external_id(realm.id(), "v1")
        .expect("find v1")
        .is_none());
    let via_v2 = engine
        .find_user_by_scim_external_id(realm.id(), "v2")
        .expect("find v2");
    assert!(via_v2.is_some());
}

#[test]
fn scim_clear_external_id_is_idempotent() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r4".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");

    engine
        .clear_scim_external_id(realm.id(), &user)
        .expect("clear empty");

    engine
        .set_scim_external_id(realm.id(), &user, "okta-abc")
        .expect("set");
    engine
        .clear_scim_external_id(realm.id(), &user)
        .expect("clear");
    engine
        .clear_scim_external_id(realm.id(), &user)
        .expect("clear again");
    assert!(engine
        .find_user_by_scim_external_id(realm.id(), "okta-abc")
        .expect("find")
        .is_none());
}

#[test]
fn scim_external_id_cascades_on_delete_user() {
    let (_dir, engine, clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-r5".to_string(),
            config: None,
        })
        .expect("create realm");
    let user = create_scim_user(&engine, realm.id(), "a@x.com");
    engine
        .set_scim_external_id(realm.id(), &user, "okta-abc")
        .expect("set");
    engine.delete_user(realm.id(), &user).expect("delete");
    assert!(engine
        .find_user_by_scim_external_id(realm.id(), "okta-abc")
        .expect("find")
        .is_none());
    clock.advance(91 * 24 * 60 * 60 * 1_000_000);
    let reborn = create_scim_user(&engine, realm.id(), "a@x.com");
    engine
        .set_scim_external_id(realm.id(), &reborn, "okta-abc")
        .expect("reuse");
}

#[test]
fn scim_external_id_realm_isolated() {
    let (_dir, engine, _clock) = setup_engine();
    let r1 = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-ra".to_string(),
            config: None,
        })
        .expect("create r1");
    let r2 = engine
        .create_realm(&CreateRealmRequest {
            name: "scim-rb".to_string(),
            config: None,
        })
        .expect("create r2");
    let u1 = create_scim_user(&engine, r1.id(), "a@x.com");
    let u2 = create_scim_user(&engine, r2.id(), "a@x.com");
    engine
        .set_scim_external_id(r1.id(), &u1, "same-id")
        .expect("r1");
    engine
        .set_scim_external_id(r2.id(), &u2, "same-id")
        .expect("r2");
    assert_eq!(
        engine
            .find_user_by_scim_external_id(r1.id(), "same-id")
            .expect("find r1")
            .expect("some")
            .id(),
        &u1
    );
    assert_eq!(
        engine
            .find_user_by_scim_external_id(r2.id(), "same-id")
            .expect("find r2")
            .expect("some")
            .id(),
        &u2
    );
}
