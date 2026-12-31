use super::control_epoch::persisted_epoch;
use super::*;

use crate::core::IdpId;
use crate::identity::{AgentOwner, CreateAgentRequest};

type Row = (Vec<u8>, Vec<u8>);

fn stored(engine: &EmbeddedIdentityEngine, realm: &RealmId, key: &[u8]) -> bool {
    engine.storage.get(realm, key).expect("get").is_some()
}

fn put(engine: &EmbeddedIdentityEngine, realm: &RealmId, (key, value): &Row) {
    engine.storage.put(realm, key, value).expect("put");
}

type RowsOf = fn(&UserId, &IdpId) -> Vec<Row>;

#[test]
fn a_repeated_delete_removes_the_rows_that_a_fault_left_whatever_their_kind() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let connector = IdpId::generate();
    let row = |key: Vec<u8>| (key, b"row".to_vec());
    let kinds: [(&str, RowsOf); 6] = [
        ("credential", |user, _| {
            vec![(keys::encode_credential_key(user), b"row".to_vec())]
        }),
        ("session index", |user, _| {
            vec![(
                keys::encode_user_session(user, &SessionId::generate()),
                Vec::new(),
            )]
        }),
        ("membership", |user, _| {
            vec![(
                keys::encode_membership_by_user(user, &OrganizationId::generate()),
                b"row".to_vec(),
            )]
        }),
        ("provider link", |user, connector| {
            vec![
                (
                    keys::encode_federation_ext_fwd_key(user, connector),
                    b"their-id".to_vec(),
                ),
                (
                    keys::encode_federation_ext_key(connector, "their-id"),
                    b"row".to_vec(),
                ),
            ]
        }),
        ("external id", |user, _| {
            vec![
                (keys::encode_scim_ext_user_fwd_key(user), b"hr-17".to_vec()),
                (keys::encode_scim_ext_user_key("hr-17"), b"row".to_vec()),
            ]
        }),
        ("required-action generation", |user, _| {
            vec![(
                keys::encode_ra_generation(user),
                3u64.to_le_bytes().to_vec(),
            )]
        }),
    ];

    for (kind, rows) in kinds {
        let gone = UserId::generate();
        let other = create_test_user(&engine, &realm);
        let left = rows(&gone, &connector);
        for row in &left {
            put(&engine, &realm, row);
        }
        let raw = (
            keys::encode_user_email(&format!("raw-{gone}@example.com")),
            keys::encode_user_id_value(&gone),
        );
        let legacy = (
            keys::encode_user_email(&format!("legacy-{gone}@example.com")),
            gone.as_uuid().to_string().into_bytes(),
        );
        put(&engine, &realm, &raw);
        put(&engine, &realm, &legacy);

        assert!(
            matches!(
                engine.delete_user(&realm, &gone),
                Err(IdentityError::UserNotFound)
            ),
            "{kind}: the user itself is gone"
        );

        for (key, _) in left.iter().chain([&raw, &legacy]) {
            assert!(
                !stored(&engine, &realm, key),
                "{kind}: {} is left",
                String::from_utf8_lossy(key)
            );
        }
        assert!(
            stored(&engine, &realm, &keys::encode_user_email(other.email())),
            "{kind}: the address of another user stays"
        );
    }

    let nobody = UserId::generate();
    let address = row(keys::encode_user_email("nobody@example.com"));
    let address = (address.0, keys::encode_user_id_value(&nobody));
    put(&engine, &realm, &address);
    assert!(matches!(
        engine.delete_user(&realm, &nobody),
        Err(IdentityError::UserNotFound)
    ));
    assert!(
        stored(&engine, &realm, &address.0),
        "a delete that found no row of the user does not search all addresses"
    );
}

#[test]
fn a_delete_tells_the_other_nodes_only_when_sessions_ended() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let cascade = || {
        let before = persisted_epoch(&engine);
        engine
            .cascade_user_sessions_and_memberships(&realm, user.id())
            .expect("cascade");
        persisted_epoch(&engine) - before
    };
    assert_eq!(cascade(), 0, "no session, no reload");
    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("sign in");
    assert_eq!(cascade(), 1, "a session ended");
}

#[test]
fn only_a_disabled_owner_takes_the_agents_along() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let owner = create_test_user(&engine, &realm);
    let agent = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("agent");
    let cut_off = crate::identity::engine::agent_rows::agent_cut_off_id(agent.id());
    let is_cut_off = || stored(&engine, &realm, &keys::encode_revoked_jti(&cut_off));
    let update = |request: &UpdateUserRequest| {
        engine
            .update_user(&realm, owner.id(), request)
            .expect("update the owner");
    };
    update(&UpdateUserRequest {
        display_name: Some("A new name".to_string()),
        ..UpdateUserRequest::default()
    });
    assert!(!is_cut_off(), "a new name ends no access");
    update(&UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    });
    assert!(is_cut_off(), "the access of the agent ends");
}

#[test]
fn no_way_to_add_a_user_works_in_the_system_realm_or_a_suspended_one() {
    let (_dir, engine, _clock) = setup_engine();
    let request = CreateUserRequest {
        email: "someone@example.com".to_string(),
        display_name: "Someone".to_string(),
        ..CreateUserRequest::default()
    };
    assert!(matches!(
        engine.create_user(&keys::system_realm_id(), &request),
        Err(IdentityError::SystemRealmProtected { .. })
    ));

    let realm = create_test_realm(&engine);
    engine
        .set_realm_suspended(
            &realm,
            true,
            &crate::audit::AuditContext {
                actor: crate::audit::Actor::System,
                metadata: None,
            },
        )
        .expect("suspend");
    assert!(matches!(
        engine.create_user(&realm, &request),
        Err(IdentityError::RealmSuspended)
    ));
}

#[test]
fn a_removal_uses_up_its_turn() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let turn = engine.rbac.operator_turn(&realm).expect("turn");
    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    let (first, second) = (
        create_test_user(&engine, &realm),
        create_test_user(&engine, &realm),
    );

    let rows = engine.rows_of_the_turn(&realm, Some(&turn)).expect("rows");
    assert_eq!(
        rows.conditions,
        [turn.row().clone()],
        "the write must fail when another removal took the turn"
    );
    engine
        .update_user_in_turn(&realm, first.id(), &disable, None, Some(&turn))
        .expect("the first removal");
    assert!(matches!(
        engine.update_user_in_turn(&realm, second.id(), &disable, None, Some(&turn)),
        Err(IdentityError::OperatorTurnTaken)
    ));
    let still = engine
        .get_user(&realm, second.id())
        .expect("get user")
        .expect("the user exists");
    assert_eq!(still.status(), UserStatus::Active);
}
