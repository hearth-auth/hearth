use super::*;

use crate::identity::{DeclaredUser, RequiredAction};

const PASSWORD: &str = "a password of its own";

fn password() -> CleartextPassword {
    CleartextPassword::from_string(PASSWORD.to_string())
}

fn person(email: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: email.to_string(),
        display_name: "Someone".to_string(),
        ..CreateUserRequest::default()
    }
}

#[test]
fn a_user_created_with_a_password_can_use_it() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = engine
        .create_user_with_password(
            &realm,
            &person("ann@example.com"),
            &password(),
            UserStatus::Active,
        )
        .expect("user");
    assert!(engine
        .verify_password(&realm, user.id(), &password())
        .expect("verify"));
}

#[test]
fn a_declared_user_with_a_proven_address_has_nothing_left_to_do() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "declared-users".to_string(),
            config: Some(RealmConfig {
                default_required_actions: vec![RequiredAction::CompleteProfile],
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let password = password();
    let create = |email: &str, email_verified| {
        let declared = DeclaredUser {
            user: person(email),
            password: &password,
            email_verified,
        };
        engine
            .create_declared_user(&realm, &declared, &|_| Ok(()))
            .expect("declared user")
    };

    let proven = create("proven@example.com", true);
    assert_eq!(proven.required_actions(), []);
    assert!(engine
        .verify_password(&realm, proven.id(), &password)
        .expect("verify"));

    let unproven = create("unproven@example.com", false);
    assert_eq!(
        unproven.required_actions(),
        [RequiredAction::CompleteProfile]
    );
}

#[test]
fn a_declared_user_whose_roles_fail_is_not_created() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let password = password();
    let declared = DeclaredUser {
        user: person("ann@example.com"),
        password: &password,
        email_verified: true,
    };
    let refused = engine.create_declared_user(&realm, &declared, &|_| {
        Err(IdentityError::InvalidInput {
            reason: "no role".to_string(),
        })
    });
    assert!(
        matches!(&refused, Err(IdentityError::InvalidInput { reason }) if reason == "no role"),
        "{refused:?}"
    );
    let found = engine
        .get_user_by_email(&realm, "ann@example.com")
        .expect("lookup");
    assert!(found.is_none());
}
