use super::user_write_races::Fixture;
use super::*;

const OLD: &str = "ada@example.com";
const NEW: &str = "ada@new.example.com";

fn status(f: &Fixture, user: &UserId, status: UserStatus) {
    f.engine
        .update_user(
            &f.realm,
            user,
            &UpdateUserRequest {
                status: Some(status),
                ..UpdateUserRequest::default()
            },
        )
        .expect("change the status");
}

fn end_all(engine: &EmbeddedIdentityEngine, realm: &RealmId, user: &UserId) {
    engine
        .revoke_all_user_sessions(realm, user, None)
        .expect("end all sessions");
}

fn address(f: &Fixture, user: &UserId) -> String {
    f.engine
        .get_user(&f.realm, user)
        .expect("read the user")
        .expect("the user")
        .email()
        .to_string()
}

#[test]
fn a_link_that_changes_the_address_ends_with_the_access_it_was_asked_under() {
    type CutOff = fn(&Fixture, &UserId);
    let cut_offs: [(&str, CutOff); 3] = [
        ("all sessions ended", |f, user| {
            end_all(&f.engine, &f.realm, user);
        }),
        ("password set", |f, user| {
            f.engine
                .set_password(
                    &f.realm,
                    user,
                    &CleartextPassword::from_string("correct horse battery staple".into()),
                )
                .expect("set the password");
        }),
        ("disabled and enabled again", |f, user| {
            status(f, user, UserStatus::Disabled);
            status(f, user, UserStatus::Active);
        }),
    ];
    for (way, cut_off) in cut_offs {
        let f = Fixture::new();
        let user = f.create(OLD).expect("user").id().clone();
        let link = f
            .engine
            .initiate_email_change(&f.realm, &user, NEW)
            .expect("ask for the change");

        cut_off(&f, &user);

        assert!(
            matches!(
                f.engine.confirm_email_change(&f.realm, &link),
                Err(IdentityError::EmailChangeTokenInvalid)
            ),
            "{way}"
        );
        assert_eq!(address(&f, &user), OLD, "{way}");
    }
}

#[test]
fn a_cut_off_while_the_address_changes_keeps_the_old_address() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let link = f
        .engine
        .initiate_email_change(&f.realm, &user, NEW)
        .expect("ask for the change");
    let ended = user.clone();
    f.after_reading(keys::encode_user_email(OLD), move |engine, realm| {
        end_all(engine, realm, &ended);
    });

    let changed = f.engine.confirm_email_change(&f.realm, &link);

    f.assert_hook_ran();
    assert!(matches!(
        changed,
        Err(IdentityError::EmailChangeTokenInvalid)
    ));
    assert_eq!(address(&f, &user), OLD);
}

#[test]
fn an_account_that_scim_manages_keeps_its_address() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let link = f
        .engine
        .initiate_email_change(&f.realm, &user, NEW)
        .expect("ask for the change");
    f.engine
        .set_scim_external_id(&f.realm, &user, "directory-1")
        .expect("the directory takes the account over");

    assert!(matches!(
        f.engine.confirm_email_change(&f.realm, &link),
        Err(IdentityError::InvalidInput { .. })
    ));
    assert!(matches!(
        f.engine.initiate_email_change(&f.realm, &user, NEW),
        Err(IdentityError::InvalidInput { .. })
    ));
    assert_eq!(address(&f, &user), OLD);
}
