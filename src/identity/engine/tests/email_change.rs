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

fn ask(f: &Fixture, user: &UserId, address: &str) -> Result<String, IdentityError> {
    f.engine.initiate_email_change(
        &f.realm,
        user,
        address,
        f.engine.access_generation(&f.realm, user).expect("read"),
    )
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
        let link = ask(&f, &user, NEW).expect("ask for the change");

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
    let link = ask(&f, &user, NEW).expect("ask for the change");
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
    let link = ask(&f, &user, NEW).expect("ask for the change");
    f.engine
        .set_scim_external_id(&f.realm, &user, "directory-1")
        .expect("the directory takes the account over");

    assert!(matches!(
        f.engine.confirm_email_change(&f.realm, &link),
        Err(IdentityError::InvalidInput { .. })
    ));
    assert!(matches!(
        ask(&f, &user, NEW),
        Err(IdentityError::InvalidInput { .. })
    ));
    assert_eq!(address(&f, &user), OLD);
}

fn takes(f: &Fixture, user: &UserId, email: &str) -> Result<User, IdentityError> {
    let request = UpdateUserRequest {
        email: Some(email.to_string()),
        ..UpdateUserRequest::default()
    };
    f.engine.update_user(&f.realm, user, &request)
}

fn days_later(f: &Fixture, days: i64) {
    f.clock.advance(days * 24 * 60 * 60 * 1_000_000);
}

#[test]
fn an_address_that_a_user_gave_up_stays_reserved_for_this_user() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    let other = f.create("other@example.com").expect("other").id().clone();
    let link = ask(&f, &user, NEW).expect("ask for the change");
    let changed = f.engine.confirm_email_change(&f.realm, &link);
    changed.expect("change the address");

    assert!(matches!(f.create(OLD), Err(IdentityError::EmailReserved)));
    assert!(matches!(
        takes(&f, &other, OLD),
        Err(IdentityError::EmailReserved)
    ));
    assert!(matches!(
        ask(&f, &other, OLD),
        Err(IdentityError::EmailReserved)
    ));

    takes(&f, &user, OLD).expect("back to the old address");
    assert!(matches!(f.create(NEW), Err(IdentityError::EmailReserved)));
    let link = ask(&f, &user, NEW).expect("ask again");
    let changed = f.engine.confirm_email_change(&f.realm, &link);
    changed.expect("change it again");

    days_later(&f, 91);
    f.create(OLD).expect("free after 90 days");
}

#[test]
fn deleting_a_user_reserves_the_former_addresses_like_the_last_one() {
    let f = Fixture::new();
    let user = f.create(OLD).expect("user").id().clone();
    takes(&f, &user, "second@example.com").expect("first change");
    takes(&f, &user, NEW).expect("second change");
    days_later(&f, 91);
    let other = f.create("second@example.com").expect("free after 90 days");
    f.engine.delete_user(&f.realm, &user).expect("delete");

    days_later(&f, 60);
    for address in [OLD, NEW] {
        assert!(
            matches!(f.create(address), Err(IdentityError::EmailReserved)),
            "{address}"
        );
    }
    let kept = f.engine.get_user_by_email(&f.realm, "second@example.com");
    assert_eq!(
        kept.expect("read").map(|u| u.id().clone()),
        Some(other.id().clone())
    );
    let rows = f.engine.storage.scan(&f.realm, b"", b"\xff");
    let named = user.as_uuid().to_string();
    for row in rows.expect("read all rows") {
        let shown = [row.key.as_slice(), &row.value].concat();
        let shown = String::from_utf8_lossy(&shown).into_owned();
        let key = String::from_utf8_lossy(&row.key).into_owned();
        assert!(!key.contains(&named), "{key}");
        assert!(
            !key.starts_with("email:") || !shown.contains(&named),
            "{shown}"
        );
    }

    days_later(&f, 31);
    for address in [OLD, NEW] {
        f.create(address).expect("free after 90 days");
    }
}

#[test]
fn a_taken_address_is_written_like_a_free_one() {
    let f = Fixture::new();
    f.create(NEW).expect("the other account");
    let gone = f.create("gone@example.com").expect("user").id().clone();
    f.engine.delete_user(&f.realm, &gone).expect("delete");
    let links = || {
        let (from, to) = (b"email:change:", b"email:change;");
        let rows = f.engine.storage.scan(&f.realm, from, to).expect("read");
        rows.iter().map(|row| row.value.len()).collect::<Vec<_>>()
    };
    for (n, address) in [NEW, "gone@example.com", "fre@new.example.com"]
        .into_iter()
        .enumerate()
    {
        let user = f.create(&format!("ada-{n}@example.com"));
        let asked = ask(&f, user.expect("user").id(), address);
        assert_eq!(asked.is_ok(), n == 2, "{address}");
        assert_eq!(links().len(), n + 1, "{address}");
    }
}
