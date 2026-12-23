use super::account_takeover::{passkey, password, Waiting, STRANGERS};
use super::*;

use crate::identity::engine::address_proof::Proof;
use crate::identity::VerificationOrigin;

const CHOSEN: &str = "a password that the owner chose 4";
const OTHER: &str = "another password of a stranger 5";

fn mail(w: &Waiting) -> String {
    w.f.engine
        .issue_email_verification_token(&w.f.realm, w.user.id())
        .expect("registration mail")
}

fn choose(w: &Waiting, token: &str, text: &str) -> Result<UserId, IdentityError> {
    w.f.engine
        .verify_email_with_new_password(&w.f.realm, token, &password(text))
}

fn status(w: &Waiting) -> UserStatus {
    w.f.stored(w.user.id()).expect("user").status()
}

#[test]
fn a_new_password_replaces_every_way_in_and_every_mailed_link() {
    let w = Waiting::new();
    let id = w.user.id();
    let (engine, realm) = (&w.f.engine, &w.f.realm);
    let totp = keys::encode_mfa_totp_key(id);
    w.put(&totp, b"{}");
    w.put(
        &keys::encode_webauthn_credential(id, "own"),
        &passkey("own"),
    );
    engine
        .link_external_identity(realm, id, &w.idp, "stranger")
        .expect("link");
    let token = mail(&w);
    let other_mail = mail(&w);
    let magic = engine.request_magic_link(realm, OLD).expect("magic link");
    let reset = engine
        .request_password_reset(realm, OLD)
        .expect("reset")
        .expect("a link");
    w.f.clock.advance(1);

    choose(&w, &token, CHOSEN).expect("choose a password");

    assert_eq!(status(&w), UserStatus::Active);
    assert!(w.password_works(CHOSEN));
    assert!(!w.password_works(STRANGERS));
    assert!(engine
        .get_session(realm, &w.session)
        .expect("get session")
        .is_none());
    assert!(!w.has(&totp));
    let passkeys = engine.list_webauthn_credentials(realm, id);
    assert!(passkeys.expect("passkeys").is_empty());
    assert!(!w.has(&keys::encode_federation_ext_key(&w.idp, "stranger")));
    assert!(matches!(
        engine.reset_password_with_token(realm, &reset, &password(OTHER)),
        Err(IdentityError::PasswordResetTokenInvalid)
    ));
    assert!(matches!(
        engine.validate_magic_link(realm, magic.token()),
        Err(IdentityError::MagicLinkTokenInvalid)
    ));
    assert!(matches!(
        w.open(&other_mail),
        Err(IdentityError::VerificationTokenInvalid)
    ));
    assert_eq!(
        w.removals_in_the_audit_log("registration_password_replaced"),
        1
    );
}

#[test]
fn the_password_of_the_registration_keeps_everything() {
    let w = Waiting::new();
    let id = w.user.id();
    let (engine, realm) = (&w.f.engine, &w.f.realm);
    engine
        .link_external_identity(realm, id, &w.idp, "own")
        .expect("link");
    let token = mail(&w);

    assert!(matches!(
        engine.verify_email_token(realm, &token),
        Err(IdentityError::RegistrationPasswordRequired)
    ));
    assert!(matches!(
        engine.verify_email_with_password(realm, &token, &password(OTHER)),
        Err(IdentityError::InvalidCredential { .. })
    ));
    assert_eq!(status(&w), UserStatus::PendingVerification);
    engine
        .verify_email_with_password(realm, &token, &password(STRANGERS))
        .expect("the right password");

    assert_eq!(status(&w), UserStatus::Active);
    assert!(w.password_works(STRANGERS));
    assert!(w.has(&keys::encode_federation_ext_key(&w.idp, "own")));
}

#[test]
fn a_password_that_changes_while_the_link_is_confirmed_activates_nothing() {
    for moment in [
        "before the password is compared",
        "after the password is compared",
    ] {
        let w = Waiting::new();
        let (engine, realm) = (&w.f.engine, &w.f.realm);
        let token = mail(&w);
        let link = engine.open_verification_link(realm, &token).expect("link");
        let checked = engine
            .row_as_seen(realm, keys::encode_credential_key(w.user.id()))
            .expect("the password that was compared");
        let user = w.user.id().clone();
        let read = if moment.starts_with("before") {
            keys::encode_user_id(w.user.id())
        } else {
            keys::encode_credential_key(w.user.id())
        };
        w.f.after_reading(read, move |engine, realm| {
            engine
                .set_password(realm, &user, &password(OTHER))
                .expect("another password");
        });

        let opened = engine.activate_through_link(realm, link, &Proof::RegisteredPassword(checked));

        w.f.assert_hook_ran();
        assert!(
            matches!(opened, Err(IdentityError::RegistrationPasswordRequired)),
            "{moment}"
        );
        assert_eq!(status(&w), UserStatus::PendingVerification, "{moment}");
        choose(&w, &token, CHOSEN).expect("the link still works");
    }
}

#[test]
fn a_password_stored_while_a_link_without_one_is_opened_is_noticed() {
    let w = Waiting::new();
    let credential = keys::encode_credential_key(w.user.id());
    w.f.storage
        .delete(&w.f.realm, &credential)
        .expect("an account without a password");
    let token = mail(&w);
    let user = w.user.id().clone();
    w.f.after_reading(credential, move |engine, realm| {
        engine
            .set_password(realm, &user, &password(OTHER))
            .expect("password");
    });

    let opened = w.f.engine.verify_email_token(&w.f.realm, &token);

    w.f.assert_hook_ran();
    assert!(matches!(
        opened,
        Err(IdentityError::RegistrationPasswordRequired)
    ));
    assert_eq!(status(&w), UserStatus::PendingVerification);
}

#[test]
fn of_two_browsers_at_once_only_one_uses_the_link() {
    let w = Waiting::new();
    let token = mail(&w);
    let link =
        w.f.engine
            .open_verification_link(&w.f.realm, &token)
            .expect("link");
    let consumed = link.consumed_row().to_vec();
    let first = token.clone();
    w.f.after_reading(consumed, move |engine, realm| {
        engine
            .verify_email_with_new_password(realm, &first, &password(CHOSEN))
            .expect("the first browser");
    });

    let second = w.f.engine.activate_through_link(
        &w.f.realm,
        link,
        &Proof::Opened(VerificationOrigin::SameBrowser),
    );

    w.f.assert_hook_ran();
    assert!(matches!(
        second,
        Err(IdentityError::VerificationTokenInvalid)
    ));
    assert!(w.password_works(CHOSEN));
}

#[test]
fn a_link_for_an_address_that_is_verified_already_works_once_too() {
    let w = Waiting::new();
    let (engine, realm) = (&w.f.engine, &w.f.realm);
    w.open(&mail(&w)).expect("the address is verified");
    let token = mail(&w);
    let link = engine.open_verification_link(realm, &token).expect("link");
    let first = token.clone();
    w.f.after_reading(
        keys::encode_links_ended(w.user.id()),
        move |engine, realm| {
            engine
                .verify_email_token(realm, &first)
                .expect("the first browser");
        },
    );

    let opened = Proof::Opened(VerificationOrigin::SameBrowser);
    let second = engine.activate_through_link(realm, link, &opened);

    w.f.assert_hook_ran();
    assert!(matches!(
        second,
        Err(IdentityError::VerificationTokenInvalid)
    ));
}

#[test]
fn a_link_ended_while_it_is_opened_activates_nothing() {
    let w = Waiting::new();
    let token = mail(&w);
    let link =
        w.f.engine
            .open_verification_link(&w.f.realm, &token)
            .expect("link");
    let (clock, user) = (Arc::clone(&w.f.clock), w.user.id().clone());
    w.f.after_reading(
        keys::encode_credential_key(w.user.id()),
        move |engine, realm| {
            clock.advance(1);
            engine.end_earlier_links(realm, &user).expect("end links");
        },
    );

    let opened = w.f.engine.activate_through_link(
        &w.f.realm,
        link,
        &Proof::Opened(VerificationOrigin::SameBrowser),
    );

    w.f.assert_hook_ran();
    assert!(matches!(
        opened,
        Err(IdentityError::VerificationTokenInvalid)
    ));
    assert_eq!(status(&w), UserStatus::PendingVerification);
}

#[test]
fn a_link_sets_a_password_only_for_an_account_that_still_waits() {
    let w = Waiting::new();
    let provider_mail = w.mail(false);
    assert!(matches!(
        choose(&w, &provider_mail, CHOSEN),
        Err(IdentityError::VerificationTokenInvalid)
    ));
    let token = mail(&w);
    let user = w.user.id().clone();
    w.f.after_reading(
        keys::encode_credential_key(w.user.id()),
        move |engine, realm| {
            let active = UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..UpdateUserRequest::default()
            };
            engine
                .update_user(realm, &user, &active)
                .expect("an administrator activates the account");
        },
    );
    assert!(matches!(
        choose(&w, &token, CHOSEN),
        Err(IdentityError::VerificationTokenInvalid)
    ));
    w.f.assert_hook_ran();
    let after_activation = mail(&w);
    assert!(matches!(
        choose(&w, &after_activation, CHOSEN),
        Err(IdentityError::VerificationTokenInvalid)
    ));
    assert!(w.password_works(STRANGERS));
}

#[test]
fn a_password_that_the_realm_refuses_keeps_the_link() {
    let w = Waiting::new();
    let token = mail(&w);
    assert!(matches!(
        choose(&w, &token, "short"),
        Err(IdentityError::InvalidInput { .. })
    ));
    assert_eq!(status(&w), UserStatus::PendingVerification);
    choose(&w, &token, CHOSEN).expect("the link still works");
}
