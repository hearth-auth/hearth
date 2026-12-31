use super::user_write_races::Fixture;
use super::*;
use crate::identity::{AuthTime, MfaProof, PasskeyPrompt, SignInMethod, SignedIn};

const DAY_MICROS: i64 = 86_400 * 1_000_000;

fn use_policy(f: &Fixture, realm: &RealmId, prompt: PasskeyPrompt) {
    let config = RealmConfig {
        passkey_prompt: Some(prompt),
        ..RealmConfig::default()
    };
    let request = UpdateRealmRequest {
        config: Some(config),
        ..UpdateRealmRequest::default()
    };
    f.engine.update_realm(realm, &request).expect("policy");
}

fn signed_in(f: &Fixture) -> SignedIn {
    let at = f.clock.now();
    SignedIn::through(
        at,
        AuthTime::AtSignIn,
        MfaProof::None,
        SignInMethod::Password,
    )
}

fn due(f: &Fixture, user: &UserId) -> bool {
    f.engine
        .passkey_prompt_due(&f.realm, user, signed_in(f))
        .expect("decision")
}

fn dismissal(f: &Fixture, user: &UserId) -> Option<Vec<u8>> {
    let key = keys::encode_passkey_prompt_dismissal(user);
    f.engine.storage.get(&f.realm, &key).expect("get")
}

#[test]
fn a_dismissal_under_an_interval_is_kept_and_hides_the_prompt_for_its_days() {
    let f = Fixture::new();
    use_policy(&f, &f.realm, PasskeyPrompt::Interval { days: 7 });
    let user = f.create("ada@example.com").expect("user").id().clone();
    assert!(due(&f, &user));

    f.engine
        .dismiss_passkey_prompt(&f.realm, &user)
        .expect("dismiss");
    let at = f.clock.now().as_micros();
    assert_eq!(dismissal(&f, &user), Some(at.to_le_bytes().to_vec()));
    assert!(!due(&f, &user));

    f.clock.advance(7 * DAY_MICROS - 1);
    assert!(!due(&f, &user));
    f.clock.advance(1);
    assert!(due(&f, &user));
}

#[test]
fn a_dismissal_under_every_login_writes_nothing() {
    let f = Fixture::new();
    use_policy(&f, &f.realm, PasskeyPrompt::EveryLogin);
    let user = f.create("ada@example.com").expect("user").id().clone();
    f.engine
        .dismiss_passkey_prompt(&f.realm, &user)
        .expect("dismiss");
    assert_eq!(dismissal(&f, &user), None);
    assert!(due(&f, &user));
}

#[test]
fn a_user_deleted_during_the_dismissal_leaves_no_row() {
    let f = Fixture::new();
    use_policy(&f, &f.realm, PasskeyPrompt::Interval { days: 7 });
    let user = f.create("ada@example.com").expect("user").id().clone();
    let gone = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine.delete_user(realm, &gone).expect("delete");
    });
    let refused = f.engine.dismiss_passkey_prompt(&f.realm, &user);
    assert!(
        matches!(refused, Err(IdentityError::UserNotFound)),
        "{refused:?}"
    );
    assert_eq!(dismissal(&f, &user), None);
}
