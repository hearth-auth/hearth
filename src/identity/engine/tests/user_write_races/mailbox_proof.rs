use super::account_takeover::{passkey, password, Waiting, STRANGERS};
use super::*;
use crate::identity::engine::access_cut::{Ending, Made, RowChange};

const CHOSEN: &str = "a password that the owner chose 4";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Link {
    Reset,
    Magic,
}

const LINKS: [(Link, &str); 2] = [
    (Link::Reset, "password_reset_link_used"),
    (Link::Magic, "magic_link_used"),
];

impl Link {
    fn mailed(self, w: &Waiting) -> String {
        let (engine, realm) = (&w.f.engine, &w.f.realm);
        match self {
            Self::Reset => engine
                .request_password_reset(realm, OLD)
                .expect("reset mail")
                .expect("a link"),
            Self::Magic => engine
                .request_magic_link(realm, OLD)
                .expect("magic link")
                .token()
                .to_string(),
        }
    }

    fn open(self, w: &Waiting, token: &str) -> Result<Option<uuid::Uuid>, IdentityError> {
        let (engine, realm) = (&w.f.engine, &w.f.realm);
        match self {
            Self::Reset => engine
                .reset_password_with_token(realm, token, &password(CHOSEN))
                .map(|_| None),
            Self::Magic => engine
                .redeem_magic_link(realm, token)
                .map(|sign_in| Some(sign_in.access_generation)),
        }
    }
}

fn stored(w: &Waiting) -> User {
    w.f.stored(w.user.id()).expect("user")
}

fn store(w: &Waiting, status: UserStatus, verified: bool) {
    let mut user = stored(w);
    user.set_status(status);
    user.set_email_verified(verified);
    let row = EmbeddedIdentityEngine::serialize_user(&user).expect("user row");
    w.put(&keys::encode_user_id(user.id()), &row);
}

#[test]
fn a_used_link_activates_a_waiting_account_and_removes_what_was_set_before() {
    for (link, reason) in LINKS {
        let w = Waiting::new();
        let id = w.user.id();
        let (engine, realm) = (&w.f.engine, &w.f.realm);
        let totp = keys::encode_mfa_totp_key(id);
        w.put(&totp, b"{}");
        let own = keys::encode_webauthn_credential(id, "own");
        w.put(&own, &passkey("own"));
        engine
            .link_external_identity(realm, id, &w.idp, "https://idp.example", "stranger")
            .expect("link");
        let earlier_mail = engine
            .issue_email_verification_token(realm, id)
            .expect("registration mail");
        let history = keys::encode_credential_history_key(id);
        w.put(&history, b"[]");
        let token = link.mailed(&w);
        w.f.clock.advance(1);

        let signed_in = link.open(&w, &token).expect("open the link");

        assert_eq!(stored(&w).status(), UserStatus::Active, "{link:?}");
        assert!(stored(&w).email_verified(), "{link:?}");
        assert!(!w.password_works(STRANGERS), "{link:?}");
        assert_eq!(w.password_works(CHOSEN), link == Link::Reset, "{link:?}");
        for key in [&totp, &own, &history] {
            assert!(!w.has(key), "{link:?}");
        }
        assert!(!w.has(&keys::encode_federation_ext_key(&w.idp, "stranger")));
        let old_session = engine.get_session(realm, &w.session).expect("get session");
        assert!(old_session.is_none(), "{link:?}");
        assert!(w.open(&earlier_mail).is_err(), "{link:?}");
        assert_eq!(w.removals(reason), 1, "{link:?}");
        if let Some(generation) = signed_in {
            engine
                .start_session(realm, id, generation, &SessionContext::default())
                .expect("the magic link signs in");
        }
    }
}

#[test]
fn a_used_link_keeps_the_sign_in_methods_of_a_verified_address() {
    for (link, reason) in LINKS {
        let w = Waiting::new();
        store(&w, UserStatus::PendingVerification, true);
        let own = keys::encode_webauthn_credential(w.user.id(), "own");
        w.put(&own, &passkey("own"));
        let token = link.mailed(&w);

        link.open(&w, &token).expect("open the link");

        assert_eq!(stored(&w).status(), UserStatus::Active, "{link:?}");
        assert!(w.has(&own), "{link:?}");
        assert_eq!(w.password_works(STRANGERS), link == Link::Magic, "{link:?}");
        assert_eq!(w.removals(reason), 0, "{link:?}");
    }
}

#[test]
fn a_used_link_opens_no_account_that_does_not_wait() {
    for status in [UserStatus::Disabled, UserStatus::Active] {
        for (link, _) in LINKS {
            let w = Waiting::new();
            store(&w, status, false);
            let own = keys::encode_webauthn_credential(w.user.id(), "own");
            w.put(&own, &passkey("own"));
            let token = link.mailed(&w);

            link.open(&w, &token).expect("open the link");

            assert_eq!(stored(&w).status(), status, "{link:?}");
            assert!(!stored(&w).email_verified(), "{link:?}");
            assert!(w.has(&own), "{link:?} {status:?}");
        }
    }
}

#[test]
fn a_provider_linked_while_the_link_is_used_is_removed_too() {
    for (link, _) in LINKS {
        let w = Waiting::new();
        let token = link.mailed(&w);
        let (user, idp) = (w.user.id().clone(), w.idp.clone());
        let read = keys::encode_federation_ext_fwd_key(&user, &idp);
        w.f.after_reading(read, move |engine, realm| {
            engine
                .link_external_identity(realm, &user, &idp, "https://idp.example", "stranger")
                .expect("link");
        });

        link.open(&w, &token).expect("open the link");

        w.f.assert_hook_ran();
        assert_eq!(stored(&w).status(), UserStatus::Active, "{link:?}");
        assert!(
            !w.has(&keys::encode_federation_ext_key(&w.idp, "stranger")),
            "{link:?}"
        );
    }
}

#[test]
fn a_link_ended_while_it_is_used_activates_nothing() {
    for (link, _) in LINKS {
        let w = Waiting::new();
        let token = link.mailed(&w);
        let user = w.user.id().clone();
        let read = keys::encode_user_id(&user);
        w.f.after_reading(read, move |engine, realm| {
            engine
                .end_access_with(realm, &user, Ending::All, || Ok(RowChange::default()))
                .and_then(Made::finish)
                .expect("end the access");
        });

        let opened = link.open(&w, &token);

        w.f.assert_hook_ran();
        assert!(opened.is_err(), "{link:?}");
        assert_eq!(stored(&w).status(), UserStatus::PendingVerification);
        assert!(w.password_works(STRANGERS), "{link:?}");
    }
}

#[test]
fn a_magic_link_overtaken_while_it_is_used_activates_nothing() {
    let w = Waiting::new();
    let token = Link::Magic.mailed(&w);
    let user = w.user.id().clone();
    w.f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine.end_earlier_links(realm, &user).expect("end links");
    });

    let opened = Link::Magic.open(&w, &token);

    w.f.assert_hook_ran();
    assert!(opened.is_err());
    assert_eq!(stored(&w).status(), UserStatus::PendingVerification);
    assert!(w.password_works(STRANGERS));
}
