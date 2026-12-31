use super::user_write_races::Fixture;
use super::*;
use crate::identity::federation::{ConfirmLinkTicket, ExternalIdentity};

const ADDRESS: &str = "ada@example.com";

fn end_all(engine: &EmbeddedIdentityEngine, realm: &RealmId, user: &UserId) {
    engine
        .revoke_all_user_sessions(realm, user, None)
        .expect("end all sessions");
}

fn end_all_during_the_next_check(f: &Fixture, user: &UserId) {
    let ended = user.clone();
    f.after_reading(
        keys::encode_access_generation(user),
        move |engine, realm| end_all(engine, realm, &ended),
    );
}

fn offer(f: &Fixture, user: &UserId, idp_id: &crate::core::IdpId) -> ConfirmLinkTicket {
    let outside = ExternalIdentity {
        idp_id: idp_id.clone(),
        issuer: super::provider_sessions::ISSUER.to_string(),
        session_until: None,
        authenticated_at: None,
        external_sub: "outside-ada".to_string(),
        email: ADDRESS.to_string(),
        email_verified: true,
        display_name: "Ada".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        picture_url: None,
    };
    let offered = ConfirmLinkTicket::issue(
        f.realm.clone(),
        user.clone(),
        outside,
        "/ui/account".to_string(),
        f.engine.clock.now(),
    );
    f.engine.put_confirm_link_ticket(&offered).expect("offer");
    f.engine
        .get_confirm_link_ticket(&f.realm, &offered.ticket)
        .expect("the stored offer")
}

fn code_of_a_new_app(f: &Fixture, user: &UserId) -> String {
    let started = f.engine.enroll_totp(&f.realm, user).expect("start");
    let secret = data_encoding::BASE32_NOPAD
        .decode(started.secret_base32.as_bytes())
        .expect("decode");
    crate::identity::totp::compute_totp(&secret, f.engine.clock.now().as_unix_secs() / 30)
}

#[test]
fn a_provider_offered_before_a_cut_off_is_not_linked_after_it() {
    for during in [false, true] {
        let f = Fixture::new();
        let user = f.create(ADDRESS).expect("user").id().clone();
        let other = f.create("other@example.com").expect("other").id().clone();
        let idp = super::provider_sessions::linked_connector(&f.engine, &f.realm, &other);
        let ticket = offer(&f, &user, &idp);
        if during {
            end_all_during_the_next_check(&f, &user);
        } else {
            end_all(&f.engine, &f.realm, &user);
        }

        let linked = f.engine.link_confirmed_identity(&ticket);

        assert!(
            matches!(linked, Err(IdentityError::FederationInvalidState)),
            "during: {during}, {linked:?}"
        );
        let held = f
            .engine
            .find_user_by_external_identity(&f.realm, &idp, "outside-ada")
            .expect("read");
        assert_eq!(held, None);

        let again = offer(&f, &user, &idp);
        f.engine.link_confirmed_identity(&again).expect("link");
    }
}

#[test]
fn an_authenticator_app_started_before_a_cut_off_is_not_confirmed_after_it() {
    for during in [false, true] {
        let f = Fixture::new();
        let user = f.create(ADDRESS).expect("user").id().clone();
        let code = code_of_a_new_app(&f, &user);
        if during {
            end_all_during_the_next_check(&f, &user);
        } else {
            end_all(&f.engine, &f.realm, &user);
            let shown = f.engine.load_pending_totp_secret(&f.realm, &user, None);
            assert_eq!(shown.expect("read"), None, "the page starts a new set-up");
        }

        let confirmed = f.engine.verify_totp_enrollment(&f.realm, &user, &code);

        assert!(
            matches!(confirmed, Err(IdentityError::MfaNotEnabled)),
            "during: {during}, {confirmed:?}"
        );
        assert!(!f.engine.mfa_enabled(&f.realm, &user).expect("read"));

        f.clock.advance(30_000_000);
        let code = code_of_a_new_app(&f, &user);
        f.engine
            .verify_totp_enrollment(&f.realm, &user, &code)
            .expect("a new set-up");
    }
}
