use super::user_write_races::{disable, Fixture};
use super::*;

use std::sync::atomic::Ordering;

use crate::audit::{Actor, AuditContext};
use crate::core::PageRequest;

const EMAIL: &str = "someone@example.com";
const OLD: &str = "correct horse battery staple";
const NEW: &str = "another long pass phrase 42";

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

fn live_sessions(f: &Fixture, user: &UserId) -> usize {
    f.engine
        .list_sessions_by_user(&f.realm, user, &PageRequest::default())
        .expect("list sessions")
        .items
        .len()
}

fn proved_now(f: &Fixture, user: &UserId) -> SessionContext {
    SessionContext {
        access_generation: Some(
            f.engine
                .access_generation(&f.realm, user)
                .expect("access generation"),
        ),
        ..SessionContext::default()
    }
}

#[test]
fn a_sign_in_that_meets_a_disable_leaves_no_session() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        disable(engine, realm, &target);
    });

    let signed_in = f
        .engine
        .create_session(&f.realm, &user, &SessionContext::default());

    f.assert_hook_ran();
    assert!(matches!(signed_in, Err(IdentityError::Unauthorized)));
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_sign_in_that_meets_a_password_change_leaves_no_session() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    f.engine
        .set_password(&f.realm, &user, &password(OLD))
        .expect("set password");
    let context = proved_now(&f, &user);
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine
            .set_password(realm, &target, &password(NEW))
            .expect("change password");
    });

    let signed_in = f.engine.create_session(&f.realm, &user, &context);

    f.assert_hook_ran();
    assert!(matches!(signed_in, Err(IdentityError::Unauthorized)));
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_sign_in_that_meets_a_realm_suspension_leaves_no_session() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let context = proved_now(&f, &user);
    f.after_reading(keys::encode_user_id(&user), |engine, realm| {
        for suspended in [true, false] {
            engine
                .set_realm_suspended(
                    realm,
                    suspended,
                    &AuditContext {
                        actor: Actor::System,
                        metadata: None,
                    },
                )
                .expect("suspend and resume");
        }
    });

    let signed_in = f.engine.create_session(&f.realm, &user, &context);

    f.assert_hook_ran();
    assert!(signed_in.is_err());
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn an_app_opened_while_its_browser_signs_out_gets_no_session() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = f
        .engine
        .create_session(&f.realm, &user, &SessionContext::default())
        .expect("browser session")
        .id()
        .clone();
    let generation = f
        .engine
        .access_generation(&f.realm, &user)
        .expect("access generation");
    let ended = browser.clone();
    f.after_reading(keys::encode_session_id(&browser), move |engine, realm| {
        engine.revoke_session(realm, &ended).expect("sign out");
    });

    let opened = f.engine.create_derived_session(
        &f.realm,
        &user,
        crate::identity::MfaProof::None,
        generation,
        Some(&browser),
    );

    f.assert_hook_ran();
    assert!(matches!(opened, Err(IdentityError::InvalidGrant { .. })));
}

#[test]
fn a_password_change_that_fails_to_store_changes_nothing() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    f.engine
        .set_password(&f.realm, &user, &password(OLD))
        .expect("set password");
    f.engine
        .create_session(&f.realm, &user, &SessionContext::default())
        .expect("session");

    f.storage.fail_batch.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.engine.set_password(&f.realm, &user, &password(NEW)),
        Err(IdentityError::Storage(_))
    ));

    assert_eq!(live_sessions(&f, &user), 1);
    assert!(f
        .engine
        .verify_password(&f.realm, &user, &password(OLD))
        .expect("verify"));
}

#[test]
fn a_member_added_while_the_user_is_deleted_leaves_no_rows() {
    for added_first in [true, false] {
        let f = Fixture::new();
        let user = f.create(EMAIL).expect("user").id().clone();
        let org = f
            .engine
            .create_organization(
                &f.realm,
                &CreateOrganizationRequest {
                    name: "Team".to_string(),
                    slug: "team".to_string(),
                    ..Default::default()
                },
            )
            .expect("organization")
            .id()
            .clone();
        let (target, team) = (user.clone(), org.clone());
        if added_first {
            f.after_reading(
                keys::encode_scim_ext_user_fwd_key(&user),
                move |engine, realm| {
                    engine
                        .add_member(realm, &team, &target, OrganizationRole::Member)
                        .expect("the user row is still there");
                },
            );
            f.engine
                .delete_user(&f.realm, &user)
                .expect("delete the user");
        } else {
            f.after_reading(
                keys::encode_membership_by_org(&org, &user),
                move |engine, realm| {
                    engine.delete_user(realm, &target).expect("delete the user");
                },
            );
            assert!(matches!(
                f.engine
                    .add_member(&f.realm, &org, &user, OrganizationRole::Member),
                Err(IdentityError::UserNotFound)
            ));
        }
        f.assert_hook_ran();
        assert!(
            f.engine
                .get_membership(&f.realm, &org, &user)
                .expect("membership")
                .is_none(),
            "added_first={added_first}"
        );
    }
}
