use super::user_write_races::{disable, Fixture, HookedStorage};
use super::*;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::audit::{Actor, AuditContext};
use crate::core::PageRequest;
use crate::identity::{CreateInvitationRequest, InvitationAcceptor, NewMember};

type Meanwhile = dyn Fn(&EmbeddedIdentityEngine, &RealmId) + Send + Sync;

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
        .iter()
        .filter(|session| !session.is_revoked())
        .count()
}

fn generation(f: &Fixture, user: &UserId) -> uuid::Uuid {
    f.engine
        .access_generation(&f.realm, user)
        .expect("access generation")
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
    let proved_under = generation(&f, &user);
    let target = user.clone();
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine
            .set_password(realm, &target, &password(NEW))
            .expect("change password");
    });

    let signed_in =
        f.engine
            .start_session(&f.realm, &user, proved_under, &SessionContext::default());

    f.assert_hook_ran();
    assert!(matches!(signed_in, Err(IdentityError::Unauthorized)));
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_sign_in_that_meets_a_realm_suspension_leaves_no_session() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let proved_under = generation(&f, &user);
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

    let signed_in =
        f.engine
            .start_session(&f.realm, &user, proved_under, &SessionContext::default());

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
        (None, crate::identity::AuthTime::default()),
        generation,
        Some(&browser),
        None,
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

fn sign_in_at_every_reading_of(
    f: &Fixture,
    key: &[u8],
    user: &UserId,
    most: usize,
) -> Arc<AtomicUsize> {
    fn arm(
        hooks: &Arc<HookedStorage>,
        key: Vec<u8>,
        left: usize,
        sign_in: Arc<Meanwhile>,
        engine: Arc<EmbeddedIdentityEngine>,
        realm: RealmId,
    ) {
        if left == 0 {
            return;
        }
        let again = Arc::clone(hooks);
        hooks.on_reading(key.clone(), move || {
            sign_in(&engine, &realm);
            arm(&again, key, left - 1, sign_in, engine, realm);
        });
    }
    let count = Arc::new(AtomicUsize::new(0));
    let (counted, user) = (Arc::clone(&count), user.clone());
    let sign_in: Arc<Meanwhile> = Arc::new(move |engine, realm| {
        engine
            .create_session(realm, &user, &SessionContext::default())
            .expect("access has not ended yet");
        counted.fetch_add(1, Ordering::SeqCst);
    });
    arm(
        &f.storage,
        key.to_vec(),
        most,
        sign_in,
        Arc::clone(&f.engine),
        f.realm.clone(),
    );
    count
}

#[test]
fn a_session_that_opens_during_a_cut_off_ends_with_the_others() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let opened = sign_in_at_every_reading_of(&f, &keys::encode_ra_generation(&user), &user, 1);

    disable(&f.engine, &f.realm, &user);

    assert_eq!(opened.load(Ordering::SeqCst), 1);
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn sign_ins_without_a_pause_do_not_hold_off_a_cut_off() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let opened = sign_in_at_every_reading_of(&f, &keys::encode_ra_generation(&user), &user, 50);

    disable(&f.engine, &f.realm, &user);

    assert!(
        opened.load(Ordering::SeqCst) < 10,
        "the cut-off waited for {} sign-ins",
        opened.load(Ordering::SeqCst)
    );
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_disable_that_left_a_session_open_ends_it_when_it_is_repeated() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    sign_in_at_every_reading_of(&f, &keys::encode_ra_generation(&user), &user, 4);
    f.storage.fail_plain_batch.store(true, Ordering::SeqCst);
    let request = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };

    assert!(matches!(
        f.engine.update_user(&f.realm, &user, &request),
        Err(IdentityError::Storage(_))
    ));
    assert_eq!(live_sessions(&f, &user), 1);
    f.engine
        .update_user(&f.realm, &user, &request)
        .expect("repeat");

    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_password_change_that_left_a_session_open_says_so_and_the_next_cut_off_ends_it() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    f.engine
        .set_password(&f.realm, &user, &password(OLD))
        .expect("set password");
    sign_in_at_every_reading_of(&f, &keys::encode_ra_generation(&user), &user, 4);
    f.storage.fail_plain_batch.store(true, Ordering::SeqCst);

    assert!(matches!(
        f.engine
            .change_password(&f.realm, &user, &password(OLD), &password(NEW)),
        Err(IdentityError::Storage(_))
    ));
    assert_eq!(live_sessions(&f, &user), 1);
    f.engine
        .change_password(&f.realm, &user, &password(NEW), &password(OLD))
        .expect("the change itself was stored");

    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_password_is_not_stored_under_access_that_ends_meanwhile() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    f.engine
        .set_password(&f.realm, &user, &password(OLD))
        .expect("set password");
    let proved_under = generation(&f, &user);
    let target = user.clone();
    f.after_reading(keys::encode_credential_key(&user), move |engine, realm| {
        engine
            .revoke_all_user_sessions(realm, &target, None)
            .expect("end all sessions");
    });

    let stored = f.engine.complete_required_password_update(
        &f.realm,
        &user,
        "a-required-action-session",
        Timestamp::from_micros(900_000_000),
        proved_under,
        &password(OLD),
        &password(NEW),
    );

    f.assert_hook_ran();
    assert!(matches!(stored, Err(IdentityError::InvalidToken)));
    assert!(f
        .engine
        .verify_password(&f.realm, &user, &password(OLD))
        .expect("verify"));
}

#[test]
fn a_code_redeemed_while_its_app_loses_access_gives_nothing() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user");
    let client = register_test_client(&f.engine, &f.realm);
    let code = mint_test_code(&f.engine, &f.realm, &client, &user);
    let (target, app) = (user.id().clone(), client.client_id().clone());
    f.after_reading(
        keys::encode_oauth_client(client.client_id()),
        move |engine, realm| {
            engine
                .end_client_grants(realm, Some(&target), Some(&app))
                .expect("end the access of the app");
        },
    );

    let redeemed = f
        .engine
        .exchange_authorization_code(&f.realm, &test_code_exchange(&client, &code));

    f.assert_hook_ran();
    assert!(matches!(
        redeemed,
        Err(IdentityError::InvalidAuthorizationCode)
    ));
    assert_eq!(live_sessions(&f, user.id()), 0);
}

fn device_sign_in(
    f: &Fixture,
) -> (
    crate::core::ClientId,
    crate::identity::oidc::DeviceAuthorizationResponse,
) {
    let client = f
        .engine
        .register_client(
            &f.realm,
            &RegisterClientRequest {
                client_name: "Television".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec![crate::identity::oidc::GRANT_DEVICE_CODE.to_string()],
                ..Default::default()
            },
        )
        .expect("client")
        .client_id()
        .clone();
    let started = f
        .engine
        .device_authorize(
            &f.realm,
            &crate::identity::oidc::DeviceAuthorizationRequest {
                client_id: client.clone(),
                scope: Some("openid".to_string()),
                resource: None,
            },
        )
        .expect("device authorize");
    (client, started)
}

#[test]
fn a_device_approval_that_meets_the_end_of_the_apps_access_is_not_stored() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let (client, started) = device_sign_in(&f);
    let app = client.clone();
    f.after_reading(keys::encode_oauth_client(&client), move |engine, realm| {
        engine
            .end_client_grants(realm, None, Some(&app))
            .expect("end the access of the app");
    });

    let approved = f.engine.approve_device(&f.realm, &started.user_code, &user);

    f.assert_hook_ran();
    assert!(matches!(approved, Err(IdentityError::DeviceCodeExpired)));
    assert!(matches!(
        f.engine
            .poll_device_token(&f.realm, &started.device_code, &client, None, None),
        Err(IdentityError::DeviceCodeExpired)
    ));
}

#[test]
fn a_poll_does_not_bring_back_a_device_code_that_ended() {
    let f = Fixture::new();
    let (client, started) = device_sign_in(&f);
    let app = client.clone();
    f.after_reading(keys::encode_oauth_client(&client), move |engine, realm| {
        engine
            .end_client_grants(realm, None, Some(&app))
            .expect("end the access of the app");
    });
    let poll = || {
        f.engine
            .poll_device_token(&f.realm, &started.device_code, &client, None, None)
    };

    assert!(matches!(poll(), Err(IdentityError::AuthorizationPending)));
    f.assert_hook_ran();
    assert!(matches!(poll(), Err(IdentityError::DeviceCodeExpired)));
}

#[test]
fn a_device_code_redeemed_while_its_app_loses_access_gives_nothing() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let (client, started) = device_sign_in(&f);
    f.engine
        .approve_device(&f.realm, &started.user_code, &user)
        .expect("approve");
    let (target, app) = (user.clone(), client.clone());
    f.after_reading(keys::encode_user_id(&user), move |engine, realm| {
        engine
            .end_client_grants(realm, Some(&target), Some(&app))
            .expect("end the access of the app");
    });

    let redeemed = f
        .engine
        .poll_device_token(&f.realm, &started.device_code, &client, None, None);

    f.assert_hook_ran();
    assert!(matches!(redeemed, Err(IdentityError::DeviceCodeExpired)));
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_password_link_ends_with_the_access_it_was_sent_under() {
    type Cut = fn(&Fixture, &UserId);
    let cuts: [(&str, Cut); 2] = [
        ("disabled and enabled", |f, user| {
            disable(&f.engine, &f.realm, user);
            f.engine
                .update_user(
                    &f.realm,
                    user,
                    &UpdateUserRequest {
                        status: Some(UserStatus::Active),
                        ..UpdateUserRequest::default()
                    },
                )
                .expect("enable");
        }),
        ("all sessions ended", |f, user| {
            f.engine
                .revoke_all_user_sessions(&f.realm, user, None)
                .expect("end all sessions");
        }),
    ];
    for (case, cut) in cuts {
        let f = Fixture::new();
        let user = f.create(EMAIL).expect("user").id().clone();
        let link = || {
            f.engine
                .request_password_reset(&f.realm, EMAIL)
                .expect("request a link")
                .expect("a link")
        };
        let before = link();
        cut(&f, &user);
        assert!(
            matches!(
                f.engine
                    .reset_password_with_token(&f.realm, &before, &password(NEW)),
                Err(IdentityError::PasswordResetTokenInvalid)
            ),
            "{case}"
        );
        assert!(
            f.engine
                .peek_password_link_kind(&f.realm, &before)
                .expect("peek")
                .is_none(),
            "{case}"
        );
        f.engine
            .reset_password_with_token(&f.realm, &link(), &password(NEW))
            .expect("a link sent afterwards works");
    }
}

#[test]
fn a_required_password_step_under_ended_access_changes_nothing() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    f.engine
        .set_password(&f.realm, &user, &password(OLD))
        .expect("set password");
    let proved_under = generation(&f, &user);
    let step = |proved_under| {
        f.engine.complete_required_password_update(
            &f.realm,
            &user,
            "a-required-action-session",
            Timestamp::from_micros(900_000_000),
            proved_under,
            &password(OLD),
            &password(NEW),
        )
    };
    f.engine
        .revoke_all_user_sessions(&f.realm, &user, None)
        .expect("end all sessions");

    assert!(matches!(
        step(proved_under),
        Err(IdentityError::InvalidToken)
    ));
    let handed_on = step(generation(&f, &user)).expect("the step under the access of now");

    assert_ne!(handed_on, uuid::Uuid::nil());
    assert_eq!(handed_on, generation(&f, &user));
}

#[test]
fn a_suspension_that_could_not_end_a_session_says_so_and_ends_the_others() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    for _ in 0..3 {
        f.engine
            .create_session(&f.realm, &user, &SessionContext::default())
            .expect("session");
    }
    f.storage.fail_batch.store(true, Ordering::SeqCst);

    assert!(matches!(
        f.engine.bulk_revoke_sessions(&f.realm),
        Err(IdentityError::Storage(_))
    ));
    assert_eq!(live_sessions(&f, &user), 1);
}

#[test]
fn a_users_token_ends_with_the_app_it_was_issued_to() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user");
    let client = register_test_client(&f.engine, &f.realm);
    let code = mint_test_code(&f.engine, &f.realm, &client, &user);
    let token = f
        .engine
        .exchange_authorization_code(&f.realm, &test_code_exchange(&client, &code))
        .expect("redeem")
        .access_token()
        .to_string();
    f.engine
        .validate_token(&f.realm, &token)
        .expect("the token works before");

    let now_secs = f.engine.clock.now().as_micros() / 1_000_000;
    f.engine.insert_revoked_jti_cache(
        &f.realm,
        &EmbeddedIdentityEngine::client_token_cutoff_id(client.client_id()),
        now_secs + super::super::CLIENT_CUTOFF_KEPT_SECS,
    );

    assert!(matches!(
        f.engine.validate_token(&f.realm, &token),
        Err(IdentityError::InvalidToken)
    ));
    assert_eq!(live_sessions(&f, user.id()), 1, "its session is still open");
}

#[test]
fn a_refresh_on_a_node_that_has_not_seen_the_suspension_yet_is_refused() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let session = f
        .engine
        .create_session(&f.realm, &user, &SessionContext::default())
        .expect("session");
    let refresh = f
        .engine
        .issue_tokens(&f.realm, &user, session.id())
        .expect("tokens")
        .refresh_token()
        .to_string();
    f.engine
        .set_realm_suspended(
            &f.realm,
            true,
            &AuditContext {
                actor: Actor::System,
                metadata: None,
            },
        )
        .expect("suspend");
    f.engine.realm_status_cache.store(Arc::new(HashMap::from([(
        f.realm.clone(),
        RealmStatus::Active,
    )])));

    assert!(matches!(
        f.engine.refresh_tokens(&f.realm, &refresh, None, None),
        Err(IdentityError::RealmSuspended)
    ));
}

fn sign_in_over(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    user: &UserId,
    replaces: Option<&SessionId>,
) -> SessionId {
    engine
        .create_session(
            realm,
            user,
            &SessionContext {
                replaces: replaces.map(|session| (session.clone(), realm.clone())),
                ..SessionContext::default()
            },
        )
        .expect("sign in")
        .id()
        .clone()
}

fn open_app(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    user: &UserId,
    browser: &SessionId,
) -> Result<SessionId, IdentityError> {
    engine
        .create_derived_session(
            realm,
            user,
            crate::identity::MfaProof::None,
            (None, crate::identity::AuthTime::default()),
            engine.access_generation(realm, user).expect("generation"),
            Some(browser),
            None,
        )
        .map(|session| session.id().clone())
}

#[test]
fn an_app_opened_while_its_sign_in_ends_ends_with_it() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in_over(&f.engine, &f.realm, &user, None);
    let first = open_app(&f.engine, &f.realm, &user, &browser).expect("open an app");
    let (opens, from) = (user.clone(), browser.clone());
    f.after_reading(keys::encode_session_id(&first), move |engine, realm| {
        open_app(engine, realm, &opens, &from).expect("the sign-in has not ended yet");
    });

    f.engine
        .revoke_session(&f.realm, &browser)
        .expect("end the sign-in");

    f.assert_hook_ran();
    assert_eq!(live_sessions(&f, &user), 0);
}

#[test]
fn a_renewal_on_a_node_that_has_not_seen_the_old_sign_in_yet_ends_it() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let old = sign_in_over(&f.engine, &f.realm, &user, None);
    let key = keys::encode_session_id(&old);
    let row = f.storage.get(&f.realm, &key).expect("read").expect("row");
    f.storage.delete(&f.realm, &key).expect("not applied yet");
    let applied = key.clone();
    f.after_reading(key, move |engine, realm| {
        engine
            .storage
            .put(realm, &applied, &row)
            .expect("applied now");
    });

    sign_in_over(&f.engine, &f.realm, &user, Some(&old));

    f.assert_hook_ran();
    assert_eq!(live_sessions(&f, &user), 1);
}

#[test]
fn a_sign_in_again_ends_an_old_one_that_arrives_after_every_read() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let request = UpdateRealmRequest {
        config: Some(RealmConfig {
            max_concurrent_sessions: Some(10),
            ..RealmConfig::default()
        }),
        ..UpdateRealmRequest::default()
    };
    f.engine.update_realm(&f.realm, &request).expect("limit");
    let old = sign_in_over(&f.engine, &f.realm, &user, None);
    let key = keys::encode_session_id(&old);
    let row = f.storage.get(&f.realm, &key).expect("read").expect("row");
    f.storage.delete(&f.realm, &key).expect("not applied yet");
    f.after_reading(keys::encode_latest_session(&user), move |engine, realm| {
        engine.storage.put(realm, &key, &row).expect("applied now");
    });

    sign_in_over(&f.engine, &f.realm, &user, Some(&old));

    f.assert_hook_ran();
    assert_eq!(live_sessions(&f, &user), 1);
}

#[test]
fn a_sign_out_during_a_renewal_leaves_no_app_without_its_sign_in() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in_over(&f.engine, &f.realm, &user, None);
    let app = open_app(&f.engine, &f.realm, &user, &browser).expect("open the app");
    let ended = browser.clone();
    f.after_reading(keys::encode_session_id(&browser), move |engine, realm| {
        engine.revoke_session(realm, &ended).expect("sign out");
    });

    let again = sign_in_over(&f.engine, &f.realm, &user, Some(&browser));

    f.assert_hook_ran();
    let live = |session| {
        f.engine
            .get_session(&f.realm, session)
            .expect("read the session")
            .is_some()
    };
    assert!(live(&again));
    assert!(!live(&browser) && !live(&app));
}

#[test]
fn a_renewal_during_a_sign_out_keeps_the_sign_in_and_its_apps_together() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in_over(&f.engine, &f.realm, &user, None);
    let app = open_app(&f.engine, &f.realm, &user, &browser).expect("open the app");
    let renewed = Arc::new(std::sync::Mutex::new(None));
    let (slot, who, old) = (Arc::clone(&renewed), user.clone(), browser.clone());
    f.after_reading(keys::encode_session_id(&app), move |engine, realm| {
        *slot.lock().expect("slot") = Some(sign_in_over(engine, realm, &who, Some(&old)));
    });

    f.engine
        .revoke_session(&f.realm, &browser)
        .expect("end the old sign-in");

    f.assert_hook_ran();
    let again = renewed.lock().expect("slot").clone().expect("renewed");
    let live = |session| {
        f.engine
            .get_session(&f.realm, session)
            .expect("read the session")
            .is_some()
    };
    assert_eq!(live(&again), live(&app));
    assert!(!live(&browser));
}

#[test]
fn of_two_renewals_of_one_sign_in_at_once_the_later_takes_the_browser() {
    let f = Fixture::new();
    let user = f.create(EMAIL).expect("user").id().clone();
    let browser = sign_in_over(&f.engine, &f.realm, &user, None);
    let app = open_app(&f.engine, &f.realm, &user, &browser).expect("open the app");
    let renewed = Arc::new(std::sync::Mutex::new(None));
    let (slot, who, old) = (Arc::clone(&renewed), user.clone(), browser.clone());
    f.after_reading(keys::encode_session_id(&browser), move |engine, realm| {
        *slot.lock().expect("slot") = Some(sign_in_over(engine, realm, &who, Some(&old)));
    });

    let late = sign_in_over(&f.engine, &f.realm, &user, Some(&browser));
    f.assert_hook_ran();
    let first = renewed.lock().expect("slot").clone().expect("renewed");
    let live = |session| {
        f.engine
            .get_session(&f.realm, session)
            .expect("read the session")
            .is_some()
    };
    assert!(!live(&first));
    assert!(live(&late) && live(&app));

    f.engine
        .end_session(&f.realm, &late)
        .expect("end the later one");
    assert!(!live(&late) && !live(&app));
}

#[test]
fn two_joins_at_once_for_one_invitation_make_one_member() {
    let f = Fixture::new();
    let inviter = f.create("inviter@example.com").expect("inviter");
    let request = CreateOrganizationRequest {
        name: "Team".to_string(),
        slug: "team".to_string(),
        ..Default::default()
    };
    let org = f.engine.create_organization(&f.realm, &request);
    let org = org.expect("organization").id().clone();
    let request = CreateInvitationRequest {
        org_id: org.clone(),
        email: "invitee@example.com".to_string(),
        role: OrganizationRole::Member,
        invited_by: inviter.id().clone(),
    };
    let sent = f.engine.create_invitation(&f.realm, &request);
    let (invitation, token) = sent.expect("invitation");
    let member = || {
        InvitationAcceptor::NewMember(NewMember {
            display_name: "Invitee".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            password: Some(password(NEW)),
        })
    };
    let (first, link) = (member(), token.clone());
    let read = keys::encode_consumed_invitation(invitation.id());
    f.after_reading(read, move |engine, realm| {
        engine
            .redeem_invitation(realm, &link, &first)
            .expect("the first one joins");
    });

    let second = f.engine.redeem_invitation(&f.realm, &token, &member());

    f.assert_hook_ran();
    assert!(
        matches!(second, Err(IdentityError::DuplicateEmail)),
        "{second:?}"
    );
    let joined = f
        .engine
        .get_user_by_email(&f.realm, "invitee@example.com")
        .expect("lookup")
        .expect("one account");
    let member = f.engine.get_membership(&f.realm, &org, joined.id());
    assert!(member.expect("membership").is_some());
}

#[test]
fn an_invitation_sent_while_its_user_is_deleted_is_withdrawn() {
    let f = Fixture::new();
    let inviter = f.create("inviter@example.com").expect("inviter");
    let user = f.create(EMAIL).expect("user").id().clone();
    let request = CreateOrganizationRequest {
        name: "Team".to_string(),
        slug: "team".to_string(),
        ..Default::default()
    };
    let org = f.engine.create_organization(&f.realm, &request);
    let request = CreateInvitationRequest {
        org_id: org.expect("organization").id().clone(),
        email: EMAIL.to_string(),
        role: OrganizationRole::Member,
        invited_by: inviter.id().clone(),
    };
    let sent = Arc::new(std::sync::Mutex::new(String::new()));
    let link = Arc::clone(&sent);
    f.after_reading(keys::encode_user_email(EMAIL), move |engine, realm| {
        let created = engine.create_invitation(realm, &request);
        *link.lock().expect("link") = created.expect("invitation").1;
    });

    f.engine.delete_user(&f.realm, &user).expect("delete");

    f.assert_hook_ran();
    let token = sent.lock().expect("link").clone();
    let open = f.engine.invitation_details(&f.realm, &token);
    assert!(
        matches!(open, Err(IdentityError::InvitationInvalid)),
        "{open:?}"
    );
}
