use super::*;
use std::sync::atomic::Ordering;

fn realm_with_registration_policy(
    engine: &EmbeddedIdentityEngine,
    policy: RegistrationPolicy,
) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("reg-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                registration_policy: Some(policy),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn magic_link_for_unknown_address(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    email: &str,
) -> String {
    engine
        .request_magic_link(realm, email)
        .expect("request magic link")
        .token()
        .to_string()
}

#[test]
fn magic_link_does_not_create_an_account_when_registration_is_disabled() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Disabled);
    let email = "stranger@example.com";
    let token = magic_link_for_unknown_address(&engine, &realm, email);

    assert!(
        matches!(
            engine.validate_magic_link(&realm, &token),
            Err(IdentityError::RegistrationDisabled)
        ),
        "a disabled realm must not gain an account through a magic link"
    );
    assert!(
        engine
            .get_user_by_email(&realm, email)
            .expect("lookup")
            .is_none(),
        "no user may have been created"
    );
}

#[test]
fn magic_link_does_not_create_an_account_under_invite_only() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::InviteOnly);
    let email = "stranger@example.com";
    let token = magic_link_for_unknown_address(&engine, &realm, email);

    assert!(matches!(
        engine.validate_magic_link(&realm, &token),
        Err(IdentityError::RegistrationRequiresInvitation)
    ));
    assert!(engine
        .get_user_by_email(&realm, email)
        .expect("lookup")
        .is_none());
}

#[test]
fn magic_link_respects_domain_restriction() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(
        &engine,
        RegistrationPolicy::DomainRestricted(vec!["allowed.example".to_string()]),
    );

    let denied = "nope@blocked.example";
    let denied_token = magic_link_for_unknown_address(&engine, &realm, denied);
    assert!(matches!(
        engine.validate_magic_link(&realm, &denied_token),
        Err(IdentityError::RegistrationDomainNotAllowed { .. })
    ));
    assert!(engine
        .get_user_by_email(&realm, denied)
        .expect("lookup")
        .is_none());

    let allowed = "yes@allowed.example";
    let allowed_token = magic_link_for_unknown_address(&engine, &realm, allowed);
    engine
        .validate_magic_link(&realm, &allowed_token)
        .expect("an allowed domain must still provision");
    let user = engine.get_user_by_email(&realm, allowed).expect("lookup");
    assert!(user.is_some_and(|user| user.email_verified()));
}

#[test]
fn magic_link_still_provisions_under_an_open_policy() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Open);
    let email = "newcomer@example.com";
    let token = magic_link_for_unknown_address(&engine, &realm, email);

    let user_id = engine
        .validate_magic_link(&realm, &token)
        .expect("open realm must provision");
    let user = engine
        .get_user_by_email(&realm, email)
        .expect("lookup")
        .expect("user exists");
    assert_eq!(user.id(), &user_id);
}

#[test]
fn a_new_user_of_a_sign_in_link_signs_in_after_the_realm_was_suspended_once() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Open);
    for status in [RealmStatus::Suspended, RealmStatus::Active] {
        engine
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    status: Some(status),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("change the status");
    }
    let token = magic_link_for_unknown_address(&engine, &realm, "newcomer@example.com");

    let sign_in = engine
        .redeem_magic_link(&realm, &token)
        .expect("open realm must provision");
    engine
        .update_user(
            &realm,
            &sign_in.user_id,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..UpdateUserRequest::default()
            },
        )
        .expect("activate");
    engine
        .start_session(
            &realm,
            &sign_in.user_id,
            sign_in.access_generation,
            &SessionContext::default(),
        )
        .expect("the first sign-in opens a session");
}

#[test]
fn magic_link_for_an_existing_user_ignores_the_registration_policy() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Disabled);
    let user = create_test_user(&engine, &realm);
    let email = user.email().to_string();
    let token = engine
        .request_magic_link(&realm, &email)
        .expect("request magic link")
        .token()
        .to_string();

    assert_eq!(
        engine
            .validate_magic_link(&realm, &token)
            .expect("existing user must still sign in"),
        *user.id()
    );
}

fn setup_magic_link_user(engine: &EmbeddedIdentityEngine) -> (RealmId, crate::identity::User) {
    let realm = engine
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("ml-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let user = engine
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: format!("ml-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "ML Test User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    (realm.id().clone(), user)
}

#[test]
fn magic_link_request_returns_nonempty_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock.clone() as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");

    assert!(
        !response.token().is_empty(),
        "magic link token should not be empty"
    );

    let token_hash = EmbeddedIdentityEngine::sha256_hex(response.token().as_bytes());
    let key = keys::encode_magic_link_token(&token_hash);
    let stored_bytes = engine
        .storage
        .get(&realm, &key)
        .expect("storage get")
        .expect("stored record should exist");
    let stored: StoredMagicLink = serde_json::from_slice(&stored_bytes).expect("deserialize");
    assert_eq!(stored.email, user.email().to_lowercase());
    assert!(stored.user_id.is_some(), "user_id should be set");
    assert!(!stored.used, "should not be marked as used");
    assert_eq!(
        stored.created_at_micros,
        clock.now().as_micros(),
        "created_at should match clock"
    );
}

#[test]
fn magic_link_validate_returns_correct_user() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    let returned_user_id = engine
        .validate_magic_link(&realm, response.token())
        .expect("validate_magic_link");

    assert_eq!(
        returned_user_id.as_uuid(),
        user.id().as_uuid(),
        "returned user ID should match"
    );
}

#[test]
fn magic_link_expired_token_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock.clone() as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");

    clock.advance(MAGIC_LINK_EXPIRY_MICROS + 1_000_000);

    let err = engine
        .validate_magic_link(&realm, response.token())
        .expect_err("should fail for expired token");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "should be MagicLinkTokenInvalid, got: {err:?}"
    );
}

#[test]
fn magic_link_single_use_enforced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock as Arc<dyn crate::core::Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine");

    let (realm, user) = setup_magic_link_user(&engine);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    let _user_id = engine
        .validate_magic_link(&realm, response.token())
        .expect("first validation should succeed");

    let err = engine
        .validate_magic_link(&realm, response.token())
        .expect_err("second validation should fail");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "should be MagicLinkTokenInvalid, got: {err:?}"
    );
}

#[test]
fn password_reset_token_expires_after_configured_ttl() {
    let (_dir, engine, clock) = setup_engine();

    let short_ttl_micros: i64 = 5 * 60 * 1_000_000;
    let realm_req = crate::identity::CreateRealmRequest {
        name: format!("ttl-test-{}", uuid::Uuid::new_v4()),
        config: Some(RealmConfig {
            password_reset_token_ttl_micros: Some(short_ttl_micros),
            ..RealmConfig::default()
        }),
    };
    let realm = engine.create_realm(&realm_req).expect("create realm");
    let user = create_test_user(&engine, realm.id());
    engine
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string("ValidPassword1!".to_string()),
        )
        .expect("set password");

    let token = engine
        .request_password_reset(realm.id(), user.email())
        .expect("request reset")
        .expect("known user should produce token");

    engine
        .reset_password_with_token(
            realm.id(),
            &token,
            &CleartextPassword::from_string("NewValidPassword1!".to_string()),
        )
        .expect("reset should succeed within TTL");

    let token2 = engine
        .request_password_reset(realm.id(), user.email())
        .expect("request second reset")
        .expect("token");
    clock.advance(short_ttl_micros + 1);

    let err = engine
        .reset_password_with_token(
            realm.id(),
            &token2,
            &CleartextPassword::from_string("AnotherPass1!".to_string()),
        )
        .expect_err("expired token must be rejected");
    assert!(
        matches!(err, IdentityError::PasswordResetTokenInvalid),
        "expected PasswordResetTokenInvalid after TTL expiry, got: {err}"
    );
}

fn magic_link_realm_with_ttl(
    engine: &EmbeddedIdentityEngine,
    ttl_micros: i64,
) -> (RealmId, crate::identity::User) {
    let realm = engine
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("ml-ttl-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                magic_link_ttl_micros: Some(ttl_micros),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let user = engine
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: format!("mlttl-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "ML TTL User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    (realm.id().clone(), user)
}

#[test]
fn magic_link_expires_at_realm_configured_short_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let short_ttl: i64 = 5 * 60 * 1_000_000;
    let (realm, user) = magic_link_realm_with_ttl(&engine, short_ttl);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    clock.advance(short_ttl + 1);

    let err = engine
        .validate_magic_link(&realm, response.token())
        .expect_err("token past the realm's 5m TTL must be rejected");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "expected MagicLinkTokenInvalid after the realm TTL elapsed, got: {err:?}"
    );
}

#[test]
fn magic_link_honours_realm_configured_long_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let long_ttl: i64 = 30 * 60 * 1_000_000;
    let (realm, user) = magic_link_realm_with_ttl(&engine, long_ttl);

    let response = engine
        .request_magic_link(&realm, user.email())
        .expect("request_magic_link");
    clock.advance(20 * 60 * 1_000_000);

    let validated = engine
        .validate_magic_link(&realm, response.token())
        .expect("token inside the realm's 30m TTL must still validate");
    assert_eq!(
        validated.as_uuid(),
        user.id().as_uuid(),
        "the redeemed link must resolve to the requesting user"
    );
}

#[test]
fn magic_link_reissue_invalidates_prior_token_under_long_realm_ttl() {
    let (_dir, engine, clock) = setup_engine();
    let long_ttl: i64 = 30 * 60 * 1_000_000;
    let (realm, user) = magic_link_realm_with_ttl(&engine, long_ttl);

    let first = engine
        .request_magic_link(&realm, user.email())
        .expect("first request");
    clock.advance(20 * 60 * 1_000_000);
    let _second = engine
        .request_magic_link(&realm, user.email())
        .expect("second request");

    let err = engine
        .validate_magic_link(&realm, first.token())
        .expect_err("the superseded link must be dead");
    assert!(
        matches!(err, IdentityError::MagicLinkTokenInvalid),
        "expected MagicLinkTokenInvalid for the superseded link, got: {err:?}"
    );
}

#[test]
fn a_new_magic_link_reads_no_link_of_another_address() {
    let (_dir, storage, engine, _clock) = super::session_list_reads::counting_engine();
    let realm = create_test_realm(&engine);
    let mut links = Vec::new();
    for _ in 0..20 {
        let user = create_test_user(&engine, &realm);
        let link = engine
            .request_magic_link(&realm, user.email())
            .expect("a link of somebody else");
        links.push((user, link));
    }
    assert_eq!(
        storage.magic_link_reads.load(Ordering::SeqCst),
        0,
        "asking for a link read links that exist already"
    );
    for (user, link) in links {
        let signed_in = engine
            .redeem_magic_link(&realm, link.token())
            .expect("the newest link of each address signs in");
        assert_eq!(&signed_in.user_id, user.id());
    }
}

#[test]
fn a_magic_link_from_before_the_newest_row_still_signs_in() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let link = engine
        .request_magic_link(&realm, user.email())
        .expect("a link");
    engine
        .storage
        .delete(&realm, &keys::encode_newest_magic_link(user.email()))
        .expect("as an older version stored it");

    let signed_in = engine
        .redeem_magic_link(&realm, link.token())
        .expect("a link that an older version sent");
    assert_eq!(&signed_in.user_id, user.id());
}

#[test]
fn the_cleanup_removes_expired_magic_links_and_keeps_live_ones() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let old = create_test_user(&engine, &realm);
    let new = create_test_user(&engine, &realm);
    engine
        .request_magic_link(&realm, old.email())
        .expect("a link that expires");
    clock.advance(MAGIC_LINK_EXPIRY_MICROS + 3 * 1_000_000);
    let live = engine
        .request_magic_link(&realm, new.email())
        .expect("a live link");

    let stats = engine.sweep_expired(&realm).expect("cleanup");
    assert_eq!(
        stats.magic_links_deleted, 2,
        "the expired link and the row that names it"
    );
    let signed_in = engine
        .redeem_magic_link(&realm, live.token())
        .expect("the live link signs in after the cleanup");
    assert_eq!(&signed_in.user_id, new.id());
}

#[test]
fn email_verify_token_cannot_be_redeemed_twice() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let token = engine
        .issue_email_verification_token(&realm, user.id())
        .expect("issue token");

    let result1 = engine.verify_email_token(&realm, &token);
    assert!(result1.is_ok(), "first redemption should succeed");

    let result2 = engine.verify_email_token(&realm, &token);
    assert!(
        matches!(result2, Err(IdentityError::VerificationTokenInvalid)),
        "second redemption must fail; got: {result2:?}"
    );
}

fn move_to_new_address(engine: &EmbeddedIdentityEngine, realm: &RealmId, user: &User) {
    let request = UpdateUserRequest {
        email: Some("moved@example.com".to_string()),
        ..UpdateUserRequest::default()
    };
    engine
        .update_user(realm, user.id(), &request)
        .expect("change the address");
}

#[test]
fn a_verification_link_proves_only_the_address_it_was_sent_to() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let token = engine
        .issue_email_verification_token(&realm, user.id())
        .expect("issue token");
    move_to_new_address(&engine, &realm, &user);

    assert!(matches!(
        engine.verify_email_token(&realm, &token),
        Err(IdentityError::VerificationTokenInvalid)
    ));
    let user = engine.get_user(&realm, user.id()).expect("get user");
    assert!(!user.expect("user").email_verified());
}

#[test]
fn a_magic_link_signs_in_only_at_the_address_it_was_sent_to() {
    let (_dir, engine, _clock) = setup_engine();
    let (realm, user) = magic_link_realm_with_ttl(&engine, 30 * 60 * 1_000_000);
    let link = engine
        .request_magic_link(&realm, user.email())
        .expect("request");
    move_to_new_address(&engine, &realm, &user);

    assert!(matches!(
        engine.validate_magic_link(&realm, link.token()),
        Err(IdentityError::MagicLinkTokenInvalid)
    ));
}
