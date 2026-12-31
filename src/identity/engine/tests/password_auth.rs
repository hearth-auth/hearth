use super::*;

#[test]
fn set_and_verify_password_correct() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("my-secure-password".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let pw_check = CleartextPassword::from_string("my-secure-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &pw_check)
        .expect("verify");
    assert!(result, "correct password should verify");
}

#[test]
fn set_and_verify_password_wrong() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("correct-password".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &wrong)
        .expect("verify");
    assert!(!result, "wrong password should not verify");
}

#[test]
fn set_password_nonexistent_user_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let pw = CleartextPassword::from_string("valid-password1".to_string());

    let err = engine
        .set_password(&realm, &UserId::generate(), &pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::UserNotFound));
}

#[test]
fn verify_password_nonexistent_user_returns_generic_error() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let pw = CleartextPassword::from_string("password".to_string());

    let err = engine
        .verify_password(&realm, &UserId::generate(), &pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));
}

#[test]
fn verify_password_no_credential_returns_generic_error() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("password".to_string());

    let err = engine
        .verify_password(&realm, user.id(), &pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));
}

fn argon2_params_of(phc: &str) -> (u32, u32, u32) {
    let params = phc.split('$').nth(3).expect("PHC params segment");
    let mut memory_kib = 0;
    let mut time_cost = 0;
    let mut parallelism = 0;
    for pair in params.split(',') {
        let (name, raw) = pair.split_once('=').expect("k=v");
        let value: u32 = raw.parse().expect("numeric param");
        match name {
            "m" => memory_kib = value,
            "t" => time_cost = value,
            "p" => parallelism = value,
            _ => {}
        }
    }
    (memory_kib, time_cost, parallelism)
}

fn realm_with_argon2(engine: &EmbeddedIdentityEngine, memory_cost: u32, time_cost: u32) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("tuned-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_memory_cost: Some(memory_cost),
                password_time_cost: Some(time_cost),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn setup_production_engine() -> (tempfile::TempDir, EmbeddedIdentityEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::default(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");
    (dir, engine)
}

fn create_realm_with_argon2(
    engine: &EmbeddedIdentityEngine,
    memory_cost: Option<u32>,
    time_cost: Option<u32>,
) -> Result<Realm, IdentityError> {
    engine.create_realm(&CreateRealmRequest {
        name: format!("floor-realm-{}", uuid::Uuid::new_v4()),
        config: Some(RealmConfig {
            password_memory_cost: memory_cost,
            password_time_cost: time_cost,
            ..RealmConfig::default()
        }),
    })
}

#[test]
fn create_realm_refuses_argon2_cost_below_the_owasp_floor() {
    let (_dir, engine) = setup_production_engine();
    let err = create_realm_with_argon2(&engine, Some(1_024), Some(1))
        .expect_err("m=1024 t=1 is far below the OWASP floor and must be refused");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
        "expected an InvalidInput naming OWASP, got: {err:?}"
    );
}

#[test]
fn create_realm_refuses_a_lone_time_cost_that_drops_below_the_floor() {
    let (_dir, engine) = setup_production_engine();
    let err = create_realm_with_argon2(&engine, None, Some(1))
        .expect_err("t=1 against the 19456-KiB base must be refused");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
        "expected an InvalidInput naming OWASP, got: {err:?}"
    );
}

#[test]
fn create_realm_accepts_argon2_cost_at_and_above_the_floor() {
    let (_dir, engine) = setup_production_engine();
    create_realm_with_argon2(&engine, Some(19_456), Some(2)).expect("the t=2 OWASP set");
    create_realm_with_argon2(&engine, Some(47_104), Some(1)).expect("the t=1 OWASP set");
    create_realm_with_argon2(&engine, Some(65_536), Some(3)).expect("stronger than either set");
    create_realm_with_argon2(&engine, None, None).expect("no override at all");
}

#[test]
fn update_realm_refuses_argon2_cost_below_the_owasp_floor() {
    let (_dir, engine) = setup_production_engine();
    let realm = create_realm_with_argon2(&engine, None, None).expect("create realm");
    let err = engine
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    password_memory_cost: Some(256),
                    password_time_cost: Some(1),
                    ..RealmConfig::default()
                }),
                ..Default::default()
            },
        )
        .expect_err("an update must be gated exactly as a create is");
    assert!(
        matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
        "expected an InvalidInput naming OWASP, got: {err:?}"
    );
    let stored = engine.get_realm(realm.id()).expect("get").expect("present");
    assert_eq!(stored.config().password_memory_cost, None);
}

#[test]
fn a_test_engine_below_the_floor_does_not_enforce_it_on_realms() {
    let (_dir, engine, _clock) = setup_engine();
    create_realm_with_argon2(&engine, Some(1_024), Some(1))
        .expect("a fast_for_testing engine must not enforce the production floor");
}

#[test]
fn dummy_hash_is_built_from_the_realms_argon2_parameters() {
    let (_dir, engine, _clock) = setup_engine();
    let tuned = realm_with_argon2(&engine, 2048, 3);

    let dummy = engine.dummy_hash_for_realm(&tuned);
    let (m, t, _p) = argon2_params_of(&dummy);
    assert_eq!(
        (m, t),
        (2048, 3),
        "the absent-user dummy hash must cost what the realm's real \
         credentials cost, else a tuned realm leaks account existence by \
         timing; got {dummy}"
    );
}

#[test]
fn the_dummy_hash_follows_a_change_of_the_realms_argon2_parameters() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with_argon2(&engine, 1024, 1);
    engine.dummy_hash_for_realm(&realm);

    engine
        .update_realm(
            &realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    password_memory_cost: Some(2048),
                    password_time_cost: Some(3),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("change the cost");

    let (m, t, _p) = argon2_params_of(&engine.dummy_hash_for_realm(&realm));
    assert_eq!((m, t), (2048, 3));
}

#[test]
fn a_peppered_password_cannot_be_used_again() {
    let (_dir, engine, _clock) = setup_engine_with(IdentityConfig {
        credential: CredentialConfig::fast_for_testing_with_pepper(
            1,
            crate::identity::PepperKey::new(vec![0x11; 32]).expect("pepper"),
        ),
        ..IdentityConfig::default()
    });
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "peppered".to_string(),
            config: Some(RealmConfig {
                password_policy: Some(crate::identity::PasswordPolicy {
                    history_depth: Some(2),
                    ..Default::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    let user = create_test_user(&engine, &realm);
    let set = |text: &str| {
        engine.set_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string(text.to_string()),
        )
    };
    set("first-long-password-1").expect("first");
    assert!(matches!(
        set("first-long-password-1"),
        Err(IdentityError::PasswordReused)
    ));
    set("second-long-password-2").expect("second");
    assert!(matches!(
        set("first-long-password-1"),
        Err(IdentityError::PasswordReused)
    ));
}

#[test]
fn two_realms_with_different_argon2_get_different_dummy_hashes() {
    let (_dir, engine, _clock) = setup_engine();
    let cheap = realm_with_argon2(&engine, 1024, 1);
    let dear = realm_with_argon2(&engine, 4096, 3);

    assert_eq!(
        argon2_params_of(&engine.dummy_hash_for_realm(&cheap)).0,
        1024
    );
    assert_eq!(
        argon2_params_of(&engine.dummy_hash_for_realm(&dear)).0,
        4096
    );
}

#[test]
fn untuned_realm_dummy_hash_matches_the_engine_base_config() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let base = CredentialConfig::fast_for_testing();

    let (m, t, p) = argon2_params_of(&engine.dummy_hash_for_realm(&realm));
    assert_eq!(
        (m, t, p),
        (base.memory_cost_kib, base.time_cost, base.parallelism),
        "a realm with no Argon2 override must inherit the engine base config"
    );
}

#[test]
fn deleting_a_realm_drops_its_dummy_hash() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let cached = |engine: &EmbeddedIdentityEngine| {
        engine
            .dummy_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&realm)
    };
    engine.dummy_hash_for_realm(&realm);
    assert!(cached(&engine), "the dummy hash is cached on first use");

    archive_test_realm(&engine, &realm);
    engine.delete_realm(&realm).expect("delete realm");

    assert!(
        !cached(&engine),
        "the deleted realm's dummy hash must leave the cache"
    );
}

async fn audit_holds_realm_state_after_delete(background_threshold: usize) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        cascade_background_threshold: background_threshold,
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        identity_config,
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine creation");

    let realm = create_test_realm(&engine);
    create_test_user(&engine, &realm);
    assert!(
        audit.holds_realm_state(&realm),
        "an audited write caches the realm's chain lock and HMAC key"
    );

    archive_test_realm(&engine, &realm);
    engine.delete_realm(&realm).expect("delete realm");
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }

    audit.holds_realm_state(&realm)
}

#[tokio::test]
async fn deleting_a_realm_drops_its_audit_state() {
    assert!(
        !audit_holds_realm_state_after_delete(usize::MAX).await,
        "the deleted realm's audit chain lock and HMAC key must leave memory"
    );
}

#[tokio::test]
async fn deleting_a_large_realm_drops_its_audit_state() {
    assert!(
        !audit_holds_realm_state_after_delete(0).await,
        "the deleted realm's audit chain lock and HMAC key must leave memory"
    );
}

#[test]
fn absent_user_hashes_exactly_once_on_a_tuned_realm() {
    let (_dir, engine, _clock) = setup_engine();
    let tuned = realm_with_argon2(&engine, 1024, 1);
    let pw = CleartextPassword::from_string("password12".to_string());

    let _ = engine.verify_password(&tuned, &UserId::generate(), &pw);

    let before = credentials::hash_verification_count();
    let _ = engine.verify_password(&tuned, &UserId::generate(), &pw);
    assert_eq!(
        credentials::hash_verification_count() - before,
        1,
        "an absent-user login must perform exactly one hash verification"
    );
}

#[test]
fn locked_account_still_performs_the_password_hash() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &pw);
    let hashes = credentials::hash_verification_count() - before;

    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "a locked account must still be refused, got: {result:?}"
    );
    assert_eq!(
        hashes, 1,
        "the lockout decision must be applied AFTER the hash, else a locked \
         (therefore existing) account answers faster than a nonexistent one"
    );
}

#[test]
fn locked_and_absent_accounts_do_the_same_hashing_work() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");
    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }
    let _ = engine.verify_password(&realm, &UserId::generate(), &pw);

    let a = credentials::hash_verification_count();
    let locked = engine.verify_password(&realm, user.id(), &pw);
    let b = credentials::hash_verification_count();
    let absent = engine.verify_password(&realm, &UserId::generate(), &pw);
    let c = credentials::hash_verification_count();

    assert!(matches!(locked, Err(IdentityError::RateLimited)));
    assert!(matches!(
        absent,
        Err(IdentityError::InvalidCredential { .. })
    ));
    assert_eq!(
        b - a,
        c - b,
        "locked-existing and absent accounts must hash the same number of times"
    );
}

#[test]
fn locked_account_with_the_correct_password_never_reports_success() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");
    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    for _ in 0..2 {
        let result = engine.verify_password(&realm, user.id(), &pw);
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "a correct password on a locked account must stay RateLimited, got {result:?}"
        );
    }
}

#[test]
fn user_with_no_credential_and_absent_user_hash_the_same_number_of_times() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let credless = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("password12".to_string());
    let _ = engine.verify_password(&realm, &UserId::generate(), &pw);

    let a = credentials::hash_verification_count();
    let _ = engine.verify_password(&realm, credless.id(), &pw);
    let b = credentials::hash_verification_count();
    let _ = engine.verify_password(&realm, &UserId::generate(), &pw);
    let c = credentials::hash_verification_count();

    assert_eq!(
        b - a,
        c - b,
        "no-credential and absent-user arms must match"
    );
}

#[test]
fn change_password_succeeds() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let old_pw = CleartextPassword::from_string("old-password".to_string());
    engine
        .set_password(&realm, user.id(), &old_pw)
        .expect("set password");

    let old_for_change = CleartextPassword::from_string("old-password".to_string());
    let new_pw = CleartextPassword::from_string("new-password".to_string());
    engine
        .change_password(&realm, user.id(), &old_for_change, &new_pw)
        .expect("change password");

    let old_check = CleartextPassword::from_string("old-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &old_check)
        .expect("verify old");
    assert!(!result, "old password should no longer verify");

    let new_check = CleartextPassword::from_string("new-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &new_check)
        .expect("verify new");
    assert!(result, "new password should verify");
}

#[test]
fn change_password_wrong_old_fails() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("real-password".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong_old = CleartextPassword::from_string("wrong-old".to_string());
    let new_pw = CleartextPassword::from_string("new-password".to_string());
    let err = engine
        .change_password(&realm, user.id(), &wrong_old, &new_pw)
        .expect_err("should fail");
    assert!(matches!(err, IdentityError::InvalidCredential { .. }));

    let orig = CleartextPassword::from_string("real-password".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &orig)
        .expect("verify");
    assert!(result, "original password should still verify");
}

#[test]
fn a_password_check_for_an_unknown_user_does_the_same_work() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    engine
        .set_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("valid-password1".to_string()),
        )
        .expect("set password");

    let rows = || {
        let rows = engine.storage.scan(&realm, &[], &[0xFF; 64]).expect("scan");
        rows.len()
    };
    let work_for = |user_id: &UserId| {
        let before = (credentials::hash_verification_count(), rows());
        let wrong = CleartextPassword::from_string("wrong".to_string());
        let answer = engine.verify_password(&realm, user_id, &wrong);
        assert!(!answer.unwrap_or(false), "a wrong password was accepted");
        (
            credentials::hash_verification_count() - before.0,
            rows() - before.1,
        )
    };

    let known = work_for(user.id());
    assert_eq!(known.0, 1, "one password check is one hash");
    assert!(known.1 > 0, "a failed check is recorded");
    assert_eq!(
        work_for(&UserId::generate()),
        known,
        "(hashes, new rows) of an unknown user"
    );
}
