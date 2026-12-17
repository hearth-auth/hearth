use super::*;

#[test]
fn locked_absent_and_wrong_password_logins_all_do_one_hash() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 10_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let attempt = CleartextPassword::from_string("wrong-pw-9999".to_string());

    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &attempt);
    assert!(matches!(result, Ok(false)), "got {result:?}");
    let wrong_password = credentials::hash_verification_count() - before;

    let absent = UserId::new(uuid::Uuid::new_v4());
    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, &absent, &attempt);
    assert!(
        matches!(result, Err(IdentityError::InvalidCredential { .. })),
        "got {result:?}"
    );
    let unknown_user = credentials::hash_verification_count() - before;

    for _ in 0..2 {
        let _ = engine.verify_password(&realm, user.id(), &attempt);
    }
    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &attempt);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "the account must be locked by now; got {result:?}"
    );
    let locked_out = credentials::hash_verification_count() - before;

    assert_eq!(
        (wrong_password, unknown_user, locked_out),
        (1, 1, 1),
        "a wrong password, an unknown account and a locked account must \
         each cost exactly one hash verification; a locked account that \
         skipped the hash answered ~12 ms faster and so revealed that the \
         account exists (audit 2026-08-28 §4.17#5)"
    );
}

#[test]
fn a_locked_account_does_not_verify_the_real_credential() {
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(1, 10_000_000);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong-pw-9999".to_string());
    let _ = engine.verify_password(&realm, user.id(), &wrong);

    let correct = CleartextPassword::from_string("correct-pw12".to_string());
    let before = credentials::hash_verification_count();
    let result = engine.verify_password(&realm, user.id(), &correct);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "a locked account must be refused even with the right password; got {result:?}"
    );
    assert_eq!(
        credentials::hash_verification_count() - before,
        1,
        "the locked arm must do one dummy verification, not zero and not two"
    );
}

#[test]
fn rate_limiting_engages_after_max_failures() {
    let lockout_micros = 10_000_000;
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, lockout_micros);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("correct-pw12".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let result = engine.verify_password(&realm, user.id(), &wrong);
        assert!(
            result.is_ok(),
            "attempt {i} should not be rate limited yet: {result:?}"
        );
        assert!(!result.expect("ok"), "wrong password should not verify");
    }

    let correct = CleartextPassword::from_string("correct-pw12".to_string());
    let result = engine.verify_password(&realm, user.id(), &correct);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "should be rate limited after 3 failures, got: {result:?}"
    );
}

#[test]
fn rate_limiting_resets_on_successful_verification() {
    let lockout_micros = 10_000_000;
    let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, lockout_micros);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("my-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for _ in 0..2 {
        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &wrong)
            .expect("should not be rate limited");
        assert!(!result);
    }

    let correct = CleartextPassword::from_string("my-password1".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &correct)
        .expect("should succeed");
    assert!(result);

    for _ in 0..2 {
        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &wrong)
            .expect("should not be rate limited after reset");
        assert!(!result);
    }
}

#[test]
fn rate_limiting_expires_after_lockout_window() {
    let lockout_micros = 10_000_000;
    let (_dir, engine, clock) = setup_engine_with_rate_limit(3, lockout_micros);
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);

    let pw = CleartextPassword::from_string("my-password1".to_string());
    engine
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    for i in 0..3 {
        let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    let correct = CleartextPassword::from_string("my-password1".to_string());
    assert!(
        matches!(
            engine.verify_password(&realm, user.id(), &correct),
            Err(IdentityError::RateLimited)
        ),
        "should be locked out"
    );

    clock.advance(lockout_micros + 1);

    let correct = CleartextPassword::from_string("my-password1".to_string());
    let result = engine
        .verify_password(&realm, user.id(), &correct)
        .expect("should be allowed after lockout expires");
    assert!(result, "correct password should verify after lockout");
}

fn open_engine_at(
    dir: &tempfile::TempDir,
    max_attempts: u32,
    lockout_micros: i64,
    clock: &Arc<FakeClock>,
) -> EmbeddedIdentityEngine {
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("reopen storage"),
    ) as Arc<dyn StorageEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    EmbeddedIdentityEngine::new(
        storage,
        Arc::clone(clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                max_failed_attempts: max_attempts,
                lockout_duration_micros: lockout_micros,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
}

#[test]
fn wal_lockout_survives_restart() {
    let lockout_micros = 60_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let realm;
    let user_id;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));
        realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        user_id = user.id().clone();
        engine
            .set_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("valid-password1".to_string()),
            )
            .expect("set password");
        for i in 0..3 {
            let _ = engine.verify_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string(format!("bad-{i}")),
            );
        }
        assert!(
            matches!(
                engine.verify_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string("valid-password1".to_string())
                ),
                Err(IdentityError::RateLimited)
            ),
            "should be locked out before restart"
        );
    }

    let engine2 = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));
    let result = engine2.verify_password(
        &realm,
        &user_id,
        &CleartextPassword::from_string("valid-password1".to_string()),
    );
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "lockout must persist across restart; got: {result:?}"
    );
}

#[test]
fn wal_expired_lockout_cleared_on_restart() {
    let lockout_micros = 10_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

    let realm;
    let user_id;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));
        realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        user_id = user.id().clone();
        engine
            .set_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("valid-password1".to_string()),
            )
            .expect("set password");
        for i in 0..3 {
            let _ = engine.verify_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string(format!("bad-{i}")),
            );
        }
    }

    clock.advance(lockout_micros + 1);

    let engine2 = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));
    let result = engine2.verify_password(
        &realm,
        &user_id,
        &CleartextPassword::from_string("valid-password1".to_string()),
    );
    assert!(
        matches!(result, Ok(true)),
        "expired lockout must not persist; got: {result:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn wal_rate_trackers_survive_restart() {
    let lockout_micros = 60_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let ip = "192.0.2.1";
    let test_email = "addr@example.com";

    let realm;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));
        realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();
        engine
            .set_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("correct-pw12".to_string()),
            )
            .expect("set password");

        let _ = engine.verify_password(
            &realm,
            &user_id,
            &CleartextPassword::from_string("wrong-pw".to_string()),
        );

        engine.record_ip_login_attempt(&realm, ip);
        engine.record_mfa_failed_attempt(&realm, &user_id);
        engine.record_magic_link_request(&realm, test_email);
        engine.record_password_reset_request(&realm, test_email);
        engine.record_registration_attempt(&realm, test_email, None);

        let now = clock.now().as_micros();
        engine
            .registration_ip_rate_trackers
            .lock()
            .expect("lock")
            .insert(
                "10.0.0.1".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: now,
                },
            );
    }

    let engine2 = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));

    assert_eq!(
        engine2.attempt_trackers.lock().expect("lock").len(),
        1,
        "attempt_trackers must survive restart"
    );
    assert_eq!(
        engine2.ip_login_rate_trackers.lock().expect("lock").len(),
        1,
        "ip_login_rate_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2.mfa_attempt_trackers.lock().expect("lock").len(),
        1,
        "mfa_attempt_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2.magic_link_rate_trackers.lock().expect("lock").len(),
        1,
        "magic_link_rate_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2
            .password_reset_rate_trackers
            .lock()
            .expect("lock")
            .len(),
        1,
        "password_reset_rate_trackers must survive restart (HEA-1669)"
    );
    assert_eq!(
        engine2
            .registration_email_rate_trackers
            .lock()
            .expect("lock")
            .len(),
        1,
        "registration_email_rate_trackers must survive restart (HEA-1669)"
    );

    assert!(
        engine2
            .registration_ip_rate_trackers
            .lock()
            .expect("lock")
            .is_empty(),
        "registration_ip_rate_trackers are in-memory only — should not survive restart"
    );
}

#[test]
fn wal_rate_limit_keys_do_not_carry_the_plaintext_email() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let engine = open_engine_at(&dir, 3, 60_000_000, &Arc::clone(&clock));
    let realm = create_test_realm(&engine);
    let test_email = "addr@example.com";

    engine.record_magic_link_request(&realm, test_email);
    engine.record_password_reset_request(&realm, test_email);
    engine.record_registration_attempt(&realm, test_email, None);

    for prefix in [
        keys::magic_link_rl_scan_prefix(),
        keys::password_reset_rl_scan_prefix(),
        keys::registration_email_rl_scan_prefix(),
    ] {
        let end = keys::prefix_end(&prefix);
        let entries = engine.storage.scan(&realm, &prefix, &end).expect("scan");
        assert_eq!(entries.len(), 1, "exactly one counter per tracker family");
        let key = String::from_utf8_lossy(&entries[0].key).into_owned();
        assert!(
            !key.contains(test_email),
            "rate-limit key must not carry the plaintext email: {key}"
        );
        assert!(
            !key.contains("addr") && !key.contains("example.com"),
            "rate-limit key must not carry any part of the address: {key}"
        );
    }
}

#[test]
fn ip_login_rate_limit_survives_restart_mid_brute_force() {
    let lockout_micros = 60_000_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let test_ip = "10.0.0.99";

    let realm;
    {
        let engine = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));
        realm = create_test_realm(&engine);

        let ip_max = engine.config.rate_limit.ip_max_attempts;
        for _ in 0..ip_max {
            engine.record_ip_login_attempt(&realm, test_ip);
        }

        assert!(
            matches!(
                engine.check_ip_login_rate_limit(&realm, test_ip),
                Err(IdentityError::RateLimited)
            ),
            "IP should be rate-limited before restart"
        );
    }

    let engine2 = open_engine_at(&dir, 3, lockout_micros, &Arc::clone(&clock));

    assert!(
        matches!(
            engine2.check_ip_login_rate_limit(&realm, test_ip),
            Err(IdentityError::RateLimited)
        ),
        "IP rate limit must persist across restart (HEA-1669)"
    );
}

#[test]
fn sweep_expired_forgets_a_below_threshold_failure_count_after_a_day() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    engine.record_failed_attempt(&realm, user.id());
    engine.record_mfa_failed_attempt(&realm, user.id());

    clock.advance(FAILURE_MEMORY_MICROS);
    engine.sweep_expired(&realm).expect("sweep");

    assert!(
        engine.attempt_trackers.lock().expect("lock").is_empty(),
        "a day-old password failure count below the threshold must be forgotten"
    );
    assert!(
        engine.mfa_attempt_trackers.lock().expect("lock").is_empty(),
        "a day-old MFA failure count below the threshold must be forgotten"
    );
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_attempt_tracker(user.id()))
            .expect("storage get")
            .is_none(),
        "the stored count must go too, or a restart loads it again"
    );
}

#[test]
fn sweep_expired_keeps_a_failure_count_younger_than_a_day() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    engine.record_failed_attempt(&realm, user.id());
    engine.record_mfa_failed_attempt(&realm, user.id());

    clock.advance(FAILURE_MEMORY_MICROS - 1_000_000);
    engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(engine.attempt_trackers.lock().expect("lock").len(), 1);
    assert_eq!(engine.mfa_attempt_trackers.lock().expect("lock").len(), 1);
    assert!(
        engine
            .storage
            .get(&realm, &keys::encode_attempt_tracker(user.id()))
            .expect("storage get")
            .is_some(),
        "a recent stored count must stay"
    );
}

#[test]
fn sweep_expired_keeps_a_failure_count_at_the_lockout_threshold() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let (max_attempts, _) = engine.effective_rate_limit(&realm);
    for _ in 0..max_attempts {
        engine.record_failed_attempt(&realm, user.id());
    }
    for _ in 0..EmbeddedIdentityEngine::MFA_MAX_ATTEMPTS {
        engine.record_mfa_failed_attempt(&realm, user.id());
    }

    clock.advance(2 * FAILURE_MEMORY_MICROS);
    engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        engine.attempt_trackers.lock().expect("lock").len(),
        1,
        "a password failure count at the threshold must stay"
    );
    assert_eq!(
        engine.mfa_attempt_trackers.lock().expect("lock").len(),
        1,
        "an MFA failure count at the threshold must stay"
    );
}

#[test]
fn sweep_expired_prunes_stale_rate_tracker_entries() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let t0 = clock.now().as_micros();
    {
        let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
        map.insert(
            "magic:realm1:old1@example.com".to_string(),
            AttemptTracker {
                failed_count: 3,
                last_failure_micros: t0,
            },
        );
        map.insert(
            "magic:realm1:old2@example.com".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    }

    clock.advance(3 * 60 * 60 * 1_000_000);

    let t_fresh = clock.now().as_micros();
    {
        let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
        map.insert(
            "magic:realm1:recent@example.com".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t_fresh,
            },
        );
    }

    let stats = engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        stats.rate_trackers_pruned, 2,
        "two stale magic-link entries must be pruned"
    );

    let map = engine.magic_link_rate_trackers.lock().expect("lock");
    assert_eq!(map.len(), 1, "only the recent entry must survive");
    assert!(
        map.contains_key("magic:realm1:recent@example.com"),
        "fresh entry must be kept"
    );
}

#[test]
fn sweep_expired_does_not_prune_recent_rate_tracker_entries() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let now = clock.now().as_micros();
    {
        let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
        map.insert(
            "magic:realm1:fresh@example.com".to_string(),
            AttemptTracker {
                failed_count: 2,
                last_failure_micros: now,
            },
        );
    }

    let stats = engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        stats.rate_trackers_pruned, 0,
        "fresh entry must not be pruned"
    );

    let map = engine.magic_link_rate_trackers.lock().expect("lock");
    assert_eq!(map.len(), 1, "fresh entry must survive");
}

#[test]
fn sweep_expired_prunes_all_five_rate_tracker_maps() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);

    let t0 = clock.now().as_micros();

    engine
        .magic_link_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine
        .password_reset_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine
        .registration_email_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine
        .registration_ip_rate_trackers
        .lock()
        .expect("lock")
        .insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );
    engine.ip_login_rate_trackers.lock().expect("lock").insert(
        "k".to_string(),
        AttemptTracker {
            failed_count: 1,
            last_failure_micros: t0,
        },
    );

    clock.advance(3 * 60 * 60 * 1_000_000);

    let stats = engine.sweep_expired(&realm).expect("sweep");

    assert_eq!(
        stats.rate_trackers_pruned, 5,
        "one stale entry from each of the five maps must be pruned"
    );
}
