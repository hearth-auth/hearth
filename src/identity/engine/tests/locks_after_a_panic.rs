use std::sync::Mutex;

use super::*;

fn panic_under<T>(lock: &Mutex<T>) {
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = lock.lock().expect("lock");
        panic!("a request panics while it holds the lock");
    }));
    assert!(panicked.is_err_and(|_| lock.is_poisoned()));
}

#[test]
fn a_panic_under_a_shared_lock_does_not_stop_later_requests() {
    let (_dir, engine, _clock) = setup_engine();
    panic_under(&engine.realm_ops_lock);
    panic_under(&engine.org_write_lock);
    for trackers in [
        &engine.attempt_trackers,
        &engine.mfa_attempt_trackers,
        &engine.magic_link_rate_trackers,
        &engine.password_reset_rate_trackers,
        &engine.registration_email_rate_trackers,
        &engine.registration_ip_rate_trackers,
        &engine.ip_login_rate_trackers,
    ] {
        panic_under(trackers);
    }
    for locks in [
        &engine.session_limit_locks,
        &engine.jti_locks,
        &engine.token_redemption_locks,
        &engine.approval_locks,
        &engine.txn_locks,
        &engine.code_exchange_locks,
        &engine.session_row_locks,
        &engine.grant_family_locks,
        &engine.otp_redemption_locks,
    ] {
        panic_under(locks);
        let held = advisory_lock::AdvisoryLock::acquire(locks, "key");
        panic_under(held.mutex());
        drop(held.lock());
    }
    panic_under(&engine.mfa_dek_cache);
    panic_under(&engine.dpop_nonce_cache);
    panic_under(&engine.realm_saml_keys);

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig {
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone();
    engine
        .create_organization(
            &realm,
            &CreateOrganizationRequest {
                name: "Sales".to_string(),
                slug: "sales".to_string(),
                ..Default::default()
            },
        )
        .expect("create organization");
    let password = || CleartextPassword::from_string("correct horse battery".to_string());
    let user = engine
        .register_user(
            &realm,
            &RegisterUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: password(),
                client_ip: Some("192.0.2.1".to_string()),
                invitation_token: None,
            },
        )
        .expect("register")
        .user_id;
    let right = engine.verify_password(&realm, &user, &password());
    assert!(right.expect("verify"));
    let wrong = CleartextPassword::from_string("not the password".to_string());
    assert!(!engine
        .verify_password(&realm, &user, &wrong)
        .expect("verify"));
    engine.record_ip_login_attempt(&realm, "192.0.2.1");
    engine
        .check_ip_login_rate_limit(&realm, "192.0.2.1")
        .expect("one attempt is within the limit");
    engine
        .request_magic_link(&realm, "ada@example.com")
        .expect("magic link");
    engine
        .request_password_reset(&realm, "ada@example.com")
        .expect("password reset");
    let enrolled = engine.enroll_totp(&realm, &user).expect("enroll");
    assert!(enrolled.provisioning_uri.starts_with("otpauth://"));
}
