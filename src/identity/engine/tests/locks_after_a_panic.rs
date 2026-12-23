use super::*;
use crate::core::panic_under;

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
    ] {
        panic_under(trackers);
    }
    panic_under(&engine.ip_login_rate_trackers);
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
        drop(held.hold());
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

#[test]
fn a_deleted_realm_leaves_no_key_in_memory_after_a_panic() {
    let (_dir, engine, _clock) = setup_engine();
    let request = CreateRealmRequest {
        name: "acme".to_string(),
        config: None,
    };
    let realm = engine.create_realm(&request).expect("create").id().clone();
    let enroll = |email: &str| {
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: "Ada".to_string(),
            ..Default::default()
        };
        let user = engine.create_user(&realm, &request).expect("user");
        engine.enroll_totp(&realm, user.id()).expect("enroll");
        user.id().clone()
    };
    enroll("ada@example.com");
    panic_under(&engine.mfa_dek_cache);
    panic_under(&engine.dummy_hashes);
    panic_under(&engine.dpop_nonce_cache);

    let archived = UpdateRealmRequest {
        status: Some(RealmStatus::Archived),
        ..Default::default()
    };
    engine.update_realm(&realm, &archived).expect("archive");
    engine.delete_realm(&realm).expect("delete");
    engine
        .import_realm(&request, Some(realm.clone()), None, None)
        .expect("the same realm id again");
    let user = enroll("bob@example.com");

    crate::core::LockUnpoisoned::lock_unpoisoned(&engine.mfa_dek_cache).clear();
    let secret = engine
        .load_pending_totp_secret(&realm, &user, None)
        .expect("the stored key of the new realm opens the secret");
    assert!(secret.is_some_and(|s| !s.is_empty()));
}
