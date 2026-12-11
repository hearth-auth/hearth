mod common;

use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::RealmId;
use hearth::identity::{CleartextPassword, CreateRealmRequest, CreateUserRequest, User};

fn create_realm(harness: &common::TestHarness) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("mfa-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    realm.id().clone()
}

fn create_user(harness: &common::TestHarness, realm: &RealmId) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("mfa-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "MFA Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .expect("create user")
}

fn compute_totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let step = unix_secs / 30;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret_bytes);
    let msg = step.to_be_bytes();
    let tag = ring::hmac::sign(&key, &msg);
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    let otp = binary % 1_000_000;
    format!("{otp:06}")
}

#[tokio::test]
async fn mfa_enrollment_full_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("test-password-123!".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    assert!(
        !harness
            .identity()
            .mfa_enabled(&realm, user.id())
            .expect("mfa_enabled"),
        "MFA should not be enabled before enrollment"
    );

    let enrollment = harness
        .identity()
        .enroll_totp(&realm, user.id())
        .expect("enroll_totp");

    assert!(
        !enrollment.secret_base32.is_empty(),
        "secret should be present"
    );
    assert!(
        enrollment.provisioning_uri.starts_with("otpauth://totp/"),
        "URI should be otpauth: {}",
        enrollment.provisioning_uri
    );
    assert_eq!(
        enrollment.recovery_codes.len(),
        8,
        "should have 8 recovery codes"
    );

    assert!(
        !harness
            .identity()
            .mfa_enabled(&realm, user.id())
            .expect("mfa_enabled"),
        "MFA should not be enabled before verification"
    );

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let code = compute_totp_code(&enrollment.secret_base32, now_secs);

    harness
        .identity()
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify_totp_enrollment");

    assert!(
        harness
            .identity()
            .mfa_enabled(&realm, user.id())
            .expect("mfa_enabled"),
        "MFA should be enabled after verification"
    );

    let now_secs2 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let code2 = compute_totp_code(&enrollment.secret_base32, now_secs2);
    let verify_result = harness.identity().verify_totp(&realm, user.id(), &code2);
    if verify_result.is_err() {
        let code3 = compute_totp_code(&enrollment.secret_base32, now_secs2 + 30);
        harness
            .identity()
            .verify_totp(&realm, user.id(), &code3)
            .expect("verify_totp with next step");
    }

    let session = harness
        .identity()
        .create_session(
            &realm,
            user.id(),
            &hearth::identity::SessionContext {
                mfa_proof: hearth::identity::MfaProof::Proved,
                ..hearth::identity::SessionContext::default()
            },
        )
        .expect("create session");
    assert!(
        harness
            .identity()
            .get_session(&realm, session.id())
            .expect("get session")
            .is_some(),
        "session should be valid"
    );
}

#[tokio::test]
async fn mfa_recovery_code_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let enrollment = harness
        .identity()
        .enroll_totp(&realm, user.id())
        .expect("enroll_totp");

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let code = compute_totp_code(&enrollment.secret_base32, now_secs);
    harness
        .identity()
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify enrollment");

    let recovery_code = &enrollment.recovery_codes.as_slice()[0];
    harness
        .identity()
        .verify_recovery_code(&realm, user.id(), recovery_code)
        .expect("verify_recovery_code first use");

    let err = harness
        .identity()
        .verify_recovery_code(&realm, user.id(), recovery_code)
        .expect_err("recovery code should be consumed");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidMfaCode),
        "should be InvalidMfaCode, got: {err:?}"
    );

    harness
        .identity()
        .disable_mfa(&realm, user.id())
        .expect("disable_mfa");

    assert!(
        !harness
            .identity()
            .mfa_enabled(&realm, user.id())
            .expect("mfa_enabled"),
        "MFA should be disabled"
    );

    let enrollment2 = harness
        .identity()
        .enroll_totp(&realm, user.id())
        .expect("re-enroll after disable");
    assert_ne!(
        enrollment.secret_base32, enrollment2.secret_base32,
        "new enrollment should have a different secret"
    );
}

#[tokio::test]
async fn mfa_disable_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("disable-test-pw!".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set password");

    let enrollment = harness
        .identity()
        .enroll_totp(&realm, user.id())
        .expect("enroll_totp");

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let code = compute_totp_code(&enrollment.secret_base32, now_secs);
    harness
        .identity()
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify enrollment");

    assert!(
        harness
            .identity()
            .mfa_enabled(&realm, user.id())
            .expect("mfa_enabled"),
        "MFA should be enabled"
    );

    harness
        .identity()
        .disable_mfa(&realm, user.id())
        .expect("disable_mfa");

    assert!(
        !harness
            .identity()
            .mfa_enabled(&realm, user.id())
            .expect("mfa_enabled"),
        "MFA should be disabled after disable_mfa"
    );

    let pw2 = CleartextPassword::from_string("disable-test-pw!".to_string());
    let verified = harness
        .identity()
        .verify_password(&realm, user.id(), &pw2)
        .expect("verify_password");
    assert!(verified, "password should still verify after MFA disable");

    let err = harness
        .identity()
        .verify_totp(&realm, user.id(), "123456")
        .expect_err("verify_totp should fail");
    assert!(
        matches!(err, hearth::identity::IdentityError::MfaNotEnabled),
        "should be MfaNotEnabled, got: {err:?}"
    );

    let err = harness
        .identity()
        .disable_mfa(&realm, user.id())
        .expect_err("disable_mfa should fail");
    assert!(
        matches!(err, hearth::identity::IdentityError::MfaNotEnabled),
        "should be MfaNotEnabled, got: {err:?}"
    );
}

#[tokio::test]
async fn audit_mfa_enabled_on_enrollment_confirm() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("audit-mfa-enroll!".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set_password");

    let enrollment = harness
        .identity()
        .enroll_totp(&realm, user.id())
        .expect("enroll_totp");

    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let code = compute_totp_code(&enrollment.secret_base32, unix_secs);

    harness
        .identity()
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify_totp_enrollment");

    let events = harness
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::MfaEnabled),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("query audit");

    assert_eq!(
        events.len(),
        1,
        "expected exactly one MfaEnabled event, got {}: {events:?}",
        events.len()
    );
    assert_eq!(events[0].action, AuditAction::MfaEnabled);
    assert_eq!(events[0].resource_id, user.id().as_uuid().to_string());
}

#[tokio::test]
async fn audit_mfa_disabled_on_disable_mfa() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user(&harness, &realm);

    let pw = CleartextPassword::from_string("audit-mfa-disable!".to_string());
    harness
        .identity()
        .set_password(&realm, user.id(), &pw)
        .expect("set_password");

    let enrollment = harness
        .identity()
        .enroll_totp(&realm, user.id())
        .expect("enroll_totp");

    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let code = compute_totp_code(&enrollment.secret_base32, unix_secs);

    harness
        .identity()
        .verify_totp_enrollment(&realm, user.id(), &code)
        .expect("verify_totp_enrollment");

    harness
        .identity()
        .disable_mfa(&realm, user.id())
        .expect("disable_mfa");

    let events = harness
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::MfaDisabled),
            ..AuditQuery::for_realm(realm.clone())
        })
        .expect("query audit");

    assert_eq!(
        events.len(),
        1,
        "expected exactly one MfaDisabled event, got {}: {events:?}",
        events.len()
    );
    assert_eq!(events[0].action, AuditAction::MfaDisabled);
    assert_eq!(events[0].resource_id, user.id().as_uuid().to_string());
}
