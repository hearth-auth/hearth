use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::{Clock, SystemClock};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, IdentityError, MfaProof, RealmConfig,
    SessionContext,
};

const PASSWORD: &str = "S3cur3P@ss!1";

fn compute_totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret_bytes = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("decode base32");
    let step = unix_secs / 30;
    let key = aws_lc_rs::hmac::Key::new(
        aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        &secret_bytes,
    );
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    format!("{:06}", binary % 1_000_000)
}

fn now_secs() -> u64 {
    u64::try_from(SystemClock.now().as_secs()).unwrap_or_default()
}

async fn mfa_realm_and_user(
    label: &str,
) -> (
    common::TestHarness,
    hearth::identity::Realm,
    hearth::identity::User,
) {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("{label}-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm");
    let user = h
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "MFA User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    h.identity()
        .set_password(
            realm.id(),
            user.id(),
            &CleartextPassword::from_string(PASSWORD.to_string()),
        )
        .expect("set password");
    (h, realm, user)
}

fn enrol_totp(
    h: &common::TestHarness,
    realm: &hearth::identity::Realm,
    user_id: &hearth::core::UserId,
) -> String {
    let enrollment = h
        .identity()
        .enroll_totp(realm.id(), user_id)
        .expect("enroll_totp");
    let code = compute_totp_code(&enrollment.secret_base32, now_secs());
    h.identity()
        .verify_totp_enrollment(realm.id(), user_id, &code)
        .expect("verify_totp_enrollment");
    enrollment.secret_base32.clone()
}

#[tokio::test]
async fn create_session_refuses_an_enrolled_but_unused_factor() {
    let (h, realm, user) = mfa_realm_and_user("mfa-use-gate").await;
    enrol_totp(&h, &realm, user.id());

    let err = h
        .identity()
        .create_session(realm.id(), user.id(), &SessionContext::default())
        .expect_err("an unused factor must not satisfy mfa_required");
    assert!(
        matches!(err, IdentityError::MfaRequired),
        "expected MfaRequired, got: {err:?}"
    );
}

#[tokio::test]
async fn create_session_accepts_a_proved_factor() {
    let (h, realm, user) = mfa_realm_and_user("mfa-use-proved").await;
    enrol_totp(&h, &realm, user.id());

    let ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        ..SessionContext::default()
    };
    h.identity()
        .create_session(realm.id(), user.id(), &ctx)
        .expect("a proved second factor must open the session");
}

#[tokio::test]
async fn create_session_is_unchanged_when_the_realm_does_not_require_mfa() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("mfa-off-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let user = h
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("u-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Plain User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    h.identity()
        .create_session(realm.id(), user.id(), &SessionContext::default())
        .expect("no MFA policy means no gate");
}
