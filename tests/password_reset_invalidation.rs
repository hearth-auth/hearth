use hearth_test_support::common;

use hearth::core::{RealmId, UserId};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, IdentityError, PasswordPolicy,
    RealmConfig, UpdateUserRequest,
};

const GOOD_PASSWORD: &str = "correct-horse-battery-staple-42";
const OTHER_PASSWORD: &str = "another-correct-horse-battery-77";

fn create_realm(harness: &common::TestHarness, policy: Option<PasswordPolicy>) -> RealmId {
    harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("reset-inval-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_policy: policy,
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
        .id()
        .clone()
}

fn create_user(harness: &common::TestHarness, realm: &RealmId, email: &str) -> UserId {
    let user = harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Reset Test User".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("create user");
    harness
        .identity()
        .set_password(
            realm,
            user.id(),
            &CleartextPassword::from_string(GOOD_PASSWORD.to_string()),
        )
        .expect("set initial password");
    user.id().clone()
}

fn assert_token_invalid(err: &IdentityError, what: &str) {
    assert!(
        matches!(err, IdentityError::PasswordResetTokenInvalid),
        "{what} must return PasswordResetTokenInvalid, got: {err:?}"
    );
}

#[tokio::test]
async fn reset_token_dies_when_the_account_email_changes() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness, None);
    let email = format!("before-{}@example.com", uuid::Uuid::new_v4());
    let user = create_user(&harness, &realm, &email);

    let token = harness
        .identity()
        .request_password_reset(&realm, &email)
        .expect("request reset")
        .expect("token issued");

    harness
        .identity()
        .update_user(
            &realm,
            &user,
            &UpdateUserRequest {
                email: Some(format!("after-{}@example.com", uuid::Uuid::new_v4())),
                ..UpdateUserRequest::default()
            },
        )
        .expect("change email");

    let err = harness
        .identity()
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string(OTHER_PASSWORD.to_string()),
        )
        .expect_err("a reset issued for the old email must not work");
    assert_token_invalid(&err, "a reset token whose account email changed");
}

#[tokio::test]
async fn reset_token_dies_when_the_password_changes_out_of_band() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness, None);
    let email = format!("oob-{}@example.com", uuid::Uuid::new_v4());
    let user = create_user(&harness, &realm, &email);

    let token = harness
        .identity()
        .request_password_reset(&realm, &email)
        .expect("request reset")
        .expect("token issued");

    harness
        .identity()
        .set_password(
            &realm,
            &user,
            &CleartextPassword::from_string(OTHER_PASSWORD.to_string()),
        )
        .expect("out-of-band password change");

    let err = harness
        .identity()
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string(GOOD_PASSWORD.to_string()),
        )
        .expect_err("a reset issued before the password changed must not work");
    assert_token_invalid(&err, "a reset token superseded by a password change");
}

#[tokio::test]
async fn a_newer_reset_token_supersedes_the_older_one() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(&harness, None);
    let email = format!("supersede-{}@example.com", uuid::Uuid::new_v4());
    create_user(&harness, &realm, &email);

    let first = harness
        .identity()
        .request_password_reset(&realm, &email)
        .expect("request first reset")
        .expect("first token issued");
    let second = harness
        .identity()
        .request_password_reset(&realm, &email)
        .expect("request second reset")
        .expect("second token issued");

    let err = harness
        .identity()
        .reset_password_with_token(
            &realm,
            &first,
            &CleartextPassword::from_string(OTHER_PASSWORD.to_string()),
        )
        .expect_err("the superseded token must not work");
    assert_token_invalid(&err, "a reset token superseded by a newer one");

    harness
        .identity()
        .reset_password_with_token(
            &realm,
            &second,
            &CleartextPassword::from_string(OTHER_PASSWORD.to_string()),
        )
        .expect("the newest reset token must still work");
}

#[tokio::test]
async fn a_rejected_password_does_not_consume_the_reset_token() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = create_realm(
        &harness,
        Some(PasswordPolicy {
            min_length: Some(24),
            ..PasswordPolicy::default()
        }),
    );
    let email = format!("policy-{}@example.com", uuid::Uuid::new_v4());
    create_user(&harness, &realm, &email);

    let token = harness
        .identity()
        .request_password_reset(&realm, &email)
        .expect("request reset")
        .expect("token issued");

    let err = harness
        .identity()
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string("short-pass-1".to_string()),
        )
        .expect_err("a password below the policy floor must be refused");
    assert!(
        !matches!(err, IdentityError::PasswordResetTokenInvalid),
        "the failure must be about the password, not the token, got: {err:?}"
    );

    harness
        .identity()
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string(OTHER_PASSWORD.to_string()),
        )
        .expect("the link must survive a rejected password");
}
