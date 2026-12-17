use hearth_test_support::common;

use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, SessionContext,
};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn build_engine() -> (EmbeddedIdentityEngine, Arc<FakeClock>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf())).expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        storage,
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine");
    (engine, clock, tmp)
}

fn make_realm(engine: &impl IdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("fp-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn create_user_with_password(
    engine: &impl IdentityEngine,
    realm: &RealmId,
    prefix: &str,
) -> hearth::identity::User {
    let user = engine
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("{prefix}-{}@example.com", uuid::Uuid::new_v4()),
                display_name: prefix.to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    engine
        .set_password(
            realm,
            user.id(),
            &CleartextPassword::from_string("OriginalPass1!".to_string()),
        )
        .expect("set password");
    user
}

#[tokio::test]
async fn forgot_password_full_flow() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let identity = harness.identity();

    let user = identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    identity
        .set_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("OldSecret99!".to_string()),
        )
        .expect("set password");

    let token = identity
        .request_password_reset(&realm, user.email())
        .expect("request reset")
        .expect("known user must yield a token");

    let returned_id = identity
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string("NewSecret99!".to_string()),
        )
        .expect("reset must succeed");

    assert_eq!(returned_id, *user.id(), "reset must return the user's ID");

    let old_ok = identity
        .verify_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("OldSecret99!".to_string()),
        )
        .expect("verify old");
    assert!(!old_ok, "old password must be invalid after reset");

    let new_ok = identity
        .verify_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("NewSecret99!".to_string()),
        )
        .expect("verify new");
    assert!(new_ok, "new password must be valid after reset");
}

#[tokio::test]
async fn forgot_password_invalidates_sessions() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let realm = harness.create_realm();
    let identity = harness.identity();

    let user = identity
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "bob@example.com".to_string(),
                display_name: "Bob".to_string(),
                ..Default::default()
            },
        )
        .expect("create user");
    identity
        .set_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("BobPass1!-pass".to_string()),
        )
        .expect("set password");

    let session1 = identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session 1");
    let session2 = identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session 2");

    assert!(
        identity
            .get_session(&realm, session1.id())
            .expect("get s1")
            .is_some(),
        "session1 must be active before reset"
    );

    let token = identity
        .request_password_reset(&realm, user.email())
        .expect("request reset")
        .expect("token");
    identity
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string("NewBobPass1!".to_string()),
        )
        .expect("reset");

    let s1_after = identity
        .get_session(&realm, session1.id())
        .expect("get s1 after");
    let s2_after = identity
        .get_session(&realm, session2.id())
        .expect("get s2 after");
    assert!(
        s1_after.is_none(),
        "session1 must be revoked after password reset"
    );
    assert!(
        s2_after.is_none(),
        "session2 must be revoked after password reset"
    );
}

#[test]
fn forgot_password_token_single_use() {
    let (engine, _clock, _tmp) = build_engine();
    let realm = make_realm(&engine);
    let user = create_user_with_password(&engine, &realm, "single-use");

    let token = engine
        .request_password_reset(&realm, user.email())
        .expect("request")
        .expect("token");

    engine
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string("NewValid1!-pass".to_string()),
        )
        .expect("first use must succeed");

    let err = engine
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string("AnotherNew1!".to_string()),
        )
        .expect_err("replay must be rejected");

    assert!(
        matches!(err, IdentityError::PasswordResetTokenInvalid),
        "replay must return PasswordResetTokenInvalid, got: {err}"
    );
}

#[test]
fn forgot_password_enumeration_resistance() {
    let (engine, _clock, _tmp) = build_engine();
    let realm = make_realm(&engine);

    let result = engine
        .request_password_reset(&realm, "nobody@example.com")
        .expect("must not error on unknown email");

    assert!(
        result.is_none(),
        "unknown email must return None (not an error): {result:?}"
    );
}

#[test]
fn forgot_password_token_expires() {
    let (engine, clock, _tmp) = build_engine();
    let realm = make_realm(&engine);
    let user = create_user_with_password(&engine, &realm, "expiry");

    let token = engine
        .request_password_reset(&realm, user.email())
        .expect("request")
        .expect("token");

    const DEFAULT_TTL_MICROS: i64 = 30 * 60 * 1_000_000;
    clock.advance(DEFAULT_TTL_MICROS + 1);

    let err = engine
        .reset_password_with_token(
            &realm,
            &token,
            &CleartextPassword::from_string("TooLate1!".to_string()),
        )
        .expect_err("expired token must be rejected");

    assert!(
        matches!(err, IdentityError::PasswordResetTokenInvalid),
        "expired token must return PasswordResetTokenInvalid, got: {err}"
    );
}

#[test]
fn forgot_password_rate_limit() {
    let (engine, _clock, _tmp) = build_engine();
    let realm = make_realm(&engine);
    let user = create_user_with_password(&engine, &realm, "rate-limit");

    for i in 1..=3u32 {
        let result = engine
            .request_password_reset(&realm, user.email())
            .expect("request must not error");
        assert!(
            result.is_some(),
            "request {i}/3 must return a token before rate limit"
        );
    }

    let err = engine
        .request_password_reset(&realm, user.email())
        .expect_err("4th request must be rate-limited");

    assert!(
        matches!(err, IdentityError::RateLimited),
        "4th request must return RateLimited, got: {err}"
    );
}

#[test]
fn forgot_password_rate_limit_resets_after_window() {
    let (engine, clock, _tmp) = build_engine();
    let realm = make_realm(&engine);
    let user = create_user_with_password(&engine, &realm, "rl-reset");

    for _ in 0..3 {
        let _ = engine.request_password_reset(&realm, user.email());
    }
    engine
        .request_password_reset(&realm, user.email())
        .expect_err("must be limited before window reset");

    const WINDOW_MICROS: i64 = 15 * 60 * 1_000_000;
    clock.advance(WINDOW_MICROS + 1);

    let result = engine
        .request_password_reset(&realm, user.email())
        .expect("request after window must not error");
    assert!(
        result.is_some(),
        "request after window reset must return a token"
    );
}
