use std::sync::Arc;

use hearth::audit::{AuditAction, AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::sessions::SessionStore;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, RealmConfig, SessionContext,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const START_MICROS: i64 = 1_000_000;

const ONE_HOUR_MICROS: i64 = 3_600_000_000;

fn make_timed_engine(
    start_micros: i64,
) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("storage open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(start_micros)));
    let cfg = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )) as Arc<dyn AuditEngine>;
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        cfg,
        audit,
    )
    .expect("engine");
    (dir, engine, clock)
}

fn make_realm_and_user(
    engine: &EmbeddedIdentityEngine,
    config: RealmConfig,
) -> (hearth::core::RealmId, hearth::core::UserId) {
    let realm_id = engine
        .create_realm(&CreateRealmRequest {
            name: "test-realm".to_string(),
            config: Some(config),
        })
        .expect("create realm")
        .id()
        .clone();

    let user_id = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "user@example.com".to_string(),
                display_name: "Test User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone();

    (realm_id, user_id)
}

#[test]
fn a18_session_evicted_audit_action_round_trips() {
    let action = AuditAction::SessionEvicted;
    let s = action.as_str();
    assert_eq!(
        s, "session_evicted",
        "unexpected wire string for SessionEvicted"
    );
    let parsed: AuditAction = s.parse().expect("parse SessionEvicted");
    assert_eq!(parsed, AuditAction::SessionEvicted);
}

#[test]
fn a18_session_evicted_in_all_actions() {
    let all = AuditAction::all();
    assert!(
        all.contains(&AuditAction::SessionEvicted),
        "SessionEvicted missing from AuditAction::all()"
    );
}

#[test]
fn p7_session_store_trait_is_object_safe() {
    fn _accepts_dyn(_store: &dyn SessionStore) {}
    let _: Option<Box<dyn SessionStore>> = None;
}

#[test]
fn p7_embedded_session_store_implements_trait() {
    use hearth::identity::sessions::EmbeddedSessionStore;
    fn requires_session_store<T: SessionStore>() {}
    requires_session_store::<EmbeddedSessionStore>();
}

#[test]
fn a18_idle_timeout_evicts_session_on_get() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            idle_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(2 * ONE_HOUR_MICROS);

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session must not error");

    assert!(
        result.is_none(),
        "session must be invisible after idle timeout"
    );
}

#[test]
fn a18_idle_timeout_does_not_evict_recently_refreshed_session() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            idle_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(ONE_HOUR_MICROS / 2);

    engine
        .refresh_session(&realm_id, session.id())
        .expect("refresh should succeed within idle timeout");

    clock.advance(ONE_HOUR_MICROS / 2);

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session must not error");

    assert!(
        result.is_some(),
        "session must still be valid after refresh within idle window"
    );
}

#[test]
fn a18_absolute_timeout_evicts_session_on_get() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            absolute_timeout_secs: Some(7_200),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(ONE_HOUR_MICROS);
    engine
        .refresh_session(&realm_id, session.id())
        .expect("refresh within absolute timeout");

    clock.advance(2 * ONE_HOUR_MICROS);

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session must not error");

    assert!(
        result.is_none(),
        "session must be invisible after absolute timeout regardless of refresh"
    );
}

#[test]
fn a18_absolute_timeout_does_not_evict_within_window() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            absolute_timeout_secs: Some(7_200),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(ONE_HOUR_MICROS);

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session must not error");

    assert!(
        result.is_some(),
        "session must still be valid within absolute timeout"
    );
}

#[test]
fn a18_refresh_denied_after_idle_timeout() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            idle_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(2 * ONE_HOUR_MICROS);

    let err = engine
        .refresh_session(&realm_id, session.id())
        .expect_err("refresh must fail after idle timeout");

    assert!(
        matches!(err, hearth::identity::IdentityError::SessionNotFound),
        "expected SessionNotFound, got: {err}"
    );
}

#[test]
fn a18_refresh_denied_after_absolute_timeout() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            absolute_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(2 * ONE_HOUR_MICROS);

    let err = engine
        .refresh_session(&realm_id, session.id())
        .expect_err("refresh must fail after absolute timeout");

    assert!(
        matches!(err, hearth::identity::IdentityError::SessionNotFound),
        "expected SessionNotFound, got: {err}"
    );
}

#[test]
fn a18_reaper_evicts_idle_timed_out_sessions() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            idle_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(2 * ONE_HOUR_MICROS);

    let evicted = engine
        .sweep_expired_sessions(&realm_id)
        .expect("sweep must not error");

    assert_eq!(evicted, 1, "reaper must evict the timed-out session");

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session after sweep");
    assert!(result.is_none(), "session must be gone after reaper sweep");
}

#[test]
fn a18_reaper_does_not_evict_live_sessions() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            idle_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(ONE_HOUR_MICROS / 2);

    let evicted = engine
        .sweep_expired_sessions(&realm_id)
        .expect("sweep must not error");

    assert_eq!(evicted, 0, "reaper must not evict live sessions");

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session");
    assert!(result.is_some(), "session must still be alive");
}

#[test]
fn a18_reaper_skips_realm_without_timeout_policy() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(&engine, RealmConfig::default());

    engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(100 * ONE_HOUR_MICROS);

    let evicted = engine.sweep_expired_sessions(&realm_id).expect("sweep");

    assert_eq!(
        evicted, 0,
        "no-policy realm must never be reaped by policy sweep"
    );
}

#[test]
fn a18_adversarial_refresh_cannot_bypass_absolute_timeout() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(
        &engine,
        RealmConfig {
            absolute_timeout_secs: Some(3_600),
            ..Default::default()
        },
    );

    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    for _ in 0..6 {
        clock.advance(ONE_HOUR_MICROS / 8);
    }

    engine
        .refresh_session(&realm_id, session.id())
        .expect("refresh before absolute timeout must succeed");

    clock.advance(ONE_HOUR_MICROS);

    let result = engine
        .get_session(&realm_id, session.id())
        .expect("get_session");
    assert!(
        result.is_none(),
        "session must be evicted after absolute timeout even with prior refreshes"
    );
}

#[test]
fn a18_adversarial_reaper_noop_on_no_policy_realm() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);

    let (realm_id, user_id) = make_realm_and_user(&engine, RealmConfig::default());

    for _ in 0..3 {
        engine
            .create_session(&realm_id, &user_id, &SessionContext::default())
            .expect("create session");
    }

    clock.advance(48 * ONE_HOUR_MICROS);

    let evicted = engine.sweep_expired_sessions(&realm_id).expect("sweep");

    assert_eq!(
        evicted, 0,
        "policy sweep must not evict TTL-expired sessions (is_valid handles that)"
    );
}

#[test]
fn a18_session_timeout_keys_load_from_yaml() {
    let config = hearth::config::Config::from_yaml_str_unchecked(
        "auth:\n  mfa_required: false\n  session_idle_timeout_secs: 3600\n  \
         session_absolute_timeout_secs: 86400\n\
         realms:\n  acme:\n    session_idle_timeout_secs: 600\n    \
         session_absolute_timeout_secs: 7200\n  plain: {}\n",
    )
    .expect("the session timeout keys must parse");
    let realms = config.realms.as_ref().expect("realms block");

    let acme = realms["acme"]
        .to_realm_config("test", &config.auth, None)
        .expect("acme realm config");
    assert_eq!(
        acme.idle_timeout_secs,
        Some(600),
        "realm idle overrides global"
    );
    assert_eq!(
        acme.absolute_timeout_secs,
        Some(7_200),
        "realm absolute overrides global"
    );

    let plain = realms["plain"]
        .to_realm_config("test", &config.auth, None)
        .expect("plain realm config");
    assert_eq!(
        plain.idle_timeout_secs,
        Some(3_600),
        "global idle is inherited"
    );
    assert_eq!(
        plain.absolute_timeout_secs,
        Some(86_400),
        "global absolute is inherited"
    );

    let (_dir, engine, clock) = make_timed_engine(START_MICROS);
    let (realm_id, user_id) = make_realm_and_user(&engine, plain);
    let session = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create session");

    clock.advance(ONE_HOUR_MICROS - 1_000_000);
    assert!(
        engine
            .get_session(&realm_id, session.id())
            .expect("get_session")
            .is_some(),
        "a session idle for under an hour is still valid"
    );

    clock.advance(2_000_000);
    assert!(
        engine
            .get_session(&realm_id, session.id())
            .expect("get_session")
            .is_none(),
        "a session idle for more than an hour must be rejected"
    );
}

#[test]
fn a18_session_timeout_keys_default_to_none() {
    let config =
        hearth::config::Config::from_yaml_str_unchecked("realms:\n  plain: {}\n").expect("parse");
    let plain = config.realms.as_ref().expect("realms")["plain"]
        .to_realm_config("test", &config.auth, None)
        .expect("realm config");
    assert_eq!(plain.idle_timeout_secs, None);
    assert_eq!(plain.absolute_timeout_secs, None);
}
