use std::sync::Arc;

use hearth::audit::{AuditAction, AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::hibp::{HibpError, HibpTransport};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

struct NoOpHibpTransport;
impl HibpTransport for NoOpHibpTransport {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        Ok(String::new())
    }
}

const START_MICROS: i64 = 1_000_000;
const DAY_MICROS: i64 = 86_400_000_000_i64;
const NINETY_DAYS_MICROS: i64 = 90 * DAY_MICROS;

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
    .expect("engine")
    .with_hibp_transport(Arc::new(NoOpHibpTransport));
    (dir, engine, clock)
}

fn make_realm(engine: &EmbeddedIdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: "test-realm".to_string(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_user(engine: &EmbeddedIdentityEngine, realm_id: &RealmId, email: &str) -> UserId {
    engine
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Test User".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

#[test]
fn a19_email_change_initiated_audit_round_trips() {
    let action = AuditAction::EmailChangeInitiated;
    assert_eq!(action.as_str(), "email_change_initiated");
    let parsed: AuditAction = "email_change_initiated"
        .parse()
        .expect("parse EmailChangeInitiated");
    assert_eq!(parsed, AuditAction::EmailChangeInitiated);
}

#[test]
fn a19_email_change_confirmed_audit_round_trips() {
    let action = AuditAction::EmailChangeConfirmed;
    assert_eq!(action.as_str(), "email_change_confirmed");
    let parsed: AuditAction = "email_change_confirmed"
        .parse()
        .expect("parse EmailChangeConfirmed");
    assert_eq!(parsed, AuditAction::EmailChangeConfirmed);
}

#[test]
fn a19_email_change_actions_in_all() {
    let all = AuditAction::all();
    assert!(
        all.contains(&AuditAction::EmailChangeInitiated),
        "EmailChangeInitiated missing from AuditAction::all()"
    );
    assert!(
        all.contains(&AuditAction::EmailChangeConfirmed),
        "EmailChangeConfirmed missing from AuditAction::all()"
    );
}

#[test]
fn a19_initiate_returns_token_and_confirm_swaps_email() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "old@example.com");

    let token = engine
        .initiate_email_change(
            &realm_id,
            &user_id,
            "new@example.com",
            engine.access_generation(&realm_id, &user_id).expect("read"),
        )
        .expect("initiate_email_change");
    assert!(!token.is_empty(), "token must be non-empty");

    let user_before = engine
        .get_user(&realm_id, &user_id)
        .expect("get_user")
        .expect("user exists");
    assert_eq!(user_before.email(), "old@example.com");

    let updated = engine
        .confirm_email_change(&realm_id, &token)
        .expect("confirm_email_change");
    assert_eq!(updated.user.email(), "new@example.com");
    assert!(updated.user.email_verified(), "email_verified must be set");

    let by_new = engine
        .get_user_by_email(&realm_id, "new@example.com")
        .expect("lookup by new email")
        .expect("user found by new email");
    assert_eq!(by_new.id(), &user_id);

    let by_old = engine
        .get_user_by_email(&realm_id, "old@example.com")
        .expect("lookup by old email");
    assert!(by_old.is_none(), "old email index must be removed");
}

#[test]
fn a19_confirm_is_single_use() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "alice@example.com");

    let token = engine
        .initiate_email_change(
            &realm_id,
            &user_id,
            "alice2@example.com",
            engine.access_generation(&realm_id, &user_id).expect("read"),
        )
        .expect("initiate");
    engine
        .confirm_email_change(&realm_id, &token)
        .expect("first confirm");

    let err = engine
        .confirm_email_change(&realm_id, &token)
        .expect_err("second confirm must fail");
    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::EmailChangeTokenInvalid
        ),
        "expected EmailChangeTokenInvalid, got {err}"
    );
}

#[test]
fn a19_confirm_fails_on_expired_token() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "bob@example.com");

    let token = engine
        .initiate_email_change(
            &realm_id,
            &user_id,
            "bob2@example.com",
            engine.access_generation(&realm_id, &user_id).expect("read"),
        )
        .expect("initiate");

    clock.advance(25 * 3_600_000_000_i64);

    let err = engine
        .confirm_email_change(&realm_id, &token)
        .expect_err("expired token must fail");
    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::EmailChangeTokenInvalid
        ),
        "expected EmailChangeTokenInvalid, got {err}"
    );
}

#[test]
fn a19_initiate_rejects_duplicate_email() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "carol@example.com");
    let _other_user_id = make_user(&engine, &realm_id, "taken@example.com");

    let err = engine
        .initiate_email_change(
            &realm_id,
            &user_id,
            "taken@example.com",
            engine.access_generation(&realm_id, &user_id).expect("read"),
        )
        .expect_err("should fail on taken email");
    assert!(
        matches!(err, hearth::identity::IdentityError::DuplicateEmail),
        "expected DuplicateEmail, got {err}"
    );
}

#[test]
fn a19_initiate_rejects_same_email() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "dave@example.com");

    let err = engine
        .initiate_email_change(
            &realm_id,
            &user_id,
            "dave@example.com",
            engine.access_generation(&realm_id, &user_id).expect("read"),
        )
        .expect_err("same email should fail");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err}"
    );
}

#[test]
fn a20_deleted_email_blocks_re_registration_within_90_days() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "squatter@example.com");

    engine
        .delete_user(&realm_id, &user_id)
        .expect("delete_user");

    let err = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "squatter@example.com".to_string(),
                display_name: "New User".to_string(),
                ..Default::default()
            },
        )
        .expect_err("re-registration must fail within 90 days");

    assert!(
        matches!(err, hearth::identity::IdentityError::EmailReserved),
        "expected EmailReserved, got {err}"
    );
}

#[test]
fn a20_re_registration_allowed_after_90_days() {
    let (_dir, engine, clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "old-user@example.com");

    engine
        .delete_user(&realm_id, &user_id)
        .expect("delete_user");

    clock.advance(NINETY_DAYS_MICROS + DAY_MICROS);

    let new_user = engine
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "old-user@example.com".to_string(),
                display_name: "New Person".to_string(),
                ..Default::default()
            },
        )
        .expect("re-registration after 90 days must succeed");

    assert_ne!(
        new_user.id(),
        &user_id,
        "new registration must get a fresh identity"
    );
}

#[test]
fn a20_email_change_to_reserved_address_blocked() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let deleted_user = make_user(&engine, &realm_id, "ex-user@example.com");
    let active_user = make_user(&engine, &realm_id, "active@example.com");

    engine
        .delete_user(&realm_id, &deleted_user)
        .expect("delete_user");

    let err = engine
        .initiate_email_change(
            &realm_id,
            &active_user,
            "ex-user@example.com",
            engine
                .access_generation(&realm_id, &active_user)
                .expect("read"),
        )
        .expect_err("email change to reserved address must fail");

    assert!(
        matches!(err, hearth::identity::IdentityError::EmailReserved),
        "expected EmailReserved, got {err}"
    );
}

#[test]
fn a20_email_reserved_matches_duplicate_email_wire_code() {
    let reserved_code = hearth::identity::IdentityError::EmailReserved.wire_error_code();
    let duplicate_code = hearth::identity::IdentityError::DuplicateEmail.wire_error_code();
    assert_eq!(
        reserved_code, duplicate_code,
        "EmailReserved and DuplicateEmail must share the same wire error code"
    );
}

#[test]
fn a19_random_token_rejected() {
    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);

    let err = engine
        .confirm_email_change(&realm_id, "this-is-not-a-valid-token")
        .expect_err("random token must fail");
    assert!(
        matches!(
            err,
            hearth::identity::IdentityError::EmailChangeTokenInvalid
        ),
        "expected EmailChangeTokenInvalid, got {err}"
    );
}

#[test]
fn a19_confirm_revokes_sessions() {
    use hearth::identity::SessionContext;

    let (_dir, engine, _clock) = make_timed_engine(START_MICROS);
    let realm_id = make_realm(&engine);
    let user_id = make_user(&engine, &realm_id, "eve@example.com");

    engine
        .set_password(
            &realm_id,
            &user_id,
            &hearth::identity::CleartextPassword::from_string("Password123!".to_string()),
        )
        .expect("set_password");

    let session_id = engine
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .expect("create_session")
        .id()
        .clone();

    assert!(
        engine
            .get_session(&realm_id, &session_id)
            .expect("get_session")
            .is_some(),
        "session must exist before email change"
    );

    let token = engine
        .initiate_email_change(
            &realm_id,
            &user_id,
            "eve2@example.com",
            engine.access_generation(&realm_id, &user_id).expect("read"),
        )
        .expect("initiate");
    engine
        .confirm_email_change(&realm_id, &token)
        .expect("confirm");

    let session = engine
        .get_session(&realm_id, &session_id)
        .expect("get_session after change");
    assert!(
        session.is_none(),
        "session must be revoked after email change"
    );
}
