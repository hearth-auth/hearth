use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, RateLimitConfig,
};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn build_engine(max_attempts: u32) -> (impl IdentityEngine, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                max_failed_attempts: max_attempts,
                lockout_duration_micros: 15 * 60 * 1_000_000,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine");
    (engine, temp)
}

fn make_realm(engine: &impl IdentityEngine) -> RealmId {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("adv-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn new_user_req(prefix: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: format!("{prefix}-{}@test.example", uuid::Uuid::new_v4()),
        display_name: prefix.to_string(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: BTreeMap::new(),
    }
}

#[test]
fn timing_attack_password_verify_nonexistent_user_identical_error() {
    let (engine, _tmp) = build_engine(5);
    let realm = make_realm(&engine);
    let nonexistent = UserId::generate();
    let pw = CleartextPassword::from_string("any-password".to_string());

    let err = engine
        .verify_password(&realm, &nonexistent, &pw)
        .expect_err("must fail for nonexistent user");

    assert!(
        matches!(err, IdentityError::InvalidCredential { .. }),
        "nonexistent user must return InvalidCredential (not UserNotFound): {err:?}"
    );
}

#[test]
fn timing_attack_password_verify_no_credential_identical_error() {
    let (engine, _tmp) = build_engine(5);
    let realm = make_realm(&engine);
    let user = engine
        .create_user(&realm, &new_user_req("timing-nocred"))
        .expect("create user");
    let pw = CleartextPassword::from_string("any-password".to_string());

    let err = engine
        .verify_password(&realm, user.id(), &pw)
        .expect_err("must fail — no credential set");

    assert!(
        matches!(err, IdentityError::InvalidCredential { .. }),
        "user with no credential must return InvalidCredential: {err:?}"
    );
}

#[test]
fn timing_attack_both_failure_paths_return_same_error_variant() {
    let (engine, _tmp) = build_engine(5);
    let realm = make_realm(&engine);
    let pw = CleartextPassword::from_string("pw".to_string());

    let err_nonexistent = engine
        .verify_password(&realm, &UserId::generate(), &pw)
        .expect_err("nonexistent path");

    let user = engine
        .create_user(&realm, &new_user_req("timing-both"))
        .expect("create user");
    let err_no_cred = engine
        .verify_password(&realm, user.id(), &pw)
        .expect_err("no-credential path");

    assert!(
        matches!(err_nonexistent, IdentityError::InvalidCredential { .. }),
        "nonexistent path must return InvalidCredential: {err_nonexistent:?}"
    );
    assert!(
        matches!(err_no_cred, IdentityError::InvalidCredential { .. }),
        "no-credential path must return InvalidCredential: {err_no_cred:?}"
    );
}

#[test]
fn account_lockout_blocks_after_n_failures() {
    const MAX: u32 = 3;
    let (engine, _tmp) = build_engine(MAX);
    let realm = make_realm(&engine);

    let user = engine
        .create_user(&realm, &new_user_req("lockout"))
        .expect("create user");
    engine
        .set_password(
            &realm,
            user.id(),
            &CleartextPassword::from_string("correct-pass-1!".to_string()),
        )
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong1111".to_string());

    for attempt in 1..=MAX {
        let result = engine.verify_password(&realm, user.id(), &wrong);
        assert!(
            matches!(result, Ok(false)),
            "attempt {attempt}: expected Ok(false) pre-lockout, got {result:?}"
        );
    }

    let result = engine.verify_password(&realm, user.id(), &wrong);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "after {MAX} failures expected RateLimited; got: {result:?}"
    );
}

#[test]
fn account_lockout_blocks_correct_password_during_window() {
    const MAX: u32 = 3;
    let (engine, _tmp) = build_engine(MAX);
    let realm = make_realm(&engine);

    let user = engine
        .create_user(&realm, &new_user_req("lockout-correct"))
        .expect("create user");
    let correct = CleartextPassword::from_string("correct-pass-1!".to_string());
    engine
        .set_password(&realm, user.id(), &correct)
        .expect("set password");

    let wrong = CleartextPassword::from_string("wrong1111".to_string());
    for _ in 0..MAX {
        let _ = engine.verify_password(&realm, user.id(), &wrong);
    }

    let result = engine.verify_password(&realm, user.id(), &correct);
    assert!(
        matches!(result, Err(IdentityError::RateLimited)),
        "correct password must be blocked during lockout window: {result:?}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn admin_listing_response_time_constant_wrt_user_count() {
    use std::time::Instant;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use hearth::identity::SessionContext;
    use hearth::protocol::http::{router, AppState};
    use hearth::rbac::{AssignRoleRequest, Scope, Subject};
    use tower::ServiceExt as _;

    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed realm roles");

    let admin = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "admin@enum-timing-test.example".into(),
                display_name: "Admin".into(),
                first_name: "Admin".into(),
                last_name: "User".into(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create admin user");
    let role = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .expect("look up realm.admin role")
        .expect("realm.admin must be present after seed_realm");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(admin.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign realm.admin role");
    let session = h
        .identity()
        .create_session(&realm, admin.id(), &SessionContext::default())
        .expect("create admin session");
    let token = h
        .identity()
        .issue_tokens(&realm, admin.id(), session.id())
        .expect("issue admin access token")
        .access_token()
        .to_string();
    let realm_uuid = realm.as_uuid().to_string();

    let app = router(Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    )));

    let build_req = || {
        Request::builder()
            .method("GET")
            .uri("/admin/users?limit=1")
            .header("Authorization", format!("Bearer {token}"))
            .header("X-Realm-ID", &realm_uuid)
            .body(Body::empty())
            .expect("build list request")
    };

    for _ in 0..5 {
        app.clone()
            .oneshot(build_req())
            .await
            .expect("warm-up call");
    }

    const SAMPLES: usize = 20;
    let mut times_empty: Vec<u128> = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let resp = app
            .clone()
            .oneshot(build_req())
            .await
            .expect("empty sample");
        let elapsed = t0.elapsed().as_micros();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "empty-realm listing must return 200 OK"
        );
        times_empty.push(elapsed);
    }
    times_empty.sort_unstable();
    let median_empty = times_empty[SAMPLES / 2].max(1);

    for i in 0..50u32 {
        h.identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: format!("user{i}@enum-timing-test.example"),
                    display_name: format!("User {i}"),
                    first_name: "User".into(),
                    last_name: i.to_string(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create regular user");
    }

    let mut times_populated: Vec<u128> = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let resp = app
            .clone()
            .oneshot(build_req())
            .await
            .expect("populated sample");
        let elapsed = t0.elapsed().as_micros();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "populated-realm listing must return 200 OK"
        );
        times_populated.push(elapsed);
    }
    times_populated.sort_unstable();
    let median_populated = times_populated[SAMPLES / 2];

    {
        let resp = app
            .clone()
            .oneshot(build_req())
            .await
            .expect("structural check");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body bytes");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse JSON body");
        let items = json["items"].as_array().expect("items must be an array");
        assert!(
            items.len() <= 1,
            "limit=1 must return at most 1 item regardless of realm size; \
             got {}: pagination contract is violated, enabling body-size enumeration",
            items.len()
        );
    }

    let ceiling = 25 * median_empty;
    assert!(
        median_populated < ceiling,
        "admin listing timing ratio exceeds 25× bound \
         (median_empty={median_empty}µs, median_populated={median_populated}µs, \
         25× ceiling={ceiling}µs). \
         Response time appears to scale with user count, which would enable \
         timing-based mass enumeration attacks against the admin listing endpoint."
    );
}
