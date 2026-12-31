use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{CreateRealmRequest, CreateUserRequest, RegistrationPolicy, User};

fn create_realm(harness: &common::TestHarness) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ml-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    realm.id().clone()
}

fn create_realm_with_registration(
    harness: &common::TestHarness,
    policy: RegistrationPolicy,
) -> RealmId {
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ml-reg-{}", uuid::Uuid::new_v4()),
            config: Some(hearth::identity::RealmConfig {
                registration_policy: Some(policy),
                ..hearth::identity::RealmConfig::default()
            }),
        })
        .expect("create realm");
    realm.id().clone()
}

fn create_user_with_email(harness: &common::TestHarness, realm: &RealmId, email: &str) -> User {
    harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Magic Link Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

#[tokio::test]
async fn magic_link_full_passwordless_flow() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let email = format!("magic-{}@example.com", uuid::Uuid::new_v4());
    let user = create_user_with_email(&harness, &realm, &email);

    let response = harness
        .identity()
        .request_magic_link(&realm, &email)
        .expect("request_magic_link");
    assert!(!response.token().is_empty(), "token should be non-empty");

    let returned_user_id = harness
        .identity()
        .validate_magic_link(&realm, response.token())
        .expect("validate_magic_link");

    assert_eq!(
        returned_user_id.as_uuid(),
        user.id().as_uuid(),
        "returned user ID should match the existing user"
    );

    let session = harness
        .identity()
        .create_session(
            &realm,
            &returned_user_id,
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session after magic link auth");

    assert!(
        harness
            .identity()
            .get_session(&realm, session.id())
            .expect("get session")
            .is_some(),
        "session should be valid after magic link authentication"
    );
}

#[tokio::test]
async fn magic_link_creates_account_for_unknown_email() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm_with_registration(&harness, RegistrationPolicy::Open);
    let unknown_email = format!("newuser-{}@example.com", uuid::Uuid::new_v4());

    assert!(
        harness
            .identity()
            .get_user_by_email(&realm, &unknown_email)
            .expect("get_user_by_email")
            .is_none(),
        "email should not exist before magic link"
    );

    let response = harness
        .identity()
        .request_magic_link(&realm, &unknown_email)
        .expect("request_magic_link for unknown email");

    let new_user_id = harness
        .identity()
        .validate_magic_link(&realm, response.token())
        .expect("validate_magic_link should create user");

    let user = harness
        .identity()
        .get_user(&realm, &new_user_id)
        .expect("get_user")
        .expect("user should exist after magic link validation");
    assert_eq!(
        user.email(),
        &unknown_email.to_lowercase(),
        "created user should have the magic link email"
    );

    let user_by_email = harness
        .identity()
        .get_user_by_email(&realm, &unknown_email)
        .expect("get_user_by_email")
        .expect("user should be findable by email");
    assert_eq!(
        user_by_email.id().as_uuid(),
        new_user_id.as_uuid(),
        "user found by email should match"
    );
}

#[tokio::test]
async fn magic_link_refuses_to_create_an_account_when_registration_is_disabled() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm_with_registration(&harness, RegistrationPolicy::Disabled);
    let unknown_email = format!("nobody-{}@example.com", uuid::Uuid::new_v4());

    let response = harness
        .identity()
        .request_magic_link(&realm, &unknown_email)
        .expect("request_magic_link for unknown email");

    let err = harness
        .identity()
        .validate_magic_link(&realm, response.token())
        .expect_err("a closed realm must not gain an account from a magic link");
    assert!(
        matches!(err, hearth::identity::IdentityError::RegistrationDisabled),
        "got {err:?}"
    );
    assert!(
        harness
            .identity()
            .get_user_by_email(&realm, &unknown_email)
            .expect("get_user_by_email")
            .is_none(),
        "no account may exist after the refusal"
    );
}

#[tokio::test]
async fn magic_link_rate_limiting() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let email = format!("ratelimit-{}@example.com", uuid::Uuid::new_v4());
    let _user = create_user_with_email(&harness, &realm, &email);

    for i in 0..3 {
        harness
            .identity()
            .request_magic_link(&realm, &email)
            .unwrap_or_else(|e| panic!("request {i} should succeed: {e:?}"));
    }

    let err = harness
        .identity()
        .request_magic_link(&realm, &email)
        .expect_err("4th request should be rate-limited");
    assert!(
        matches!(err, hearth::identity::IdentityError::RateLimited),
        "should be RateLimited, got: {err:?}"
    );
}

#[tokio::test]
async fn magic_link_enumeration_resistance() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);

    let existing_email = format!("existing-{}@example.com", uuid::Uuid::new_v4());
    let _user = create_user_with_email(&harness, &realm, &existing_email);

    let nonexistent_email = format!("ghost-{}@example.com", uuid::Uuid::new_v4());

    let resp_existing = harness
        .identity()
        .request_magic_link(&realm, &existing_email)
        .expect("request for existing email should succeed");
    let resp_nonexistent = harness
        .identity()
        .request_magic_link(&realm, &nonexistent_email)
        .expect("request for nonexistent email should also succeed");

    assert!(
        !resp_existing.token().is_empty(),
        "existing email token should be non-empty"
    );
    assert!(
        !resp_nonexistent.token().is_empty(),
        "nonexistent email token should be non-empty"
    );

    assert_ne!(
        resp_existing.token(),
        resp_nonexistent.token(),
        "tokens should be distinct"
    );
}

#[test]
fn magic_link_per_ip_rate_limit_blocks_after_threshold() {
    use hearth::core::{Clock, SystemClock};
    use hearth::identity::prelude::*;
    use hearth::identity::{
        CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityError, RateLimitConfig,
    };
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::new(hearth::rbac::EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                ip_max_attempts: 3,
                ip_window_micros: 60_000_000,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine");

    let realm = engine
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: format!("ml-ip-rl-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let ip = "203.0.113.42";

    engine
        .check_ip_login_rate_limit(&realm, ip)
        .expect("IP should be allowed before threshold is reached");

    for _ in 0..3 {
        engine.record_ip_login_attempt(&realm, ip);
    }

    assert!(
        matches!(
            engine.check_ip_login_rate_limit(&realm, ip),
            Err(IdentityError::RateLimited)
        ),
        "IP should be blocked after threshold"
    );
}

#[test]
fn magic_link_retry_after_reports_nonzero_when_blocked() {
    use hearth::core::{Clock, SystemClock};
    use hearth::identity::prelude::*;
    use hearth::identity::{
        CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, RateLimitConfig,
    };
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use std::sync::Arc;

    let temp = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp.path().to_path_buf()))
            .expect("storage"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac = Arc::new(hearth::rbac::EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                ip_max_attempts: 2,
                ip_window_micros: 60_000_000,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        },
        rbac as Arc<dyn hearth::rbac::RbacEngine>,
        audit as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine");

    let realm = engine
        .create_realm(&hearth::identity::CreateRealmRequest {
            name: format!("ml-retry-after-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let ip = "198.51.100.7";
    engine.record_ip_login_attempt(&realm, ip);
    engine.record_ip_login_attempt(&realm, ip);

    let retry_after = engine.ip_login_retry_after_secs(&realm, ip);
    assert!(
        retry_after > 0,
        "Retry-After secs must be positive when IP is at threshold; got {retry_after}"
    );
}

#[tokio::test]
async fn magic_link_grant_is_accepted_at_the_token_endpoint() {
    use std::sync::Arc;

    use axum::body::{to_bytes, Body};
    use axum::http::{header, Request, StatusCode};
    use hearth::protocol::http::{router, AppState};
    use tower::ServiceExt as _;

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = create_realm(&harness);
    let user = create_user_with_email(&harness, &realm, "grant@magic.test");

    let minted = harness
        .identity()
        .request_magic_link(&realm, "grant@magic.test")
        .expect("mint magic link");

    let app = router(Arc::new(AppState::new_dev(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    )));

    let link_app = harness
        .identity()
        .register_client(
            &realm,
            &hearth::identity::RegisterClientRequest {
                client_name: "Link App".into(),
                grant_types: vec!["authorization_code".into()],
                redirect_uris: vec!["https://app.example.com/cb".into()],
                trust_level: hearth::identity::ClientTrustLevel::FirstParty,
                ..Default::default()
            },
        )
        .expect("application");
    let body = serde_json::json!({
        "grant_type": "urn:hearth:grant-type:magic-link",
        "token": minted.token(),
        "client_id": link_app.client_id().as_uuid().to_string(),
    })
    .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.clone()))
                .expect("build POST"),
        )
        .await
        .expect("oneshot");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(
        status,
        StatusCode::OK,
        "the magic-link grant must be accepted (audit §4.24#6); body: {text}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("json body");
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .expect("access_token in the grant response");
    let claims = harness
        .identity()
        .validate_token(&realm, access_token)
        .expect("the issued access token must validate");
    assert!(
        claims.sub.contains(&user.id().as_uuid().to_string()),
        "the token must be bound to the magic link's user; sub was {}",
        claims.sub
    );

    let replay = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("build POST"),
        )
        .await
        .expect("oneshot");
    assert_ne!(
        replay.status(),
        StatusCode::OK,
        "a magic-link token must be single-use at the token endpoint"
    );
}
