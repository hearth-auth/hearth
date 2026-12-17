use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, RecoveryCodes,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const FORBIDDEN_PATTERNS: &[&str] = &[
    "/home/",
    "/tmp/",
    "/var/",
    "stack trace",
    "backtrace",
    "thread '",
    "panicked at",
    "src/",
    ".rs:",
    "RUST_BACKTRACE",
    "SELECT ",
    "INSERT ",
    "DELETE ",
    "key:",
    "password",
    "secret",
    "BEGIN PRIVATE",
    "BEGIN RSA",
];

fn assert_no_leaks(context: &str, msg: &str) {
    for pattern in FORBIDDEN_PATTERNS {
        assert!(
            !msg.to_lowercase().contains(&pattern.to_lowercase()),
            "{context} leaks '{pattern}' in: {msg}"
        );
    }
}

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

fn err_display<T>(result: Result<T, impl std::fmt::Display>) -> String {
    match result {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("{e}"),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase1_error_responses_leak_no_internal_state() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("cc-phase1-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("cc-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Cross-cutting".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let live_errors = [
        err_display(
            harness
                .identity()
                .verify_totp(&realm_id, user.id(), "000000"),
        ),
        err_display(harness.identity().validate_magic_link(&realm_id, "garbage")),
        {
            let credential_id = [0u8; 16];
            let authenticator_data = [0u8; 32];
            let client_data_json: [u8; 0] = [];
            let signature: [u8; 0] = [];
            err_display(harness.identity().complete_webauthn_authentication(
                &realm_id,
                hearth::identity::CompleteAuthenticationParams {
                    credential_id: &credential_id,
                    authenticator_data: &authenticator_data,
                    client_data_json: &client_data_json,
                    signature: &signature,
                    user_handle: None,
                    origin: "https://example.com",
                },
            ))
        },
        err_display(
            harness
                .identity()
                .validate_token(&RealmId::generate(), "fake.cross.realm.token"),
        ),
    ];

    for msg in &live_errors {
        assert_no_leaks("Phase 1 live error", msg);
    }

    let phase1_displays = [
        format!("{}", IdentityError::MfaRequired),
        format!("{}", IdentityError::InvalidMfaCode),
        format!("{}", IdentityError::MfaNotEnabled),
        format!("{}", IdentityError::MfaAlreadyEnabled),
        format!("{}", IdentityError::MagicLinkTokenInvalid),
        format!("{}", IdentityError::WebAuthnCredentialNotFound),
        format!(
            "{}",
            IdentityError::WebAuthnRegistrationFailed {
                reason: "boom".to_string()
            }
        ),
        format!(
            "{}",
            IdentityError::WebAuthnAuthenticationFailed {
                reason: "boom".to_string()
            }
        ),
        format!(
            "{}",
            IdentityError::InvalidAttestation {
                reason: "boom".to_string()
            }
        ),
        format!(
            "{}",
            IdentityError::InvalidAssertion {
                reason: "boom".to_string()
            }
        ),
        format!("{}", IdentityError::RealmNotFound),
        format!("{}", IdentityError::DuplicateRealmName),
        format!("{}", IdentityError::RealmSuspended),
    ];
    for msg in &phase1_displays {
        assert_no_leaks("IdentityError Phase 1 variant", msg);
    }

    let rbac_role_not_found = format!("{}", hearth::rbac::RbacError::RoleNotFound);
    assert_no_leaks("RbacError::RoleNotFound", &rbac_role_not_found);
    let rbac_invalid_perm = format!(
        "{}",
        hearth::rbac::RbacError::InvalidPermission {
            reason: "uppercase not allowed".to_string(),
        }
    );
    assert_no_leaks("RbacError::InvalidPermission", &rbac_invalid_perm);

    let foreign_realm = RealmId::generate();
    let lookup = harness
        .identity()
        .get_user(&foreign_realm, &UserId::generate())
        .expect("cross-realm user lookup should not leak via error");
    assert!(
        lookup.is_none(),
        "foreign realm lookup must return None, not an identifying error"
    );
}

#[tokio::test]
async fn phase1_sensitive_types_zero_on_drop() {
    assert_zeroize_on_drop::<CleartextPassword>();

    assert_zeroize_on_drop::<RecoveryCodes>();

    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("cc-zero-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let user = harness
        .identity()
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: format!("zero-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "Zero".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let enrollment = harness
        .identity()
        .enroll_totp(realm.id(), user.id())
        .expect("enroll");

    let debug = format!("{:?}", enrollment.recovery_codes);
    for code in &enrollment.recovery_codes {
        assert!(
            !debug.contains(code),
            "RecoveryCodes Debug must not reveal plaintext codes: {debug}"
        );
    }
}

fn build_router() -> axum::Router {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let _ = temp_dir.keep();

    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit_engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity_engine = EmbeddedIdentityEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&audit_engine),
    )
    .expect("identity engine");
    let authz_engine = EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    );

    let state = Arc::new(AppState::new(
        Arc::new(identity_engine),
        Arc::new(authz_engine),
        audit_engine,
        Arc::clone(&clock),
    ));
    router(state)
}

#[tokio::test]
async fn phase1_http_rejects_oversized_body_default_limit() {
    let app = build_router();

    let oversized = vec![b'x'; 2 * 1024 * 1024];
    let request = Request::builder()
        .method("POST")
        .uri("/users")
        .header("content-type", "application/json")
        .header("x-realm-id", RealmId::generate().as_uuid().to_string())
        .body(Body::from(oversized))
        .expect("build request");

    let response = app.oneshot(request).await.expect("oneshot");
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "2 MiB body should be rejected by DefaultBodyLimit (1 MiB)"
    );
}

#[tokio::test]
async fn phase1_http_rejects_oversized_body_small_limit_introspect() {
    let app = build_router();

    let oversized = vec![b'x'; 128 * 1024];
    let request = Request::builder()
        .method("POST")
        .uri("/introspect")
        .header("content-type", "application/json")
        .header("x-realm-id", RealmId::generate().as_uuid().to_string())
        .body(Body::from(oversized))
        .expect("build request");

    let response = app.oneshot(request).await.expect("oneshot");
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "128 KiB body should be rejected by /introspect small limit (64 KiB)"
    );
}

#[tokio::test]
async fn phase1_http_rejects_oversized_body_small_limit_revoke() {
    let app = build_router();

    let oversized = vec![b'x'; 128 * 1024];
    let request = Request::builder()
        .method("POST")
        .uri("/revoke")
        .header("content-type", "application/json")
        .header("x-realm-id", RealmId::generate().as_uuid().to_string())
        .body(Body::from(oversized))
        .expect("build request");

    let response = app.oneshot(request).await.expect("oneshot");
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "128 KiB body should be rejected by /revoke small limit (64 KiB)"
    );
}
