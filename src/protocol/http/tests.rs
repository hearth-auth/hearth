#![cfg_attr(not(feature = "dev-endpoints"), allow(dead_code, unused_imports))]

use super::*;
use crate::audit::{AuditEngine, EmbeddedAuditEngine};
use crate::core::{Clock, SystemClock};
use crate::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig};
use crate::rbac::{EmbeddedRbacEngine, RbacEngine};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use axum::http::StatusCode;
use tower::ServiceExt as _;

fn test_state(temp_dir: &std::path::Path) -> Arc<AppState> {
    let config = StorageConfig::dev(temp_dir.to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let rbac_engine: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit_engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity_engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");

    Arc::new(AppState::new(
        Arc::new(identity_engine),
        rbac_engine,
        audit_engine.clone() as Arc<dyn AuditEngine>,
        Arc::clone(&clock),
    ))
}

fn test_state_dev(temp_dir: &std::path::Path) -> Arc<AppState> {
    let config = StorageConfig::dev(temp_dir.to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let rbac_engine: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit_engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity_engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");

    Arc::new(AppState::new_dev(
        Arc::new(identity_engine),
        rbac_engine,
        audit_engine.clone() as Arc<dyn AuditEngine>,
        Arc::clone(&clock),
    ))
}

#[tokio::test]
async fn health_returns_ok() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn bootstrap_returns_404_in_production_mode() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_returns_admin_credentials_in_dev_mode() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    assert!(json.get("realm_id").is_some(), "missing realm_id");
    assert!(json.get("user_id").is_some(), "missing user_id");
    assert!(json.get("access_token").is_some(), "missing access_token");
    assert!(json.get("refresh_token").is_some(), "missing refresh_token");

    let realm_str = json["realm_id"].as_str().expect("realm_id string");
    let _: uuid::Uuid = realm_str.parse().expect("valid realm UUID");
    let user_str = json["user_id"].as_str().expect("user_id string");
    let _: uuid::Uuid = user_str.parse().expect("valid user UUID");

    let token = json["access_token"].as_str().expect("access_token string");
    assert!(!token.is_empty(), "access_token should not be empty");
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_system_token_can_rotate_other_realm_signing_key() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let dev_token = json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    let dev_realm_id = json["realm_id"].as_str().expect("realm_id").to_string();

    let system_token = json["system_access_token"]
        .as_str()
        .expect("system_access_token present")
        .to_string();
    assert!(
        !system_token.is_empty(),
        "system_access_token must be non-empty on first bootstrap"
    );
    let system_realm_id = json["system_realm_id"]
        .as_str()
        .expect("system_realm_id present")
        .to_string();
    assert_eq!(
        system_realm_id,
        uuid::Uuid::nil().to_string(),
        "system_realm_id must be the nil UUID (the reserved system realm)"
    );

    let other = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "other-realm".to_string(),
            config: None,
        })
        .await
        .expect("create other realm");
    let other_id = other.id().as_uuid().to_string();
    let rotate_uri = format!("/admin/realms/{other_id}/rotate-signing-key");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(&rotate_uri)
                .header("Authorization", format!("Bearer {dev_token}"))
                .header("X-Realm-ID", &dev_realm_id)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "dev-realm-scoped token must NOT be able to rotate another realm's key"
    );

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(&rotate_uri)
                .header("Authorization", format!("Bearer {system_token}"))
                .header("X-Realm-ID", &system_realm_id)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "system-realm token must be able to rotate another realm's signing key cross-realm"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn rebootstrap_returns_working_system_token() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let first: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let dev_token = first["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .header("Authorization", format!("Bearer {dev_token}"))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "re-bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let second: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let system_token = second["system_access_token"]
        .as_str()
        .expect("system_access_token present on re-bootstrap")
        .to_string();
    assert!(
        !system_token.is_empty(),
        "system_access_token must be non-empty on re-bootstrap"
    );
    let system_realm_id = second["system_realm_id"]
        .as_str()
        .expect("system_realm_id present");
    assert_eq!(system_realm_id, uuid::Uuid::nil().to_string());

    let other = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "other-realm".to_string(),
            config: None,
        })
        .await
        .expect("create other realm");
    let other_id = other.id().as_uuid().to_string();
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/admin/realms/{other_id}/rotate-signing-key"))
                .header("Authorization", format!("Bearer {system_token}"))
                .header("X-Realm-ID", uuid::Uuid::nil().to_string())
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "re-bootstrap system token must manage realms cross-realm"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_returns_admin_password_on_first_call() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let sys = crate::identity::keys::system_realm_id();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let pwd_str = json["admin_password"]
        .as_str()
        .expect("admin_password field present");
    assert!(
        !pwd_str.is_empty(),
        "admin_password must be non-empty on first bootstrap"
    );
    assert_eq!(
        pwd_str,
        crate::protocol::dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "admin_password must match the well-known dev constant"
    );

    let admin = state
        .identity
        .get_user_by_email(&sys, "admin@hearth.test")
        .expect("lookup")
        .expect("user exists");
    let cleartext = crate::identity::CleartextPassword::from_string(pwd_str.to_string());
    assert!(
        state
            .identity
            .verify_password(&sys, admin.id(), cleartext)
            .await
            .expect("verify"),
        "returned admin_password must authenticate the system admin user"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_does_not_reset_password_on_second_call() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let sys = crate::identity::keys::system_realm_id();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let first: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let access_token = first["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let admin = state
        .identity
        .get_user_by_email(&sys, "admin@hearth.test")
        .expect("lookup")
        .expect("user exists");
    let new_pwd = crate::identity::CleartextPassword::from_string("ChangedPassword!99".to_string());
    state
        .identity
        .set_password(&sys, admin.id(), new_pwd)
        .await
        .expect("set changed password");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .header("Authorization", format!("Bearer {access_token}"))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "re-bootstrap must succeed");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let second: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let pwd_on_reboot = second
        .get("admin_password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        pwd_on_reboot.is_empty(),
        "admin_password must NOT be returned on re-bootstrap"
    );
    assert!(
        state
            .identity
            .verify_password(
                &sys,
                admin.id(),
                crate::identity::CleartextPassword::from_string("ChangedPassword!99".to_string()),
            )
            .await
            .expect("verify"),
        "re-bootstrap must NOT reset the admin password"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_seed_password_sets_verifiable_credential() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let realm = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "seedpw-realm".to_string(),
            config: None,
        })
        .await
        .expect("create realm");
    let user = state
        .identity
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: "loaduser@loadtest.test".to_string(),
                display_name: "Load User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create user");

    let pw = "L0adT3st!KnownPassword";
    let body = serde_json::json!({
        "user_id": user.id().as_uuid().to_string(),
        "password": pw,
    });
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/dev/seed-password")
                .header("X-Realm-ID", realm.id().as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "seed-password must succeed in dev mode"
    );

    let cleartext = crate::identity::CleartextPassword::from_string(pw.to_string());
    assert!(
        state
            .identity
            .verify_password(realm.id(), user.id(), cleartext)
            .await
            .expect("verify"),
        "seeded password must authenticate the user (login / KDF plane)"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_probe_user_returns_user_id_for_known_email() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let realm = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "probe-realm".to_string(),
            config: None,
        })
        .await
        .expect("create realm");
    let user = state
        .identity
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: "probe@probe.test".to_string(),
                display_name: "Probe User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create user");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(
                    "/dev/probe-user?realm_id=<RID>&email=probe%40probe.test"
                        .replace("<RID>", &realm.id().as_uuid().to_string()),
                )
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        json.get("user_id").and_then(serde_json::Value::as_str),
        Some(user.id().as_uuid().to_string().as_str()),
        "probe must resolve a known email to its user id"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_seed_token_and_session_work_in_a_realm_that_requires_mfa() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let realm = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: "seed-mfa-realm".to_string(),
            config: Some(crate::identity::RealmConfig {
                mfa_required: Some(true).into(),
                ..Default::default()
            }),
        })
        .await
        .expect("create realm");
    let user = state
        .identity
        .create_user(
            realm.id(),
            &crate::identity::CreateUserRequest {
                email: "seed@seed.test".to_string(),
                display_name: "Seed User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create user");
    assert!(
        state
            .identity
            .effective_mfa_requirement(realm.id(), user.id(), None)
            .await
            .expect("mfa requirement"),
        "precondition: the default realm policy requires MFA"
    );

    for path in ["/dev/seed-token", "/dev/seed-session"] {
        let resp = router(Arc::clone(&state))
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("x-realm-id", realm.id().as_uuid().to_string())
                    .body(axum::body::Body::from(
                        serde_json::json!({"user_id": user.id().as_uuid().to_string()}).to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::CREATED, "{path}");
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_probe_user_unknown_email_is_200_with_null_id() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let realm = crate::core::RealmId::generate();

    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(
                    "/dev/probe-user?realm_id=<RID>&email=nobody%40probe.test"
                        .replace("<RID>", &realm.as_uuid().to_string()),
                )
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "an absent user must stay a 200 — the sweep measures latency, not existence"
    );
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert!(
        json.get("user_id").is_some_and(serde_json::Value::is_null),
        "unknown email must report user_id: null, got {json}"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_seed_password_rejects_invalid_user_id() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let realm = crate::core::RealmId::generate();

    let body = serde_json::json!({"user_id": "not-a-uuid", "password": "x"});
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/dev/seed-password")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dev_seed_password_absent_in_production_mode() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());

    let body = serde_json::json!({"user_id": uuid::Uuid::nil().to_string(), "password": "x"});
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/dev/seed-password")
                .header("X-Realm-ID", uuid::Uuid::nil().to_string())
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_requires_auth_on_second_call() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "unauthenticated re-bootstrap must return 401"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_returns_fixed_dev_password_on_first_call() {
    async fn first_password(dir: &std::path::Path) -> String {
        let state = test_state_dev(dir);
        let resp = router(state)
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/admin/bootstrap")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 10_000)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        json["admin_password"]
            .as_str()
            .expect("admin_password")
            .to_string()
    }

    let dir_a = tempfile::tempdir().expect("tempdir a");
    let dir_b = tempfile::tempdir().expect("tempdir b");
    let pwd_a = first_password(dir_a.path()).await;
    let pwd_b = first_password(dir_b.path()).await;

    assert_eq!(
        pwd_a,
        crate::protocol::dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "first bootstrap must return the well-known dev constant"
    );
    assert_eq!(
        pwd_b,
        crate::protocol::dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "second fresh install must also return the well-known dev constant"
    );
}

fn test_state_with_allowed_hosts(temp_dir: &std::path::Path, hosts: Vec<String>) -> Arc<AppState> {
    let config = StorageConfig::dev(temp_dir.to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(crate::core::SystemClock) as Arc<dyn crate::core::Clock>;
    let identity_config = crate::identity::IdentityConfig {
        credential: crate::identity::CredentialConfig::fast_for_testing(),
        ..crate::identity::IdentityConfig::default()
    };
    let rbac_engine: Arc<dyn crate::rbac::RbacEngine> =
        Arc::new(crate::rbac::EmbeddedRbacEngine::new(
            Arc::clone(&engine) as Arc<dyn crate::storage::StorageEngine>,
            Arc::clone(&clock),
        ));
    let audit_engine = Arc::new(crate::audit::EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn crate::storage::StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity_engine = crate::identity::EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&engine) as Arc<dyn crate::storage::StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine) as Arc<dyn crate::audit::AuditEngine>,
    )
    .expect("identity engine");
    Arc::new(
        AppState::new(
            Arc::new(identity_engine),
            rbac_engine,
            audit_engine as Arc<dyn crate::audit::AuditEngine>,
            Arc::clone(&clock),
        )
        .with_allowed_hosts(hosts),
    )
}

#[tokio::test]
async fn host_allowlist_blocks_unlisted_host() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state =
        test_state_with_allowed_hosts(temp_dir.path(), vec!["allowed.example.com".to_string()]);
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "evil.attacker.com")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "unlisted Host must return 400"
    );
}

#[tokio::test]
async fn host_allowlist_allows_listed_host() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state =
        test_state_with_allowed_hosts(temp_dir.path(), vec!["allowed.example.com".to_string()]);
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "allowed.example.com")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "allowlisted Host must pass through"
    );
}

async fn host_allowlist_status(authority: &str, host: Option<&str>) -> StatusCode {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state =
        test_state_with_allowed_hosts(temp_dir.path(), vec!["allowed.example.com".to_string()]);
    let mut req = axum::http::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}/health"));
    if let Some(host) = host {
        req = req.header("host", host);
    }
    router(state)
        .oneshot(req.body(axum::body::Body::empty()).expect("request"))
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn host_allowlist_allows_a_listed_http2_authority() {
    assert_eq!(
        host_allowlist_status("allowed.example.com:8443", None).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn host_allowlist_blocks_an_unlisted_http2_authority() {
    assert_eq!(
        host_allowlist_status("evil.attacker.com", None).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn host_allowlist_blocks_a_request_whose_host_and_authority_disagree() {
    assert_eq!(
        host_allowlist_status("evil.attacker.com", Some("allowed.example.com")).await,
        StatusCode::BAD_REQUEST,
        "unlisted authority behind a listed Host"
    );
    assert_eq!(
        host_allowlist_status("allowed.example.com", Some("evil.attacker.com")).await,
        StatusCode::BAD_REQUEST,
        "unlisted Host next to a listed authority"
    );
}

#[tokio::test]
async fn host_allowlist_empty_allows_any_host() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "whatever.arbitrary.host")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "empty allowed_hosts must accept any Host value"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn par_accepts_a_signed_request_object() {
    use crate::identity::{CreateRealmRequest, RegisterClientRequest};
    use base64::Engine as _;

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());

    let realm_rec = state
        .identity
        .create_realm(&CreateRealmRequest {
            name: format!("par-jar-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .await
        .expect("create realm");

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("from_pkcs8");
    let pub_bytes = ring::signature::KeyPair::public_key(&pair)
        .as_ref()
        .to_vec();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let x = b64.encode(&pub_bytes);
    let jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"hea1019","x":"{x}"}}]}}"#
    );

    let client = state
        .identity
        .register_client(
            realm_rec.id(),
            &RegisterClientRequest {
                client_name: "JAR HTTP Client".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                jwks: Some(jwks),
                ..Default::default()
            },
        )
        .await
        .expect("register client");

    let now = SystemClock.now().as_secs();
    let issuer = format!("https://hearth.local/realms/{}", realm_rec.name());
    let cid_http = client.client_id().as_uuid().to_string();
    let cid_jar = client.client_id().as_uuid().to_string();
    const REDIRECT: &str = "https://app.example.com/callback";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    let header_b64 = b64.encode(
        serde_json::to_vec(&serde_json::json!({"alg": "EdDSA", "kid": "hea1019"}))
            .expect("header json"),
    );
    let claims_b64 = b64.encode(
        serde_json::to_vec(&serde_json::json!({
            "iss": cid_jar, "aud": issuer,
            "exp": now + 300, "iat": now,
            "jti": uuid::Uuid::new_v4().to_string(),
            "client_id": cid_jar,
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "openid",
            "state": "jar-state",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "nonce": "hea1019-nonce"
        }))
        .expect("claims json"),
    );
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .expect("pair")
        .sign(signing_input.as_bytes());
    let jar_jwt = format!("{signing_input}.{}", b64.encode(sig.as_ref()));

    let body = serde_json::to_vec(&serde_json::json!({
        "client_id": cid_http,
        "redirect_uri": REDIRECT,
        "scope": "openid",
        "state": "par-state",
        "response_type": "code",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "nonce": "hea1019-nonce",
        "request": jar_jwt,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": jwks_client_assertion(
            pkcs8.as_ref(), "hea1019", client.client_id(), &issuer
        ),
    }))
    .expect("body json");

    let app = router(state);
    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/realms/{}/as/par", realm_rec.name()))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "JAR in HTTP PAR body must be accepted (HEA-1019 regression)"
    );
    let resp_body = axum::body::to_bytes(resp.into_body(), 4_096)
        .await
        .expect("body bytes");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("json");
    assert!(
        json.get("request_uri").is_some(),
        "response must include request_uri"
    );
}

#[tokio::test]
async fn par_endpoint_stores_the_pushed_prompt() {
    use crate::identity::{CreateRealmRequest, RegisterClientRequest};

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let realm = state
        .identity
        .create_realm(&CreateRealmRequest {
            name: format!("par-prompt-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .await
        .expect("create realm");
    let client = state
        .identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "PAR prompt client".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                ..Default::default()
            },
        )
        .await
        .expect("register client");

    let body = format!(
        "client_id={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid\
         &state=par-state&response_type=code\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
         &code_challenge_method=S256&prompt=none",
        client.client_id().as_uuid()
    );
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/realms/{}/as/par", realm.name()))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), 4_096)
        .await
        .expect("body bytes");
    let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let request_uri = json["request_uri"].as_str().expect("request_uri");

    let stored = state
        .identity
        .consume_par(realm.id(), request_uri)
        .await
        .expect("consume the pushed request");
    assert_eq!(stored.prompt.as_deref(), Some("none"));
}

fn jwks_client_assertion(
    pkcs8: &[u8],
    kid: &str,
    client: &crate::core::ClientId,
    issuer: &str,
) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let now = u64::try_from(SystemClock.now().as_secs()).unwrap_or_default();
    let input = format!(
        "{}.{}",
        b64.encode(serde_json::json!({"alg": "EdDSA", "kid": kid}).to_string()),
        b64.encode(
            serde_json::json!({
                "iss": client.as_uuid().to_string(), "sub": client.as_uuid().to_string(), "aud": issuer,
                "exp": now + 60, "iat": now, "jti": uuid::Uuid::new_v4().to_string(),
            })
            .to_string()
        )
    );
    let sig = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8)
        .expect("pair")
        .sign(input.as_bytes());
    format!("{input}.{}", b64.encode(sig.as_ref()))
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn authorize_succeeds_without_user_id_in_body_when_bearer_present() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 32_000)
        .await
        .expect("body");
    let boot: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let realm_id = boot["realm_id"].as_str().expect("realm_id").to_string();
    let access_token = boot["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/clients")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {access_token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"test-app","redirect_uris":["https://example.com/cb"],"trust_level":"CLIENT_TRUST_LEVEL_FIRST_PARTY"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED, "register client");
    let body = axum::body::to_bytes(resp.into_body(), 8_000)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let client_id = client["client_id"].as_str().expect("client_id").to_string();

    let verifier = "dGhpcyBpcyBhIHRlc3QgdmVyaWZpZXIgdGhpcyBpcyBhIHRlc3Q";
    let challenge = {
        use data_encoding::BASE64URL_NOPAD;
        use ring::digest;
        let hash = digest::digest(&digest::SHA256, verifier.as_bytes());
        BASE64URL_NOPAD.encode(hash.as_ref())
    };

    let body = serde_json::json!({
        "client_id":             client_id,
        "redirect_uri":          "https://example.com/cb",
        "response_type":         "code",
        "scope":                 "openid",
        "state":                 "test-state",
        "code_challenge":        challenge,
        "code_challenge_method": "S256"
    });
    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/authorize")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {access_token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_string(&body).expect("json"),
                ))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "authorize without user_id must succeed when Bearer token is present (HEA-2117)"
    );
    let resp_body = axum::body::to_bytes(resp.into_body(), 4_096)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&resp_body).expect("json");
    assert!(
        json.get("code")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "response must contain a non-empty authorization code; got: {json}"
    );
}

#[cfg(feature = "dev-endpoints")]
async fn bootstrap_dev(state: &Arc<AppState>) -> (String, String) {
    let resp = router(Arc::clone(state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap");
    let b = axum::body::to_bytes(resp.into_body(), 32_000)
        .await
        .expect("body");
    let boot: serde_json::Value = serde_json::from_slice(&b).expect("json");
    (
        boot["realm_id"].as_str().expect("realm_id").to_string(),
        boot["access_token"]
            .as_str()
            .expect("access_token")
            .to_string(),
    )
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn admin_create_first_party_client_via_api() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, token) = bootstrap_dev(&state).await;

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/applications")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"fp-app","redirect_uris":["https://example.com/cb"],"trust_level":2}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "admin create first-party client"
    );
    let b = axum::body::to_bytes(resp.into_body(), 8_000)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&b).expect("json");
    let client_id = client["client_id"].as_str().expect("client_id").to_string();

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"fp-app-renamed"}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "patch unrelated field");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "get client");
    use crate::core::ClientId;
    use crate::identity::oidc::ClientTrustLevel;
    let realm_uuid: uuid::Uuid = realm_id.parse().expect("realm uuid");
    let realm_id_t = crate::core::RealmId::new(realm_uuid);
    let client_uuid: uuid::Uuid = client_id.parse().expect("client uuid");
    let stored = state
        .identity
        .get_client(&realm_id_t, &ClientId::new(client_uuid))
        .await
        .expect("get_client ok")
        .expect("client exists");
    assert_eq!(
        stored.trust_level(),
        ClientTrustLevel::FirstParty,
        "trust_level must survive a PATCH that omits the field (..Default::default() landmine)"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dcr_cannot_self_grant_first_party_trust() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, _token) = bootstrap_dev(&state).await;

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/register")
                .header("X-Realm-ID", &realm_id)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"dcr-attacker","redirect_uris":["https://evil.example.com/cb"],"trust_level":2}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    if resp.status() == StatusCode::CREATED {
        let b = axum::body::to_bytes(resp.into_body(), 8_000)
            .await
            .expect("body");
        let client: serde_json::Value = serde_json::from_slice(&b).expect("json");
        let client_id = client["client_id"].as_str().expect("client_id").to_string();
        use crate::core::ClientId;
        use crate::identity::oidc::ClientTrustLevel;
        let realm_uuid: uuid::Uuid = realm_id.parse().expect("realm uuid");
        let realm_id_t = crate::core::RealmId::new(realm_uuid);
        let client_uuid: uuid::Uuid = client_id.parse().expect("client uuid");
        let stored = state
            .identity
            .get_client(&realm_id_t, &ClientId::new(client_uuid))
            .await
            .expect("get_client ok")
            .expect("client exists");
        assert_eq!(
            stored.trust_level(),
            ClientTrustLevel::ThirdParty,
            "DCR must not allow self-granted first-party trust"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn patch_client_trust_level_roundtrip() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, token) = bootstrap_dev(&state).await;

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/applications")
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"client_name":"tp-app","redirect_uris":["https://example.com/cb"]}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::CREATED, "create client");
    let b = axum::body::to_bytes(resp.into_body(), 8_000)
        .await
        .expect("body");
    let client: serde_json::Value = serde_json::from_slice(&b).expect("json");
    let client_id = client["client_id"].as_str().expect("client_id").to_string();

    use crate::core::ClientId;
    use crate::identity::oidc::ClientTrustLevel;
    let realm_uuid: uuid::Uuid = realm_id.parse().expect("realm uuid");
    let realm_id_t = crate::core::RealmId::new(realm_uuid);
    let client_uuid: uuid::Uuid = client_id.parse().expect("client uuid");

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(r#"{"trust_level":"first_party"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "patch upgrade to first_party"
    );
    let stored = state
        .identity
        .get_client(&realm_id_t, &ClientId::new(client_uuid))
        .await
        .expect("get_client ok")
        .expect("client exists");
    assert_eq!(
        stored.trust_level(),
        ClientTrustLevel::FirstParty,
        "trust_level must be FirstParty after PATCH with trust_level=first_party"
    );

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/admin/applications/{client_id}"))
                .header("X-Realm-ID", &realm_id)
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(r#"{"trust_level":"third_party"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "patch downgrade to third_party"
    );
    let stored = state
        .identity
        .get_client(&realm_id_t, &ClientId::new(client_uuid))
        .await
        .expect("get_client ok")
        .expect("client exists");
    assert_eq!(
        stored.trust_level(),
        ClientTrustLevel::ThirdParty,
        "trust_level must be ThirdParty after PATCH with trust_level=third_party"
    );
}

struct CrossRealmFixture {
    state: Arc<AppState>,
    dev_token: String,
    dev_realm_id: String,
    system_token: String,
    system_realm_id: String,
    peer_realm_id: String,
    peer_user_id: String,
    _dir: tempfile::TempDir,
}

#[cfg(feature = "dev-endpoints")]
async fn cross_realm_fixture(peer_name: &str) -> CrossRealmFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "first bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let peer = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: peer_name.to_string(),
            config: None,
        })
        .await
        .expect("create peer realm");
    let peer_user = state
        .identity
        .create_user(
            peer.id(),
            &crate::identity::CreateUserRequest {
                email: format!("{peer_name}@example.com"),
                display_name: "Peer User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .await
        .expect("create peer user");

    CrossRealmFixture {
        dev_token: json["access_token"].as_str().expect("access_token").into(),
        dev_realm_id: json["realm_id"].as_str().expect("realm_id").into(),
        system_token: json["system_access_token"]
            .as_str()
            .expect("system_access_token")
            .into(),
        system_realm_id: json["system_realm_id"]
            .as_str()
            .expect("system_realm_id")
            .into(),
        peer_realm_id: peer.id().as_uuid().to_string(),
        peer_user_id: peer_user.id().as_uuid().to_string(),
        state,
        _dir: dir,
    }
}

async fn admin_patch_status(
    state: &Arc<AppState>,
    uri: &str,
    token: &str,
    realm_header: &str,
    body: &'static str,
) -> StatusCode {
    router(Arc::clone(state))
        .oneshot(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_header)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn system_token_patches_another_realms_config() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("bola-peer-config").await;
    let uri = format!("/admin/realms/{}/config", f.peer_realm_id);

    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "system token must be able to patch another realm's config"
    );

    let status = admin_patch_status(&f.state, &uri, &f.dev_token, &f.dev_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a realm-scoped token must NOT patch another realm's config"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn system_token_patches_another_realms_user_required_actions() {
    const BODY: &str = r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#;

    let f = cross_realm_fixture("bola-peer-actions").await;
    let uri = format!(
        "/admin/realms/{}/users/{}/required-actions",
        f.peer_realm_id, f.peer_user_id
    );

    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "system token must be able to patch another realm's user required-actions"
    );

    let status = admin_patch_status(&f.state, &uri, &f.dev_token, &f.dev_realm_id, BODY).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a realm-scoped token must NOT patch another realm's user required-actions"
    );
}

const REALM_SCOPED_ADMIN_ROUTES: &[(&str, &str, &str)] = &[
    ("GET", "", ""),
    ("DELETE", "", ""),
    ("POST", "/rotate-signing-key", ""),
    ("GET", "/branding", ""),
    ("PATCH", "/branding", "{}"),
    ("GET", "/email-templates", ""),
    ("GET", "/email-templates/verify_email", ""),
    (
        "PUT",
        "/email-templates/verify_email",
        r#"{"default":{"subject":"s","text_body":"b"}}"#,
    ),
    ("DELETE", "/email-templates/verify_email", ""),
    ("PATCH", "/config", r#"{"default_required_actions":[]}"#),
    (
        "PATCH",
        "/users/{user}/required-actions",
        r#"{"add":[],"remove":[]}"#,
    ),
    ("POST", "/sv-bump-all", ""),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn every_realm_scoped_admin_route_refuses_a_peer_realms_admin() {
    let f = cross_realm_fixture("bola-parity-peer").await;

    for (method, suffix, body) in REALM_SCOPED_ADMIN_ROUTES {
        let uri = format!(
            "/admin/realms/{}{}",
            f.peer_realm_id,
            suffix.replace("{user}", &f.peer_user_id)
        );
        let resp = router(Arc::clone(&f.state))
            .oneshot(
                axum::http::Request::builder()
                    .method(*method)
                    .uri(&uri)
                    .header("Authorization", format!("Bearer {}", f.dev_token))
                    .header("X-Realm-ID", &f.dev_realm_id)
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(*body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a realm-scoped token aimed at a peer realm"
        );
    }
}

const RBAC_WRITE_ROUTES: &[(&str, &str, &str)] = &[
    ("POST", "/admin/roles", r#"{"name":"r","description":"","permissions":[],"parent_roles":[]}"#),
    ("PATCH", "/admin/roles/role_00000000-0000-0000-0000-000000000001", r#"{"description":"x"}"#),
    ("DELETE", "/admin/roles/role_00000000-0000-0000-0000-000000000001", ""),
    ("POST", "/admin/groups", r#"{"name":"g","slug":"g"}"#),
    ("PATCH", "/admin/groups/group_00000000-0000-0000-0000-000000000001", r#"{"description":"x"}"#),
    ("DELETE", "/admin/groups/group_00000000-0000-0000-0000-000000000001", ""),
    ("POST", "/admin/groups/group_00000000-0000-0000-0000-000000000001/members", r#"{"type":"user","id":"00000000-0000-0000-0000-000000000002"}"#),
    ("DELETE", "/admin/groups/group_00000000-0000-0000-0000-000000000001/members/user_00000000-0000-0000-0000-000000000002", ""),
    ("POST", "/admin/users/user_00000000-0000-0000-0000-000000000002/roles", r#"{"role_id":"role_00000000-0000-0000-0000-000000000001"}"#),
    ("DELETE", "/admin/assignments/assign_00000000-0000-0000-0000-000000000003", ""),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn public_rbac_writes_reject_the_system_realm() {
    let f = cross_realm_fixture("system-rbac-gate").await;

    for (method, uri, body) in RBAC_WRITE_ROUTES {
        let resp = router(Arc::clone(&f.state))
            .oneshot(
                axum::http::Request::builder()
                    .method(*method)
                    .uri(*uri)
                    .header("Authorization", format!("Bearer {}", f.system_token))
                    .header("X-Realm-ID", &f.system_realm_id)
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(*body))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a write aimed at the reserved system realm"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn public_rbac_writes_still_serve_a_tenant_realm() {
    let f = cross_realm_fixture("tenant-rbac-open").await;

    let resp = router(Arc::clone(&f.state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/roles")
                .header("Authorization", format!("Bearer {}", f.dev_token))
                .header("X-Realm-ID", &f.dev_realm_id)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"name":"tenant-role","description":"","permissions":[],"parent_roles":[]}"#,
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_ne!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a tenant realm admin must still be able to create a role"
    );
}

async fn store_cross_realm_policy(
    state: &Arc<AppState>,
    target_realm: &str,
    source_realm: &str,
    capabilities: &[&str],
) {
    let target_uuid: uuid::Uuid = target_realm.parse().expect("target uuid");
    let source_uuid: uuid::Uuid = source_realm.parse().expect("source uuid");
    let target = crate::core::RealmId::new(target_uuid);
    let source = crate::core::RealmId::new(source_uuid);
    state
        .identity
        .create_cross_realm_policy(
            &target,
            &crate::identity::CreateCrossRealmPolicyRequest {
                source_realm_id: source,
                allowed_capabilities: capabilities.iter().map(|c| (*c).to_string()).collect(),
                expires_in_secs: None,
            },
        )
        .await
        .expect("create cross-realm policy");
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn denying_cross_realm_policy_refuses_the_system_operator() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("xrealm-policy-deny").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.system_realm_id,
        &["agents:read"],
    )
    .await;

    let uri = format!("/admin/realms/{}/config", f.peer_realm_id);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a stored cross-realm policy that withholds the admin capability must \
         refuse the crossing"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn permitting_cross_realm_policy_allows_the_system_operator() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("xrealm-policy-allow").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.system_realm_id,
        &["hearth.admin"],
    )
    .await;

    let uri = format!("/admin/realms/{}/config", f.peer_realm_id);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "a stored cross-realm policy granting hearth.admin must permit the crossing"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn wildcard_cross_realm_policy_allows_the_system_operator() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("xrealm-policy-wildcard").await;
    store_cross_realm_policy(&f.state, &f.peer_realm_id, &f.system_realm_id, &["*"]).await;

    let uri = format!("/admin/realms/{}/config", f.peer_realm_id);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "a wildcard cross-realm policy must permit the crossing"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn unrelated_cross_realm_policy_leaves_the_default_permissive() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("xrealm-policy-unrelated").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.dev_realm_id,
        &["agents:read"],
    )
    .await;

    let uri = format!("/admin/realms/{}/config", f.peer_realm_id);
    let status =
        admin_patch_status(&f.state, &uri, &f.system_token, &f.system_realm_id, BODY).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "a policy naming another source realm must not govern the system \
         operator's crossing"
    );
}

fn test_state_dev_full(temp_dir: &std::path::Path) -> Arc<AppState> {
    let config = StorageConfig::dev(temp_dir.to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let rbac_engine: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit_engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity_engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&rbac_engine),
        Arc::clone(&audit_engine) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let webhook = Arc::new(crate::webhook::EmbeddedWebhookEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn crate::webhook::WebhookEngine>;

    Arc::new(
        AppState::new_dev(
            Arc::new(identity_engine),
            rbac_engine,
            audit_engine as Arc<dyn AuditEngine>,
            Arc::clone(&clock),
        )
        .with_agent_identity(true)
        .with_agent_advanced(true)
        .with_webhook(webhook),
    )
}

struct AdminSurfaceFixture {
    state: Arc<AppState>,
    realm_id: String,
    admin_token: String,
    narrow_token: String,
    user_id: String,
    group_id: String,
    webhook_id: String,
    system_realm_id: String,
    system_admin_token: String,
    system_narrow_token: String,
    _dir: tempfile::TempDir,
}

#[cfg(feature = "dev-endpoints")]
#[allow(clippy::too_many_lines)]
async fn admin_surface_fixture() -> AdminSurfaceFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev_full(dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let realm_id_str: String = json["realm_id"].as_str().expect("realm_id").into();
    let realm_id = crate::core::RealmId::new(realm_id_str.parse().expect("realm uuid"));

    let narrow_role = state
        .rbac
        .get_role_by_name(&realm_id, "hearth.clients.admin")
        .expect("lookup seed role")
        .expect("seed role hearth.clients.admin is present after bootstrap");
    let narrow_user = state
        .identity
        .create_user(
            &realm_id,
            &crate::identity::CreateUserRequest {
                email: "clients-only@example.com".to_string(),
                display_name: "Clients Only".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create narrow user");
    let narrow_uid = narrow_user.id().clone();
    state
        .identity
        .update_user(
            &realm_id,
            &narrow_uid,
            &crate::identity::UpdateUserRequest {
                status: Some(crate::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .expect("activate narrow user");
    state
        .rbac
        .assign_role(
            &realm_id,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(narrow_uid.clone()),
                role_id: narrow_role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign narrow role");
    let narrow_session = state
        .identity
        .create_session(
            &realm_id,
            &narrow_uid,
            &crate::identity::SessionContext {
                mfa_proof: crate::identity::MfaProof::Proved,
                ..Default::default()
            },
        )
        .await
        .expect("narrow session");
    let narrow_tokens = state
        .identity
        .issue_tokens(&realm_id, &narrow_uid, narrow_session.id())
        .await
        .expect("narrow tokens");

    let real_user = state
        .identity
        .create_user(
            &realm_id,
            &crate::identity::CreateUserRequest {
                email: "present@example.com".to_string(),
                display_name: "Present User".to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("create real user");
    let real_group = state
        .rbac
        .create_group(
            &realm_id,
            &crate::rbac::CreateGroupRequest {
                name: "Present Group".to_string(),
                slug: "present-group".to_string(),
                description: None,
            },
        )
        .expect("create real group");
    let real_webhook = state
        .webhook
        .as_ref()
        .expect("webhook engine")
        .create(&crate::webhook::CreateWebhookRequest {
            realm_id: realm_id.clone(),
            url: "https://example.com/hook".to_string(),
            secret: "0123456789abcdef0123456789abcdef".to_string(),
            enabled: true,
            event_filters: Vec::new(),
        })
        .expect("create real webhook");

    let system_realm = crate::identity::keys::system_realm_id();
    let sys_role = state
        .rbac
        .get_role_by_name(&system_realm, "hearth.users.admin")
        .expect("lookup system seed role")
        .expect("seed role hearth.users.admin is present in the system realm");
    let sys_user = state
        .identity
        .create_admin_user(&crate::identity::CreateUserRequest {
            email: "cluster-subadmin@hearth.test".to_string(),
            display_name: "Cluster Sub-Admin".to_string(),
            ..Default::default()
        })
        .await
        .expect("create system-realm sub-admin");
    let sys_uid = sys_user.id().clone();
    state
        .identity
        .update_user(
            &system_realm,
            &sys_uid,
            &crate::identity::UpdateUserRequest {
                status: Some(crate::identity::UserStatus::Active),
                ..Default::default()
            },
        )
        .await
        .expect("activate system-realm sub-admin");
    state
        .rbac
        .assign_role(
            &system_realm,
            &crate::rbac::AssignRoleRequest {
                subject: crate::rbac::Subject::User(sys_uid.clone()),
                role_id: sys_role.id.clone(),
                scope: crate::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign system-realm sub-admin role");
    let sys_session = state
        .identity
        .create_session(
            &system_realm,
            &sys_uid,
            &crate::identity::SessionContext::default(),
        )
        .await
        .expect("system-realm sub-admin session");
    let sys_tokens = state
        .identity
        .issue_tokens(&system_realm, &sys_uid, sys_session.id())
        .await
        .expect("system-realm sub-admin tokens");

    AdminSurfaceFixture {
        admin_token: json["access_token"].as_str().expect("access_token").into(),
        narrow_token: narrow_tokens.access_token().to_string(),
        system_realm_id: json["system_realm_id"]
            .as_str()
            .expect("system_realm_id")
            .into(),
        system_admin_token: json["system_access_token"]
            .as_str()
            .expect("system_access_token")
            .into(),
        system_narrow_token: sys_tokens.access_token().to_string(),
        realm_id: realm_id_str,
        user_id: real_user.id().as_uuid().to_string(),
        group_id: real_group.id.as_uuid().to_string(),
        webhook_id: real_webhook.id.as_uuid().to_string(),
        state,
        _dir: dir,
    }
}

async fn admin_request_status(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    realm_header: &str,
    body: &str,
) -> StatusCode {
    router(Arc::clone(state))
        .oneshot(
            axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_header)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

const UNGATED_ADMIN_ROUTES: &[(&str, &str, &str)] = &[
    (
        "GET",
        "/admin/roles/00000000-0000-0000-0000-0000000000a1",
        "",
    ),
    (
        "GET",
        "/admin/webhooks/00000000-0000-0000-0000-0000000000a2/deliveries",
        "",
    ),
    ("POST", "/v1/aats/validate", r#"{"aat":"not-a-real-aat"}"#),
    (
        "POST",
        "/v1/transaction-tokens/consume",
        r#"{"token":"not-a-real-token"}"#,
    ),
    (
        "GET",
        "/v1/spiffe-mappings/agt_00000000-0000-0000-0000-0000000000a3",
        "",
    ),
    ("GET", "/v1/cross-realm-policies", ""),
    ("GET", "/v1/cross-realm-policies/no-such-policy", ""),
    (
        "GET",
        "/.well-known/agent.json?agent_id=agt_00000000-0000-0000-0000-0000000000a4",
        "",
    ),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn every_authenticated_admin_handler_gates_on_a_sub_admin_permission() {
    let f = admin_surface_fixture().await;

    for (method, uri, body) in UNGATED_ADMIN_ROUTES {
        let status =
            admin_request_status(&f.state, method, uri, &f.narrow_token, &f.realm_id, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a token holding only hearth.clients.admin"
        );
    }

    for (method, uri, body) in UNGATED_ADMIN_ROUTES {
        let status =
            admin_request_status(&f.state, method, uri, &f.admin_token, &f.realm_id, body).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must still admit a hearth.admin superuser; the gate must \
             name a domain, not refuse everyone"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn admin_subresource_routes_answer_404_for_a_parent_absent_from_the_realm() {
    let f = admin_surface_fixture().await;
    const MISSING: &str = "00000000-0000-0000-0000-0000000000ff";

    let absent = [
        format!("/admin/users/{MISSING}/consents"),
        format!("/admin/users/{MISSING}/roles"),
        format!("/admin/users/{MISSING}/sessions"),
        format!("/admin/groups/{MISSING}/members"),
        format!("/admin/webhooks/{MISSING}/deliveries"),
    ];
    for uri in &absent {
        let status =
            admin_request_status(&f.state, "GET", uri, &f.admin_token, &f.realm_id, "").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "GET {uri} must answer 404 for a parent absent from the caller's realm"
        );
    }

    let present = [
        format!("/admin/users/{}/consents", f.user_id),
        format!("/admin/users/{}/roles", f.user_id),
        format!("/admin/users/{}/sessions", f.user_id),
        format!("/admin/groups/{}/members", f.group_id),
        format!("/admin/webhooks/{}/deliveries", f.webhook_id),
    ];
    for uri in &present {
        let status =
            admin_request_status(&f.state, "GET", uri, &f.admin_token, &f.realm_id, "").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "GET {uri} must still answer 200 for a parent that exists in the realm"
        );
    }
}

struct XRealmWriteFixture {
    state: Arc<AppState>,
    dev_token: String,
    dev_realm_id: String,
    system_token: String,
    system_realm_id: String,
    peer_realm_id: String,
    _dir: tempfile::TempDir,
}

#[cfg(feature = "dev-endpoints")]
async fn xrealm_write_fixture(peer_name: &str) -> XRealmWriteFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev_full(dir.path());

    let resp = router(Arc::clone(&state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap");
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");

    let peer = state
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: peer_name.to_string(),
            config: None,
        })
        .await
        .expect("create peer realm");

    XRealmWriteFixture {
        dev_token: json["access_token"].as_str().expect("access_token").into(),
        dev_realm_id: json["realm_id"].as_str().expect("realm_id").into(),
        system_token: json["system_access_token"]
            .as_str()
            .expect("system_access_token")
            .into(),
        system_realm_id: json["system_realm_id"]
            .as_str()
            .expect("system_realm_id")
            .into(),
        peer_realm_id: peer.id().as_uuid().to_string(),
        state,
        _dir: dir,
    }
}

async fn post_cross_realm_policy(
    state: &Arc<AppState>,
    token: &str,
    realm_header: &str,
    source_realm: &str,
) -> StatusCode {
    let body = format!(
        r#"{{"source_realm_id":"{source_realm}","allowed_capabilities":["agents:read"],"expires_in_secs":null}}"#
    );
    router(Arc::clone(state))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cross-realm-policies")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm_header)
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_realm_cannot_author_a_system_source_cross_realm_policy() {
    let f = xrealm_write_fixture("xrealm-write-deny").await;

    let status =
        post_cross_realm_policy(&f.state, &f.dev_token, &f.dev_realm_id, &f.system_realm_id).await;

    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a tenant-realm admin must not author a cross-realm policy naming the \
         reserved system realm as its source"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn system_realm_actor_may_author_a_system_source_cross_realm_policy() {
    let f = xrealm_write_fixture("xrealm-write-allow").await;

    let status = post_cross_realm_policy(
        &f.state,
        &f.system_token,
        &f.system_realm_id,
        &f.system_realm_id,
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "a system-realm actor must still be able to author a system-source policy"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_to_tenant_cross_realm_policy_is_unaffected() {
    let f = xrealm_write_fixture("xrealm-write-tenant").await;

    let status =
        post_cross_realm_policy(&f.state, &f.dev_token, &f.dev_realm_id, &f.peer_realm_id).await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "a policy naming another tenant realm as source must still be accepted"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_realm_may_delete_a_legacy_system_source_policy() {
    let f = xrealm_write_fixture("xrealm-write-residue").await;

    let dev_uuid: uuid::Uuid = f.dev_realm_id.parse().expect("dev uuid");
    let sys_uuid: uuid::Uuid = f.system_realm_id.parse().expect("system uuid");
    let policy = f
        .state
        .identity
        .create_cross_realm_policy(
            &crate::core::RealmId::new(dev_uuid),
            &crate::identity::CreateCrossRealmPolicyRequest {
                source_realm_id: crate::core::RealmId::new(sys_uuid),
                allowed_capabilities: vec!["agents:read".to_string()],
                expires_in_secs: None,
            },
        )
        .await
        .expect("legacy policy");

    let resp = router(Arc::clone(&f.state))
        .oneshot(
            axum::http::Request::builder()
                .method("DELETE")
                .uri(format!("/v1/cross-realm-policies/{}", policy.policy_id))
                .header("Authorization", format!("Bearer {}", f.dev_token))
                .header("X-Realm-ID", &f.dev_realm_id)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(
        resp.status(),
        StatusCode::NO_CONTENT,
        "a tenant admin must be able to delete a legacy system-source policy"
    );
}

const CLUSTER_ADMIN_ROUTES: &[(&str, &str, &str)] = &[
    ("POST", "/admin/cluster/bootstrap", ""),
    ("GET", "/admin/cluster/status", ""),
    ("POST", "/admin/cluster/transfer-leadership", ""),
];

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn cluster_admin_routes_require_hearth_admin_not_just_a_system_realm_identity() {
    let f = admin_surface_fixture().await;

    for (method, uri, body) in CLUSTER_ADMIN_ROUTES {
        let status = admin_request_status(
            &f.state,
            method,
            uri,
            &f.system_narrow_token,
            &f.system_realm_id,
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must refuse a system-realm token holding only \
             hearth.users.admin"
        );
    }

    for (method, uri, body) in CLUSTER_ADMIN_ROUTES {
        let status = admin_request_status(
            &f.state,
            method,
            uri,
            &f.system_admin_token,
            &f.system_realm_id,
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri} must admit a hearth.admin system operator and fail \
             only on cluster availability; a 403 here would mean the gate \
             refuses everyone, and anything else would mean the gate is not \
             ordered before the availability check"
        );
    }

    for (method, uri, body) in CLUSTER_ADMIN_ROUTES {
        let status =
            admin_request_status(&f.state, method, uri, &f.admin_token, &f.realm_id, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {uri} must still refuse a tenant-realm admin (HEA-763 \
             realm boundary, unchanged)"
        );
    }
}

async fn admin_request(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    token: &str,
    realm_header: &str,
    body: Option<String>,
) -> (StatusCode, serde_json::Value) {
    let builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", realm_header)
        .header("Content-Type", "application/json");
    let req = match body {
        Some(b) => builder.body(axum::body::Body::from(b)).expect("request"),
        None => builder.body(axum::body::Body::empty()).expect("request"),
    };
    let resp = router(Arc::clone(state))
        .oneshot(req)
        .await
        .expect("response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 200_000)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn operator_recovers_from_a_locking_policy_through_the_admin_route() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("xrealm-valve").await;
    store_cross_realm_policy(
        &f.state,
        &f.peer_realm_id,
        &f.system_realm_id,
        &["agents:read"],
    )
    .await;

    let config_uri = format!("/admin/realms/{}/config", f.peer_realm_id);
    let locked = admin_patch_status(
        &f.state,
        &config_uri,
        &f.system_token,
        &f.system_realm_id,
        BODY,
    )
    .await;
    assert_eq!(
        locked,
        StatusCode::FORBIDDEN,
        "precondition: the policy must actually lock the operator out"
    );

    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.peer_realm_id);
    let (status, listed) = admin_request(
        &f.state,
        "GET",
        &list_uri,
        &f.system_token,
        &f.system_realm_id,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "operator must be able to list");
    let policy_id = listed["items"][0]["policy_id"]
        .as_str()
        .expect("policy_id in listing")
        .to_string();

    let (status, _) = admin_request(
        &f.state,
        "DELETE",
        &format!("{list_uri}/{policy_id}"),
        &f.system_token,
        &f.system_realm_id,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the valve must be exempt from the policy it exists to undo"
    );

    let recovered = admin_patch_status(
        &f.state,
        &config_uri,
        &f.system_token,
        &f.system_realm_id,
        BODY,
    )
    .await;
    assert_eq!(
        recovered,
        StatusCode::OK,
        "operator access must be restored once the policy is gone"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn operator_authors_a_cross_realm_policy_into_a_tenant_realm() {
    const BODY: &str = r#"{"default_required_actions":["VERIFY_EMAIL"]}"#;

    let f = cross_realm_fixture("xrealm-author").await;
    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.peer_realm_id);

    let (status, created) = admin_request(
        &f.state,
        "POST",
        &list_uri,
        &f.system_token,
        &f.system_realm_id,
        Some(format!(
            r#"{{"source_realm_id":"{}","allowed_capabilities":["agents:read"],"expires_in_secs":null}}"#,
            f.system_realm_id
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "operator may author the policy"
    );
    assert_eq!(
        created["target_realm_id"].as_str(),
        Some(f.peer_realm_id.as_str()),
        "the policy must be stored in the tenant realm named in the path"
    );

    let config_uri = format!("/admin/realms/{}/config", f.peer_realm_id);
    let status = admin_patch_status(
        &f.state,
        &config_uri,
        &f.system_token,
        &f.system_realm_id,
        BODY,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "an operator-authored policy that withholds hearth.admin must bind the operator"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_admin_cannot_reach_a_peer_realms_cross_realm_policies() {
    let f = cross_realm_fixture("xrealm-bola").await;
    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.peer_realm_id);

    for (method, body) in [
        ("GET", None),
        (
            "POST",
            Some(
                r#"{"source_realm_id":"00000000-0000-0000-0000-000000000000","allowed_capabilities":[],"expires_in_secs":null}"#
                    .to_string(),
            ),
        ),
    ] {
        let (status, _) =
            admin_request(&f.state, method, &list_uri, &f.dev_token, &f.dev_realm_id, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {list_uri} must refuse a peer realm's admin"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn tenant_admin_cannot_author_a_system_source_policy_on_the_admin_route() {
    let f = cross_realm_fixture("xrealm-own-realm").await;
    let list_uri = format!("/admin/realms/{}/cross-realm-policies", f.dev_realm_id);

    let (status, _) = admin_request(
        &f.state,
        "POST",
        &list_uri,
        &f.dev_token,
        &f.dev_realm_id,
        Some(format!(
            r#"{{"source_realm_id":"{}","allowed_capabilities":["*"],"expires_in_secs":null}}"#,
            f.system_realm_id
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the 25.11 system-source rule must hold on the admin route too"
    );
}

fn request_from_peer(
    method: &str,
    uri: &str,
    peer: std::net::SocketAddr,
) -> axum::http::Request<axum::body::Body> {
    let mut req = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .body(axum::body::Body::empty())
        .expect("request");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    req
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_refuse_a_non_loopback_peer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let public: std::net::SocketAddr = "203.0.113.7:51234".parse().expect("addr");

    for (method, uri) in [
        ("POST", "/admin/bootstrap"),
        ("GET", "/dev/probe-user?realm_id=x&email=y"),
        ("POST", "/dev/seed-session"),
        ("POST", "/dev/seed-token"),
        ("POST", "/dev/seed-password"),
    ] {
        let resp = router(Arc::clone(&state))
            .oneshot(request_from_peer(method, uri, public))
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{method} {uri} must be unreachable from a non-loopback peer"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_remain_reachable_from_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let local: std::net::SocketAddr = "127.0.0.1:51234".parse().expect("addr");

    let resp = router(state)
        .oneshot(request_from_peer("POST", "/admin/bootstrap", local))
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "bootstrap from loopback must still work — `make dev` depends on it"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_accept_ipv6_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let local: std::net::SocketAddr = "[::1]:51234".parse().expect("addr");

    let resp = router(state)
        .oneshot(request_from_peer("POST", "/admin/bootstrap", local))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_accept_ipv4_mapped_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let local: std::net::SocketAddr = "[::ffff:127.0.0.1]:51234".parse().expect("addr");

    let resp = router(state)
        .oneshot(request_from_peer("POST", "/admin/bootstrap", local))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

async fn docs_response_headers() -> axum::http::HeaderMap {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/docs")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    resp.headers().clone()
}

#[tokio::test]
async fn api_html_carries_frame_and_cache_protections() {
    let headers = docs_response_headers().await;

    assert_eq!(
        headers
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_uppercase)
            .as_deref(),
        Some("DENY"),
        "browser-facing HTML on the API router must refuse framing"
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "browser-facing HTML on the API router must not be cached"
    );
}

#[tokio::test]
async fn api_html_carries_a_csp_with_frame_ancestors() {
    let headers = docs_response_headers().await;
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("browser-facing API HTML must carry a Content-Security-Policy");
    for directive in ["frame-ancestors 'none'", "object-src 'none'", "base-uri"] {
        assert!(
            csp.contains(directive),
            "CSP on API HTML must contain `{directive}`, got: {csp}"
        );
    }
}

#[tokio::test]
async fn api_json_does_not_gain_the_html_only_headers() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/openapi.json")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let headers = resp.headers();
    assert!(!headers.contains_key("content-security-policy"));
    assert!(!headers.contains_key("x-frame-options"));
    assert_eq!(
        headers.get("x-content-type-options").map(|v| v.as_bytes()),
        Some(&b"nosniff"[..]),
        "the pre-existing machine-API headers must still be applied"
    );
}

use crate::core::{ClientId, RealmId};

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

fn hashes_during(f: impl FnOnce()) -> (u64, u64) {
    use crate::identity::credentials::{fast_secret_verification_count, hash_verification_count};
    let slow = hash_verification_count();
    let fast = fast_secret_verification_count();
    f();
    (
        hash_verification_count() - slow,
        fast_secret_verification_count() - fast,
    )
}

async fn client_auth_fixture(
    temp_dir: &std::path::Path,
) -> (Arc<AppState>, RealmId, ClientId, ClientId, String) {
    use crate::identity::{CreateRealmRequest, GeneratedClientSecret, RegisterClientRequest};

    let state = test_state(temp_dir);
    let realm = state
        .identity
        .create_realm(&CreateRealmRequest {
            name: format!("client-auth-timing-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .await
        .expect("create realm");

    let secret = GeneratedClientSecret::generate();
    let confidential = state
        .identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Confidential".to_string(),
                redirect_uris: vec!["https://app.example.com/cb".to_string()],
                generated_client_secret: Some(secret.clone()),
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .await
        .expect("register confidential client");
    let public = state
        .identity
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Public".to_string(),
                redirect_uris: vec!["https://spa.example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .await
        .expect("register public client");

    let realm_id = realm.id().clone();
    let conf_id = confidential.client_id().clone();
    let pub_id = public.client_id().clone();
    (
        state,
        realm_id,
        conf_id,
        pub_id,
        secret.expose().to_string(),
    )
}

#[test]
fn http_client_auth_hashes_the_same_for_unknown_and_registered_clients() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, _public, _secret) =
        block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();
    let unknown = ClientId::generate();

    let known_hashes = hashes_during(|| {
        let r = block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &conf_id.as_uuid().to_string(),
            Some("wrong-secret"),
            super::oauth::ClientAssertion::NONE,
        ));
        assert!(r.is_err(), "a wrong secret must still be refused");
    });
    let unknown_hashes = hashes_during(|| {
        drop(block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &unknown.as_uuid().to_string(),
            Some("wrong-secret"),
            super::oauth::ClientAssertion::NONE,
        )));
    });

    assert_eq!(
        known_hashes,
        (0, 1),
        "a presented secret must cost exactly one fast verification and no Argon2id"
    );
    assert_eq!(
        unknown_hashes, known_hashes,
        "an unregistered client_id must cost the same hashing work at the HTTP \
         edge as a registered one, or token-endpoint latency enumerates clients"
    );
}

#[test]
fn http_client_auth_hashes_the_same_for_public_and_confidential_clients() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, pub_id, _secret) =
        block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();

    let public_hashes = hashes_during(|| {
        drop(block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &pub_id.as_uuid().to_string(),
            Some("stray-secret"),
            super::oauth::ClientAssertion::NONE,
        )));
    });
    let conf_hashes = hashes_during(|| {
        drop(block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &conf_id.as_uuid().to_string(),
            Some("stray-secret"),
            super::oauth::ClientAssertion::NONE,
        )));
    });

    assert_eq!(
        public_hashes, conf_hashes,
        "client type must not be readable from hashing work"
    );
    assert_eq!(public_hashes, (0, 1));
}

#[test]
fn http_client_auth_without_a_secret_costs_no_hashing() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, pub_id, _secret) =
        block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();
    let unknown = ClientId::generate();

    for (label, id) in [
        ("public", pub_id.as_uuid().to_string()),
        ("confidential", conf_id.as_uuid().to_string()),
        ("unknown", unknown.as_uuid().to_string()),
    ] {
        let n = hashes_during(|| {
            drop(block_on(super::oauth::enforce_confidential_client_auth(
                &state,
                &realm_id,
                &headers,
                &id,
                None,
                super::oauth::ClientAssertion::NONE,
            )));
        });
        assert_eq!(
            n,
            (0, 0),
            "{label}: no secret presented must cost no hashing"
        );
    }
}

#[test]
fn http_client_auth_still_accepts_the_right_secret_and_refuses_the_wrong_one() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let (state, realm_id, conf_id, pub_id, secret) = block_on(client_auth_fixture(temp_dir.path()));
    let headers = axum::http::HeaderMap::new();
    let cid = conf_id.as_uuid().to_string();

    assert!(
        block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &cid,
            Some(secret.as_str()),
            super::oauth::ClientAssertion::NONE
        ))
        .is_ok(),
        "the registered secret must still authenticate"
    );
    assert!(
        block_on(super::oauth::enforce_confidential_client_auth(
            &state,
            &realm_id,
            &headers,
            &cid,
            Some("nope"),
            super::oauth::ClientAssertion::NONE
        ))
        .is_err(),
        "a wrong secret must still be refused"
    );
    assert!(block_on(super::oauth::enforce_confidential_client_auth(
        &state,
        &realm_id,
        &headers,
        &pub_id.as_uuid().to_string(),
        Some("stray"),
        super::oauth::ClientAssertion::NONE
    ))
    .is_ok());
}

#[tokio::test]
async fn a_kdf_shed_rest_response_carries_the_rate_limited_error_code() {
    let resp = super::identity_error_response(&crate::identity::IdentityError::KdfOverloaded {
        retry_after: std::time::Duration::from_secs(3),
    });

    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
        .await
        .expect("body");
    let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(body["error"], "kdf_overloaded");
    assert_eq!(
        body["error_code"],
        crate::protocol::error_codes::RATE_LIMITED
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn admin_registration_accepts_jwks_and_the_dpop_flag() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(temp_dir.path());
    let (realm_id, token) = bootstrap_dev(&state).await;
    let realm = crate::core::RealmId::new(realm_id.parse().expect("realm uuid"));
    let jwks = serde_json::json!({"keys": [{
        "kty": "OKP", "crv": "Ed25519", "kid": "admin-k1", "alg": "EdDSA", "use": "sig",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    }]});
    let send = |method: &'static str, uri: String, body: serde_json::Value| {
        let state = Arc::clone(&state);
        let realm_id = realm_id.clone();
        let token = token.clone();
        async move {
            let resp = router(state)
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("X-Realm-ID", &realm_id)
                        .header("Authorization", format!("Bearer {token}"))
                        .header("Content-Type", "application/json")
                        .body(axum::body::Body::from(body.to_string()))
                        .expect("request"),
                )
                .await
                .expect("response");
            let status = resp.status();
            let b = axum::body::to_bytes(resp.into_body(), 64_000)
                .await
                .expect("body");
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default(),
            )
        }
    };
    let stored = async |id: &str| {
        state
            .identity
            .get_client(
                &realm,
                &crate::core::ClientId::new(id.parse().expect("client uuid")),
            )
            .await
            .expect("get client")
            .expect("client exists")
    };

    for (uri, jwks_value) in [
        ("/admin/applications", jwks.clone()),
        ("/admin/applications", serde_json::json!(jwks.to_string())),
        ("/clients", jwks.clone()),
    ] {
        let (status, body) = send(
            "POST",
            uri.to_string(),
            serde_json::json!({
                "client_name": "Key RP",
                "redirect_uris": ["https://rp.example.com/cb"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "dpop_bound_access_tokens": true,
                "jwks": jwks_value,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{uri}: {body}");
        let client = stored(body["client_id"].as_str().expect("client_id")).await;
        assert!(client.dpop_bound_access_tokens(), "{uri}: DPoP flag stored");
        assert!(
            client.jwks().is_some_and(|j| j.contains("admin-k1")),
            "{uri}: jwks stored"
        );
    }

    let (status, body) = send(
        "POST",
        "/admin/applications".to_string(),
        serde_json::json!({"client_name": "plain", "redirect_uris": ["https://rp.example.com/cb"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["client_id"].as_str().expect("client_id").to_string();
    let (status, body) = send(
        "PATCH",
        format!("/admin/applications/{id}"),
        serde_json::json!({"dpop_bound_access_tokens": true, "jwks": jwks}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "patch DPoP flag + jwks: {body}");
    let client = stored(&id).await;
    assert!(client.dpop_bound_access_tokens());
    assert!(client.jwks().is_some());
}

#[tokio::test]
async fn track_metrics_never_labels_with_the_raw_request_path() {
    let app = Router::new()
        .route("/known", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(track_metrics));
    let probe = "/ga3-e6-unmatched-path-9f1c";
    let resp = app
        .oneshot(
            Request::builder()
                .uri(probe)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let rendered = crate::metrics::metrics().render();
    assert!(
        !rendered.contains(probe),
        "a request-controlled path must never become a label value"
    );
    assert!(
        rendered.contains("route=\"unmatched\""),
        "requests with no matched route share one fixed label"
    );
}

#[test]
fn method_label_is_a_closed_set() {
    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
        let method = axum::http::Method::from_bytes(m.as_bytes()).expect("method");
        assert_eq!(method_label(&method), m);
    }
    for m in ["TRACE", "CONNECT", "PROPFIND", "GA3PROBE", "get"] {
        let method = axum::http::Method::from_bytes(m.as_bytes()).expect("method");
        assert_eq!(method_label(&method), "OTHER", "{m} must fold into OTHER");
    }
}

struct ClusterOutage {
    inner: Arc<EmbeddedStorageEngine>,
    mode: std::sync::atomic::AtomicU8,
}

impl ClusterOutage {
    fn fail(&self) -> Result<(), crate::storage::StorageError> {
        match self.mode.load(std::sync::atomic::Ordering::SeqCst) {
            1 => Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NoLeader,
                reason: "no leader reachable at 10.9.9.9:8421".to_string(),
            }),
            2 => Err(crate::storage::StorageError::ClusterWriteOutcomeUnknown {
                reason: "lost the leader at 10.9.9.9:8421 mid-call".to_string(),
            }),
            _ => Ok(()),
        }
    }

    fn fail_read(&self) -> Result<(), crate::storage::StorageError> {
        if self.mode.load(std::sync::atomic::Ordering::SeqCst) == 3 {
            return Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NoLeader,
                reason: "replication lag exceeded; redirect to 10.9.9.9:8421".to_string(),
            });
        }
        Ok(())
    }
}

impl StorageEngine for ClusterOutage {
    fn serves_reads(&self) -> Result<(), crate::storage::StorageError> {
        if self.mode.load(std::sync::atomic::Ordering::SeqCst) == 4 {
            return Err(crate::storage::StorageError::ClusterUnavailable {
                cause: crate::storage::ClusterUnavailableCause::NotInContact,
                reason: "not in contact; redirect to 10.9.9.9:8421".to_string(),
            });
        }
        Ok(())
    }
    fn get(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
    ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
        self.fail_read()?;
        self.inner.get(r, k)
    }
    fn put(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
        v: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.put(r, k, v)
    }
    fn delete(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.delete(r, k)
    }
    fn scan(
        &self,
        r: &crate::core::RealmId,
        a: &[u8],
        b: &[u8],
    ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
        self.fail_read()?;
        self.inner.scan(r, a, b)
    }
    fn put_batch(
        &self,
        r: &crate::core::RealmId,
        e: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.put_batch(r, e)
    }
    fn write_batch(
        &self,
        r: &crate::core::RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), crate::storage::StorageError> {
        self.fail()?;
        self.inner.write_batch(r, puts, deletes)
    }
    fn put_if_absent(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
        v: &[u8],
    ) -> Result<bool, crate::storage::StorageError> {
        self.fail()?;
        self.inner.put_if_absent(r, k, v)
    }
    fn increment_u64(
        &self,
        r: &crate::core::RealmId,
        k: &[u8],
    ) -> Result<u64, crate::storage::StorageError> {
        self.fail()?;
        self.inner.increment_u64(r, k)
    }
    fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
        self.inner.list_realms()
    }
    fn begin_snapshot_restore(&self, id: &str) -> Result<(), crate::storage::StorageError> {
        self.inner.begin_snapshot_restore(id)
    }
    fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_cluster_outage_answers_503_with_retry_after_and_a_stable_code() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(ClusterOutage {
        inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac),
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let state = Arc::new(AppState::new_dev(
        Arc::new(identity),
        rbac,
        audit as Arc<dyn AuditEngine>,
        Arc::clone(&clock),
    ));
    let (realm_id, token) = bootstrap_dev(&state).await;

    for (mode, code) in [
        (1, crate::protocol::error_codes::CLUSTER_UNAVAILABLE),
        (
            2,
            crate::protocol::error_codes::CLUSTER_WRITE_OUTCOME_UNKNOWN,
        ),
    ] {
        storage
            .mode
            .store(mode, std::sync::atomic::Ordering::SeqCst);
        let resp = router(Arc::clone(&state))
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/admin/applications")
                    .header("X-Realm-ID", &realm_id)
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"client_name":"outage-app","redirect_uris":["https://example.com/cb"]}"#,
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "mode {mode}"
        );
        let retry_after = resp
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        assert!(
            retry_after.is_some_and(|s| s >= 1),
            "mode {mode}: a 503 must carry Retry-After, got {retry_after:?}"
        );
        let b = axum::body::to_bytes(resp.into_body(), 8_000)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&b).expect("json");
        assert_eq!(body["error_code"], code, "mode {mode}: {body}");
        assert!(
            !body.to_string().contains("10.9.9.9"),
            "mode {mode}: internal detail leaked: {body}"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a_node_out_of_contact_answers_a_bearer_request_503_not_401() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(ClusterOutage {
        inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac),
        Arc::clone(&audit) as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let state = Arc::new(AppState::new_dev(
        Arc::new(identity),
        rbac,
        audit as Arc<dyn AuditEngine>,
        Arc::clone(&clock),
    ));
    let (realm_id, token) = bootstrap_dev(&state).await;
    let get = |uri: &str| {
        axum::http::Request::builder()
            .method("GET")
            .uri(uri)
            .header("X-Realm-ID", &realm_id)
            .header("Authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .expect("request")
    };
    let resp = router(Arc::clone(&state))
        .oneshot(get("/admin/users"))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    storage.mode.store(4, std::sync::atomic::Ordering::SeqCst);
    let decide = || {
        axum::http::Request::builder()
            .method("POST")
            .uri("/oauth/authorize")
            .header("X-Realm-ID", &realm_id)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(r#"{"permission":"docs.read"}"#))
            .expect("request")
    };
    for uri in ["/admin/users", "/userinfo", "/oauth/authorize"] {
        let request = if uri == "/oauth/authorize" {
            decide()
        } else {
            get(uri)
        };
        let resp = router(Arc::clone(&state))
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let b = axum::body::to_bytes(resp.into_body(), 8_000)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&b).expect("json");
        assert_eq!(
            body["error_code"],
            crate::protocol::error_codes::CLUSTER_UNAVAILABLE,
            "{uri}: {body}"
        );
        assert!(
            !body.to_string().contains("10.9.9.9"),
            "{uri}: internal detail leaked: {body}"
        );
    }
}

#[tokio::test]
async fn an_unreadable_client_is_unavailable_not_third_party() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(temp_dir.path().to_path_buf());
    let storage = Arc::new(ClusterOutage {
        inner: Arc::new(EmbeddedStorageEngine::open(config).expect("open storage")),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let clock = Arc::new(SystemClock) as Arc<dyn crate::core::Clock>;
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let identity = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        rbac,
        audit as Arc<dyn AuditEngine>,
    )
    .expect("identity engine");
    let client = ClientId::new(uuid::Uuid::new_v4());
    let claims: crate::identity::TokenClaims = serde_json::from_value(serde_json::json!({
        "sub": format!("user_{}", uuid::Uuid::new_v4()),
        "iss": "https://hearth.test",
        "aud": "https://hearth.test",
        "exp": 0,
        "iat": 0,
        "sid": "session_x",
        "tid": "t",
        "token_type": "access",
        "permissions": ["hearth.admin"],
        "client_id": client.as_uuid().to_string(),
    }))
    .expect("claims");
    storage.mode.store(3, std::sync::atomic::Ordering::SeqCst);

    let identity = crate::identity::IdentityFacade::from(Arc::new(identity));
    let err = crate::protocol::admin_auth::token_client_may_administer(
        &identity,
        &RealmId::new(uuid::Uuid::new_v4()),
        &claims,
    )
    .await
    .expect_err("an unreadable client is neither first- nor third-party");
    let (status, axum::Json(body)) = super::auth::identity_error_to_response(&err);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body["error_code"],
        crate::protocol::error_codes::CLUSTER_UNAVAILABLE,
        "{body}"
    );
}

#[cfg(feature = "dev-endpoints")]
async fn member_with_realm_and_org_grants(
    state: &AppState,
    realm_id: &RealmId,
) -> (crate::core::UserId, crate::core::OrganizationId) {
    use crate::identity::{CreateOrganizationRequest, CreateUserRequest, OrganizationRole};
    use crate::rbac::{Permission, Scope, UserPermissionGrant};

    let user = state
        .identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: "member@suspension.test".into(),
                display_name: "member".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .await
        .expect("user")
        .id()
        .clone();
    let org = state
        .identity
        .create_organization(
            realm_id,
            &CreateOrganizationRequest {
                name: "acme".into(),
                slug: "acme-suspension".into(),
                description: None,
                config: None,
                attributes: Default::default(),
            },
        )
        .await
        .expect("org")
        .id()
        .clone();
    state
        .identity
        .add_member(realm_id, &org, &user, OrganizationRole::Member)
        .await
        .expect("member");
    for (perm, scope) in [
        ("docs.read", Scope::Realm),
        (
            "docs.write",
            Scope::Org {
                org_id: org.clone(),
            },
        ),
    ] {
        state
            .rbac
            .grant_user_permission(
                realm_id,
                &UserPermissionGrant {
                    realm_id: realm_id.clone(),
                    user_id: user.clone(),
                    permission: Permission::new(perm).expect("perm"),
                    scope,
                    granted_at: crate::core::Timestamp::from_micros(0),
                    granted_by: None,
                },
            )
            .expect("grant");
    }
    (user, org)
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn effective_permissions_drop_a_suspended_orgs_grants() {
    use crate::identity::{OrganizationStatus, UpdateOrganizationRequest};

    let tmp = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(tmp.path());
    let (realm, token) = bootstrap_dev(&state).await;
    let realm_id = RealmId::new(realm.parse().expect("realm uuid"));
    let (user, org) = member_with_realm_and_org_grants(&state, &realm_id).await;
    let permissions = |state: Arc<AppState>| {
        let uri = format!(
            "/admin/users/{}/effective-permissions?org_id={}",
            user.as_uuid(),
            org.as_uuid()
        );
        let token = token.clone();
        let realm = realm.clone();
        async move {
            let resp = router(state)
                .oneshot(
                    axum::http::Request::builder()
                        .uri(uri)
                        .header("authorization", format!("Bearer {token}"))
                        .header("x-realm-id", realm)
                        .body(axum::body::Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::OK);
            let b = axum::body::to_bytes(resp.into_body(), 64_000)
                .await
                .expect("body");
            let v: serde_json::Value = serde_json::from_slice(&b).expect("json");
            v["permissions"]
                .as_array()
                .expect("permissions")
                .iter()
                .filter_map(|p| p.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        }
    };

    let active = permissions(Arc::clone(&state)).await;
    assert!(
        active.contains(&"docs.write".to_string()),
        "control: {active:?}"
    );
    assert!(
        active.contains(&"docs.read".to_string()),
        "control: {active:?}"
    );

    state
        .identity
        .update_organization(
            &realm_id,
            &org,
            &UpdateOrganizationRequest {
                status: Some(OrganizationStatus::Suspended),
                ..UpdateOrganizationRequest::default()
            },
        )
        .await
        .expect("suspend");
    let suspended = permissions(Arc::clone(&state)).await;
    assert!(
        !suspended.contains(&"docs.write".to_string()),
        "a suspended org must not grant: {suspended:?}"
    );
    assert!(
        suspended.contains(&"docs.read".to_string()),
        "realm-scoped grants survive: {suspended:?}"
    );
}
