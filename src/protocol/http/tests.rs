#![cfg_attr(not(feature = "dev-endpoints"), allow(dead_code))]

use super::*;
use crate::audit::{AuditEngine, EmbeddedAuditEngine};
use crate::core::{ClientId, RealmId};
use crate::core::{Clock, SystemClock};
use crate::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig};
use crate::rbac::{EmbeddedRbacEngine, RbacEngine};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use axum::http::StatusCode;
use tower::ServiceExt as _;

#[cfg(feature = "dev-endpoints")]
mod admin_route_gating;
mod auth_checks;
mod bootstrap_and_seed;
mod client_auth_hashing;
mod client_registration;
mod cluster_outage;
#[cfg(feature = "dev-endpoints")]
mod cross_realm_policies;
#[cfg(feature = "dev-endpoints")]
mod dev_endpoint_loopback;
#[cfg(feature = "dev-endpoints")]
mod effective_permissions;
mod host_allowlist;
mod panics;
mod public_routes;
#[cfg(feature = "dev-endpoints")]
mod realm_scoped_admin;

pub(in crate::protocol) fn test_state(temp_dir: &std::path::Path) -> Arc<AppState> {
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
async fn a_large_body_passes_the_write_limit_to_a_route_that_allows_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(dir.path());
    let big = super::BODY_LIMIT_DEFAULT * 2;
    let app = axum::Router::new()
        .route(
            "/admin/large-import",
            axum::routing::post(|body: axum::body::Bytes| async move { body.len().to_string() }),
        )
        .layer(axum::extract::DefaultBodyLimit::max(big + 1))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            super::limits::limit_write_requests,
        ));
    let request = axum::http::Request::post("/admin/large-import")
        .header(axum::http::header::CONTENT_LENGTH, big.to_string())
        .body(axum::body::Body::from(vec![b'x'; big]))
        .expect("request");
    let answer = app.oneshot(request).await.expect("answer");
    assert_eq!(answer.status(), StatusCode::OK);
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(body, big.to_string().as_bytes());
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
