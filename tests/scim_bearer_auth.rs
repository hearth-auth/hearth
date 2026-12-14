#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, RealmConfig, RealmStatus, SessionContext, UpdateRealmRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

struct Rig {
    app: axum::Router,
    identity: Arc<EmbeddedIdentityEngine>,
    authz: Arc<EmbeddedRbacEngine>,
    _storage: Arc<EmbeddedStorageEngine>,
    _dir: tempfile::TempDir,
}

fn build_rig() -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open"));
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&engine) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            identity_config,
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    );
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(AppState::new(
        identity.clone(),
        authz.clone(),
        audit,
        Arc::clone(&clock),
    ));
    Rig {
        app: router(state),
        identity,
        authz,
        _storage: engine,
        _dir: dir,
    }
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn setup_realm_with_scim_token(rig: &Rig, name: &str, token: &str) -> RealmId {
    let realm = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: None,
        })
        .expect("create realm");

    rig.identity
        .update_realm(
            realm.id(),
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    scim_bearer_token_hash: Some(sha256_hex(token)),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("configure scim token");

    realm.id().clone()
}

fn setup_realm_with_admin(rig: &Rig, name: &str) -> (RealmId, String) {
    let realm = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: None,
        })
        .expect("create realm");
    let jwt = provision_admin_in_realm(rig, realm.id(), name);
    (realm.id().clone(), jwt)
}

fn provision_admin_in_realm(rig: &Rig, realm_id: &RealmId, name: &str) -> String {
    let user = rig
        .identity
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("admin@{name}.test"),
                display_name: "Admin".to_string(),
                first_name: "Admin".to_string(),
                last_name: "User".to_string(),
                attributes: Default::default(),
            },
        )
        .expect("create admin user");

    rig.authz.seed_realm(realm_id).expect("seed realm");
    let admin_role = rig
        .authz
        .get_role_by_name(realm_id, "realm.admin")
        .expect("lookup")
        .expect("seed role present");
    rig.authz
        .assign_role(
            realm_id,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(user.id().clone()),
                role_id: admin_role.id.clone(),
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");

    let session = rig
        .identity
        .create_session(realm_id, user.id(), &SessionContext::default())
        .expect("session");
    let tokens = rig
        .identity
        .issue_tokens(realm_id, user.id(), session.id())
        .expect("tokens");
    tokens.access_token().to_string()
}

async fn post_scim_user(
    app: &axum::Router,
    realm_id: &RealmId,
    auth_header: &str,
    email: &str,
) -> (StatusCode, Value) {
    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": email,
        "name": {"givenName": "Test", "familyName": "User"},
        "emails": [{"value": email, "primary": true}],
    });
    let req = Request::builder()
        .method("POST")
        .uri("/scim/v2/Users")
        .header("content-type", "application/scim+json")
        .header("x-realm-id", realm_id.as_uuid().to_string())
        .header("authorization", auth_header)
        .body(Body::from(body.to_string()))
        .expect("build request");

    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn scim_bearer_token_provisions_users() {
    const PLAINTEXT_TOKEN: &str = "super-secret-scim-service-account-token-32chars";

    let rig = build_rig();
    let realm_id = setup_realm_with_scim_token(&rig, "scim-bearer-test", PLAINTEXT_TOKEN);

    let auth_header = format!("Bearer {PLAINTEXT_TOKEN}");

    let (status, body) =
        post_scim_user(&rig.app, &realm_id, &auth_header, "provisioned@example.com").await;

    assert_eq!(
        status,
        StatusCode::CREATED,
        "SCIM bearer token should provision a user (got {status}): {body}"
    );
    assert_eq!(
        body.get("userName").and_then(Value::as_str),
        Some("provisioned@example.com"),
        "Response should echo the provisioned user's userName"
    );
}

#[tokio::test]
async fn admin_jwt_rejected_when_scim_token_enforced() {
    const PLAINTEXT_TOKEN: &str = "another-secret-scim-token-for-enforcement-test";

    let rig = build_rig();
    let realm_id = setup_realm_with_scim_token(&rig, "scim-enforce-test", PLAINTEXT_TOKEN);

    let admin_jwt = provision_admin_in_realm(&rig, &realm_id, "scim-enforce-test");

    let admin_header = format!("Bearer {admin_jwt}");
    let (status, _) = post_scim_user(
        &rig.app,
        &realm_id,
        &admin_header,
        "should-fail@example.com",
    )
    .await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Same-realm admin JWT must be rejected (401) when realm-scoped SCIM token is enforced (got {status})"
    );
}

#[tokio::test]
async fn wrong_scim_bearer_token_rejected() {
    const REAL_TOKEN: &str = "real-scim-service-token-correct-32chars-long";
    const WRONG_TOKEN: &str = "wrong-scim-token-that-does-not-match-at-all";

    let rig = build_rig();
    let realm_id = setup_realm_with_scim_token(&rig, "scim-wrong-token-test", REAL_TOKEN);
    let wrong_header = format!("Bearer {WRONG_TOKEN}");

    let (status, _) = post_scim_user(
        &rig.app,
        &realm_id,
        &wrong_header,
        "should-fail@example.com",
    )
    .await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Incorrect SCIM bearer token must be rejected with 401 (got {status})"
    );
}

#[tokio::test]
async fn scim_jwt_fallback_rejects_cross_realm_jwt() {
    let rig = build_rig();

    let (_, realm_a_jwt) = setup_realm_with_admin(&rig, "scim-crossrealm-a");

    let realm_b = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: "scim-crossrealm-b".to_string(),
            config: None,
        })
        .expect("create realm B");

    let auth_header = format!("Bearer {realm_a_jwt}");
    let (status, _) = post_scim_user(
        &rig.app,
        realm_b.id(),
        &auth_header,
        "should-fail@example.com",
    )
    .await;

    assert!(
        !status.is_success(),
        "JWT from realm A must not grant SCIM access to realm B (got {status})"
    );
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "Expected 401 or 403 for cross-realm JWT attempt (got {status})"
    );
}

#[tokio::test]
async fn admin_jwt_accepted_as_fallback_without_scim_token() {
    let rig = build_rig();
    let (realm_id, admin_jwt) = setup_realm_with_admin(&rig, "scim-fallback-test");
    let auth_header = format!("Bearer {admin_jwt}");

    let (status, _) =
        post_scim_user(&rig.app, &realm_id, &auth_header, "fallback@example.com").await;

    assert!(
        status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
        "Admin JWT must be accepted when no SCIM token is configured (got {status})"
    );
}

#[tokio::test]
async fn scim_jwt_fallback_rejects_mismatched_realm_header() {
    let rig = build_rig();

    let (realm_a, admin_jwt_a) = setup_realm_with_admin(&rig, "scim-mismatch-realm-a");
    let (realm_b, _) = setup_realm_with_admin(&rig, "scim-mismatch-realm-b");

    let (ok_status, _) = post_scim_user(
        &rig.app,
        &realm_a,
        &format!("Bearer {admin_jwt_a}"),
        "good@example.com",
    )
    .await;
    assert!(
        ok_status.is_success(),
        "JWT for realm_a must work against realm_a (got {ok_status})"
    );

    let (bad_status, _) = post_scim_user(
        &rig.app,
        &realm_b,
        &format!("Bearer {admin_jwt_a}"),
        "evil@example.com",
    )
    .await;

    assert!(
        bad_status.is_client_error(),
        "JWT for realm_a must be rejected when X-Realm-ID is realm_b (got {bad_status}); \
         expected 401 (tid mismatch) or 403 (SCIM realm guard)"
    );
}

async fn patch_scim_user(
    app: &axum::Router,
    realm_id: &RealmId,
    auth_header: &str,
    user_id: &str,
    op_count: usize,
) -> (StatusCode, Value) {
    let ops: Vec<Value> = (0..op_count)
        .map(|_| json!({"op": "replace", "path": "displayName", "value": "x"}))
        .collect();
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": ops,
    });
    let req = Request::builder()
        .method("PATCH")
        .uri(format!("/scim/v2/Users/{user_id}"))
        .header("content-type", "application/scim+json")
        .header("x-realm-id", realm_id.as_uuid().to_string())
        .header("authorization", auth_header)
        .body(Body::from(body.to_string()))
        .expect("build request");

    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn scim_patch_over_operation_cap_rejected() {
    use hearth::abuse::MAX_SCIM_OPERATIONS;

    const PLAINTEXT_TOKEN: &str = "scim-token-for-patch-cap-enforcement-testing";

    let rig = build_rig();
    let realm_id = setup_realm_with_scim_token(&rig, "scim-patch-cap", PLAINTEXT_TOKEN);
    let auth_header = format!("Bearer {PLAINTEXT_TOKEN}");

    let (create_status, created) =
        post_scim_user(&rig.app, &realm_id, &auth_header, "patchee@example.com").await;
    assert_eq!(
        create_status,
        StatusCode::CREATED,
        "precondition: user must be provisioned (got {create_status}): {created}"
    );
    let user_id = created
        .get("id")
        .and_then(Value::as_str)
        .expect("created user must carry an id");

    let (ok_status, _) = patch_scim_user(
        &rig.app,
        &realm_id,
        &auth_header,
        user_id,
        MAX_SCIM_OPERATIONS,
    )
    .await;
    assert_ne!(
        ok_status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "a PATCH at exactly the cap must not be rejected as too large (got {ok_status})"
    );

    let (over_status, over_body) = patch_scim_user(
        &rig.app,
        &realm_id,
        &auth_header,
        user_id,
        MAX_SCIM_OPERATIONS + 1,
    )
    .await;
    assert_eq!(
        over_status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "PATCH with {} operations must be rejected with 413 (got {over_status}): {over_body}",
        MAX_SCIM_OPERATIONS + 1
    );
}

async fn get_scim_users(
    app: &axum::Router,
    realm_id: &RealmId,
    auth_header: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri("/scim/v2/Users")
        .header("x-realm-id", realm_id.as_uuid().to_string())
        .header("authorization", auth_header)
        .body(Body::empty())
        .expect("build request");

    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

fn set_realm_status(rig: &Rig, realm_id: &RealmId, status: RealmStatus) {
    rig.identity
        .update_realm(
            realm_id,
            &UpdateRealmRequest {
                status: Some(status),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("update realm status");
}

#[tokio::test]
async fn scim_bearer_token_refused_on_suspended_realm() {
    const PLAINTEXT_TOKEN: &str = "scim-token-for-suspended-realm-directory-read";

    let rig = build_rig();
    let realm_id = setup_realm_with_scim_token(&rig, "scim-suspended", PLAINTEXT_TOKEN);
    let auth_header = format!("Bearer {PLAINTEXT_TOKEN}");

    let (active_status, active_body) = get_scim_users(&rig.app, &realm_id, &auth_header).await;
    assert_eq!(
        active_status,
        StatusCode::OK,
        "precondition: an active realm must serve the directory (got {active_status}): {active_body}"
    );

    set_realm_status(&rig, &realm_id, RealmStatus::Suspended);

    let (status, body) = get_scim_users(&rig.app, &realm_id, &auth_header).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a suspended realm must refuse the SCIM directory read (got {status}): {body}"
    );
}

#[tokio::test]
async fn scim_bearer_token_refused_on_archived_realm() {
    const PLAINTEXT_TOKEN: &str = "scim-token-for-archived-realm-directory-read";

    let rig = build_rig();
    let realm_id = setup_realm_with_scim_token(&rig, "scim-archived", PLAINTEXT_TOKEN);
    let auth_header = format!("Bearer {PLAINTEXT_TOKEN}");

    set_realm_status(&rig, &realm_id, RealmStatus::Archived);

    let (read_status, read_body) = get_scim_users(&rig.app, &realm_id, &auth_header).await;
    assert_eq!(
        read_status,
        StatusCode::FORBIDDEN,
        "an archived realm must refuse the SCIM directory read (got {read_status}): {read_body}"
    );

    let (write_status, write_body) =
        post_scim_user(&rig.app, &realm_id, &auth_header, "ghost@example.com").await;
    assert_eq!(
        write_status,
        StatusCode::FORBIDDEN,
        "an archived realm must refuse SCIM provisioning (got {write_status}): {write_body}"
    );
}

#[tokio::test]
async fn scim_admin_jwt_fallback_refused_on_suspended_realm() {
    let rig = build_rig();
    let (realm_id, jwt) = setup_realm_with_admin(&rig, "scim-fallback-suspended");
    let auth_header = format!("Bearer {jwt}");

    let (active_status, active_body) = get_scim_users(&rig.app, &realm_id, &auth_header).await;
    assert_eq!(
        active_status,
        StatusCode::OK,
        "precondition: the fallback path must work while active (got {active_status}): {active_body}"
    );

    set_realm_status(&rig, &realm_id, RealmStatus::Suspended);

    let (status, body) = get_scim_users(&rig.app, &realm_id, &auth_header).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a suspended realm must refuse the SCIM fallback path (got {status}): {body}"
    );
}
