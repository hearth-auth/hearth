//! Integration tests for `/admin/cluster/*` HTTP endpoints.
//!
//! Covers:
//! - AC-4: 401 without auth
//! - AC-5: 403 non-admin (no `hearth.admin` permission)
//! - AC-6: 403 for tenant-realm admin token (HEA-763 — privilege escalation guard)
//! - AC-7: 503 single-node responses with a valid system-realm admin token
//! - `cluster-membership-changes` 3.1 and 3.2: the `/admin/cluster/members`
//!   routes answer `403` to a tenant-realm token and `503` on a single node;
//!   on a real three-node cluster (`tests/cluster_fixture/`) they answer
//!   their documented bodies, and a follower forwards each call to the
//!   leader. nextest runs the cluster tests (`on_a_cluster_*`) in the
//!   `three-node-cluster` group.
//! - Design decision 8 (owner decision 2026-11-30): the next leader that
//!   finishes a joint change a cut-off leader left writes its audit event.
//!
//! AC-1/2/3 (multi-node Raft behaviour) are deferred to HEA-738.

mod cluster_fixture;
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use cluster_fixture::ThreeNodes;
use hearth::audit::{AuditEvent, AuditQuery};
use hearth::cluster::ClusterEngine;
use hearth::core::RealmId;
use hearth::identity::{CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use serde_json::{json, Value};
use tower::ServiceExt as _;
use uuid::Uuid;

async fn build_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
    ));
    router(state)
}

async fn issue_token(
    harness: &common::TestHarness,
    realm: &RealmId,
    email: &str,
    with_admin: bool,
) -> String {
    let user = harness
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: email.into(),
                display_name: "T".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .expect("create user");

    if with_admin {
        let role = harness
            .rbac()
            .get_role_by_name(realm, "realm.admin")
            .expect("lookup")
            .expect("seeded");
        harness
            .rbac()
            .assign_role(
                realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.id().clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign admin");
    }

    let session = harness
        .identity()
        .create_session(realm, user.id(), &SessionContext::default())
        .expect("session");
    harness
        .identity()
        .issue_tokens(realm, user.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string()
}

/// Issue an admin token scoped to the **system realm** (nil UUID).
///
/// Cluster admin endpoints require a system-realm token (HEA-763). This
/// helper creates an admin user in the system realm, assigns `realm.admin`,
/// and returns a bearer token valid for that realm.
async fn issue_system_token(harness: &common::TestHarness, email: &str) -> String {
    issue_system_admin(harness, email).await.0
}

/// As [`issue_system_token`], and also returns the admin's user ID.
async fn issue_system_admin(harness: &common::TestHarness, email: &str) -> (String, String) {
    let system_realm = RealmId::new(Uuid::nil());
    harness
        .rbac()
        .seed_realm(&system_realm)
        .expect("seed system realm");

    let user = harness
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: email.into(),
            display_name: "SysAdmin".into(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: Default::default(),
        })
        .expect("create admin user");

    let role = harness
        .rbac()
        .get_role_by_name(&system_realm, "realm.admin")
        .expect("lookup")
        .expect("seeded");
    harness
        .rbac()
        .assign_role(
            &system_realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin");

    let session = harness
        .identity()
        .create_session(&system_realm, user.id(), &SessionContext::default())
        .expect("session");
    let token = harness
        .identity()
        .issue_tokens(&system_realm, user.id(), session.id())
        .expect("issue")
        .access_token()
        .to_string();
    (token, user.id().as_uuid().to_string())
}

// ── AC-4: 401 without Authorization header ────────────────────────────────────

#[tokio::test]
async fn bootstrap_returns_401_without_auth() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/bootstrap")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn status_returns_401_without_auth() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/cluster/status")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn transfer_leadership_returns_401_without_auth() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/transfer-leadership")
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ── AC-5: 403 for non-admin token ─────────────────────────────────────────────

#[tokio::test]
async fn bootstrap_returns_403_for_non_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "user@example.com", false).await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/bootstrap")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn status_returns_403_for_non_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "user@example.com", false).await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/cluster/status")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn transfer_leadership_returns_403_for_non_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "user@example.com", false).await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/transfer-leadership")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ── AC-6: 403 for tenant-realm admin token (HEA-763) ─────────────────────────
//
// A tenant admin with `hearth.admin` permission MUST NOT be able to invoke
// cluster-level operations. The system-realm guard fires before the cluster
// check, so all three endpoints return 403 regardless of single/multi-node.

#[tokio::test]
async fn bootstrap_returns_403_for_tenant_realm_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "tenant-admin@example.com", true).await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/bootstrap")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn status_returns_403_for_tenant_realm_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "tenant-admin@example.com", true).await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/cluster/status")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn transfer_leadership_returns_403_for_tenant_realm_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "tenant-admin@example.com", true).await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/transfer-leadership")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ── AC-7: Single-node 503 for system-realm admin ──────────────────────────────
//
// A valid system-realm admin token passes the realm guard and reaches the
// cluster check, which returns 503 because the test harness has no Raft engine.

#[tokio::test]
async fn bootstrap_returns_503_in_single_node_mode() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system_realm = RealmId::new(Uuid::nil());
    let token = issue_system_token(&h, "admin@example.com").await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/bootstrap")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", system_realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn status_returns_503_in_single_node_mode() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system_realm = RealmId::new(Uuid::nil());
    let token = issue_system_token(&h, "admin@example.com").await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/cluster/status")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", system_realm.as_uuid().to_string())
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn transfer_leadership_returns_503_in_single_node_mode() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system_realm = RealmId::new(Uuid::nil());
    let token = issue_system_token(&h, "admin@example.com").await;
    let app = build_app(&h).await;

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/transfer-leadership")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", system_realm.as_uuid().to_string())
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// ── Task 26.60: a targeted transfer is refused, not silently ignored ──────────
//
// openraft 0.9.25 cannot hand leadership to a chosen node, so a request that
// names one must be refused before anything happens — never answered with a
// step-down to whichever voter wins. The check is request validation, so it
// fires in single-node mode too, and therefore before any Raft side effect.

async fn post_transfer(app: axum::Router, token: &str, body: &'static str) -> (StatusCode, String) {
    let system_realm = RealmId::new(Uuid::nil());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/cluster/transfer-leadership")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-Realm-ID", system_realm.as_uuid().to_string())
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
}

#[tokio::test]
async fn transfer_leadership_rejects_target_node_id_with_422() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = issue_system_token(&h, "admin@example.com").await;
    let app = build_app(&h).await;

    let (status, body) = post_transfer(app, &token, r#"{"target_node_id": 2}"#).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a named target cannot be honoured and must be refused; body: {body}"
    );
    let json: serde_json::Value = serde_json::from_str(&body).expect("json body");
    let error = json["error"].as_str().expect("error string");
    assert!(
        error.contains("targeted leadership transfer is not supported"),
        "error must say why the request was refused; got {error:?}"
    );
}

#[tokio::test]
async fn transfer_leadership_without_target_is_not_refused() {
    // `null`, an absent field and an empty body all mean "no target" and must
    // not be refused — they reach the cluster check (503 here: no Raft engine).
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = issue_system_token(&h, "admin@example.com").await;

    for body in [r#"{"target_node_id": null}"#, "{}", ""] {
        let app = build_app(&h).await;
        let (status, resp_body) = post_transfer(app, &token, body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "body {body:?} names no target and must not be refused; got {resp_body}"
        );
    }
}

#[tokio::test]
async fn transfer_leadership_rejects_misspelled_target_with_400() {
    // A target sent under any spelling but `target_node_id` (the camelCase
    // form generated JSON uses, or a guess) must be refused as an unknown
    // field — not dropped, which would step the leader down and answer 200.
    // The check is request parsing, so it fires before the cluster check.
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = issue_system_token(&h, "admin@example.com").await;

    for body in [
        r#"{"targetNodeId": 2}"#,
        r#"{"target": 2}"#,
        r#"{"node_id": 2}"#,
    ] {
        let app = build_app(&h).await;
        let (status, resp_body) = post_transfer(app, &token, body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "body {body:?} names a target under an unknown key and must be refused; \
             got {resp_body}"
        );
        assert!(
            resp_body.contains("unknown field"),
            "body {body:?}: error must name the unknown field; got {resp_body}"
        );
    }
}

// ── /admin/cluster/members (cluster-membership-changes 3.1 to 3.3) ──────────

/// Each `/admin/cluster/members` route, with a body that parses.
const MEMBERS_ROUTES: [(&str, &str, Option<&str>); 5] = [
    ("GET", "/admin/cluster/members", None),
    (
        "POST",
        "/admin/cluster/members",
        Some(r#"{"node_id":4,"address":"127.0.0.1:8421"}"#),
    ),
    ("POST", "/admin/cluster/members/4/promote", None),
    ("DELETE", "/admin/cluster/members/4", None),
    (
        "POST",
        "/admin/cluster/members/3/replace",
        Some(r#"{"new_node_id":4}"#),
    ),
];

/// Sends one request to `app` as the holder of `token` in `realm`, and
/// returns the status and the JSON body (`null` when there is none).
async fn send(
    app: &axum::Router,
    realm: &RealmId,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .header("X-Realm-ID", realm.as_uuid().to_string());
    if body.is_some() {
        req = req.header("content-type", "application/json");
    }
    let req = req
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// 3.1: a tenant-realm admin cannot reach any membership route, cluster or
/// not: the system-realm guard answers first.
#[tokio::test]
async fn members_routes_return_403_for_tenant_realm_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).expect("seed");
    let token = issue_token(&h, &realm, "tenant-admin@example.com", true).await;
    let app = build_app(&h).await;
    for (method, path, body) in MEMBERS_ROUTES {
        let (status, json) = send(&app, &realm, &token, method, path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {json}");
    }
}

/// 3.1: on a single node every membership route answers `503`, also a
/// body that would not parse: the node has no cluster to change.
#[tokio::test]
async fn members_routes_return_503_in_single_node_mode() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system_realm = RealmId::new(Uuid::nil());
    let token = issue_system_token(&h, "admin@example.com").await;
    let app = build_app(&h).await;
    for (method, path, body) in MEMBERS_ROUTES {
        let (status, json) = send(&app, &system_realm, &token, method, path, body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path}: {json}"
        );
    }
    let (status, json) = send(
        &app,
        &system_realm,
        &token,
        "POST",
        "/admin/cluster/members",
        Some("{"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
}

/// How long a cluster test waits for a learner to catch up.
const CATCH_UP: Duration = Duration::from_secs(30);

/// One node's admin API: an application stack of its own (an in-process
/// harness: identity, RBAC and audit engines) on the node's Raft engine, as
/// `hearth serve` builds it, and a system-realm admin to call it as.
struct NodeApi {
    harness: common::TestHarness,
    app: axum::Router,
    token: String,
    /// The admin's user ID: the actor of each audit event its calls write.
    caller: String,
}

impl NodeApi {
    async fn on(cluster: &Arc<ClusterEngine>) -> Self {
        let harness = common::TestHarness::in_process().await.expect("harness");
        let (token, caller) = issue_system_admin(&harness, "operator@example.com").await;
        let state = AppState::new(
            harness.identity_arc(),
            harness.rbac_arc(),
            harness.audit_arc(),
        )
        .with_cluster(Arc::clone(cluster));
        Self {
            harness,
            app: router(Arc::new(state)),
            token,
            caller,
        }
    }

    /// The membership-change events in this node's system-realm audit log,
    /// in log order (oldest first) (3.3).
    fn cluster_events(&self) -> Vec<AuditEvent> {
        self.harness
            .audit_arc()
            .query(&AuditQuery::for_realm(RealmId::new(Uuid::nil())))
            .expect("audit query")
            .into_iter()
            .filter(|e| e.action.as_str().starts_with("cluster_member"))
            .collect()
    }

    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let body = body.map(|b| b.to_string());
        send(
            &self.app,
            &RealmId::new(Uuid::nil()),
            &self.token,
            method,
            path,
            body.as_deref(),
        )
        .await
    }

    /// Calls until the answer is not a refusal of a learner that is not
    /// caught up yet, and returns the first other answer.
    async fn call_past_catch_up(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let deadline = tokio::time::Instant::now() + CATCH_UP;
        loop {
            let (status, json) = self.call(method, path, body.clone()).await;
            let not_caught_up = status == StatusCode::CONFLICT
                && json["error_code"] == "HEARTH_CLUSTER_LEARNER_NOT_READY"
                && json["reason"] == "not_caught_up";
            if !not_caught_up || tokio::time::Instant::now() >= deadline {
                return (status, json);
            }
            // AUDIT: justified-sleep: retry interval while the learner catches up; readiness is read from metrics reports
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

/// `body` without the fields that change from one call to the next: each
/// member's matched index, lag and last contact.
fn stable(body: &Value) -> Value {
    match body {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| !matches!(k.as_str(), "matched_index" | "lag" | "last_contact_ms"))
                .map(|(k, v)| (k.clone(), stable(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(stable).collect()),
        other => other.clone(),
    }
}

/// The node IDs of `members` (a `voters` or `learners` array).
fn ids(members: &Value) -> Vec<u64> {
    members
        .as_array()
        .unwrap_or_else(|| panic!("not an array: {members}"))
        .iter()
        .map(|m| m["node_id"].as_u64().expect("node_id"))
        .collect()
}

/// Asserts `member` is a member record for `node_id` at `address` in `role`.
fn assert_member(member: &Value, node_id: u64, address: &str, role: &str) {
    assert_eq!(member["node_id"], node_id, "{member}");
    assert_eq!(member["address"], address, "{member}");
    assert_eq!(member["role"], role, "{member}");
    for key in ["matched_index", "lag", "last_contact_ms"] {
        let value = member
            .get(key)
            .unwrap_or_else(|| panic!("no {key}: {member}"));
        assert!(
            value.is_null() || value.is_u64(),
            "{key} is neither null nor a number: {member}"
        );
    }
}

/// Asserts `body` is a membership view with `voters`, `learners` and
/// `retired`, uniform (not joint), led by `leader`.
fn assert_members(body: &Value, leader: u64, voters: &[u64], learners: &[u64], retired: &[u64]) {
    assert_eq!(body["leader_id"], leader, "{body}");
    assert_eq!(ids(&body["voters"]), voters, "{body}");
    assert_eq!(ids(&body["learners"]), learners, "{body}");
    assert_eq!(body["joint"], false, "{body}");
    assert_eq!(body["voter_sets"], json!([voters]), "{body}");
    assert_eq!(body["retired"], json!(retired), "{body}");
    // The fixture's nodes start with an empty `cluster.peers` and are
    // initialised explicitly, so each voter reports drift. The value is
    // checked on real processes (`tests/cluster_serve_admin_status.rs`).
    assert!(body["peers_drift"].is_boolean(), "{body}");
    for (role, list) in [("voter", &body["voters"]), ("learner", &body["learners"])] {
        for member in list.as_array().expect("a member array") {
            let address = member["address"].as_str().expect("address").to_string();
            assert_member(
                member,
                member["node_id"].as_u64().expect("a node ID"),
                &address,
                role,
            );
        }
    }
}

/// Asserts `events` are one system-realm audit event per `expected`
/// `(action, node ID)`, in order, each by `actor` and naming the node as its
/// resource and in its metadata (3.3).
fn assert_audited(events: &[AuditEvent], actor: &str, expected: &[(&str, u64)]) {
    let got: Vec<(&str, String)> = events
        .iter()
        .map(|e| (e.action.as_str(), e.resource_id.clone()))
        .collect();
    let want: Vec<(&str, String)> = expected
        .iter()
        .map(|(action, node_id)| (*action, node_id.to_string()))
        .collect();
    assert_eq!(got, want);
    for (event, (_, node_id)) in events.iter().zip(expected) {
        assert_eq!(event.actor, actor, "{event:?}");
        assert_eq!(event.resource_type, "cluster_member", "{event:?}");
        assert_eq!(
            event.metadata.as_ref().expect("metadata")["node_id"],
            *node_id,
            "{event:?}"
        );
    }
}

/// Asserts `node` answers `400` to an add body with a missing, mistyped or
/// unknown field or an address without a port, and to a node ID that is not
/// a number.
async fn assert_bad_input_refused(node: &NodeApi, addr: &str) {
    for bad in [
        json!({"node_id": 4}),
        json!({"node_id": "4", "address": addr}),
        json!({"node_id": 4, "address": addr, "voter": true}),
        json!({"node_id": 4, "address": "no-port"}),
    ] {
        let (status, json) = node
            .call("POST", "/admin/cluster/members", Some(bad.clone()))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {json}");
    }
    let (status, json) = node
        .call("POST", "/admin/cluster/members/four/promote", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
}

/// Asserts `answer` is a `409` refusal with `code`.
fn assert_refused(answer: &(StatusCode, Value), code: &str) {
    assert_eq!(answer.0, StatusCode::CONFLICT, "{}", answer.1);
    assert_eq!(answer.1["error_code"], code, "{}", answer.1);
    assert!(answer.1["error"].is_string(), "{}", answer.1);
}

/// 3.1, on the leader: each route answers its documented body, a repeated
/// call answers the same and changes nothing, and each refusal answers `409`
/// with its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn on_a_cluster_each_members_route_answers_its_documented_body() {
    let mut cluster = ThreeNodes::start().await;
    let leader_id = cluster.leader_id;
    let leader = NodeApi::on(&cluster.leader().cluster).await;
    let follower = cluster.followers()[0].id;
    let leader_addr = cluster.leader().addr.clone();

    let (status, body) = leader.call("GET", "/admin/cluster/members", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_members(&body, leader_id, &[1, 2, 3], &[], &[]);
    for voter in body["voters"].as_array().expect("a voter array") {
        let id = voter["node_id"].as_u64().expect("a node ID");
        assert_member(voter, id, &cluster.node(id).addr, "voter");
        assert!(voter["matched_index"].is_u64(), "{voter}");
    }

    let addr4 = cluster.start_spare(4).await.addr.clone();
    let body4 = json!({"node_id": 4, "address": addr4});
    let (status, added) = leader
        .call("POST", "/admin/cluster/members", Some(body4.clone()))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{added}");
    assert_member(&added, 4, &addr4, "learner");
    let again = leader
        .call("POST", "/admin/cluster/members", Some(body4.clone()))
        .await;
    assert_eq!(again.0, StatusCode::ACCEPTED, "{}", again.1);
    assert_eq!(stable(&again.1), stable(&added));

    assert_bad_input_refused(&leader, &addr4).await;

    let (status, promoted) = leader
        .call_past_catch_up("POST", "/admin/cluster/members/4/promote", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{promoted}");
    assert_members(&promoted, leader_id, &[1, 2, 3, 4], &[], &[]);
    let again = leader
        .call("POST", "/admin/cluster/members/4/promote", None)
        .await;
    assert_eq!(again.0, StatusCode::OK, "{}", again.1);
    assert_eq!(stable(&again.1), stable(&promoted));

    let leader_path = format!("/admin/cluster/members/{leader_id}");
    assert_refused(
        &leader.call("DELETE", &leader_path, None).await,
        "HEARTH_CLUSTER_TARGET_IS_LEADER",
    );
    let replace = format!("/admin/cluster/members/{follower}/replace");
    let wrong = leader
        .call("POST", &replace, Some(json!({"new_node_id": 9})))
        .await;
    assert_refused(&wrong, "HEARTH_CLUSTER_WRONG_ROLE");
    assert_eq!(wrong.1["node_id"], 9, "{}", wrong.1);

    let (status, removed) = leader
        .call("DELETE", "/admin/cluster/members/4", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_members(&removed, leader_id, &[1, 2, 3], &[], &[4]);
    let again = leader
        .call("DELETE", "/admin/cluster/members/4", None)
        .await;
    assert_eq!(again.0, StatusCode::OK, "{}", again.1);
    assert_eq!(stable(&again.1), stable(&removed));

    assert_refused(
        &leader
            .call(
                "DELETE",
                &format!("/admin/cluster/members/{follower}"),
                None,
            )
            .await,
        "HEARTH_CLUSTER_TOO_FEW_VOTERS",
    );
    assert_refused(
        &leader
            .call("POST", "/admin/cluster/members", Some(body4))
            .await,
        "HEARTH_CLUSTER_NODE_ID_USED",
    );
    assert_refused(
        &leader
            .call(
                "POST",
                "/admin/cluster/members",
                Some(json!({"node_id": 6, "address": leader_addr})),
            )
            .await,
        "HEARTH_CLUSTER_ADDRESS_IN_USE",
    );

    // 3.3: the three committed changes, each once, naming node 4 and the
    // caller; the repeated calls and the refusals wrote nothing.
    assert_audited(
        &leader.cluster_events(),
        &leader.caller,
        &[
            ("cluster_member_added", 4),
            ("cluster_member_promoted", 4),
            ("cluster_member_removed", 4),
        ],
    );

    cluster.shutdown();
}

/// 3.2: each route called on a follower gets the leader's answer (the leader
/// answers the same call the same way).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn on_a_cluster_a_follower_forwards_each_members_call_to_the_leader() {
    let mut cluster = ThreeNodes::start().await;
    let leader_id = cluster.leader_id;
    let followers: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();
    let (via, replaced) = (followers[0], followers[1]);
    let leader = NodeApi::on(&cluster.leader().cluster).await;
    let follower = NodeApi::on(&cluster.node(via).cluster).await;
    let addr4 = cluster.start_spare(4).await.addr.clone();
    let addr5 = cluster.start_spare(5).await.addr.clone();

    // Each call on the follower, then the same call on the leader: a
    // repeated call changes nothing, so the leader answers what the follower
    // got from it.
    let calls: Vec<(&str, String, Option<Value>, StatusCode)> = vec![
        (
            "POST",
            "/admin/cluster/members".to_string(),
            Some(json!({"node_id": 4, "address": addr4})),
            StatusCode::ACCEPTED,
        ),
        (
            "POST",
            "/admin/cluster/members/4/promote".to_string(),
            None,
            StatusCode::OK,
        ),
        (
            "POST",
            "/admin/cluster/members".to_string(),
            Some(json!({"node_id": 5, "address": addr5})),
            StatusCode::ACCEPTED,
        ),
        (
            "POST",
            format!("/admin/cluster/members/{replaced}/replace"),
            Some(json!({"new_node_id": 5})),
            StatusCode::OK,
        ),
        (
            "DELETE",
            "/admin/cluster/members/4".to_string(),
            None,
            StatusCode::OK,
        ),
        (
            "GET",
            "/admin/cluster/members".to_string(),
            None,
            StatusCode::OK,
        ),
    ];
    let mut last = Value::Null;
    for (method, path, body, expected) in calls {
        let (status, got) = follower
            .call_past_catch_up(method, &path, body.clone())
            .await;
        assert_eq!(status, expected, "{method} {path} on the follower: {got}");
        let (status, on_leader) = leader.call(method, &path, body).await;
        assert_eq!(
            status, expected,
            "{method} {path} on the leader: {on_leader}"
        );
        assert_eq!(
            stable(&got),
            stable(&on_leader),
            "{method} {path}: the follower's answer is not the leader's"
        );
        last = got;
    }
    let mut voters = vec![leader_id, via, 5];
    voters.sort_unstable();
    let mut retired = vec![replaced, 4];
    retired.sort_unstable();
    assert_members(&last, leader_id, &voters, &[], &retired);
    // Only the leader knows how far each member has matched its log.
    for voter in last["voters"].as_array().expect("a voter array") {
        assert!(voter["matched_index"].is_u64(), "{voter}");
    }

    // 3.3: the leader wrote one event per committed change; the follower
    // that took the calls wrote none.
    let events = leader.cluster_events();
    assert_audited(
        &events,
        &follower.caller,
        &[
            ("cluster_member_added", 4),
            ("cluster_member_promoted", 4),
            ("cluster_member_added", 5),
            ("cluster_member_replaced", replaced),
            ("cluster_member_removed", 4),
        ],
    );
    let replace_event = &events[3];
    assert_eq!(
        replace_event.metadata.as_ref().expect("metadata")["new_node_id"],
        5,
        "{replace_event:?}"
    );
    assert_eq!(follower.cluster_events(), Vec::<AuditEvent>::new());

    cluster.shutdown();
}

/// The voter sets of `engine`'s newest membership: one, or two while it is
/// joint.
fn voter_sets(engine: &ClusterEngine) -> Vec<BTreeSet<u64>> {
    engine
        .raft_metrics()
        .expect("cluster metrics")
        .membership_config
        .membership()
        .get_joint_config()
        .clone()
}

/// Whether `engine` has applied the uniform configuration with `voters`:
/// only a committed entry is applied.
fn has_applied_uniform(engine: &ClusterEngine, voters: &BTreeSet<u64>) -> bool {
    let m = engine.raft_metrics().expect("cluster metrics");
    let at = m.membership_config.log_id().map_or(0, |l| l.index);
    voter_sets(engine) == [voters.clone()] && cluster_fixture::applied(engine) >= at
}

/// Waits until the leader `engine` has appended the uniform configuration
/// with `voters`: openraft proposes it once the joint entry has committed,
/// so the change is then between its two entries.
async fn wait_uniform_appended(engine: &ClusterEngine, voters: &BTreeSet<u64>) {
    let deadline = tokio::time::Instant::now() + CATCH_UP;
    while voter_sets(engine) != [voters.clone()] {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the leader did not append the uniform configuration {voters:?} within {CATCH_UP:?}"
        );
        // AUDIT: justified-sleep: poll interval for the leader's membership; openraft has no append notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until every node of `nodes` holds a joint configuration.
async fn wait_joint(cluster: &ThreeNodes, nodes: &[u64]) {
    let deadline = tokio::time::Instant::now() + CATCH_UP;
    while !nodes
        .iter()
        .all(|id| voter_sets(&cluster.node(*id).cluster).len() == 2)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "nodes {nodes:?} did not all hold the joint entry within {CATCH_UP:?}"
        );
        // AUDIT: justified-sleep: poll interval for the nodes' membership; openraft has no append notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Owner decision 2026-11-30 (design decision 8): the leader is cut off once
/// the joint entry of a replace has committed and before its uniform entry
/// leaves it, so the operator's call answers outcome unknown and writes no
/// event. The next leader's finisher commits the replace's voter set and
/// writes the change's one audit event: `cluster_member_replaced`, with the
/// system as the actor (no operator called that leader) and the voter set
/// it committed. The leader withholds the uniform entry from every follower
/// (`PeerFaults`), so the change stops between its two entries however slow
/// the host is (#1001).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn on_a_cluster_the_next_leader_audits_the_joint_change_it_finishes() {
    let mut cluster = ThreeNodes::start().await;
    let old = cluster.leader_id;
    let addr4 = cluster.start_spare(4).await.addr.clone();
    let mut apis = BTreeMap::new();
    for id in 1..=4 {
        apis.insert(id, Arc::new(NodeApi::on(&cluster.node(id).cluster).await));
    }
    let leader = Arc::clone(&apis[&old]);
    let (status, added) = leader
        .call(
            "POST",
            "/admin/cluster/members",
            Some(json!({"node_id": 4, "address": addr4})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{added}");
    // A live follower is replaced, so the others keep a majority of both
    // voter sets once the leader is cut off.
    let replaced = cluster.followers()[0].id;
    let kept = cluster.followers()[1].id;
    let voters = BTreeSet::from([old, kept, 4]);
    let followers = [replaced, kept, 4];

    // Every follower first holds the leader's whole log, so the next
    // membership entry it is sent is the joint entry of the replace.
    let engines: Vec<_> = [old, replaced, kept, 4]
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    cluster_fixture::wait_converged(&engines, CATCH_UP).await;
    for peer in followers {
        cluster.leader().faults.withhold_after_next_membership(peer);
    }
    let replace = format!("/admin/cluster/members/{replaced}/replace");
    let caller = Arc::clone(&leader);
    let call = tokio::spawn(async move {
        caller
            .call_past_catch_up("POST", &replace, Some(json!({"new_node_id": 4})))
            .await
    });
    wait_uniform_appended(&cluster.leader().cluster, &voters).await;
    // The joint entry has committed. The followers get it and nothing
    // after it, and the leader's heartbeats keep them from an election, so
    // they hold only the joint entry when the leader is cut off.
    wait_joint(&cluster, &followers).await;
    cluster.partition(&[old], &followers);

    // The next leader finishes the change.
    let deadline = tokio::time::Instant::now() + CATCH_UP;
    while ![kept, 4]
        .iter()
        .all(|id| has_applied_uniform(&cluster.node(*id).cluster, &voters))
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "nodes {kept} and 4 did not commit the voter set {voters:?} within {CATCH_UP:?}"
        );
        // AUDIT: justified-sleep: poll interval for the nodes' applied membership; openraft has no apply notification for a test
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cluster.heal();
    let (status, answer) = call.await.expect("the replace call");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    assert_eq!(
        answer["error_code"], "HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN",
        "the cut-off leader cannot know the outcome: {answer}"
    );

    // One event for the add (the operator's call) and one for the replace
    // (the finisher's), each once. The finisher's audit write follows its
    // commit, so wait for it.
    let events = || -> Vec<(u64, AuditEvent)> {
        apis.iter()
            .flat_map(|(id, api)| api.cluster_events().into_iter().map(|e| (*id, e)))
            .collect()
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while events().len() < 2 && tokio::time::Instant::now() < deadline {
        // AUDIT: justified-sleep: poll interval for the finisher's audit write on the blocking pool
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let events = events();
    let summary: Vec<(u64, &str, &str)> = events
        .iter()
        .map(|(id, e)| (*id, e.action.as_str(), e.actor.as_str()))
        .collect();
    assert_eq!(events.len(), 2, "one event per change: {summary:?}");
    let (on, add) = &events[0];
    assert_eq!(
        (*on, add.action.as_str(), add.actor.as_str()),
        (old, "cluster_member_added", leader.caller.as_str()),
        "{summary:?}"
    );
    let (on, finished) = events
        .iter()
        .find(|(_, e)| e.action.as_str() == "cluster_member_replaced")
        .unwrap_or_else(|| panic!("no replace event: {summary:?}"));
    assert!(
        [replaced, kept, 4].contains(on),
        "the next leader wrote it, not the cut-off one: {summary:?}"
    );
    assert_eq!(finished.actor, "system", "{finished:?}");
    assert_eq!(finished.realm_id, RealmId::new(Uuid::nil()), "{finished:?}");
    assert_eq!(finished.resource_type, "cluster_member", "{finished:?}");
    assert_eq!(finished.resource_id, replaced.to_string(), "{finished:?}");
    let metadata = finished.metadata.as_ref().expect("metadata");
    assert_eq!(metadata["node_id"], replaced, "{finished:?}");
    assert_eq!(metadata["new_node_id"], 4, "{finished:?}");
    assert_eq!(metadata["voters"], json!(voters), "{finished:?}");
    assert!(metadata["log_index"].is_u64(), "{finished:?}");

    cluster.shutdown();
}
