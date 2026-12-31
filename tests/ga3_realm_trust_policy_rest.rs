use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::core::RealmId;
use hearth::identity::{
    CreateCrossRealmPolicyRequest, CreateRealmRequest, CreateUserRequest, RealmStatus,
    SessionContext, UpdateRealmRequest,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use serde_json::Value;
use tower::ServiceExt as _;

fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn system_admin_token(h: &common::TestHarness) -> String {
    system_admin(h).1
}

fn system_admin(h: &common::TestHarness) -> (hearth::core::UserId, String) {
    let sys = system_realm();
    h.rbac().seed_realm(&sys).expect("seed system rbac");
    let user = h
        .identity()
        .create_admin_user(&CreateUserRequest {
            email: format!("sysadmin-{}@ga3.test", uuid::Uuid::new_v4()),
            display_name: "Sys".into(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create system admin");
    let role = h
        .rbac()
        .get_role_by_name(&sys, "realm.admin")
        .expect("role lookup")
        .expect("realm.admin seeded");
    h.rbac()
        .assign_role(
            &sys,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let session = h
        .identity()
        .create_session(&sys, user.id(), &SessionContext::default())
        .expect("session");
    let token = h
        .identity()
        .issue_tokens(&sys, user.id(), session.id())
        .expect("issue tokens")
        .access_token()
        .to_string();
    (user.id().clone(), token)
}

fn tenant_realm(h: &common::TestHarness) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("ga3-trust-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn archive(h: &common::TestHarness, realm: &RealmId) {
    h.identity()
        .update_realm(
            realm,
            &UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("archive realm");
}

fn store_policy(h: &common::TestHarness, target: &RealmId, capability: &str) {
    store_policy_for(h, target, capability, None);
}

fn store_policy_for(
    h: &common::TestHarness,
    target: &RealmId,
    capability: &str,
    expires_in_secs: Option<i64>,
) {
    h.identity()
        .create_cross_realm_policy(
            target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: system_realm(),
                allowed_capabilities: vec![capability.to_string()],
                expires_in_secs,
            },
        )
        .expect("store policy");
}

fn deny_system_crossings(h: &common::TestHarness, target: &RealmId) {
    store_policy(h, target, "search:read");
}

async fn rest_realm(
    h: &common::TestHarness,
    method: &str,
    token: &str,
    target: &RealmId,
) -> (StatusCode, Value) {
    let path = format!("/admin/realms/{}", target.as_uuid());
    rest(h, method, token, &path, None).await
}

async fn rest(
    h: &common::TestHarness,
    method: &str,
    token: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc());
    let app = router(Arc::new(state.with_agent_advanced(true)));
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("x-realm-id", system_realm().as_uuid().to_string())
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn get_realm_refused_when_target_policy_denies_system_realm() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h);
    let control = tenant_realm(&h);
    let target = tenant_realm(&h);
    deny_system_crossings(&h, &target);

    let (ok, _) = rest_realm(&h, "GET", &token, &control).await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "control: an ungoverned realm is readable"
    );

    let (refused, body) = rest_realm(&h, "GET", &token, &target).await;
    assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.get("id").is_none(),
        "a refused read must not leak the realm: {body}"
    );
}

#[tokio::test]
async fn delete_realm_refused_when_target_policy_denies_system_realm() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h);
    let control = tenant_realm(&h);
    let target = tenant_realm(&h);
    deny_system_crossings(&h, &target);
    archive(&h, &target);
    archive(&h, &control);

    let (refused, body) = rest_realm(&h, "DELETE", &token, &target).await;
    assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
    assert!(
        h.identity().get_realm(&target).expect("lookup").is_some(),
        "the realm must not be deleted"
    );

    let (deleted, body) = rest_realm(&h, "DELETE", &token, &control).await;
    assert_eq!(deleted, StatusCode::NO_CONTENT, "control: {body}");
    assert!(
        h.identity().get_realm(&control).expect("lookup").is_none(),
        "control: the ungoverned archived realm is purged"
    );
}

#[tokio::test]
async fn get_realm_permitted_when_ungoverned_or_granted() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h);
    let ungoverned = tenant_realm(&h);
    let granted = tenant_realm(&h);
    store_policy(&h, &granted, "hearth.admin");

    for target in [&ungoverned, &granted] {
        let (status, body) = rest_realm(&h, "GET", &token, target).await;
        assert_eq!(status, StatusCode::OK, "crossing must be permitted: {body}");
        assert_eq!(body["id"], target.as_uuid().to_string(), "{body}");
    }
}

#[tokio::test]
async fn an_expired_grant_ends_access() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let token = system_admin_token(&h);
    let target = tenant_realm(&h);
    store_policy_for(&h, &target, "hearth.admin", Some(0));

    let (status, body) = rest_realm(&h, "GET", &token, &target).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn delete_realm_is_audited_in_the_system_realm() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let (operator_id, token) = system_admin(&h);
    let target = tenant_realm(&h);
    archive(&h, &target);

    let (status, body) = rest_realm(&h, "DELETE", &token, &target).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let events = h
        .audit()
        .query(&hearth::audit::AuditQuery {
            realm_id: system_realm(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(hearth::audit::AuditAction::RealmDeleted),
            limit: None,
            agent_id: None,
            tool: None,
        })
        .expect("audit query");
    let deleted: Vec<_> = events
        .iter()
        .filter(|e| e.action == hearth::audit::AuditAction::RealmDeleted)
        .collect();
    assert_eq!(deleted.len(), 1, "one realm_deleted event: {events:?}");
    assert_eq!(deleted[0].actor, operator_id.as_uuid().to_string());
    assert_eq!(deleted[0].resource_id, target.as_uuid().to_string());
    assert_eq!(deleted[0].resource_type, "realm");
}

#[tokio::test]
async fn a_cross_realm_policy_is_audited_by_the_admin_who_changes_it() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let (operator_id, token) = system_admin(&h);
    let made_on_the_server = h
        .identity()
        .issue_operator_token(
            &operator_id,
            std::time::Duration::from_secs(300),
            &hearth::identity::OperatorTokenIssuer::HostCli,
        )
        .expect("operator token")
        .access_token()
        .to_string();
    let target = tenant_realm(&h);
    let of_target = format!("/admin/realms/{}/cross-realm-policies", target.as_uuid());

    for (policies, target) in [
        (of_target.as_str(), target),
        ("/v1/cross-realm-policies", system_realm()),
    ] {
        let policy = serde_json::json!({
            "source_realm_id": system_realm(),
            "allowed_capabilities": ["hearth.admin"],
        });
        let (status, body) = rest(&h, "POST", &token, policies, Some(policy)).await;
        assert_eq!(status, StatusCode::CREATED, "{policies}: {body}");
        let id = body["policy_id"].as_str().expect("policy id");
        let (status, body) = rest(
            &h,
            "DELETE",
            &made_on_the_server,
            &format!("{policies}/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{policies}: {body}");

        let events = h
            .audit()
            .query(&hearth::audit::AuditQuery::for_realm(target))
            .expect("query audit");
        for action in [
            hearth::audit::AuditAction::CrossRealmTrustCreated,
            hearth::audit::AuditAction::CrossRealmTrustRevoked,
        ] {
            let actors: Vec<_> = events
                .iter()
                .filter(|e| e.action == action)
                .map(|e| e.actor.clone())
                .collect();
            let admin = operator_id.as_uuid().to_string();
            assert_eq!(actors, [admin], "{policies}: {action:?}");
        }
    }
}

#[tokio::test]
async fn a_bulk_disable_of_server_administrators_is_one_event_by_the_admin() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let (operator_id, token) = system_admin(&h);
    let (victim, _) = system_admin(&h);
    for id in [uuid::Uuid::new_v4(), *victim.as_uuid()] {
        let body = serde_json::json!({ "operation": "disable", "user_ids": [id] });
        let (status, body) = rest(&h, "POST", &token, "/admin/users/bulk", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let events = h
        .audit()
        .query(&hearth::audit::AuditQuery {
            action: Some(hearth::audit::AuditAction::BulkUsersDisabled),
            ..hearth::audit::AuditQuery::for_realm(system_realm())
        })
        .expect("query audit");
    let written: Vec<_> = events
        .iter()
        .map(|e| (e.actor.clone(), e.resource_id.as_str()))
        .collect();
    assert_eq!(written, [(operator_id.as_uuid().to_string(), "1")]);
}
