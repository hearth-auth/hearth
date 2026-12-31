use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditMetadata, CreateAuditEvent};
use hearth::core::RealmId;
use hearth::identity::{CreateUserRequest, SessionContext};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope as RbacScope, Subject};
use serde_json::Value;
use tower::ServiceExt as _;

struct Ctx {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
}

impl Ctx {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h.create_realm();
        h.rbac().seed_realm(&realm).expect("seed");
        let app = router(Arc::new(AppState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            h.clock_arc(),
        )));
        Self { h, realm, app }
    }

    fn token(&self, role: Option<&str>) -> String {
        let user = self
            .h
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: format!("auditor-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "Auditor".into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("user");
        if let Some(role) = role {
            let role = self
                .h
                .rbac()
                .get_role_by_name(&self.realm, role)
                .expect("lookup")
                .expect("seeded role");
            self.h
                .rbac()
                .assign_role(
                    &self.realm,
                    &AssignRoleRequest {
                        subject: Subject::User(user.id().clone()),
                        role_id: role.id,
                        scope: RbacScope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("assign");
        }
        let session = self
            .h
            .identity()
            .create_session(&self.realm, user.id(), &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens(&self.realm, user.id(), session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }

    fn seed_events(&self, actions: &[AuditAction]) {
        for (i, action) in actions.iter().enumerate() {
            self.h
                .audit()
                .append(&CreateAuditEvent {
                    realm_id: self.realm.clone(),
                    actor: format!("actor-{i}"),
                    action: action.clone(),
                    resource_type: "test".into(),
                    resource_id: format!("res-{i}"),
                    metadata: None,
                })
                .expect("append audit event");
        }
    }

    async fn list(&self, uri: &str, bearer: Option<&str>) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method("GET")
            .uri(uri)
            .header("x-realm-id", self.realm.as_uuid().to_string());
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(Body::empty()).expect("request"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

fn actors(body: &Value) -> Vec<String> {
    body["events"]
        .as_array()
        .unwrap_or_else(|| panic!("no events array: {body}"))
        .iter()
        .filter_map(|e| e["actor"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn list_events_returns_realm_events() {
    let ctx = Ctx::new().await;
    ctx.seed_events(&[AuditAction::UserCreated, AuditAction::SessionCreated]);
    let admin = ctx.token(Some("realm.admin"));

    let (status, body) = ctx.list("/admin/audit", Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let actors = actors(&body);
    assert!(
        actors.iter().any(|a| a == "actor-0") && actors.iter().any(|a| a == "actor-1"),
        "the log must contain both seeded events, got {actors:?}"
    );
}

#[tokio::test]
async fn list_events_without_token_unauthenticated() {
    let ctx = Ctx::new().await;
    ctx.seed_events(&[AuditAction::UserCreated]);
    let admin = ctx.token(Some("realm.admin"));
    let (ok, _) = ctx.list("/admin/audit", Some(&admin)).await;
    assert_eq!(ok, StatusCode::OK);

    let (status, body) = ctx.list("/admin/audit", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.get("events").is_none(), "no events leak: {body}");
}

#[tokio::test]
async fn list_events_without_admin_permission_denied() {
    let ctx = Ctx::new().await;
    ctx.seed_events(&[AuditAction::UserCreated]);
    let admin = ctx.token(Some("hearth.realm.admin"));
    let (ok, body) = ctx.list("/admin/audit", Some(&admin)).await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "control: hearth.realm.admin reads the log"
    );
    assert!(actors(&body).iter().any(|a| a == "actor-0"), "{body}");

    let nobody = ctx.token(None);
    let (status, body) = ctx.list("/admin/audit", Some(&nobody)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.get("events").is_none(), "no events leak: {body}");
}

#[tokio::test]
async fn list_events_granular_admin_without_realm_admin_denied() {
    let ctx = Ctx::new().await;
    ctx.seed_events(&[AuditAction::UserCreated]);
    let admin = ctx.token(Some("hearth.realm.admin"));
    let (ok, _) = ctx.list("/admin/audit", Some(&admin)).await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "control: hearth.realm.admin reads the log"
    );

    let users_admin = ctx.token(Some("hearth.users.admin"));
    let (status, body) = ctx.list("/admin/audit", Some(&users_admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.get("events").is_none(), "no events leak: {body}");
}

#[tokio::test]
async fn list_events_refuses_a_parameter_that_it_does_not_know() {
    let ctx = Ctx::new().await;
    ctx.seed_events(&[AuditAction::UserCreated, AuditAction::SessionCreated]);
    let admin = ctx.token(Some("realm.admin"));
    let foreign = format!("realm_id={}", uuid::Uuid::new_v4());
    for unknown in [&foreign, "Action=UserCreated", "resource_type=user"] {
        let (status, body) = ctx
            .list(&format!("/admin/audit?{unknown}"), Some(&admin))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{unknown}: {body}");
        assert!(body.get("events").is_none(), "{unknown}: {body}");
        let name = unknown.split('=').next().expect("a name");
        let says = body["error_description"].as_str().unwrap_or_default();
        assert!(says.contains(name), "{unknown}: {body}");
    }
}

#[tokio::test]
async fn list_events_without_a_start_time_returns_the_newest_first() {
    let ctx = Ctx::new().await;
    let admin = ctx.token(Some("realm.admin"));
    ctx.seed_events(&[
        AuditAction::UserCreated,
        AuditAction::UserUpdated,
        AuditAction::SessionCreated,
        AuditAction::UserDeleted,
    ]);

    let (status, body) = ctx.list("/admin/audit?limit=3", Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(actors(&body), ["actor-3", "actor-2", "actor-1"], "{body}");
}

#[tokio::test]
async fn list_events_from_a_start_time_returns_the_oldest_first() {
    let ctx = Ctx::new().await;
    let admin = ctx.token(Some("realm.admin"));
    ctx.seed_events(&[
        AuditAction::UserCreated,
        AuditAction::UserUpdated,
        AuditAction::SessionCreated,
    ]);
    let (_, all) = ctx.list("/admin/audit?limit=200", Some(&admin)).await;
    let first_seeded = all["events"]
        .as_array()
        .expect("events")
        .iter()
        .find(|e| e["actor"] == "actor-0")
        .expect("seeded event")["timestamp"]
        .as_i64()
        .expect("timestamp");

    let (status, body) = ctx
        .list(
            &format!("/admin/audit?start_time={first_seeded}&limit=2"),
            Some(&admin),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(actors(&body), ["actor-0", "actor-1"], "{body}");
}

#[tokio::test]
async fn an_action_filter_takes_both_spellings_and_refuses_an_unknown_name() {
    let ctx = Ctx::new().await;
    ctx.seed_events(&[AuditAction::UserDeleted, AuditAction::RealmCreated]);
    let token = ctx.token(Some("realm.admin"));

    for name in ["user_deleted", "UserDeleted"] {
        let (status, body) = ctx
            .list(&format!("/admin/audit?action={name}"), Some(&token))
            .await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert_eq!(actors(&body), ["actor-0"], "{name}");
    }
    for filter in [
        "action=user_deletd",
        "start_date=2026-05-01",
        "end_date=yesterday",
    ] {
        let (status, body) = ctx
            .list(&format!("/admin/audit?{filter}"), Some(&token))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filter}: {body}");
        assert_eq!(body["error"], "invalid_request", "{filter}");
    }
}

#[tokio::test]
async fn an_agent_and_a_tool_are_found_wherever_an_event_names_them() {
    let ctx = Ctx::new().await;
    let token = ctx.token(Some("realm.admin"));
    let (agent, other) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let chain = |second: uuid::Uuid| {
        serde_json::json!([
            format!("user_{}", uuid::Uuid::new_v4()),
            format!("client_{other}"),
            format!("client_{second}"),
        ])
    };
    let event = |name: &str, resource: &str, metadata: Option<Value>| CreateAuditEvent {
        realm_id: ctx.realm.clone(),
        actor: name.to_owned(),
        action: AuditAction::AgentDelegation,
        resource_type: "test".to_owned(),
        resource_id: resource.to_owned(),
        metadata: metadata.map(|m| AuditMetadata::of(&m)),
    };
    let created = agent.to_string();
    for event in [
        event("lifecycle", &created, None),
        event(&created, "own action", None),
        event(
            "approval",
            "request",
            Some(serde_json::json!({ "agent_id": created, "tool": "mail" })),
        ),
        event(
            "exchange",
            "token",
            Some(serde_json::json!({ "actor": format!("client_{agent}"), "delegation_chain": [] })),
        ),
        event(
            "chain",
            "token",
            Some(
                serde_json::json!({ "actor": format!("client_{other}"), "tool": "mail",
                "delegation_chain": chain(agent) }),
            ),
        ),
        event(
            "revoked",
            "delegation",
            Some(serde_json::json!({ "actor_sub": format!("client_{agent}") })),
        ),
        event(
            "a user",
            "x",
            Some(serde_json::json!({ "actor": format!("user_{agent}") })),
        ),
        event(
            "somebody else",
            "token",
            Some(serde_json::json!({ "tool": "mailbox", "delegation_chain": chain(other) })),
        ),
    ] {
        ctx.h.audit().append(&event).expect("event");
    }

    let whole = [
        "revoked",
        "chain",
        "exchange",
        "approval",
        &created,
        "lifecycle",
    ];
    for (filter, expected) in [
        (format!("agent_id={agent}"), &whole[..]),
        (format!("agent_id=agt_{agent}"), &whole[..]),
        (format!("agent_id=client_{agent}&limit=2"), &whole[..2]),
        (
            format!("agent_id={agent}&tool=mail"),
            &["chain", "approval"],
        ),
        ("tool=mail".to_owned(), &["chain", "approval"]),
        ("tool=calendar".to_owned(), &[]),
    ] {
        let uri = format!("/admin/audit?{filter}");
        let (status, body) = ctx.list(&uri, Some(&token)).await;
        assert_eq!(status, StatusCode::OK, "{filter}: {body}");
        assert_eq!(actors(&body), expected, "{filter}");
    }
    let uri = "/admin/audit?agent_id=mail-bot";
    let (status, body) = ctx.list(uri, Some(&token)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
}
