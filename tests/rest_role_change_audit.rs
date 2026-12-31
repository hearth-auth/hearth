use hearth_test_support::common;
use std::collections::{BTreeMap, HashSet};

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditEvent, AuditQuery};
use hearth::core::{OrganizationId, RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailError, EmailMessage, EmailSender, EmailService};
use hearth::identity::{
    AgentOwner, CreateAgentRequest, CreateOrganizationRequest, CreateRealmRequest,
    CreateUserRequest, OrganizationRole, SessionContext,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, RoleId, Scope, Subject,
};
use hearth::webhook::EmbeddedWebhookEngine;
use serde_json::json;
use tower::ServiceExt as _;

const ROLE: &str = "hearth.users.admin";
const ORG_ROLE: &str = "billing";

struct NoMail;

impl EmailSender for NoMail {
    fn send(&self, _: &EmailMessage) -> Result<(), EmailError> {
        Ok(())
    }
}

fn no_mail() -> EmailService {
    let brand = EmailBranding::default();
    EmailService::new(
        Arc::new(NoMail),
        "Hearth".into(),
        None,
        brand,
        String::new(),
        None,
    )
    .expect("email service")
}

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    app: axum::Router,
    admin: UserId,
    token: String,
}

impl Fixture {
    async fn new() -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: format!("role-audit-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        h.rbac().seed_realm(&realm).expect("seed realm");
        let webhooks = EmbeddedWebhookEngine::new(h.storage_arc(), h.clock_arc());
        let app = router(Arc::new(
            AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
                .with_agent_advanced(true)
                .with_webhook(Arc::new(webhooks))
                .with_email(Some(Arc::new(no_mail()))),
        ));
        let mut f = Self {
            h,
            realm,
            app,
            admin: UserId::generate(),
            token: String::new(),
        };
        f.admin = f.user("admin");
        f.assign(&f.admin, &f.role_id("realm.admin"));
        let session =
            f.h.identity()
                .create_session(&f.realm, &f.admin, &SessionContext::default())
                .expect("session");
        f.token =
            f.h.identity()
                .issue_tokens(&f.realm, &f.admin, session.id())
                .expect("tokens")
                .access_token()
                .to_string();
        f
    }

    fn user(&self, label: &str) -> UserId {
        self.h
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: format!("{label}-{}@role-audit.test", uuid::Uuid::new_v4()),
                    display_name: label.into(),
                    ..Default::default()
                },
            )
            .expect("create user")
            .id()
            .clone()
    }

    fn role_id(&self, name: &str) -> RoleId {
        self.h
            .rbac()
            .get_role_by_name(&self.realm, name)
            .expect("lookup")
            .unwrap_or_else(|| panic!("role '{name}' missing"))
            .id
    }

    fn assign(&self, user: &UserId, role: &RoleId) -> String {
        self.h
            .rbac()
            .assign_role(
                &self.realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.clone(),
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role")
            .id
            .as_uuid()
            .to_string()
    }

    fn org_with_member(&self, member: &UserId) -> OrganizationId {
        let org = self
            .h
            .identity()
            .create_organization(
                &self.realm,
                &CreateOrganizationRequest {
                    name: "Audited".into(),
                    slug: format!("audited-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                    config: None,
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create org")
            .id()
            .clone();
        self.h
            .identity()
            .add_member(&self.realm, &org, member, OrganizationRole::Member)
            .expect("add member");
        org
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        body: Option<&serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-realm-id", self.realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {}", self.token))
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    fn events(&self, action: AuditAction) -> Vec<AuditEvent> {
        let admin = self.admin.as_uuid().to_string();
        self.h
            .audit()
            .query(&AuditQuery {
                action: Some(action),
                ..AuditQuery::for_realm(self.realm.clone())
            })
            .expect("audit query")
            .into_iter()
            .filter(|e| e.actor == admin)
            .collect()
    }
}

fn only_event(f: &Fixture, action: &AuditAction, kind: &str, target: &str) -> AuditEvent {
    let events = f.events(action.clone());
    assert_eq!(
        events.len(),
        1,
        "exactly one {action:?} event by the admin, got {events:?}"
    );
    let event = events.into_iter().next().expect("one event");
    assert_eq!(event.resource_type, kind);
    assert_eq!(event.resource_id, target);
    event
}

fn meta<'a>(event: &'a AuditEvent, key: &str) -> Option<&'a str> {
    event.metadata.as_ref()?.get(key)?.as_str()
}

#[tokio::test]
async fn assigning_a_role_to_a_user_writes_role_assigned() {
    let f = Fixture::new().await;
    let user = f.user("target");
    let role = f.role_id(ROLE);

    let (status, _) = f
        .call(
            "POST",
            &format!("/admin/users/{}/roles", user.as_uuid()),
            Some(&json!({ "role_id": role.as_uuid().to_string() })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let event = only_event(
        &f,
        &AuditAction::RoleAssigned,
        "user",
        &user.as_uuid().to_string(),
    );
    assert_eq!(meta(&event, "role"), Some(ROLE));
    assert_eq!(meta(&event, "via"), Some("admin_api"));
}

#[tokio::test]
async fn removing_a_role_assignment_writes_role_revoked() {
    let f = Fixture::new().await;
    let user = f.user("target");
    let assignment = f.assign(&user, &f.role_id(ROLE));

    let (status, _) = f
        .call("DELETE", &format!("/admin/assignments/{assignment}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let event = only_event(
        &f,
        &AuditAction::RoleRevoked,
        "user",
        &user.as_uuid().to_string(),
    );
    assert_eq!(meta(&event, "role"), Some(ROLE));
    assert_eq!(meta(&event, "via"), Some("admin_api"));
}

#[tokio::test]
async fn assigning_a_role_to_a_group_writes_role_assigned() {
    let f = Fixture::new().await;
    let group =
        f.h.rbac()
            .create_group(
                &f.realm,
                &CreateGroupRequest {
                    name: "Audited group".into(),
                    slug: format!("audited-{}", uuid::Uuid::new_v4().simple()),
                    description: None,
                },
            )
            .expect("create group");
    let role = f.role_id(ROLE);

    let (status, _) = f
        .call(
            "POST",
            &format!("/admin/groups/{}/roles", group.id.as_uuid()),
            Some(&json!({ "role_id": role.as_uuid().to_string() })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let event = only_event(
        &f,
        &AuditAction::RoleAssigned,
        "group",
        &group.id.as_uuid().to_string(),
    );
    assert_eq!(meta(&event, "role"), Some(ROLE));
    assert_eq!(meta(&event, "via"), Some("admin_api"));
}

#[tokio::test]
async fn adding_and_removing_an_extra_org_role_write_audit_events() {
    let f = Fixture::new().await;
    let user = f.user("member");
    let org = f.org_with_member(&user);
    f.h.rbac()
        .create_role(
            &f.realm,
            &CreateRoleRequest {
                name: ORG_ROLE.into(),
                scope_kind: hearth::rbac::RoleScopeKind::Any,
                ..CreateRoleRequest::default()
            },
        )
        .expect("create role");
    let uri = format!(
        "/admin/organizations/{}/members/{}/roles",
        org.as_uuid(),
        user.as_uuid()
    );

    let (status, _) = f
        .call("POST", &uri, Some(&json!({ "role_name": ORG_ROLE })))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = f.call("DELETE", &format!("{uri}/{ORG_ROLE}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let org_id = org.as_uuid().to_string();
    for action in [AuditAction::RoleAssigned, AuditAction::RoleRevoked] {
        let event = only_event(&f, &action.clone(), "user", &user.as_uuid().to_string());
        assert_eq!(meta(&event, "role"), Some(ORG_ROLE), "{action:?}");
        assert_eq!(meta(&event, "org_id"), Some(org_id.as_str()), "{action:?}");
        assert_eq!(meta(&event, "via"), Some("admin_api"), "{action:?}");
    }
}

type Change = (
    &'static str,
    &'static str,
    Option<serde_json::Value>,
    AuditAction,
    &'static str,
);

fn changes(user: &str) -> Vec<Change> {
    let member = json!({ "type": "user", "id": user });
    let webhook = json!({
        "url": "https://1.1.1.1/hook",
        "secret": "a-secret-of-enough-length",
        "enabled": false,
    });
    let named = json!({ "name": "Audited", "slug": "audited" });
    let role = json!({ "name": "audited", "permissions": ["reports.read"] });
    let renamed = json!({ "name": "Renamed" });
    let role_change = json!({ "permissions": ["reports.write"] });
    let enabled = json!({ "enabled": true });
    vec![
        (
            "POST",
            "/groups",
            Some(named),
            AuditAction::GroupCreated,
            "group",
        ),
        (
            "PATCH",
            "/groups/{id}",
            Some(renamed),
            AuditAction::GroupUpdated,
            "group",
        ),
        (
            "POST",
            "/groups/{id}/members",
            Some(member),
            AuditAction::GroupMemberAdded,
            "group",
        ),
        (
            "DELETE",
            "/groups/{id}/members/{user}",
            None,
            AuditAction::GroupMemberRemoved,
            "group",
        ),
        (
            "DELETE",
            "/groups/{id}",
            None,
            AuditAction::GroupDeleted,
            "group",
        ),
        (
            "POST",
            "/roles",
            Some(role),
            AuditAction::RoleCreated,
            "role",
        ),
        (
            "PATCH",
            "/roles/{id}",
            Some(role_change),
            AuditAction::RoleUpdated,
            "role",
        ),
        (
            "DELETE",
            "/roles/{id}",
            None,
            AuditAction::RoleDeleted,
            "role",
        ),
        (
            "POST",
            "/webhooks",
            Some(webhook),
            AuditAction::WebhookCreated,
            "webhook",
        ),
        (
            "PUT",
            "/webhooks/{id}",
            Some(enabled),
            AuditAction::WebhookUpdated,
            "webhook",
        ),
        (
            "DELETE",
            "/webhooks/{id}",
            None,
            AuditAction::WebhookDeleted,
            "webhook",
        ),
        (
            "POST",
            "/users/{user}/password-email",
            None,
            AuditAction::PasswordEmailRequested,
            "user",
        ),
    ]
}

#[tokio::test]
async fn every_change_of_a_group_role_webhook_or_password_mail_names_the_admin() {
    let f = Fixture::new().await;
    let user = f.user("target").as_uuid().to_string();
    let mut id = String::new();
    let mut missing = Vec::new();
    for (method, path, body, action, kind) in changes(&user) {
        let uri = format!("/admin{path}")
            .replace("{id}", &id)
            .replace("{user}", &user);
        let (status, answer) = f.call(method, &uri, body.as_ref()).await;
        assert!(status.is_success(), "{method} {uri}: {status} {answer}");
        if method == "POST" && path.matches('/').count() == 1 {
            let created = answer["id"].as_str().expect("id");
            id = created.rsplit('_').next().expect("id").to_string();
        }
        let target = if kind == "user" { &user } else { &id };
        let events = f.events(action.clone());
        let recorded = matches!(events.as_slice(), [event]
            if event.resource_type == kind
                && event.resource_id == *target
                && meta(event, "via") == Some("admin_api"));
        if !recorded {
            missing.push((action, events));
        }
    }
    assert!(missing.is_empty(), "wrong or missing events: {missing:#?}");
}

#[tokio::test]
async fn an_import_names_the_admin_and_says_that_a_password_came_with_the_user() {
    let f = Fixture::new().await;
    let phc = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$\
               RdescudvJCsgt3ub+b7dWRWJTmaaJObGRdescudvJCs";
    let users = serde_json::json!({ "users": [
        { "email": "with@example.com", "display_name": "With", "password_hash": phc },
        { "email": "without@example.com", "display_name": "Without" },
    ]});
    let (status, answer) = f.call("POST", "/admin/users/import", Some(&users)).await;
    assert!(status.is_success(), "{status} {answer}");
    assert_eq!(answer["imported"], 2, "{answer}");

    let events = f.events(AuditAction::UserCreated);
    for (n, password) in [(0, Some("imported")), (1, None)] {
        let id = answer["results"][n]["id"].as_str().expect("id");
        let of_user: Vec<_> = events.iter().filter(|e| e.resource_id == id).collect();
        assert_eq!(
            of_user.len(),
            1,
            "one event by the admin for {id}: {events:?}"
        );
        assert_eq!(meta(of_user[0], "via"), Some("admin_api"));
        assert_eq!(meta(of_user[0], "password"), password);
    }
}

fn new_events(f: &Fixture, seen: &mut HashSet<String>) -> Vec<AuditEvent> {
    let system = RealmId::new(uuid::Uuid::nil());
    let mut events = Vec::new();
    for realm in [&f.realm, &system] {
        let query = AuditQuery::for_realm(realm.clone());
        events.extend(f.h.audit().query(&query).expect("audit query"));
    }
    events.retain(|event| seen.insert(event.id.as_uuid().to_string()));
    events
}

type Written = (
    &'static str,
    String,
    Option<serde_json::Value>,
    Vec<AuditAction>,
);

fn identity_changes(realm: &str, user: &str, session: &str) -> Vec<Written> {
    use AuditAction as A;
    let org = json!({ "slug": "acme", "display_name": "Acme" });
    let app = json!({
        "client_name": "App",
        "redirect_uris": ["https://app.example/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "client_secret_basic",
    });
    let actions = format!("/realms/{realm}/users/{user}/required-actions");
    let to_create = json!({ "email": "bulk@role-audit.test", "display_name": "Bulk" });
    let create = json!({ "operation": "create", "users": [to_create] });
    let disable = json!({ "operation": "disable", "user_ids": [user] });
    let org_path = || "/organizations/{id}".to_string();
    let app_path = || "/applications/{id}".to_string();
    vec![
        (
            "POST",
            "/organizations".into(),
            Some(org),
            vec![A::OrgCreated],
        ),
        (
            "PATCH",
            org_path(),
            Some(json!({ "display_name": "B" })),
            vec![A::OrgUpdated],
        ),
        ("DELETE", org_path(), None, vec![A::OrgDeleted]),
        (
            "POST",
            "/applications".into(),
            Some(app),
            vec![A::ClientRegistered],
        ),
        (
            "PATCH",
            app_path(),
            Some(json!({ "client_name": "B" })),
            vec![A::ClientUpdated],
        ),
        (
            "PATCH",
            app_path(),
            Some(json!({ "client_name": "B" })),
            vec![],
        ),
        (
            "POST",
            "/applications/{id}/regenerate-secret".into(),
            None,
            vec![A::ClientUpdated],
        ),
        ("DELETE", app_path(), None, vec![A::ClientDeleted]),
        (
            "DELETE",
            format!("/sessions/{session}"),
            None,
            vec![A::SessionRevoked],
        ),
        (
            "PATCH",
            actions,
            Some(json!({ "add": ["UPDATE_PASSWORD"] })),
            vec![A::RequiredActionAssigned, A::UserUpdated],
        ),
        (
            "POST",
            "/users/bulk".into(),
            Some(create),
            vec![A::BulkUsersCreated, A::UserCreated],
        ),
        (
            "POST",
            "/users/bulk".into(),
            Some(disable),
            vec![A::BulkUsersDisabled, A::UserUpdated],
        ),
        (
            "POST",
            format!("/realms/{realm}/rotate-signing-key"),
            None,
            vec![A::RealmUpdated],
        ),
    ]
}

#[tokio::test]
async fn a_change_of_an_application_session_organization_user_or_key_is_one_event_by_the_admin() {
    let f = Fixture::new().await;
    let user = f.user("target");
    let session =
        f.h.identity()
            .create_session(&f.realm, &user, &SessionContext::default())
            .expect("session");
    let changes = identity_changes(
        &f.realm.as_uuid().to_string(),
        &user.as_uuid().to_string(),
        &session.id().as_uuid().to_string(),
    );
    let admin = f.admin.as_uuid().to_string();
    let mut seen = HashSet::new();
    new_events(&f, &mut seen);
    let mut id = String::new();
    let mut wrong = Vec::new();
    for (method, path, body, expected) in changes {
        let uri = format!("/admin{path}").replace("{id}", &id);
        let (status, answer) = f.call(method, &uri, body.as_ref()).await;
        assert!(status.is_success(), "{method} {uri}: {status} {answer}");
        let created = ["id", "client_id"]
            .iter()
            .find_map(|key| answer[key].as_str());
        if let Some(created) = created {
            id = created.rsplit('_').next().expect("id").to_string();
        }
        let events = new_events(&f, &mut seen);
        let mut written: Vec<_> = events.iter().map(|e| e.action.as_str()).collect();
        written.sort_unstable();
        let mut expected: Vec<_> = expected.iter().map(AuditAction::as_str).collect();
        expected.sort_unstable();
        let by_admin = |e: &AuditEvent| e.actor == admin && meta(e, "via") == Some("admin_api");
        let renewed = events
            .iter()
            .any(|e| meta(e, "change") == Some("client_secret_regenerated"));
        if written != expected
            || !events.iter().all(by_admin)
            || renewed != path.ends_with("/regenerate-secret")
        {
            wrong.push((method, path, events));
        }
    }
    assert_eq!(wrong.len(), 0, "wrong or missing events: {wrong:#?}");
}

#[tokio::test]
async fn a_change_of_an_agent_token_or_a_client_is_one_event_by_the_admin() {
    use AuditAction as A;
    let f = Fixture::new().await;
    let agent =
        f.h.identity()
            .create_agent(
                &f.realm,
                &CreateAgentRequest {
                    display_name: "Agent".to_string(),
                    owner: AgentOwner::User(f.admin.clone()),
                    capabilities: vec!["read".to_string()],
                    max_delegation_depth: 3,
                    endpoint_url: None,
                    description: None,
                },
                None,
            )
            .expect("agent");
    let tools = json!([{ "tool": "search", "actions": ["read"] }]);
    let token = json!({ "agent_id": agent.id(), "tools": tools, "scope": ["read"] });
    let client = json!({ "client_name": "App", "redirect_uris": ["https://app.example/cb"] });
    let mut seen = HashSet::new();
    new_events(&f, &mut seen);

    let mut parent = String::new();
    let mut changed = String::new();
    let mut wrong = Vec::new();
    let admin = f.admin.as_uuid().to_string();
    for (method, path, body, action) in [
        ("POST", "/v1/aats", Some(token), A::AatIssued),
        (
            "POST",
            "/v1/aats/derive",
            Some(json!({ "tools": tools, "scope": ["read"] })),
            A::AatIssued,
        ),
        ("DELETE", "/v1/aats/{id}", None, A::AatRevoked),
        ("POST", "/clients", Some(client), A::ClientRegistered),
    ] {
        let mut body = body;
        if let Some(body) = body.as_mut().filter(|_| path.ends_with("/derive")) {
            body["parent_aat"] = json!(parent);
        }
        let uri = path.replace("{id}", &changed);
        let (status, answer) = f.call(method, &uri, body.as_ref()).await;
        assert!(status.is_success(), "{method} {uri}: {status} {answer}");
        parent = answer["aat"].as_str().unwrap_or_default().to_string();
        let events = new_events(&f, &mut seen);
        let by_admin = |e: &AuditEvent| e.actor == admin && meta(e, "via") == Some("admin_api");
        if !matches!(&events[..], [e] if e.action == action && by_admin(e)) {
            wrong.push((method, path, events.clone()));
        }
        changed.clone_from(&events[0].resource_id);
    }
    assert_eq!(wrong.len(), 0, "wrong or missing events: {wrong:#?}");
}
