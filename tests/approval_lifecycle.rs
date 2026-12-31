use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{AgentId, RealmId, UserId};
use hearth::identity::{
    ApprovalDecider, ApprovalRequestStatus, ClientTrustLevel, CreateOrganizationRequest,
    CreateUserRequest, IdentityError, OrganizationRole, SessionContext, TokenIssuanceContext,
    ToolCall, UpdateClientRequest, UpdateUserRequest, UserStatus,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, RoleId, Scope, Subject};
use hearth::webhook::{dispatcher, CreateWebhookRequest, DeliveryQuery};
use hearth_test_support::{approvals, common};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
const REQUESTS: &str = "/v1/approval-requests";

struct Agent {
    id: AgentId,
    client_id: String,
    secret: String,
}

struct Person {
    id: UserId,
    token: String,
}

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    http: reqwest::Client,
    admin: Person,
    user: Person,
    user_role: RoleId,
    agent: Agent,
}

fn person(h: &common::TestHarness, realm: &RealmId, permissions: &[&str]) -> (Person, RoleId) {
    let role = add_role(h, realm, permissions);
    (person_with_role(h, realm, role.clone(), permissions), role)
}

fn person_with_role(
    h: &common::TestHarness,
    realm: &RealmId,
    role: RoleId,
    scopes: &[&str],
) -> Person {
    let id = h
        .identity()
        .create_user(
            realm,
            &CreateUserRequest {
                email: format!("{}@example.com", uuid::Uuid::new_v4()),
                display_name: "User".into(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    assign(h, realm, &id, role);
    let session = h
        .identity()
        .create_session(realm, &id, &SessionContext::default())
        .unwrap();
    let token = h
        .identity()
        .issue_tokens_with_context(
            realm,
            &id,
            session.id(),
            &TokenIssuanceContext {
                granted_scopes: scopes.iter().map(ToString::to_string).collect(),
                client_id: Some(common::issuing_app(h.identity(), realm)),
                ..TokenIssuanceContext::default()
            },
        )
        .unwrap()
        .access_token()
        .to_string();
    Person { id, token }
}

fn add_role(h: &common::TestHarness, realm: &RealmId, permissions: &[&str]) -> RoleId {
    h.rbac()
        .create_role(
            realm,
            &CreateRoleRequest {
                name: format!("role-{}", uuid::Uuid::new_v4()),
                permissions: permissions
                    .iter()
                    .map(|p| Permission::new(*p).unwrap())
                    .collect(),
                scope_kind: hearth::rbac::RoleScopeKind::Any,
                ..CreateRoleRequest::default()
            },
        )
        .unwrap()
        .id
}

fn assign(h: &common::TestHarness, realm: &RealmId, user: &UserId, role_id: RoleId) {
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
}

async fn fixture() -> Fixture {
    let h = common::TestHarness::server_with_agent_auth().await.unwrap();
    let realm = h.create_realm();
    let realm_name = h
        .identity()
        .get_realm(&realm)
        .unwrap()
        .unwrap()
        .name()
        .to_string();
    h.rbac().seed_realm(&realm).unwrap();
    let agent_admin = h
        .rbac()
        .get_role_by_name(&realm, "hearth.agents.admin")
        .unwrap()
        .unwrap();
    let admin = person_with_role(&h, &realm, agent_admin.id, &["hearth.agents.admin"]);
    let (user, user_role) = person(
        &h,
        &realm,
        &[
            "tool.mail.invoke_with_approval",
            "tool.post.invoke_with_approval",
            "tool.read.invoke",
        ],
    );
    let mut f = Fixture {
        h,
        realm,
        realm_name,
        http: reqwest::Client::new(),
        admin,
        user,
        user_role,
        agent: Agent {
            id: AgentId::generate(),
            client_id: String::new(),
            secret: String::new(),
        },
    };
    f.agent = f.new_agent().await;
    f
}

impl Fixture {
    async fn send(
        &self,
        method: Method,
        path: &str,
        token: &str,
        capability: Option<&str>,
        body: Option<String>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.h.base_url().unwrap()))
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string());
        if let Some(capability) = capability {
            request = request.header("X-Capability-Token", capability);
        }
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
    }

    async fn new_agent(&self) -> Agent {
        let body = json!({
            "display_name": "Mail helper",
            "owner_type": "user",
            "owner_id": self.admin.id.as_uuid().to_string(),
        });
        let (status, body) = self
            .send(
                Method::POST,
                "/v1/agents",
                &self.admin.token,
                None,
                Some(body.to_string()),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        Agent {
            id: body["id"].as_str().unwrap().parse().unwrap(),
            client_id: body["login"]["client_id"].as_str().unwrap().into(),
            secret: body["login"]["client_secret"].as_str().unwrap().into(),
        }
    }

    async fn token(&self, agent: &Agent, form: &[(&str, &str)]) -> String {
        let mut form = form.to_vec();
        form.extend([
            ("client_id", agent.client_id.as_str()),
            ("client_secret", agent.secret.as_str()),
        ]);
        let url = format!(
            "{}/realms/{}/token",
            self.h.base_url().unwrap(),
            self.realm_name
        );
        let response = self.http.post(url).form(&form).send().await.unwrap();
        let body: Value = response.json().await.unwrap();
        body["access_token"]
            .as_str()
            .unwrap_or_else(|| panic!("{body}"))
            .to_string()
    }

    async fn own_token(&self, agent: &Agent) -> String {
        self.token(agent, &[("grant_type", "client_credentials")])
            .await
    }

    async fn delegated(&self, agent: &Agent, user: &Person) -> String {
        let exchanger = agent.client_id.parse().unwrap();
        common::list_exchanger(self.h.identity(), &self.realm, &user.token, &exchanger);
        self.token(
            agent,
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", user.token.as_str()),
                ("subject_token_type", ACCESS),
            ],
        )
        .await
    }

    async fn ask(&self, token: &str, body: &str) -> (StatusCode, Value) {
        self.send(Method::POST, REQUESTS, token, None, Some(body.into()))
            .await
    }

    async fn asked(&self, token: &str, body: &str) -> String {
        let (status, body) = self.ask(token, body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["request_id"].as_str().unwrap().to_string()
    }

    async fn decide(&self, token: &str, id: &str, decision: &str) -> (StatusCode, Value) {
        let path = format!("{REQUESTS}/{id}/{decision}");
        self.send(Method::POST, &path, token, None, None).await
    }

    async fn read(&self, token: &str, id: &str) -> (StatusCode, Value) {
        let path = format!("{REQUESTS}/{id}");
        self.send(Method::GET, &path, token, None, None).await
    }

    async fn approved(&self, body: &str) -> (String, String) {
        let delegated = self.delegated(&self.agent, &self.user).await;
        let id = self.asked(&delegated, body).await;
        let (status, answer) = self.decide(&self.user.token, &id, "approve").await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let (_, answer) = self.read(&self.own_token(&self.agent).await, &id).await;
        let capability = answer["capability_token"]["token"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}"))
            .to_string();
        (delegated, capability)
    }

    async fn invoke(&self, token: &str, capability: &str, body: &str) -> StatusCode {
        self.send(
            Method::POST,
            "/v1/tools/invoke",
            token,
            Some(capability),
            Some(body.into()),
        )
        .await
        .0
    }
}

const MAIL: &str = r#"{"tool":"mail","parameters":{"to":"a@example.com","count":1}}"#;

#[tokio::test]
async fn the_user_approves_and_the_call_works_once() {
    let f = fixture().await;
    let delegated = f.delegated(&f.agent, &f.user).await;
    let invoke = |capability: Option<String>| {
        let (f, delegated) = (&f, &delegated);
        async move {
            f.send(
                Method::POST,
                "/v1/tools/invoke",
                delegated,
                capability.as_deref(),
                Some(MAIL.into()),
            )
            .await
        }
    };
    let (status, body) = invoke(None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, asked) = f.ask(&delegated, MAIL).await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    assert_eq!(asked["status"], "pending");
    assert_eq!(asked["user_id"], f.user.id.to_string());
    assert_eq!(asked["agent_id"], f.agent.id.to_string());
    assert_eq!(
        asked["parameters"],
        json!({"to": "a@example.com", "count": 1})
    );
    assert_eq!(asked["delegation_chain"][0], f.user.id.to_string());
    let life =
        asked["expires_at_secs"].as_i64().unwrap() - asked["requested_at_secs"].as_i64().unwrap();
    assert_eq!(life, 3600);
    let id = asked["request_id"].as_str().unwrap();

    let own = f.own_token(&f.agent).await;
    let (_, before) = f.read(&own, id).await;
    assert!(before.get("capability_token").is_none(), "{before}");
    let (status, approved) = f.decide(&f.user.token, id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["decided_by"], f.user.id.to_string());
    assert!(approved.get("capability_token").is_none(), "{approved}");
    let (_, seen) = f.read(&f.user.token, id).await;
    assert!(seen.get("capability_token").is_none(), "{seen}");

    let (_, first) = f.read(&own, id).await;
    let (_, second) = f.read(&own, id).await;
    let token = |body: &Value| {
        let expires = body["capability_token"]["expires_in_secs"]
            .as_i64()
            .unwrap();
        assert!((1..=300).contains(&expires), "{expires}");
        body["capability_token"]["token"].as_str().map(String::from)
    };
    let (status, body) = invoke(token(&first)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agent_id"], f.agent.id.to_string());
    for spent in [&first, &second] {
        let (status, body) = invoke(token(spent)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "a second call: {body}");
    }

    let agent = f.agent.id.as_uuid().to_string();
    for (action, actor) in [
        (AuditAction::ApprovalRequested, agent.clone()),
        (
            AuditAction::ApprovalGranted,
            f.user.id.as_uuid().to_string(),
        ),
        (AuditAction::AgentToolInvocation, agent),
    ] {
        let events =
            f.h.audit()
                .query(&AuditQuery {
                    action: Some(action.clone()),
                    ..AuditQuery::for_realm(f.realm.clone())
                })
                .unwrap();
        assert_eq!(events.len(), 1, "{action:?}");
        assert_eq!(events[0].actor, actor, "{action:?}");
        let metadata = events[0].metadata.as_ref().unwrap();
        assert_eq!(metadata.get("tool").and_then(Value::as_str), Some("mail"));
        assert_eq!(
            metadata.get("agent_id").and_then(Value::as_str),
            Some(f.agent.id.to_string().as_str())
        );
    }
}

#[tokio::test]
async fn calls_at_the_same_moment_use_an_approval_once() {
    let f = fixture().await;
    let (delegated, capability) = f.approved(MAIL).await;
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let call = f
            .http
            .post(format!("{}/v1/tools/invoke", f.h.base_url().unwrap()))
            .bearer_auth(&delegated)
            .header("X-Realm-ID", f.realm.as_uuid().to_string())
            .header("X-Capability-Token", &capability)
            .header("Content-Type", "application/json")
            .body(MAIL);
        calls.spawn(async move { call.send().await.unwrap().status() });
    }
    let answers = calls.join_all().await;
    let served = answers.iter().filter(|s| **s == StatusCode::OK).count();
    assert_eq!(served, 1, "{answers:?}");
}

#[tokio::test]
async fn an_approval_covers_exactly_its_parameters() {
    let f = fixture().await;
    let (delegated, capability) = f.approved(MAIL).await;
    for other in [
        r#"{"tool":"mail"}"#,
        r#"{"tool":"mail","parameters":{"to":"b@example.com","count":1}}"#,
        r#"{"tool":"mail","parameters":{"to":"a@example.com"}}"#,
        r#"{"tool":"mail","parameters":{"to":"a@example.com","count":"1"}}"#,
        r#"{"tool":"mail","parameters":{"to":"a@example.com","count":1,"cc":null}}"#,
        r#"{"tool":"mail","action":"send","parameters":{"to":"a@example.com","count":1}}"#,
        r#"{"tool":"post","parameters":{"to":"a@example.com","count":1}}"#,
    ] {
        let status = f.invoke(&delegated, &capability, other).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{other}");
    }
    let twice = r#"{"tool":"mail","parameters":{"to":"b","to":"a@example.com","count":1}}"#;
    let status = f.invoke(&delegated, &capability, twice).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = f.ask(&delegated, twice).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let same = r#"{"parameters":{"count":1.0,"to":"a@example.com"},"tool":"mail"}"#;
    let status = f.invoke(&delegated, &capability, same).await;
    assert_eq!(status, StatusCode::OK, "no refusal spent the approval");
}

#[tokio::test]
async fn only_the_agent_that_asked_can_use_the_approval() {
    let f = fixture().await;
    let (delegated, capability) = f.approved(MAIL).await;
    let (other_user, _) = person(&f.h, &f.realm, &["tool.mail.invoke_with_approval"]);
    let other_agent = f.new_agent().await;
    for (who, token) in [
        ("another agent", f.delegated(&other_agent, &f.user).await),
        ("another user", f.delegated(&f.agent, &other_user).await),
        ("the user", f.user.token.clone()),
    ] {
        let status = f.invoke(&token, &capability, MAIL).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}");
    }
    let not_a_capability = f.own_token(&f.agent).await;
    for bad in ["not.a.jwt", &delegated, &not_a_capability] {
        let status = f.invoke(&delegated, bad, MAIL).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let id = f.asked(&delegated, MAIL).await;
    let (status, _) = f.read(&f.own_token(&other_agent).await, &id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        f.invoke(&delegated, &capability, MAIL).await,
        StatusCode::OK,
        "no refusal spent the approval"
    );
}

#[tokio::test]
async fn only_an_agent_with_a_delegated_token_asks() {
    let f = fixture().await;
    for (who, token) in [
        ("an administrator", f.admin.token.clone()),
        ("a user", f.user.token.clone()),
        ("the agent on its own", f.own_token(&f.agent).await),
    ] {
        let (status, body) = f.ask(&token, MAIL).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
    }
    let delegated = f.delegated(&f.agent, &f.user).await;
    let long = format!(r#"{{"tool":"mail","context":"{}"}}"#, "x".repeat(2049));
    for (body, expected) in [
        (r#"{"tool":"read"}"#, StatusCode::BAD_REQUEST),
        (r#"{"tool":"unknown"}"#, StatusCode::FORBIDDEN),
        (r#"{"tool":"mail","action":""}"#, StatusCode::BAD_REQUEST),
        (long.as_str(), StatusCode::BAD_REQUEST),
        (
            r#"{"tool":"mail","user_id":"x"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"tool":"mail","agent_id":"x"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, answer) = f.ask(&delegated, body).await;
        assert_eq!(status, expected, "{body}: {answer}");
    }
    let (_, listed) = f
        .send(Method::GET, REQUESTS, &f.admin.token, None, None)
        .await;
    assert_eq!(
        listed["items"],
        json!([]),
        "a refused request is not stored"
    );
}

#[tokio::test]
async fn the_user_or_an_agent_administrator_decides() {
    let f = fixture().await;
    let (stranger, _) = person(&f.h, &f.realm, &["tool.mail.invoke_with_approval"]);
    let delegated = f.delegated(&f.agent, &f.user).await;
    let of_admin = f.delegated(&f.agent, &f.admin).await;
    let own = f.own_token(&f.agent).await;
    let id = f.asked(&delegated, MAIL).await;

    for decision in ["approve", "deny"] {
        for (who, token, expected) in [
            ("a stranger", &stranger.token, StatusCode::NOT_FOUND),
            ("the agent", &own, StatusCode::FORBIDDEN),
            ("a delegated token", &delegated, StatusCode::FORBIDDEN),
            (
                "a delegated administrator",
                &of_admin,
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (status, body) = f.decide(token, &id, decision).await;
            assert_eq!(status, expected, "{who} {decision}: {body}");
        }
    }
    assert_eq!(f.read(&stranger.token, &id).await.0, StatusCode::NOT_FOUND);
    let list = |token: String| {
        let f = &f;
        async move {
            let path = format!("{REQUESTS}?status=pending");
            let (status, body) = f.send(Method::GET, &path, &token, None, None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["items"].as_array().unwrap().len()
        }
    };
    assert_eq!(list(stranger.token.clone()).await, 0);
    assert_eq!(list(f.user.token.clone()).await, 1);
    assert_eq!(list(f.admin.token.clone()).await, 1);

    let (status, body) = f.decide(&f.admin.token, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decided_by"], f.admin.id.to_string());
    for decision in ["approve", "deny"] {
        let (status, body) = f.decide(&f.user.token, &id, decision).await;
        assert_eq!(status, StatusCode::CONFLICT, "{decision}: {body}");
    }

    let id = f.asked(&delegated, MAIL).await;
    let (status, body) = f.decide(&f.user.token, &id, "deny").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "denied");
    let (_, body) = f.read(&own, &id).await;
    assert!(body.get("capability_token").is_none(), "{body}");
    assert_eq!(
        f.decide(&f.user.token, &id, "approve").await.0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn the_call_checks_the_user_the_delegation_and_the_agent_again() {
    for change in [
        "role removed",
        "deny added",
        "user disabled",
        "delegation revoked",
        "agent suspended",
    ] {
        let f = fixture().await;
        let (delegated, capability) = f.approved(MAIL).await;
        let id = f.h.identity();
        match change {
            "role removed" => {
                let assignment =
                    f.h.rbac()
                        .list_user_assignments(&f.realm, &f.user.id)
                        .unwrap()
                        .into_iter()
                        .find(|a| a.role_id == f.user_role)
                        .unwrap();
                f.h.rbac().unassign_role(&f.realm, &assignment.id).unwrap();
            }
            "deny added" => {
                let deny = add_role(&f.h, &f.realm, &["tool.mail.deny"]);
                assign(&f.h, &f.realm, &f.user.id, deny);
            }
            "user disabled" => {
                let update = UpdateUserRequest {
                    status: Some(UserStatus::Disabled),
                    ..UpdateUserRequest::default()
                };
                id.update_user(&f.realm, &f.user.id, &update).unwrap();
            }
            "delegation revoked" => {
                let sub = f.user.id.to_string();
                for grant in id.list_delegation_grants(&f.realm, &sub).unwrap() {
                    id.revoke_delegation_grant(&f.realm, &grant.delegation_id, &sub)
                        .unwrap();
                }
            }
            _ => {
                id.suspend_agent(&f.realm, &f.agent.id, None).unwrap();
            }
        }
        let claims = hearth::identity::tokens::decode_claims_unverified(&delegated).unwrap();
        let call: ToolCall = {
            let mut call = approvals::call("mail");
            call.parameters = serde_json::from_str(r#"{"to":"a@example.com","count":1}"#).unwrap();
            call
        };
        let direct = id.authorize_approved_call(&f.realm, &claims, &capability, &call);
        assert!(
            matches!(
                direct,
                Err(IdentityError::ToolAccessDenied { .. }
                    | IdentityError::AgentRevoked
                    | IdentityError::InvalidToken)
            ),
            "{change}: {direct:?}"
        );
        let status = f.invoke(&delegated, &capability, MAIL).await;
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
            "{change}: {status}"
        );
    }
}

#[tokio::test]
async fn the_life_of_a_capability_token_is_limited() {
    let f = fixture().await;
    let id = f.h.identity();
    for (asked, longest) in [(None, 300), (Some(7200), 3600), (Some(20), 20)] {
        let request = approvals::ask(id, f.h.rbac(), &f.realm, &f.agent.id, "mail");
        id.approve_approval_request(
            &f.realm,
            &request.request_id,
            &approvals::some_admin(),
            asked,
        )
        .unwrap();
        let (_, token) = id
            .get_approval_request_of_agent(&f.realm, &f.agent.id, &request.request_id)
            .unwrap();
        let life = token.unwrap().expires_in_secs;
        assert!((longest - 5..=longest).contains(&life), "{asked:?}: {life}");
    }
}

#[tokio::test]
async fn an_agent_that_is_not_active_gets_no_approval() {
    let f = fixture().await;
    let id = f.h.identity();
    let request = approvals::ask(id, f.h.rbac(), &f.realm, &f.agent.id, "mail");
    id.suspend_agent(&f.realm, &f.agent.id, None).unwrap();
    let refused = id.approve_approval_request(
        &f.realm,
        &request.request_id,
        &approvals::some_admin(),
        None,
    );
    assert!(
        matches!(refused, Err(IdentityError::AgentRevoked)),
        "{refused:?}"
    );
    let still = id
        .get_approval_request(&f.realm, &request.request_id)
        .unwrap();
    assert_eq!(still.status, ApprovalRequestStatus::Pending);
}

#[tokio::test]
async fn concurrent_decisions_have_one_winner() {
    let f = fixture().await;
    let request = approvals::ask(f.h.identity(), f.h.rbac(), &f.realm, &f.agent.id, "mail");
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let (id, realm) = (f.h.identity_arc(), f.realm.clone());
            let request_id = request.request_id.clone();
            std::thread::spawn(move || {
                let admin = ApprovalDecider::AgentAdmin(UserId::generate());
                id.approve_approval_request(&realm, &request_id, &admin, None)
                    .is_ok()
            })
        })
        .collect();
    let won = threads
        .into_iter()
        .map(|t| t.join().unwrap())
        .filter(|won| *won)
        .count();
    assert_eq!(won, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_is_told_about_a_new_request() {
    let f = fixture().await;
    let webhooks = f.h.webhooks_arc();
    let webhook = webhooks
        .create(&CreateWebhookRequest {
            realm_id: f.realm.clone(),
            url: "https://127.0.0.1:9/hook".into(),
            secret: "a-secret-of-enough-length".into(),
            enabled: true,
            event_filters: vec![AuditAction::ApprovalRequested],
        })
        .unwrap();
    let (sender, receiver) = dispatcher::audit_event_channel();
    let (_stop, stopped) = tokio::sync::watch::channel(());
    let clock = f.h.clock_arc();
    tokio::spawn(dispatcher::run_dispatcher(
        webhooks.clone(),
        clock,
        dispatcher::DeliveringNode::only_node(),
        receiver,
        stopped,
    ));
    let delegated = f.delegated(&f.agent, &f.user).await;
    f.asked(&delegated, MAIL).await;
    let query = AuditQuery::for_realm(f.realm.clone());
    let events = f.h.audit().query(&query).unwrap();
    let asked = |e: &&hearth::audit::AuditEvent| e.action == AuditAction::ApprovalRequested;
    let expected = events.iter().find(asked).unwrap().id.clone();
    for event in events {
        sender.send(event).unwrap();
    }
    let query = DeliveryQuery {
        realm_id: f.realm.clone(),
        webhook_id: Some(webhook.id),
        limit: None,
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let deliveries = loop {
        let deliveries = webhooks.list_deliveries(&query).unwrap();
        if !deliveries.is_empty() {
            break deliveries;
        }
        assert!(std::time::Instant::now() < deadline, "no delivery");
        tokio::task::yield_now().await;
    };
    assert!(deliveries.iter().all(|d| d.event_id == expected));
}

#[tokio::test]
async fn an_administrator_of_one_organization_decides_nothing_for_others() {
    let f = fixture().await;
    let id = f.h.identity();
    let org = id
        .create_organization(
            &f.realm,
            &CreateOrganizationRequest {
                name: "Org".into(),
                slug: "org".into(),
                ..CreateOrganizationRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    let (person, _) = person(&f.h, &f.realm, &["tool.read.invoke"]);
    id.add_member(&f.realm, &org, &person.id, OrganizationRole::Member)
        .unwrap();
    let role = f.h.rbac().get_role_by_name(&f.realm, "hearth.agents.admin");
    let role_id = role.unwrap().unwrap().id;
    let request = AssignRoleRequest {
        subject: Subject::User(person.id.clone()),
        role_id,
        scope: Scope::Org {
            org_id: org.clone(),
        },
        assigned_by: None,
    };
    common::holds_since_an_older_version(f.h.rbac(), &f.realm, &request);
    let session = id
        .create_session(&f.realm, &person.id, &SessionContext::default())
        .unwrap();
    let context = TokenIssuanceContext {
        client_id: Some(common::issuing_app(id, &f.realm)),
        oid: Some(org.to_string()),
        ..TokenIssuanceContext::default()
    };
    let token = id
        .issue_tokens_with_context(&f.realm, &person.id, session.id(), &context)
        .unwrap()
        .access_token()
        .to_string();
    let claims = hearth::identity::tokens::decode_claims_unverified(&token).unwrap();
    assert!(claims
        .permissions
        .iter()
        .any(|p| p == "hearth.agents.admin"));

    let delegated = f.delegated(&f.agent, &f.user).await;
    let request = f.asked(&delegated, MAIL).await;
    assert_eq!(f.read(&token, &request).await.0, StatusCode::NOT_FOUND);
    for decision in ["approve", "deny"] {
        let (status, body) = f.decide(&token, &request, decision).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{decision}: {body}");
    }
}

#[tokio::test]
async fn an_outside_app_does_not_decide_for_the_user() {
    let f = fixture().await;
    let delegated = f.delegated(&f.agent, &f.user).await;
    let request = f.asked(&delegated, MAIL).await;
    let id = f.h.identity();
    let claims = hearth::identity::tokens::decode_claims_unverified(&f.user.token).unwrap();
    let outside = UpdateClientRequest {
        trust_level: Some(ClientTrustLevel::ThirdParty),
        ..UpdateClientRequest::default()
    };
    let app = claims.client_id().unwrap().parse().unwrap();
    id.update_client(&f.realm, &app, &outside).unwrap();
    for decision in ["approve", "deny"] {
        let (status, body) = f.decide(&f.user.token, &request, decision).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{decision}: {body}");
    }
    assert_eq!(
        f.read(&f.user.token, &request).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_administrator_who_lost_the_role_decides_nothing_for_others() {
    let f = fixture().await;
    let delegated = f.delegated(&f.agent, &f.user).await;
    let id = f.asked(&delegated, MAIL).await;
    let (status, body) = f.read(&f.admin.token, &id).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for assignment in
        f.h.rbac()
            .list_user_assignments(&f.realm, &f.admin.id)
            .unwrap()
    {
        f.h.rbac().unassign_role(&f.realm, &assignment.id).unwrap();
    }

    let (status, body) = f.decide(&f.admin.token, &id, "approve").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = f.decide(&f.user.token, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
