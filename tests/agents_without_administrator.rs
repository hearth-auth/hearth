use hearth::core::{AgentId, RealmId, UserId};
use hearth::identity::tokens::decode_claims_unverified;
use hearth::identity::{
    AgentAatRequest, AgentStatus, ClientTrustLevel, CreateUserRequest, DeriveAatRequest,
    IdentityError, RegisterClientRequest, SessionContext, TokenClaims, TokenIssuanceContext,
    UpdateUserRequest, UserStatus,
};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, RoleId, Scope, Subject};
use hearth_test_support::{approvals, common};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
const MCP: &str = "https://mcp.example.com/files";
const READ: &str = "tool.read.invoke";
const LIST: &str = "tool.list.invoke";
const MAIL: &str = "tool.mail.invoke_with_approval";
const SECRET: &str = "tool-server-secret-0123456789";

struct Agent {
    id: AgentId,
    client_id: String,
    secret: String,
}

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    http: reqwest::Client,
    admin: UserId,
    admin_token: String,
    user: UserId,
    user_role: RoleId,
    user_token: String,
}

fn sign_in(
    h: &common::TestHarness,
    realm: &RealmId,
    role: RoleId,
    scopes: &[&str],
) -> (UserId, String) {
    let id = h.identity();
    let user = id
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
    let assignment = AssignRoleRequest {
        subject: Subject::User(user.clone()),
        role_id: role,
        scope: Scope::Realm,
        assigned_by: None,
    };
    h.rbac().assign_role(realm, &assignment).unwrap();
    let token = token_of(h, realm, &user, scopes);
    (user, token)
}

fn token_of(h: &common::TestHarness, realm: &RealmId, user: &UserId, scopes: &[&str]) -> String {
    let id = h.identity();
    let session = id
        .create_session(realm, user, &SessionContext::default())
        .unwrap();
    let context = TokenIssuanceContext {
        granted_scopes: scopes.iter().map(ToString::to_string).collect(),
        client_id: Some(common::issuing_app(id, realm)),
        ..TokenIssuanceContext::default()
    };
    id.issue_tokens_with_context(realm, user, session.id(), &context)
        .unwrap()
        .access_token()
        .to_string()
}

async fn fixture() -> Fixture {
    fixture_on(common::TestHarness::server_with_agent_auth().await.unwrap())
}

fn fixture_on(h: common::TestHarness) -> Fixture {
    let realm = h.create_realm();
    let stored = h.identity().get_realm(&realm).unwrap().unwrap();
    let realm_name = stored.name().to_string();
    h.rbac().seed_realm(&realm).unwrap();
    h.declare_scopes(&realm, &["docs:read", "docs:write"]);
    let agents_admin = h.rbac().get_role_by_name(&realm, "hearth.agents.admin");
    let agents_admin = agents_admin.unwrap().unwrap().id;
    let (admin, admin_token) = sign_in(&h, &realm, agents_admin, &["hearth.agents.admin"]);
    let role = CreateRoleRequest {
        name: "files".into(),
        permissions: [READ, LIST, MAIL]
            .map(|p| Permission::new(p).unwrap())
            .to_vec(),
        ..CreateRoleRequest::default()
    };
    let user_role = h.rbac().create_role(&realm, &role).unwrap().id;
    let (user, user_token) = sign_in(&h, &realm, user_role.clone(), &[READ, LIST, MAIL]);
    Fixture {
        h,
        realm,
        realm_name,
        http: reqwest::Client::new(),
        admin,
        admin_token,
        user,
        user_role,
        user_token,
    }
}

fn text(body: &Value, field: &str) -> String {
    let value = body[field].as_str();
    value
        .unwrap_or_else(|| panic!("{field}: {body}"))
        .to_string()
}

fn claims(token: &str) -> TokenClaims {
    decode_claims_unverified(token).unwrap()
}

fn tools(names: &[&str]) -> Value {
    names
        .iter()
        .map(|name| json!({"tool": name, "actions": ["invoke"]}))
        .collect()
}

impl Fixture {
    async fn send(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<&Value>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.h.base_url().unwrap()))
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string());
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
    }

    async fn post(&self, path: &str, token: &str, body: &Value) -> (StatusCode, Value) {
        self.send(Method::POST, path, token, Some(body)).await
    }

    async fn agent(&self) -> Agent {
        let body = json!({
            "display_name": "Helper",
            "owner_type": "user",
            "owner_id": self.admin.as_uuid().to_string(),
            "scopes": ["docs:read", "docs:write"],
        });
        let (status, body) = self.post("/v1/agents", &self.admin_token, &body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        Agent {
            id: body["id"].as_str().unwrap().parse().unwrap(),
            client_id: text(&body["login"], "client_id"),
            secret: text(&body["login"], "client_secret"),
        }
    }

    async fn token(&self, (id, secret): (&str, &str), form: &[(&str, &str)]) -> String {
        let mut form = form.to_vec();
        form.extend([("client_id", id), ("client_secret", secret)]);
        let base = self.h.base_url().unwrap();
        let url = format!("{base}/realms/{}/token", self.realm_name);
        let response = self.http.post(url).form(&form).send().await.unwrap();
        text(&response.json().await.unwrap(), "access_token")
    }

    async fn own(&self, agent: &Agent) -> String {
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "docs:read docs:write"),
        ];
        self.token((&agent.client_id, &agent.secret), &form).await
    }

    async fn delegated(&self, agent: &Agent) -> String {
        self.exchanged(agent, &self.user_token, &[]).await
    }

    async fn exchanged(&self, agent: &Agent, token: &str, more: &[(&str, &str)]) -> String {
        let exchanger = agent.client_id.parse().unwrap();
        common::list_exchanger(self.h.identity(), &self.realm, token, &exchanger);
        let mut form = more.to_vec();
        form.extend([
            ("grant_type", EXCHANGE),
            ("subject_token", token),
            ("subject_token_type", ACCESS),
        ]);
        self.token((&agent.client_id, &agent.secret), &form).await
    }

    async fn tool_server(&self) -> String {
        let service = RegisterClientRequest {
            client_name: "Tool server".into(),
            client_secret: Some(SECRET.into()),
            grant_types: vec!["client_credentials".into()],
            trust_level: ClientTrustLevel::FirstParty,
            ..RegisterClientRequest::default()
        };
        let service = self
            .h
            .identity()
            .register_client(&self.realm, &service)
            .unwrap();
        let id = service.client_id().as_uuid().to_string();
        let form = [("grant_type", "client_credentials")];
        self.token((&id, SECRET), &form).await
    }

    async fn aat(&self, token: &str, names: &[&str], scope: &[&str]) -> (StatusCode, Value) {
        let body = json!({"tools": tools(names), "scope": scope});
        self.post("/v1/aats", token, &body).await
    }

    async fn issued(&self, token: &str, names: &[&str], scope: &[&str]) -> String {
        let (status, body) = self.aat(token, names, scope).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        text(&body, "aat")
    }

    async fn validated(&self, by: &str, aat: &str) -> (StatusCode, Value) {
        self.post("/v1/aats/validate", by, &json!({"aat": aat}))
            .await
    }

    fn change(&self, agent: &Agent, change: &str) {
        let (id, realm) = (self.h.identity(), &self.realm);
        match change {
            "role removed" => {
                let held = self.h.rbac().list_user_assignments(realm, &self.user);
                let held = held.unwrap();
                let held = held.iter().find(|a| a.role_id == self.user_role).unwrap();
                self.h.rbac().unassign_role(realm, &held.id).unwrap();
            }
            "delegation revoked" => {
                let sub = self.user.to_string();
                for grant in id.list_delegation_grants(realm, &sub).unwrap() {
                    id.revoke_delegation_grant(realm, &grant.delegation_id, &sub)
                        .unwrap();
                }
            }
            "user disabled" => {
                let update = UpdateUserRequest {
                    status: Some(UserStatus::Disabled),
                    ..UpdateUserRequest::default()
                };
                id.update_user(realm, &self.user, &update).unwrap();
            }
            "session ended" => {
                let sid = claims(&self.user_token).sid.parse().unwrap();
                id.revoke_session(realm, &sid).unwrap();
            }
            _ => {
                id.suspend_agent(realm, &agent.id, None).unwrap();
            }
        }
    }
}

#[tokio::test]
async fn an_agent_gets_an_aat_for_what_its_own_token_holds() {
    let f = fixture().await;
    let agent = f.agent().await;
    let other = f.agent().await;
    let own = f.own(&agent).await;
    let server = f.tool_server().await;

    let aat = f.issued(&own, &[], &["docs:read"]).await;
    let (status, seen) = f.validated(&server, &aat).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["sub"], format!("agt_{}", agent.id.as_uuid()));
    assert_eq!(seen["scope"], json!(["docs:read"]));
    assert!(seen.get("on_behalf_of").is_none(), "{seen}");

    for (names, scope) in [(vec!["read"], vec![]), (vec![], vec!["admin:all"])] {
        let (status, body) = f.aat(&own, &names, &scope).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{names:?} {scope:?}: {body}");
    }
    let for_another = json!({"agent_id": other.id, "tools": [], "scope": []});
    let (status, body) = f.post("/v1/aats", &own, &for_another).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let hint = text(&body, "error_description");
    assert!(hint.contains("agent_id"), "{hint}");
}

#[tokio::test]
async fn an_aat_for_a_user_holds_no_more_than_the_delegated_token() {
    let f = fixture().await;
    let agent = f.agent().await;
    let delegated = f.delegated(&agent).await;
    let server = f.tool_server().await;

    let aat = f.issued(&delegated, &["read", "list"], &[READ]).await;
    let (status, seen) = f.validated(&server, &aat).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["on_behalf_of"], f.user.to_string());
    assert!(seen["exp"].as_i64().unwrap() <= claims(&delegated).exp);

    for (tool, error) in [
        ("mail", "tool_approval_required"),
        ("unknown", "tool_access_denied"),
    ] {
        let (status, body) = f.aat(&delegated, &[tool], &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{tool}: {body}");
        assert_eq!(body["error"], error, "{tool}");
    }
}

#[tokio::test]
async fn an_agent_narrows_an_aat_and_a_tool_server_checks_it() {
    let f = fixture().await;
    let agent = f.agent().await;
    let helper = f.agent().await;
    let delegated = f.delegated(&agent).await;
    let root = f.issued(&delegated, &["read", "list"], &[]).await;
    let by_helper = f.own(&helper).await;
    let server = f.tool_server().await;

    let derive = |by: String, names: &[&str]| {
        let body = json!({"parent_aat": root, "tools": tools(names), "scope": []});
        let f = &f;
        async move { f.post("/v1/aats/derive", &by, &body).await }
    };
    let (status, body) = derive(by_helper.clone(), &["read"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let child = text(&body, "aat");
    let (status, seen) = f.validated(&server, &child).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["tools"], tools(&["read"]));
    assert_eq!(seen["on_behalf_of"], f.user.to_string());
    let (status, body) = derive(by_helper, &["read", "mail"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wider: {body}");

    for (who, token) in [
        ("a tool server", &server),
        ("a user", &f.user_token),
        ("a delegated token", &delegated),
    ] {
        let (status, body) = derive(token.clone(), &["read"]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
    }
    for (who, token) in [("a user", &f.user_token), ("a delegated token", &delegated)] {
        let (status, body) = f.validated(token, &child).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
    }
    let (status, body) = f.aat(&server, &[], &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "not an agent: {body}");
}

#[tokio::test]
async fn an_aat_for_a_user_ends_with_what_gave_it() {
    for change in [
        "role removed",
        "delegation revoked",
        "user disabled",
        "session ended",
        "agent suspended",
    ] {
        let f = fixture().await;
        let agent = f.agent().await;
        let helper = f.own(&f.agent().await).await;
        let delegated = f.delegated(&agent).await;
        let root = f.issued(&delegated, &["read"], &[]).await;
        let body = json!({"parent_aat": root, "tools": tools(&["read"]), "scope": []});
        let (_, child) = f.post("/v1/aats/derive", &helper, &body).await;
        let child = text(&child, "aat");
        let server = f.tool_server().await;
        for aat in [&root, &child] {
            assert_eq!(f.validated(&server, aat).await.0, StatusCode::OK);
        }
        f.change(&agent, change);
        for (which, aat) in [("root", &root), ("child", &child)] {
            let (status, body) = f.validated(&server, aat).await;
            assert_ne!(status, StatusCode::OK, "{change}, {which}: {body}");
        }
        let (status, body) = f.post("/v1/aats/derive", &helper, &body).await;
        assert_ne!(status, StatusCode::OK, "{change}: {body}");
    }
}

#[tokio::test]
async fn an_aat_from_a_token_for_one_server_is_only_for_that_server() {
    let f = fixture().await;
    let (id, rbac) = (f.h.identity(), f.h.rbac());
    approvals::declare_server(id, rbac, &f.realm, (MCP, "files:use"), &[READ]);
    let agent = f.agent().await;
    let user_token = token_of(&f.h, &f.realm, &f.user, &["files:use"]);
    let delegated = f.exchanged(&agent, &user_token, &[("resource", MCP)]).await;
    let aat = f.issued(&delegated, &["read"], &[]).await;
    let (status, seen) = f.validated(&f.tool_server().await, &aat).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    assert_eq!(seen["aud"], MCP);
    let elsewhere = json!({"tools": [], "scope": [], "aud": "https://other.example.com"});
    let (status, body) = f.post("/v1/aats", &delegated, &elsewhere).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let derive = |aud: Option<&str>| json!({"parent_aat": aat, "tools": tools(&["read"]), "scope": [], "aud": aud});
    for by in [f.own(&agent).await, f.admin_token.clone()] {
        let (status, body) = f
            .post(
                "/v1/aats/derive",
                &by,
                &derive(Some("https://other.example.com")),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        for same in [None, Some(MCP)] {
            let (status, body) = f.post("/v1/aats/derive", &by, &derive(same)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    }
    let transaction = json!({"target_agent_id": agent.id, "txn_id": "t"});
    let (status, body) = f
        .post("/v1/transaction-tokens", &delegated, &transaction)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn an_agent_ends_only_its_own_aats() {
    let f = fixture().await;
    let (agent, other) = (f.agent().await, f.agent().await);
    let (own, others) = (f.own(&agent).await, f.own(&other).await);
    let aat = f.issued(&own, &[], &["docs:read"]).await;
    let server = f.tool_server().await;
    let (_, seen) = f.validated(&server, &aat).await;
    let path = format!("/v1/aats/{}", text(&seen, "jti"));
    let end = |token: String, path: String| {
        let f = &f;
        async move { f.send(Method::DELETE, &path, &token, None).await.0 }
    };
    assert_eq!(end(others, path.clone()).await, StatusCode::NOT_FOUND);
    let unknown = "/v1/aats/no-such-token".to_string();
    assert_eq!(end(own.clone(), unknown).await, StatusCode::NOT_FOUND);
    assert_eq!(f.validated(&server, &aat).await.0, StatusCode::OK);
    assert_eq!(end(own, path).await, StatusCode::NO_CONTENT);
    assert_eq!(f.validated(&server, &aat).await.0, StatusCode::GONE);
}

#[tokio::test]
async fn an_aat_stays_bound_to_the_key_of_its_token() {
    let f = fixture().await;
    let agent = f.agent().await;
    let with_key = |token: &str, key: &str| {
        let mut claims = claims(token);
        claims.cnf = Some(serde_json::from_value(json!({"jkt": key})).unwrap());
        claims
    };
    let own = f.own(&agent).await;
    let (id, realm) = (f.h.identity(), &f.realm);
    let request = AgentAatRequest {
        agent_id: None,
        tools: Vec::new(),
        scope: vec!["docs:read".into()],
        aud: None,
        expires_in_secs: None,
    };
    let root = id
        .issue_agent_aat(realm, &with_key(&own, "key-1"), &request)
        .unwrap()
        .aat;
    let derive = DeriveAatRequest {
        parent_aat: root,
        tools: Vec::new(),
        scope: Vec::new(),
        aud: None,
        expires_in_secs: None,
    };
    for other in [claims(&own), with_key(&own, "key-2")] {
        let refused = id.derive_aat_for_agent(realm, &other, &derive);
        assert!(
            matches!(refused, Err(IdentityError::DPopBindingMismatch)),
            "{refused:?}"
        );
    }
    let child = id
        .derive_aat_for_agent(realm, &with_key(&own, "key-1"), &derive)
        .unwrap();
    let seen = id.validate_aat(realm, &child.aat, None).unwrap();
    assert_eq!(seen.cnf.unwrap().jkt, "key-1");
}

#[tokio::test]
async fn agents_make_and_use_transaction_tokens_themselves() {
    let f = fixture().await;
    let (from, to, third) = (f.agent().await, f.agent().await, f.agent().await);
    let own = f.own(&from).await;
    let request = |txn: &str| json!({"target_agent_id": to.id, "txn_id": txn});
    let path = "/v1/transaction-tokens";
    let (status, made) = f.post(path, &own, &request("one")).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let token = json!({"token": made["token"]});
    let path_use = "/v1/transaction-tokens/consume";
    for (who, by) in [
        ("another agent", f.own(&third).await),
        ("the agent that made it", own.clone()),
        ("a tool server", f.tool_server().await),
        ("a delegated token", f.delegated(&to).await),
        ("a user", f.user_token.clone()),
    ] {
        let (status, body) = f.post(path_use, &by, &token).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who}: {body}");
    }
    let target = f.own(&to).await;
    let (status, used) = f.post(path_use, &target, &token).await;
    assert_eq!(status, StatusCode::OK, "no refusal spent it: {used}");
    assert_eq!(used["sub"], format!("agt_{}", from.id.as_uuid()));
    assert!(used.get("act").is_none(), "{used}");
    let (status, _) = f.post(path_use, &target, &token).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let mut forged = request("two");
    forged["delegation_context"] = json!({"on_behalf_of": f.admin.to_string()});
    let (status, body) = f.post(path, &own, &forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let mut as_another = request("two");
    as_another["requesting_agent_id"] = json!(third.id);
    let (status, body) = f.post(path, &own, &as_another).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn a_transaction_token_for_a_user_names_the_user_and_ends_with_the_delegation() {
    let f = fixture().await;
    let (from, to) = (f.agent().await, f.agent().await);
    let delegated = f.delegated(&from).await;
    let target = f.own(&to).await;
    let make = |txn: &str| {
        let body = json!({"target_agent_id": to.id, "txn_id": txn});
        let (f, delegated) = (&f, &delegated);
        async move {
            let (status, made) = f.post("/v1/transaction-tokens", delegated, &body).await;
            assert_eq!(status, StatusCode::CREATED, "{made}");
            json!({"token": made["token"]})
        }
    };
    let path = "/v1/transaction-tokens/consume";
    let (status, used) = f.post(path, &target, &make("one").await).await;
    assert_eq!(status, StatusCode::OK, "{used}");
    assert_eq!(used["act"]["on_behalf_of"], f.user.to_string());
    let chain = json!(hearth_chain(&delegated));
    assert_eq!(used["act"]["delegation_chain"], chain);

    let waiting = make("two").await;
    f.change(&from, "delegation revoked");
    let (status, body) = f.post(path, &target, &waiting).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

fn hearth_chain(token: &str) -> Vec<String> {
    let claims = claims(token);
    vec![claims.sub, claims.act.unwrap().sub]
}

#[tokio::test]
async fn an_administrator_still_issues_aats_and_transaction_tokens() {
    let f = fixture().await;
    let (agent, other) = (f.agent().await, f.agent().await);
    let nameless = json!({"tools": tools(&["any"]), "scope": ["any"]});
    let (status, body) = f.post("/v1/aats", &f.admin_token, &nameless).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let mut named = nameless;
    named["agent_id"] = json!(agent.id);
    let (status, body) = f.post("/v1/aats", &f.admin_token, &named).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, seen) = f.validated(&f.admin_token, &text(&body, "aat")).await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    let request = json!({
        "requesting_agent_id": agent.id,
        "target_agent_id": other.id,
        "txn_id": "by-admin",
        "delegation_context": {"note": "x"},
    });
    let (status, body) = f
        .post("/v1/transaction-tokens", &f.admin_token, &request)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = json!({"token": body["token"]});
    let (status, body) = f
        .post("/v1/transaction-tokens/consume", &f.admin_token, &token)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["act"]["note"], "x");
}

#[tokio::test]
async fn one_call_counts_once_towards_the_request_limit() {
    const LIMIT: u64 = 10;
    const SIGN_IN_AND_ISSUE: u64 = 2;
    let h = common::TestHarness::server_with_agent_request_limit(LIMIT);
    let f = fixture_on(h.await.unwrap());
    for path in ["/v1/aats/derive", "/v1/aats/validate"] {
        let own = f.own(&f.agent().await).await;
        let aat = f.issued(&own, &[], &[]).await;
        let body = match path {
            "/v1/aats/derive" => json!({"parent_aat": aat, "tools": [], "scope": []}),
            _ => json!({"aat": aat}),
        };
        for n in SIGN_IN_AND_ISSUE..LIMIT {
            let (status, answer) = f.post(path, &own, &body).await;
            assert_eq!(status, StatusCode::OK, "{path}, request {n}: {answer}");
        }
        let (status, answer) = f.post(path, &own, &body).await;
        assert_ne!(status, StatusCode::OK, "{path}, above the limit: {answer}");
    }
}

#[tokio::test]
async fn an_agent_cannot_store_large_tokens() {
    let f = fixture().await;
    let agent = f.agent().await;
    let own = f.own(&agent).await;
    let long = "a".repeat(20_000);
    let aat = json!({"tools": [], "scope": [], "aud": long});
    let (status, body) = f.post("/v1/aats", &own, &aat).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    for txn_id in [String::new(), "a".repeat(257)] {
        let body = json!({"target_agent_id": agent.id, "txn_id": txn_id});
        let (status, body) = f.post("/v1/transaction-tokens", &own, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let body = json!({"target_agent_id": agent.id, "txn_id": "a".repeat(256)});
    let (status, body) = f.post("/v1/transaction-tokens", &own, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn an_agent_that_checks_an_aat_uses_its_own_requests() {
    const LIMIT: u64 = 10;
    let h = common::TestHarness::server_with_agent_request_limit(LIMIT);
    let f = fixture_on(h.await.unwrap());
    let status_of = |agent: &Agent| {
        let agent = f.h.identity().get_agent(&f.realm, &agent.id).unwrap();
        agent.unwrap().status()
    };
    for garbage in [false, true] {
        let (subject, caller) = (f.agent().await, f.agent().await);
        let aat = f.issued(&f.own(&subject).await, &[], &[]).await;
        let own = f.own(&caller).await;
        let sent = if garbage { "no-token" } else { &aat };
        let body = json!({"aat": sent});
        let mut last = StatusCode::OK;
        for _ in 0..LIMIT {
            last = f.post("/v1/aats/validate", &own, &body).await.0;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "garbage: {garbage}");
        assert_eq!(status_of(&caller), AgentStatus::Suspended);
        assert_eq!(status_of(&subject), AgentStatus::Active);
    }
}

#[tokio::test]
async fn an_aat_of_a_suspended_agent_makes_no_other() {
    let f = fixture().await;
    let (subject, caller) = (f.agent().await, f.agent().await);
    let aat = f.issued(&f.own(&subject).await, &[], &[]).await;
    let own = f.own(&caller).await;
    let body = json!({"parent_aat": aat, "tools": [], "scope": []});
    let (status, answer) = f.post("/v1/aats/derive", &own, &body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    f.h.identity()
        .suspend_agent(&f.realm, &subject.id, None)
        .unwrap();
    let (status, answer) = f.post("/v1/aats/derive", &own, &body).await;
    assert_ne!(status, StatusCode::OK, "{answer}");
}
