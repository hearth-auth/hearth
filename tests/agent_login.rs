use hearth_test_support::{approvals, common};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{AgentId, ClientId, Clock, FakeClock, RealmId, SystemClock, UserId};
use hearth::identity::{
    AgentLoginRequest, AgentOwner, AgentStatus, ClientCredentialsRequest, CreateAgentRequest,
    CreateUserRequest, IdentityError, SessionContext, TokenIntrospectionRequest,
    TokenIssuanceContext, UpdateUserRequest, UserStatus,
};
use hearth::rbac::{
    AssignRoleRequest, CreateRoleRequest, Permission, RoleId, Scope, ScopeSpec, Subject,
};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

struct Fixture {
    h: common::TestHarness,
    realm: RealmId,
    realm_name: String,
    admin: UserId,
    admin_token: String,
    http: reqwest::Client,
}

#[derive(Clone)]
struct Login {
    agent: AgentId,
    id: String,
    secret: String,
}

fn assign(h: &common::TestHarness, realm: &RealmId, user: &UserId, role: &RoleId) {
    h.rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
}

fn make_admin(h: &common::TestHarness, realm: &RealmId, user: &UserId) {
    let role = h
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .unwrap()
        .unwrap();
    assign(h, realm, user, &role.id);
}

fn user(h: &common::TestHarness, realm: &RealmId) -> UserId {
    h.identity()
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
        .clone()
}

async fn fixture() -> Fixture {
    fixture_on(common::TestHarness::server_with_agent_auth().await.unwrap())
}

fn fixture_on(h: common::TestHarness) -> Fixture {
    let realm = h.create_realm();
    let realm_name = h
        .identity()
        .get_realm(&realm)
        .unwrap()
        .unwrap()
        .name()
        .to_string();
    h.rbac().seed_realm(&realm).unwrap();
    h.rbac()
        .reconcile_scopes(
            &realm,
            &[
                ScopeSpec {
                    name: "docs:read".into(),
                    permissions: Some(vec!["docs.view".into()]),
                },
                ScopeSpec {
                    name: "operations".into(),
                    permissions: Some(vec!["hearth.realm.admin".into()]),
                },
            ],
        )
        .unwrap();
    let admin = user(&h, &realm);
    make_admin(&h, &realm, &admin);
    let admin_token = common::user_token_pair(h.identity(), &realm, &admin)
        .access_token()
        .to_string();
    Fixture {
        h,
        realm,
        realm_name,
        admin,
        admin_token,
        http: reqwest::Client::new(),
    }
}

impl Fixture {
    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.h.base_url().unwrap()))
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string());
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(method, path, &self.admin_token, body).await
    }

    async fn token(&self, form: &[(&str, &str)]) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!(
                "{}/realms/{}/token",
                self.h.base_url().unwrap(),
                self.realm_name
            ))
            .form(form)
            .send()
            .await
            .unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
    }

    async fn sign_in(&self, login: &Login, scope: Option<&str>) -> (StatusCode, Value) {
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", login.id.as_str()),
            ("client_secret", login.secret.as_str()),
        ];
        form.extend(scope.map(|s| ("scope", s)));
        self.token(&form).await
    }

    async fn exchange(&self, login: &Login, subject: &str) -> (StatusCode, Value) {
        let exchanger = login.id.parse().unwrap();
        common::list_exchanger(self.h.identity(), &self.realm, subject, &exchanger);
        self.token(&[
            ("grant_type", EXCHANGE),
            ("client_id", &login.id),
            ("client_secret", &login.secret),
            ("subject_token", subject),
            ("subject_token_type", ACCESS),
        ])
        .await
    }

    async fn create(&self, extra: Value) -> Value {
        let mut body = json!({
            "display_name": "Reader",
            "owner_type": "user",
            "owner_id": self.admin.as_uuid().to_string(),
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, body) = self.admin(Method::POST, "/v1/agents", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    async fn agent(&self, scopes: &[&str]) -> Login {
        self.agent_with(json!({ "scopes": scopes })).await
    }

    async fn agent_with(&self, extra: Value) -> Login {
        let body = self.create(extra).await;
        Login {
            agent: body["id"].as_str().unwrap().parse().unwrap(),
            id: body["login"]["client_id"].as_str().unwrap().to_string(),
            secret: body["login"]["client_secret"].as_str().unwrap().to_string(),
        }
    }

    async fn transition(&self, login: &Login, action: &str) {
        let path = format!("/v1/agents/{}/{action}", login.id);
        let (status, body) = self.admin(Method::POST, &path, None).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
    }

    fn accepted(&self, token: &str) -> bool {
        match self.h.identity().validate_token(&self.realm, token) {
            Ok(_) => true,
            Err(IdentityError::InvalidToken) => false,
            Err(e) => panic!("unexpected error {e:?}"),
        }
    }

    fn subject_token(&self) -> String {
        let user = user(&self.h, &self.realm);
        let role = self
            .h
            .rbac()
            .create_role(
                &self.realm,
                &CreateRoleRequest {
                    name: format!("reader-{}", uuid::Uuid::new_v4()),
                    permissions: vec![Permission::new("docs.view").unwrap()],
                    ..CreateRoleRequest::default()
                },
            )
            .unwrap();
        assign(&self.h, &self.realm, &user, &role.id);
        let identity = self.h.identity();
        let session = identity
            .create_session(&self.realm, &user, &SessionContext::default())
            .unwrap();
        identity
            .issue_tokens_with_context(
                &self.realm,
                &user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(common::issuing_app(identity, &self.realm)),
                    granted_scopes: std::iter::once("docs:read".to_string()).collect(),
                    ..TokenIssuanceContext::default()
                },
            )
            .unwrap()
            .access_token()
            .to_string()
    }
}

fn access(body: &Value) -> &str {
    body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{body}"))
}

fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn key() -> (Ed25519KeyPair, Value) {
    let doc = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": x, "alg": "EdDSA", "use": "sig"}]});
    (pair, jwks)
}

fn assertion(f: &Fixture, pair: &Ed25519KeyPair, client_id: &str) -> String {
    let issuer =
        f.h.identity()
            .realm_oidc_discovery(&f.realm)
            .unwrap()
            .issuer;
    let now = f.h.clock_arc().now().as_micros() / 1_000_000;
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(json!({"alg": "EdDSA", "typ": "JWT", "kid": "k1"}).to_string()),
        URL_SAFE_NO_PAD.encode(
            json!({
                "iss": client_id, "sub": client_id, "aud": issuer,
                "iat": now, "exp": now + 60, "jti": uuid::Uuid::new_v4().to_string(),
            })
            .to_string()
        ),
    );
    let signature = URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()).as_ref());
    format!("{input}.{signature}")
}

async fn sign_in_with_key(
    f: &Fixture,
    pair: &Ed25519KeyPair,
    client_id: &str,
) -> (StatusCode, Value) {
    let assertion = assertion(f, pair, client_id);
    f.token(&[
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("scope", "docs:read"),
        (
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ),
        ("client_assertion", &assertion),
    ])
    .await
}

#[tokio::test]
async fn an_agent_signs_in_with_the_secret_of_its_login() {
    let f = fixture().await;
    let login = f.agent(&["docs:read"]).await;
    assert_eq!(login.id, login.agent.as_uuid().to_string());

    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = claims(access(&body));
    assert_eq!(token["sub"], format!("client_{}", login.id));
    assert_eq!(token["scope"], "docs:read");
    assert!(f.accepted(access(&body)));

    let path = format!("/v1/agents/{}/login", login.id);
    let (status, body) = f.admin(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "client_id": login.id,
            "authentication": "client_secret",
            "scopes": ["docs:read"],
            "token_exchange_clients": [],
            "dpop_bound_access_tokens": false,
        })
    );
}

#[tokio::test]
async fn an_agent_gets_only_its_listed_scopes() {
    let f = fixture().await;
    let reader = f.agent(&["docs:read"]).await;
    let nothing = f.agent(&[]).await;
    for (login, scope) in [
        (&reader, "operations"),
        (&reader, "docs:read operations"),
        (&reader, "openid"),
        (&reader, "docs.view"),
        (&nothing, "docs:read"),
        (&nothing, "openid"),
    ] {
        let (status, body) = f.sign_in(login, Some(scope)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{scope}: {body}");
        assert_eq!(body["error"], "invalid_scope", "{scope}: {body}");
    }

    let (status, body) = f.sign_in(&nothing, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = claims(access(&body));
    assert_eq!(token.get("scope").and_then(Value::as_str).unwrap_or(""), "");

    let path = format!("/v1/agents/{}/login", nothing.id);
    let (status, body) = f
        .admin(Method::PATCH, &path, Some(json!({"scopes": ["docs:read"]})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f.sign_in(&nothing, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn an_agents_own_token_never_carries_roles_or_permissions() {
    let f = fixture().await;
    let login = f.agent(&["operations"]).await;
    make_admin(&f.h, &f.realm, &UserId::new(*login.agent.as_uuid()));

    let (status, body) = f.sign_in(&login, Some("operations")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = claims(access(&body));
    for claim in ["roles", "permissions", "groups"] {
        let value = token.get(claim).cloned().unwrap_or(json!([]));
        assert_eq!(value, json!([]), "{claim}");
    }
    for path in ["/v1/agents", "/admin/users"] {
        let (status, _) = f.call(Method::GET, path, access(&body), None).await;
        assert!(
            status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
            "{path}: {status}"
        );
    }
}

#[tokio::test]
async fn suspend_and_revoke_stop_the_login_and_its_tokens() {
    let f = fixture().await;
    for action in ["suspend", "revoke"] {
        let login = f.agent(&["docs:read"]).await;
        let (_, body) = f.sign_in(&login, Some("docs:read")).await;
        let token = access(&body).to_string();
        assert!(f.accepted(&token), "control");

        f.transition(&login, action).await;
        let (status, body) = f.sign_in(&login, Some("docs:read")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}: {body}");
        assert_eq!(body["error"], "invalid_client", "{action}: {body}");
        assert!(!f.accepted(&token), "{action}");
        let (status, body) = f.exchange(&login, &f.subject_token()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}: {body}");
    }
}

#[tokio::test]
async fn a_new_secret_ends_the_old_one_and_a_deleted_agent_has_no_login() {
    let f = fixture().await;
    let mut login = f.agent(&["docs:read"]).await;
    let path = format!("/v1/agents/{}/login/secret", login.id);
    let (status, body) = f.admin(Method::POST, &path, None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        f.sign_in(&login, Some("docs:read")).await.0,
        StatusCode::UNAUTHORIZED
    );
    login.secret = body["client_secret"].as_str().unwrap().to_string();
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, _) = f
        .admin(Method::DELETE, &format!("/v1/agents/{}", login.id), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        f.sign_in(&login, Some("docs:read")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(!f.accepted(access(&body)));

    let login = f.agent(&[]).await;
    f.transition(&login, "revoke").await;
    let path = format!("/v1/agents/{}/login/secret", login.id);
    let (status, body) = f.admin(Method::POST, &path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn an_agent_without_a_login_gets_one_with_a_new_secret() {
    let f = fixture().await;
    let mut login = f.agent(&["docs:read"]).await;
    f.h.storage()
        .delete(&f.realm, format!("oauth:client:{}", login.id).as_bytes())
        .unwrap();
    assert!(
        f.h.identity()
            .get_client(&f.realm, &ClientId::new(*login.agent.as_uuid()))
            .unwrap()
            .is_none(),
        "control: the login is gone"
    );

    let path = format!("/v1/agents/{}/login/secret", login.id);
    let (status, body) = f.admin(Method::POST, &path, None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["scopes"], json!([]));
    login.secret = body["client_secret"].as_str().unwrap().to_string();
    let (status, body) = f.sign_in(&login, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn an_agent_signs_in_with_a_key_instead_of_a_secret() {
    let f = fixture().await;
    let (pair, jwks) = key();
    let body = f
        .create(json!({"scopes": ["docs:read"], "jwks": jwks}))
        .await;
    assert_eq!(body["login"]["authentication"], "private_key_jwt");
    assert!(body["login"].get("client_secret").is_none(), "{body}");
    let id = body["login"]["client_id"].as_str().unwrap();
    let (status, body) = sign_in_with_key(&f, &pair, id).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let path = format!("/v1/agents/{id}/login/secret");
    let (status, _) = f.admin(Method::POST, &path, None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = sign_in_with_key(&f, &pair, id).await;
    assert_ne!(status, StatusCode::OK, "the secret ends the key: {body}");

    let login = f.agent(&["docs:read"]).await;
    let (pair, jwks) = key();
    let path = format!("/v1/agents/{}/login", login.id);
    let (status, body) = f
        .admin(Method::PATCH, &path, Some(json!({"jwks": jwks})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the key ends the secret");
    let (status, body) = sign_in_with_key(&f, &pair, &login.id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn an_agents_depth_and_status_apply_to_an_exchange() {
    let f = fixture().await;
    let first = f.agent(&["docs:read"]).await;
    let second = f.agent(&["docs:read"]).await;

    let (status, body) = f.exchange(&first, &f.subject_token()).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
    let delegated = access(&body).to_string();
    assert_eq!(claims(&delegated)["act"]["sub"], first.id);

    let (status, body) = f.exchange(&second, &delegated).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "depth 1: {body}");

    let deeper = f.agent_with(json!({"max_delegation_depth": 2})).await;
    let app = f.agent_with(json!({"max_delegation_depth": 2})).await;
    let (_, body) = f.exchange(&deeper, &f.subject_token()).await;
    let chain = access(&body).to_string();
    let (status, body) = f.exchange(&app, &chain).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
    f.transition(&deeper, "suspend").await;
    let (status, body) = f.exchange(&app, &chain).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "suspended in chain: {body}"
    );
}

#[tokio::test]
async fn app_routes_do_not_change_an_agents_login() {
    let f = fixture().await;
    let login = f.agent(&["docs:read"]).await;
    let path = format!("/admin/applications/{}", login.id);
    let calls = [
        (
            Method::PATCH,
            path.clone(),
            Some(json!({"client_name": "Taken over"})),
        ),
        (Method::POST, format!("{path}/regenerate-secret"), None),
        (Method::DELETE, path.clone(), None),
    ];
    for (method, path, body) in calls {
        let (status, body) = f.admin(method.clone(), &path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}: {body}");
    }
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f.sign_in(&login, Some("operations")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn only_authenticated_requests_count_toward_automatic_suspension() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    let owner = user(&h, &realm);
    let created = h
        .identity()
        .create_agent_with_login(
            &realm,
            &CreateAgentRequest {
                display_name: "Busy".into(),
                description: None,
                owner: AgentOwner::User(owner),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            &AgentLoginRequest::default(),
            None,
        )
        .unwrap();
    let request = |secret: &str| {
        h.identity().client_credentials_token(
            &realm,
            &ClientCredentialsRequest {
                client_id: created.login.client_id().clone(),
                client_secret: Some(secret.to_string()),
                scope: None,
                resource: None,
                dpop_jkt: None,
                client_assertion: None,
                client_assertion_type: None,
            },
        )
    };
    let status = || {
        h.identity()
            .get_agent(&realm, created.agent.id())
            .unwrap()
            .unwrap()
            .status()
    };
    let secret = created.client_secret.as_ref().unwrap().expose();
    for _ in 0..1_100 {
        assert!(matches!(
            request("wrong"),
            Err(IdentityError::InvalidClientSecret)
        ));
    }
    assert_eq!(status(), AgentStatus::Active);
    for n in 0..1_000 {
        request(secret).unwrap_or_else(|e| panic!("request {n}: {e:?}"));
    }
    assert!(matches!(
        request(secret),
        Err(IdentityError::AgentRateLimitExceeded)
    ));
    assert_eq!(status(), AgentStatus::Suspended);
    assert_suspended_once_by_its_rate(&h, &realm, created.agent.id());
    assert!(matches!(
        request(secret),
        Err(IdentityError::InvalidClientSecret)
    ));
}

fn assert_suspended_once_by_its_rate(h: &common::TestHarness, realm: &RealmId, agent: &AgentId) {
    let events = h
        .audit()
        .query(&AuditQuery {
            action: Some(AuditAction::AgentSuspended),
            ..AuditQuery::for_realm(realm.clone())
        })
        .unwrap();
    assert_eq!(events.len(), 1, "one suspension, one event");
    assert_eq!(events[0].resource_id, agent.as_uuid().to_string());
    assert_eq!(events[0].actor, "system");
    let signal = events[0].metadata.as_ref().and_then(|m| m.get("signal"));
    assert_eq!(signal.and_then(Value::as_str), Some("agent_rate_limit"));
}

#[tokio::test]
async fn too_many_tool_calls_suspend_an_agent_on_default_limits_until_an_admin_lifts_it() {
    let f = fixture().await;
    let login = f.agent(&["docs:read"]).await;
    let (_, body) = f.sign_in(&login, Some("docs:read")).await;
    let token = access(&body);
    let call = |token: String| {
        let f = &f;
        async move {
            f.call(
                Method::POST,
                "/v1/tools/invoke",
                &token,
                Some(json!({"tool": "docs.search"})),
            )
            .await
        }
    };

    let mut calls = 0;
    let mut shaped = 0;
    let mut pace = tokio::time::interval(std::time::Duration::from_millis(9));
    let refused = loop {
        if calls > 150 {
            pace.tick().await;
        }
        let (status, body) = call(token.to_string()).await;
        if body["limiter"] == "shaper" {
            shaped += 1;
            continue;
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            break body;
        }
        assert_eq!(body["error"], "tool_access_denied", "{status}: {body}");
        calls += 1;
        assert!(calls <= 1_000, "the agent was never suspended");
    };
    assert_eq!(calls, 999, "the sign-in is the first of the 1,000 requests");
    assert!(shaped > 0, "the request limiter refused some, uncounted");
    assert_eq!(refused["error"], "agent_rate_limit_exceeded");
    assert_suspended_once_by_its_rate(&f.h, &f.realm, &login.agent);

    let status = loop {
        pace.tick().await;
        let (status, body) = call(token.to_string()).await;
        if body["limiter"] != "shaper" {
            break status;
        }
    };
    assert_eq!(status, StatusCode::UNAUTHORIZED, "its token ended");
    let mut sign_in = async |scope| loop {
        pace.tick().await;
        let (status, body) = f.sign_in(&login, scope).await;
        if body["limiter"] != "shaper" {
            break (status, body);
        }
    };
    let (status, _) = sign_in(None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_suspended_once_by_its_rate(&f.h, &f.realm, &login.agent);

    let reactivate = format!("/v1/agents/{}/reactivate", login.id);
    let mut admin_pace = tokio::time::interval(std::time::Duration::from_millis(9));
    let (status, body) = loop {
        admin_pace.tick().await;
        let (status, body) = f.admin(Method::POST, &reactivate, None).await;
        if body["limiter"] != "shaper" {
            break (status, body);
        }
    };
    assert_eq!(status, StatusCode::OK, "reactivate: {body}");
    let (status, body) = sign_in(Some("docs:read")).await;
    assert_eq!(body["error_code"], "agent_not_ready", "{status}: {body}");
    let request = hearth::identity::IssueAatRequest {
        agent_id: login.agent.clone(),
        aud: None,
        tools: vec![],
        scope: vec![],
        expires_in_secs: None,
    };
    let counted = f.h.identity().issue_aat(&f.realm, &request).map(drop);
    assert!(
        matches!(counted, Err(IdentityError::AgentNotReady { .. })),
        "the count starts again: {counted:?}"
    );
}

#[tokio::test]
async fn every_path_that_serves_an_agent_counts() {
    use hearth::identity::{
        CreateApprovalRequestInput, CreateTransactionTokenRequest, DeriveAatRequest,
        IssueAatRequest,
    };

    let f = fixture().await;
    let id = f.h.identity();
    for path in [
        "aat",
        "derive",
        "validate",
        "approval",
        "transaction",
        "consume",
    ] {
        let agent = f.agent(&[]).await.agent;
        let other = f.agent(&[]).await.agent;
        let aat = || {
            id.issue_aat(
                &f.realm,
                &IssueAatRequest {
                    agent_id: agent.clone(),
                    aud: None,
                    tools: vec![],
                    scope: vec![],
                    expires_in_secs: None,
                },
            )
        };
        let transaction = |from: &AgentId, to: &AgentId| {
            id.issue_transaction_token(
                &f.realm,
                &CreateTransactionTokenRequest {
                    txn_id: uuid::Uuid::new_v4().to_string(),
                    requesting_agent_id: from.clone(),
                    target_agent_id: to.clone(),
                    delegation_context: None,
                },
            )
        };
        let first = aat().unwrap().aat;
        let permission = "tool.t.invoke_with_approval";
        let user = approvals::user_with(id, f.h.rbac(), &f.realm, permission);
        let request = || -> Result<(), IdentityError> {
            match path {
                "aat" => aat().map(drop),
                "derive" => id
                    .derive_aat(
                        &f.realm,
                        &DeriveAatRequest {
                            parent_aat: first.clone(),
                            aud: None,
                            tools: vec![],
                            scope: vec![],
                            expires_in_secs: None,
                        },
                    )
                    .map(drop),
                "validate" => id.validate_aat(&f.realm, &first, None).map(drop),
                "approval" => {
                    let input = CreateApprovalRequestInput {
                        call: approvals::call("t"),
                        context: None,
                        expires_in_secs: None,
                    };
                    let claims = approvals::delegated_claims(&f.realm, &user, &agent, permission);
                    id.create_approval_request(&f.realm, &claims, &input)
                        .map(drop)
                }
                "transaction" => transaction(&agent, &other).map(drop),
                _ => {
                    let token = transaction(&other, &agent)?.token;
                    id.consume_transaction_token(&f.realm, &token).map(drop)
                }
            }
        };
        for n in 1..1_000 {
            request().unwrap_or_else(|e| panic!("{path} {n}: {e:?}"));
        }
        assert!(
            matches!(request(), Err(IdentityError::AgentRateLimitExceeded)),
            "{path}"
        );
    }
}

#[tokio::test]
async fn no_agent_signs_in_while_agents_are_switched_off() {
    let f = fixture_on(
        common::TestHarness::server_with_agents_switched_off()
            .await
            .unwrap(),
    );
    let owner = user(&f.h, &f.realm);
    let created =
        f.h.identity()
            .create_agent_with_login(
                &f.realm,
                &CreateAgentRequest {
                    display_name: "Switched off".into(),
                    description: None,
                    owner: AgentOwner::User(owner.clone()),
                    capabilities: vec![],
                    max_delegation_depth: 1,
                    endpoint_url: None,
                },
                &AgentLoginRequest::default(),
                None,
            )
            .unwrap();
    let login = Login {
        agent: created.agent.id().clone(),
        id: created.agent.id().as_uuid().to_string(),
        secret: created.client_secret.unwrap().expose().to_string(),
    };
    let refusals = || {
        f.h.audit()
            .query(&AuditQuery {
                action: Some(AuditAction::LoginFailed),
                ..AuditQuery::for_realm(f.realm.clone())
            })
            .unwrap()
            .into_iter()
            .filter(|e| e.resource_id == login.id)
            .count()
    };
    let subject = common::user_token_pair(f.h.identity(), &f.realm, &owner);

    for answer in [
        f.sign_in(&login, None).await,
        f.exchange(&login, subject.access_token()).await,
    ] {
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{}", answer.1);
        assert_eq!(answer.1["error"], "invalid_client");
        assert!(!answer.1.to_string().contains("agent"), "{}", answer.1);
    }
    assert_eq!(refusals(), 2);

    let wrong = Login {
        secret: "wrong".into(),
        ..login.clone()
    };
    let (_, wrong_answer) = f.sign_in(&wrong, None).await;
    let (_, right_answer) = f.sign_in(&login, None).await;
    assert_eq!(wrong_answer, right_answer, "the answer names no reason");
    assert_eq!(refusals(), 3, "an unproven login writes no event");
}

#[tokio::test]
async fn a_cut_off_ends_every_token_of_the_agent_everywhere() {
    for action in [
        "suspend",
        "revoke",
        "delete",
        "suspend and reactivate",
        "disable the owner",
        "disable and enable the owner",
    ] {
        let f = fixture().await;
        let id = f.h.identity();
        let depth = json!({"scopes": ["docs:read"], "max_delegation_depth": 3});
        let owner = user(&f.h, &f.realm);
        let mut fields = depth.clone();
        fields["owner_id"] = json!(owner.as_uuid().to_string());
        let cut = f.agent_with(fields).await;
        let last = f.agent_with(depth.clone()).await;
        let next = f.agent_with(json!({"max_delegation_depth": 3})).await;
        let (_, own) = f.sign_in(&cut, Some("docs:read")).await;
        let (_, delegated) = f.exchange(&cut, &f.subject_token()).await;
        let (_, chained) = f.exchange(&last, access(&delegated)).await;
        let onward = next.id.parse().unwrap();
        common::list_exchanger(id, &f.realm, access(&delegated), &onward);
        let tokens = [
            ("own", access(&own)),
            ("delegated", access(&delegated)),
            ("first in a chain", access(&chained)),
        ];
        let serve = |place: &'static str, token: String| {
            let (f, next) = (&f, &next);
            async move {
                match place {
                    "validation" => f.accepted(&token),
                    "introspection" => {
                        let request = TokenIntrospectionRequest {
                            token,
                            token_type_hint: None,
                            introspecting_client_id: None,
                        };
                        id.introspect_token(&f.realm, &request).unwrap().active
                    }
                    "userinfo" => {
                        let (status, _) = f.call(Method::GET, "/userinfo", &token, None).await;
                        status != StatusCode::UNAUTHORIZED
                    }
                    "tool call" => {
                        let body = Some(json!({"tool": "read"}));
                        let (status, _) =
                            f.call(Method::POST, "/v1/tools/invoke", &token, body).await;
                        status != StatusCode::UNAUTHORIZED
                    }
                    _ => f.exchange(next, &token).await.0 == StatusCode::OK,
                }
            }
        };
        let places = ["validation", "introspection", "tool call"];
        let for_a_user = ["userinfo", "exchange"];
        for (kind, token) in tokens {
            for place in places.iter().chain(&for_a_user) {
                if kind == "own" && for_a_user.contains(place) {
                    continue;
                }
                assert!(
                    serve(place, token.to_string()).await,
                    "control: {kind} {place}"
                );
            }
        }
        match action {
            "delete" => {
                let path = format!("/v1/agents/{}", cut.id);
                let (status, _) = f.admin(Method::DELETE, &path, None).await;
                assert_eq!(status, StatusCode::NO_CONTENT);
            }
            "suspend and reactivate" => {
                f.transition(&cut, "suspend").await;
                f.transition(&cut, "reactivate").await;
            }
            "disable the owner" => set_status(&f, &owner, UserStatus::Disabled),
            "disable and enable the owner" => {
                set_status(&f, &owner, UserStatus::Disabled);
                set_status(&f, &owner, UserStatus::Active);
            }
            _ => f.transition(&cut, action).await,
        }
        for (kind, token) in tokens {
            for place in places.iter().chain(&for_a_user) {
                assert!(
                    !serve(place, token.to_string()).await,
                    "{action}: {kind} {place}"
                );
            }
        }
    }
}

const SECOND: i64 = 1_000_000;

async fn fixture_with_clock() -> (Fixture, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let h = common::TestHarness::server_with_agent_auth_and_clock(clock.clone())
        .await
        .unwrap();
    (fixture_on(h), clock)
}

#[tokio::test]
async fn a_stopped_agent_is_refused_whatever_the_time_in_its_token() {
    for action in ["suspend", "revoke"] {
        let (f, clock) = fixture_with_clock().await;
        let login = f.agent(&["docs:read"]).await;
        clock.advance(600 * SECOND);
        let (_, own) = f.sign_in(&login, Some("docs:read")).await;
        let (_, delegated) = f.exchange(&login, &f.subject_token()).await;
        let tokens = [access(&own), access(&delegated)];
        clock.advance(-600 * SECOND);
        f.transition(&login, action).await;
        clock.advance(600 * SECOND);
        assert!(tokens.iter().all(|t| !f.accepted(t)), "{action}");
    }
}

#[tokio::test]
async fn a_token_from_a_node_that_runs_ahead_stays_dead_after_a_reactivation() {
    let (f, clock) = fixture_with_clock().await;
    let login = f.agent(&["docs:read"]).await;
    let subject = f.subject_token();
    clock.advance(30 * SECOND);
    let (_, own) = f.sign_in(&login, Some("docs:read")).await;
    let (_, delegated) = f.exchange(&login, &subject).await;
    let old = [access(&own), access(&delegated)];
    assert!(old.iter().all(|t| f.accepted(t)), "control");
    clock.advance(-30 * SECOND);
    f.transition(&login, "suspend").await;
    clock.advance(10 * SECOND);
    f.transition(&login, "reactivate").await;
    assert!(old.iter().all(|t| !f.accepted(t)));

    let sign_in = [
        ("grant_type", "client_credentials"),
        ("client_id", &login.id),
        ("client_secret", &login.secret),
    ];
    let exchange = [
        ("grant_type", EXCHANGE),
        ("client_id", &login.id),
        ("client_secret", &login.secret),
        ("subject_token", &subject),
        ("subject_token_type", ACCESS),
    ];
    let url = format!("{}/realms/{}/token", f.h.base_url().unwrap(), f.realm_name);
    for form in [&sign_in[..], &exchange[..]] {
        let response = f.http.post(&url).form(form).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "51");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "temporarily_unavailable", "{body}");
        assert_eq!(body["error_code"], "agent_not_ready", "{body}");
    }
    let wrong = [sign_in[0], sign_in[1], ("client_secret", "wrong")];
    let (status, body) = f.token(&wrong).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    clock.advance(50 * SECOND);
    let (status, body) = f.token(&sign_in).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    clock.advance(SECOND);
    let (status, own) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    let (status, delegated) = f.exchange(&login, &subject).await;
    assert_eq!(status, StatusCode::OK, "{delegated}");
    assert!(f.accepted(access(&own)) && f.accepted(access(&delegated)));
    assert!(old.iter().all(|t| !f.accepted(t)));
}

#[tokio::test]
async fn an_agent_is_ready_at_once_after_a_longer_suspension() {
    let (f, clock) = fixture_with_clock().await;
    let login = f.agent(&["docs:read"]).await;
    f.transition(&login, "suspend").await;
    clock.advance(61 * SECOND);
    f.transition(&login, "reactivate").await;
    let (status, own) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert!(f.accepted(access(&own)));
}

#[tokio::test]
async fn an_exchange_refuses_a_cut_off_actor_token() {
    let (f, clock) = fixture_with_clock().await;
    let login = f.agent(&["docs:read"]).await;
    let subject = f.subject_token();
    let exchanger = login.id.parse().unwrap();
    common::list_exchanger(f.h.identity(), &f.realm, &subject, &exchanger);
    let (_, before) = f.sign_in(&login, Some("docs:read")).await;
    f.transition(&login, "suspend").await;
    clock.advance(61 * SECOND);
    f.transition(&login, "reactivate").await;
    let (_, after) = f.sign_in(&login, Some("docs:read")).await;
    for (actor, expected) in [
        (access(&before), StatusCode::BAD_REQUEST),
        (access(&after), StatusCode::OK),
    ] {
        let (status, body) = f
            .token(&[
                ("grant_type", EXCHANGE),
                ("client_id", &login.id),
                ("client_secret", &login.secret),
                ("subject_token", &subject),
                ("subject_token_type", ACCESS),
                ("actor_token", actor),
                ("actor_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ])
            .await;
        assert_eq!(status, expected, "{body}");
        if status != StatusCode::OK {
            assert_eq!(body["error"], "invalid_grant", "{body}");
        }
    }
}

#[tokio::test]
async fn a_reactivated_agent_gets_no_aat_or_transaction_token_that_is_dead_at_once() {
    use hearth::identity::{CreateTransactionTokenRequest, IssueAatRequest};

    let (f, clock) = fixture_with_clock().await;
    let id = f.h.identity();
    let agent = f.agent(&[]).await.agent;
    let other = f.agent(&[]).await.agent;
    let aat = || {
        let request = IssueAatRequest {
            agent_id: agent.clone(),
            aud: None,
            tools: vec![],
            scope: vec![],
            expires_in_secs: None,
        };
        id.issue_aat(&f.realm, &request).map(drop)
    };
    let transaction = |from: &AgentId, to: &AgentId| {
        let request = CreateTransactionTokenRequest {
            txn_id: uuid::Uuid::new_v4().to_string(),
            requesting_agent_id: from.clone(),
            target_agent_id: to.clone(),
            delegation_context: None,
        };
        id.issue_transaction_token(&f.realm, &request).map(drop)
    };
    id.suspend_agent(&f.realm, &agent, None).unwrap();
    id.reactivate_agent(&f.realm, &agent, None).unwrap();
    for refused in [
        aat(),
        transaction(&agent, &other),
        transaction(&other, &agent),
    ] {
        assert!(
            matches!(refused, Err(IdentityError::AgentNotReady { .. })),
            "{refused:?}"
        );
    }
    clock.advance(61 * SECOND);
    aat().unwrap();
    transaction(&agent, &other).unwrap();
    transaction(&other, &agent).unwrap();
}

#[tokio::test]
async fn a_cut_off_ends_aats_and_transaction_tokens() {
    use hearth::identity::{CreateTransactionTokenRequest, IssueAatRequest};

    let f = fixture().await;
    let id = f.h.identity();
    let make = |agent: &AgentId, other: &AgentId| {
        let aat = id
            .issue_aat(
                &f.realm,
                &IssueAatRequest {
                    agent_id: agent.clone(),
                    aud: None,
                    tools: vec![],
                    scope: vec![],
                    expires_in_secs: None,
                },
            )
            .unwrap()
            .aat;
        let transaction = |from: &AgentId, to: &AgentId| {
            id.issue_transaction_token(
                &f.realm,
                &CreateTransactionTokenRequest {
                    txn_id: uuid::Uuid::new_v4().to_string(),
                    requesting_agent_id: from.clone(),
                    target_agent_id: to.clone(),
                    delegation_context: None,
                },
            )
            .unwrap()
            .token
        };
        (aat, [transaction(agent, other), transaction(other, agent)])
    };
    for reactivate in [false, true] {
        let agent = f.agent(&[]).await;
        let other = f.agent(&[]).await;
        let (aat, transactions) = make(&agent.agent, &other.agent);
        id.validate_aat(&f.realm, &aat, None).unwrap();
        for token in make(&agent.agent, &other.agent).1 {
            id.consume_transaction_token(&f.realm, &token).unwrap();
        }
        f.transition(&agent, "suspend").await;
        if reactivate {
            f.transition(&agent, "reactivate").await;
        }
        assert!(
            matches!(
                id.validate_aat(&f.realm, &aat, None),
                Err(IdentityError::AatRevoked | IdentityError::AgentRevoked)
            ),
            "reactivated: {reactivate}"
        );
        for token in transactions {
            assert!(
                matches!(
                    id.consume_transaction_token(&f.realm, &token),
                    Err(IdentityError::InvalidToken | IdentityError::AgentRevoked)
                ),
                "reactivated: {reactivate}"
            );
        }
    }
}

#[tokio::test]
async fn the_agents_own_row_decides_over_its_login() {
    let f = fixture().await;
    for action in ["suspend", "delete"] {
        let login = f.agent(&["docs:read"]).await;
        let key = format!("oauth:client:{}", login.id);
        let active =
            f.h.storage()
                .get(&f.realm, key.as_bytes())
                .unwrap()
                .unwrap();
        let path = format!("/v1/agents/{}", login.id);
        if action == "delete" {
            f.admin(Method::DELETE, &path, None).await;
        } else {
            f.transition(&login, action).await;
        }
        f.h.storage()
            .put(&f.realm, key.as_bytes(), &active)
            .unwrap();
        let (status, body) = f.sign_in(&login, Some("docs:read")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}: {body}");
        assert_eq!(body["error"], "invalid_client", "{action}: {body}");
        let (status, body) = f.exchange(&login, &f.subject_token()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{action}: {body}");

        let app = format!("/admin/applications/{}", login.id);
        let (status, body) = f.admin(Method::DELETE, &app, None).await;
        if action == "delete" {
            assert_eq!(status, StatusCode::NO_CONTENT, "a leftover login: {body}");
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }
}

#[tokio::test]
async fn deleting_an_agent_removes_its_old_key_rows() {
    let f = fixture().await;
    let login = f.agent(&[]).await;
    let key = format!("agt:cred:{}:old", login.id);
    f.h.storage()
        .put(&f.realm, key.as_bytes(), b"row of an old version")
        .unwrap();
    let path = format!("/v1/agents/{}", login.id);
    f.admin(Method::DELETE, &path, None).await;
    assert_eq!(f.h.storage().get(&f.realm, key.as_bytes()).unwrap(), None);
}

#[tokio::test]
async fn a_change_of_the_login_names_what_changed_and_who_did_it() {
    let f = fixture().await;
    let login = f.agent(&[]).await;
    let path = format!("/v1/agents/{}", login.id);
    let (_, jwks) = key();
    let changes = [
        (
            Method::PATCH,
            "",
            Some(json!({"display_name": "Renamed"})),
            None,
        ),
        (
            Method::PATCH,
            "/login",
            Some(json!({"scopes": ["docs:read"]})),
            Some(json!(["scopes"])),
        ),
        (
            Method::PATCH,
            "/login",
            Some(json!({"scopes": [], "jwks": jwks})),
            Some(json!(["scopes", "keys"])),
        ),
        (Method::POST, "/login/secret", None, Some(json!(["secret"]))),
    ];
    let mut expected = Vec::new();
    for (method, tail, body, changed) in changes {
        let (status, body) = f.admin(method, &format!("{path}{tail}"), body).await;
        assert!(status.is_success(), "{tail}: {body}");
        expected.push(changed);
    }
    let events =
        f.h.audit()
            .query(&AuditQuery {
                action: Some(AuditAction::AgentUpdated),
                ..AuditQuery::for_realm(f.realm.clone())
            })
            .unwrap();
    let mut seen: Vec<_> = events
        .iter()
        .map(|event| {
            assert_eq!(event.actor, f.admin.as_uuid().to_string());
            event
                .metadata
                .as_ref()
                .and_then(|m| m.get("changed"))
                .cloned()
        })
        .collect();
    let order = |v: &Option<Value>| format!("{v:?}");
    seen.sort_by_key(order);
    expected.sort_by_key(order);
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn a_scope_that_nothing_declares_is_refused() {
    let f = fixture().await;
    f.h.identity()
        .register_protected_resource(
            &f.realm,
            &hearth::identity::RegisterProtectedResourceRequest {
                resource_uri: "https://api.example.com".into(),
                display_name: "API".into(),
                scopes: vec!["api:read".into()],
                required_claims: vec![],
                introspection_client_id: None,
            },
        )
        .unwrap();
    let login = f.agent(&["docs:read", "openid", "api:read"]).await;
    let path = format!("/v1/agents/{}/login", login.id);
    for scope in ["docs:raed", "docs.view"] {
        let scopes = json!([scope]);
        let (status, body) = f
            .admin(Method::PATCH, &path, Some(json!({ "scopes": scopes })))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{scope}: {body}");
        let new = json!({
            "display_name": "Reader", "owner_type": "user",
            "owner_id": f.admin.as_uuid().to_string(), "scopes": scopes,
        });
        let (status, body) = f.admin(Method::POST, "/v1/agents", Some(new)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{scope}: {body}");
        assert!(body.to_string().contains(scope), "{body}");
    }
    let (status, body) = f
        .admin(Method::PATCH, &path, Some(json!({"jwks": null})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "nothing changed");
}

fn set_status(f: &Fixture, user: &UserId, status: UserStatus) {
    f.h.identity()
        .update_user(
            &f.realm,
            user,
            &UpdateUserRequest {
                status: Some(status),
                ..UpdateUserRequest::default()
            },
        )
        .unwrap();
}

fn active(f: &Fixture, token: &str) -> bool {
    f.h.identity()
        .introspect_token(
            &f.realm,
            &TokenIntrospectionRequest {
                token: token.to_string(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        )
        .unwrap()
        .active
}

async fn invoke_status(f: &Fixture, token: &str) -> StatusCode {
    let body = json!({"tool": "search", "action": "invoke"});
    f.call(Method::POST, "/v1/tools/invoke", token, Some(body))
        .await
        .0
}

#[tokio::test]
async fn an_agent_is_served_only_while_its_owner_is_active() {
    let (f, clock) = fixture_with_clock().await;
    let owner = user(&f.h, &f.realm);
    let fields = json!({"scopes": ["docs:read"], "owner_id": owner.as_uuid().to_string()});
    let login = f.agent_with(fields.clone()).await;
    let path = format!("/v1/agents/{}", login.id);
    let (_, own) = f.sign_in(&login, Some("docs:read")).await;
    let (_, delegated) = f.exchange(&login, &f.subject_token()).await;
    let tokens = [access(&own), access(&delegated)];
    assert!(tokens.iter().all(|t| active(&f, t)), "control");
    let userinfo = |token: &str| f.h.identity().userinfo(&f.realm, token).is_ok();
    assert!(userinfo(tokens[1]), "control");
    let served_answer = invoke_status(&f, tokens[1]).await;

    set_status(&f, &owner, UserStatus::Disabled);
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client", "{body}");
    let (status, body) = f.exchange(&login, &f.subject_token()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(tokens.iter().all(|t| !active(&f, t)), "introspection");
    assert!(!userinfo(tokens[1]), "userinfo");
    let (status, body) = f
        .call(
            Method::POST,
            "/v1/tools/invoke",
            tokens[1],
            Some(json!({"tool": "search", "action": "invoke"})),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let other = f.agent(&["docs:read"]).await;
    for token in tokens {
        let (status, body) = f.exchange(&other, token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "as subject: {body}");
        assert_eq!(body["error"], "invalid_grant", "as subject: {body}");
    }
    let (_, body) = f.admin(Method::GET, &path, None).await;
    assert_eq!(body["status"], "active", "{body}");
    assert_eq!(body["not_served_reason"], "owner_disabled", "{body}");
    let (_, body) = f.admin(Method::GET, "/v1/agents", None).await;
    let reasons: Vec<_> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a.get("not_served_reason"))
        .collect();
    assert_eq!(reasons, ["owner_disabled"], "{body}");
    let mut request = fields;
    request["display_name"] = "Second".into();
    request["owner_type"] = "user".into();
    let (status, body) = f.admin(Method::POST, "/v1/agents", Some(request)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a new agent: {body}");

    set_status(&f, &owner, UserStatus::Active);
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    clock.advance(61 * SECOND);
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(tokens.iter().all(|t| !active(&f, t)), "the old tokens");
    let subject = f.subject_token();
    let (status, delegated) = f.exchange(&login, &subject).await;
    assert_eq!(status, StatusCode::OK, "{delegated}");
    assert_eq!(invoke_status(&f, access(&delegated)).await, served_answer);
    let (_, body) = f.admin(Method::GET, &path, None).await;
    assert!(body.get("not_served_reason").is_none(), "{body}");
}

#[tokio::test]
async fn an_agent_gets_a_new_owner() {
    let (f, clock) = fixture_with_clock().await;
    let (old, new) = (user(&f.h, &f.realm), user(&f.h, &f.realm));
    let login = f
        .agent_with(json!({"scopes": ["docs:read"], "owner_id": old.as_uuid().to_string()}))
        .await;
    let path = format!("/v1/agents/{}", login.id);
    set_status(&f, &old, UserStatus::Disabled);
    let give = |id: &UserId| json!({"owner_type": "user", "owner_id": id.as_uuid().to_string()});

    let (status, body) = f
        .admin(
            Method::PATCH,
            &path,
            Some(json!({"owner_id": new.as_uuid().to_string()})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "half an owner: {body}");
    let (status, body) = f.admin(Method::PATCH, &path, Some(give(&old))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a disabled owner: {body}");
    let (status, body) = f.admin(Method::PATCH, &path, Some(give(&new))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["owner"]["id"], new.as_uuid().to_string(), "{body}");
    clock.advance(61 * SECOND);
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let events =
        f.h.audit()
            .query(&AuditQuery {
                action: Some(AuditAction::AgentUpdated),
                ..AuditQuery::for_realm(f.realm.clone())
            })
            .unwrap();
    assert_eq!(events.len(), 1, "one accepted change");
    let event = &events[0];
    assert_eq!(event.actor, f.admin.as_uuid().to_string());
    let metadata = event.metadata.as_ref().unwrap().to_string();
    for id in [&old, &new] {
        assert!(metadata.contains(&id.as_uuid().to_string()), "{metadata}");
    }

    f.h.identity().delete_user(&f.realm, &old).unwrap();
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "the old owner is gone: {body}");
    f.h.identity().delete_user(&f.realm, &new).unwrap();
    let (status, _) = f.admin(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "deleted with its owner");
}

#[tokio::test]
async fn an_agent_left_behind_by_its_deleted_owner_is_not_served() {
    let f = fixture().await;
    let owner = user(&f.h, &f.realm);
    let login = f
        .agent_with(json!({"scopes": ["docs:read"], "owner_id": owner.as_uuid().to_string()}))
        .await;
    f.h.storage()
        .delete(&f.realm, format!("usr:id:{}", owner.as_uuid()).as_bytes())
        .unwrap();
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let path = format!("/v1/agents/{}", login.id);
    let (_, body) = f.admin(Method::GET, &path, None).await;
    assert_eq!(body["not_served_reason"], "owner_deleted", "{body}");
}

#[tokio::test]
async fn suspending_an_organization_ends_the_tokens_of_its_agents() {
    use hearth::identity::{
        CreateOrganizationRequest, OrganizationStatus, UpdateOrganizationRequest,
    };

    let f = fixture().await;
    let request = CreateOrganizationRequest {
        name: "Org".into(),
        slug: "org".into(),
        ..CreateOrganizationRequest::default()
    };
    let identity = f.h.identity();
    let org = identity.create_organization(&f.realm, &request).unwrap();
    let owned = json!({
        "scopes": ["docs:read"], "owner_type": "organization",
        "owner_id": org.id().as_uuid().to_string(),
    });
    let login = f.agent_with(owned).await;
    let (_, own) = f.sign_in(&login, Some("docs:read")).await;
    let (_, delegated) = f.exchange(&login, &f.subject_token()).await;
    let tokens = [access(&own), access(&delegated)];
    assert!(tokens.iter().all(|t| f.accepted(t)), "control");
    let suspend = UpdateOrganizationRequest {
        status: Some(OrganizationStatus::Suspended),
        ..UpdateOrganizationRequest::default()
    };
    identity
        .update_organization(&f.realm, org.id(), &suspend)
        .unwrap();
    assert!(tokens.iter().all(|t| !f.accepted(t)));
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn disabling_the_owner_of_a_suspended_agent_keeps_its_tokens_refused() {
    let (f, clock) = fixture_with_clock().await;
    let owner = user(&f.h, &f.realm);
    let fields = json!({"scopes": ["docs:read"], "owner_id": owner.as_uuid().to_string()});
    let login = f.agent_with(fields).await;
    clock.advance(600 * SECOND);
    let (_, late) = f.sign_in(&login, Some("docs:read")).await;
    clock.advance(-600 * SECOND);
    f.transition(&login, "suspend").await;
    set_status(&f, &owner, UserStatus::Disabled);
    clock.advance(600 * SECOND);
    assert!(!f.accepted(access(&late)));
}

#[tokio::test]
async fn an_agent_lists_who_may_exchange_the_tokens_users_delegated_to_it() {
    let f = fixture().await;
    let extra = json!({"scopes": ["docs:read"], "max_delegation_depth": 3});
    let first = f.agent_with(extra.clone()).await;
    let second = f.agent_with(extra).await;
    let (status, body) = f.exchange(&first, &f.subject_token()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let delegated = access(&body).to_string();
    let onward = [
        ("grant_type", EXCHANGE),
        ("client_id", second.id.as_str()),
        ("client_secret", second.secret.as_str()),
        ("subject_token", delegated.as_str()),
        ("subject_token_type", ACCESS),
    ];
    let (status, body) = f.token(&onward).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unauthorized_client");

    let path = format!("/v1/agents/{}/login", first.id);
    let list = json!({"token_exchange_clients": [second.id]});
    let (status, body) = f.admin(Method::PATCH, &path, Some(list.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["token_exchange_clients"],
        list["token_exchange_clients"]
    );
    assert_eq!(body["scopes"], json!(["docs:read"]));
    let (status, body) = f.token(&onward).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn an_owner_who_waits_for_verification_counts_as_active() {
    let f = fixture().await;
    let owner = user(&f.h, &f.realm);
    set_status(&f, &owner, UserStatus::PendingVerification);
    let fields = json!({"scopes": ["docs:read"], "owner_id": owner.as_uuid().to_string()});
    let login = f.agent_with(fields).await;
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_token_without_a_cut_off_is_refused_when_the_owner_is_gone() {
    let f = fixture().await;
    let owner = user(&f.h, &f.realm);
    let fields = json!({"scopes": ["docs:read"], "owner_id": owner.as_uuid().to_string()});
    let login = f.agent_with(fields).await;
    let (_, body) = f.exchange(&login, &f.subject_token()).await;
    let delegated = access(&body);
    let path = "/v1/me/permissions";
    let (status, body) = f.call(Method::GET, path, delegated, None).await;
    assert_eq!(status, StatusCode::OK, "control: {body}");
    let row = format!("usr:id:{}", owner.as_uuid());
    f.h.storage().delete(&f.realm, row.as_bytes()).unwrap();
    let (status, body) = f.call(Method::GET, path, delegated, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

fn dpop_proof(f: &Fixture, pair: &Ed25519KeyPair, nonce: &str) -> String {
    let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    let header = json!({"alg": "EdDSA", "typ": "dpop+jwt",
        "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x}});
    let discovery = f.h.identity().realm_oidc_discovery(&f.realm).unwrap();
    let claims = json!({
        "htm": "POST",
        "htu": discovery.token_endpoint,
        "iat": f.h.clock_arc().now().as_secs(),
        "jti": uuid::Uuid::new_v4().to_string(),
        "nonce": nonce,
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = URL_SAFE_NO_PAD.encode(pair.sign(input.as_bytes()).as_ref());
    format!("{input}.{signature}")
}

async fn sign_in_with_proof(f: &Fixture, login: &Login) -> (StatusCode, Value) {
    let (pair, _) = key();
    let base = f.h.base_url().unwrap();
    let address = format!("{base}/realms/{}/token", f.realm_name);
    let send = |proof: String| {
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", login.id.as_str()),
            ("client_secret", login.secret.as_str()),
            ("scope", "docs:read"),
        ];
        let request = f.http.post(&address).header("DPoP", proof);
        request.form(&form).send()
    };
    let first = send(dpop_proof(f, &pair, "none")).await.unwrap();
    let nonce = first.headers()["DPoP-Nonce"].to_str().unwrap().to_string();
    let answer = send(dpop_proof(f, &pair, &nonce)).await.unwrap();
    let status = answer.status();
    (status, answer.json().await.unwrap_or_default())
}

#[tokio::test]
async fn an_agent_can_be_made_to_prove_its_key() {
    let f = fixture().await;
    let bound = json!({"scopes": ["docs:read"], "dpop_bound_access_tokens": true});
    let login = f.agent_with(bound).await;
    let path = format!("/v1/agents/{}/login", login.id);

    let (_, seen) = f.admin(Method::GET, &path, None).await;
    assert_eq!(seen["dpop_bound_access_tokens"], true, "{seen}");
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");
    let (status, body) = f.exchange(&login, &f.subject_token()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");

    let (status, body) = sign_in_with_proof(&f, &login).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    assert!(claims(access(&body))["cnf"]["jkt"].is_string());

    let off = json!({"dpop_bound_access_tokens": false});
    let (status, body) = f.admin(Method::PATCH, &path, Some(off)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dpop_bound_access_tokens"], false);
    let (status, body) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn an_agent_need_not_prove_its_key_unless_asked_to() {
    let f = fixture().await;
    let login = f.agent(&["docs:read"]).await;
    let path = format!("/v1/agents/{}/login", login.id);
    let (_, seen) = f.admin(Method::GET, &path, None).await;
    assert_eq!(seen["dpop_bound_access_tokens"], false, "{seen}");
    let (status, _) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::OK);

    let on = json!({"dpop_bound_access_tokens": true});
    let (status, body) = f.admin(Method::PATCH, &path, Some(on)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let scopes = json!({"scopes": ["docs:read"]});
    let (_, body) = f.admin(Method::PATCH, &path, Some(scopes)).await;
    assert_eq!(
        body["dpop_bound_access_tokens"], true,
        "another change keeps it"
    );
    let (status, _) = f.sign_in(&login, Some("docs:read")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let changed: Vec<String> =
        f.h.audit()
            .query(&AuditQuery {
                action: Some(AuditAction::AgentUpdated),
                ..AuditQuery::for_realm(f.realm.clone())
            })
            .unwrap()
            .iter()
            .map(|e| format!("{:?}", e.metadata))
            .collect();
    assert!(
        changed
            .iter()
            .any(|m| m.contains("dpop_bound_access_tokens")),
        "{changed:?}"
    );
}

#[tokio::test]
async fn the_server_sets_how_many_requests_an_agent_may_send() {
    let small = |config: &mut hearth::identity::IdentityConfig| {
        config.agent_requests_per_minute = 3;
    };
    let clock = Arc::new(SystemClock);
    let h = common::TestHarness::in_process_with_identity(small, clock);
    let h = h.await.unwrap();
    let realm = h.create_realm();
    let owner = user(&h, &realm);
    let request = CreateAgentRequest {
        display_name: "Busy".into(),
        description: None,
        owner: AgentOwner::User(owner),
        capabilities: vec![],
        max_delegation_depth: 1,
        endpoint_url: None,
    };
    let login = AgentLoginRequest::default();
    let id = h.identity();
    let created = id.create_agent_with_login(&realm, &request, &login, None);
    let created = created.unwrap();
    let secret = created.client_secret.as_ref().unwrap().expose();
    let sign_in = || {
        let request = ClientCredentialsRequest {
            client_id: created.login.client_id().clone(),
            client_secret: Some(secret.to_string()),
            scope: None,
            resource: None,
            dpop_jkt: None,
            client_assertion: None,
            client_assertion_type: None,
        };
        id.client_credentials_token(&realm, &request)
    };
    for n in 1..=3 {
        sign_in().unwrap_or_else(|e| panic!("request {n}: {e:?}"));
    }
    assert!(matches!(
        sign_in(),
        Err(IdentityError::AgentRateLimitExceeded)
    ));
    assert_suspended_once_by_its_rate(&h, &realm, created.agent.id());
}
