use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use hearth::core::{ClientId, Clock, FakeClock, RealmId, SystemClock, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AccessTokenAuthorization, ApplicationStatus, ClientTrustLevel, CreateApprovalRequestInput,
    CreateRealmRequest, CreateUserRequest, DcrPolicy, DecidePermissionRequest, IdentityError,
    RealmConfig, RegisterClientRequest, SessionContext, TokenIntrospectionRequest, ToolCall,
    UpdateClientRequest, UpdateRealmRequest,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{
    AssignRoleRequest, CreateRoleRequest, Permission, RoleId, Scope, ScopeBundle, ScopeSpec,
    Subject, UserPermissionGrant,
};
use hearth_test_support::common;
use reqwest::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [42; 32];
const VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";
const CALLBACK: &str = "https://app.example.com/cb";
const SEND_MAIL: &str = "tool.send_mail.invoke";
const READ_MAIL: &str = "tool.read_mail.invoke";
const SECRET: &str = "exchanger-secret-0123456789";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

fn code_in(response: &axum::response::Response, why: &str) -> String {
    let headers = response.headers();
    let target = match headers.get(header::REFRESH) {
        Some(refresh) => refresh.to_str().unwrap().split_once(";url=").unwrap().1,
        None => headers.get(header::LOCATION).expect(why).to_str().unwrap(),
    };
    let target = reqwest::Url::parse(target).expect(why);
    let code = target.query_pairs().find(|(k, _)| k == "code");
    code.expect(why).1.into_owned()
}

struct Fixture {
    h: common::TestHarness,
    pages: axum::Router,
    http: reqwest::Client,
    realm: RealmId,
    realm_name: String,
    user: UserId,
    role: RoleId,
    api: ClientId,
}

fn pages(h: &common::TestHarness) -> axum::Router {
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".into(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .unwrap();
    let data = tempfile::tempdir().unwrap().keep();
    let onboarding = OnboardingService::new(h.identity_arc(), h.rbac_arc(), Arc::new(email), data);
    web::router(
        WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(COOKIE_SECRET),
            None,
            h.clock_arc(),
        )
        .with_dev_mode(true)
        .with_agent_approval(true),
    )
}

fn change_config(h: &common::TestHarness, realm: &RealmId, change: impl FnOnce(&mut RealmConfig)) {
    let stored = h.identity().get_realm(realm).unwrap().unwrap();
    let mut config = stored.config().clone();
    change(&mut config);
    let update = UpdateRealmRequest {
        config: Some(config),
        ..UpdateRealmRequest::default()
    };
    h.identity().update_realm(realm, &update).unwrap();
}

fn define_scope(h: &common::TestHarness, realm: &RealmId, permissions: &[&str]) {
    let permissions: Vec<String> = permissions.iter().map(ToString::to_string).collect();
    let bundle = ScopeBundle {
        name: "mail:read".into(),
        display_name: "Read your mail".into(),
        description: None,
        permissions: permissions
            .iter()
            .map(|p| Permission::new(p).unwrap())
            .collect(),
    };
    change_config(h, realm, |config| config.scopes = vec![bundle]);
    let spec = ScopeSpec {
        name: "mail:read".into(),
        permissions: Some(permissions),
    };
    h.rbac().reconcile_scopes(realm, &[spec]).unwrap();
}

async fn fixture() -> Fixture {
    fixture_at(Arc::new(SystemClock)).await
}

async fn fixture_at(clock: Arc<dyn Clock>) -> Fixture {
    let h = common::TestHarness::server_with_agent_auth_and_clock(clock)
        .await
        .unwrap();
    let realm_name = format!("outside-{}", uuid::Uuid::new_v4());
    let config = RealmConfig {
        dcr_policy: Some(DcrPolicy::Open),
        ..RealmConfig::default()
    };
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: realm_name.clone(),
            config: Some(config),
        })
        .unwrap()
        .id()
        .clone();
    h.rbac().seed_realm(&realm).unwrap();
    define_scope(&h, &realm, &[READ_MAIL, "docs.view", "hearth.agents.admin"]);
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "alice@example.com".into(),
                display_name: "Alice".into(),
                attributes: BTreeMap::new(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    let role = CreateRoleRequest {
        name: "mail".into(),
        permissions: [
            "tool.read_mail.invoke",
            "tool.send_mail.invoke",
            "docs.view",
        ]
        .map(|p| Permission::new(p).unwrap())
        .to_vec(),
        ..CreateRoleRequest::default()
    };
    let role_id = h.rbac().create_role(&realm, &role).unwrap().id;
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role_id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    let agents_admin = h
        .rbac()
        .get_role_by_name(&realm, "hearth.agents.admin")
        .unwrap()
        .unwrap()
        .id;
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: agents_admin,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    let api = RegisterClientRequest {
        client_name: "api".into(),
        grant_types: vec!["client_credentials".into()],
        client_secret: Some(SECRET.into()),
        access_token_authorization: AccessTokenAuthorization::Introspection,
        trust_level: ClientTrustLevel::FirstParty,
        ..RegisterClientRequest::default()
    };
    let api = h.identity().register_client(&realm, &api).unwrap();
    let api = api.client_id().clone();
    Fixture {
        pages: pages(&h),
        h,
        http: reqwest::Client::new(),
        realm,
        realm_name,
        user,
        role: role_id,
        api,
    }
}

fn tag(parts: &[&[u8]]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&COOKIE_SECRET).unwrap();
    mac.update(&parts.join(&b'|'));
    data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes())
}

fn query(pairs: &[(&str, &str)]) -> String {
    reqwest::Url::parse_with_params("https://x.example.com/", pairs)
        .unwrap()
        .query()
        .unwrap()
        .to_string()
}

impl Fixture {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.h.base_url().unwrap())
    }

    async fn register(&self) -> Value {
        let response = self
            .http
            .post(self.url("/register"))
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .json(&json!({
                "client_name": "Outside agent",
                "redirect_uris": [CALLBACK],
                "grant_types": ["authorization_code", "refresh_token"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        response.json().await.unwrap()
    }

    async fn page(
        &self,
        request: axum::http::request::Builder,
        body: String,
    ) -> axum::response::Response {
        self.pages
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap()
    }

    async fn consent(&self, client_id: &str) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .unwrap();
        let (sid, rid) = (session.id().as_uuid(), self.realm.as_uuid());
        let signed = tag(&[sid.as_bytes(), rid.as_bytes()]);
        let cookie = format!("hearth_ui_session={sid}.{rid}.{signed}; hearth_ui_csrf=c");
        let challenge = data_encoding::BASE64URL_NOPAD.encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes()).as_ref(),
        );
        let authorize = query(&[
            ("client_id", client_id),
            ("redirect_uri", CALLBACK),
            ("response_type", "code"),
            ("scope", "mail:read"),
            ("state", "s"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let request = Request::get(format!("/ui/oauth/authorize?{authorize}"))
            .header(header::COOKIE, &cookie);
        let response = self.page(request, String::new()).await;
        let ticket = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()?.strip_prefix("hearth_ui_oauth_ticket="))
            .find_map(|v| v.split(['.', ';']).next())
            .map(str::to_string);
        let Some(ticket) = ticket else {
            return code_in(&response, "the user is asked, or agreed before");
        };
        let signed = tag(&[self.user.as_uuid().as_bytes(), ticket.as_bytes()]);
        let cookie = format!("{cookie}; hearth_ui_oauth_ticket={ticket}.{signed}");
        let request = Request::get("/ui/oauth/consent").header(header::COOKIE, &cookie);
        let shown = self.page(request, String::new()).await;
        let shown = to_bytes(shown.into_body(), 1024 * 1024).await.unwrap();
        let shown = String::from_utf8_lossy(&shown);
        assert!(shown.contains("mail:read"));
        assert!(shown.contains("Use the tool read_mail"), "{shown}");
        assert!(!shown.contains("send_mail"), "{shown}");
        let request = Request::post("/ui/oauth/consent")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let form = query(&[
            ("_csrf", "c"),
            ("ticket", &ticket),
            ("decision", "approve"),
            ("scope", "mail:read"),
        ]);
        let response = self.page(request, form).await;
        code_in(&response, "the user agreed")
    }

    async fn tokens(&self, form: &[(&str, &str)]) -> Value {
        let response = self
            .http
            .post(self.url(&format!("/realms/{}/token", self.realm_name)))
            .form(form)
            .send()
            .await
            .unwrap();
        response.json().await.unwrap()
    }

    async fn signed_in_app(&self) -> App {
        let app = self.register().await;
        let id = app["client_id"].as_str().unwrap();
        let secret = app["client_secret"].as_str().unwrap();
        self.signed_in(id, secret).await
    }

    async fn signed_in(&self, id: &str, secret: &str) -> App {
        let code = self.consent(id).await;
        let tokens = self
            .tokens(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", CALLBACK),
                ("code_verifier", VERIFIER),
                ("client_id", id),
                ("client_secret", secret),
            ])
            .await;
        App {
            id: id.parse().unwrap(),
            token: text(&tokens, "access_token"),
            refresh: text(&tokens, "refresh_token"),
            secret: secret.to_string(),
        }
    }

    async fn refreshed(&self, app: &App) -> Value {
        self.tokens(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &app.refresh),
            ("client_id", &app.id.as_uuid().to_string()),
            ("client_secret", &app.secret),
        ])
        .await
    }

    async fn delegated(&self, app: &App, trust_level: ClientTrustLevel) -> String {
        let id = self.h.identity();
        let service = id
            .register_client(
                &self.realm,
                &RegisterClientRequest {
                    client_name: "Tool runner".into(),
                    redirect_uris: vec!["https://runner.example.com/cb".into()],
                    client_secret: Some(SECRET.into()),
                    grant_types: vec![EXCHANGE.into()],
                    trust_level,
                    ..RegisterClientRequest::default()
                },
            )
            .unwrap()
            .client_id()
            .clone();
        id.update_client(
            &self.realm,
            &app.id,
            &UpdateClientRequest {
                token_exchange_clients: Some(vec![service.clone()]),
                ..UpdateClientRequest::default()
            },
        )
        .unwrap();
        let tokens = self
            .tokens(&[
                ("grant_type", EXCHANGE),
                ("client_id", &service.as_uuid().to_string()),
                ("client_secret", SECRET),
                ("subject_token", &app.token),
                ("subject_token_type", ACCESS),
            ])
            .await;
        text(&tokens, "access_token")
    }

    fn decides(&self, token: &str, permission: &str) -> bool {
        let request = DecidePermissionRequest {
            token: token.into(),
            permission: permission.into(),
            organization_id: None,
            resource: None,
        };
        self.h
            .identity()
            .decide_token_permission(&self.realm, &request)
            .unwrap()
            .allowed
    }

    fn introspected(&self, token: &str) -> Vec<String> {
        let request = TokenIntrospectionRequest {
            token: token.into(),
            token_type_hint: None,
            introspecting_client_id: Some(self.api.clone()),
        };
        self.h
            .identity()
            .introspect_token(&self.realm, &request)
            .unwrap()
            .permissions
    }

    fn change(&self, app: &App, change: &str) {
        let (id, rbac, realm) = (self.h.identity(), self.h.rbac(), &self.realm);
        match change {
            "consent withdrawn" => {
                let actor = hearth::audit::Actor::User(self.user.clone());
                id.revoke_consent(realm, &self.user, &app.id, &actor)
                    .unwrap();
            }
            "scope widened" => {
                let wider = [READ_MAIL, "docs.view", "hearth.agents.admin", SEND_MAIL];
                define_scope(&self.h, realm, &wider);
            }
            "scope changed" => define_scope(&self.h, realm, &["docs.view"]),
            "scope taken from the app" => {
                let update = UpdateClientRequest {
                    declared_scopes: Some(vec!["openid".into()]),
                    ..UpdateClientRequest::default()
                };
                id.update_client(realm, &app.id, &update).unwrap();
            }
            "role removed" => {
                let held = rbac.list_user_assignments(realm, &self.user).unwrap();
                let held = held.iter().find(|a| a.role_id == self.role).unwrap();
                rbac.unassign_role(realm, &held.id).unwrap();
            }
            _ => {
                let grant = UserPermissionGrant {
                    realm_id: realm.clone(),
                    user_id: self.user.clone(),
                    permission: Permission::new("tool.read_mail.deny").unwrap(),
                    scope: Scope::Realm,
                    granted_at: Timestamp::from_micros(0),
                    granted_by: None,
                };
                rbac.grant_user_permission(realm, &grant).unwrap();
            }
        }
    }

    async fn call(&self, token: &str, tool: &str) -> (StatusCode, Value) {
        let response = self
            .http
            .post(self.url("/v1/tools/invoke"))
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string())
            .json(&json!({"tool": tool}))
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }
}

struct App {
    id: ClientId,
    secret: String,
    token: String,
    refresh: String,
}

fn text(body: &Value, field: &str) -> String {
    let value = body[field].as_str();
    value.unwrap_or_else(|| panic!("{body}")).to_string()
}

fn permissions(token: &str) -> Vec<String> {
    let claims = hearth::identity::tokens::decode_claims_unverified(token).unwrap();
    assert!(claims.roles.is_empty() && claims.groups.is_empty());
    claims.permissions
}

#[tokio::test]
async fn an_outside_agent_calls_the_tools_that_the_user_agreed_to_and_no_other() {
    let f = fixture().await;
    let app = f.signed_in_app().await;
    let refreshed = text(&f.refreshed(&app).await, "access_token");
    let by_an_outside_service = f.delegated(&app, ClientTrustLevel::ThirdParty).await;
    let by_an_own_service = f.delegated(&app, ClientTrustLevel::FirstParty).await;
    for (what, token) in [
        ("own", &app.token),
        ("refreshed", &refreshed),
        ("exchanged by an outside service", &by_an_outside_service),
        ("exchanged by an own service", &by_an_own_service),
    ] {
        assert_eq!(permissions(token), [READ_MAIL], "{what}");
        assert_eq!(f.introspected(token), [READ_MAIL], "{what}");
        assert!(f.decides(token, READ_MAIL), "{what}");
        let (status, body) = f.call(token, "read_mail").await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        for hidden in ["tool.send_mail.invoke", "docs.view", "hearth.agents.admin"] {
            assert!(!f.decides(token, hidden), "{what}: {hidden}");
        }
        let (status, body) = f.call(token, "send_mail").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
        let hint = text(&body, "error_description");
        assert!(hint.contains("tool.send_mail.invoke"), "{hint}");
    }
}

#[tokio::test]
async fn an_outside_agent_loses_a_tool_with_what_gave_it() {
    for change in [
        "consent withdrawn",
        "scope changed",
        "scope taken from the app",
        "role removed",
        "tool denied",
    ] {
        let f = fixture().await;
        let app = f.signed_in_app().await;
        let delegated = f.delegated(&app, ClientTrustLevel::FirstParty).await;
        f.change(&app, change);
        for (what, token) in [("own", &app.token), ("exchanged", &delegated)] {
            assert!(!f.decides(token, READ_MAIL), "{change}, {what}");
            let shown = f.introspected(token);
            assert!(!shown.iter().any(|p| p == READ_MAIL), "{change}, {what}");
            let (status, body) = f.call(token, "read_mail").await;
            assert_ne!(status, StatusCode::OK, "{change}, {what}: {body}");
        }
        let refreshed = f.refreshed(&app).await;
        if let Some(token) = refreshed["access_token"].as_str() {
            assert!(
                !permissions(token).iter().any(|p| p == READ_MAIL),
                "{change}"
            );
        }
    }
}

#[tokio::test]
async fn a_wider_scope_gives_an_outside_agent_nothing_new_without_a_new_consent() {
    let f = fixture().await;
    let app = f.signed_in_app().await;
    let delegated = f.delegated(&app, ClientTrustLevel::FirstParty).await;
    f.change(&app, "scope widened");
    let refreshed = f.refreshed(&app).await;
    assert_eq!(refreshed["error"], "invalid_grant");
    assert_eq!(refreshed["error_description"], "consent_required");
    for (what, token) in [("own", &app.token), ("exchanged", &delegated)] {
        assert!(f.decides(token, READ_MAIL), "{what}");
        assert_eq!(f.introspected(token), [READ_MAIL], "{what}");
        assert_eq!(f.call(token, "read_mail").await.0, StatusCode::OK, "{what}");
        assert!(!f.decides(token, SEND_MAIL), "{what}");
        assert!(
            !f.introspected(token).iter().any(|p| p == SEND_MAIL),
            "{what}"
        );
        assert!(!permissions(token).iter().any(|p| p == SEND_MAIL), "{what}");
        assert_eq!(
            f.call(token, "send_mail").await.0,
            StatusCode::FORBIDDEN,
            "{what}"
        );
    }
}

#[tokio::test]
async fn a_tool_added_to_an_agreed_group_reaches_an_outside_agent_until_the_consent_ends() {
    const GROUP: &str = "toolgroup.post.invoke";
    let f = fixture().await;
    let post = |tools: &[&str]| {
        let tools = tools.iter().map(ToString::to_string).collect();
        change_config(&f.h, &f.realm, |config| {
            config.tool_groups.insert("post".into(), tools);
        });
    };
    post(&["letter"]);
    define_scope(&f.h, &f.realm, &[READ_MAIL, GROUP]);
    let held = UserPermissionGrant {
        realm_id: f.realm.clone(),
        user_id: f.user.clone(),
        permission: Permission::new(GROUP).unwrap(),
        scope: Scope::Realm,
        granted_at: Timestamp::from_micros(0),
        granted_by: None,
    };
    f.h.rbac().grant_user_permission(&f.realm, &held).unwrap();

    let app = f.signed_in_app().await;
    let mut carried = permissions(&app.token);
    carried.sort_unstable();
    assert_eq!(carried, [READ_MAIL, GROUP]);
    assert_eq!(f.call(&app.token, "letter").await.0, StatusCode::OK);
    assert_eq!(f.call(&app.token, "fax").await.0, StatusCode::FORBIDDEN);

    post(&["letter", "fax"]);
    assert_eq!(f.call(&app.token, "fax").await.0, StatusCode::OK);
    assert!(f.decides(&app.token, "tool.fax.invoke"));

    f.change(&app, "consent withdrawn");
    assert_ne!(f.call(&app.token, "fax").await.0, StatusCode::OK);
    assert!(!f.decides(&app.token, "tool.fax.invoke"));
}

const POST_MAIL: &str = r#"{"tool":"post_mail","parameters":{"to":"a@example.com"}}"#;

async fn fixture_with_an_approved_tool() -> Fixture {
    with_an_approved_tool(fixture().await)
}

fn with_an_approved_tool(f: Fixture) -> Fixture {
    const POST: &str = "tool.post_mail.invoke_with_approval";
    define_scope(&f.h, &f.realm, &[READ_MAIL, POST]);
    let held = UserPermissionGrant {
        realm_id: f.realm.clone(),
        user_id: f.user.clone(),
        permission: Permission::new(POST).unwrap(),
        scope: Scope::Realm,
        granted_at: Timestamp::from_micros(0),
        granted_by: None,
    };
    f.h.rbac().grant_user_permission(&f.realm, &held).unwrap();
    f
}

impl Fixture {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        capability: Option<&str>,
        body: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method, self.url(path))
            .bearer_auth(token)
            .header("X-Realm-ID", self.realm.as_uuid().to_string());
        if let Some(capability) = capability {
            request = request.header("X-Capability-Token", capability);
        }
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
    }

    async fn ask(&self, token: &str) -> (StatusCode, Value) {
        let path = "/v1/approval-requests";
        self.send(reqwest::Method::POST, path, token, None, Some(POST_MAIL))
            .await
    }

    async fn read(&self, token: &str, id: &str) -> (StatusCode, Value) {
        let path = format!("/v1/approval-requests/{id}");
        self.send(reqwest::Method::GET, &path, token, None, None)
            .await
    }

    async fn invoke(&self, token: &str, capability: &str) -> (StatusCode, Value) {
        let path = "/v1/tools/invoke";
        self.send(
            reqwest::Method::POST,
            path,
            token,
            Some(capability),
            Some(POST_MAIL),
        )
        .await
    }

    fn approve(&self, id: &str) {
        let decider = hearth::identity::ApprovalDecider::User(self.user.clone());
        self.h
            .identity()
            .approve_approval_request(&self.realm, id, &decider, None)
            .unwrap();
    }

    async fn approved(&self, app: &App) -> String {
        let (status, asked) = self.ask(&app.token).await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        let id = text(&asked, "request_id");
        self.approve(&id);
        let (_, read) = self.read(&app.token, &id).await;
        text(&read["capability_token"], "token")
    }
}

#[tokio::test]
async fn an_outside_agent_asks_the_user_and_uses_the_approval_once() {
    let f = fixture_with_an_approved_tool().await;
    let app = f.signed_in_app().await;
    let other = f.signed_in_app().await;
    let (status, body) = f.call(&app.token, "post_mail").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, asked) = f.ask(&app.token).await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    assert_eq!(asked["client_id"], app.id.as_uuid().to_string());
    assert_eq!(asked["user_id"], f.user.to_string());
    assert!(asked.get("agent_id").is_none(), "{asked}");
    let id = text(&asked, "request_id");
    let (_, before) = f.read(&app.token, &id).await;
    assert_eq!(before["status"], "pending");
    assert!(before.get("capability_token").is_none(), "{before}");
    assert_eq!(f.read(&other.token, &id).await.0, StatusCode::NOT_FOUND);
    for decision in ["approve", "deny"] {
        let path = format!("/v1/approval-requests/{id}/{decision}");
        let (status, body) = f
            .send(reqwest::Method::POST, &path, &app.token, None, None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{decision}: {body}");
    }
    let path = "/v1/approval-requests";
    let (status, _) = f
        .send(reqwest::Method::GET, path, &app.token, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    f.approve(&id);
    let (_, read) = f.read(&app.token, &id).await;
    let capability = text(&read["capability_token"], "token");
    let (status, body) = f.invoke(&other.token, &capability).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "another app: {body}");
    let (status, body) = f.invoke(&app.token, &capability).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["client_id"], app.id.as_uuid().to_string());
    assert_eq!(
        f.invoke(&app.token, &capability).await.0,
        StatusCode::FORBIDDEN,
        "a second call"
    );
}

#[tokio::test]
async fn an_approval_of_an_outside_agent_ends_with_what_the_user_agreed_to() {
    for change in [
        "consent withdrawn",
        "scope changed",
        "scope taken from the app",
    ] {
        let f = fixture_with_an_approved_tool().await;
        let app = f.signed_in_app().await;
        let capability = f.approved(&app).await;
        f.change(&app, change);
        let (status, body) = f.invoke(&app.token, &capability).await;
        assert_ne!(status, StatusCode::OK, "{change}: {body}");
        assert_ne!(f.ask(&app.token).await.0, StatusCode::CREATED, "{change}");
    }
}

#[tokio::test]
async fn an_app_that_is_gone_or_switched_off_gets_no_approval() {
    for gone in [true, false] {
        let f = fixture_with_an_approved_tool().await;
        let app = f.signed_in_app().await;
        let (_, asked) = f.ask(&app.token).await;
        let id = text(&asked, "request_id");
        if gone {
            f.h.identity().delete_client(&f.realm, &app.id).unwrap();
        } else {
            let update = UpdateClientRequest {
                status: Some(hearth::identity::ApplicationStatus::Archived),
                ..UpdateClientRequest::default()
            };
            f.h.identity()
                .update_client(&f.realm, &app.id, &update)
                .unwrap();
        }
        let decider = hearth::identity::ApprovalDecider::User(f.user.clone());
        let refused =
            f.h.identity()
                .approve_approval_request(&f.realm, &id, &decider, None);
        assert!(
            matches!(refused, Err(IdentityError::InvalidInput { .. })),
            "gone: {gone}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn the_approval_page_names_the_outside_app() {
    let f = fixture_with_an_approved_tool().await;
    let app = f.signed_in_app().await;
    let (_, asked) = f.ask(&app.token).await;
    let id = text(&asked, "request_id");
    let session =
        f.h.identity()
            .create_session(&f.realm, &f.user, &SessionContext::default())
            .unwrap();
    let (sid, rid) = (session.id().as_uuid(), f.realm.as_uuid());
    let signed = tag(&[sid.as_bytes(), rid.as_bytes()]);
    let cookie = format!("hearth_ui_session={sid}.{rid}.{signed}; hearth_ui_csrf=c");
    let request =
        Request::get(format!("/ui/account/approvals/{id}")).header(header::COOKIE, &cookie);
    let shown = f.page(request, String::new()).await;
    let shown = to_bytes(shown.into_body(), 1024 * 1024).await.unwrap();
    let shown = String::from_utf8_lossy(&shown);
    assert!(shown.contains("Outside agent"), "{shown}");
    assert!(!shown.contains("agt_"), "{shown}");
}

#[tokio::test]
async fn an_approval_does_not_outlive_the_consent_it_was_given_under() {
    let f = fixture_with_an_approved_tool().await;
    let app = f.signed_in_app().await;
    let capability = f.approved(&app).await;
    f.change(&app, "consent withdrawn");
    let id = app.id.as_uuid().to_string();
    let again = f.signed_in(&id, &app.secret).await;
    let (status, body) = f.invoke(&again.token, &capability).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let capability = f.approved(&again).await;
    let (status, body) = f.invoke(&again.token, &capability).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_service_that_is_no_agent_asks_for_no_approval() {
    let f = fixture_with_an_approved_tool().await;
    let app = f.signed_in_app().await;
    for trust in [ClientTrustLevel::FirstParty, ClientTrustLevel::ThirdParty] {
        let exchanged = f.delegated(&app, trust).await;
        let (status, body) = f.ask(&exchanged).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{trust:?}: {body}");
    }
}

#[tokio::test]
async fn an_approval_ends_when_the_app_is_switched_off() {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let f = with_an_approved_tool(fixture_at(clock.clone()).await);
    let app = f.signed_in_app().await;
    let capability = f.approved(&app).await;
    for status in [ApplicationStatus::Archived, ApplicationStatus::Active] {
        let update = UpdateClientRequest {
            status: Some(status),
            ..UpdateClientRequest::default()
        };
        f.h.identity()
            .update_client(&f.realm, &app.id, &update)
            .unwrap();
    }
    clock.advance(1_000_000);
    let again = f
        .signed_in(&app.id.as_uuid().to_string(), &app.secret)
        .await;
    let (status, body) = f.invoke(&again.token, &capability).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn an_outside_app_cannot_pile_up_requests() {
    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let f = with_an_approved_tool(fixture_at(clock.clone()).await);
    let app = f.signed_in_app().await;
    let claims = f.h.identity().validate_token(&f.realm, &app.token).unwrap();
    let request = CreateApprovalRequestInput {
        call: ToolCall {
            tool: "post_mail".into(),
            action: "invoke".into(),
            parameters: serde_json::from_str(r#"{"to":"a@example.com"}"#).unwrap(),
        },
        context: None,
        expires_in_secs: Some(1),
    };
    let asked: Vec<_> = std::thread::scope(|threads| {
        let ask = || {
            let id = f.h.identity();
            (0..30)
                .filter_map(|_| id.create_approval_request(&f.realm, &claims, &request).ok())
                .count()
        };
        let all: Vec<_> = (0..5).map(|_| threads.spawn(ask)).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(asked.iter().sum::<usize>(), 100, "{asked:?}");
    let (status, body) = f.ask(&app.token).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let (status, body) = f.ask(&f.signed_in_app().await.token).await;
    assert_eq!(status, StatusCode::CREATED, "another app: {body}");

    clock.advance(24 * 60 * 60 * 1_000_000);
    f.h.identity().sweep_approval_requests(&f.realm).unwrap();
    let app = f
        .signed_in(&app.id.as_uuid().to_string(), &app.secret)
        .await;
    let (status, body) = f.ask(&app.token).await;
    assert_eq!(status, StatusCode::CREATED, "the next day: {body}");
}
