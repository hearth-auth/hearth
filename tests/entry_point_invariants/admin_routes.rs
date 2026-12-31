use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::backup::{new_backup_token, BackupTokens};
use hearth::core::{RealmId, UserId};
use hearth::identity::{
    CreateUserRequest, MfaProof, SessionContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{auth::issue_auth_cookies, CookieSecret};
use hearth::rbac::{AssignRoleRequest, CreateRoleRequest, Scope, Subject};
use hearth_test_support::common::TestHarness;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tower::ServiceExt as _;

const ADMIN_ROUTE_FILES: [(&str, &str); 7] = [
    ("src/protocol/http/admin.rs", "/admin"),
    ("src/protocol/scim/routes.rs", "/scim/v2"),
    ("src/protocol/http/users.rs", ""),
    ("src/protocol/http/agents.rs", ""),
    ("src/protocol/http/approval.rs", ""),
    ("src/protocol/http/advanced.rs", ""),
    ("src/protocol/http/oauth.rs", ""),
];

const OPEN_TO_SEVERAL_AREAS: [&str; 7] = [
    "GET /admin/groups/{id}",
    "GET /admin/groups/{id}/members",
    "GET /scim/v2/ServiceProviderConfig",
    "GET /scim/v2/ResourceTypes",
    "GET /scim/v2/ResourceTypes/{id}",
    "GET /scim/v2/Schemas",
    "GET /scim/v2/Schemas/{id}",
];

const ALSO_FOR_THE_USER_OF_AN_AGENT: [&str; 5] = [
    "GET /v1/approval-requests",
    "POST /v1/approval-requests",
    "GET /v1/approval-requests/{id}",
    "POST /v1/approval-requests/{id}/approve",
    "POST /v1/approval-requests/{id}/deny",
];

const ALSO_FOR_AN_AGENT: [&str; 6] = [
    "POST /v1/aats",
    "POST /v1/aats/derive",
    "POST /v1/aats/validate",
    "DELETE /v1/aats/{jti}",
    "POST /v1/transaction-tokens",
    "POST /v1/transaction-tokens/consume",
];

const ADMIN_BODIES: [(&str, &str); 35] = [
    (
        "POST /admin/realms/{id}/move-users",
        r#"{"destination":"00000000-0000-0000-0000-0000000000ff"}"#,
    ),
    (
        "POST /clients",
        r#"{"client_name":"App","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"]}"#,
    ),
    (
        "GET /.well-known/agent.json",
        "?agent_id=agt_00000000-0000-0000-0000-0000000000ff",
    ),
    ("POST /admin/groups", r#"{"name":"staff","slug":"staff"}"#),
    (
        "POST /admin/groups/{id}/members",
        r#"{"type":"user","id":"00000000-0000-0000-0000-0000000000ff"}"#,
    ),
    (
        "POST /admin/groups/{id}/roles",
        r#"{"role_id":"00000000-0000-0000-0000-0000000000ff"}"#,
    ),
    (
        "POST /admin/organizations",
        r#"{"slug":"acme","display_name":"Acme"}"#,
    ),
    (
        "POST /admin/organizations/{id}/members",
        r#"{"user_id":"00000000-0000-0000-0000-0000000000ff","role":"member"}"#,
    ),
    (
        "PATCH /admin/organizations/{id}/members/{user_id}",
        r#"{"role":"admin"}"#,
    ),
    (
        "POST /admin/organizations/{id}/invitations",
        r#"{"email":"invited@example.com","role":"member"}"#,
    ),
    (
        "POST /admin/organizations/{id}/members/{user_id}/roles",
        r#"{"role_name":"org.member"}"#,
    ),
    ("POST /admin/roles", r#"{"name":"docs.reader"}"#),
    (
        "POST /admin/users/bulk",
        r#"{"operation":"disable","user_ids":["00000000-0000-0000-0000-0000000000ff"]}"#,
    ),
    (
        "POST /admin/users/import",
        r#"{"users":[{"email":"new@example.com","display_name":"New"}]}"#,
    ),
    (
        "POST /admin/users/{id}/permissions",
        r#"{"permission":"docs.read"}"#,
    ),
    (
        "POST /admin/users/{id}/roles",
        r#"{"role_id":"00000000-0000-0000-0000-0000000000ff"}"#,
    ),
    (
        "POST /admin/webhooks",
        r#"{"url":"https://example.com/hook","secret":"0123456789abcdef0123456789abcdef"}"#,
    ),
    ("POST /scim/v2/Groups", r#"{"displayName":"Staff"}"#),
    ("PUT /scim/v2/Groups/{id}", r#"{"displayName":"Staff"}"#),
    ("POST /scim/v2/Users", r#"{"userName":"scim@example.com"}"#),
    (
        "PUT /scim/v2/Users/{id}",
        r#"{"userName":"scim@example.com"}"#,
    ),
    (
        "POST /v1/agents",
        r#"{"display_name":"Agent","owner_type":"user","owner_id":"00000000-0000-0000-0000-0000000000ff"}"#,
    ),
    (
        "POST /v1/agents/{id}/credentials/keys",
        r#"{"label":"key"}"#,
    ),
    ("POST /v1/approval-requests", r#"{"tool":"mail"}"#),
    (
        "POST /admin/applications",
        r#"{"client_name":"App","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"]}"#,
    ),
    (
        "POST /admin/backup/restore",
        "--b\r\ncontent-disposition: form-data; name=\"file\"\r\n\r\nnone\r\n--b--\r\n",
    ),
    (
        "POST /admin/realms/{realm_id}/cross-realm-policies",
        r#"{"source_realm_id":"00000000-0000-0000-0000-000000000000","allowed_capabilities":["read"]}"#,
    ),
    (
        "POST /admin/users",
        r#"{"email":"made@example.com","display_name":"Made"}"#,
    ),
    (
        "POST /users",
        r#"{"email":"made2@example.com","display_name":"Made"}"#,
    ),
    (
        "POST /v1/aats",
        r#"{"agent_id":"00000000-0000-0000-0000-0000000000ff","tools":[],"scope":[]}"#,
    ),
    (
        "POST /v1/aats/derive",
        r#"{"parent_aat":"none","tools":[],"scope":[]}"#,
    ),
    ("POST /v1/aats/validate", r#"{"aat":"none"}"#),
    (
        "POST /v1/cross-realm-policies",
        r#"{"source_realm_id":"00000000-0000-0000-0000-000000000000","allowed_capabilities":["read"]}"#,
    ),
    (
        "POST /v1/transaction-tokens",
        r#"{"requesting_agent_id":"00000000-0000-0000-0000-0000000000ff","target_agent_id":"00000000-0000-0000-0000-0000000000ff","txn_id":"txn"}"#,
    ),
    ("POST /v1/transaction-tokens/consume", r#"{"token":"none"}"#),
];

type Answer = (u16, Bytes);

struct Rig {
    h: TestHarness,
    app: axum::Router,
    backup_tokens: Arc<BackupTokens>,
}

struct Caller {
    name: &'static str,
    bearer: Option<String>,
    realm: RealmId,
    id: UserId,
}

impl Rig {
    async fn new() -> Self {
        Self::with(|state, _| state).await
    }

    async fn with(more: impl FnOnce(AppState, &TestHarness) -> AppState) -> Self {
        let h = TestHarness::in_process().await.expect("harness");
        let shaper = hearth::abuse::shaper::RequestShaper::disabled();
        let state = AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_agent_identity(true)
            .with_agent_approval(true)
            .with_agent_advanced(true)
            .with_request_shaper(Arc::new(shaper))
            .with_rate_limiters_disabled(true);
        let state = more(state, &h);
        let backup_tokens = Arc::clone(&state.backup_tokens);
        let app = hearth::protocol::http::router(Arc::new(state));
        Self {
            h,
            app,
            backup_tokens,
        }
    }

    fn user(&self, name: &'static str, realm: &RealmId, role: Option<&str>) -> Caller {
        self.h.rbac().seed_realm(realm).expect("seed");
        let identity = self.h.identity();
        let request = CreateUserRequest {
            email: format!("{}@example.com", uuid::Uuid::new_v4()),
            display_name: name.into(),
            ..Default::default()
        };
        let user = if realm.as_uuid().is_nil() {
            identity.create_admin_user(&request)
        } else {
            identity.create_user(realm, &request)
        };
        let user = user.expect("user").id().clone();
        let active = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..Default::default()
        };
        identity.update_user(realm, &user, &active).expect("active");
        if let Some(role) = role {
            let role = self.h.rbac().get_role_by_name(realm, role);
            let assign = AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role.expect("lookup").expect("seed role").id,
                scope: Scope::Realm,
                assigned_by: None,
            };
            self.h.rbac().assign_role(realm, &assign).expect("assign");
        }
        let context = SessionContext {
            mfa_proof: MfaProof::Proved,
            ..Default::default()
        };
        let session = identity.create_session(realm, &user, &context);
        let session = session.expect("session");
        let tokens = identity.issue_tokens(realm, &user, session.id());
        Caller {
            name,
            bearer: Some(tokens.expect("tokens").access_token().to_string()),
            realm: realm.clone(),
            id: user,
        }
    }

    async fn send(&self, method: &str, uri: &str, body: &str, caller: &Caller) -> Answer {
        let (query, body) = if body.starts_with('?') {
            (body, "")
        } else {
            ("", body)
        };
        let content_type = if body.starts_with("--b") {
            "multipart/form-data; boundary=b"
        } else {
            "application/json"
        };
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(format!("{uri}{query}"))
            .header("x-realm-id", caller.realm.as_uuid().to_string())
            .header("content-type", content_type);
        if let Some(bearer) = &caller.bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("answer");
        let status = answer.status().as_u16();
        let text = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
        (status, text.expect("body"))
    }
}

fn admin_prefix(route: &super::FoundRoute) -> Option<&'static str> {
    let (_, prefix) = ADMIN_ROUTE_FILES.iter().find(|(f, _)| *f == route.file)?;
    let in_oauth = route.file.ends_with("oauth.rs");
    (!in_oauth || route.path == "/clients").then_some(prefix)
}

pub(super) fn is_admin_route(route: &super::FoundRoute) -> bool {
    let template = format!("{} {}", route.method, route.path);
    !route.file.starts_with("src/protocol/scim/")
        && admin_prefix(route).is_some()
        && !ALSO_FOR_THE_USER_OF_AN_AGENT.contains(&&*template)
        && !ALSO_FOR_AN_AGENT.contains(&&*template)
}

struct AdminRoute {
    template: String,
    method: String,
    uri: String,
    checks_before_the_body: bool,
}

fn admin_routes(tenant: &RealmId) -> Vec<AdminRoute> {
    let baseline = super::repo_root().join("structure/admin-check.baseline");
    let baseline = std::fs::read_to_string(baseline).expect("read the baseline");
    let missing = uuid::Uuid::from_u128(0xff).to_string();
    let mut routes = Vec::new();
    for route in super::walk_routes() {
        let Some(prefix) = admin_prefix(&route) else {
            continue;
        };
        if route.handler == "unknown_address" {
            continue;
        }
        let path = format!("{prefix}{}", route.path);
        let template = format!("{} {path}", route.method);
        let key = format!("{} {} {}", route.method, route.path, route.handler);
        let checks_before_the_body = !baseline.lines().any(|line| line == key);
        let uri: Vec<String> = path
            .replace("{realm_id}", &tenant.as_uuid().to_string())
            .split('/')
            .map(|part| {
                if part.starts_with('{') {
                    &missing
                } else {
                    part
                }
                .to_string()
            })
            .collect();
        routes.push(AdminRoute {
            template,
            method: route.method,
            uri: uri.join("/"),
            checks_before_the_body,
        });
    }
    routes
}

#[tokio::test]
async fn every_admin_and_scim_route_refuses_a_request_that_would_work() {
    let rig = Rig::new().await;
    let system = RealmId::new(uuid::Uuid::nil());
    let tenant = rig.h.create_realm();
    let stranger = |name, bearer: Option<&str>| Caller {
        name,
        bearer: bearer.map(str::to_string),
        realm: tenant.clone(),
        id: UserId::new(uuid::Uuid::nil()),
    };
    let refused = [
        stranger("nobody", None),
        stranger("a bad token", Some("not-a-token")),
        rig.user("an ordinary user", &tenant, None),
        rig.user("an ordinary system user", &system, None),
    ];
    let admins = [&tenant, &system].map(|realm| rig.user("an admin", realm, Some("realm.admin")));
    let single = ["users", "clients", "realm", "agents"]
        .map(|area| rig.user(area, &tenant, Some(&format!("hearth.{area}.admin"))));

    let routes = admin_routes(&tenant);
    assert!(routes.len() > 100, "only {} routes found", routes.len());
    let mut wrong = Vec::new();
    for route in routes {
        let AdminRoute {
            template,
            method,
            uri,
            checks_before_the_body,
        } = route;
        let body = ADMIN_BODIES.iter().find(|(route, _)| *route == template);
        let body = body.map_or("{}", |(_, body)| body);
        let mut refusals = Vec::new();
        let for_users = ALSO_FOR_THE_USER_OF_AN_AGENT.contains(&&*template);
        let refused = if for_users { &refused[..2] } else { &refused };
        for caller in refused {
            let (status, text) = rig.send(&method, &uri, body, caller).await;
            if ![401, 403].contains(&status) {
                wrong.push(format!("{template}: {} gets {status}", caller.name));
            }
            refusals.push(text);
            if checks_before_the_body {
                let (status, _) = rig.send(&method, &uri, "{not json", caller).await;
                if ![401, 403].contains(&status) {
                    let name = caller.name;
                    wrong.push(format!(
                        "{template}: {name} sends a broken body, gets {status}"
                    ));
                }
            }
        }
        if for_users {
            continue;
        }
        let past_the_check = |(status, text): &Answer| match status {
            401 => !refusals.contains(text),
            _ => ![400, 403, 415, 422, 429].contains(status),
        };
        let mut areas = Vec::new();
        for caller in &single {
            if past_the_check(&rig.send(&method, &uri, body, caller).await) {
                areas.push(caller.name);
            }
        }
        if areas.len() > 1 && !OPEN_TO_SEVERAL_AREAS.contains(&&*template) {
            wrong.push(format!("{template}: the admins of {areas:?} all get in"));
        }
        let mut answers = Vec::new();
        for caller in &admins {
            answers.push(rig.send(&method, &uri, body, caller).await);
        }
        if !answers.iter().any(past_the_check) {
            wrong.push(format!("{template}: no admin gets in: {answers:?}"));
        }
    }
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}

const CSRF: &str = "console-walk";

fn console_cookie(rig: &Rig, secret: &CookieSecret, caller: &Caller) -> String {
    let context = SessionContext {
        mfa_proof: MfaProof::Proved,
        ..Default::default()
    };
    let session = rig
        .h
        .identity()
        .create_session(&caller.realm, &caller.id, &context);
    let session = session.expect("session").id().clone();
    let cookies = issue_auth_cookies(secret, &caller.realm, &session, false);
    let session = cookies.session_cookie.split(';').next().expect("cookie");
    format!("{session}; hearth_ui_csrf={CSRF}")
}

async fn ask_console(app: &axum::Router, method: &str, uri: &str, cookie: &str) -> (u16, String) {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", cookie)
        .header("x-csrf-token", CSRF)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf={CSRF}&csrf={CSRF}")))
        .expect("request");
    let answer = app.clone().oneshot(request).await.expect("answer");
    let location = answer.headers().get("location");
    let location = location.map_or("", |value| value.to_str().expect("ascii"));
    (answer.status().as_u16(), location.to_string())
}

#[tokio::test]
async fn every_console_admin_route_refuses_the_admin_of_a_realm() {
    let fx = super::fixture::fixture().await;
    let (app, secret) = (fx.web, fx.secret);
    let rig = Rig {
        h: fx.h,
        app: fx.rest,
        backup_tokens: Arc::default(),
    };
    let system = RealmId::new(uuid::Uuid::nil());
    let tenant = rig.h.create_realm();
    let other = rig.h.create_realm();
    let [own_name, other_name] = [&tenant, &other].map(|id| {
        let realm = rig.h.identity().get_realm(id).expect("read");
        realm.expect("realm").name().to_string()
    });
    let refused = [
        rig.user("the admin of a realm", &tenant, Some("realm.admin")),
        rig.user("an ordinary system user", &system, None),
        rig.user("a system user admin", &system, Some("hearth.users.admin")),
    ];
    let refused = refused.map(|caller| (caller.name, console_cookie(&rig, &secret, &caller)));
    let operator = rig.user("an operator", &system, Some("realm.admin"));

    let missing = uuid::Uuid::from_u128(0xff).to_string();
    let routes: Vec<_> = super::walk_routes()
        .into_iter()
        .filter(|route| route.file == super::WEB && route.path.starts_with("/admin/"))
        .filter(|route| {
            let key = format!("{} {} {}", route.method, route.path, route.handler);
            !super::OPEN_CONSOLE_PAGES.contains(&&*key)
        })
        .collect();
    assert!(routes.len() > 100, "only {} routes found", routes.len());
    let uri = |path: &str, realm: &str| {
        let parts = path.split('/').map(|part| match part {
            "{realm}" | "{name}" => realm,
            part if part.starts_with('{') => &missing,
            part => part,
        });
        format!("/ui{}", parts.collect::<Vec<_>>().join("/"))
    };
    let mut wrong = Vec::new();
    for route in &routes {
        for realm in [&*own_name, &other_name, "system"] {
            let uri = uri(&route.path, realm);
            for (name, cookie) in &refused {
                let (status, _) = ask_console(&app, &route.method, &uri, cookie).await;
                if status != 403 {
                    wrong.push(format!("{} {uri}: {name} gets {status}", route.method));
                }
            }
            let (status, to) = ask_console(&app, &route.method, &uri, "").await;
            if !(to.starts_with("/ui/admin/login") || [401, 403].contains(&status)) {
                wrong.push(format!("{} {uri}: nobody gets {status} {to}", route.method));
            }
        }
    }
    let asks_for_the_password =
        |route: &&super::FoundRoute| route.method == "POST" && route.path == "/admin/api-tokens";
    for route in routes.iter().filter(|route| !asks_for_the_password(route)) {
        let uri = uri(&route.path, &other_name);
        let cookie = console_cookie(&rig, &secret, &operator);
        let (status, to) = ask_console(&app, &route.method, &uri, &cookie).await;
        if [401, 403].contains(&status) || to.starts_with("/ui/admin/login") {
            wrong.push(format!(
                "{} {uri}: an operator gets {status} {to}",
                route.method
            ));
        }
    }
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}

async fn refused_unread(rig: &Rig, prefix: &str, callers: &[Caller]) {
    let routes = admin_routes(&rig.h.create_realm());
    let routes: Vec<_> = routes
        .iter()
        .filter(|route| route.uri.starts_with(prefix))
        .collect();
    assert!(!routes.is_empty(), "no route under {prefix}");
    for route in routes {
        for caller in callers {
            let read = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&read);
            let body = tokio_stream::iter(std::iter::from_fn(move || {
                seen.store(true, Ordering::Relaxed);
                None::<Result<Bytes, std::io::Error>>
            }));
            let bearer = caller.bearer.as_deref().expect("signed in");
            let request = axum::http::Request::builder()
                .method(&*route.method)
                .uri(&route.uri)
                .header("x-realm-id", caller.realm.as_uuid().to_string())
                .header("content-type", "multipart/form-data; boundary=b")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::from_stream(body))
                .expect("request");
            let answer = rig.app.clone().oneshot(request).await.expect("answer");
            let case = format!("{} as {}", route.template, caller.name);
            assert_eq!(answer.status(), StatusCode::FORBIDDEN, "{case}");
            assert!(!read.load(Ordering::Relaxed), "{case}: the body was read");
        }
    }
}

#[tokio::test]
async fn a_realm_admin_is_refused_at_the_cluster_before_the_body_is_read() {
    let rig = Rig::new().await;
    let tenant = rig.h.create_realm();
    let system = RealmId::new(uuid::Uuid::nil());
    let callers = [
        rig.user("the admin of a realm", &tenant, Some("realm.admin")),
        rig.user("a system realm admin", &system, Some("hearth.realm.admin")),
    ];
    refused_unread(&rig, "/admin/cluster", &callers).await;
}

#[tokio::test]
async fn a_realm_admin_is_refused_at_the_backup_before_the_body_is_read() {
    let rig = Rig::new().await;
    let tenant = rig.h.create_realm();
    let system = RealmId::new(uuid::Uuid::nil());
    let rbac = rig.h.rbac();
    rbac.seed_realm(&system).expect("seed");
    let both = ["hearth.realm.admin", "hearth.export"].map(|name| {
        let role = rbac.get_role_by_name(&system, name).expect("lookup");
        role.expect("seed role").id
    });
    let role = CreateRoleRequest {
        name: "export.admin".into(),
        parent_roles: both.into(),
        ..CreateRoleRequest::default()
    };
    rbac.create_role(&system, &role).expect("role");
    let callers = [
        rig.user("a realm admin", &tenant, Some("hearth.realm.admin")),
        rig.user("a system realm admin", &system, Some("hearth.realm.admin")),
        rig.user("a system realm exporter", &system, Some("export.admin")),
    ];
    refused_unread(&rig, "/admin/backup", &callers).await;
}

#[tokio::test]
async fn a_backup_token_opens_the_backup_and_nothing_else() {
    std::env::set_var("HEARTH_BACKUP_PASSPHRASE", "backup passphrase of the tests");
    let rig = Rig::with(|state, h| state.with_webhook(h.webhooks_arc())).await;
    let tenant = rig.h.create_realm();
    let system = RealmId::new(uuid::Uuid::nil());
    let (token, sha256) = new_backup_token();
    let hash = hex::decode(sha256).expect("hex").try_into();
    let hash: [u8; 32] = hash.expect("32 bytes");
    rig.backup_tokens.replace([("nightly".into(), hash)].into());
    let with = |bearer: &str, realm: &RealmId| Caller {
        name: "a job",
        bearer: Some(bearer.to_string()),
        realm: realm.clone(),
        id: UserId::new(uuid::Uuid::nil()),
    };

    let mut opened = Vec::new();
    for route in admin_routes(&tenant) {
        let body = ADMIN_BODIES.iter().find(|(r, _)| *r == route.template);
        let body = body.map_or("{}", |(_, body)| body);
        for realm in [&system, &tenant] {
            let ask = |bearer| {
                let caller = with(bearer, realm);
                let rig = &rig;
                let (method, uri) = (&route.method, &route.uri);
                async move { rig.send(method, uri, body, &caller).await }
            };
            let (bad, held) = (ask("not-a-token").await, ask(&token).await);
            let elsewhere = route.template == "POST /admin/backup" && held.0 == 403;
            if held != bad && !elsewhere {
                opened.push((route.template.clone(), realm.clone()));
            }
        }
    }
    assert_eq!(opened, [("POST /admin/backup".to_string(), system.clone())]);
    for action in [
        AuditAction::RealmExportWatermarked,
        AuditAction::BackupCreated,
    ] {
        let query = AuditQuery {
            action: Some(action),
            ..AuditQuery::for_realm(system.clone())
        };
        let events = rig.h.audit().query(&query).expect("audit log");
        let actors: Vec<_> = events.iter().map(|event| event.actor.as_str()).collect();
        assert_eq!(actors, ["backup_token:nightly"]);
    }
}

#[tokio::test]
async fn no_route_ends_the_callers_own_operator_account() {
    let rig = Rig::new().await;
    let system = RealmId::new(uuid::Uuid::nil());
    let mut wrong = Vec::new();
    for route in admin_routes(&system) {
        let AdminRoute {
            template,
            method,
            uri,
            ..
        } = route;
        if method == "GET" {
            continue;
        }
        let operator = rig.user("an operator", &system, Some("realm.admin"));
        let id = operator.id.as_uuid().to_string();
        let uri = uri.replace(&uuid::Uuid::from_u128(0xff).to_string(), &id);
        for body in [
            r#"{"status":"USER_STATUS_DISABLED"}"#.to_string(),
            r#"{"userName":"own@example.com","active":false}"#.to_string(),
            r#"{"Operations":[{"op":"replace","path":"active","value":false}]}"#.to_string(),
            format!(r#"{{"operation":"disable","user_ids":["{id}"]}}"#),
        ] {
            let (status, _) = rig.send(&method, &uri, &body, &operator).await;
            let user = rig.h.identity().get_user(&system, &operator.id);
            let active = user.expect("read").map(|user| user.status());
            if active != Some(UserStatus::Active) {
                wrong.push(format!("{template} answers {status} to {body}"));
                break;
            }
        }
    }
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}

#[tokio::test]
async fn no_console_page_shows_a_message_from_its_link() {
    let fx = super::fixture::fixture().await;
    let ids = [
        ("users", fx.user.id().as_uuid().to_string()),
        ("organizations", fx.org.as_uuid().to_string()),
        ("applications", fx.app_id().as_uuid().to_string()),
    ];
    let rig = Rig {
        h: fx.h,
        app: fx.rest,
        backup_tokens: Arc::default(),
    };
    let system = RealmId::new(uuid::Uuid::nil());
    let operator = rig.user("an operator", &system, Some("realm.admin"));
    let cookie = console_cookie(&rig, &fx.secret, &operator);
    let query = ["flash", "error", "message", "notice", "status", "tab"]
        .map(|name| format!("{name}=Call+555+now"))
        .join("&");
    let (mut opened, mut wrong) = (Vec::new(), Vec::new());
    for route in super::walk_routes() {
        if route.file != super::WEB || route.method != "GET" || !route.path.starts_with("/admin") {
            continue;
        }
        let mut before = "";
        let parts = route.path.split('/').map(|part| {
            let id = ids.iter().find(|(kind, _)| *kind == before);
            before = part;
            match (part, id) {
                ("{realm}" | "{name}", _) => fx.realm_name.as_str(),
                (part, Some((_, id))) if part.starts_with('{') => id,
                (part, None) if part.starts_with('{') => "00000000-0000-0000-0000-0000000000ff",
                (part, _) => part,
            }
        });
        let uri = format!("/ui{}", parts.collect::<Vec<_>>().join("/"));
        let request = axum::http::Request::builder()
            .uri(format!("{uri}?{query}&flash_kind=error"))
            .header("cookie", &cookie)
            .body(Body::empty())
            .expect("request");
        let answer = fx.web.clone().oneshot(request).await.expect("answer");
        if answer.status() == StatusCode::OK {
            opened.push(route.path.clone());
        }
        let page = axum::body::to_bytes(answer.into_body(), 1 << 22).await;
        if String::from_utf8_lossy(&page.expect("body")).contains("Call 555 now") {
            wrong.push(uri);
        }
    }
    for page in [
        "/admin/realms/{realm}/organizations/{id}",
        "/admin/realms/{realm}/users/{id}",
        "/admin/realms/{realm}/webhooks",
        "/admin/realms/{realm}/approvals",
        "/admin/realms/{realm}/agents",
        "/admin/realms/{realm}/agents/new",
    ] {
        assert!(opened.iter().any(|p| p == page), "{page} did not open");
    }
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}
