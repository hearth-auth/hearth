use hearth_test_support::cluster_fixture;
use hearth_test_support::common;
use hearth_test_support::poll;
use std::collections::{BTreeMap, BTreeSet};

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::Request;
use cluster_fixture::ThreeNodes;
use hearth::cluster::ClusterEngine;
use hearth::core::{ClientId, OrganizationId, RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    ConsentGrant, ConsentKey, ConsentSurface, CreateRealmRequest, CreateUserRequest,
    OrganizationRole, SessionContext,
};
use hearth::protocol::http::{router, router_with, AppState};
use hearth::protocol::web::openapi::MERGED_SPEC_JSON;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use serde_json::{json, Value};
use tower::ServiceExt as _;

struct Spec(Value);

impl Spec {
    fn merged() -> Self {
        Self(serde_json::from_str(MERGED_SPEC_JSON).expect("merged spec is JSON"))
    }

    fn resolve<'a>(&'a self, mut schema: &'a Value) -> &'a Value {
        while let Some(r) = schema.get("$ref").and_then(Value::as_str) {
            let name = r.trim_start_matches("#/components/schemas/");
            schema = &self.0["components"]["schemas"][name];
            assert!(!schema.is_null(), "dangling $ref {r}");
        }
        schema
    }

    fn template(&self, path: &str) -> Option<String> {
        let segs: Vec<&str> = path.split('/').collect();
        let mut best: Option<(usize, String)> = None;
        for tmpl in self.0["paths"].as_object().unwrap().keys() {
            let t: Vec<&str> = tmpl.split('/').collect();
            if t.len() != segs.len() {
                continue;
            }
            let mut params = 0;
            let ok = t.iter().zip(&segs).all(|(a, b)| {
                if a.starts_with('{') {
                    params += 1;
                    true
                } else {
                    a == b
                }
            });
            if ok && best.as_ref().is_none_or(|(p, _)| params < *p) {
                best = Some((params, tmpl.clone()));
            }
        }
        best.map(|(_, t)| t)
    }

    fn check(&self, value: &Value, schema: &Value, at: &str, errs: &mut Vec<String>) {
        let schema = self.resolve(schema);
        if value.is_null() {
            if schema.get("nullable") != Some(&Value::Bool(true)) {
                errs.push(format!("{at}: null, but the schema is not nullable"));
            }
            return;
        }
        let ty = schema.get("type").and_then(Value::as_str);
        let type_ok = match ty {
            Some("object") => value.is_object(),
            Some("array") => value.is_array(),
            Some("string") => value.is_string(),
            Some("integer") => value.is_i64() || value.is_u64(),
            Some("number") => value.is_number(),
            Some("boolean") => value.is_boolean(),
            _ => true,
        };
        if !type_ok {
            errs.push(format!("{at}: expected {}, got {value}", ty.unwrap_or("?")));
            return;
        }
        if let (Some(s), Some(allowed)) = (value.as_str(), schema.get("enum")) {
            if !allowed.as_array().unwrap().iter().any(|a| a == s) {
                errs.push(format!("{at}: {s:?} is not in enum {allowed}"));
            }
        }
        if let Some(items) = value.as_array() {
            if let Some(item_schema) = schema.get("items") {
                for (i, item) in items.iter().enumerate() {
                    self.check(item, item_schema, &format!("{at}[{i}]"), errs);
                }
            }
        }
        if let Some(obj) = value.as_object() {
            let props = schema.get("properties").and_then(Value::as_object);
            let extra = schema.get("additionalProperties");
            for (k, v) in obj {
                let here = format!("{at}.{k}");
                match (props.and_then(|p| p.get(k)), extra) {
                    (Some(s), _) => self.check(v, s, &here, errs),
                    (None, Some(Value::Bool(true))) => {}
                    (None, Some(s)) if s.is_object() => self.check(v, s, &here, errs),
                    (None, _) if props.is_none() && ty != Some("object") => {}
                    (None, _) => errs.push(format!("{here}: undeclared property")),
                }
            }
            for req in schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let name = req.as_str().unwrap();
                if !obj.contains_key(name) {
                    errs.push(format!("{at}.{name}: required, but missing"));
                }
            }
        }
    }

    fn exchange(
        &self,
        method: &str,
        path: &str,
        req: Option<(&str, &Value)>,
        status: u16,
        resp: &Value,
        errs: &mut Vec<String>,
    ) {
        let path_only = path.split('?').next().unwrap();
        let Some(tmpl) = self.template(path_only) else {
            errs.push(format!("{method} {path_only}: not in the spec → {status}"));
            return;
        };
        let label = format!("{method} {tmpl} → {status}");
        let op = &self.0["paths"][&tmpl][method.to_ascii_lowercase()];
        if op.is_null() {
            errs.push(format!("{label}: method not in the spec ({tmpl})"));
            return;
        }
        if let Some((media, body)) = req.filter(|_| status != 400) {
            let schema = &op["requestBody"]["content"][media]["schema"];
            if schema.is_null() {
                errs.push(format!("{label}: {media} request body not documented"));
            } else {
                self.check(body, schema, &format!("{label} request"), errs);
            }
        }
        let responses = &op["responses"];
        let any_error = || responses.get("default").filter(|_| status >= 400);
        let Some(response) = responses.get(status.to_string()).or_else(any_error) else {
            errs.push(format!(
                "{label}: status not documented (has {:?})",
                op["responses"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>()
            ));
            return;
        };
        let bodies = &response["content"];
        let schema = bodies.get(JSON).unwrap_or(&bodies[SCIM]);
        let schema = &schema["schema"];
        match (resp.is_null(), schema.is_null()) {
            (true, _) => {}
            (false, true) => errs.push(format!("{label}: response body not documented")),
            (false, false) => self.check(resp, schema, &format!("{label} response"), errs),
        }
    }
}

#[test]
fn checker_reports_undeclared_missing_and_mistyped_values() {
    let spec = Spec(json!({
        "paths": {},
        "components": {"schemas": {"Thing": {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "string"},
                "n": {"type": "integer"},
                "kind": {"type": "string", "enum": ["a", "b"]},
                "opt": {"type": "string", "nullable": true},
                "tags": {"type": "array", "items": {"type": "string"}}
            }
        }}}
    }));
    let schema = json!({"$ref": "#/components/schemas/Thing"});
    let mut errs = Vec::new();
    spec.check(
        &json!({"n": "1", "kind": "c", "tags": [1], "extra": true, "opt": null}),
        &schema,
        "t",
        &mut errs,
    );
    errs.sort();
    assert_eq!(
        errs,
        vec![
            "t.extra: undeclared property",
            "t.id: required, but missing",
            "t.kind: \"c\" is not in enum [\"a\",\"b\"]",
            "t.n: expected integer, got \"1\"",
            "t.tags[0]: expected string, got 1",
        ]
    );

    let mut ok = Vec::new();
    spec.check(
        &json!({"id": "x", "opt": null, "n": 2}),
        &schema,
        "t",
        &mut ok,
    );
    assert_eq!(ok, Vec::<String>::new());
}

const JSON: &str = "application/json";
const SCIM: &str = "application/scim+json";
const FORM: &str = "application/x-www-form-urlencoded";

fn json_body(body: Option<&Value>) -> Option<(&str, &Value)> {
    body.map(|body| (JSON, body))
}

fn system_realm() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

struct Fixture {
    h: common::TestHarness,
    app: axum::Router,
    spec: Spec,
    errs: Vec<String>,
    caller: Option<(RealmId, String)>,
}

impl Fixture {
    async fn new() -> Self {
        Self::build(None).await
    }

    async fn with_cluster(cluster: Arc<ClusterEngine>) -> Self {
        Self::build(Some(cluster)).await
    }

    async fn build(cluster: Option<Arc<ClusterEngine>>) -> Self {
        let h = common::TestHarness::in_process().await.expect("harness");
        h.rbac().seed_realm(&system_realm()).expect("seed system");
        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service");
        let mut state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_email(Some(Arc::new(email)))
            .with_webhook(h.webhooks_arc())
            .with_agent_identity(true)
            .with_agent_approval(true)
            .with_agent_advanced(true);
        if let Some(cluster) = cluster {
            state = state.with_cluster(cluster);
        }
        let app = router(Arc::new(state));
        Self {
            h,
            app,
            spec: Spec::merged(),
            errs: Vec::new(),
            caller: None,
        }
    }

    fn realm(&self) -> RealmId {
        let realm = self
            .h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: format!("contract-{}", uuid::Uuid::new_v4().simple()),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        self.h.rbac().seed_realm(&realm).expect("seed realm");
        realm
    }

    fn user(&self, realm: &RealmId) -> UserId {
        let req = CreateUserRequest {
            email: format!("u-{}@contract.test", uuid::Uuid::new_v4().simple()),
            display_name: "U".into(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        };
        if realm == &system_realm() {
            self.h.identity().create_admin_user(&req)
        } else {
            self.h.identity().create_user(realm, &req)
        }
        .expect("create user")
        .id()
        .clone()
    }

    fn act_as_admin_of(&mut self, realm: &RealmId) {
        let token = self.admin_token(realm);
        self.caller = Some((realm.clone(), token));
    }

    fn admin_token(&self, realm: &RealmId) -> String {
        let user = self.user(realm);
        let role = self
            .h
            .rbac()
            .get_role_by_name(realm, "realm.admin")
            .expect("lookup")
            .expect("seeded realm.admin");
        self.h
            .rbac()
            .assign_role(
                realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
        let session = self
            .h
            .identity()
            .create_session(realm, &user, &SessionContext::default())
            .expect("session");
        self.h
            .identity()
            .issue_tokens(realm, &user, session.id())
            .expect("tokens")
            .access_token()
            .to_string()
    }

    async fn call(&mut self, method: &str, path: &str, body: Option<Value>, expect: u16) -> Value {
        let (status, value) = self.send(method, path, body).await;
        assert_eq!(status, expect, "{method} {path}: {value}");
        value
    }

    async fn send(&mut self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let (status, value) = self.request(method, path, body.as_ref()).await;
        self.spec.exchange(
            method,
            path,
            json_body(body.as_ref()),
            status,
            &value,
            &mut self.errs,
        );
        (status, value)
    }

    async fn request(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        let (realm, token) = self.caller.clone().expect("set a caller first");
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("x-realm-id", realm.as_uuid().to_string())
            .header("authorization", format!("Bearer {token}"))
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status().as_u16();
        let bytes = to_bytes(resp.into_body(), 1 << 22).await.expect("body");
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn send_past_catch_up(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let refusals = std::cell::RefCell::new(Vec::new());
        let this = &*self;
        let (status, value) = poll::eventually(Duration::from_secs(30), || async {
            let (status, value) = this.request(method, path, body.as_ref()).await;
            if status == 409 && value["reason"] == "not_caught_up" {
                refusals.borrow_mut().push(value.clone());
                Err(value)
            } else {
                Ok((status, value))
            }
        })
        .await;
        for refusal in refusals.into_inner() {
            self.spec.exchange(
                method,
                path,
                json_body(body.as_ref()),
                409,
                &refusal,
                &mut self.errs,
            );
        }
        self.spec.exchange(
            method,
            path,
            json_body(body.as_ref()),
            status,
            &value,
            &mut self.errs,
        );
        (status, value)
    }

    async fn form(&mut self, path: &str, fields: &[(&str, &str)], expect: u16) -> Value {
        let (realm, _) = self.caller.clone().expect("set a caller first");
        let body: String = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let mut req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", FORM);
        if !path.starts_with("/realms/") {
            req = req.header("x-realm-id", realm.as_uuid().to_string());
        }
        let req = req.body(Body::from(body)).expect("request");
        let resp = self.app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status().as_u16();
        let bytes = to_bytes(resp.into_body(), 1 << 22).await.expect("body");
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let sent: Value = fields.iter().map(|(k, v)| (*k, json!(v))).collect();
        self.spec.exchange(
            "POST",
            path,
            Some((FORM, &sent)),
            status,
            &value,
            &mut self.errs,
        );
        assert_eq!(status, expect, "POST {path}: {value}");
        value
    }

    async fn get(&mut self, path: &str) -> Value {
        self.call("GET", path, None, 200).await
    }

    async fn post(&mut self, path: &str, body: Value, expect: u16) -> Value {
        self.call("POST", path, Some(body), expect).await
    }

    async fn patch(&mut self, path: &str, body: Value) -> Value {
        self.call("PATCH", path, Some(body), 200).await
    }

    async fn delete(&mut self, path: &str) {
        self.call("DELETE", path, None, 204).await;
    }

    fn consent(&self, realm: &RealmId, user: &str, client: &str) {
        let grant = ConsentGrant {
            key: ConsentKey {
                user_id: UserId::new(user.parse().expect("user id")),
                client_id: ClientId::new(client.parse().expect("client id")),
                org_id: None,
                resource: None,
            },
            scopes: vec!["openid".to_string()],
            via: ConsentSurface::Web,
        };
        self.h
            .identity()
            .grant_consent(realm, &grant)
            .expect("consent");
    }

    fn assert_no_mismatch(&self) {
        assert!(
            self.errs.is_empty(),
            "{} spec mismatch(es):\n{}",
            self.errs.len(),
            self.errs.join("\n")
        );
    }
}

fn web_client() -> Value {
    json!({
        "client_name": "contract",
        "redirect_uris": ["https://app.example/cb"],
        "grant_types": [
            "client_credentials",
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:device_code"
        ],
        "token_endpoint_auth_method": "client_secret_post"
    })
}

fn s(v: &Value, key: &str) -> String {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("no string {key} in {v}"))
        .to_string()
}

const METHODS: [&str; 5] = ["DELETE", "GET", "PATCH", "POST", "PUT"];

const UNDOCUMENTED_TREES: [(&str, &str); 4] = [
    ("/ui", "browser pages, and the calls of their own scripts"),
    ("/required-action", "browser pages of an unfinished sign-in"),
    ("/dev", "served only with --dev"),
    ("/docs/assets", "files of the /docs page"),
];

const FROM_YAML: &str = "always refused with 405: hearth.yaml declares the realms";

const UNDOCUMENTED_ROUTES: [(&str, &str, &str); 8] = [
    ("GET", "/favicon.ico", "an icon"),
    ("GET", "/favicon.svg", "an icon"),
    ("POST", "/admin/realms", FROM_YAML),
    ("PATCH", "/admin/realms/{}", FROM_YAML),
    ("PATCH", "/admin/realms/{}/branding", FROM_YAML),
    ("PATCH", "/admin/realms/{}/config", FROM_YAML),
    ("PUT", "/admin/realms/{}/email-templates/{}", FROM_YAML),
    ("DELETE", "/admin/realms/{}/email-templates/{}", FROM_YAML),
];

type Route = (String, String);

fn fill_params(path: &str, value: &str) -> String {
    let fill = |s| if str::starts_with(s, '{') { value } else { s };
    path.split('/').map(fill).collect::<Vec<_>>().join("/")
}

fn full_router(h: &common::TestHarness) -> axum::Router {
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");
    let data = tempfile::tempdir().expect("tempdir").keep();
    let onboarding = OnboardingService::new(h.identity_arc(), h.rbac_arc(), Arc::new(email), data);
    let pages = web::router(
        WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes([7; 32]),
            None,
            h.clock_arc(),
        )
        .with_dev_mode(true),
    );
    let state = AppState::new_dev(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_agent_identity(true)
        .with_agent_approval(true)
        .with_agent_advanced(true);
    router_with(Arc::new(state), pages)
}

fn router_paths(app: &axum::Router) -> BTreeSet<String> {
    format!("{app:?}")
        .split("RouteId(")
        .filter_map(|entry| entry.split_once("): \"")?.1.split('"').next())
        .filter(|path| path.starts_with('/') && !path.contains("__private__"))
        .map(str::to_string)
        .collect()
}

fn undocumented_tree(path: &str) -> bool {
    UNDOCUMENTED_TREES
        .iter()
        .filter_map(|(tree, _)| path.strip_prefix(tree))
        .any(|rest| rest.is_empty() || rest.starts_with('/'))
}

async fn served_routes(app: &axum::Router, realm: &str) -> BTreeSet<Route> {
    let mut routes = BTreeSet::new();
    let paths = router_paths(app);
    for (path, client) in paths.clone().into_iter().zip(0x7f00_0001_u32..) {
        if undocumented_tree(&path) {
            continue;
        }
        let probe = Request::builder()
            .method("TRACE")
            .uri(fill_params(&path, realm))
            .header("authorization", "Bearer x")
            .extension(ConnectInfo(SocketAddr::from((Ipv4Addr::from(client), 9))))
            .body(Body::empty())
            .expect("request");
        let resp = app.clone().oneshot(probe).await.expect("oneshot");
        let below = format!("{}/", path.trim_end_matches('/'));
        let is_a_tree =
            path.contains("{*") || paths.iter().any(|p| *p != path && p.starts_with(&below));
        if is_a_tree && resp.status().as_u16() == 404 {
            continue;
        }
        assert_eq!(resp.status().as_u16(), 405, "TRACE {path}");
        let allow = resp.headers()["allow"].to_str().expect("allow").to_string();
        for method in allow.split(',').filter(|m| METHODS.contains(m)) {
            routes.insert((method.to_string(), fill_params(&path, "{}")));
        }
    }
    routes
}

fn documented_routes(spec: &Spec) -> BTreeMap<Route, String> {
    let mut routes = BTreeMap::new();
    for (path, item) in spec.0["paths"].as_object().expect("paths") {
        for method in METHODS {
            if item.get(method.to_ascii_lowercase()).is_some() {
                let route = (method.to_string(), fill_params(path, "{}"));
                let twice = routes.insert(route, path.clone());
                assert_eq!(twice, None, "{method} {path} is documented twice");
            }
        }
    }
    if !cfg!(feature = "dev-endpoints") {
        routes.remove(&("POST".to_string(), "/admin/bootstrap".to_string()));
    }
    routes
}

#[tokio::test]
async fn the_spec_and_the_router_name_the_same_routes() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = CreateRealmRequest {
        name: "every-route".to_string(),
        config: None,
    };
    h.identity().create_realm(&realm).expect("create realm");
    let served = served_routes(&full_router(&h), &realm.name).await;
    assert!(
        served.len() > 100,
        "the router lists its routes: {served:?}"
    );
    let documented = documented_routes(&Spec::merged());

    let mut wrong = Vec::new();
    for (route, path) in &documented {
        if !served.contains(route) {
            wrong.push(format!("documented, not served: {} {path}", route.0));
        }
    }
    let mut undocumented: BTreeSet<&Route> = served
        .iter()
        .filter(|route| !documented.contains_key(route))
        .collect();
    for (method, path, reason) in UNDOCUMENTED_ROUTES {
        if !undocumented.remove(&(method.to_string(), path.to_string())) {
            wrong.push(format!(
                "listed as undocumented ({reason}), but documented or not served: {method} {path}"
            ));
        }
    }
    for (method, path) in undocumented {
        wrong.push(format!("served, not documented: {method} {path}"));
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn operations_have_their_own_id_and_declare_their_path_parameters() {
    let spec = Spec::merged();
    let mut ids = BTreeSet::new();
    let mut wrong = Vec::new();
    for ((method, _), path) in documented_routes(&spec) {
        let item = &spec.0["paths"][&path];
        let op = &item[method.to_ascii_lowercase()];
        let id = op["operationId"].as_str().unwrap_or_default().to_string();
        if id.is_empty() || !ids.insert(id.clone()) {
            wrong.push(format!("{method} {path}: operationId {id:?}"));
        }
        let declared: BTreeSet<String> = parameters(item, op)
            .filter(|p| p["in"] == "path")
            .map(|p| format!("{{{}}}", p["name"].as_str().unwrap_or_default()))
            .collect();
        let named: BTreeSet<String> = path
            .split('/')
            .filter(|s| s.starts_with('{'))
            .map(str::to_string)
            .collect();
        if declared != named {
            wrong.push(format!("{method} {path}: declares {declared:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn parameters<'a>(item: &'a Value, op: &'a Value) -> impl Iterator<Item = &'a Value> {
    [item, op]
        .into_iter()
        .filter_map(|v| v["parameters"].as_array())
        .flatten()
}

fn names_the_realm_header(item: &Value, op: &Value) -> bool {
    parameters(item, op).any(|p| p["name"] == "X-Realm-ID" && p["in"] == "header")
        || op["security"]
            .as_array()
            .is_some_and(|all| all.iter().any(|s| s.get("realmId").is_some()))
}

#[tokio::test]
async fn a_route_that_asks_for_the_realm_header_documents_it() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let app = full_router(&h);
    let spec = Spec::merged();
    let mut asking = 0;
    let mut wrong = Vec::new();
    for ((method, _), path) in documented_routes(&spec) {
        let item = &spec.0["paths"][&path];
        let op = &item[method.to_ascii_lowercase()];
        for (media, body) in [(JSON, "{}"), (FORM, "token=x")] {
            let req = Request::builder()
                .method(method.as_str())
                .uri(fill_params(&path, &uuid::Uuid::nil().to_string()))
                .header("content-type", media)
                .header("authorization", "Bearer x")
                .body(Body::from(body))
                .expect("request");
            let resp = app.clone().oneshot(req).await.expect("oneshot");
            let bytes = to_bytes(resp.into_body(), 1 << 22).await.expect("body");
            if String::from_utf8_lossy(&bytes).contains("missing X-Realm-ID header") {
                asking += 1;
                if !names_the_realm_header(item, op) {
                    wrong.push(format!("{method} {path}"));
                    break;
                }
            }
        }
    }
    assert!(asking > 50, "only {asking} calls were asked for the header");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn users_and_applications_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);

    let user = f
        .post(
            "/admin/users",
            json!({
                "email": "contract-user@contract.test",
                "display_name": "Contract User",
                "first_name": "Con",
                "last_name": "Tract",
                "attributes": {"team": "sdk"}
            }),
            201,
        )
        .await;
    let uid = s(&user, "id");
    f.get("/admin/users?limit=10").await;
    f.get(&format!("/admin/users/{uid}")).await;
    let patch = json!({"display_name": "Renamed", "status": "USER_STATUS_ACTIVE"});
    f.patch(&format!("/admin/users/{uid}"), patch).await;
    let password_email = format!("/admin/users/{uid}/password-email");
    let sent = f.call("POST", &password_email, None, 200).await;
    assert_eq!(sent["kind"], "PASSWORD_EMAIL_KIND_SETUP", "{sent}");

    let client = f
        .post(
            "/admin/applications",
            json!({
                "client_name": "contract",
                "grant_types": ["client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic"
            }),
            201,
        )
        .await;
    let cid = s(&client, "client_id");
    f.get("/admin/applications").await;
    f.get(&format!("/admin/applications/{cid}")).await;
    f.patch(
        &format!("/admin/applications/{cid}"),
        json!({"client_name": "renamed"}),
    )
    .await;
    let regen = format!("/admin/applications/{cid}/regenerate-secret");
    f.call("POST", &regen, None, 200).await;

    f.delete(&format!("/admin/applications/{cid}")).await;
    f.delete(&format!("/admin/users/{uid}")).await;
    f.assert_no_mismatch();
}

#[tokio::test]
async fn bulk_users_sessions_and_consents_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);

    let users = json!([
        {"email": "bulk-1@contract.test", "display_name": "One"},
        {"email": "bulk-1@contract.test", "display_name": "Again"}
    ]);
    let made = f
        .post(
            "/admin/users/bulk",
            json!({"operation": "create", "users": users}),
            200,
        )
        .await;
    let uid = s(&made["results"][0]["user"], "id");
    let disable = json!({"operation": "disable", "user_ids": [uid, uuid::Uuid::new_v4()]});
    f.post("/admin/users/bulk", disable, 200).await;
    f.post("/admin/users/bulk", json!({"operation": "erase"}), 400)
        .await;
    f.get("/admin/users?email=bulk-1@contract.test").await;
    f.get("/admin/users?status=disabled").await;
    f.get("/admin/users?search=bulk").await;
    f.call("GET", "/admin/users?status=USER_STATUS_ACTIVE", None, 400)
        .await;
    let import = json!({"users": [
        {"email": "import@contract.test", "display_name": "I"},
        {"email": "import@contract.test", "display_name": "I", "status": "odd"}
    ]});
    f.post("/admin/users/import", import, 200).await;
    f.get("/admin/users/export").await;

    let member = f.user(&realm);
    let session =
        f.h.identity()
            .create_session(&realm, &member, &SessionContext::default())
            .expect("session");
    let member = member.as_uuid();
    f.get(&format!("/admin/users/{member}/sessions")).await;
    f.delete(&format!("/admin/sessions/{}", session.id().as_uuid()))
        .await;
    let client = f.post("/clients", web_client(), 201).await;
    let client = s(&client, "client_id");
    f.consent(&realm, &member.to_string(), &client);
    f.get(&format!("/admin/users/{member}/consents")).await;
    f.get(&format!("/admin/users/{member}/effective-permissions"))
        .await;
    f.delete(&format!("/admin/users/{member}/consents/{client}"))
        .await;
    let actions = format!(
        "/admin/realms/{}/users/{member}/required-actions",
        realm.as_uuid()
    );
    f.patch(&actions, json!({"add": ["UPDATE_PASSWORD"], "remove": []}))
        .await;
    f.assert_no_mismatch();
}

#[tokio::test]
async fn webhooks_and_permission_grants_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    let hook = f
        .post(
            "/admin/webhooks",
            json!({
                "url": "https://93.184.215.14/hook",
                "secret": "a secret of at least sixteen bytes",
                "event_filters": ["user_created"]
            }),
            201,
        )
        .await;
    let created = hook.to_string();
    let hook = format!("/admin/webhooks/{}", s(&hook, "id"));
    let listed = f.get("/admin/webhooks").await.to_string();
    let read = f.get(&hook).await.to_string();
    let change = json!({"enabled": false, "secret": "another secret of sixteen bytes"});
    let changed = f.call("PUT", &hook, Some(change), 200).await.to_string();
    for (answer, body) in [
        ("create", created),
        ("list", listed),
        ("read", read),
        ("change", changed),
    ] {
        assert!(!body.contains("secret"), "{answer}: {body}");
    }
    f.get(&format!("{hook}/deliveries")).await;
    f.delete(&hook).await;

    let uid = f.user(&realm).as_uuid().to_string();
    let grants = format!("/admin/users/{uid}/permissions");
    f.post(&grants, json!({"permission": "user.read"}), 201)
        .await;
    f.get(&grants).await;
    f.delete(&format!("{grants}/user.read")).await;
    f.get("/admin/permissions").await;
    f.call("POST", "/admin/audit/verify", None, 200).await;
    f.assert_no_mismatch();
}

#[tokio::test]
async fn agents_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    let owner = f.user(&realm).as_uuid().to_string();
    let create = |name: &str| {
        json!({
            "display_name": name,
            "description": "reads mail",
            "owner_type": "user",
            "owner_id": owner,
            "capabilities": ["read"],
            "max_delegation_depth": 2,
            "endpoint_url": "https://agent.example/a",
            "scopes": []
        })
    };
    let created = f.post("/v1/agents", create("one"), 201).await;
    let id = s(&created, "id");
    let other = s(&f.post("/v1/agents", create("two"), 201).await, "id");
    let agent = format!("/v1/agents/{id}");
    f.get("/v1/agents?status=active&limit=1").await;
    f.get(&agent).await;
    f.patch(&agent, json!({"description": "reads more"})).await;
    f.get(&format!("/.well-known/agent.json?agent_id={id}"))
        .await;
    f.get(&format!("{agent}/login")).await;
    f.patch(&format!("{agent}/login"), json!({"scopes": []}))
        .await;
    f.call("POST", &format!("{agent}/login/secret"), None, 201)
        .await;

    let tools = json!([{"tool": "mail", "actions": ["read"], "constraints": {"max": 3}}]);
    let issue = json!({"agent_id": id, "tools": tools, "scope": ["read"], "aud": "api"});
    let parent = s(&f.post("/v1/aats", issue, 201).await, "aat");
    let derive = json!({"parent_aat": parent, "tools": tools, "scope": ["read"]});
    f.post("/v1/aats/derive", derive, 200).await;
    let check = json!({"aat": parent, "expected_aud": "api"});
    let claims = f.post("/v1/aats/validate", check.clone(), 200).await;
    f.delete(&format!("/v1/aats/{}", s(&claims, "jti"))).await;
    f.post("/v1/aats/validate", check, 410).await;

    let transaction = json!({
        "requesting_agent_id": id,
        "target_agent_id": other,
        "txn_id": "order-7",
        "delegation_context": {"sub": "u"}
    });
    let token = f.post("/v1/transaction-tokens", transaction, 201).await;
    let consume = json!({"token": s(&token, "token")});
    f.post("/v1/transaction-tokens/consume", consume.clone(), 200)
        .await;
    f.post("/v1/transaction-tokens/consume", consume, 409).await;

    f.get("/v1/approval-requests?status=pending").await;
    f.post("/v1/approval-requests", json!({"tool": "mail"}), 403)
        .await;
    let unknown = "/v1/approval-requests/x";
    f.call("GET", unknown, None, 404).await;
    let ttl = json!({"capability_ttl_secs": 60});
    f.post(&format!("{unknown}/approve"), ttl, 404).await;
    f.post(&format!("{unknown}/deny"), json!({"reason": "no"}), 404)
        .await;
    f.post("/v1/tools/invoke", json!({"tool": "mail"}), 403)
        .await;

    for step in ["suspend", "reactivate", "revoke"] {
        f.call("POST", &format!("{agent}/{step}"), None, 200).await;
    }
    f.delete(&agent).await;

    let policy = json!({
        "source_realm_id": system_realm().as_uuid(),
        "allowed_capabilities": ["realm.read"],
        "expires_in_secs": 600
    });
    for (caller, policies) in [
        (system_realm(), "/v1/cross-realm-policies".to_string()),
        (
            realm.clone(),
            format!("/admin/realms/{}/cross-realm-policies", realm.as_uuid()),
        ),
    ] {
        f.act_as_admin_of(&caller);
        let made = f.post(&policies, policy.clone(), 201).await;
        f.get(&policies).await;
        let one = format!("{policies}/{}", s(&made, "policy_id"));
        if policies.starts_with("/v1/") {
            f.get(&one).await;
        }
        f.delete(&one).await;
    }
    f.assert_no_mismatch();
}

#[tokio::test]
async fn the_sign_in_routes_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    let client = f.post("/clients", web_client(), 201).await;
    let (cid, secret) = (s(&client, "client_id"), s(&client, "client_secret"));
    let me = [
        ("client_id", cid.as_str()),
        ("client_secret", secret.as_str()),
    ];
    let with = |more: &[(&'static str, &'static str)]| [&me[..], more].concat();
    let found =
        f.h.identity()
            .get_realm(&realm)
            .expect("lookup")
            .expect("realm");
    for base in [String::new(), format!("/realms/{}", found.name())] {
        let grant = with(&[("grant_type", "client_credentials"), ("scope", "openid")]);
        let token = f.form(&format!("{base}/token"), &grant, 200).await;
        let token = s(&token, "access_token");
        let wrong = with(&[("grant_type", "password")]);
        f.form(&format!("{base}/token"), &wrong, 400).await;
        let no_client = [("grant_type", "client_credentials"), ("client_id", "x")];
        f.form(&format!("{base}/token"), &no_client, 401).await;
        let of_token = [&me[..], &[("token", token.as_str())]].concat();
        f.form(&format!("{base}/introspect"), &of_token, 200).await;
        f.form(&format!("{base}/revoke"), &of_token, 200).await;
        let answer = f.form(&format!("{base}/introspect"), &of_token, 200).await;
        assert_eq!(answer["active"], false, "{answer}");
        let device = with(&[("scope", "openid")]);
        f.form(&format!("{base}/device_authorization"), &device, 200)
            .await;
        let push = with(&[
            ("response_type", "code"),
            ("redirect_uri", "https://app.example/cb"),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
            ("scope", "openid"),
        ]);
        f.form(&format!("{base}/as/par"), &push, 201).await;
        let user = f.get(&format!("{base}/userinfo")).await;
        f.consent(&realm, &s(&user, "sub"), &cid);
        f.get(&format!("{base}/v1/me/permissions")).await;
        f.get(&format!("{base}/oauth/consents")).await;
        f.delete(&format!("{base}/oauth/consents/{cid}")).await;
        f.get(&format!("{base}/webauthn/credentials")).await;
        f.post(&format!("{base}/webauthn/auth/begin"), json!({}), 200)
            .await;
        let ask = json!({"permission": "user.read"});
        f.post(&format!("{base}/oauth/authorize"), ask, 200).await;
        f.get(&format!("{base}/.well-known/openid-configuration"))
            .await;
        f.get(&format!("{base}/.well-known/jwks.json")).await;
        f.call("GET", &format!("{base}/end_session"), None, 400)
            .await;
        f.form(&format!("{base}/end_session"), &[("state", "s")], 400)
            .await;
        f.call("GET", &format!("{base}/authorize?scope=openid"), None, 303)
            .await;
    }
    f.get("/.well-known/oauth-protected-resource").await;
    f.get(&format!(
        "/.well-known/oauth-protected-resource/realms/{}",
        found.name()
    ))
    .await;
    let path = format!("/v1/{}/auth/magic-link", found.name());
    f.post(&path, json!({"email": "nobody@contract.test"}), 202)
        .await;
    for path in ["/health", "/healthz", "/readyz"] {
        f.get(path).await;
    }
    f.assert_no_mismatch();
}

#[tokio::test]
async fn roles_assignments_and_groups_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    let uid = f.user(&realm).as_uuid().to_string();

    let role = f
        .post(
            "/admin/roles",
            json!({
                "name": "contract-reader",
                "description": "reads",
                "permissions": ["user.read"],
                "parent_roles": [],
                "scope_kind": "any"
            }),
            201,
        )
        .await;
    let rid = s(&role, "id");
    f.get("/admin/roles").await;
    f.get(&format!("/admin/roles/{rid}")).await;
    f.patch(
        &format!("/admin/roles/{rid}"),
        json!({"description": "reads more"}),
    )
    .await;

    let roles = format!("/admin/users/{uid}/roles");
    let assignment = f.post(&roles, json!({"role_id": rid}), 201).await;
    f.get(&roles).await;
    f.get(&format!("/admin/roles/{rid}/members")).await;
    f.delete(&format!("/admin/assignments/{}", s(&assignment, "id")))
        .await;

    let group = f
        .post(
            "/admin/groups",
            json!({"name": "Contract Group", "slug": "contract-group", "description": "g"}),
            201,
        )
        .await;
    let gid = s(&group, "id");
    f.get("/admin/groups").await;
    f.get(&format!("/admin/groups/{gid}")).await;
    f.patch(
        &format!("/admin/groups/{gid}"),
        json!({"description": "g2"}),
    )
    .await;
    let members = format!("/admin/groups/{gid}/members");
    f.post(&members, json!({"type": "user", "id": uid}), 201)
        .await;
    f.get(&members).await;
    f.delete(&format!("{members}/{uid}?type=user")).await;

    f.delete(&format!("/admin/groups/{gid}")).await;
    f.delete(&format!("/admin/roles/{rid}")).await;
    f.assert_no_mismatch();
}

#[tokio::test]
async fn organizations_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    let member = f.user(&realm);
    let uid = member.as_uuid().to_string();
    f.post(
        "/admin/roles",
        json!({"name": "contract-reader", "permissions": ["user.read"], "scope_kind": "any"}),
        201,
    )
    .await;

    let org = f
        .post(
            "/admin/organizations",
            json!({
                "slug": "contract-org",
                "display_name": "Contract Org",
                "member_limit": 5,
                "mfa_required": false,
                "attributes": {"tier": "gold"}
            }),
            201,
        )
        .await;
    let oid = s(&org, "id");
    f.get("/admin/organizations").await;
    f.get(&format!("/admin/organizations/{oid}")).await;

    let org_id = OrganizationId::new(oid.parse().unwrap());
    f.h.identity()
        .add_member(&realm, &org_id, &member, OrganizationRole::Member)
        .expect("add member");
    let roles = format!("/admin/organizations/{oid}/members/{uid}/roles");
    f.post(&roles, json!({"role_name": "contract-reader"}), 204)
        .await;
    f.get(&roles).await;
    f.delete(&format!("{roles}/contract-reader")).await;

    let update = json!({"display_name": "Contract Org 2", "status": "suspended"});
    f.patch(&format!("/admin/organizations/{oid}"), update)
        .await;
    f.delete(&format!("/admin/organizations/{oid}")).await;
    f.assert_no_mismatch();
}

#[tokio::test]
async fn audit_and_realms_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    f.post("/admin/roles", json!({"name": "audited"}), 201)
        .await;
    f.get("/admin/audit").await;
    let own = format!("/admin/realms/{}", realm.as_uuid());
    f.get(&format!("{own}/branding")).await;
    f.get(&format!("{own}/email-templates")).await;

    f.act_as_admin_of(&system_realm());
    let tid = realm.as_uuid().to_string();
    f.get("/admin/realms").await;
    f.get(&format!("/admin/realms/{tid}")).await;
    f.call("POST", &format!("/admin/realms/{tid}/suspend"), None, 200)
        .await;
    f.call("POST", &format!("/admin/realms/{tid}/unsuspend"), None, 200)
        .await;
    f.assert_no_mismatch();
}

#[tokio::test]
async fn scim_matches_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    let found =
        f.h.identity()
            .get_realm(&realm)
            .expect("lookup")
            .expect("realm");
    for base in [
        "/scim/v2".to_string(),
        format!("/realms/{}/scim/v2", found.name()),
    ] {
        let user = json!({
            "userName": format!("{}@contract.test", uuid::Uuid::new_v4().simple()),
            "name": {"givenName": "Ada", "familyName": "L"},
            "active": true
        });
        let made = f.post(&format!("{base}/Users"), user.clone(), 201).await;
        let member = s(&made, "id");
        let one = format!("{base}/Users/{member}");
        f.get(&format!("{base}/Users?count=1")).await;
        f.get(&one).await;
        f.call("PUT", &one, Some(user), 200).await;
        let off = json!({"Operations": [{"op": "replace", "path": "active", "value": false}]});
        f.patch(&one, off).await;

        let group = json!({"displayName": "Contract", "members": [{"value": member}]});
        let made = f.post(&format!("{base}/Groups"), group.clone(), 201).await;
        let team = format!("{base}/Groups/{}", s(&made, "id"));
        f.get(&format!("{base}/Groups")).await;
        f.get(&team).await;
        f.call("PUT", &team, Some(group), 200).await;
        f.delete(&team).await;
        f.delete(&one).await;
        f.call("GET", &one, None, 404).await;
        for about in ["ServiceProviderConfig", "ResourceTypes", "Schemas"] {
            f.get(&format!("{base}/{about}")).await;
        }
    }
    f.assert_no_mismatch();
}

fn members_calls() -> [(&'static str, &'static str, Option<Value>); 5] {
    [
        ("GET", "/admin/cluster/members", None),
        (
            "POST",
            "/admin/cluster/members",
            Some(json!({"node_id": 4, "address": "10.0.0.4:8421"})),
        ),
        ("POST", "/admin/cluster/members/4/promote", None),
        ("DELETE", "/admin/cluster/members/4", None),
        (
            "POST",
            "/admin/cluster/members/4/replace",
            Some(json!({"new_node_id": 5})),
        ),
    ]
}

#[tokio::test]
async fn the_members_routes_on_a_single_node_match_the_spec() {
    let mut f = Fixture::new().await;
    let realm = f.realm();
    f.act_as_admin_of(&realm);
    for (method, path, body) in members_calls() {
        f.call(method, path, body, 403).await;
    }
    f.act_as_admin_of(&system_realm());
    for (method, path, body) in members_calls() {
        f.call(method, path, body, 503).await;
    }
    f.assert_no_mismatch();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn on_a_cluster_the_members_routes_match_the_spec() {
    let mut cluster = ThreeNodes::start().await;
    let leader = cluster.leader_id;
    let follower = cluster.followers()[0].id;
    let mut f = Fixture::with_cluster(Arc::clone(&cluster.leader().cluster)).await;
    f.act_as_admin_of(&system_realm());

    f.get("/admin/cluster/members").await;
    let addr4 = cluster.start_spare(4).await.addr.clone();
    f.post(
        "/admin/cluster/members",
        json!({"node_id": 4, "address": addr4}),
        202,
    )
    .await;
    f.post(
        "/admin/cluster/members",
        json!({"node_id": 6, "address": "no-port"}),
        400,
    )
    .await;
    f.call("POST", "/admin/cluster/members/four/promote", None, 400)
        .await;
    let huge = format!("{}:8421", "h".repeat(2048));
    f.post(
        "/admin/cluster/members",
        json!({"node_id": 6, "address": huge}),
        413,
    )
    .await;
    let (status, body) = f
        .send_past_catch_up("POST", "/admin/cluster/members/4/promote", None)
        .await;
    assert_eq!(status, 200, "promote: {body}");

    f.call(
        "DELETE",
        &format!("/admin/cluster/members/{leader}"),
        None,
        409,
    )
    .await;
    let replace = format!("/admin/cluster/members/{follower}/replace");
    f.post(&replace, json!({"new_node_id": 9}), 409).await;
    let addr5 = cluster.start_spare(5).await.addr.clone();
    f.post(
        "/admin/cluster/members",
        json!({"node_id": 5, "address": addr5}),
        202,
    )
    .await;
    let (status, body) = f
        .send_past_catch_up("POST", &replace, Some(json!({"new_node_id": 5})))
        .await;
    assert_eq!(status, 200, "replace: {body}");
    f.call("DELETE", "/admin/cluster/members/4", None, 200)
        .await;

    f.assert_no_mismatch();
    cluster.shutdown();
}

fn body_without_a_token(path: &str) -> Value {
    if path.ends_with("/v1/tools/invoke") {
        json!({ "tool": "search" })
    } else if path.ends_with("/webauthn/register/complete") {
        json!({ "client_data_json": "x", "attestation_object": "x", "origin": "https://a.example" })
    } else {
        json!({})
    }
}

#[tokio::test]
async fn a_call_without_a_token_is_refused_where_the_spec_asks_for_one() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = CreateRealmRequest {
        name: "no-token".to_string(),
        config: None,
    };
    let realm = h.identity().create_realm(&realm).expect("create realm");
    let app = full_router(&h);
    let spec = Spec::merged();
    let mut wrong = Vec::new();
    let calls = documented_routes(&spec).into_iter().zip(0x7f00_0001_u32..);
    for (((method, _), path), client) in calls {
        let op = &spec.0["paths"][&path][method.to_ascii_lowercase()];
        let ways = op["security"].as_array().map_or(&[][..], Vec::as_slice);
        let names_a_token = ways.iter().any(|way| way.get("bearerAuth").is_some());
        let without_one = ways.iter().any(|way| way.get("bearerAuth").is_none());
        let uri = path
            .replace("{realm_name}", realm.name())
            .replace("{realm}", realm.name());
        let uri = fill_params(&uri, &uuid::Uuid::from_u128(1).to_string());
        let media = op["requestBody"]["content"]
            .as_object()
            .map_or(vec![JSON], |all| all.keys().map(String::as_str).collect());
        for media in media {
            let body = match media {
                JSON => body_without_a_token(&path).to_string(),
                _ => String::new(),
            };
            let req = Request::builder()
                .method(method.as_str())
                .uri(&uri)
                .header("content-type", media)
                .header("x-realm-id", realm.id().as_uuid().to_string())
                .extension(ConnectInfo(SocketAddr::from((Ipv4Addr::from(client), 9))))
                .body(Body::from(body))
                .expect("request");
            let resp = app.clone().oneshot(req).await.expect("oneshot");
            let asks_for_the_client = resp
                .headers()
                .get("www-authenticate")
                .is_some_and(|v| v.as_bytes().starts_with(b"Basic"));
            let status = resp.status().as_u16();
            let refused = status == 401 && !asks_for_the_client;
            let must_be_refused = names_a_token && !without_one;
            if (refused && !names_a_token) || (must_be_refused && !refused) {
                wrong.push(format!(
                    "{method} {path} ({media}): {status} without a token, `security`: {}",
                    op["security"]
                ));
            }
            if refused && op["responses"].get("401").is_none() {
                wrong.push(format!("{method} {path}: 401 is not documented"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}
