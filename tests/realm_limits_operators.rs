use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use hearth::core::{RealmId, SessionId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateUserRequest, OperatorTokenIssuer, SessionContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::common;
use serde_json::{json, Value};
use tower::ServiceExt as _;

const SECRET: [u8; 32] = [42; 32];
const CSRF: &str = "csrf";
const TTL: Duration = Duration::from_secs(600);

struct Fixture {
    h: common::TestHarness,
    ui: axum::Router,
    api: axum::Router,
    system: RealmId,
    tenant: RealmId,
    tenant_name: String,
    operator: UserId,
    operator_token: String,
    realm_admin_token: String,
}

fn person(h: &common::TestHarness, realm: &RealmId) -> UserId {
    let request = CreateUserRequest {
        email: format!("{}@example.com", uuid::Uuid::new_v4()),
        display_name: "Admin".into(),
        ..CreateUserRequest::default()
    };
    let user = if realm.as_uuid().is_nil() {
        h.identity().create_admin_user(&request)
    } else {
        h.identity().create_user(realm, &request)
    };
    let user = user.expect("user").id().clone();
    let active = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    h.identity()
        .update_user(realm, &user, &active)
        .expect("active");
    let role = h.rbac().get_role_by_name(realm, "realm.admin");
    let request = AssignRoleRequest {
        subject: Subject::User(user.clone()),
        role_id: role.expect("lookup").expect("seed role").id,
        scope: Scope::Realm,
        assigned_by: None,
    };
    h.rbac().assign_role(realm, &request).expect("role");
    user
}

fn token(h: &common::TestHarness, realm: &RealmId, user: &UserId) -> String {
    common::user_token_pair(h.identity(), realm, user)
        .access_token()
        .to_string()
}

fn console(h: &common::TestHarness) -> axum::Router {
    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".into(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let onboarding = OnboardingService::new(
        h.identity_arc(),
        h.rbac_arc(),
        Arc::new(email.expect("email")),
        tempfile::tempdir().expect("tempdir").keep(),
    );
    let state = WebState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        Arc::new(onboarding),
        CookieSecret::from_bytes(SECRET),
        None,
        h.clock_arc(),
    );
    web::router(state.with_dev_mode(true))
}

async fn fixture() -> Fixture {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system = RealmId::new(uuid::Uuid::nil());
    let tenant = h.create_realm();
    for realm in [&system, &tenant] {
        h.rbac().seed_realm(realm).expect("seed");
    }
    let tenant_name = h.identity().get_realm(&tenant).unwrap().unwrap();
    let operator = person(&h, &system);
    let realm_admin = person(&h, &tenant);
    let state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
        .with_agent_identity(true)
        .with_agent_advanced(true);
    Fixture {
        ui: console(&h),
        api: hearth::protocol::http::router(Arc::new(state)),
        operator_token: token(&h, &system, &operator),
        realm_admin_token: token(&h, &tenant, &realm_admin),
        tenant_name: tenant_name.name().to_string(),
        h,
        system,
        tenant,
        operator,
    }
}

impl Fixture {
    async fn api(
        &self,
        method: Method,
        uri: &str,
        (realm, token): (&RealmId, &str),
        body: Value,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-Realm-ID", realm.as_uuid().to_string())
            .header("Authorization", format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let answer = self.api.clone().oneshot(request).await.expect("answer");
        let status = answer.status();
        let bytes = to_bytes(answer.into_body(), 1 << 20).await.expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn as_realm_admin(&self) -> (&RealmId, &str) {
        (&self.tenant, &self.realm_admin_token)
    }

    fn as_operator(&self) -> (&RealmId, &str) {
        (&self.system, &self.operator_token)
    }

    fn policies(&self) -> String {
        format!(
            "/admin/realms/{}/cross-realm-policies",
            self.tenant.as_uuid()
        )
    }

    fn policy(&self, capabilities: &[&str]) -> Value {
        json!({"source_realm_id": self.system, "allowed_capabilities": capabilities})
    }

    async fn limit_operators(&self) -> String {
        let body = self.policy(&[]);
        let uri = "/v1/cross-realm-policies";
        let (status, made) = self
            .api(Method::POST, uri, self.as_realm_admin(), body)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        made["policy_id"].as_str().expect("policy_id").to_string()
    }

    fn operator_token_from(&self, issuer: &OperatorTokenIssuer) -> String {
        self.h
            .identity()
            .issue_operator_token(&self.operator, TTL, issuer)
            .expect("operator token")
            .access_token()
            .to_string()
    }

    fn cookie(&self) -> String {
        use hmac::{Hmac, Mac};
        let session = self
            .h
            .identity()
            .create_session(&self.system, &self.operator, &SessionContext::default())
            .expect("session");
        let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&SECRET).expect("key");
        mac.update(session.id().as_uuid().as_bytes());
        mac.update(b"|");
        mac.update(self.system.as_uuid().as_bytes());
        let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
        format!(
            "hearth_ui_session={}.{}.{tag}; hearth_ui_csrf={CSRF}",
            session.id().as_uuid(),
            self.system.as_uuid(),
        )
    }

    async fn console(&self, method: Method, path: &str, form: &str) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/ui/admin/{path}"))
            .header(header::COOKIE, self.cookie())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={CSRF}&{form}")))
            .expect("request");
        let answer = self.ui.clone().oneshot(request).await.expect("answer");
        let status = answer.status();
        let bytes = to_bytes(answer.into_body(), 1 << 22).await.expect("body");
        (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
    }
}

#[tokio::test]
async fn an_administrator_of_a_realm_limits_the_server_operators() {
    let f = fixture().await;
    let realm = format!("/admin/realms/{}", f.tenant.as_uuid());
    let (before, _) = f.api(Method::GET, &realm, f.as_operator(), json!({})).await;
    assert_eq!(before, StatusCode::OK, "no policy: the operator may enter");

    let first = f.limit_operators().await;
    let (limited, body) = f.api(Method::GET, &realm, f.as_operator(), json!({})).await;
    assert_eq!(limited, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "cross_realm_capability_not_allowed");

    let body = f.policy(&["hearth.admin"]);
    let (made, _) = f
        .api(Method::POST, &f.policies(), f.as_realm_admin(), body)
        .await;
    assert_eq!(made, StatusCode::CREATED, "the realm may allow it again");
    let (allowed, _) = f.api(Method::GET, &realm, f.as_operator(), json!({})).await;
    assert_eq!(allowed, StatusCode::OK);

    let uri = format!("/v1/cross-realm-policies/{first}");
    let (gone, _) = f
        .api(Method::DELETE, &uri, f.as_realm_admin(), json!({}))
        .await;
    assert_eq!(gone, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_operator_cannot_lift_or_widen_the_limit_over_the_network() {
    let f = fixture().await;
    let policy = f.limit_operators().await;
    let one = format!("{}/{policy}", f.policies());
    let console_session_id = SessionId::generate();
    let from_console = f.operator_token_from(&OperatorTokenIssuer::Console { console_session_id });

    for token in [&f.operator_token, &from_console] {
        let caller = (&f.system, token.as_str());
        let (status, body) = f.api(Method::DELETE, &one, caller, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "realm_limits_operators");
        for capabilities in [&["hearth.admin"][..], &["*"], &[]] {
            let wider = f.policy(capabilities);
            let (status, body) = f.api(Method::POST, &f.policies(), caller, wider).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{capabilities:?}: {body}");
        }
        let (status, seen) = f.api(Method::GET, &f.policies(), caller, json!({})).await;
        assert_eq!(status, StatusCode::OK, "an operator may read the limit");
        assert_eq!(seen["items"].as_array().map(Vec::len), Some(1));
    }
}

#[tokio::test]
async fn a_limit_that_still_allows_operators_is_the_realms_to_change() {
    let f = fixture().await;
    let body = json!({
        "source_realm_id": f.system,
        "allowed_capabilities": ["hearth.admin"],
        "expires_in_secs": 3600,
    });
    let (status, _) = f
        .api(Method::POST, &f.policies(), f.as_realm_admin(), body)
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let longer = f.policy(&["hearth.admin"]);
    let (status, _) = f
        .api(Method::POST, &f.policies(), f.as_operator(), longer)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_token_made_on_the_server_lifts_the_limit() {
    let f = fixture().await;
    let policy = f.limit_operators().await;
    let token = f.operator_token_from(&OperatorTokenIssuer::HostCli);
    let on_the_server = (&f.system, token.as_str());

    let realm = format!("/admin/realms/{}", f.tenant.as_uuid());
    let (status, _) = f.api(Method::GET, &realm, on_the_server, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "it still obeys the limit");

    let one = format!("{}/{policy}", f.policies());
    let (status, body) = f.api(Method::DELETE, &one, on_the_server, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = f.api(Method::GET, &realm, f.as_operator(), json!({})).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_console_obeys_the_limit() {
    let f = fixture().await;
    let users = format!("realms/{}/users", f.tenant_name);
    let new_user = format!("{users}/new");
    for path in [&users, &new_user] {
        let (status, _) = f.console(Method::GET, path, "").await;
        assert_eq!(status, StatusCode::OK, "{path} without a limit");
    }

    let policy = f.limit_operators().await;
    let realm = format!("realms/{}", f.tenant_name);
    let encoded = new_user.replacen("test-", "%74est-", 1);
    for path in [&realm, &users, &new_user, &encoded] {
        let (status, page) = f.console(Method::GET, path, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            page.contains("limits what server operators may do"),
            "{page}"
        );
    }
    let form = "email=new%40example.com&display_name=New";
    let (status, _) = f.console(Method::POST, &new_user, form).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f.console(Method::GET, "realms", "").await;
    assert_eq!(status, StatusCode::OK, "the list of realms stays open");
    let (status, _) = f.console(Method::GET, "realms/system/users", "").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the operator's own realm stays open"
    );

    let uri = format!("/v1/cross-realm-policies/{policy}");
    f.api(Method::DELETE, &uri, f.as_realm_admin(), json!({}))
        .await;
    let (status, _) = f.console(Method::GET, &users, "").await;
    assert_eq!(status, StatusCode::OK, "the limit is gone");
}
