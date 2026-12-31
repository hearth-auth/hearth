use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateUserRequest, MfaProof, SessionContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::auth::issue_auth_cookies;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

use crate::common::TestHarness;

const COOKIE_SECRET: [u8; 32] = [42; 32];
const CSRF: &str = "page-csrf";

#[derive(Clone)]
pub struct Pages {
    router: axum::Router,
}

pub struct Page {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub html: String,
}

impl Page {
    #[must_use]
    pub fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .map_or("", |value| value.to_str().expect("location"))
    }
}

impl Pages {
    #[must_use]
    pub fn new(h: &TestHarness, agent_identity: bool, agent_approval: bool) -> Self {
        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".into(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service");
        let data = tempfile::tempdir().expect("tempdir").keep();
        let onboarding =
            OnboardingService::new(h.identity_arc(), h.rbac_arc(), Arc::new(email), data);
        let state = WebState::new(
            h.identity_arc(),
            h.rbac_arc(),
            h.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(COOKIE_SECRET),
            None,
            h.clock_arc(),
        )
        .with_dev_mode(true)
        .with_agent_identity(agent_identity)
        .with_agent_approval(agent_approval);
        Self {
            router: web::router(state),
        }
    }

    pub async fn get(&self, cookie: &str, path: &str) -> Page {
        self.send(cookie, "GET", path, "").await
    }

    pub async fn post(&self, cookie: &str, path: &str, form: &str) -> Page {
        let form = format!("_csrf={CSRF}&{form}");
        self.send(cookie, "POST", path, &form).await
    }

    async fn send(&self, cookie: &str, method: &str, path: &str, form: &str) -> Page {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.to_string()))
            .expect("request");
        let answer = self.router.clone().oneshot(request).await.expect("answer");
        let (status, headers) = (answer.status(), answer.headers().clone());
        let body = to_bytes(answer.into_body(), 4 << 20).await.expect("body");
        Page {
            status,
            headers,
            html: String::from_utf8(body.to_vec()).expect("text"),
        }
    }
}

#[must_use]
pub fn signed_in(h: &TestHarness, realm: &RealmId, user: &UserId) -> String {
    let context = SessionContext {
        mfa_proof: MfaProof::Proved,
        ..SessionContext::default()
    };
    let session = h
        .identity()
        .create_session(realm, user, &context)
        .expect("session");
    let secret = CookieSecret::from_bytes(COOKIE_SECRET);
    let cookies = issue_auth_cookies(&secret, realm, session.id(), false);
    let session = cookies.session_cookie.split(';').next().expect("cookie");
    format!("{session}; hearth_ui_csrf={CSRF}")
}

#[must_use]
pub fn operator(h: &TestHarness) -> (UserId, String) {
    let system = RealmId::new(uuid::Uuid::nil());
    h.rbac().seed_realm(&system).expect("seed system realm");
    let request = CreateUserRequest {
        email: format!("operator-{}@example.com", uuid::Uuid::new_v4()),
        display_name: "Operator".to_string(),
        ..CreateUserRequest::default()
    };
    let user = h.identity().create_admin_user(&request).expect("operator");
    let active = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    h.identity()
        .update_user(&system, user.id(), &active)
        .expect("active");
    let role = h.rbac().get_role_by_name(&system, "realm.admin");
    let assign = AssignRoleRequest {
        subject: Subject::User(user.id().clone()),
        role_id: role.expect("lookup").expect("seeded role").id,
        scope: Scope::Realm,
        assigned_by: None,
    };
    h.rbac().assign_role(&system, &assign).expect("assign");
    let cookie = signed_in(h, &system, user.id());
    (user.id().clone(), cookie)
}
