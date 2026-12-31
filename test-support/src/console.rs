use std::collections::BTreeMap;
use std::sync::Arc;

use crate::browser::{body_text, opened_field};
use crate::common::TestHarness;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditEvent, AuditQuery};
use hearth::core::{RealmId, SessionId, UserId};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateUserRequest, EmailBranding, EmailService, LoggingEmailSender, SessionContext,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [42u8; 32];
pub const CSRF: &str = "csrf-audit";

pub struct Console {
    pub harness: TestHarness,
    pub app: axum::Router,
    pub cookie: String,
    pub admin: String,
    pub realm: RealmId,
    pub realm_name: String,
}

impl Console {
    pub async fn open() -> Self {
        Self::open_with(|state| state).await
    }

    pub async fn open_with(settings: impl FnOnce(WebState) -> WebState) -> Self {
        let harness = TestHarness::in_process().await.expect("harness");
        let realm = harness.create_realm();
        let realm_name = harness
            .identity()
            .get_realm(&realm)
            .expect("realm read")
            .expect("realm")
            .name()
            .to_string();
        let system = RealmId::new(uuid::Uuid::nil());
        let admin = harness
            .identity()
            .create_admin_user(&user_request("admin@console.test"))
            .expect("admin")
            .id()
            .clone();
        activate(&harness, &system, &admin);
        harness.rbac().seed_realm(&system).expect("seed");
        let role = harness
            .rbac()
            .get_role_by_name(&system, "realm.admin")
            .expect("role read")
            .expect("role");
        harness
            .rbac()
            .assign_role(
                &system,
                &AssignRoleRequest {
                    subject: Subject::User(admin.clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign");
        let session = harness
            .identity()
            .create_session(&system, &admin, &SessionContext::default())
            .expect("session")
            .id()
            .clone();
        let email = EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service");
        let email = Arc::new(email);
        let onboarding = OnboardingService::new(
            harness.identity_arc(),
            harness.rbac_arc(),
            Arc::clone(&email),
            std::env::temp_dir(),
        );
        let webhooks =
            hearth::webhook::EmbeddedWebhookEngine::new(harness.storage_arc(), harness.clock_arc());
        let state = WebState::new(
            harness.identity_arc(),
            harness.rbac_arc(),
            harness.audit_arc(),
            Arc::new(onboarding),
            CookieSecret::from_bytes(COOKIE_SECRET),
            Some(email),
            harness.clock_arc(),
        )
        .with_webhook(Arc::new(webhooks))
        .with_reload_notify(Arc::new(tokio::sync::Notify::new()))
        .with_dev_mode(true);
        Self {
            app: web::router(settings(state)),
            cookie: cookie(&session, &system),
            admin: admin.as_uuid().to_string(),
            harness,
            realm,
            realm_name,
        }
    }

    pub fn user(&self, email: &str) -> UserId {
        let user = self
            .harness
            .identity()
            .create_user(&self.realm, &user_request(email))
            .expect("user")
            .id()
            .clone();
        activate(&self.harness, &self.realm, &user);
        user
    }

    pub fn events_of(&self, realm: &RealmId) -> Vec<AuditEvent> {
        self.harness
            .audit()
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("audit query")
    }

    pub async fn submit(&self, path: &str, fields: &str) -> (String, Vec<AuditEvent>) {
        let opened = if path.ends_with("/edit") {
            self.opened(path).await
        } else {
            String::new()
        };
        self.send(self.form(path, &format!("{fields}{opened}")))
            .await
    }

    pub fn form(&self, path: &str, fields: &str) -> Request<Body> {
        Request::post(format!("/ui/admin/realms/{}/{path}", self.realm_name))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &self.cookie)
            .body(Body::from(format!("{fields}&_csrf={CSRF}")))
            .expect("request")
    }

    pub async fn opened(&self, path: &str) -> String {
        let path = format!("/ui/admin/realms/{}/{path}", self.realm_name);
        opened_field(&self.app, &self.cookie, &path).await
    }

    pub async fn keeps_the_version_on_an_error_page(&self, path: &str, fields: &str) {
        let opened = self.opened(path).await;
        assert!(!opened.is_empty(), "{path}");
        let request = self.form(path, &format!("{fields}{opened}"));
        let answer = self.app.clone().oneshot(request).await.expect("response");
        assert!(!answer.status().is_redirection(), "{path}");
        let version = opened.trim_start_matches("&opened=");
        assert!(body_text(answer).await.contains(version), "{path}");
    }

    pub async fn is_refused_as_stale(&self, path: &str, fields: &str, opened: &str) {
        let before = self.events_of(&self.realm).len();
        let request = self.form(path, &format!("{fields}{opened}"));
        let answer = self.app.clone().oneshot(request).await.expect("response");
        assert_eq!(answer.status(), StatusCode::CONFLICT, "{path}");
        assert!(body_text(answer).await.contains("nothing is saved"));
        assert_eq!(self.events_of(&self.realm).len(), before, "{path}");
    }

    pub async fn page(&self, path: &str) -> (StatusCode, String) {
        let request = Request::get(format!("/ui/admin/realms/{}/{path}", self.realm_name))
            .header(header::COOKIE, &self.cookie)
            .body(Body::empty())
            .expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("response");
        let status = answer.status();
        (status, body_text(answer).await)
    }

    pub async fn send(&self, mut request: Request<Body>) -> (String, Vec<AuditEvent>) {
        let path = request.uri().path().to_string();
        request
            .headers_mut()
            .insert(header::COOKIE, self.cookie.parse().expect("cookie"));
        let system = RealmId::new(uuid::Uuid::nil());
        let before = [self.events_of(&self.realm), self.events_of(&system)].concat();
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        assert!(
            status.is_success() || status.is_redirection(),
            "{path}: {status}"
        );
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let mut after = [self.events_of(&self.realm), self.events_of(&system)].concat();
        after.retain(|e| before.iter().all(|b| b.id != e.id));
        (location, after)
    }

    pub async fn changes(&self, path: &str, fields: &str, expected: &[&str]) -> String {
        let (location, events) = self.submit(path, fields).await;
        self.name_the_admin(path, &events, expected);
        location
    }

    pub fn name_the_admin(&self, path: &str, events: &[AuditEvent], expected: &[&str]) {
        let mut actions: Vec<_> = events.iter().map(|e| e.action.as_str()).collect();
        actions.sort_unstable();
        assert_eq!(actions, expected, "{path}: each change has one event");
        for event in events {
            assert_eq!(
                event.actor,
                self.admin,
                "{path}: {} must name the admin",
                event.action.as_str()
            );
        }
    }
}

pub fn user_request(email: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: email.to_string(),
        display_name: "Someone".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: BTreeMap::new(),
    }
}

pub fn activate(harness: &TestHarness, realm: &RealmId, user: &UserId) {
    harness
        .identity()
        .update_user(
            realm,
            user,
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
}

fn cookie(session: &SessionId, realm: &RealmId) -> String {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &COOKIE_SECRET);
    let mut signed = session.as_uuid().as_bytes().to_vec();
    signed.push(b'|');
    signed.extend_from_slice(realm.as_uuid().as_bytes());
    let tag = URL_SAFE_NO_PAD.encode(aws_lc_rs::hmac::sign(&key, &signed));
    format!(
        "hearth_ui_session={}.{}.{tag}; hearth_ui_csrf={CSRF}",
        session.as_uuid(),
        realm.as_uuid()
    )
}
