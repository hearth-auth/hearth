use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditEvent, AuditQuery};
use hearth::core::{OrganizationId, RealmId, SessionId, UserId};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateUserRequest, EmailBranding, EmailService, LoggingEmailSender, OrganizationRole,
    RequiredAction, SessionContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::browser::{body_text, opened_field};
use hearth_test_support::common::TestHarness;
use tower::ServiceExt as _;

const COOKIE_SECRET: [u8; 32] = [42u8; 32];
const CSRF: &str = "csrf-audit";

struct Console {
    harness: TestHarness,
    app: axum::Router,
    cookie: String,
    admin: String,
    realm: RealmId,
    realm_name: String,
}

impl Console {
    async fn open() -> Self {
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
            app: web::router(state),
            cookie: cookie(&session, &system),
            admin: admin.as_uuid().to_string(),
            harness,
            realm,
            realm_name,
        }
    }

    fn user(&self, email: &str) -> UserId {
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

    fn events_of(&self, realm: &RealmId) -> Vec<AuditEvent> {
        self.harness
            .audit()
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("audit query")
    }

    async fn submit(&self, path: &str, fields: &str) -> (String, Vec<AuditEvent>) {
        let opened = if path.ends_with("/edit") {
            self.opened(path).await
        } else {
            String::new()
        };
        self.send(self.form(path, &format!("{fields}{opened}")))
            .await
    }

    fn form(&self, path: &str, fields: &str) -> Request<Body> {
        Request::post(format!("/ui/admin/realms/{}/{path}", self.realm_name))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &self.cookie)
            .body(Body::from(format!("{fields}&_csrf={CSRF}")))
            .expect("request")
    }

    async fn opened(&self, path: &str) -> String {
        let path = format!("/ui/admin/realms/{}/{path}", self.realm_name);
        opened_field(&self.app, &self.cookie, &path).await
    }

    async fn keeps_the_version_on_an_error_page(&self, path: &str, fields: &str) {
        let opened = self.opened(path).await;
        assert!(!opened.is_empty(), "{path}");
        let request = self.form(path, &format!("{fields}{opened}"));
        let answer = self.app.clone().oneshot(request).await.expect("response");
        assert!(!answer.status().is_redirection(), "{path}");
        let version = opened.trim_start_matches("&opened=");
        assert!(body_text(answer).await.contains(version), "{path}");
    }

    async fn is_refused_as_stale(&self, path: &str, fields: &str, opened: &str) {
        let before = self.events_of(&self.realm).len();
        let request = self.form(path, &format!("{fields}{opened}"));
        let answer = self.app.clone().oneshot(request).await.expect("response");
        assert_eq!(answer.status(), StatusCode::CONFLICT, "{path}");
        assert!(body_text(answer).await.contains("nothing is saved"));
        assert_eq!(self.events_of(&self.realm).len(), before, "{path}");
    }

    async fn send(&self, mut request: Request<Body>) -> (String, Vec<AuditEvent>) {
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

    async fn changes(&self, path: &str, fields: &str, expected: &[&str]) -> String {
        let (location, events) = self.submit(path, fields).await;
        self.name_the_admin(path, &events, expected);
        location
    }

    fn name_the_admin(&self, path: &str, events: &[AuditEvent], expected: &[&str]) {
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

fn user_request(email: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: email.to_string(),
        display_name: "Someone".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        attributes: BTreeMap::new(),
    }
}

fn activate(harness: &TestHarness, realm: &RealmId, user: &UserId) {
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
    let tag = data_encoding::BASE64URL_NOPAD.encode(aws_lc_rs::hmac::sign(&key, &signed).as_ref());
    format!(
        "hearth_ui_session={}.{}.{tag}; hearth_ui_csrf={CSRF}",
        session.as_uuid(),
        realm.as_uuid()
    )
}

fn totp_code(secret: &str, unix_secs: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .expect("base32");
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let word = u32::from_be_bytes(hash[at..at + 4].try_into().expect("four bytes"));
    format!("{:06}", (word & 0x7fff_ffff) % 1_000_000)
}

fn last_segment(location: &str) -> &str {
    let path = location.split('?').next().unwrap_or_default();
    path.rsplit('/').next().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_change_in_the_console_names_the_admin() {
    let console = Console::open().await;
    let created = console
        .changes(
            "users/new",
            "email=new%40console.test&display_name=New&password=super-secret-password-12",
            &["credential_set", "user_created"],
        )
        .await;
    let created = last_segment(&created);
    console
        .changes(&format!("users/{created}/delete"), "x=1", &["user_deleted"])
        .await;

    let user = console.user("bulk@console.test");
    console
        .changes(
            "users/bulk-action",
            &format!("bulk_action=deactivate&ids={}", user.as_uuid()),
            &["user_updated"],
        )
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_or_mfa_change_in_the_console_names_the_admin_and_the_user() {
    let console = Console::open().await;
    let user = console.user("target@console.test");
    let id = user.as_uuid();
    let identity = console.harness.identity();
    for path in [
        "users/{user}/sessions/{session}/revoke",
        "sessions/{session}/revoke",
    ] {
        let session = identity
            .create_session(&console.realm, &user, &SessionContext::default())
            .expect("session");
        let path = path
            .replace("{user}", &id.to_string())
            .replace("{session}", &session.id().as_uuid().to_string());
        let (_, events) = console.submit(&path, "x=1").await;
        let seen: Vec<_> = events
            .iter()
            .map(|e| {
                let subject = e.metadata.as_ref().and_then(|m| m["subject"].as_str());
                (
                    e.action.as_str(),
                    e.actor.clone(),
                    subject.map(str::to_string),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [(
                "session_revoked",
                console.admin.clone(),
                Some(id.to_string())
            )],
            "{path}"
        );
    }

    let enrollment = identity.enroll_totp(&console.realm, &user).expect("enroll");
    let now = u64::try_from(console.harness.clock_arc().now().as_secs()).expect("time");
    identity
        .verify_totp_enrollment(
            &console.realm,
            &user,
            &totp_code(&enrollment.secret_base32, now),
        )
        .expect("verify");
    console
        .changes(
            &format!("users/{id}/reset-mfa-codes"),
            "x=1",
            &["credential_changed"],
        )
        .await;
    console
        .changes(&format!("users/{id}/disable-mfa"), "x=1", &["mfa_disabled"])
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_application_organization_or_realm_change_in_the_console_names_the_admin() {
    let console = Console::open().await;
    let app = console
        .changes(
            "applications/new",
            "client_name=App&slug=app&client_type=public&grant_authorization_code=1\
             &redirect_uris=https%3A%2F%2Fapp.example%2Fcb",
            &["client_registered"],
        )
        .await;
    let app = last_segment(&app).to_string();
    console
        .changes(
            &format!("applications/{app}/delete"),
            "x=1",
            &["client_deleted"],
        )
        .await;

    let org = console
        .changes("organizations/new", "name=Org&slug=org", &["org_created"])
        .await;
    let org = last_segment(&org).to_string();
    console
        .changes(
            &format!("organizations/{org}/status"),
            "status=Suspended",
            &["org_updated"],
        )
        .await;
    console
        .changes(
            &format!("organizations/{org}/delete"),
            "x=1",
            &["org_deleted"],
        )
        .await;

    console.harness.archive_realm(&console.realm);
    console.changes("delete", "x=1", &["realm_deleted"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_or_permission_change_in_the_console_is_recorded() {
    let console = Console::open().await;
    let user = console.user("roles@console.test");
    let id = user.as_uuid();
    let fields = "name=support&description=&scope_kind=any&permissions=user.read";
    let role = console
        .changes("rbac/roles/new", fields, &["role_created"])
        .await;
    let role = last_segment(&role).to_string();
    console
        .changes(
            &format!("rbac/roles/{role}/edit"),
            fields,
            &["role_updated"],
        )
        .await;
    console
        .changes(
            "users/bulk-action",
            &format!("bulk_action=assign_role&role_id={role}&ids={id}"),
            &["role_assigned"],
        )
        .await;
    for (action, event) in [
        ("grant", "user_permission_granted"),
        ("revoke", "user_permission_revoked"),
    ] {
        console
            .changes(
                &format!("users/{id}/permissions/{action}"),
                "permission=user.read&scope=realm",
                &[event],
            )
            .await;
    }

    let org = console
        .changes("organizations/new", "name=Org&slug=org", &["org_created"])
        .await;
    let org = last_segment(&org).to_string();
    let org_id = OrganizationId::new(org.parse().expect("org id"));
    console
        .harness
        .identity()
        .add_member(&console.realm, &org_id, &user, OrganizationRole::Member)
        .expect("member");
    let member = format!("organizations/{org}/members/{id}");
    console
        .changes(
            &format!("{member}/rbac/assign"),
            &format!("role_id={role}"),
            &["role_assigned"],
        )
        .await;
    let assignment = console
        .harness
        .rbac()
        .list_user_assignments(&console.realm, &user)
        .expect("assignments")
        .into_iter()
        .find(|a| matches!(a.scope, Scope::Org { .. }))
        .expect("organization assignment");
    console
        .changes(
            &format!("{member}/rbac/{}/unassign", assignment.id.as_uuid()),
            "x=1",
            &["role_revoked"],
        )
        .await;
    for (action, event) in [
        ("grant", "user_permission_granted"),
        ("revoke", "user_permission_revoked"),
    ] {
        console
            .changes(
                &format!("{member}/permissions/{action}"),
                &format!("permission=user.read&scope=org:{org}"),
                &[event],
            )
            .await;
    }
    console
        .changes(
            &format!("rbac/roles/{role}/delete"),
            "x=1",
            &["role_deleted"],
        )
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_change_in_the_console_is_recorded_without_its_secrets() {
    let console = Console::open().await;
    let fields = "url=https%3A%2F%2F93.184.215.14%2Fhooks%2Fpath-token\
                  &secret=a-signing-secret-of-32-characters-x&events=user_created&enabled=1";
    let mut seen = Vec::new();
    let (_, events) = console.submit("webhooks/new", fields).await;
    console.name_the_admin("webhooks/new", &events, &["webhook_created"]);
    let id = events[0].resource_id.clone();
    seen.extend(events);
    for (action, expected) in [("edit", "webhook_updated"), ("delete", "webhook_deleted")] {
        let path = format!("webhooks/{id}/{action}");
        let (_, events) = console.submit(&path, fields).await;
        console.name_the_admin(&path, &events, &[expected]);
        seen.extend(events);
    }
    let text = serde_json::to_string(&seen).expect("events");
    assert!(
        text.contains("93.184.215.14"),
        "the host is recorded: {text}"
    );
    for secret in ["path-token", "a-signing-secret"] {
        assert!(!text.contains(secret), "{secret} must not be recorded");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_removal_refuses_an_assignment_of_somebody_else() {
    let console = Console::open().await;
    let rbac = console.harness.rbac();
    let realm = &console.realm;
    let named = console.user("named@console.test");
    let holder = console.user("holder@console.test");
    let role = rbac
        .create_role(
            realm,
            &hearth::rbac::CreateRoleRequest {
                name: "support".to_string(),
                description: None,
                permissions: Vec::new(),
                parent_roles: Vec::new(),
                scope_kind: hearth::rbac::RoleScopeKind::Any,
            },
        )
        .expect("role");
    let held = rbac
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(holder.clone()),
                role_id: role.id.clone(),
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    let (held, named, other) = (held.id.as_uuid(), named.as_uuid(), uuid::Uuid::new_v4());
    let before = console.events_of(realm).len();
    for path in [
        format!("users/{named}/roles/{held}/unassign"),
        format!("organizations/{other}/members/{named}/rbac/{held}/unassign"),
        format!("groups/{other}/roles/{held}/unassign"),
    ] {
        let request = Request::post(format!("/ui/admin/realms/{}/{path}", console.realm_name))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &console.cookie)
            .body(Body::from(format!("_csrf={CSRF}")))
            .expect("request");
        let response = console
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), 404, "{path}");
        let left = rbac.list_user_assignments(realm, &holder).expect("list");
        assert_eq!(left.len(), 1, "{path}: the holder keeps the role");
    }
    assert_eq!(console.events_of(realm).len(), before, "nothing changed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_mail_or_a_reload_from_the_console_is_recorded() {
    let console = Console::open().await;
    let user = console.user("mail@console.test");
    let id = user.as_uuid();
    for (path, fields) in [
        (format!("users/{id}/reset-password"), "x=1".to_string()),
        (
            "users/bulk-action".to_string(),
            format!("bulk_action=send_invite&ids={id}"),
        ),
    ] {
        let (_, events) = console.submit(&path, &fields).await;
        console.name_the_admin(&path, &events, &["password_email_requested"]);
        assert_eq!(events[0].resource_id, id.to_string());
        assert_eq!(
            events[0].metadata.as_ref().expect("details")["kind"],
            "setup"
        );
    }

    let reload = Request::post("/ui/admin/api/config/reload")
        .header("X-CSRF-Token", CSRF)
        .body(Body::empty())
        .expect("request");
    let (_, events) = console.send(reload).await;
    console.name_the_admin("reload", &events, &["config_updated"]);
    let details = events[0].metadata.as_ref().expect("details");
    assert_eq!(details["outcome"], "reload_requested");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_form_older_than_its_record_saves_nothing() {
    let console = Console::open().await;
    let user = console.user("edited@console.test");
    let id = user.as_uuid();
    let app = "client_type=public&grant_authorization_code=1&trust_level=third_party\
               &redirect_uris=https%3A%2F%2Fapp.example%2Fcb&slug=app";
    let hook = "url=https%3A%2F%2F93.184.215.14%2Fhook&events=user_created\
                &secret=a-signing-secret-of-32-characters-x";
    let mut records = vec![(
        format!("users/{id}/edit"),
        "email=edited%40console.test&display_name=A&status=Disabled".to_string(),
        "email=edited%40console.test&display_name=B&status=Active".to_string(),
    )];
    for (kind, first, second) in [
        (
            "organizations",
            "name=Org&slug=org&status=Suspended".to_string(),
            "name=Org&slug=org&status=Active".to_string(),
        ),
        (
            "groups",
            "name=A&slug=team".to_string(),
            "name=B&slug=team".to_string(),
        ),
        (
            "rbac/roles",
            "name=support&scope_kind=any&permissions=".to_string(),
            "name=support&scope_kind=any&permissions=user.read".to_string(),
        ),
        (
            "applications",
            format!("client_name=A&{app}"),
            format!("client_name=B&{app}"),
        ),
        ("webhooks", hook.to_string(), format!("{hook}&enabled=1")),
    ] {
        let (location, events) = console.submit(&format!("{kind}/new"), &second).await;
        let id = match kind {
            "webhooks" => events[0].resource_id.as_str(),
            _ => last_segment(&location),
        };
        records.push((format!("{kind}/{id}/edit"), first, second));
    }

    for (path, first, second) in &records {
        let opened = console.opened(path).await;
        let (location, _) = console.submit(path, first).await;
        assert!(!location.is_empty(), "{path}: the first edit is saved");
        console.is_refused_as_stale(path, second, &opened).await;
        console.is_refused_as_stale(path, second, "").await;
        let (location, _) = console.submit(path, second).await;
        assert!(!location.is_empty(), "{path}: a fresh form is saved");
    }

    for (record, wrong) in [
        (0, "email=&display_name=B&status=Active"),
        (2, "name=&slug="),
        (3, "name=support&scope_kind=any&permissions=no+permission"),
        (
            4,
            "client_name=B&grant_authorization_code=1&redirect_uris=https%3A%2F%2Fa.example%2F%23f",
        ),
        (5, "url="),
    ] {
        let path = &records[record].0;
        console
            .keeps_the_version_on_an_error_page(path, wrong)
            .await;
    }

    let edit = &records[0].0;
    let opened = console.opened(edit).await;
    let elsewhere = UpdateUserRequest {
        email_otp_enabled: Some(true),
        add_required_actions: vec![RequiredAction::UpdatePassword],
        ..Default::default()
    };
    let identity = console.harness.identity();
    identity
        .update_user(&console.realm, &user, &elsewhere)
        .expect("a change of what the form does not write");
    let request = console.form(edit, &format!("{}{opened}", records[0].1));
    let answer = console.app.clone().oneshot(request).await.expect("answer");
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);

    let opened = console.opened(edit).await;
    let rbac = console.harness.rbac();
    rbac.seed_realm(&console.realm).expect("seed");
    let role = rbac.get_role_by_name(&console.realm, "realm.admin");
    let request = AssignRoleRequest {
        subject: Subject::User(user),
        role_id: role.expect("role read").expect("role").id,
        scope: Scope::Realm,
        assigned_by: None,
    };
    rbac.assign_role(&console.realm, &request).expect("assign");
    console
        .is_refused_as_stale(edit, &records[0].1, &opened)
        .await;
}
