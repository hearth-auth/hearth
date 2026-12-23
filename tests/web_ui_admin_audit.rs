use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request};
use hearth::audit::{AuditEvent, AuditQuery};
use hearth::core::{OrganizationId, RealmId, SessionId, UserId};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateUserRequest, EmailBranding, EmailService, LoggingEmailSender, OrganizationRole,
    SessionContext, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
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
    config: tempfile::TempDir,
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
        let config = tempfile::tempdir().expect("config dir");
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
        .with_config_path(config.path().join("hearth.yaml"))
        .with_dev_mode(true);
        Self {
            app: web::router(state),
            cookie: cookie(&session, &system),
            admin: admin.as_uuid().to_string(),
            harness,
            realm,
            realm_name,
            config,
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
        let request = Request::post(format!("/ui/admin/realms/{}/{path}", self.realm_name))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("{fields}&_csrf={CSRF}")))
            .expect("request");
        self.send(request).await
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
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &COOKIE_SECRET);
    let mut signed = session.as_uuid().as_bytes().to_vec();
    signed.push(b'|');
    signed.extend_from_slice(realm.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(ring::hmac::sign(&key, &signed).as_ref());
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
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = ring::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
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
            &["credential_set", "user_created", "user_updated"],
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
async fn a_configuration_change_in_the_console_is_recorded() {
    let console = Console::open().await;
    let yaml = format!(
        "server:\n  trust_forwarded_proto: true\n  trusted_proxies: [\"127.0.0.1\"]\n\
         security:\n  key_encryption_key: \"{}\"\n\
         oidc:\n  issuer: \"https://auth.example.test\"\n\
         email:\n  allow_log_transport_in_production: true\n\
         realms:\n  other: {{}}\n",
        "1".repeat(64)
    );
    let body: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("yaml", &yaml)
        .append_pair("_csrf", CSRF)
        .finish();
    let apply = Request::post("/ui/admin/settings/editor/apply")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("request");
    let (_, events) = console.send(apply).await;
    console.name_the_admin("apply", &events, &["config_updated"]);
    let details = events[0].metadata.as_ref().expect("details");
    let archived = details["archived_realms"].as_array().expect("a list");
    assert!(archived.iter().any(|r| r == console.realm_name.as_str()));
    let written = std::fs::read_to_string(console.config.path().join("hearth.yaml"));
    assert_eq!(written.expect("config file"), yaml);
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
