use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::{Clock, RealmId, SessionId, SystemClock};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, OrganizationRole,
    RealmConfig, UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::browser::opened_field;
use tower::ServiceExt;

const COOKIE_SECRET_BYTES: [u8; 32] = [42u8; 32];

fn null_email_service() -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::new(LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

struct Rig {
    app: axum::Router,
    org_id: hearth::core::OrganizationId,
    member_user_id: hearth::core::UserId,
    admin_session_id: SessionId,
    admin_realm_id: RealmId,
    org_realm_id: RealmId,
    audit: Arc<dyn hearth::audit::AuditEngine>,
    rbac: Arc<dyn RbacEngine>,
    identity: Arc<dyn IdentityEngine>,
}

#[allow(clippy::too_many_lines)]
fn build_rig() -> Rig {
    build_rig_with_email(None)
}

#[allow(clippy::too_many_lines)]
fn build_rig_with_email(email: Option<Arc<EmailService>>) -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("open storage"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    ) as Arc<dyn IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: None,
        })
        .expect("create realm");

    let admin_realm_id = RealmId::new(uuid::Uuid::nil());
    let admin_user = identity
        .create_admin_user(&CreateUserRequest {
            email: "admin@acme.test".to_string(),
            display_name: "Admin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin user");
    identity
        .set_password(
            &admin_realm_id,
            admin_user.id(),
            &CleartextPassword::from_string("correct-horse-battery-staple".to_string()),
        )
        .expect("set admin password");
    identity
        .update_user(
            &admin_realm_id,
            admin_user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate admin");
    let admin_session = identity
        .create_session(
            &admin_realm_id,
            admin_user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create admin session");

    authz.seed_realm(&admin_realm_id).expect("seed");
    let admin_role = authz
        .get_role_by_name(&admin_realm_id, "realm.admin")
        .expect("lookup")
        .expect("seed role");
    authz
        .assign_role(
            &admin_realm_id,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(admin_user.id().clone()),
                role_id: admin_role.id.clone(),
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin role");

    let member_user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "bob@acme.test".to_string(),
                display_name: "Bob".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create member user");

    let org = identity
        .create_organization(
            realm.id(),
            &CreateOrganizationRequest {
                name: "Customer One".to_string(),
                slug: "customer-one".to_string(),
                description: None,
                config: None,
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect("create org");

    identity
        .add_member(
            realm.id(),
            org.id(),
            member_user.id(),
            OrganizationRole::Member,
        )
        .expect("add member");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET_BYTES),
        email,
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    let app = web::router(state);

    Rig {
        app,
        org_id: org.id().clone(),
        member_user_id: member_user.id().clone(),
        admin_session_id: admin_session.id().clone(),
        admin_realm_id,
        org_realm_id: realm.id().clone(),
        audit,
        rbac: authz,
        identity,
    }
}

fn admin_cookie(rig: &Rig, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
    mac.update(rig.admin_session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.admin_realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        rig.admin_session_id.as_uuid(),
        rig.admin_realm_id.as_uuid(),
        tag,
        csrf,
    )
}

#[tokio::test]
async fn update_role_htmx_returns_row_partial_and_show_toast_trigger() {
    let rig = build_rig();
    let csrf = "csrf-htmx";
    let cookie = admin_cookie(&rig, csrf);
    let form = format!("role=Admin&_csrf={csrf}");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/ui/admin/realms/acme/organizations/{}/members/{}/role",
                    rig.org_id.as_uuid(),
                    rig.member_user_id.as_uuid()
                ))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("HX-Request", "true")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);

    let trigger = response
        .headers()
        .get("hx-trigger")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        trigger.contains("showToast"),
        "hx-trigger must carry the `showToast` event name; got: {trigger}"
    );
    assert!(
        trigger.contains("\"kind\":\"success\""),
        "hx-trigger must advertise kind=success on happy path; got: {trigger}"
    );

    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body).expect("utf-8");
    assert!(body.contains("<tr"), "response must be a <tr> partial");
    assert!(
        body.contains(r#"value="Admin" selected"#),
        "Admin must be the selected option in the refreshed row; got: {body}"
    );
}

#[tokio::test]
async fn update_role_non_htmx_returns_303_redirect() {
    let rig = build_rig();
    let csrf = "csrf-plain";
    let cookie = admin_cookie(&rig, csrf);
    let form = format!("role=Admin&_csrf={csrf}");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/ui/admin/realms/acme/organizations/{}/members/{}/role",
                    rig.org_id.as_uuid(),
                    rig.member_user_id.as_uuid()
                ))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        location.starts_with(&format!(
            "/ui/admin/realms/acme/organizations/{}",
            rig.org_id.as_uuid()
        )),
        "expected redirect to org detail, got: {location}"
    );
}

#[tokio::test]
async fn remove_member_htmx_returns_empty_body_and_toast_trigger() {
    let rig = build_rig();
    let csrf = "csrf-rm";
    let cookie = admin_cookie(&rig, csrf);
    let form = format!("_csrf={csrf}");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/ui/admin/realms/acme/organizations/{}/members/{}/remove",
                    rig.org_id.as_uuid(),
                    rig.member_user_id.as_uuid()
                ))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("HX-Request", "true")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let trigger = response
        .headers()
        .get("hx-trigger")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        trigger.contains("showToast"),
        "hx-trigger must carry the `showToast` event; got: {trigger}"
    );
}

#[tokio::test]
async fn bulk_add_route_is_gone() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-bulk");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/ui/admin/realms/acme/organizations/{}/members/bulk",
                    rig.org_id.as_uuid()
                ))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(""))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert!(
        response.status() == StatusCode::NOT_FOUND
            || response.status() == StatusCode::METHOD_NOT_ALLOWED,
        "expected 404 or 405, got {}",
        response.status()
    );
}

#[tokio::test]
async fn create_org_accepts_empty_max_members() {
    let rig = build_rig();
    let csrf = "csrf-empty-max";
    let cookie = admin_cookie(&rig, csrf);
    let body =
        format!("name=New+Customer&slug=new-customer&description=&max_members=&_csrf={csrf}");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/acme/organizations/new")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::SEE_OTHER,
        "create-org with empty max_members must redirect to detail, \
         not return a form-deserialization error"
    );
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        location.starts_with("/ui/admin/realms/acme/organizations/"),
        "expected redirect to org detail, got: {location}"
    );
}

#[tokio::test]
async fn edit_org_accepts_empty_max_members() {
    let rig = build_rig();
    let csrf = "csrf-edit-empty";
    let cookie = admin_cookie(&rig, csrf);
    let edit = format!(
        "/ui/admin/realms/acme/organizations/{}/edit",
        rig.org_id.as_uuid()
    );
    let opened = opened_field(&rig.app, &cookie, &edit).await;
    let body =
        format!("name=Customer+One&description=&status=Active&max_members=&_csrf={csrf}{opened}");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(edit)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::SEE_OTHER,
        "edit-org with empty max_members must redirect to detail, \
         not return a form-deserialization error"
    );
}

async fn org_page(rig: &Rig, cookie: &str, path: &str) -> String {
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let body = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("body");
    String::from_utf8(body.to_vec()).expect("utf-8")
}

fn shown_org_mfa(detail: &str) -> &str {
    let row = detail
        .split("Members need MFA</dt>")
        .nth(1)
        .expect("the MFA row");
    let value = row.split("</dd>").next().expect("its value");
    value[value.find('>').expect("dd tag") + 1..].trim()
}

fn mfa_checkbox(edit: &str) -> &str {
    let input = edit
        .split(r#"id="mfa_required""#)
        .nth(1)
        .expect("the MFA checkbox");
    &input[..input.find('>').expect("input end")]
}

#[tokio::test]
async fn org_pages_show_the_stored_mfa_setting() {
    let rig = build_rig();
    let csrf = "csrf-org-mfa";
    let cookie = admin_cookie(&rig, csrf);
    let detail = format!(
        "/ui/admin/realms/acme/organizations/{}",
        rig.org_id.as_uuid()
    );
    let edit = format!("{detail}/edit");

    assert_eq!(
        shown_org_mfa(&org_page(&rig, &cookie, &detail).await),
        "Only when the realm requires it"
    );
    assert!(!mfa_checkbox(&org_page(&rig, &cookie, &edit).await).contains("checked"));
    let opened = opened_field(&rig.app, &cookie, &edit).await;

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&edit)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "name=Customer+One&description=&status=Active&max_members=&mfa_required=1&_csrf={csrf}{opened}"
                )))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    assert_eq!(
        shown_org_mfa(&org_page(&rig, &cookie, &detail).await),
        "Yes"
    );
    assert!(mfa_checkbox(&org_page(&rig, &cookie, &edit).await).contains("checked"));
}

#[tokio::test]
async fn the_console_refuses_mfa_that_no_allowed_method_can_meet() {
    let rig = build_rig();
    let csrf = "csrf-org-unmet";
    let cookie = admin_cookie(&rig, csrf);
    let config = RealmConfig {
        mfa_required: Some(false).into(),
        mfa_methods: Some(vec!["email_otp".to_string()]),
        ..RealmConfig::default()
    };
    let update = UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    rig.identity
        .update_realm(&rig.org_realm_id, &update)
        .expect("update realm");
    let orgs = "/ui/admin/realms/acme/organizations";
    let edit = format!("{orgs}/{}/edit", rig.org_id.as_uuid());
    let opened = opened_field(&rig.app, &cookie, &edit).await;
    for path in [format!("{orgs}/new"), edit] {
        let response = rig
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&path)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "name=Typed+Name&slug=typed-name&description=&status=Active\
                         &max_members=7&mfa_required=1&_csrf={csrf}{opened}"
                    )))
                    .expect("build request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let page = String::from_utf8(body.to_vec()).expect("utf-8");
        assert!(page.contains("mfa_methods"), "{path}: names the setting");
        assert!(page.contains("Typed Name"), "{path}: keeps the form");
        assert!(mfa_checkbox(&page).contains("checked"), "{path}");
    }
    let org = rig
        .identity
        .get_organization(&rig.org_realm_id, &rig.org_id)
        .expect("lookup")
        .expect("org");
    assert_eq!(org.name(), "Customer One");
}

#[tokio::test]
async fn org_status_toggle_writes_an_audit_event() {
    let rig = build_rig();
    let csrf = "csrf-status";
    let cookie = admin_cookie(&rig, csrf);
    let form = format!("status=Suspended&_csrf={csrf}");

    let before = rig
        .audit
        .query(&hearth::audit::AuditQuery {
            realm_id: rig.org_realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: None,
            limit: Some(1000),
            agent_id: None,
            tool: None,
        })
        .expect("query audit before")
        .len();

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/ui/admin/realms/acme/organizations/{}/status",
                    rig.org_id.as_uuid()
                ))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        response.status(),
        StatusCode::SEE_OTHER,
        "status toggle should redirect on success"
    );

    let events = rig
        .audit
        .query(&hearth::audit::AuditQuery {
            realm_id: rig.org_realm_id.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: None,
            limit: Some(1000),
            agent_id: None,
            tool: None,
        })
        .expect("query audit after");

    assert!(
        events.len() > before,
        "changing an organization's status must append at least one audit event \
         (before={before}, after={})",
        events.len()
    );

    let org_uuid = rig.org_id.as_uuid().to_string();
    let matched = events.iter().find(|e| {
        e.resource_type == "org"
            && e.resource_id == org_uuid
            && e.metadata
                .as_ref()
                .and_then(|m| m.get("op"))
                .and_then(serde_json::Value::as_str)
                == Some("status_change")
    });
    let found = matched.expect("an audit event describing the org status change must exist");
    assert_eq!(
        found
            .metadata
            .as_ref()
            .and_then(|m| m.get("status"))
            .and_then(serde_json::Value::as_str),
        Some("Suspended"),
        "the audit event must record the new status"
    );
}

struct RefusingSender;

impl hearth::identity::email::EmailSender for RefusingSender {
    fn send(
        &self,
        _message: &hearth::identity::email::EmailMessage,
    ) -> Result<(), hearth::identity::email::EmailError> {
        Err(hearth::identity::email::EmailError::Transport {
            reason: "connection refused".to_string(),
        })
    }
}

fn refusing_email_service() -> Arc<EmailService> {
    Arc::new(
        EmailService::new(
            Arc::new(RefusingSender),
            "Hearth".to_string(),
            None,
            EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    )
}

fn flash_from(resp: &axum::response::Response) -> (String, String) {
    let raw = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("hearth_ui_flash="))
        .expect("a flash cookie must be set");
    let value = raw
        .trim_start_matches("hearth_ui_flash=")
        .split(';')
        .next()
        .expect("cookie value");
    let (msg_b64, kind) = value.rsplit_once('.').expect("flash cookie shape");
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(msg_b64.as_bytes())
        .expect("flash base64");
    (
        String::from_utf8(bytes).expect("flash utf8"),
        kind.to_string(),
    )
}

async fn post_invite(rig: &Rig, email: &str) -> axum::response::Response {
    let cookie = admin_cookie(rig, "csrf-invite");
    rig.app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/ui/admin/realms/acme/organizations/{}/invite",
                    rig.org_id.as_uuid()
                ))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "email={email}&role=Member&_csrf=csrf-invite"
                )))
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
async fn invite_reports_failure_when_the_transport_refuses_the_message() {
    let rig = build_rig_with_email(Some(refusing_email_service()));
    let resp = post_invite(&rig, "invitee%40acme.test").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let (message, kind) = flash_from(&resp);
    assert_ne!(
        kind, "success",
        "an invitation whose email was refused must not flash success: {message}"
    );
    assert!(
        !message.contains("Invitation sent to"),
        "the admin must not be told the invitation was sent: {message}"
    );
    assert!(
        message.contains("could not be delivered"),
        "the flash must say what actually happened: {message}"
    );
}

#[derive(Clone, Default)]
struct Outbox(Arc<std::sync::Mutex<Vec<String>>>);

impl hearth::identity::email::EmailSender for Outbox {
    fn send(
        &self,
        message: &hearth::identity::email::EmailMessage,
    ) -> Result<(), hearth::identity::email::EmailError> {
        self.0
            .lock()
            .expect("outbox")
            .push(message.text_body.clone());
        Ok(())
    }
}

#[tokio::test]
async fn both_invitation_mails_link_to_the_page_of_their_realm() {
    let outbox = Outbox::default();
    let service = EmailService::new(
        Arc::new(outbox.clone()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    let rig = build_rig_with_email(Some(Arc::new(service.expect("email service"))));
    let resp = post_invite(&rig, "invitee%40acme.test").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let invited = rig
        .identity
        .list_invitations(&rig.org_realm_id, &rig.org_id, None, 10)
        .expect("invitations");
    let resend = format!(
        "/ui/admin/realms/acme/organizations/{}/invitations/{}/resend",
        rig.org_id.as_uuid(),
        invited.items[0].id().as_uuid()
    );
    let request = Request::builder()
        .method("POST")
        .uri(resend)
        .header(header::COOKIE, admin_cookie(&rig, "csrf-invite"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("_csrf=csrf-invite"))
        .expect("request");
    let resp = rig.app.clone().oneshot(request).await.expect("response");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let mails = outbox.0.lock().expect("outbox");
    assert_eq!(mails.len(), 2);
    for mail in mails.iter() {
        assert!(
            mail.contains("/ui/realms/acme/accept-invitation?token="),
            "{mail}"
        );
    }
}

#[tokio::test]
async fn invite_reports_that_nothing_was_sent_when_no_transport_is_configured() {
    let rig = build_rig();
    let resp = post_invite(&rig, "invitee%40acme.test").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let (message, kind) = flash_from(&resp);
    assert_ne!(
        kind, "success",
        "with no transport configured nothing was sent: {message}"
    );
    assert!(
        !message.contains("Invitation sent to"),
        "the admin must not be told the invitation was sent: {message}"
    );
    assert!(
        message.contains("no email transport is configured"),
        "the flash must name the cause: {message}"
    );
}

#[tokio::test]
async fn an_admin_role_cannot_be_assigned_for_one_organization_in_the_console() {
    let rig = build_rig();
    let realm = &rig.org_realm_id;
    rig.rbac.seed_realm(realm).expect("seed realm");
    let group = rig
        .rbac
        .create_group(
            realm,
            &hearth::rbac::CreateGroupRequest {
                name: "Staff".into(),
                slug: "staff".into(),
                description: None,
            },
        )
        .expect("group")
        .id;
    let csrf = "csrf-org-scope";
    let org = rig.org_id.as_uuid();
    let user = rig.member_user_id.as_uuid();
    let forms = [
        format!("/ui/admin/realms/acme/organizations/{org}/members/{user}/rbac/assign"),
        format!("/ui/admin/realms/acme/users/{user}/roles/assign"),
        format!(
            "/ui/admin/realms/acme/groups/{}/roles/assign",
            group.as_uuid()
        ),
    ];
    let take_assignments = || {
        let mut found = rig
            .rbac
            .list_user_assignments(realm, &rig.member_user_id)
            .expect("user assignments");
        found.extend(
            rig.rbac
                .list_group_assignments(realm, &group)
                .expect("group assignments"),
        );
        for assignment in &found {
            rig.rbac
                .unassign_role(realm, &assignment.id)
                .expect("unassign");
        }
        found.len()
    };
    for (role, stored) in [("hearth.users.admin", 0), ("org.member", 1)] {
        let role_id = rig
            .rbac
            .get_role_by_name(realm, role)
            .expect("lookup")
            .expect("seed role")
            .id;
        for uri in &forms {
            let response = rig
                .app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header(header::COOKIE, admin_cookie(&rig, csrf))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(format!(
                            "role_id={}&scope=org:{org}&_csrf={csrf}",
                            role_id.as_uuid()
                        )))
                        .expect("build request"),
                )
                .await
                .expect("oneshot");
            assert!(
                !response.status().is_client_error() && !response.status().is_server_error(),
                "{role} at {uri}: {}",
                response.status()
            );
            assert_eq!(take_assignments(), stored, "{role} at {uri}");
        }
    }
}

fn fill_org(rig: &Rig, count: usize) -> Vec<String> {
    let org_id = &rig.org_id;
    let ids = (1..count).map(|n| {
        let request = CreateUserRequest {
            email: format!("member{n}@acme.test"),
            display_name: format!("Member {n}"),
            ..CreateUserRequest::default()
        };
        let user = rig.identity.create_user(&rig.org_realm_id, &request);
        let id = user.expect("user").id().clone();
        rig.identity
            .add_member(&rig.org_realm_id, org_id, &id, OrganizationRole::Member)
            .expect("member");
        let invite = hearth::identity::CreateInvitationRequest {
            org_id: org_id.clone(),
            email: format!("guest{n}@acme.test"),
            role: OrganizationRole::Member,
            invited_by: rig.member_user_id.clone(),
        };
        rig.identity
            .create_invitation(&rig.org_realm_id, &invite)
            .expect("invitation");
        id.as_uuid().to_string()
    });
    ids.collect()
}

#[tokio::test]
async fn the_organization_page_reaches_every_member_and_every_invitation() {
    let rig = build_rig();
    let members = fill_org(&rig, 231);
    let cookie = admin_cookie(&rig, "csrf");
    let org = format!(
        "/ui/admin/realms/acme/organizations/{}",
        rig.org_id.as_uuid()
    );
    let mut pages = [String::new(), String::new()];
    for (tab, shown) in ["members", "invitations"].iter().zip(&mut pages) {
        for page in 1..=3 {
            let path = format!("{org}?tab={tab}&per_page=100&page={page}");
            let html = org_page(&rig, &cookie, &path).await;
            assert!(html.contains("231 members"), "the header counts all");
            assert!(
                html.matches("<tr").count() <= 101 + 2 * 100,
                "one page holds 100 entries"
            );
            shown.push_str(&html);
        }
    }
    let [member_pages, invitation_pages] = pages;
    let missing = |id: &&String| !member_pages.contains(&format!("id=\"member-{id}\""));
    assert_eq!(members.iter().filter(missing).count(), 0, "members missing");
    let missing = |n: &usize| !invitation_pages.contains(&format!(">guest{n}@acme.test<"));
    assert_eq!((1..231).filter(missing).count(), 0, "invitations missing");

    let danger = org_page(&rig, &cookie, &format!("{org}?tab=danger")).await;
    assert!(danger.contains("231 members") && danger.contains("230 invitations"));
    let past_the_end = org_page(&rig, &cookie, &format!("{org}?tab=members&page=99")).await;
    assert!(!past_the_end.contains("No members yet"), "the last page");
}

#[tokio::test]
async fn an_invitation_far_down_the_list_can_be_sent_again() {
    let rig = build_rig();
    fill_org(&rig, 231);
    let all = rig
        .identity
        .list_invitations(&rig.org_realm_id, &rig.org_id, None, 1000)
        .expect("list");
    let last = all
        .items
        .last()
        .expect("invitation")
        .id()
        .as_uuid()
        .to_string();
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/ui/admin/realms/acme/organizations/{}/invitations/{last}/resend",
            rig.org_id.as_uuid()
        ))
        .header(header::COOKIE, admin_cookie(&rig, "csrf"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("_csrf=csrf"))
        .expect("request");
    let answer = rig.app.clone().oneshot(request).await.expect("answer");
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn an_action_on_an_invitation_returns_to_its_page_and_says_what_happened() {
    let rig = build_rig();
    fill_org(&rig, 61);
    let cookie = admin_cookie(&rig, "csrf");
    let org = format!(
        "/ui/admin/realms/acme/organizations/{}",
        rig.org_id.as_uuid()
    );
    let here = format!("{org}?tab=invitations&page=2&per_page=25");
    let html = org_page(&rig, &cookie, &here).await;
    let actions: Vec<String> = html
        .split("action=\"")
        .filter_map(|rest| rest.split('"').next())
        .filter(|action| action.starts_with(&format!("{org}/invit")))
        .map(|action| action.replace("&#38;", "&").replace("&amp;", "&"))
        .collect();
    let ending = |name: &str| {
        let found = actions
            .iter()
            .filter(|a| a.split('?').next().is_some_and(|path| path.ends_with(name)))
            .collect::<Vec<_>>();
        found.first().copied().expect(name).clone()
    };
    let revoke = ending("/revoke");
    let resend = actions.iter().rfind(|a| a.contains("/resend"));
    let resend = resend.expect("resend").clone();
    for (action, said, kind) in [
        (&resend, "no email transport", "error"),
        (&revoke, "Invitation revoked", "success"),
        (&revoke, "could not be revoked", "error"),
        (&ending("/invite"), "no email transport", "error"),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(action)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("email=late%40acme.test&role=Member&_csrf=csrf"))
            .expect("request");
        let answer = rig.app.clone().oneshot(request).await.expect("answer");
        assert_eq!(answer.status(), StatusCode::SEE_OTHER);
        assert_eq!(answer.headers()[header::LOCATION], here.as_str());
        let (message, shown) = flash_from(&answer);
        assert!(message.contains(said), "{action}: {message}");
        assert_eq!(shown, kind, "{action}: {message}");
    }
}

#[tokio::test]
async fn a_link_cannot_put_its_own_text_on_the_organization_page() {
    let rig = build_rig();
    let path = format!(
        "/ui/admin/realms/acme/organizations/{}?flash=Call+555+now&flash_kind=error",
        rig.org_id.as_uuid()
    );
    let html = org_page(&rig, &admin_cookie(&rig, "csrf"), &path).await;
    assert!(html.contains("Danger"), "the page itself is shown");
    assert!(!html.contains("Call 555 now"), "{html}");
}
