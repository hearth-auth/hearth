use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent};
use hearth::core::{Clock as _, RealmId, SessionId, SystemClock};
use hearth::identity::audit_prune::prune_all_realms;
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, UpdateUserRequest,
    UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth::webhook::{CreateWebhookRequest, EmbeddedWebhookEngine, WebhookEngine, WebhookQuery};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [11u8; 32];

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
    admin_session_id: SessionId,
    system_realm_id: RealmId,
    tenant_realm_name: String,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    tenant_realm_id: RealmId,
    webhook: Arc<dyn WebhookEngine>,
    storage: Arc<dyn StorageEngine>,
}

#[allow(clippy::too_many_lines)]
fn build_rig() -> Rig {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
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
        .expect("identity"),
    ) as Arc<dyn IdentityEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let system_realm_id = RealmId::new(uuid::Uuid::nil());
    rbac.seed_realm(&system_realm_id).expect("seed system");

    let admin_user = identity
        .create_admin_user(&CreateUserRequest {
            email: "auditadmin@test.example".to_string(),
            display_name: "AuditAdmin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin");
    identity
        .set_password(
            &system_realm_id,
            admin_user.id(),
            &CleartextPassword::from_string("s3cr3t1!-p@ss".to_string()),
        )
        .expect("password");
    identity
        .update_user(
            &system_realm_id,
            admin_user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let admin_role = rbac
        .get_role_by_name(&system_realm_id, "realm.admin")
        .expect("lookup")
        .expect("seeded");
    rbac.assign_role(
        &system_realm_id,
        &AssignRoleRequest {
            subject: Subject::User(admin_user.id().clone()),
            role_id: admin_role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign");
    let admin_session = identity
        .create_session(
            &system_realm_id,
            admin_user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("session");

    let tenant = identity
        .create_realm(&CreateRealmRequest {
            name: "auditco".to_string(),
            config: None,
        })
        .expect("realm");

    audit
        .append(&CreateAuditEvent {
            realm_id: tenant.id().clone(),
            actor: admin_user.id().as_uuid().to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "00000000-0000-0000-0000-000000000001".to_string(),
            metadata: None,
        })
        .expect("audit event");

    let webhook = Arc::new(EmbeddedWebhookEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn WebhookEngine>;

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        Arc::clone(&audit),
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_webhook(Arc::clone(&webhook));
    let app = web::router(state);

    Rig {
        app,
        admin_session_id: admin_session.id().clone(),
        system_realm_id,
        tenant_realm_name: "auditco".to_string(),
        identity: Arc::clone(&identity),
        audit: Arc::clone(&audit),
        tenant_realm_id: tenant.id().clone(),
        webhook,
        storage,
    }
}

fn admin_cookie(rig: &Rig, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(rig.admin_session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.system_realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        rig.admin_session_id.as_uuid(),
        rig.system_realm_id.as_uuid(),
        tag,
        csrf,
    )
}

#[tokio::test]
async fn audit_list_renders_200() {
    let rig = build_rig();
    let csrf = "csrf-audit";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("Audit"), "page should contain 'Audit'");
}

#[tokio::test]
async fn audit_export_json() {
    let rig = build_rig();
    let csrf = "csrf-export";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit/export"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("application/x-ndjson"), "should be NDJSON");
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let text = std::str::from_utf8(&body).expect("UTF-8 body");
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let obj: serde_json::Value =
            serde_json::from_str(line).expect("each line must be valid JSON");
        assert!(obj.is_object(), "each NDJSON line must be a JSON object");
    }
}

#[tokio::test]
async fn audit_export_csv() {
    let rig = build_rig();
    let csrf = "csrf-csv";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit/export?format=csv"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/csv"), "should be CSV");
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let csv = String::from_utf8_lossy(&body);
    assert!(csv.starts_with("id,"), "first column should be id");
    assert!(csv.contains(",action,"), "should contain action column");
}

#[tokio::test]
async fn webhook_list_renders_200() {
    let rig = build_rig();
    let csrf = "csrf-wh";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/webhooks"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn webhook_create_form_renders_200() {
    let rig = build_rig();
    let csrf = "csrf-wh-new";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/webhooks/new"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn webhook_create_and_delete_lifecycle() {
    let rig = build_rig();
    let csrf = "csrf-lifecycle";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let body = format!(
        "url=https%3A%2F%2F1.1.1.1%2Fhook&secret=a-signing-secret-of-32-bytes-xx\
         &enabled=on&_csrf={csrf}"
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/{realm}/webhooks/new"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        loc.contains("flash=created"),
        "should redirect with flash=created"
    );

    let list_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/webhooks"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");
    assert_eq!(list_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_webhook_created_in_the_ui_is_one_the_dispatcher_delivers_to() {
    let rig = build_rig();
    let csrf = "csrf-dispatch";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let body = format!(
        "url=https%3A%2F%2F1.1.1.1%2Fhearth-events&secret=a-signing-secret-of-32-bytes-xx\
         &events=security.login_failed&events=security.abuse_detected&enabled=on&_csrf={csrf}"
    );
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/{realm}/webhooks/new"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let subscriptions = rig
        .webhook
        .list(&WebhookQuery {
            realm_id: rig.tenant_realm_id.clone(),
            enabled_only: true,
        })
        .expect("list subscriptions");
    assert_eq!(
        subscriptions.len(),
        1,
        "the dispatcher sees no subscription for the webhook made in the UI"
    );
    let subscription = &subscriptions[0];
    assert_eq!(subscription.url, "https://1.1.1.1/hearth-events");
    assert!(subscription.matches(&AuditAction::LoginFailed));
    assert!(subscription.matches(&AuditAction::AbuseDetected));
    assert!(
        !subscription.matches(&AuditAction::UserCreated),
        "the subscription must keep the events the operator chose"
    );
}

#[tokio::test]
async fn the_ui_lists_a_webhook_made_through_the_rest_api() {
    let rig = build_rig();
    let csrf = "csrf-rest-made";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;
    rig.webhook
        .create(&CreateWebhookRequest {
            realm_id: rig.tenant_realm_id.clone(),
            url: "https://siem.example/hearth-rest-made".to_string(),
            secret: "a-signing-secret-of-32-bytes-xx".to_string(),
            enabled: true,
            event_filters: vec![AuditAction::LoginFailed],
        })
        .expect("create subscription");

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/webhooks"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let html = String::from_utf8_lossy(&bytes);
    assert!(
        html.contains("https://siem.example/hearth-rest-made"),
        "the UI does not list the webhook that the REST API made"
    );
}

#[tokio::test]
async fn webhook_create_blank_url_shows_error() {
    let rig = build_rig();
    let csrf = "csrf-blank";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let body = format!("url=&_csrf={csrf}");
    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/{realm}/webhooks/new"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let html = String::from_utf8_lossy(&bytes);
    assert!(
        html.contains("Endpoint URL is required"),
        "should show validation error"
    );
}

#[tokio::test]
async fn audit_list_links_resolved_resources() {
    let rig = build_rig();
    let csrf = "csrf-resolve";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let tenant_user = rig
        .identity
        .create_user(
            &rig.tenant_realm_id,
            &CreateUserRequest {
                email: "real.user@auditco.test".to_string(),
                display_name: "Real User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create tenant user");
    rig.audit
        .append(&CreateAuditEvent {
            realm_id: rig.tenant_realm_id.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: tenant_user.id().as_uuid().to_string(),
            metadata: None,
        })
        .expect("seed event for real user");

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let html = String::from_utf8_lossy(&bytes);

    let expected_href = format!(
        "/ui/admin/realms/{realm}/users/{}",
        tenant_user.id().as_uuid()
    );
    assert!(
        html.contains(&expected_href),
        "expected real-user audit row to link to {expected_href} but page was:\n{html}"
    );

    let bogus_href = format!("/ui/admin/realms/{realm}/users/00000000-0000-0000-0000-000000000001");
    assert!(
        !html.contains(&bogus_href),
        "expected deleted/unknown user resource to NOT be linked, but found {bogus_href}"
    );
}

#[tokio::test]
async fn audit_list_renders_category_and_severity_indicators() {
    let rig = build_rig();
    let csrf = "csrf-cat";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    rig.audit
        .append(&CreateAuditEvent {
            realm_id: rig.tenant_realm_id.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserDeleted,
            resource_type: "user".to_string(),
            resource_id: "00000000-0000-0000-0000-000000000002".to_string(),
            metadata: None,
        })
        .expect("audit event");

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let html = String::from_utf8_lossy(&bytes);

    assert!(
        html.contains("bg-info-fg"),
        "expected Identity category dot class `bg-info-fg` on audit row",
    );

    assert!(
        html.contains("border-l-amber-400/60"),
        "expected destructive `UserDeleted` row to carry the amber severity border",
    );
    assert!(
        html.contains("border-l-2"),
        "expected destructive `UserDeleted` row to carry `border-l-2`",
    );

    assert!(
        html.contains("— Identity"),
        "expected category name to appear in row title attribute",
    );
}

#[tokio::test]
async fn audit_list_renders_a_multibyte_name_id_without_crashing() {
    let rig = build_rig();
    let name_id = format!("{}é{}🔥{}", "a".repeat(23), "b".repeat(10), "c".repeat(30));
    rig.audit
        .append(&CreateAuditEvent {
            realm_id: rig.tenant_realm_id.clone(),
            actor: "system".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "00000000-0000-0000-0000-000000000009".to_string(),
            metadata: Some(hearth::audit::AuditMetadata::of(&serde_json::json!({
                "sp": "acme-sp",
                "name_id": name_id,
                "nested": { "name_id": name_id.clone() },
            }))),
        })
        .expect("seed multi-byte audit event");

    let realm = rig.tenant_realm_name.clone();
    let cookie = admin_cookie(&rig, "csrf-multibyte");
    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit"))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn audit_list_shows_the_newest_first_with_the_older_event_as_previous_hash() {
    let rig = build_rig();
    let csrf = "csrf-order";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let append = |resource_id: &str| {
        rig.audit
            .append(&CreateAuditEvent {
                realm_id: rig.tenant_realm_id.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserUpdated,
                resource_type: "test".to_string(),
                resource_id: resource_id.to_string(),
                metadata: None,
            })
            .expect("audit event")
    };
    let older = append("older-event");
    let newer = append("newer-event");

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/audit"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let html = String::from_utf8_lossy(&bytes);

    let older_hash = &older.integrity_hash;
    let newer_hash = &newer.integrity_hash;
    let first_older = html.find(older_hash.as_str()).expect("older hash shown");
    let last_older = html.rfind(older_hash.as_str()).expect("older hash shown");
    let first_newer = html.find(newer_hash.as_str()).expect("newer hash shown");
    assert!(
        first_older < first_newer && first_newer < last_older,
        "expected the newer row first, with the older hash as its previous hash"
    );
}

#[tokio::test]
async fn audit_list_marks_the_filtered_action_as_selected() {
    let rig = build_rig();
    let csrf = "csrf-audit-filter";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/audit?action=user_created"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let body = String::from_utf8_lossy(&bytes);
    assert!(
        body.contains(r#"<option value="user_created" selected>"#),
        "the filtered action must be the selected option"
    );
    assert!(
        !body.contains(r#"<option value="user_deleted" selected>"#),
        "an action that is not the filter must not be selected"
    );
    assert!(
        body.contains(r#"<option value="user_deleted">"#),
        "the other actions must still be listed"
    );
}

async fn status_of(app: &axum::Router, request: Request<Body>) -> StatusCode {
    app.clone()
        .oneshot(request)
        .await
        .expect("test invariant")
        .status()
}

#[tokio::test]
async fn an_audit_date_outside_the_calendar_range_does_not_fail_the_page() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-far-date");
    let realm = &rig.tenant_realm_name;

    for route in [
        format!("/ui/admin/realms/{realm}/audit?"),
        format!("/ui/admin/realms/{realm}/audit/export?"),
        "/ui/admin/api/realms/system/audit/events?admin_target=system&".to_string(),
    ] {
        for filter in [
            "start_date=2026-01-01&end_date=2026-01-02",
            "start_date=300000-01-01",
            "end_date=300000-01-01",
            "end_date=294247-01-10",
            "start_date=-300000-01-01",
        ] {
            let uri = format!("{route}{filter}");
            let request = Request::builder()
                .uri(&uri)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant");
            assert_eq!(status_of(&rig.app, request).await, StatusCode::OK, "{uri}");
        }
    }
}

#[tokio::test]
async fn a_retention_longer_than_the_time_since_1970_deletes_nothing() {
    let rig = build_rig();
    let csrf = "csrf-prune";
    for days in [20_000, 20_800, 36_500, u32::MAX] {
        let name = format!("kept-{days}");
        let config = RealmConfig {
            audit_retention_days: Some(days),
            ..RealmConfig::default()
        };
        let realm = rig
            .identity
            .create_realm(&CreateRealmRequest {
                name: name.clone(),
                config: Some(config),
            })
            .expect("realm");
        for _ in 0..3 {
            rig.audit
                .append(&CreateAuditEvent {
                    realm_id: realm.id().clone(),
                    actor: "system".to_string(),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: "u".to_string(),
                    metadata: None,
                })
                .expect("append");
        }
        let held = rig.audit.count_events(realm.id()).expect("count");

        let now = SystemClock.now();
        prune_all_realms(
            rig.audit.as_ref(),
            rig.identity.as_ref(),
            rig.storage.as_ref(),
            now,
        );
        let after_the_daily_prune = rig.audit.count_events(realm.id()).expect("count");
        assert_eq!(after_the_daily_prune, held, "daily prune, {days} days");

        let request = Request::builder()
            .method("POST")
            .uri(format!("/ui/admin/api/realms/{name}/audit/prune"))
            .header(header::COOKIE, admin_cookie(&rig, csrf))
            .header("x-csrf-token", csrf)
            .body(Body::empty())
            .expect("request");
        let answer = rig.app.clone().oneshot(request).await.expect("answer");
        assert_eq!(answer.status(), StatusCode::OK, "{days} days");
        let body = to_bytes(answer.into_body(), 1 << 16).await.expect("body");
        assert_eq!(&body[..], br#"{"deleted":0}"#, "prune button, {days} days");
        let after_the_button = rig.audit.count_events(realm.id()).expect("count");
        assert_eq!(after_the_button, held + 1, "prune button, {days} days");
    }
}
