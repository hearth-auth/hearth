use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use hearth::audit::AuditEngine;
use hearth::core::{Clock, RealmId, SessionId, Timestamp, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, UpdateRealmRequest,
    UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [41u8; 32];
const CSRF: &str = "csrf-json-mutation-token";

struct Rig {
    app: axum::Router,
    admin_session_id: SessionId,
    system_realm_id: RealmId,
    audit: Arc<dyn AuditEngine>,
    storage: Arc<dyn StorageEngine>,
    identity: Arc<dyn IdentityEngine>,
    tenant_realm_id: RealmId,
    tenant_realm_name: String,
    tenant_user_id: UserId,
}

struct Route {
    method: &'static str,
    uri: String,
    body: &'static str,
    handler_may_422: bool,
}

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
            email: "json-csrf-admin@test.example".to_string(),
            display_name: "JsonCsrfAdmin".to_string(),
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
            name: "jsoncsrf".to_string(),
            config: None,
        })
        .expect("realm");
    let tenant_user = identity
        .create_user(
            tenant.id(),
            &CreateUserRequest {
                email: "victim@jsoncsrf.test".to_string(),
                display_name: "Victim".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create tenant user");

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
    .with_dev_mode(true);

    Rig {
        app: web::router(state),
        admin_session_id: admin_session.id().clone(),
        system_realm_id,
        audit,
        storage,
        identity,
        tenant_realm_id: tenant.id().clone(),
        tenant_realm_name: "jsoncsrf".to_string(),
        tenant_user_id: tenant_user.id().clone(),
    }
}

fn admin_cookie(rig: &Rig) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(rig.admin_session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(rig.system_realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={CSRF}",
        rig.admin_session_id.as_uuid(),
        rig.system_realm_id.as_uuid(),
        tag,
    )
}

fn json_routes(rig: &Rig) -> Vec<Route> {
    let realm = &rig.tenant_realm_name;
    let uid = rig.tenant_user_id.as_uuid();
    vec![
        Route {
            method: "PATCH",
            uri: format!("/ui/admin/realms/{realm}/config"),
            body: r#"{"default_required_actions":["VERIFY_EMAIL"]}"#,
            handler_may_422: false,
        },
        Route {
            method: "PATCH",
            uri: format!("/ui/admin/realms/{realm}/users/{uid}/required-actions"),
            body: r#"{"add":["VERIFY_EMAIL"],"remove":[]}"#,
            handler_may_422: false,
        },
        Route {
            method: "POST",
            uri: format!("/ui/admin/realms/{realm}/webhooks/test-ping"),
            body: r#"{"url":"https://example.invalid/hook","secret":null}"#,
            handler_may_422: true,
        },
        Route {
            method: "POST",
            uri: "/ui/admin/settings/editor/visual/validate".to_string(),
            body: "{}",
            handler_may_422: false,
        },
        Route {
            method: "POST",
            uri: "/ui/admin/settings/editor/visual/preview".to_string(),
            body: "{}",
            handler_may_422: false,
        },
        Route {
            method: "POST",
            uri: "/ui/admin/settings/editor/visual/export".to_string(),
            body: "{}",
            handler_may_422: false,
        },
    ]
}

async fn send(rig: &Rig, route: &Route, csrf_header: Option<&str>) -> StatusCode {
    let mut req = Request::builder()
        .method(route.method)
        .uri(&route.uri)
        .header(header::COOKIE, admin_cookie(rig))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = csrf_header {
        req = req.header("x-csrf-token", t);
    }
    rig.app
        .clone()
        .oneshot(req.body(Body::from(route.body)).expect("test invariant"))
        .await
        .expect("test invariant")
        .status()
}

#[tokio::test]
async fn json_mutations_without_csrf_header_are_forbidden() {
    let rig = build_rig();
    for route in json_routes(&rig) {
        let status = send(&rig, &route, None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{} {} accepted a request with no X-CSRF-Token header",
            route.method,
            route.uri
        );
    }
}

#[tokio::test]
async fn json_mutations_with_wrong_csrf_header_are_forbidden() {
    let rig = build_rig();
    for route in json_routes(&rig) {
        let status = send(&rig, &route, Some("attacker-guess")).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{} {} accepted a wrong X-CSRF-Token header",
            route.method,
            route.uri
        );
    }
}

#[tokio::test]
async fn json_mutations_with_matching_csrf_header_pass_the_guard() {
    let rig = build_rig();
    for route in json_routes(&rig) {
        let status = send(&rig, &route, Some(CSRF)).await;
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "{} {} rejected the matching X-CSRF-Token header",
            route.method,
            route.uri
        );
        if !route.handler_may_422 {
            assert_ne!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{} {} answered 422 — the Json extractor rejected the body, so this \
                 case never reached the handler and proves nothing",
                route.method,
                route.uri
            );
        }
    }
}

async fn admin_request(rig: &Rig, method: &str, uri: &str, body: &str) -> (StatusCode, String) {
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, admin_cookie(rig))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-csrf-token", CSRF)
                .body(Body::from(body.to_string()))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("test invariant");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn audit_retention_is_read_for_the_realm_in_the_path() {
    let rig = build_rig();
    let tenant = format!(
        "/ui/admin/api/realms/{}/audit/config",
        rig.tenant_realm_name
    );

    let (status, _) = admin_request(&rig, "PUT", &tenant, r#"{"retention_days":30}"#).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    rig.audit
        .set_retention_config(
            &rig.tenant_realm_id,
            &hearth::audit::AuditRetentionConfig {
                retention_days: 365,
                max_rows: None,
            },
        )
        .expect("test invariant");

    let query_changes_nothing = format!("{tenant}?admin_target=system");
    for uri in [&tenant, &query_changes_nothing] {
        let got = admin_request(&rig, "GET", uri, "").await;
        assert_eq!(
            got,
            (StatusCode::OK, r#"{"retention_days":365}"#.to_string()),
            "GET {uri}"
        );
    }

    let system = admin_request(&rig, "GET", "/ui/admin/api/realms/system/audit/config", "").await;
    assert_eq!(
        system,
        (StatusCode::OK, r#"{"retention_days":90}"#.to_string()),
        "the system realm keeps its own setting"
    );
}

#[tokio::test]
async fn audit_events_and_prune_act_on_the_realm_in_the_path() {
    let rig = build_rig();
    let base = format!("/ui/admin/api/realms/{}/audit", rig.tenant_realm_name);

    let (status, body) = admin_request(&rig, "GET", &format!("{base}/events"), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains(&rig.tenant_user_id.as_uuid().to_string()),
        "the tenant's own events are listed: {body}"
    );

    let (status, body) = admin_request(&rig, "POST", &format!("{base}/prune"), "").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"deleted":0}"#),
        "nothing is older than the retention window"
    );
}

#[tokio::test]
async fn a_manual_prune_keeps_what_the_retention_of_the_realm_keeps() {
    let rig = build_rig();
    let realm = RealmId::new(uuid::Uuid::new_v4());
    let hundred_days_ago =
        hearth::core::SystemClock.now().as_micros() - 100 * 24 * 60 * 60 * 1_000_000;
    let past = hearth::core::FakeClock::new(Timestamp::from_micros(hundred_days_ago));
    hearth::audit::EmbeddedAuditEngine::new(Arc::clone(&rig.storage), Arc::new(past))
        .append(&hearth::audit::CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "test".to_string(),
            action: hearth::audit::AuditAction::UserUpdated,
            resource_type: "user".to_string(),
            resource_id: rig.tenant_user_id.as_uuid().to_string(),
            metadata: None,
        })
        .expect("an old event");
    let request = CreateRealmRequest {
        name: "oldlog".to_string(),
        config: None,
    };
    rig.identity
        .import_realm(&request, Some(realm.clone()), None, None)
        .expect("the realm of the event");
    let uri = "/ui/admin/api/realms/oldlog/audit/prune";
    for (days, deleted) in [(Some(365), 0), (None, 1)] {
        let config = RealmConfig {
            audit_retention_days: days,
            ..RealmConfig::default()
        };
        rig.identity
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    config: Some(config),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("retention");
        let answer = admin_request(&rig, "POST", uri, "").await;
        let expected = format!(r#"{{"deleted":{deleted}}}"#);
        assert_eq!(answer, (StatusCode::OK, expected), "{days:?}");
    }
}

#[tokio::test]
async fn an_admin_can_ask_for_a_test_email() {
    let rig = build_rig();
    let resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/test-email")
                .header(header::COOKIE, admin_cookie(&rig))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf={CSRF}&email=ops%40test.example")))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get(header::LOCATION).expect("location"),
        "/ui/admin/settings"
    );
    let message = resp.headers().get(header::SET_COOKIE).expect("message");
    let message = message.to_str().expect("text").split(';').next();
    let request = Request::builder()
        .uri("/ui/admin/settings")
        .header(
            header::COOKIE,
            format!("{}; {}", admin_cookie(&rig), message.expect("cookie")),
        )
        .body(Body::empty())
        .expect("request");
    let page = rig.app.clone().oneshot(request).await.expect("answer");
    let page = axum::body::to_bytes(page.into_body(), 1 << 22).await;
    let page = String::from_utf8(page.expect("body").to_vec()).expect("utf-8");
    assert!(page.contains("No email transport is configured"), "{page}");
}
