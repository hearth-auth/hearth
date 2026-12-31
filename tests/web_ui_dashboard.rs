use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::config::reconcile::OrphanRecord;
use hearth::config::{EnvVarWarning, EnvVarWarningKind};
use hearth::core::Clock;
use hearth::core::SystemClock;
use hearth::core::{RealmId, SessionId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, UpdateUserRequest, UserStatus,
};
use hearth::protocol::http as hearth_http;
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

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

const COOKIE_SECRET_BYTES: [u8; 32] = [42u8; 32];

struct TestRig {
    app: axum::Router,
    identity: Arc<dyn IdentityEngine>,
    authz: Arc<dyn RbacEngine>,
    audit: Arc<dyn hearth::audit::AuditEngine>,
    clock: Arc<dyn Clock>,
    realm_id: RealmId,
    session_id: SessionId,
}

#[allow(clippy::too_many_lines)]
fn build_rig() -> TestRig {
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
    let user = identity
        .create_user(
            realm.id(),
            &CreateUserRequest {
                email: "alice@acme.test".to_string(),
                display_name: "Alice".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let password = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
    identity
        .set_password(realm.id(), user.id(), &password)
        .expect("set password");
    identity
        .update_user(
            realm.id(),
            user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate user");
    let session = identity
        .create_session(
            realm.id(),
            user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");

    authz.seed_realm(realm.id()).expect("seed");
    let admin_role = authz
        .get_role_by_name(realm.id(), "realm.admin")
        .expect("lookup")
        .expect("seed role");
    authz
        .assign_role(
            realm.id(),
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(user.id().clone()),
                role_id: admin_role.id.clone(),
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign admin role");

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
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_config_warnings(vec![EnvVarWarning {
        var_name: "UNSET_SMTP_PASSWORD".to_string(),
        kind: EnvVarWarningKind::Missing,
    }])
    .with_orphaned_realms(vec![OrphanRecord {
        realm_slug: "dropped-realm".to_string(),
        detected_at: "2026-01-01".to_string(),
        user_count: 7,
        org_count: 0,
    }]);
    let app = web::router(state);

    TestRig {
        app,
        identity,
        authz,
        audit,
        clock,
        realm_id: realm.id().clone(),
        session_id: session.id().clone(),
    }
}

fn auth_cookie(rig: &TestRig, csrf: &str) -> String {
    cookie_for(&rig.realm_id, &rig.session_id, csrf)
}

fn console_cookie(rig: &TestRig, csrf: &str) -> String {
    let system = RealmId::new(uuid::Uuid::nil());
    rig.authz.seed_realm(&system).expect("seed system");
    let admin = rig
        .identity
        .create_admin_user(&CreateUserRequest {
            email: "root@system.test".to_string(),
            display_name: "Root".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin");
    rig.identity
        .update_user(
            &system,
            admin.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate admin");
    let role = rig
        .authz
        .get_role_by_name(&system, "realm.admin")
        .expect("lookup")
        .expect("seed role");
    rig.authz
        .assign_role(
            &system,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(admin.id().clone()),
                role_id: role.id,
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign");
    let session = rig
        .identity
        .create_session(
            &system,
            admin.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("admin session");
    cookie_for(&system, session.id(), csrf)
}

async fn page(rig: &TestRig, uri: &str, cookie: String) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("build request");
    let answer = rig.app.clone().oneshot(request).await.expect("oneshot");
    let status = answer.status();
    let body = to_bytes(answer.into_body(), 1024 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

const OPERATOR_ONLY: [&str; 4] = [
    "href=\"/ui/admin/",
    "across all realms",
    "UNSET_SMTP_PASSWORD",
    "dropped-realm",
];

#[tokio::test]
async fn an_operator_sees_the_totals_the_warnings_and_the_dropped_realms() {
    let rig = build_rig();
    let (status, body) = page(&rig, "/ui", console_cookie(&rig, "csrf")).await;
    assert_eq!(status, StatusCode::OK);
    for shown in OPERATOR_ONLY {
        assert!(body.contains(shown), "the dashboard lacks {shown}");
    }
}

#[tokio::test]
async fn an_admin_of_an_ordinary_realm_sees_nothing_of_the_console_or_other_realms() {
    let rig = build_rig();
    let (status, body) = page(&rig, "/ui", auth_cookie(&rig, "csrf")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(body, "");
    for uri in [
        "/ui/account",
        "/ui/account/sessions",
        "/ui/device",
        "/ui/admin/missing",
    ] {
        let (status, body) = page(&rig, uri, auth_cookie(&rig, "csrf")).await;
        let expected = if uri == "/ui/admin/missing" {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::OK
        };
        assert_eq!(status, expected, "{uri}");
        assert!(body.contains("alice@acme.test"), "{uri}: signed in");
        for hidden in OPERATOR_ONLY {
            assert!(!body.contains(hidden), "{uri} shows {hidden}");
        }
    }
    let (status, _) = page(&rig, "/ui/admin/realms", auth_cookie(&rig, "csrf")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

fn cookie_for(realm: &RealmId, session: &SessionId, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
    mac.update(session.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        session.as_uuid(),
        realm.as_uuid(),
        tag,
        csrf,
    )
}

#[tokio::test]
async fn dashboard_redirects_to_login_when_unauthenticated() {
    let rig = build_rig();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .expect("ascii");
    assert!(
        location.starts_with("/ui/login?return_to="),
        "unexpected Location: {location}"
    );
}

#[tokio::test]
async fn dashboard_renders_signed_in_page() {
    let rig = build_rig();
    let cookie = console_cookie(&rig, "csrf-abc");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(body.contains("Welcome"), "dashboard should have welcome");
    assert!(
        body.contains("root@system.test"),
        "dashboard should show signed-in email"
    );
    assert!(
        body.contains("/ui/logout"),
        "dashboard should render sign-out form"
    );
    assert!(
        body.contains("/ui/admin/realms"),
        "dashboard should show Realms admin link"
    );
    assert!(
        body.contains("Users"),
        "dashboard should show Users tile label"
    );
    assert!(
        body.contains("Applications"),
        "dashboard should show Applications tile label"
    );
    assert!(
        body.contains("Sessions"),
        "dashboard should show Sessions tile label"
    );
    assert!(
        body.contains("Audit log"),
        "dashboard should show Audit log tile label"
    );
}

#[tokio::test]
async fn dashboard_counts_aggregate_across_realms() {
    let rig = build_rig();

    let other_realm = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: "othercorp".to_string(),
            config: None,
        })
        .expect("create OtherCorp");
    rig.identity
        .create_organization(
            other_realm.id(),
            &hearth::identity::CreateOrganizationRequest {
                name: "Cross-Realm Org".to_string(),
                slug: "cross-realm-org".to_string(),
                description: None,
                config: None,
                attributes: std::collections::BTreeMap::new(),
            },
        )
        .expect("create org in OtherCorp");

    let cookie = console_cookie(&rig, "csrf-counts");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");

    assert!(body.contains("Realms"), "Realms card present");
    assert!(body.contains("Organizations"), "Organizations card present");
    let snippet = "Organizations";
    let idx = body.find(snippet).expect("Organizations label");
    let window = &body[idx..usize::min(idx + 256, body.len())];
    assert!(
        window.contains(">1<"),
        "Organizations count must be 1 (aggregated from OtherCorp). Window: {window}"
    );
}

#[tokio::test]
async fn logout_without_csrf_returns_403() {
    let rig = build_rig();
    let cookie = auth_cookie(&rig, "csrf-abc");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("_csrf=wrong"))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "mismatched CSRF must be rejected"
    );

    assert!(
        rig.identity
            .get_session(&rig.realm_id, &rig.session_id)
            .expect("get_session")
            .is_some(),
        "session must not be revoked on CSRF failure"
    );
}

#[tokio::test]
async fn logout_with_csrf_clears_cookies_and_revokes_session() {
    let rig = build_rig();
    let csrf = "csrf-token-123";
    let cookie = auth_cookie(&rig, csrf);

    let body = format!("_csrf={csrf}");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let realm_name = rig
        .identity
        .get_realm(&rig.realm_id)
        .expect("get realm")
        .expect("realm exists")
        .name()
        .to_string();
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some(format!("/ui/realms/{realm_name}/login").as_str())
    );

    let cookies: Vec<String> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_session=") && c.contains("Max-Age=0")),
        "expected session cookie to be cleared, got: {cookies:?}"
    );
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("hearth_ui_csrf=") && c.contains("Max-Age=0")),
        "expected csrf cookie to be cleared, got: {cookies:?}"
    );

    assert!(
        rig.identity
            .get_session(&rig.realm_id, &rig.session_id)
            .expect("get_session")
            .is_none(),
        "session must be revoked after logout"
    );
}

#[tokio::test]
async fn static_asset_is_revalidated_with_an_etag() {
    let rig = build_rig();
    let get = |if_none_match: Option<String>| {
        let mut req = Request::builder()
            .method("GET")
            .uri("/ui/static/htmx.min.js");
        if let Some(etag) = if_none_match {
            req = req.header(header::IF_NONE_MATCH, etag);
        }
        rig.app
            .clone()
            .oneshot(req.body(Body::empty()).expect("build request"))
    };

    let response = get(None).await.expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "an unversioned asset URL must be revalidated, not cached as immutable"
    );
    let etag = response
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .expect("an ETag");
    assert!(
        etag.starts_with('"') && etag.ends_with('"'),
        "a strong, quoted ETag: {etag}"
    );
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    assert!(body.len() > 1024, "htmx.min.js should be non-trivial");

    let revalidated = get(Some(etag.clone())).await.expect("oneshot");
    assert_eq!(revalidated.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        revalidated
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(etag.as_str())
    );
    let body = to_bytes(revalidated.into_body(), 1024).await.expect("body");
    assert!(body.is_empty(), "a 304 has no body");

    let _ = (rig.session_id, rig.realm_id, rig.authz, rig.audit);
}

#[tokio::test]
async fn dashboard_works_on_merged_router() {
    let rig = build_rig();
    let cookie = console_cookie(&rig, "csrf-merged");

    let app_state = Arc::new(hearth_http::AppState::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.authz),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.clock),
    ));
    let merged = hearth_http::router(app_state).merge(rig.app.clone());

    let response = merged
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "GET /ui must return 200 on merged router"
    );
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("Welcome"),
        "merged-router dashboard should have welcome"
    );
}

#[tokio::test]
async fn dashboard_trailing_slash_redirects() {
    let rig = build_rig();

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::PERMANENT_REDIRECT,
        "GET /ui/ must redirect to /ui"
    );
    let location = response
        .headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .expect("ascii");
    assert_eq!(location, "/ui", "redirect target must be /ui");
}

#[tokio::test]
async fn fallback_404_unauthenticated_shows_no_chrome() {
    let rig = build_rig();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/this-page-does-not-exist")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "unmatched admin path must return 404"
    );
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("Not Found") || body.contains("No page exists"),
        "body should contain error message, got: {body}"
    );
    assert!(
        !body.contains("/ui/admin/realms"),
        "unauthenticated 404 must not render admin nav sidebar"
    );
}

#[tokio::test]
async fn fallback_404_authenticated_shows_admin_chrome() {
    let rig = build_rig();
    let cookie = console_cookie(&rig, "csrf-404");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/this-page-does-not-exist")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "authenticated missing admin path must still return 404"
    );
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("Not Found") || body.contains("No page exists"),
        "body should contain error message, got: {body}"
    );
    assert!(
        body.contains("/ui/admin/realms"),
        "authenticated 404 must render admin nav sidebar"
    );
    assert!(
        body.contains("root@system.test"),
        "authenticated 404 must show signed-in user email in sidebar"
    );
}
