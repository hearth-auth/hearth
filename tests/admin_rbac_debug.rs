use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{RealmId, SessionId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, RealmConfig, UpdateUserRequest,
    UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{
    AssignRoleRequest, CreateRoleRequest, EmbeddedRbacEngine, Permission, RbacEngine, Scope,
    Subject,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [42u8; 32];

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
    tenant_realm_id: RealmId,
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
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
    let audit = Arc::new(EmbeddedAuditEngine::new(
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
            email: "dbgadmin@test.example".to_string(),
            display_name: "DbgAdmin".to_string(),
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
            name: "rbac-debug-co".to_string(),
            config: Some(RealmConfig {
                tool_groups: [("mail".to_string(), vec!["send".to_string()])].into(),
                ..RealmConfig::default()
            }),
        })
        .expect("realm");
    rbac.seed_realm(tenant.id()).expect("seed tenant");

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
    let app = web::router(state);

    Rig {
        app,
        admin_session_id: admin_session.id().clone(),
        system_realm_id,
        tenant_realm_name: "rbac-debug-co".to_string(),
        tenant_realm_id: tenant.id().clone(),
        identity: Arc::clone(&identity),
        rbac,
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
async fn token_preview_valid_user_returns_json() {
    let rig = build_rig();
    let csrf = "csrf-tp";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let user = rig
        .identity
        .create_user(
            &rig.tenant_realm_id,
            &CreateUserRequest {
                email: "preview@example.com".to_string(),
                display_name: "Preview".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let user_uuid = user.id().as_uuid().to_string();

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/rbac/token-preview?user_id={user_uuid}"
                ))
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
    assert!(ct.contains("application/json"), "should be JSON, got: {ct}");

    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let obj: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert!(obj.get("sub").is_some(), "response should have 'sub'");
    assert!(obj.get("roles").is_some(), "response should have 'roles'");
    assert!(
        obj.get("permissions").is_some(),
        "response should have 'permissions'"
    );
}

#[tokio::test]
async fn token_preview_invalid_uuid_returns_json_error() {
    let rig = build_rig();
    let csrf = "csrf-tp-bad";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/rbac/token-preview?user_id=not-a-uuid"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let obj: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert!(
        obj.get("error").is_some(),
        "invalid UUID should yield JSON error field"
    );
}

#[tokio::test]
async fn token_preview_unauthenticated_redirects() {
    let rig = build_rig();
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/rbac/token-preview\
                     ?user_id=00000000-0000-0000-0000-000000000001"
                ))
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    let status = resp.status().as_u16();
    assert!(
        (300..400).contains(&status),
        "unauthenticated request should redirect, got {status}"
    );
}

#[tokio::test]
async fn debug_empty_assignments_shows_results_grid() {
    let rig = build_rig();
    let csrf = "csrf-dbg-empty";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let user = rig
        .identity
        .create_user(
            &rig.tenant_realm_id,
            &CreateUserRequest {
                email: "empty@example.com".to_string(),
                display_name: "EmptyUser".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let user_uuid = user.id().as_uuid().to_string();

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/rbac/debug?user_id={user_uuid}"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let html = std::str::from_utf8(&bytes).expect("utf8");

    assert!(
        html.contains("Roles (0)"),
        "empty result should show Roles (0), got: …{html:.200}"
    );
    assert!(
        html.contains("Groups (0)"),
        "empty result should show Groups (0)"
    );
    assert!(
        html.contains("Permissions (0)"),
        "empty result should show Permissions (0)"
    );
}

#[tokio::test]
async fn debug_resolved_user_header_present() {
    let rig = build_rig();
    let csrf = "csrf-dbg-resolved";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let user = rig
        .identity
        .create_user(
            &rig.tenant_realm_id,
            &CreateUserRequest {
                email: "resolved@example.com".to_string(),
                display_name: "ResolvedPerson".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let user_uuid = user.id().as_uuid().to_string();

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/rbac/debug?user_id={user_uuid}"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let html = std::str::from_utf8(&bytes).expect("utf8");

    assert!(
        html.contains("ResolvedPerson"),
        "resolved user display name must appear in the page"
    );
    assert!(
        html.contains("resolved@example.com"),
        "resolved user email must appear in the page"
    );
}

#[tokio::test]
async fn debug_invalid_org_id_shows_error() {
    let rig = build_rig();
    let csrf = "csrf-dbg-orgid";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let user = rig
        .identity
        .create_user(
            &rig.tenant_realm_id,
            &CreateUserRequest {
                email: "orgtest@example.com".to_string(),
                display_name: "OrgTest".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");
    let user_uuid = user.id().as_uuid().to_string();

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/rbac/debug\
                     ?user_id={user_uuid}&org_id=not-a-uuid"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let html = std::str::from_utf8(&bytes).expect("utf8");

    assert!(
        html.contains("Invalid org"),
        "malformed org_id should produce an error message, got: …{html:.200}"
    );
    assert!(
        !html.contains("Resolved for:"),
        "resolution should not run when org_id is invalid"
    );
}

#[tokio::test]
async fn the_console_shows_no_tool_that_a_group_deny_takes_away() {
    let rig = build_rig();
    let user = rig
        .identity
        .create_user(
            &rig.tenant_realm_id,
            &CreateUserRequest {
                email: "denied@example.com".to_string(),
                display_name: "Denied".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap();
    let permissions = [
        "tool.send.invoke",
        "tool.read.invoke",
        "toolgroup.mail.deny",
    ]
    .map(|p| Permission::new(p).unwrap());
    let role = rig
        .rbac
        .create_role(
            &rig.tenant_realm_id,
            &CreateRoleRequest {
                name: "tools".to_string(),
                permissions: permissions.to_vec(),
                ..CreateRoleRequest::default()
            },
        )
        .unwrap();
    rig.rbac
        .assign_role(
            &rig.tenant_realm_id,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    let id = user.id().as_uuid();
    let realm = &rig.tenant_realm_name;
    for (page, end) in [
        (format!("rbac/debug?user_id={id}"), ""),
        (format!("rbac/token-preview?user_id={id}"), ""),
        (format!("users/{id}"), "</code>"),
    ] {
        let request = Request::builder()
            .uri(format!("/ui/admin/realms/{realm}/{page}"))
            .header(header::COOKIE, admin_cookie(&rig, "csrf-deny"))
            .body(Body::empty())
            .unwrap();
        let response = rig.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{page}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        let shown = |tool: &str| body.contains(&format!("tool.{tool}.invoke{end}"));
        assert!(shown("read"), "{page}");
        assert!(!shown("send"), "{page}");
    }
}
