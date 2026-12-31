use hearth::rbac::RoleScopeKind;
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::Clock;
use hearth::core::SystemClock;
use hearth::core::{PageRequest, RealmId, SessionId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    AttributeDefinition, AttributeDefinitions, AttributeType, CleartextPassword,
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdTokenSigningAlg, IdentityConfig, IdentityEngine, OAuthClient, RealmConfig,
    RegisterClientRequest, UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::browser::opened_field;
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
    realm_id: RealmId,
    admin_session_id: SessionId,
    non_admin_user_id: hearth::core::UserId,
    non_admin_session_id: SessionId,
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

    let admin_realm_id = hearth::core::RealmId::new(uuid::Uuid::nil());
    let admin_user = identity
        .create_admin_user(&CreateUserRequest {
            email: "admin@acme.test".to_string(),
            display_name: "Admin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin user");
    let pw = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
    identity
        .set_password(&admin_realm_id, admin_user.id(), &pw)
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

    authz
        .seed_realm(&admin_realm_id)
        .expect("seed system realm");
    let admin_role = authz
        .get_role_by_name(&admin_realm_id, "realm.admin")
        .expect("lookup role")
        .expect("seed role present");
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

    let non_admin_user = identity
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
        .expect("create non-admin user");
    let pw2 = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
    identity
        .set_password(realm.id(), non_admin_user.id(), &pw2)
        .expect("set non-admin password");
    identity
        .update_user(
            realm.id(),
            non_admin_user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate non-admin");
    let non_admin_session = identity
        .create_session(
            realm.id(),
            non_admin_user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create non-admin session");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        null_email_service(),
        data_dir,
    ));
    let state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        audit,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET_BYTES),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true);
    let app = web::router(state);

    TestRig {
        app,
        identity,
        authz,
        realm_id: realm.id().clone(),
        admin_session_id: admin_session.id().clone(),
        non_admin_user_id: non_admin_user.id().clone(),
        non_admin_session_id: non_admin_session.id().clone(),
    }
}

fn auth_cookie(session_id: &SessionId, realm_id: &RealmId, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET_BYTES).expect("hmac key");
    mac.update(session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm_id.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{}; hearth_ui_csrf={}",
        session_id.as_uuid(),
        realm_id.as_uuid(),
        tag,
        csrf,
    )
}

fn admin_cookie(rig: &TestRig, csrf: &str) -> String {
    let admin_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    auth_cookie(&rig.admin_session_id, &admin_realm, csrf)
}

fn non_admin_cookie(rig: &TestRig, csrf: &str) -> String {
    auth_cookie(&rig.non_admin_session_id, &rig.realm_id, csrf)
}

#[tokio::test]
async fn non_admin_user_gets_403_on_admin_pages() {
    let rig = build_rig();
    let cookie = non_admin_cookie(&rig, "csrf-nonadmin");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn system_realm_user_without_admin_permission_gets_403() {
    let rig = build_rig();

    let system_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let plain_user = rig
        .identity
        .create_admin_user(&CreateUserRequest {
            email: "nobody@hearth.test".to_string(),
            display_name: "Nobody".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create system-realm user");
    rig.identity
        .update_user(
            &system_realm,
            plain_user.id(),
            &UpdateUserRequest {
                email: None,
                display_name: None,
                status: Some(UserStatus::Active),
                first_name: None,
                last_name: None,
                ..Default::default()
            },
        )
        .expect("activate system-realm user");
    let session = rig
        .identity
        .create_session(
            &system_realm,
            plain_user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");

    let cookie = auth_cookie(session.id(), &system_realm, "csrf-plain");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a system-realm session without hearth.admin must be refused by the \
         permission gate, not merely by the realm gate"
    );
}

fn system_sub_admin_cookie(rig: &TestRig, role: &str, csrf: &str) -> String {
    let system_realm = hearth::core::RealmId::new(uuid::Uuid::nil());
    let sub_admin = rig
        .identity
        .create_admin_user(&CreateUserRequest {
            email: format!("{}@hearth.test", role.replace('.', "-")),
            display_name: role.to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create system-realm user");
    rig.identity
        .update_user(
            &system_realm,
            sub_admin.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate system-realm user");
    let seeded = rig
        .authz
        .get_role_by_name(&system_realm, role)
        .expect("role lookup")
        .unwrap_or_else(|| panic!("{role} seeded in the system realm"));
    rig.authz
        .assign_role(
            &system_realm,
            &hearth::rbac::AssignRoleRequest {
                subject: hearth::rbac::Subject::User(sub_admin.id().clone()),
                role_id: seeded.id,
                scope: hearth::rbac::Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign the sub-admin role");
    let session = rig
        .identity
        .create_session(
            &system_realm,
            sub_admin.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("create session");
    auth_cookie(session.id(), &system_realm, csrf)
}

#[tokio::test]
async fn system_realm_sub_admin_cannot_use_console_user_admin() {
    let rig = build_rig();
    let csrf = "csrf-sub-admin";
    let cookie = system_sub_admin_cookie(&rig, "hearth.users.admin", csrf);

    let uid = rig.non_admin_user_id.as_uuid();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/acme/users/{uid}/delete"))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        rig.identity
            .get_user(&rig.realm_id, &rig.non_admin_user_id)
            .expect("get_user")
            .is_some(),
        "a refused sub-admin must not delete the user"
    );
}

#[tokio::test]
async fn system_realm_sub_admin_cannot_use_console_org_or_role_admin() {
    let rig = build_rig();
    let csrf = "csrf-realm-sub-admin";
    let cookie = system_sub_admin_cookie(&rig, "hearth.realm.admin", csrf);
    let org = rig
        .identity
        .create_organization(
            &rig.realm_id,
            &hearth::identity::CreateOrganizationRequest {
                name: "Acme Ops".into(),
                slug: "acme-ops".into(),
                description: None,
                config: None,
                attributes: BTreeMap::new(),
            },
        )
        .expect("create org");
    rig.identity
        .add_member(
            &rig.realm_id,
            org.id(),
            &rig.non_admin_user_id,
            hearth::identity::OrganizationRole::Member,
        )
        .expect("add member");
    let role = rig
        .authz
        .create_role(
            &rig.realm_id,
            &hearth::rbac::CreateRoleRequest {
                name: "ops".into(),
                description: None,
                permissions: vec![],
                parent_roles: vec![],
                scope_kind: RoleScopeKind::default(),
            },
        )
        .expect("create role");
    let org_uri = format!("/ui/admin/realms/acme/organizations/{}", org.id().as_uuid());
    let uid = rig.non_admin_user_id.as_uuid();

    for uri in [
        format!("{org_uri}/delete"),
        format!("{org_uri}/members/{uid}/remove"),
        format!(
            "/ui/admin/realms/acme/rbac/roles/{}/delete",
            role.id.as_uuid()
        ),
    ] {
        let response = rig
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header(header::COOKIE, cookie.clone())
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("_csrf={csrf}")))
                    .expect("build request"),
            )
            .await
            .expect("oneshot");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
    }
    assert!(rig
        .identity
        .get_membership(&rig.realm_id, org.id(), &rig.non_admin_user_id)
        .expect("lookup")
        .is_some());
    assert!(rig
        .authz
        .get_role(&rig.realm_id, &role.id)
        .expect("lookup")
        .is_some());
}

#[tokio::test]
async fn unauthenticated_user_redirects_to_login() {
    let rig = build_rig();

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect must carry a Location header");
    assert!(
        location.contains("login"),
        "unauthenticated user must be redirected to login, got: {location}"
    );
}

#[tokio::test]
async fn admin_user_list_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-list");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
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
    assert!(body.contains("bob@acme.test"), "should list non-admin user");
    assert!(body.contains("Create user"));
}

#[tokio::test]
async fn admin_create_user_form_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-new");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users/new")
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
    assert!(body.contains("Create user"));
    assert!(body.contains("name=\"email\""));
    assert!(body.contains("name=\"password\""));
}

#[tokio::test]
async fn admin_create_user_succeeds() {
    let rig = build_rig();
    let csrf = "csrf-create";
    let cookie = admin_cookie(&rig, csrf);

    let form = format!(
        "email=charlie%40acme.test&display_name=Charlie&password=super-secret-password-12&_csrf={csrf}"
    );
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/acme/users/new")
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
        location.starts_with("/ui/admin/realms/acme/users/"),
        "expected redirect to user detail, got: {location}"
    );
}

#[tokio::test]
async fn a_refused_password_leaves_the_address_free_for_the_next_try() {
    let rig = build_rig();
    let csrf = "csrf-retry";
    for (password, expected) in [
        ("short", StatusCode::OK),
        ("super-secret-password-12", StatusCode::SEE_OTHER),
    ] {
        let form =
            format!("email=dora%40acme.test&display_name=Dora&password={password}&_csrf={csrf}");
        let request = Request::builder()
            .method("POST")
            .uri("/ui/admin/realms/acme/users/new")
            .header(header::COOKIE, admin_cookie(&rig, csrf))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .expect("build request");
        let response = rig.app.clone().oneshot(request).await.expect("oneshot");
        assert_eq!(response.status(), expected, "{password}");
    }
}

#[tokio::test]
async fn admin_create_user_duplicate_email_shows_error() {
    let rig = build_rig();
    let csrf = "csrf-dup";
    let cookie = admin_cookie(&rig, csrf);

    let form = format!(
        "email=bob%40acme.test&display_name=Clone&password=super-secret-password-12&_csrf={csrf}"
    );
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/acme/users/new")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");
    assert!(
        body.contains("already exists"),
        "expected dup error, got: {body}"
    );
}

#[tokio::test]
async fn admin_create_user_without_csrf_returns_403() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-ok");

    let form = "email=x%40acme.test&display_name=X&password=super-secret-password-12&_csrf=wrong";
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/acme/users/new")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_user_detail_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-detail");

    let uri = format!(
        "/ui/admin/realms/acme/users/{}",
        rig.non_admin_user_id.as_uuid()
    );
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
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
    assert!(body.contains("Bob"));
    assert!(body.contains("bob@acme.test"));
    assert!(body.contains("Delete user"));
}

#[tokio::test]
async fn admin_sessions_realm_scoped_view_omits_realm_column() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-sessions-acme");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/sessions")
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
    assert!(
        !body.contains("Realm</th>"),
        "scoped view must not show a Realm column"
    );
    assert!(body.contains("bob@acme.test"));
    let admin_session_marker = format!("session-{}", rig.admin_session_id.as_uuid());
    let tenant_session_marker = format!("session-{}", rig.non_admin_session_id.as_uuid());
    assert!(
        body.contains(&tenant_session_marker),
        "scoped view must include the tenant session row"
    );
    assert!(
        !body.contains(&admin_session_marker),
        "scoped view must not leak the system admin's session into the Acme realm"
    );
}

#[tokio::test]
async fn admin_users_list_renders_htmx_live_search_attrs() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-htmx");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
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

    assert!(
        body.contains(r#"hx-get="/ui/admin/realms/acme/users""#),
        "search form must point hx-get at the list URL"
    );
    assert!(
        body.contains(r#"hx-trigger="input changed delay:200ms"#),
        "search form must debounce input by 200ms"
    );
    assert!(
        body.contains(r##"hx-target="#users-table-region""##),
        "search form must target the unified table region"
    );
    assert!(
        body.contains(r##"hx-select="#users-table-region""##),
        "search form must hx-select the region out of the full-page response"
    );
    assert!(
        body.contains(r#"<div id="users-table-region">"#),
        "the region wrapper must carry the id the search form targets"
    );
    assert!(
        body.contains(r##"hx-include="#users-table-region [name='sort']"##),
        "search form must re-send the active sort/dir via hx-include"
    );
}

#[tokio::test]
async fn admin_users_list_returns_full_region_for_htmx_request() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-htmx-partial");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
                .header(header::COOKIE, cookie)
                .header("HX-Request", "true")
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

    assert!(
        body.contains(r#"<div id="users-table-region">"#),
        "HTMX response must contain the table region for hx-select to extract"
    );
    assert!(
        body.contains("Rows per page"),
        "region must include the pagination bar (kept in sync with the rows)"
    );
    assert!(
        body.contains("bob@acme.test"),
        "response must include the seeded user rows"
    );
}

#[tokio::test]
async fn admin_users_sort_htmx_returns_full_page_with_aria_sort() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-sort-htmx");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users?sort=email&dir=asc")
                .header(header::COOKIE, cookie)
                .header("HX-Request", "true")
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

    assert!(
        body.to_ascii_lowercase().contains("<!doctype html"),
        "sort HTMX response must be a full page so table elements survive DOMParser"
    );
    assert!(
        body.contains("bob@acme.test"),
        "sort HTMX response must include user rows"
    );
    assert!(
        body.contains(r#"aria-sort="ascending""#),
        "active sort column must carry aria-sort=ascending"
    );
    assert!(
        body.contains(r#"aria-sort="none""#),
        "inactive sort columns must carry aria-sort=none"
    );
}

#[tokio::test]
async fn admin_users_sort_links_use_hx_select_for_region() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-sort-attrs");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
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

    assert!(
        body.contains(r##"hx-select="#users-table-region""##),
        "sort links must hx-select the whole table region"
    );
    assert!(
        body.contains(r##"hx-target="#users-table-region""##),
        "sort links must target the whole table region"
    );
    assert!(
        !body.contains(r##"hx-select-oob="#users-thead""##),
        "sort links must no longer use a separate OOB thead swap"
    );
    assert!(
        body.contains("focus-visible:ring-2"),
        "sort link anchor must use focus-visible:ring-2 for WCAG 2.2 SC 2.4.11"
    );
}

#[tokio::test]
async fn admin_users_sort_links_carry_hx_include_for_q() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-sort-hx-include");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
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

    assert!(
        body.contains(r#"hx-include="input[name='q'], input[name='status']""#),
        "sort links must carry hx-include pointing at the search + status inputs"
    );
    let hx_get_with_q = r#"hx-get="/ui/admin/realms/acme/users?sort=email&dir=asc&q="#;
    assert!(
        !body.contains(hx_get_with_q),
        "sort link hx-get must not contain a static q= param (hx-include provides it)"
    );
}

#[tokio::test]
async fn admin_users_sort_with_active_search_preserves_filter() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-sort-search");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users?sort=email&dir=asc&q=bob")
                .header(header::COOKIE, cookie)
                .header("HX-Request", "true")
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

    assert!(
        body.to_ascii_lowercase().contains("<!doctype html"),
        "sort+search HTMX response must be a full page"
    );
    assert!(
        body.contains("bob@acme.test"),
        "sort+search response must include the matching user row"
    );
    assert!(
        body.contains("&amp;q=bob") || body.contains("&q=bob"),
        "new thead sort links must carry q=bob in href for no-JS fallback"
    );
}

#[tokio::test]
async fn admin_users_sort_with_duplicated_q_param_does_not_400() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-users-dup-q");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users?sort=email&dir=asc&per_page=25&q=bob&q=bob&q=bob&q=bob")
                .header(header::COOKIE, cookie)
                .header("HX-Request", "true")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "duplicated q params must not be rejected"
    );
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");

    assert!(
        body.contains("bob@acme.test"),
        "dedup must preserve the q=bob filter"
    );
    assert!(
        body.contains(r#"<div id="users-table-region">"#),
        "response must contain the region so the sort swap lands"
    );
}

#[tokio::test]
async fn admin_sessions_list_renders_status_filter_pills() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-sessions-pills");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/sessions")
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

    assert!(body.contains("?status=active"), "Active pill must be wired");
    assert!(
        body.contains("?status=expired"),
        "Expired pill must be wired"
    );
    assert!(body.contains("?status=all"), "All pill must be wired");

    let active_marker = r#"href="/ui/admin/realms/acme/sessions?status=active"
     role="tab"
     aria-selected="true""#;
    assert!(
        body.contains(active_marker),
        "Active pill must be the default selected tab"
    );
}

#[tokio::test]
async fn admin_sessions_list_expired_filter_empty_when_all_active() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-sessions-expired");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/sessions?status=expired")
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

    assert!(
        body.contains("No sessions match the current filter"),
        "expired view should render the empty-state row when all sessions are active"
    );
    let expired_marker = r#"href="/ui/admin/realms/acme/sessions?status=expired"
     role="tab"
     aria-selected="true""#;
    assert!(
        body.contains(expired_marker),
        "Expired pill must be the selected tab when ?status=expired"
    );
}

#[tokio::test]
async fn admin_user_detail_404_renders_inside_admin_shell() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-404-chrome");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users/00000000-0000-0000-0000-0000ffff0001")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body_bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = std::str::from_utf8(&body_bytes).expect("utf-8");

    assert!(body.contains("Not Found"));
    assert!(
        body.contains("/ui/admin/realms"),
        "404 inside admin shell must keep the sidebar (Realms link)"
    );
    assert!(
        body.contains("/ui/logout"),
        "404 inside admin shell must keep the user pill / sign-out"
    );
    assert!(
        body.contains("admin@acme.test"),
        "404 inside admin shell must show the signed-in user's email"
    );
}

#[tokio::test]
async fn admin_user_list_without_realm_path_returns_404() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-no-realm");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/users")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_user_detail_returns_404_for_unknown() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-404");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users/00000000-0000-0000-0000-000000000099")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_edit_user_succeeds() {
    let rig = build_rig();
    let csrf = "csrf-edit";
    let cookie = admin_cookie(&rig, csrf);

    let uid = rig.non_admin_user_id.as_uuid();
    let edit = format!("/ui/admin/realms/acme/users/{uid}/edit");
    let opened = opened_field(&rig.app, &cookie, &edit).await;
    let form = format!(
        "email=bob-new%40acme.test&display_name=Robert&status=Disabled&_csrf={csrf}{opened}"
    );
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(edit)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    let updated = rig
        .identity
        .get_user(&rig.realm_id, &rig.non_admin_user_id)
        .expect("get_user")
        .expect("user exists");
    assert_eq!(updated.email(), "bob-new@acme.test");
    assert_eq!(updated.display_name(), "Robert");
    assert_eq!(updated.status(), UserStatus::Disabled);
}

#[tokio::test]
async fn admin_delete_user_succeeds() {
    let rig = build_rig();
    let csrf = "csrf-del";
    let cookie = admin_cookie(&rig, csrf);

    let uid = rig.non_admin_user_id.as_uuid();
    let form = format!("_csrf={csrf}");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/acme/users/{uid}/delete"))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/ui/admin/realms/acme/users"),
    );

    assert!(rig
        .identity
        .get_user(&rig.realm_id, &rig.non_admin_user_id)
        .expect("get_user")
        .is_none());
}

#[tokio::test]
async fn admin_realm_list_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-tlist");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms")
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
    assert!(body.contains("acme"), "should list the realm");
    assert!(
        body.contains("hearth.yaml"),
        "should show YAML config notice"
    );
}

#[tokio::test]
async fn admin_realm_detail_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-tdetail");

    let uri = "/ui/admin/realms/acme".to_string();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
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
    assert!(body.contains("acme"));
    assert!(body.contains("Active"));
}

async fn realm_detail_body(rig: &TestRig, cookie: String) -> String {
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme")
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
    String::from_utf8(body_bytes.to_vec()).expect("utf-8")
}

#[tokio::test]
async fn admin_realm_detail_warns_when_mfa_is_off() {
    let rig = build_rig();
    let body = realm_detail_body(&rig, admin_cookie(&rig, "csrf-mfa-off")).await;
    assert!(
        body.contains("MFA is disabled for this realm"),
        "banner missing"
    );
    assert!(
        body.contains("auth.mfa_required"),
        "the banner names the setting"
    );

    let mut config = rig
        .identity
        .get_realm(&rig.realm_id)
        .expect("get")
        .expect("realm")
        .config()
        .clone();
    config.mfa_required = Some(true).into();
    rig.identity
        .update_realm(
            &rig.realm_id,
            &hearth::identity::UpdateRealmRequest {
                config: Some(config),
                ..Default::default()
            },
        )
        .expect("require MFA");
    let body = realm_detail_body(&rig, admin_cookie(&rig, "csrf-mfa-on")).await;
    assert!(
        !body.contains("MFA is disabled for this realm"),
        "no banner when required"
    );
}

fn shown_mfa_requirement(body: &str) -> String {
    let row = body
        .split(">Required</dt>")
        .nth(1)
        .expect("the MFA Required row");
    let value = row.split("</dd>").next().expect("its value");
    value[value.find('>').expect("dd tag") + 1..]
        .trim()
        .to_string()
}

#[tokio::test]
async fn admin_realm_detail_shows_the_stored_mfa_setting() {
    let rig = build_rig();
    let body = realm_detail_body(&rig, admin_cookie(&rig, "csrf-mfa-unset")).await;
    assert_eq!(shown_mfa_requirement(&body), "Default");

    for (setting, shown) in [(Some(false), "No"), (Some(true), "Yes")] {
        let mut config = rig
            .identity
            .get_realm(&rig.realm_id)
            .expect("get")
            .expect("realm")
            .config()
            .clone();
        config.mfa_required = setting.into();
        rig.identity
            .update_realm(
                &rig.realm_id,
                &hearth::identity::UpdateRealmRequest {
                    config: Some(config),
                    ..Default::default()
                },
            )
            .expect("update realm");
        let body = realm_detail_body(&rig, admin_cookie(&rig, "csrf-mfa-set")).await;
        assert_eq!(shown_mfa_requirement(&body), shown, "{setting:?}");
    }
}

#[tokio::test]
async fn admin_delete_realm_requires_archived_status() {
    let rig = build_rig();
    let csrf = "csrf-tdel";
    let cookie = admin_cookie(&rig, csrf);

    let extra = rig
        .identity
        .create_realm(&CreateRealmRequest {
            name: "doomed".to_string(),
            config: None,
        })
        .expect("create doomed realm");

    let form = format!("_csrf={csrf}");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/doomed/delete")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "should reject deletion of non-archived realm"
    );

    rig.identity
        .update_realm(
            extra.id(),
            &hearth::identity::UpdateRealmRequest {
                status: Some(hearth::identity::RealmStatus::Archived),
                ..Default::default()
            },
        )
        .expect("archive realm");

    let form2 = format!("_csrf={csrf}");
    let response2 = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/doomed/delete")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form2))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response2.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response2
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/ui/admin/realms"),
    );

    assert!(rig
        .identity
        .get_realm(extra.id())
        .expect("get_realm")
        .is_none());
}

#[tokio::test]
async fn admin_app_list_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-alist");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/applications")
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
    assert!(
        body.contains("Edit in Config Editor"),
        "applications list must surface a CTA to the config editor"
    );
    assert!(
        body.contains("/ui/admin/settings/editor?section=oidc"),
        "applications CTA must deep-link to the OIDC section"
    );
}

#[tokio::test]
async fn admin_app_detail_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-adetail");

    let client = rig
        .identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "DetailApp".to_string(),
                redirect_uris: vec!["https://example.com/cb".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: true,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register_client");

    let cid = client.client_id().as_uuid();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/acme/applications/{cid}"))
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
    assert!(body.contains("DetailApp"));
    assert!(body.contains("https://example.com/cb"));
}

const RP_FORM: &str = "redirect_uris=https%3A%2F%2Frp.example.com%2Fcb\
                       &grant_authorization_code=1&trust_level=third_party";

fn register_rp(rig: &TestRig, alg: &str) -> OAuthClient {
    rig.identity
        .register_client(
            &rig.realm_id,
            &RegisterClientRequest {
                client_name: "Console RP".to_string(),
                redirect_uris: vec!["https://rp.example.com/cb".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                id_token_signed_response_alg: Some(alg.to_string()),
                ..Default::default()
            },
        )
        .expect("register_client")
}

async fn console_request(
    rig: &TestRig,
    uri: &str,
    form: Option<&str>,
) -> (StatusCode, String, String) {
    let csrf = "csrf-id-token-alg";
    let cookie = admin_cookie(rig, csrf);
    let opened = if form.is_some() && uri.ends_with("/edit") {
        opened_field(&rig.app, &cookie, uri).await
    } else {
        String::new()
    };
    let builder = Request::builder().uri(uri).header(header::COOKIE, cookie);
    let request = match form {
        Some(form) => builder
            .method("POST")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("{form}&_csrf={csrf}{opened}"))),
        None => builder.method("GET").body(Body::empty()),
    }
    .expect("build request");
    let response = rig.app.clone().oneshot(request).await.expect("oneshot");
    let status = response.status();
    let location = location_of(&response);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = String::from_utf8(body.to_vec()).expect("utf-8");
    (status, location, body)
}

fn form_error(body: &str) -> Option<&str> {
    const OPEN: &str = r#"role="alert">"#;
    let start = body.find(OPEN)? + OPEN.len();
    let len = body[start..].find("</div>")?;
    Some(body[start..start + len].trim())
}

fn id_token_alg_radio(body: &str, alg: &str) -> Vec<String> {
    let at = body
        .find(&format!(
            r#"name="id_token_signed_response_alg" value="{alg}""#
        ))
        .unwrap_or_else(|| panic!("the {alg} ID-token radio is rendered"));
    let start = body[..at].rfind("<input").expect("radio tag start");
    let end = at + body[at..].find('>').expect("radio tag end");
    body[start..end]
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

fn has_flag(attributes: &[String], name: &str) -> bool {
    attributes.iter().any(|attribute| attribute == name)
}

#[tokio::test]
async fn console_create_shows_a_confidential_applications_secret_once() {
    const SHOWN: &str = "Client secret (shown once)";
    let rig = build_rig();
    let (status, location, _) = console_request(
        &rig,
        "/ui/admin/realms/acme/applications/new",
        Some(
            "client_name=Billing+Service&client_type=confidential\
             &grant_client_credentials=1&trust_level=first_party",
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "creating an application must redirect, so a reload cannot re-submit the form"
    );
    let client = rig
        .identity
        .list_clients(&rig.realm_id, &PageRequest::default())
        .expect("list_clients")
        .items
        .into_iter()
        .find(|c| c.client_name() == "Billing Service")
        .expect("the application was registered");
    assert_eq!(
        location,
        format!(
            "/ui/admin/realms/acme/applications/{}",
            client.client_id().as_uuid()
        ),
        "the redirect goes to the application's page and carries nothing else"
    );

    let reveal = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&location)
                .header(header::COOKIE, admin_cookie(&rig, "csrf-id-token-alg"))
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(reveal.status(), StatusCode::OK);
    assert_eq!(
        reveal
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "the page that shows a secret must not be cached"
    );
    let body = to_bytes(reveal.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let body = String::from_utf8(body.to_vec()).expect("utf-8");
    let at = body
        .find(SHOWN)
        .expect("the page after creation shows the new client secret");
    let code = at + body[at..].find("<code").expect("secret element");
    let open = code + body[code..].find('>').expect("secret element end") + 1;
    let close = open + body[open..].find("</code>").expect("secret close");
    let secret = body[open..close].trim().to_string();
    assert!(
        secret.len() >= 43,
        "a 256-bit secret, got {} chars",
        secret.len()
    );
    rig.identity
        .authenticate_client(&rig.realm_id, client.client_id(), Some(&secret))
        .expect("the secret shown on creation must authenticate the new client");

    let (status, _, detail) = console_request(&rig, &location, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!detail.contains(SHOWN) && !detail.contains(&secret));
    let registered = rig
        .identity
        .list_clients(&rig.realm_id, &PageRequest::default())
        .expect("list_clients")
        .items
        .into_iter()
        .filter(|c| c.client_name() == "Billing Service")
        .count();
    assert_eq!(registered, 1, "exactly one application was created");
}

#[tokio::test]
async fn console_regenerate_shows_the_new_secret_once_after_a_redirect() {
    const SHOWN: &str = "Client secret (shown once)";
    let rig = build_rig();
    let (_, location, _) = console_request(
        &rig,
        "/ui/admin/realms/acme/applications/new",
        Some(
            "client_name=Rotating+Service&client_type=confidential\
             &grant_client_credentials=1&trust_level=first_party",
        ),
    )
    .await;
    let (_, _, first) = console_request(&rig, &location, None).await;
    assert!(first.contains(SHOWN));

    let (status, regen_location, _) =
        console_request(&rig, &format!("{location}/regenerate-secret"), Some("x=1")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "regenerate must redirect");
    assert_eq!(regen_location, location);
    let (_, _, shown) = console_request(&rig, &location, None).await;
    assert!(
        shown.contains(SHOWN),
        "the new secret is shown after the redirect"
    );
    let (_, _, again) = console_request(&rig, &location, None).await;
    assert!(!again.contains(SHOWN), "and only once");
}

#[tokio::test]
async fn console_edit_of_an_rs256_client_saves_unrelated_changes() {
    let rig = build_rig();
    let client = register_rp(&rig, "RS256");
    let cid = client.client_id().as_uuid();

    let (status, location, body) = console_request(
        &rig,
        &format!("/ui/admin/realms/acme/applications/{cid}/edit"),
        Some(&format!(
            "client_name=Renamed+RP&{RP_FORM}&id_token_signed_response_alg=RS256"
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "an unrelated edit must save, got: {:?}",
        form_error(&body)
    );
    assert_eq!(
        location,
        format!("/ui/admin/realms/acme/applications/{cid}")
    );
    let stored = rig
        .identity
        .get_client(&rig.realm_id, client.client_id())
        .expect("get_client")
        .expect("the client exists");
    assert_eq!(stored.client_name(), "Renamed RP", "the edit was saved");
    assert_eq!(
        stored.id_token_signed_response_alg(),
        IdTokenSigningAlg::Rs256,
        "the algorithm the form did not change stays as it was"
    );
}

#[tokio::test]
async fn console_forms_offer_rs256() {
    const REFUSED_NOTICE: &str = "until it is switched to EdDSA";
    let rig = build_rig();
    let rs256_client = register_rp(&rig, "RS256");

    let (_, _, body) = console_request(&rig, "/ui/admin/realms/acme/applications/new", None).await;
    let rs256 = id_token_alg_radio(&body, "RS256");
    assert!(!has_flag(&rs256, "disabled"), "got: {rs256:?}");
    let (_, _, body) = console_request(
        &rig,
        &format!(
            "/ui/admin/realms/acme/applications/{}/edit",
            rs256_client.client_id().as_uuid()
        ),
        None,
    )
    .await;
    let rs256 = id_token_alg_radio(&body, "RS256");
    assert!(
        has_flag(&rs256, "checked") && !has_flag(&rs256, "disabled"),
        "got: {rs256:?}"
    );
    assert!(!body.contains(REFUSED_NOTICE));
}

#[tokio::test]
async fn the_console_names_only_settings_that_work() {
    let rig = build_rig();
    let client = register_rp(&rig, "EdDSA");
    let edit = format!(
        "/ui/admin/realms/acme/applications/{}/edit",
        client.client_id().as_uuid()
    );
    for uri in ["/ui/admin/realms/acme/applications/new", &edit] {
        let (status, _, body) = console_request(&rig, uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("name=\"trust_level\""), "{body}");
        assert!(!body.contains("require_consent"), "{body}");
    }
    let (status, _, body) = console_request(&rig, "/ui/admin/realms/acme/abuse", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("security.cidr_policy.deny"), "{body}");
    assert!(!body.contains("ip_reputation"), "{body}");
    assert!(!body.contains("/HEA/issues/"), "{body}");
}

const FRAGMENT_FORM: &str = "redirect_uris=https%3A%2F%2Frp.example.com%2Fcb%23frag\
                             &grant_authorization_code=1&trust_level=third_party";

#[tokio::test]
async fn console_create_with_invalid_input_rerenders_with_the_reason() {
    let rig = build_rig();
    let (status, location, body) = console_request(
        &rig,
        "/ui/admin/realms/acme/applications/new",
        Some(&format!("client_name=Fragment+RP&{FRAGMENT_FORM}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "location: {location}");
    let error = form_error(&body).expect("the form shows an error");
    assert!(error.contains("fragment"), "got: {error}");
    assert!(body.contains("Fragment RP"), "the typed name is kept");
    let names: Vec<String> = rig
        .identity
        .list_clients(&rig.realm_id, &PageRequest::default())
        .expect("list_clients")
        .items
        .iter()
        .map(|c| c.client_name().to_string())
        .collect();
    assert!(!names.iter().any(|n| n == "Fragment RP"), "got: {names:?}");
}

#[tokio::test]
async fn console_edit_with_invalid_input_rerenders_with_the_reason() {
    let rig = build_rig();
    let client = register_rp(&rig, "EdDSA");
    let cid = client.client_id().as_uuid();
    let (status, location, body) = console_request(
        &rig,
        &format!("/ui/admin/realms/acme/applications/{cid}/edit"),
        Some(&format!("client_name=Renamed+RP&{FRAGMENT_FORM}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "location: {location}");
    let error = form_error(&body).expect("the form shows an error");
    assert!(error.contains("fragment"), "got: {error}");
    let stored = rig
        .identity
        .get_client(&rig.realm_id, client.client_id())
        .expect("get_client")
        .expect("the client exists");
    assert_eq!(stored.client_name(), "Console RP", "nothing was saved");
    assert_eq!(stored.redirect_uris(), ["https://rp.example.com/cb"]);
}

#[tokio::test]
async fn console_delete_removes_the_application() {
    let rig = build_rig();
    let client = register_rp(&rig, "EdDSA");
    let cid = client.client_id().as_uuid();
    let (status, location, _) = console_request(
        &rig,
        &format!("/ui/admin/realms/acme/applications/{cid}/delete"),
        Some(""),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/ui/admin/realms/acme/applications");
    let stored = rig
        .identity
        .get_client(&rig.realm_id, client.client_id())
        .expect("get_client");
    assert!(stored.is_none(), "the client is gone");
}

#[tokio::test]
async fn admin_sessions_list_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-slist");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/sessions")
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
    assert!(
        body.contains("bob@acme.test"),
        "should show non-admin session"
    );
}

#[tokio::test]
async fn admin_revoke_session_succeeds() {
    let rig = build_rig();
    let csrf = "csrf-srevoke";
    let cookie = admin_cookie(&rig, csrf);

    let extra_session = rig
        .identity
        .create_session(
            &rig.realm_id,
            &rig.non_admin_user_id,
            &hearth::identity::SessionContext::default(),
        )
        .expect("create extra session");

    let sid = extra_session.id().as_uuid();
    let form = format!("_csrf={csrf}");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/acme/sessions/{sid}/revoke"))
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/ui/admin/realms/acme/sessions"),
    );

    assert!(rig
        .identity
        .get_session(&rig.realm_id, extra_session.id())
        .expect("get_session")
        .is_none());
}

#[tokio::test]
async fn admin_audit_page_renders() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-audit");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/audit")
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
    assert!(body.contains("Audit log"));
}

#[tokio::test]
async fn admin_audit_page_shows_events_after_user_create() {
    let rig = build_rig();
    let csrf = "csrf-auditcr";
    let cookie = admin_cookie(&rig, csrf);

    let form = format!(
        "email=auditee%40acme.test&display_name=Auditee&password=super-secret-password-12&_csrf={csrf}"
    );
    let _create_resp = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/realms/acme/users/new")
                .header(header::COOKIE, admin_cookie(&rig, csrf))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .expect("build request"),
        )
        .await
        .expect("oneshot");

    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/audit?action=user_created")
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
    assert!(
        body.contains("user_created"),
        "expected user_created event in audit log"
    );
}

fn location_of(resp: &axum::http::Response<Body>) -> String {
    resp.headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn set_cookie_with(resp: &axum::http::Response<Body>, prefix: &str) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(prefix))
        .map(str::to_string)
}

#[tokio::test]
async fn unauthenticated_admin_path_redirects_to_admin_login() {
    let rig = build_rig();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let loc = location_of(&response);
    assert!(
        loc.starts_with("/ui/admin/login"),
        "admin-path unauthenticated redirect must target /ui/admin/login, got {loc}"
    );
}

#[tokio::test]
async fn unauthenticated_last_realm_cookie_targets_tenant_login() {
    let rig = build_rig();
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/account")
                .header(header::COOKIE, "hearth_ui_last_realm=acme")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let loc = location_of(&response);
    assert!(
        loc.starts_with("/ui/realms/acme/login"),
        "last-realm cookie should drive realm-scoped login redirect, got {loc}"
    );
}

#[tokio::test]
async fn admin_logout_redirects_to_admin_login_and_sets_last_realm() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-logout");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("_csrf=csrf-logout"))
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert!(
        response.status().is_redirection(),
        "logout should redirect, got {}",
        response.status()
    );
    let loc = location_of(&response);
    assert!(
        loc.starts_with("/ui/admin/login"),
        "admin logout must return to admin login, got {loc}"
    );
    let last_realm = set_cookie_with(&response, "hearth_ui_last_realm=")
        .expect("admin logout must set a hearth_ui_last_realm Set-Cookie header");
    assert!(
        last_realm.contains("hearth_ui_last_realm=__system__"),
        "admin logout must set last-realm sentinel, got {last_realm}"
    );
}

#[tokio::test]
async fn tenant_logout_redirects_to_realm_login() {
    let rig = build_rig();
    let cookie = non_admin_cookie(&rig, "csrf-tenant-logout");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("_csrf=csrf-tenant-logout"))
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert!(response.status().is_redirection());
    let loc = location_of(&response);
    let realm_name = rig
        .identity
        .get_realm(&rig.realm_id)
        .expect("get realm")
        .expect("realm exists")
        .name()
        .to_string();
    assert_eq!(
        loc,
        format!("/ui/realms/{realm_name}/login"),
        "tenant logout must target the realm's login page"
    );
    let last_realm = set_cookie_with(&response, "hearth_ui_last_realm=")
        .expect("tenant logout must set a hearth_ui_last_realm Set-Cookie header");
    assert!(
        last_realm.contains(&format!("hearth_ui_last_realm={realm_name}")),
        "tenant logout must set last-realm to realm name, got {last_realm}"
    );
}

#[tokio::test]
async fn admin_users_page_lists_only_system_realm_users() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-admin-users");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/admin-users")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let body = String::from_utf8_lossy(&body_bytes);
    assert!(
        body.contains("admin@acme.test"),
        "admin-users page should list system-realm admin"
    );
    assert!(
        !body.contains("bob@acme.test"),
        "admin-users page must not leak tenant-realm users"
    );
    assert!(
        body.contains("Admin Users"),
        "admin-users page header must differ from tenant Users header"
    );
}

#[tokio::test]
async fn tenant_users_list_renders_realm_breadcrumb() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-tenant-users");
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/admin/realms/acme/users")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let body = String::from_utf8_lossy(&body_bytes);
    assert!(
        body.contains("href=\"/ui/admin/realms\""),
        "tenant users list must link back to Realms"
    );
    assert!(
        body.contains("aria-current=\"page\""),
        "tenant users list must mark active tab"
    );
}

fn session_row_ids(body: &str) -> Vec<String> {
    body.split(r#"id="session-"#)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_string)
        .collect()
}

async fn get_body(rig: &TestRig, cookie: &str, uri: &str) -> String {
    let response = rig
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

#[tokio::test]
async fn admin_sessions_list_pages_newest_first_with_a_cursor() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf-sessions-847");
    let start = SystemClock.now();
    while SystemClock.now() <= start {
        std::hint::spin_loop();
    }
    let mut created = Vec::new();
    for _ in 0..7 {
        let session = rig
            .identity
            .create_session(
                &rig.realm_id,
                &rig.non_admin_user_id,
                &hearth::identity::SessionContext::default(),
            )
            .expect("create session");
        created.push((session.created_at(), *session.id().as_uuid()));
    }
    created.sort_unstable_by(|a, b| b.cmp(a));
    let newest_first: Vec<String> = created.iter().map(|(_, id)| id.to_string()).collect();

    let first = get_body(&rig, &cookie, "/ui/admin/realms/acme/sessions?per_page=5").await;
    assert_eq!(
        session_row_ids(&first),
        newest_first[..5].to_vec(),
        "page 1"
    );
    let next = first
        .split(r#"href="/ui/admin/realms/acme/sessions?after="#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a next link with a cursor")
        .replace("&amp;", "&");
    let second = get_body(
        &rig,
        &cookie,
        &format!("/ui/admin/realms/acme/sessions?after={next}"),
    )
    .await;
    let rows = session_row_ids(&second);
    assert_eq!(rows[..2].to_vec(), newest_first[5..].to_vec(), "page 2");
    assert!(
        rows.contains(&rig.non_admin_session_id.as_uuid().to_string()),
        "the older seeded session follows on page 2"
    );

    let words = |body: &str| body.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(words(&first).contains("1–5 "), "page 1 range");
    assert!(
        !words(&first).contains("1–5 of"),
        "a filtered list does not claim a total"
    );
    let all = get_body(
        &rig,
        &cookie,
        "/ui/admin/realms/acme/sessions?per_page=5&status=all",
    )
    .await;
    assert!(
        words(&all).contains("1–5 of"),
        "the All list shows its total"
    );
}

#[tokio::test]
async fn console_edit_sets_the_clients_that_may_exchange_the_tokens_of_an_app() {
    let rig = build_rig();
    let client = register_rp(&rig, "EdDSA");
    let service = register_rp(&rig, "EdDSA").client_id().clone();
    let path = format!(
        "/ui/admin/realms/acme/applications/{}",
        client.client_id().as_uuid()
    );
    let edit = format!("{path}/edit");
    let listed = || {
        rig.identity
            .get_client(&rig.realm_id, client.client_id())
            .expect("get_client")
            .expect("the client exists")
            .token_exchange_clients()
            .to_vec()
    };
    let form = |field: &str| format!("client_name=Console+RP&{RP_FORM}{field}");

    let list = format!("&token_exchange_clients={}", service.as_uuid());
    let (status, _, body) = console_request(&rig, &edit, Some(&form(&list))).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{:?}", form_error(&body));
    assert_eq!(listed(), std::slice::from_ref(&service));
    for page in [&path, &edit] {
        let (_, _, body) = console_request(&rig, page, None).await;
        assert!(body.contains(&service.as_uuid().to_string()), "{page}");
    }

    let wrong = "&token_exchange_clients=not-an-id";
    let (status, _, body) = console_request(&rig, &edit, Some(&form(wrong))).await;
    assert_eq!(status, StatusCode::OK);
    let error = form_error(&body).expect("the form shows an error");
    assert!(error.contains("not-an-id"), "got: {error}");
    assert!(
        body.matches("not-an-id").count() > 1,
        "the typed list is kept"
    );
    assert_eq!(listed(), std::slice::from_ref(&service));

    let (status, _, _) = console_request(&rig, &edit, Some(&form(""))).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        listed(),
        [service],
        "a form without the field changes nothing"
    );

    let empty = "&token_exchange_clients=";
    let (status, _, _) = console_request(&rig, &edit, Some(&form(empty))).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(listed(), []);
}

fn shown_next(response: &axum::response::Response) -> String {
    let cookies = response.headers().get_all(header::SET_COOKIE).iter();
    let mut values =
        cookies.filter_map(|line| line.to_str().ok()?.strip_prefix("hearth_ui_flash="));
    let Some((text, rest)) = values.next().and_then(|value| value.split_once('.')) else {
        return String::new();
    };
    let text = data_encoding::BASE64URL_NOPAD.decode(text.as_bytes());
    let text = String::from_utf8(text.expect("base64")).expect("utf-8");
    let kind = rest.split(';').next().unwrap_or_default();
    format!("{kind}: {text}")
}

#[tokio::test]
async fn a_failed_action_on_a_user_is_reported_as_a_failure() {
    let rig = build_rig();
    let user = rig.non_admin_user_id.as_uuid();
    let nobody = uuid::Uuid::from_u128(7);
    for (path, form, message) in [
        (
            format!("{user}/roles/assign"),
            "role_id=x&scope=realm",
            "error: Choose a role.",
        ),
        (
            format!("{user}/reset-mfa-codes"),
            "",
            "error: This user has no MFA, so there are no recovery codes to reset.",
        ),
        (
            format!("{user}/sessions/{nobody}/revoke"),
            "",
            "error: The session could not be revoked.",
        ),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/ui/admin/realms/acme/users/{path}"))
            .header(header::COOKIE, admin_cookie(&rig, "csrf-act"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("{form}&_csrf=csrf-act&csrf=csrf-act")))
            .expect("request");
        let answer = rig.app.clone().oneshot(request).await.expect("answer");
        assert_eq!(answer.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(shown_next(&answer), message, "{path}");
    }
}

async fn user_page(
    rig: &TestRig,
    user: &hearth::core::UserId,
    form: Option<&str>,
) -> (StatusCode, String, String) {
    let cookie = admin_cookie(rig, "csrf-edit");
    let path = format!("/ui/admin/realms/acme/users/{}/edit", user.as_uuid());
    let opened = opened_field(&rig.app, &cookie, &path).await;
    let request = Request::builder()
        .method(if form.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(
            form.map(|f| format!("{f}&_csrf=csrf-edit{opened}"))
                .unwrap_or_default(),
        ))
        .expect("request");
    let response = rig.app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let message = shown_next(&response);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    (
        status,
        message,
        String::from_utf8(body.to_vec()).expect("utf-8"),
    )
}

fn registered_user(rig: &TestRig, email: &str) -> hearth::core::UserId {
    rig.identity
        .update_realm(
            &rig.realm_id,
            &hearth::identity::UpdateRealmRequest {
                config: Some(hearth::identity::RealmConfig {
                    registration_policy: Some(hearth::identity::RegistrationPolicy::Open),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("open registration");
    rig.identity
        .register_user(
            &rig.realm_id,
            &hearth::identity::RegisterUserRequest {
                email: email.to_string(),
                display_name: "Registrant".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                password: CleartextPassword::from_string("a-long-chosen-password-1".to_string()),
                invitation_token: None,
                client_ip: None,
            },
        )
        .expect("register")
        .user_id
}

#[tokio::test]
async fn admin_edit_says_before_and_after_that_a_new_status_removes_unverified_sign_in_methods() {
    let rig = build_rig();
    let user = registered_user(&rig, "reg@acme.test");
    let notice = "id=\"unproven-sign-in\"";
    let (_, _, page) = user_page(&rig, &user, None).await;
    assert!(page.contains(notice), "the notice comes before the click");

    let activate = "email=reg%40acme.test&display_name=Registrant&status=Active";
    let (status, message, _) = user_page(&rig, &user, Some(activate)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(message.contains("send a password email"), "{message}");
    assert!(!rig
        .identity
        .has_password_credential(&rig.realm_id, &user)
        .expect("look up password"));

    let (_, _, page) = user_page(&rig, &user, None).await;
    assert!(!page.contains(notice));
    assert!(
        page.contains("name=\"password\""),
        "a user without a password can be given one without a mail"
    );
}

#[tokio::test]
async fn admin_edit_sets_a_password_for_a_user_who_has_none_and_replaces_nobody_elses() {
    let rig = build_rig();
    let user = registered_user(&rig, "reg@acme.test");
    let password = "password=set-by-an-administrator-1";
    let form = "email=reg%40acme.test&display_name=Registrant";

    let waiting = format!("{form}&status=PendingVerification&{password}");
    let (status, _, page) = user_page(&rig, &user, Some(&waiting)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Choose another status"), "{page}");

    let activate = format!("{form}&status=Active&{password}");
    let (status, message, _) = user_page(&rig, &user, Some(&activate)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(message.contains("the new password is set"), "{message}");
    let set = CleartextPassword::from_string("set-by-an-administrator-1".to_string());
    assert!(rig
        .identity
        .verify_password(&rig.realm_id, &user, &set)
        .expect("verify"));

    let bob =
        "email=bob%40acme.test&display_name=Bob&status=Active&password=another-long-password-1";
    let (status, _, page) = user_page(&rig, &rig.non_admin_user_id, Some(bob)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("already has a password"), "{page}");
    let old = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
    assert!(rig
        .identity
        .verify_password(&rig.realm_id, &rig.non_admin_user_id, &old)
        .expect("verify"));
}

fn user_without_password(rig: &TestRig, email: &str) -> hearth::core::UserId {
    rig.identity
        .create_user(
            &rig.realm_id,
            &CreateUserRequest {
                email: email.to_string(),
                display_name: "Pat".to_string(),
                ..Default::default()
            },
        )
        .expect("create user")
        .id()
        .clone()
}

fn enrol_passkey(rig: &TestRig, user: &hearth::core::UserId) {
    let origin = "http://localhost:8420";
    let authenticator = hearth_test_support::webauthn_helper::TestAuthenticator::new("localhost");
    let options = hearth::identity::RegistrationOptions {
        rp_id: "localhost".to_string(),
        discoverable: true,
    };
    let challenge = rig
        .identity
        .start_webauthn_registration(&rig.realm_id, user, &options)
        .expect("start registration");
    let (client_data, attestation) = authenticator.build_registration_response(&challenge, origin);
    rig.identity
        .complete_webauthn_registration(
            &rig.realm_id,
            user,
            &client_data,
            &attestation,
            origin,
            true,
            &hearth::identity::ClientExtensionResults::default(),
        )
        .expect("complete registration");
}

#[tokio::test]
async fn admin_edit_sets_no_password_for_a_user_who_signs_in_another_way() {
    use hearth_test_support::connector::{register_connector, ISSUER};
    let rig = build_rig();
    let with_provider = user_without_password(&rig, "provider@acme.test");
    let idp = register_connector(rig.identity.as_ref(), &rig.realm_id);
    rig.identity
        .link_external_identity(&rig.realm_id, &with_provider, &idp, ISSUER, "ext-pat")
        .expect("link");
    let with_passkey = user_without_password(&rig, "passkey@acme.test");
    enrol_passkey(&rig, &with_passkey);

    for (user, email) in [
        (&with_provider, "provider%40acme.test"),
        (&with_passkey, "passkey%40acme.test"),
    ] {
        let (_, _, page) = user_page(&rig, user, None).await;
        assert!(!page.contains("name=\"password\""), "{email}: {page}");

        let form = format!(
            "email={email}&display_name=Pat&status=Active&password=set-by-an-administrator-1"
        );
        let (status, _, page) = user_page(&rig, user, Some(&form)).await;
        assert_eq!(status, StatusCode::OK, "{email}");
        assert!(page.contains("another way to sign in"), "{email}: {page}");
        assert!(
            !rig.identity
                .has_password_credential(&rig.realm_id, user)
                .expect("look up password"),
            "{email}"
        );
    }
}

#[tokio::test]
async fn admin_edit_changes_nothing_when_the_new_password_is_refused() {
    let rig = build_rig();
    let user = registered_user(&rig, "reg@acme.test");
    let form = "email=reg%40acme.test&display_name=Registrant&status=Active&password=short";
    let (status, _, page) = user_page(&rig, &user, Some(form)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("at least"), "{page}");
    let account = rig
        .identity
        .get_user(&rig.realm_id, &user)
        .expect("look up user")
        .expect("user exists");
    assert_eq!(account.status(), UserStatus::PendingVerification);
    let chosen = CleartextPassword::from_string("a-long-chosen-password-1".to_string());
    assert!(rig
        .identity
        .verify_password(&rig.realm_id, &user, &chosen)
        .expect("verify"));
}

#[tokio::test]
async fn an_administrator_may_leave_a_value_that_the_user_is_asked_for() {
    let rig = build_rig();
    let attribute = |key: &str, ask_user| AttributeDefinition {
        key: key.to_string(),
        label: None,
        type_: AttributeType::String,
        required: true,
        ask_user,
        description: None,
        enum_values: Vec::new(),
    };
    let config = RealmConfig {
        attribute_definitions: Some(AttributeDefinitions {
            users: vec![attribute("phone", true), attribute("employee", false)],
            ..Default::default()
        }),
        ..RealmConfig::default()
    };
    let request = UpdateRealmRequest {
        config: Some(config),
        ..Default::default()
    };
    rig.identity
        .update_realm(&rig.realm_id, &request)
        .expect("define the attributes");
    let edit = format!(
        "/ui/admin/realms/acme/users/{}/edit",
        rig.non_admin_user_id.as_uuid()
    );

    for page in ["/ui/admin/realms/acme/users/new", edit.as_str()] {
        let request = Request::builder()
            .uri(page)
            .header(header::COOKIE, admin_cookie(&rig, "csrf-asked"))
            .body(Body::empty())
            .expect("build request");
        let response = rig.app.clone().oneshot(request).await.expect("oneshot");
        assert_eq!(response.status(), StatusCode::OK, "{page}");
        let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        let html = String::from_utf8_lossy(&body);
        let required = |id: &str| {
            html.split(['<', '>'])
                .find(|tag| tag.contains(&format!("id=\"{id}\"")))
                .expect("the field")
                .contains(" required")
        };
        assert!(!required("attr-1"), "{page}: the user fills in the phone");
        assert!(required("attr-2"), "{page}: only the administrator can");
    }
}
