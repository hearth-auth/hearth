use hearth_test_support::common;
use std::collections::BTreeMap;

use hearth::core::RealmId;
use hearth::identity::{
    CleartextPassword, CreateOrganizationRequest, CreateRealmRequest, IdentityError,
    OrganizationConfig, RegisterClientRequest, RegisterUserRequest, RegistrationPolicy,
};

fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

#[tokio::test]
async fn system_realm_exists_after_startup() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();

    let realm = identity
        .get_realm(&system_realm_id())
        .expect("get_realm")
        .expect("system realm must exist after startup");
    assert_eq!(realm.id(), &system_realm_id());

    let page = identity
        .list_realms(&hearth::core::PageRequest::new(0, 100))
        .expect("list_realms");
    assert!(
        !page.items.iter().any(|r| r.id() == &system_realm_id()),
        "list_realms must filter out the system realm"
    );
}

#[tokio::test]
async fn get_realm_by_name_rejects_reserved_name() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.get_realm_by_name("system").expect("lookup");
    assert!(
        result.is_none(),
        "get_realm_by_name(\"system\") must return None even when the record exists"
    );
}

#[tokio::test]
async fn create_realm_rejects_reserved_name() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.create_realm(&CreateRealmRequest {
        name: "system".to_string(),
        config: None,
    });
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "create_realm must reject the reserved \"system\" name, got {result:?}"
    );
}

#[tokio::test]
async fn delete_realm_rejects_system_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.delete_realm(&system_realm_id());
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "delete_realm must reject the system realm, got {result:?}"
    );
}

#[tokio::test]
async fn register_user_rejects_system_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.register_user(
        &system_realm_id(),
        &RegisterUserRequest {
            email: "attacker@example.com".to_string(),
            display_name: "Attacker".to_string(),
            password: CleartextPassword::from_string("correct-horse-battery-staple".to_string()),
            client_ip: None,
            invitation_token: None,
            first_name: String::new(),
            last_name: String::new(),
        },
    );
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "register_user must never land in the admin realm, got {result:?}"
    );
    let _ = RegistrationPolicy::Open;
}

#[tokio::test]
async fn register_client_rejects_system_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.register_client(
        &system_realm_id(),
        &RegisterClientRequest {
            client_name: "evil-app".to_string(),
            redirect_uris: vec!["https://evil.example.com/cb".to_string()],
            client_secret: None,
            grant_types: vec!["authorization_code".to_string()],
            require_consent: true,
            client_logo_url: None,
            ..Default::default()
        },
    );
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "register_client must reject the system realm, got {result:?}"
    );
}

#[tokio::test]
async fn create_user_rejects_system_realm() {
    use hearth::identity::CreateUserRequest;
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.create_user(
        &system_realm_id(),
        &CreateUserRequest {
            email: "sneaky@example.com".to_string(),
            display_name: "Sneaky".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        },
    );
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "create_user must reject the system realm; use create_admin_user instead. got {result:?}"
    );
}

#[tokio::test]
async fn create_admin_user_succeeds_on_system_realm() {
    use hearth::identity::CreateUserRequest;
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let user = identity
        .create_admin_user(&CreateUserRequest {
            email: "second-admin@example.com".to_string(),
            display_name: "Second Admin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create_admin_user");
    let fetched = identity
        .get_user(&system_realm_id(), user.id())
        .expect("get_user")
        .expect("user exists");
    assert_eq!(fetched.email(), "second-admin@example.com");
}

#[tokio::test]
async fn update_organization_rejects_system_realm() {
    use hearth::core::OrganizationId;
    use hearth::identity::UpdateOrganizationRequest;
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.update_organization(
        &system_realm_id(),
        &OrganizationId::generate(),
        &UpdateOrganizationRequest {
            only_from_status: None,
            name: Some("Renamed".to_string()),
            description: None,
            status: None,
            config: None,
            attributes: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "update_organization must reject the system realm, got {result:?}"
    );
}

#[tokio::test]
async fn create_organization_rejects_system_realm() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let result = identity.create_organization(
        &system_realm_id(),
        &CreateOrganizationRequest {
            name: "Sneaky Org".to_string(),
            slug: "sneaky".to_string(),
            description: None,
            config: Some(OrganizationConfig::default()),
            attributes: std::collections::BTreeMap::new(),
        },
    );
    assert!(
        matches!(result, Err(IdentityError::SystemRealmProtected { .. })),
        "create_organization must reject the system realm, got {result:?}"
    );
}

#[tokio::test]
async fn yaml_rejects_reserved_realm_name() {
    let yaml = r"
realms:
  system:
    auth: {}
";
    let result = hearth::config::Config::from_yaml_str(yaml);
    assert!(
        result.is_err(),
        "Config::from_yaml_str must reject realms.system, got {result:?}"
    );
}

#[tokio::test]
async fn complete_setup_targets_system_realm() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = std::sync::Arc::new(
        hearth::storage::EmbeddedStorageEngine::open(hearth::storage::StorageConfig::dev(
            data_dir.clone(),
        ))
        .expect("storage"),
    );
    let clock =
        std::sync::Arc::new(hearth::core::SystemClock) as std::sync::Arc<dyn hearth::core::Clock>;
    let audit = std::sync::Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
        std::sync::Arc::clone(&clock),
    )) as std::sync::Arc<dyn hearth::audit::AuditEngine>;
    let identity = std::sync::Arc::new(
        hearth::identity::EmbeddedIdentityEngine::new(
            std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
            std::sync::Arc::clone(&clock),
            hearth::identity::IdentityConfig {
                credential: hearth::identity::CredentialConfig::fast_for_testing(),
                ..hearth::identity::IdentityConfig::default()
            },
            std::sync::Arc::clone(&audit),
        )
        .expect("identity"),
    ) as std::sync::Arc<dyn hearth::identity::IdentityEngine>;
    let authz = std::sync::Arc::new(hearth::rbac::EmbeddedRbacEngine::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
        std::sync::Arc::clone(&clock),
    )) as std::sync::Arc<dyn hearth::rbac::RbacEngine>;
    let email_service = std::sync::Arc::new(
        hearth::identity::email::EmailService::new(
            std::sync::Arc::new(hearth::identity::email::LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            hearth::identity::email::EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email service"),
    );
    let onboarding = hearth::identity::onboarding::OnboardingService::new(
        std::sync::Arc::clone(&identity),
        std::sync::Arc::clone(&authz),
        email_service,
        data_dir.clone(),
    );

    std::fs::write(
        data_dir.join(hearth::identity::onboarding::SETUP_TOKEN_FILENAME),
        "stub-token",
    )
    .expect("write setup token");

    let outcome = onboarding
        .complete_setup(
            "admin@example.com",
            "Admin",
            &CleartextPassword::from_string("correct-horse-battery-staple".to_string()),
            "https://hearth.example.com",
        )
        .expect("complete_setup");

    assert_eq!(
        outcome.realm_id,
        system_realm_id(),
        "admin user must live in the system realm, got {:?}",
        outcome.realm_id
    );

    assert!(
        outcome.verification_url.contains("/ui/admin/verify-email"),
        "verification URL must target admin route, got {}",
        outcome.verification_url
    );

    let resolved = authz
        .resolve_permissions(&outcome.admin_user_id, &system_realm_id(), None, None)
        .expect("resolve");
    assert!(
        resolved
            .permissions
            .iter()
            .any(|p| p.as_str() == "hearth.admin"),
        "admin user must carry hearth.admin permission in the system realm"
    );
}

#[tokio::test]
async fn admin_login_route_renders_form() {
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();
    let storage = std::sync::Arc::new(
        hearth::storage::EmbeddedStorageEngine::open(hearth::storage::StorageConfig::dev(
            data_dir.clone(),
        ))
        .expect("storage"),
    );
    let clock =
        std::sync::Arc::new(hearth::core::SystemClock) as std::sync::Arc<dyn hearth::core::Clock>;
    let audit = std::sync::Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
        std::sync::Arc::clone(&clock),
    )) as std::sync::Arc<dyn hearth::audit::AuditEngine>;
    let identity = std::sync::Arc::new(
        hearth::identity::EmbeddedIdentityEngine::new(
            std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
            std::sync::Arc::clone(&clock),
            hearth::identity::IdentityConfig {
                credential: hearth::identity::CredentialConfig::fast_for_testing(),
                ..hearth::identity::IdentityConfig::default()
            },
            std::sync::Arc::clone(&audit),
        )
        .expect("identity"),
    ) as std::sync::Arc<dyn hearth::identity::IdentityEngine>;
    let authz = std::sync::Arc::new(hearth::rbac::EmbeddedRbacEngine::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
        std::sync::Arc::clone(&clock),
    )) as std::sync::Arc<dyn hearth::rbac::RbacEngine>;
    let email = std::sync::Arc::new(
        hearth::identity::email::EmailService::new(
            std::sync::Arc::new(hearth::identity::email::LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            hearth::identity::email::EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email"),
    );
    let onboarding = std::sync::Arc::new(hearth::identity::onboarding::OnboardingService::new(
        std::sync::Arc::clone(&identity),
        std::sync::Arc::clone(&authz),
        email,
        data_dir,
    ));
    let state = hearth::protocol::web::WebState::new(
        identity,
        authz,
        audit,
        onboarding,
        hearth::protocol::web::CookieSecret::from_bytes([7u8; 32]),
        None,
        clock,
    )
    .with_dev_mode(true);
    let app = hearth::protocol::web::router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/admin/login")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("Sign in"),
        "admin login form should render: {}",
        &html[..html.len().min(400)]
    );
    assert!(
        html.contains("action=\"/ui/admin/login\""),
        "admin login form must target /ui/admin/login"
    );
    assert!(
        !html.contains("/ui/realms/system"),
        "admin login must not route through the tenant realm path space"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn admin_setup_verify_login_end_to_end() {
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();
    let storage = std::sync::Arc::new(
        hearth::storage::EmbeddedStorageEngine::open(hearth::storage::StorageConfig::dev(
            data_dir.clone(),
        ))
        .expect("storage"),
    );
    let clock =
        std::sync::Arc::new(hearth::core::SystemClock) as std::sync::Arc<dyn hearth::core::Clock>;
    let audit = std::sync::Arc::new(hearth::audit::EmbeddedAuditEngine::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
        std::sync::Arc::clone(&clock),
    )) as std::sync::Arc<dyn hearth::audit::AuditEngine>;
    let identity = std::sync::Arc::new(
        hearth::identity::EmbeddedIdentityEngine::new(
            std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
            std::sync::Arc::clone(&clock),
            hearth::identity::IdentityConfig {
                credential: hearth::identity::CredentialConfig::fast_for_testing(),
                ..hearth::identity::IdentityConfig::default()
            },
            std::sync::Arc::clone(&audit),
        )
        .expect("identity"),
    ) as std::sync::Arc<dyn hearth::identity::IdentityEngine>;
    let authz = std::sync::Arc::new(hearth::rbac::EmbeddedRbacEngine::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<dyn hearth::storage::StorageEngine>,
        std::sync::Arc::clone(&clock),
    )) as std::sync::Arc<dyn hearth::rbac::RbacEngine>;
    let email = std::sync::Arc::new(
        hearth::identity::email::EmailService::new(
            std::sync::Arc::new(hearth::identity::email::LoggingEmailSender::new()),
            "Hearth".to_string(),
            None,
            hearth::identity::email::EmailBranding::default(),
            String::new(),
            None,
        )
        .expect("email"),
    );
    identity
        .create_realm(&CreateRealmRequest {
            name: "customer-portal".to_string(),
            config: None,
        })
        .expect("create app realm");

    let onboarding = std::sync::Arc::new(hearth::identity::onboarding::OnboardingService::new(
        std::sync::Arc::clone(&identity),
        std::sync::Arc::clone(&authz),
        std::sync::Arc::clone(&email),
        data_dir.clone(),
    ));

    std::fs::write(
        data_dir.join(hearth::identity::onboarding::SETUP_TOKEN_FILENAME),
        "stub-token",
    )
    .expect("write setup token");

    let outcome = onboarding
        .complete_setup(
            "root@example.com",
            "Root",
            &CleartextPassword::from_string("correct-horse-battery-staple".to_string()),
            "http://localhost:8420",
        )
        .expect("complete_setup");
    assert_eq!(outcome.realm_id, system_realm_id());

    let token = outcome
        .verification_url
        .split_once("token=")
        .expect("token query param")
        .1
        .to_string();

    let state = hearth::protocol::web::WebState::new(
        std::sync::Arc::clone(&identity),
        authz,
        audit,
        onboarding,
        hearth::protocol::web::CookieSecret::from_bytes([9u8; 32]),
        Some(email),
        clock,
    )
    .with_dev_mode(true);
    let app = hearth::protocol::web::router(state);

    let hop = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ui/admin/verify-email?token={token}"))
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(hop.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        hop.headers()
            .get(axum::http::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/ui/admin/verify-email"),
        "the redirect must not carry the token"
    );
    let link_cookie = hop
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("hearth_link_token="))
        .and_then(|c| c.split(';').next())
        .expect("link-token cookie")
        .to_string();

    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/admin/verify-email")
                .header(axum::http::header::COOKIE, link_cookie.clone())
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(page.status(), StatusCode::OK);
    let csrf_cookie = page
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("hearth_ui_csrf="))
        .and_then(|c| c.split(';').next())
        .expect("csrf cookie")
        .to_string();
    let page_html = String::from_utf8_lossy(
        &to_bytes(page.into_body(), 1 << 20)
            .await
            .expect("page body"),
    )
    .into_owned();
    let field = |name: &str| {
        page_html
            .split(&format!("name=\"{name}\" value=\""))
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("confirmation form carries {name}"))
            .to_string()
    };
    let form_body = format!(
        "link_binding={}&_csrf={}",
        field("link_binding"),
        field("_csrf")
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/verify-email")
                .header(
                    axum::http::header::COOKIE,
                    format!("{link_cookie}; {csrf_cookie}"),
                )
                .header(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(Body::from(form_body))
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "admin verify-email must succeed, got {}",
        resp.status()
    );
    let body = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("/ui/admin/login"),
        "verify-email success page must link to admin login: {}",
        &html[..html.len().min(400)]
    );

    let user = identity
        .get_user(&system_realm_id(), &outcome.admin_user_id)
        .expect("get_user")
        .expect("admin exists");
    assert_eq!(user.status(), hearth::identity::UserStatus::Active);
    assert_eq!(user.email(), "root@example.com");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/admin/login")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(
                    "email=root%40example.com&password=correct-horse-battery-staple",
                ))
                .expect("build"),
        )
        .await
        .expect("oneshot");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "admin login must answer the continue page on success"
    );
    let refresh = resp
        .headers()
        .get(axum::http::header::REFRESH)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        refresh.starts_with("0;url=") && refresh.len() > "0;url=".len(),
        "admin login must navigate on through a Refresh header on success, got {refresh:?}"
    );
    assert!(
        resp.headers().get(axum::http::header::LOCATION).is_none(),
        "the continue page must not carry a Location header"
    );
    let cookies: Vec<_> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let session_cookie = cookies
        .iter()
        .find(|c| c.starts_with("hearth_ui_session="))
        .expect("session cookie");
    assert!(
        session_cookie.contains("00000000-0000-0000-0000-000000000000"),
        "session cookie must bind to the system realm UUID: {session_cookie}"
    );
}

#[tokio::test]
async fn list_realms_excludes_system_even_with_many_realms() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    for i in 0..5 {
        identity
            .create_realm(&CreateRealmRequest {
                name: format!("realm-{i}"),
                config: None,
            })
            .expect("create realm");
    }
    let page = identity
        .list_realms(&hearth::core::PageRequest::new(0, 100))
        .expect("list_realms");
    assert_eq!(page.items.len(), 5, "expected 5 user realms");
    assert!(
        !page.items.iter().any(|r| r.id() == &system_realm_id()),
        "list_realms leaked the system realm"
    );
}
