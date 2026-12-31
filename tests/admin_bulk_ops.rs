use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::core::{RealmId, SessionId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityEngine, UpdateUserRequest, UserStatus,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [7u8; 32];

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
    tenant: RealmId,
    identity: Arc<dyn IdentityEngine>,
    rbac: Arc<dyn RbacEngine>,
    user_id: hearth::core::UserId,
}

fn build_rig() -> Rig {
    build_rig_with(None)
}

#[allow(clippy::too_many_lines)]
fn build_rig_with(config: Option<hearth::config::Config>) -> Rig {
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
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;

    let system_realm_id = RealmId::new(uuid::Uuid::nil());
    rbac.seed_realm(&system_realm_id)
        .expect("seed system realm");

    let admin_user = identity
        .create_admin_user(&CreateUserRequest {
            email: "admin@test.example".to_string(),
            display_name: "Admin".to_string(),
            first_name: String::new(),
            last_name: String::new(),
            attributes: BTreeMap::new(),
        })
        .expect("create admin");
    identity
        .set_password(
            &system_realm_id,
            admin_user.id(),
            &CleartextPassword::from_string("hunter2!-pass".to_string()),
        )
        .expect("set password");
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
    .expect("assign admin");
    let admin_session = identity
        .create_session(
            &system_realm_id,
            admin_user.id(),
            &hearth::identity::SessionContext::default(),
        )
        .expect("session");

    let tenant_realm = identity
        .create_realm(&CreateRealmRequest {
            name: "testco".to_string(),
            config: None,
        })
        .expect("create realm");
    rbac.seed_realm(tenant_realm.id())
        .expect("seed tenant realm");

    let test_user = identity
        .create_user(
            tenant_realm.id(),
            &CreateUserRequest {
                email: "alice@testco.example".to_string(),
                display_name: "Alice".to_string(),
                first_name: "Alice".to_string(),
                last_name: "Test".to_string(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        null_email_service(),
        data_dir,
    ));
    let mut state = WebState::new(
        Arc::clone(&identity),
        Arc::clone(&rbac),
        audit,
        onboarding,
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
    .with_agent_identity(true)
    .with_agent_approval(true);
    if let Some(config) = config {
        state = state.with_config(Arc::new(config));
    }
    let app = web::router(state);

    Rig {
        app,
        admin_session_id: admin_session.id().clone(),
        system_realm_id,
        tenant_realm_name: "testco".to_string(),
        tenant: tenant_realm.id().clone(),
        identity,
        rbac,
        user_id: test_user.id().clone(),
    }
}

fn admin_cookie(rig: &Rig, csrf: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(&COOKIE_SECRET).expect("hmac key");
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
async fn import_form_returns_200() {
    let rig = build_rig();
    let csrf = "csrf-import";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/ui/admin/realms/{realm}/users/import"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let html = String::from_utf8_lossy(&body);
    assert!(
        html.contains("Import users from CSV"),
        "page heading missing"
    );
}

#[tokio::test]
async fn import_template_csv_download() {
    let rig = build_rig();
    let csrf = "csrf-tpl";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let resp = rig
        .app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/ui/admin/realms/{realm}/users/import/template.csv"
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
    assert!(ct.contains("text/csv"), "content-type should be text/csv");
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("test invariant");
    let csv = String::from_utf8_lossy(&body);
    assert!(csv.starts_with("email,"), "first column should be email");
}

#[tokio::test]
async fn bulk_deactivate_redirects() {
    let rig = build_rig();
    let csrf = "csrf-bulk";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;
    let uid = rig.user_id.as_uuid().to_string();

    let body = format!("ids={uid}&bulk_action=deactivate&_csrf={csrf}");
    let app = rig.app;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/{realm}/users/bulk-action"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let page = page_after(app, &cookie, resp).await;
    assert!(page.contains("Deactivated 1 of 1 users."), "{page}");
}

#[tokio::test]
async fn bulk_action_empty_ids_redirects_with_no_users_selected() {
    let rig = build_rig();
    let csrf = "csrf-empty";
    let cookie = admin_cookie(&rig, csrf);
    let realm = &rig.tenant_realm_name;

    let body = format!("ids=&bulk_action=deactivate&_csrf={csrf}");
    let app = rig.app;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/ui/admin/realms/{realm}/users/bulk-action"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("test invariant"),
        )
        .await
        .expect("test invariant");

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let page = page_after(app, &cookie, resp).await;
    assert!(page.contains("No users were selected."), "{page}");
}

async fn page_after(app: axum::Router, cookie: &str, answer: axum::response::Response) -> String {
    let header_text = |name| {
        let value = answer.headers().get(name).and_then(|v| v.to_str().ok());
        value.unwrap_or_default().to_owned()
    };
    let flash = header_text(header::SET_COOKIE);
    let flash = flash.split(';').next().unwrap_or_default();
    let request = Request::builder()
        .uri(header_text(header::LOCATION))
        .header(header::COOKIE, format!("{cookie}; {flash}"))
        .body(Body::empty())
        .expect("request");
    text_of(app.oneshot(request).await.expect("page")).await
}

async fn text_of(answer: axum::response::Response) -> String {
    assert_eq!(answer.status(), StatusCode::OK);
    let body = to_bytes(answer.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8(body.to_vec()).expect("text")
}

async fn upload(rig: &Rig, list: &str, csv: &str) -> axum::response::Response {
    let mut body = String::new();
    for (name, value) in [
        ("_csrf", "csrf"),
        ("col_email", "email"),
        ("col_name", "name"),
        ("col_role", "role"),
        ("csv_file\"; filename=\"users.csv", csv),
    ] {
        body.push_str("--part\r\nContent-Disposition: form-data; name=\"");
        body.push_str(name);
        body.push_str("\"\r\n\r\n");
        body.push_str(value);
        body.push_str("\r\n");
    }
    body.push_str("--part--\r\n");
    let request = Request::builder()
        .method("POST")
        .uri(format!("{list}/import"))
        .header(header::COOKIE, admin_cookie(rig, "csrf"))
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=part")
        .body(Body::from(body))
        .expect("request");
    rig.app.clone().oneshot(request).await.expect("answer")
}

fn name_and_roles(rig: &Rig, realm: &RealmId, email: &str) -> Option<(String, Vec<String>)> {
    let user = rig
        .identity
        .get_user_by_email(realm, email)
        .expect("read")?;
    let held = rig.rbac.resolve_uncapped(user.id(), realm, None);
    let roles = held.expect("roles").roles;
    let roles = roles.iter().map(ToString::to_string).collect();
    Some((user.display_name().to_owned(), roles))
}

#[tokio::test]
async fn csv_import_reads_quoted_fields_and_names_every_row_it_could_not_import() {
    let rig = build_rig();
    for email in ["aanna@testco.example", "anna@testco.example"] {
        let request = CreateUserRequest {
            email: email.to_owned(),
            display_name: "Old".to_owned(),
            ..CreateUserRequest::default()
        };
        rig.identity
            .create_user(&rig.tenant, &request)
            .expect("user");
    }
    let csv = "\u{feff}\"email\",name,role\r\n\
               doe@testco.example,\"Doe, Jane\",realm.member\r\n\
               rob@testco.example,Rob,no-such-role\r\n\
               \r\n\
               ,Nobody,\r\n\
               anna@testco.example,\"Anna \"\"A\"\"\",realm.member\r\n\
               eve@testco.example,Eve,realm.member,more\r\n";
    let list = "/ui/admin/realms/testco/users";
    let page = text_of(upload(&rig, list, csv).await).await;
    assert!(
        page.contains("1 created, 1 updated, 3 not imported"),
        "{page}"
    );
    for problem in ["Row 3: ", "no-such-role", "Row 5: ", "Row 7: "] {
        assert!(page.contains(problem), "{problem} is missing: {page}");
    }
    let of = |name: &str| name_and_roles(&rig, &rig.tenant, &format!("{name}@testco.example"));
    let member = vec!["realm.member".to_owned()];
    assert_eq!(of("doe"), Some(("Doe, Jane".to_owned(), member.clone())));
    assert_eq!(of("anna"), Some(("Anna \"A\"".to_owned(), member)));
    assert_eq!(of("aanna"), Some(("Old".to_owned(), Vec::new())));
    assert_eq!((of("rob"), of("eve")), (None, None));

    let open_quote = "email,name\nzoe@testco.example,\"Zoe\nmax@testco.example,Max\n";
    let page = text_of(upload(&rig, list, open_quote).await).await;
    assert!(
        page.contains("Row 2: a quotation mark is not closed"),
        "{page}"
    );
    assert_eq!((of("zoe"), of("max")), (None, None));
}

#[tokio::test]
async fn csv_import_gives_the_role_that_the_row_names() {
    let rig = build_rig();
    let tenant = rig.tenant.clone();
    for name in ["Support", "support", "Editor"] {
        let request = hearth::rbac::CreateRoleRequest {
            name: name.to_string(),
            description: None,
            permissions: Vec::new(),
            parent_roles: Vec::new(),
            scope_kind: hearth::rbac::RoleScopeKind::Realm,
        };
        rig.rbac.create_role(&tenant, &request).expect("role");
    }
    let csv = "email,name,role\n\
        exact@testco.example,P,support\n\
        one@testco.example,P,editor\n\
        two@testco.example,P,SUPPORT\n\
        short@testco.example,P\n";
    let answer = upload(&rig, "/ui/admin/realms/testco/users", csv).await;
    let page = text_of(answer).await;
    let roles = |email: &str| name_and_roles(&rig, &tenant, email).map(|(_, roles)| roles);
    assert_eq!(
        roles("exact@testco.example"),
        Some(vec!["support".to_string()])
    );
    assert_eq!(
        roles("one@testco.example"),
        Some(vec!["Editor".to_string()])
    );
    assert_eq!(roles("two@testco.example"), None);
    assert_eq!(roles("short@testco.example"), None);
    assert!(
        page.contains("Row 4: more than one role is named"),
        "{page}"
    );
    assert!(
        page.contains("Row 5: fewer fields than the header"),
        "{page}"
    );
}

#[tokio::test]
async fn csv_import_without_a_name_uses_the_address() {
    let rig = build_rig();
    let list = "/ui/admin/realms/testco/users";
    let csv = "email,name,role\nnoname@testco.example,,\nalice@testco.example,,\n";
    let answer = upload(&rig, list, csv).await;
    let page = page_after(rig.app.clone(), &admin_cookie(&rig, "csrf"), answer).await;
    assert!(page.contains("1 created, 0 updated, 1 unchanged"), "{page}");
    let of = |email: &str| name_and_roles(&rig, &rig.tenant, email);
    let expected = |name: &str| Some((name.to_owned(), Vec::new()));
    assert_eq!(
        of("noname@testco.example"),
        expected("noname@testco.example")
    );
    assert_eq!(of("alice@testco.example"), expected("Alice"));
}

#[tokio::test]
async fn a_csv_file_can_be_imported_again_and_only_the_changes_are_written() {
    let rig = build_rig();
    let list = "/ui/admin/realms/testco/users";
    let rows = "email,name,role\none@testco.example,One,realm.member\n\
                two@testco.example,Two,realm.member\n";
    upload(&rig, list, &format!("{rows}three@testco.example,Three,\n")).await;
    let written = |email: &str| {
        let user = rig.identity.get_user_by_email(&rig.tenant, email);
        user.expect("read").expect("user").updated_at()
    };
    let before = written("one@testco.example");

    let again = format!("{rows}three@testco.example,Three,realm.member\n");
    let answer = upload(&rig, list, &again).await;

    let page = page_after(rig.app.clone(), &admin_cookie(&rig, "csrf"), answer).await;
    assert!(page.contains("0 created, 1 updated, 2 unchanged"), "{page}");
    assert_eq!(written("one@testco.example"), before);
    let (_, roles) = name_and_roles(&rig, &rig.tenant, "three@testco.example").expect("three");
    assert_eq!(roles, ["realm.member"]);
}

#[tokio::test]
async fn a_csv_import_that_runs_out_of_time_says_how_to_go_on() {
    const ROWS: usize = 60_000;
    let config = hearth::config::Config::from_yaml_str_unchecked(
        "operational:\n  request_timeout_secs: 1\n",
    )
    .expect("config");
    let rig = build_rig_with(Some(config));
    let mut csv = "email,name,role\n".to_owned();
    for row in 0..ROWS {
        writeln!(csv, "u{row}@testco.example,U,").expect("write");
    }

    let page = text_of(upload(&rig, "/ui/admin/realms/testco/users", &csv).await).await;

    let users = rig
        .identity
        .list_users(&rig.tenant, &hearth::core::PageRequest::new(0, 1))
        .expect("count")
        .total;
    let created = usize::try_from(users).expect("count") - 1;
    assert!(created > 0 && created < ROWS, "{created}");
    assert!(page.contains(&format!("{created} created")), "{page}");
    let rest = format!("{} more rows were not read", ROWS - created);
    assert!(page.contains(&rest), "{rest}: {page}");
    assert!(page.contains("Import the same file again"), "{page}");
    let next = format!("stopped before row {}", created + 2);
    assert!(page.contains(&next), "{next}: {page}");
}

#[tokio::test]
async fn csv_import_creates_administrators_and_shows_the_result() {
    let rig = build_rig();
    let csv = "email,name,role\nsecond@testco.example,Second,realm.admin\n";
    let answer = upload(&rig, "/ui/admin/admin-users", csv).await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    let page = page_after(rig.app.clone(), &admin_cookie(&rig, "csrf"), answer).await;
    assert!(page.contains("1 created, 0 updated"), "{page}");
    let made = name_and_roles(&rig, &rig.system_realm_id, "second@testco.example");
    assert_eq!(
        made,
        Some(("Second".to_owned(), vec!["realm.admin".to_owned()]))
    );
}

#[tokio::test]
async fn a_bulk_action_says_which_users_failed() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf");
    let ids = format!("{},{}", rig.user_id.as_uuid(), uuid::Uuid::from_u128(7));
    let member = rig.rbac.get_role_by_name(&rig.tenant, "realm.member");
    let member = member.expect("read").expect("role").id;
    for (action, role, shown) in [
        ("deactivate", String::new(), "Deactivated 1 of 2 users."),
        (
            "send_invite",
            String::new(),
            "Sent an email to 0 of 2 users.",
        ),
        ("assign_role", "nonsense".to_owned(), "Choose a role."),
        (
            "assign_role",
            uuid::Uuid::from_u128(8).to_string(),
            "Gave the role to 0 of 2 users.",
        ),
        (
            "assign_role",
            member.as_uuid().to_string(),
            "Gave the role to 1 of 2 users.",
        ),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/ui/admin/realms/testco/users/bulk-action")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "ids={ids}&bulk_action={action}&role_id={role}&_csrf=csrf"
            )))
            .expect("request");
        let answer = rig.app.clone().oneshot(request).await.expect("answer");
        let page = page_after(rig.app.clone(), &cookie, answer).await;
        assert!(page.contains(shown), "{action} {role}: {page}");
        if shown.contains(" 1 of 2") {
            let missing = uuid::Uuid::from_u128(7).to_string();
            assert!(page.contains(&format!("{missing}: ")), "{action}: {page}");
        }
    }
}

#[tokio::test]
async fn each_page_shows_its_message_once() {
    let rig = build_rig();
    let cookie = admin_cookie(&rig, "csrf");
    let message = data_encoding::BASE64URL_NOPAD.encode(b"Deactivated 1 of 2 users.");
    let message = format!("hearth_ui_flash={message}.success");
    let group = hearth::rbac::CreateGroupRequest {
        name: "Night shift".to_owned(),
        slug: "night-shift".to_owned(),
        description: None,
    };
    let group = rig
        .rbac
        .create_group(&rig.tenant, &group)
        .expect("group")
        .id;
    let app = hearth::identity::RegisterClientRequest {
        client_name: "Shop".to_owned(),
        redirect_uris: vec!["https://shop.example/cb".to_owned()],
        ..Default::default()
    };
    let app = rig
        .identity
        .register_client(&rig.tenant, &app)
        .expect("app");
    let role = rig.rbac.get_role_by_name(&rig.tenant, "realm.member");
    let role = role.expect("read").expect("role").id;
    let realm = "/ui/admin/realms/testco";
    for page in [
        format!("{realm}/users"),
        format!("{realm}/users/{}", rig.user_id.as_uuid()),
        format!("{realm}/approvals"),
        "/ui/admin/settings".to_owned(),
        "/ui/admin/admin-users".to_owned(),
        realm.to_owned(),
        format!("{realm}/groups/{}?tab=members", group.as_uuid()),
        format!("{realm}/applications/{}", app.client_id().as_uuid()),
        format!("{realm}/rbac/roles/{}", role.as_uuid()),
    ] {
        for (cookies, clears) in [(format!("{cookie}; {message}"), 1), (cookie.clone(), 0)] {
            let request = Request::builder()
                .uri(&page)
                .header(header::COOKIE, cookies)
                .body(Body::empty())
                .expect("request");
            let answer = rig.app.clone().oneshot(request).await.expect("answer");
            let cleared = answer.headers().get_all(header::SET_COOKIE).iter();
            let cleared = cleared.filter(|line| {
                let line = line.to_str().expect("text");
                line.starts_with("hearth_ui_flash=;") && line.contains("Max-Age=0")
            });
            assert_eq!(cleared.count(), clears, "{page}");
            let html = text_of(answer).await;
            assert_eq!(html.matches("Deactivated 1 of 2 users.").count(), clears);
        }
    }
}
