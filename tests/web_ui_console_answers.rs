use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use hearth::audit::{AuditAction, CreateAuditEvent};
use hearth::core::{OrganizationId, Timestamp, WebhookDeliveryId};
use hearth::identity::{
    CreateOrganizationRequest, OrganizationConfig, RegisterClientRequest, UpdateRealmRequest,
};
use hearth::rbac::{CreateRoleRequest, RoleScopeKind};
use hearth::webhook::{
    CreateWebhookRequest, DeliveryStatus, EmbeddedWebhookEngine, PendingDelivery, WebhookDelivery,
    WebhookEngine as _,
};
use hearth_test_support::browser::body_text;
use hearth_test_support::console::Console;
use tower::ServiceExt as _;

async fn get(console: &Console, path: &str) -> (StatusCode, String) {
    let request = Request::get(path)
        .header(header::COOKIE, &console.cookie)
        .body(Body::empty())
        .expect("request");
    let answer = console.app.clone().oneshot(request).await.expect("answer");
    let status = answer.status();
    (status, body_text(answer).await)
}

async fn post(console: &Console, path: &str, fields: &str) -> (StatusCode, String) {
    let answer = console
        .app
        .clone()
        .oneshot(console.form(path, fields))
        .await
        .expect("answer");
    let status = answer.status();
    let header = |name| {
        let value = answer.headers().get(name);
        value.and_then(|v| v.to_str().ok()).unwrap_or("").to_owned()
    };
    let cookie = header(header::SET_COOKIE);
    let flash = cookie.split(['=', '.']).nth(1).unwrap_or("");
    let flash = data_encoding::BASE64URL_NOPAD.decode(flash.as_bytes());
    let flash = String::from_utf8(flash.unwrap_or_default()).expect("text");
    (status, format!("{flash}{}", body_text(answer).await))
}

fn role(console: &Console, name: &str, scope_kind: RoleScopeKind) -> String {
    let request = CreateRoleRequest {
        name: name.to_owned(),
        scope_kind,
        ..CreateRoleRequest::default()
    };
    let role = console.harness.rbac().create_role(&console.realm, &request);
    role.expect("role").id.as_uuid().to_string()
}

#[tokio::test]
async fn an_application_for_machines_needs_no_redirect_address() {
    let console = Console::open().await;
    let (_, form) = console.page("applications/new").await;
    let field = form
        .split("<textarea")
        .chain(form.split("<input"))
        .find(|tag| tag.contains("name=\"redirect_uris\""))
        .expect("the field for redirect addresses");
    let tag = &field[..field.find('>').expect("end of the tag")];
    assert!(!tag.contains("required"), "{tag}");

    let fields = "client_name=Nightly&slug=nightly&client_type=confidential&redirect_uris=&grant_client_credentials=1";
    let (status, body) = post(&console, "applications/new", fields).await;
    assert!(status.is_success() || status.is_redirection(), "{status}");
    assert!(!body.contains("redirect"), "refused: {body}");
}

#[tokio::test]
async fn two_applications_never_share_a_slug() {
    let console = Console::open().await;
    let new = |name: &str, slug: &str| {
        format!("client_name={name}&slug={slug}&client_type=confidential&redirect_uris=https%3A%2F%2F{name}.test%2Fcb&grant_authorization_code=1")
    };
    post(&console, "applications/new", &new("first", "shop")).await;
    post(&console, "applications/new", &new("second", "store")).await;

    let (_, body) = post(&console, "applications/new", &new("third", "shop")).await;
    assert!(body.contains("has the slug"), "{body}");
    assert!(body.contains("https://third.test/cb"), "the form is kept");

    let clients = console
        .harness
        .identity()
        .list_clients(&console.realm, &hearth::core::PageRequest::new(0, 10))
        .expect("clients");
    assert_eq!(clients.items.len(), 2);
    let second = clients
        .items
        .iter()
        .find(|c| c.slug() == "store")
        .expect("second");
    let edit = format!("applications/{}/edit", second.client_id().as_uuid());
    let opened = console.opened(&edit).await;
    let fields = format!("{}{opened}", new("second", "shop"));
    let (_, body) = post(&console, &edit, &fields).await;
    assert!(body.contains("has the slug"), "{body}");
    let same = format!("{}{opened}", new("renamed", "store"));
    let (status, body) = post(&console, &edit, &same).await;
    assert!(status.is_redirection(), "its own slug is free: {body}");
}

#[tokio::test]
async fn an_application_page_shows_the_addresses_of_its_realm() {
    let console = Console::open().await;
    let app = console
        .harness
        .identity()
        .register_client(
            &console.realm,
            &RegisterClientRequest {
                client_name: "Shop".to_owned(),
                redirect_uris: vec!["https://shop.test/cb".to_owned()],
                grant_types: vec!["authorization_code".to_owned()],
                ..RegisterClientRequest::default()
            },
        )
        .expect("client");
    let (status, page) = console
        .page(&format!("applications/{}", app.client_id().as_uuid()))
        .await;
    assert_eq!(status, StatusCode::OK);
    let realm = format!("/realms/{}", console.realm_name);
    for address in [
        format!("{realm}/.well-known/openid-configuration"),
        format!("{realm}/authorize"),
        format!("{realm}/token"),
        format!("{realm}/userinfo"),
    ] {
        assert!(page.contains(&address), "{address} is missing");
    }
}

#[tokio::test]
async fn the_webhook_list_shows_the_last_delivery() {
    let console = Console::open().await;
    let engine =
        EmbeddedWebhookEngine::new(console.harness.storage_arc(), console.harness.clock_arc());
    let hook = |host: &str| {
        engine
            .create(&CreateWebhookRequest {
                realm_id: console.realm.clone(),
                url: format!("https://{host}.example.com/in"),
                secret: "a-secret-of-enough-length".to_owned(),
                enabled: true,
                event_filters: vec![],
            })
            .expect("webhook")
    };
    let (good, silent) = (hook("good"), hook("silent"));
    hook("unused");
    let event = console
        .harness
        .audit()
        .append(&CreateAuditEvent {
            realm_id: console.realm.clone(),
            actor: "system".to_owned(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_owned(),
            resource_id: "someone".to_owned(),
            metadata: None,
        })
        .expect("event");
    for (hook, status, response_status) in [
        (&good, DeliveryStatus::Success, Some(204)),
        (&silent, DeliveryStatus::Failed, None),
    ] {
        let delivery = WebhookDelivery {
            id: WebhookDeliveryId::generate(),
            webhook_id: hook.id.clone(),
            realm_id: console.realm.clone(),
            event_id: event.id.clone(),
            attempt: 0,
            status,
            response_status,
            error_message: None,
            attempted_at: Timestamp::from_micros(1_700_000_000_000_000),
        };
        let pending = PendingDelivery {
            webhook_id: hook.id.clone(),
            event: event.clone(),
            next_attempt: 1,
            due_at: Timestamp::from_micros(1_700_000_000_000_000),
            owner: None,
        };
        engine
            .record_attempt(&delivery, None, &pending)
            .expect("attempt");
    }

    let (_, page) = console.page("webhooks").await;
    assert!(page.contains("HTTP 204"));
    assert!(page.contains("No answer"));
    assert_eq!(page.matches("2023-11-14").count(), 2);
}

#[tokio::test]
async fn selected_users_get_a_role_and_are_exported() {
    let console = Console::open().await;
    let auditor = role(&console, "auditor", RoleScopeKind::Realm);
    role(&console, "org-only", RoleScopeKind::Organization);
    let first = console.user("first@acme.test");
    let second = console.user("second@acme.test");
    console.user("third@acme.test");

    let (_, page) = console.page("users").await;
    assert!(page.contains(&format!("value=\"{auditor}\"")));
    assert!(!page.contains("org-only"), "it cannot be given realm-wide");
    assert!(page.contains("value=\"export\""));

    let ids = format!("ids={},{}", first.as_uuid(), second.as_uuid());
    let assign = format!("{ids}&bulk_action=assign_role&role_id={auditor}");
    let (status, flash) = post(&console, "users/bulk-action", &assign).await;
    assert!(status.is_redirection(), "{flash}");
    for user in [&first, &second] {
        let held = console
            .harness
            .rbac()
            .list_user_assignments(&console.realm, user)
            .expect("assignments");
        assert_eq!(held.len(), 1, "{flash}");
    }

    let before = console.events_of(&console.realm).len();
    let export = format!("{ids}&bulk_action=export");
    let request = console.form("users/bulk-action", &export);
    let answer = console.app.clone().oneshot(request).await.expect("answer");
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(
        answer.headers()[header::CONTENT_TYPE],
        "text/csv; charset=utf-8"
    );
    let csv = body_text(answer).await;
    assert_eq!(
        csv,
        "email,name,status\nfirst@acme.test,Someone,active\nsecond@acme.test,Someone,active\n"
    );
    let events = console.events_of(&console.realm);
    assert_eq!(events.len(), before + 1);
    assert!(events
        .iter()
        .any(|e| e.action == AuditAction::RealmExportWatermarked));
}

fn organization(console: &Console, max_members: Option<u32>) -> OrganizationId {
    let request = CreateOrganizationRequest {
        name: "Acme".to_owned(),
        slug: "acme".to_owned(),
        config: Some(OrganizationConfig {
            max_members,
            ..OrganizationConfig::default()
        }),
        ..CreateOrganizationRequest::default()
    };
    let org = console
        .harness
        .identity()
        .create_organization(&console.realm, &request);
    org.expect("organization").id().clone()
}

#[tokio::test]
async fn the_console_says_why_nobody_was_added_or_invited() {
    let console = Console::open().await;
    let org = organization(&console, Some(1));
    let base = format!("organizations/{}", org.as_uuid());
    let (first, second) = (console.user("a@acme.test"), console.user("b@acme.test"));

    let add = |user: &hearth::core::UserId| format!("user_id={}&role=owner", user.as_uuid());
    post(&console, &format!("{base}/members"), &add(&first)).await;
    let (_, flash) = post(&console, &format!("{base}/members"), &add(&second)).await;
    assert!(flash.contains("limit"), "{flash}");

    let invite = "email=c%40acme.test&role=member";
    post(&console, &format!("{base}/invite"), invite).await;
    let (_, flash) = post(&console, &format!("{base}/invite"), invite).await;
    assert!(
        flash.contains("an invitation for this email already exists"),
        "{flash}"
    );
}

#[tokio::test]
async fn an_administrator_and_a_lost_comment_are_announced() {
    let console = Console::open().await;
    let (_, page) = get(&console, "/ui/admin/realms/system/users/new").await;
    assert!(page.contains("administrator of the whole server"));
    let (_, page) = console.page("users/new").await;
    assert!(!page.contains("administrator of the whole server"));
}

#[tokio::test]
async fn permission_check_has_buttons_that_can_be_seen() {
    let console = Console::open().await;
    let (_, page) = console.page("rbac/debug").await;
    assert!(page.contains("Resolve permissions"));
    assert!(!page.contains("bg-ht-accent"));
}

#[tokio::test]
async fn the_dashboard_offers_the_setup_until_a_realm_exists() {
    let console = Console::open().await;
    let (_, page) = get(&console, "/ui").await;
    assert!(!page.contains("/ui/admin/onboarding"));

    let archived = UpdateRealmRequest {
        status: Some(hearth::identity::RealmStatus::Archived),
        ..UpdateRealmRequest::default()
    };
    let identity = console.harness.identity();
    identity
        .update_realm(&console.realm, &archived)
        .expect("archive");
    identity
        .delete_realm(&console.realm)
        .expect("delete the realm");
    let (_, page) = get(&console, "/ui").await;
    assert!(page.contains("/ui/admin/onboarding"));
}

#[tokio::test]
async fn a_role_that_left_the_file_is_marked_and_not_offered() {
    let console = Console::open().await;
    let role_id = role(&console, "old-role", RoleScopeKind::Realm);
    let archive = hearth::rbac::UpdateRoleRequest {
        status: Some(hearth::rbac::RoleStatus::Archived),
        ..hearth::rbac::UpdateRoleRequest::default()
    };
    let id = hearth::rbac::RoleId::new(role_id.parse().expect("uuid"));
    console
        .harness
        .rbac()
        .update_role(&console.realm, &id, &archive)
        .expect("archive");
    let (_, list) = console.page("rbac/roles").await;
    assert!(list.contains("old-role") && list.contains("Archived"));
    let user = console.user("someone@acme.test");
    let (_, page) = console.page(&format!("users/{}", user.as_uuid())).await;
    assert!(!page.contains("old-role"), "it is not offered");
}
