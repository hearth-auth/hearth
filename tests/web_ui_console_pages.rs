use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use hearth::audit::{AuditAction, AuditEvent, AuditMetadata, CreateAuditEvent};
use hearth::config::Config;
use hearth::core::{ClaimValue, RealmId, UserId};
use hearth::identity::claims_config::{ClaimMapping, ClaimProfile, ClaimSource};
use hearth::identity::email::{
    EmailBranding, EmailError, EmailMessage, EmailSender, EmailService, LoggingEmailSender,
};
use hearth::identity::{CreateRealmRequest, UpdateRealmRequest, UpdateUserRequest};
use hearth::protocol::admin_auth::{ExportRateLimitOutcome, ExportRateLimiter};
use hearth::protocol::web::WebState;
use hearth::rbac::{Permission, Scope, UserPermissionGrant};
use hearth_test_support::browser::body_text;
use hearth_test_support::console::{Console, CSRF};
use hearth_test_support::ports::free_port;
use tower::ServiceExt as _;

#[derive(Default)]
struct Outbox {
    sent: Mutex<Vec<EmailMessage>>,
    refuses: bool,
}

impl EmailSender for Outbox {
    fn send(&self, message: &EmailMessage) -> Result<(), EmailError> {
        if self.refuses {
            return Err(EmailError::Transport {
                reason: "550 no such mailbox".to_owned(),
            });
        }
        self.sent.lock().expect("outbox").push(message.clone());
        Ok(())
    }
}

fn mail_through(mut state: WebState, sender: Arc<dyn EmailSender>) -> WebState {
    let service = EmailService::new(
        sender,
        "Hearth".to_owned(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    );
    state.email = Some(Arc::new(service.expect("email service")));
    state.with_config(Arc::new(Config::dev()))
}

async fn send(console: &Console, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let answer = console.app.clone().oneshot(request).await.expect("answer");
    let (status, headers) = (answer.status(), answer.headers().clone());
    (status, headers, body_text(answer).await)
}

async fn get(console: &Console, path: &str) -> String {
    let request = Request::get(path)
        .header(header::COOKIE, &console.cookie)
        .body(Body::empty())
        .expect("request");
    let (status, _, text) = send(console, request).await;
    assert_eq!(status, StatusCode::OK, "{path}: {text}");
    text
}

async fn post(console: &Console, path: &str, fields: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, &console.cookie)
        .body(Body::from(format!("{fields}&_csrf={CSRF}&csrf={CSRF}")))
        .expect("request");
    send(console, request).await
}

fn flash(headers: &HeaderMap) -> String {
    let cookie = headers.get(header::SET_COOKIE);
    let cookie = cookie.and_then(|v| v.to_str().ok()).unwrap_or("");
    let text = cookie.split(['=', '.']).nth(1).unwrap_or("");
    let text = data_encoding::BASE64URL_NOPAD.decode(text.as_bytes());
    String::from_utf8(text.unwrap_or_default()).expect("text")
}

fn failed_sign_ins(console: &Console, count: usize, ip: &str) {
    for n in 0..count {
        let event = CreateAuditEvent {
            realm_id: console.realm.clone(),
            actor: format!("{ip}-{n}"),
            action: AuditAction::LoginFailed,
            resource_type: "user".to_owned(),
            resource_id: n.to_string(),
            metadata: Some(AuditMetadata::of(&serde_json::json!({ "ip": ip }))),
        };
        console.harness.audit().append(&event).expect("event");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_abuse_page_counts_the_whole_window_and_shows_the_newest_events() {
    let console = Console::open().await;
    failed_sign_ins(&console, 220, "192.0.2.1");
    failed_sign_ins(&console, 230, "198.51.100.9");

    let (status, page) = console.page("abuse").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let words: Vec<&str> = page
        .split(['<', '>'])
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .collect();
    for number in ["450", "230", "220"] {
        assert!(words.contains(&number), "{number}: {page}");
    }
    assert!(!page.contains("more than"), "{page}");
    let (addresses, recent) = page.split_once("Recent security events").expect("table");
    let newer = addresses.find("198.51.100.9").expect("newer address");
    assert!(newer < addresses.find("192.0.2.1").expect("older address"));
    assert!(recent.contains("198.51.100.9-229"), "{recent}");
    assert!(recent.contains("198.51.100.9-180"), "{recent}");
    assert!(!recent.contains("192.0.2.1"), "{recent}");
}

#[tokio::test]
async fn the_claims_page_shows_the_mappings_in_use() {
    let console = Console::open().await;
    let (_, page) = console.page("claims").await;
    for part in ["Built-in", "given_name", "permissions"] {
        assert!(page.contains(part), "{part}: {page}");
    }
    assert!(!page.contains("No claim mappings"), "{page}");

    let realm = console.harness.identity().get_realm(&console.realm);
    let mut config = realm.expect("read").expect("realm").config().clone();
    config.claim_profile = Some(ClaimProfile {
        mappings: vec![ClaimMapping {
            claim: "tier".to_owned(),
            source: ClaimSource::Constant {
                value: ClaimValue::text("gold"),
            },
            include_in_access_token: true,
            include_in_id_token: false,
            include_in_userinfo: false,
            first_party_only: false,
            required_scopes: None,
            allowed_clients: None,
        }],
        updated_at: None,
    });
    let change = UpdateRealmRequest {
        config: Some(config),
        ..UpdateRealmRequest::default()
    };
    let changed = console
        .harness
        .identity()
        .update_realm(&console.realm, &change);
    changed.expect("new settings");
    let (_, page) = console.page("claims").await;
    assert!(page.contains(">tier<"), "{page}");
    assert!(page.contains("given_name"), "{page}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_migrations_page_gives_commands_that_run_and_refuses_an_unknown_realm() {
    let address = format!("http://127.0.0.1:{}", free_port());
    let mut config = Config::dev();
    config.oidc.issuer = Some(address.clone());
    let console = Console::open_with(|state| state.with_config(Arc::new(config))).await;
    let source = &console.realm_name;
    let request = CreateRealmRequest {
        name: "acme".to_owned(),
        config: None,
    };
    let acme = console.harness.identity().create_realm(&request);
    let acme = acme.expect("realm");
    let ask = |slug: &str, to: &str| format!("slug={slug}&destination={to}");
    let path = "/ui/admin/migrations/orphans/resolve";

    for (to, start) in [
        (
            "acme",
            format!("hearth realm move-users {source} --to acme"),
        ),
        ("", format!("hearth realm delete {source}")),
    ] {
        let (_, _, page) = post(&console, path, &ask(source, to)).await;
        let shown = page.split_once("<pre").expect("a command").1;
        let shown = shown.split_once('>').expect("text").1;
        let command = shown.split_once("</pre>").expect("end").0;
        assert!(command.starts_with(&start), "{command}");
        assert!(command.contains(&address), "{command}");
        let ran = Command::new(env!("CARGO_BIN_EXE_hearth"))
            .args(command.split_whitespace().skip(1))
            .env("HEARTH_ADMIN_TOKEN", "a-token")
            .output()
            .expect("run");
        let said = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.status.code(), Some(1), "{command}: {said}");
        assert!(!said.contains("Usage"), "{command}: {said}");
    }

    console.harness.archive_realm(acme.id());
    for (slug, to, reason) in [
        (source.as_str(), "nobody", "There is no realm"),
        (source.as_str(), source.as_str(), "another realm"),
        (source.as_str(), "acme", "is not active"),
        ("gone", "", "There is no realm"),
    ] {
        let (_, _, page) = post(&console, path, &ask(slug, to)).await;
        assert!(page.contains(reason), "{slug} to {to}: {page}");
        assert!(!page.contains("<pre"), "{slug} to {to}: {page}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_mail_says_that_it_is_a_test() {
    let outbox = Arc::new(Outbox::default());
    let sender = Arc::clone(&outbox) as Arc<dyn EmailSender>;
    let console = Console::open_with(|state| mail_through(state, sender)).await;

    let wizard = "/ui/admin/onboarding/email/test";
    let (_, _, page) = post(&console, wizard, "recipient=ops%40test.example").await;
    assert!(page.contains("Test email sent to ops@test.example"));
    let settings = get(&console, "/ui/admin/settings").await;
    assert!(settings.contains(r#"action="/ui/admin/test-email""#));
    let (status, headers, _) =
        post(&console, "/ui/admin/test-email", "email=ops%40test.example").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(flash(&headers).contains("Test email sent"));

    let sent = outbox.sent.lock().expect("outbox");
    assert_eq!(sent.len(), 2);
    for mail in sent.iter() {
        let text = format!("{} {}", mail.subject, mail.text_body);
        assert!(text.contains("test email"), "{text}");
        assert!(!text.contains("setup"), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_test_mail_to_the_log_is_not_called_delivered() {
    let console = Console::open_with(|state| {
        mail_through(state, Arc::new(LoggingEmailSender::new())).with_email_log_transport(true)
    })
    .await;
    let wizard = "/ui/admin/onboarding/email/test";
    let (_, _, page) = post(&console, wizard, "recipient=ops%40test.example").await;
    let (_, headers, _) = post(&console, "/ui/admin/test-email", "email=ops%40test.example").await;
    for said in [page, flash(&headers)] {
        assert!(said.contains("Nothing was delivered"), "{said}");
        assert!(said.contains("server log"), "{said}");
        assert!(!said.contains("Test email sent"), "{said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wizard_does_not_call_somebody_invited_whose_mail_was_refused() {
    let refuses = Arc::new(Outbox {
        refuses: true,
        ..Outbox::default()
    });
    let console = Console::open_with(|state| mail_through(state, refuses)).await;
    let fields = format!(
        "realm={}&email=kim%40test.example&role=member",
        console.realm_name
    );
    let (status, headers, page) = post(&console, "/ui/admin/onboarding/invite", &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{page}");
    assert!(flash(&headers).contains("no invitation"));
    let next = headers[header::LOCATION].to_str().expect("location");
    let step = get(&console, next).await;
    let finish = step
        .split("href=\"")
        .find(|part| part.starts_with("/ui/admin/onboarding/complete"))
        .expect("a link to the last page");
    let finish = finish[..finish.find('"').expect("end")].replace("&amp;", "&");
    let last = get(&console, &finish.replace("&#38;", "&")).await;
    assert!(!last.contains("invitation was sent"), "{last}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_cell_of_a_csv_export_is_a_formula() {
    let console = Console::open().await;
    for resource in ["=1+1", "+1", "-1", "@SUM(A1)", "\t=1+1", "\r=1+1", "plain"] {
        let event = CreateAuditEvent {
            realm_id: console.realm.clone(),
            actor: "somebody".to_owned(),
            action: AuditAction::UserUpdated,
            resource_type: "user".to_owned(),
            resource_id: resource.to_owned(),
            metadata: None,
        };
        console.harness.audit().append(&event).expect("event");
    }
    let path = format!("/ui/admin/realms/{}/audit/export", console.realm_name);
    let csv = get(&console, &format!("{path}?format=csv&action=user_updated")).await;
    for cell in [
        ",'=1+1,",
        ",'+1,",
        ",'-1,",
        ",'@SUM(A1),",
        ",'\t=1+1,",
        ",\"'\r=1+1\",",
        ",plain,",
    ] {
        assert!(csv.contains(cell), "{cell:?}: {csv}");
    }

    let user = console.user("kim@test.example");
    let change = UpdateUserRequest {
        display_name: Some("=HYPERLINK(\"http://x\",\"y\")".to_owned()),
        ..UpdateUserRequest::default()
    };
    let changed = console
        .harness
        .identity()
        .update_user(&console.realm, &user, &change);
    changed.expect("name");
    let fields = format!("ids={}&bulk_action=export", user.as_uuid());
    let request = console.form("users/bulk-action", &fields);
    let (_, _, csv) = send(&console, request).await;
    assert!(
        csv.contains(r#""'=HYPERLINK(""http://x"",""y"")""#),
        "{csv}"
    );
}

#[tokio::test]
async fn a_chain_of_proxies_that_starts_with_https_is_secure() {
    Console::open_with(|state| {
        let state = state.with_trust_forwarded_proto(true);
        for (value, secure) in [
            ("https", true),
            ("https, http", true),
            ("HTTPS,https", true),
            ("http, https", false),
            ("http", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-proto", value.parse().expect("value"));
            assert_eq!(state.is_secure_request(&headers), secure, "{value}");
        }
        state
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_page_filters_by_agent_and_by_tool() {
    let console = Console::open().await;
    let agent = uuid::Uuid::new_v4();
    for (actor, member) in [("with-agent", agent), ("without", uuid::Uuid::new_v4())] {
        let event = CreateAuditEvent {
            realm_id: console.realm.clone(),
            actor: actor.to_owned(),
            action: AuditAction::AgentToolInvocation,
            resource_type: "tool".to_owned(),
            resource_id: "mail.send".to_owned(),
            metadata: Some(AuditMetadata::of(&serde_json::json!({
                "tool": "mail & more",
                "delegation_chain": ["user_x", format!("client_{member}")],
            }))),
        };
        console.harness.audit().append(&event).expect("event");
    }
    let api = format!("/ui/admin/api/realms/{}/audit/events", console.realm_name);
    let export = format!("/ui/admin/realms/{}/audit/export", console.realm_name);
    let list = format!("/ui/admin/realms/{}/audit", console.realm_name);
    for path in [&list, &export, &api] {
        let found = get(&console, &format!("{path}?agent_id=agt_{agent}")).await;
        assert!(found.contains("with-agent"), "{path}: {found}");
        assert!(!found.contains("without"), "{path}: {found}");
        let found = get(&console, &format!("{path}?tool=mail+%26+more")).await;
        assert!(found.contains("without"), "{path}: {found}");
        let found = get(&console, &format!("{path}?tool=mail")).await;
        assert!(!found.contains("with-agent"), "{path}: {found}");
        let found = get(&console, &format!("{path}?agent_id=&tool=")).await;
        assert!(found.contains("without"), "{path}: {found}");

        let request = Request::get(format!("{path}?agent_id=mail-bot"))
            .header(header::COOKIE, &console.cookie)
            .body(Body::empty())
            .expect("request");
        let (status, _, text) = send(&console, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {text}");
    }

    let page = format!("{list}?agent_id={agent}&tool=mail+%26+more");
    let page = get(&console, &page).await;
    let links: Vec<&str> = page
        .split("href=\"")
        .filter_map(|rest| rest.split('"').next())
        .filter(|link| link.contains("/audit/export?"))
        .collect();
    assert_eq!(links.len(), 2, "{links:?}");
    for link in links {
        assert!(link.contains(&format!("agent_id={agent}")), "{link}");
        assert!(link.contains("tool=mail+%26+more"), "{link}");
    }
}

fn watermarks(console: &Console) -> Vec<AuditEvent> {
    let mut events = console.events_of(&console.realm);
    events.retain(|e| e.action == AuditAction::RealmExportWatermarked);
    events
}

async fn both_exports(console: &Console, user: &UserId) -> [(StatusCode, String); 2] {
    let fields = format!("ids={}&bulk_action=export", user.as_uuid());
    let (status, _, text) = send(console, console.form("users/bulk-action", &fields)).await;
    [console.page("audit/export").await, (status, text)]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_console_export_names_the_realm_and_counts_to_the_hourly_limit() {
    let limiter = Arc::new(ExportRateLimiter::with_limit(2));
    let shared = Arc::clone(&limiter);
    let console = Console::open_with(|state| state.with_export_rate_limiter(shared)).await;
    let user = console.user("kim@test.example");

    for (status, text) in both_exports(&console, &user).await {
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains("kim@test.example") || text.contains("UserCreated"));
    }
    let marks = watermarks(&console);
    let mut kinds = Vec::new();
    for mark in &marks {
        let metadata = mark.metadata.as_ref().expect("metadata");
        assert_eq!(
            metadata.get("realm_slug"),
            Some(&console.realm_name.as_str().into())
        );
        assert_eq!(
            metadata.get("export_id"),
            Some(&mark.resource_id.as_str().into())
        );
        assert_eq!(mark.actor, console.admin);
        kinds.push(metadata.get("export_type").cloned().expect("type"));
    }
    kinds.sort_by_key(ToString::to_string);
    assert_eq!(kinds, ["audit", "users"]);

    for (status, text) in both_exports(&console, &user).await {
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
        assert!(!text.contains("kim@test.example"), "{text}");
    }
    assert_eq!(watermarks(&console).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_console_export_needs_the_export_permission() {
    let limiter = Arc::new(ExportRateLimiter::with_limit(1));
    let shared = Arc::clone(&limiter);
    let console = Console::open_with(|state| state.with_export_rate_limiter(shared)).await;
    let user = console.user("kim@test.example");
    let system = RealmId::system();
    let admin = UserId::new(console.admin.parse().expect("id"));
    let rbac = console.harness.rbac();
    let held = rbac.list_user_assignments(&system, &admin).expect("held");
    let grant = UserPermissionGrant {
        realm_id: system.clone(),
        user_id: admin.clone(),
        permission: Permission::new("hearth.admin").expect("permission"),
        scope: Scope::Realm,
        granted_at: console.harness.clock_arc().now(),
        granted_by: None,
    };
    rbac.seed_user_permission_unchecked(&system, &grant)
        .expect("grant");
    for assignment in held {
        rbac.unassign_role(&system, &assignment.id)
            .expect("unassign");
    }

    let (status, _) = console.page("audit").await;
    assert_eq!(status, StatusCode::OK);
    for (status, text) in both_exports(&console, &user).await {
        assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
        assert!(text.contains("hearth.export"), "{text}");
    }
    assert_eq!(watermarks(&console).len(), 0);
    let now = console.harness.clock_arc().now().as_micros();
    let quota = limiter.check(&admin, now);
    assert_eq!(quota, ExportRateLimitOutcome::Allowed, "a refusal is free");
}
