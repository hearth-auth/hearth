#![no_main]

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use hearth::core::{RealmId, UserId};
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{CreateUserRequest, SessionContext, UpdateUserRequest, UserStatus};
use hearth::protocol::http::AppState;
use hearth::protocol::web::{CookieSecret, WebState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::common::{user_token_pair, TestHarness};
use hmac::{Hmac, Mac};
use libfuzzer_sys::fuzz_target;
use tower::ServiceExt;

const COOKIE_SECRET: [u8; 32] = [11; 32];

const QUERIES: &[&str] = &[
    "/v1/agents?limit=",
    "/admin/users?limit=",
    "/admin/groups?limit=",
    "/admin/audit?limit=",
    "/admin/audit?start_time=",
    "/admin/audit?end_time=",
    "/ui/admin/realms/system/audit?start_date=",
    "/ui/admin/realms/system/audit?end_date=",
    "/ui/admin/realms/system/audit?page=",
    "/ui/admin/realms/system/audit/export?end_date=",
    "/ui/admin/api/realms/system/audit/events?admin_target=system&end_date=",
    "/ui/admin/realms/system/users?page=",
    "/ui/admin/realms/system/users?per_page=",
];

struct Rig {
    runtime: tokio::runtime::Runtime,
    harness: TestHarness,
    app: axum::Router,
    realm: RealmId,
    bearer: String,
    operator: String,
    cookie: String,
}

fn admin(harness: &TestHarness, realm: &RealmId) -> UserId {
    let identity = harness.identity();
    let request = CreateUserRequest {
        email: "admin@fuzz.example".to_string(),
        display_name: "Admin".to_string(),
        ..Default::default()
    };
    let user = if realm.as_uuid().is_nil() {
        identity.create_admin_user(&request)
    } else {
        identity.create_user(realm, &request)
    }
    .expect("admin user");
    identity
        .update_user(
            realm,
            user.id(),
            &UpdateUserRequest {
                status: Some(UserStatus::Active),
                ..Default::default()
            },
        )
        .expect("activate");
    let role = harness
        .rbac()
        .get_role_by_name(realm, "realm.admin")
        .expect("role lookup")
        .expect("seeded role");
    harness
        .rbac()
        .assign_role(
            realm,
            &AssignRoleRequest {
                subject: Subject::User(user.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    user.id().clone()
}

fn admin_cookie(harness: &TestHarness, system: &RealmId, user: &UserId) -> String {
    let session = harness
        .identity()
        .create_session(system, user, &SessionContext::default())
        .expect("session");
    let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(&COOKIE_SECRET).expect("key");
    mac.update(session.id().as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(system.as_uuid().as_bytes());
    let tag = data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes());
    format!(
        "hearth_ui_session={}.{}.{tag}",
        session.id().as_uuid(),
        system.as_uuid()
    )
}

fn build() -> Rig {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let harness = runtime
        .block_on(TestHarness::in_process())
        .expect("harness");
    let realm = harness.create_realm();
    let system = RealmId::new(uuid::Uuid::nil());
    for id in [&realm, &system] {
        harness.rbac().seed_realm(id).expect("seed roles");
    }
    let user = admin(&harness, &realm);
    let bearer = user_token_pair(harness.identity(), &realm, &user)
        .access_token()
        .to_string();
    let operator = admin(&harness, &system);
    let cookie = admin_cookie(&harness, &system, &operator);
    let operator = user_token_pair(harness.identity(), &system, &operator)
        .access_token()
        .to_string();

    let email = EmailService::new(
        Arc::new(LoggingEmailSender::new()),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .expect("email service");
    let onboarding = OnboardingService::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        Arc::new(email),
        std::env::temp_dir(),
    );
    let web = WebState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        Arc::new(onboarding),
        CookieSecret::from_bytes(COOKIE_SECRET),
        None,
        harness.clock_arc(),
    );
    let api = AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    )
    .with_agent_identity(true);
    let app =
        hearth::protocol::http::router(Arc::new(api)).merge(hearth::protocol::web::router(web));

    let rig = Rig {
        runtime,
        harness,
        app,
        realm,
        bearer,
        operator,
        cookie,
    };
    for path in QUERIES {
        let value = if path.ends_with("date=") {
            "2026-01-01"
        } else {
            "1"
        };
        let status = get(&rig, &format!("{path}{value}"));
        assert_eq!(
            status,
            StatusCode::OK,
            "{path}{value} must reach its handler"
        );
    }
    assert_eq!(create_policy(&rig, 60), StatusCode::CREATED);
    rig
}

fn get(rig: &Rig, uri: &str) -> StatusCode {
    send(
        rig,
        Method::GET,
        uri,
        &rig.realm,
        &rig.bearer,
        Body::empty(),
    )
}

fn send(
    rig: &Rig,
    method: Method,
    uri: &str,
    realm: &RealmId,
    bearer: &str,
    body: Body,
) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::COOKIE, &rig.cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-realm-id", realm.as_uuid().to_string())
        .body(body)
        .expect("request");
    let call = rig.app.clone().oneshot(request);
    rig.runtime.block_on(call).expect("response").status()
}

fn create_policy(rig: &Rig, expires_in_secs: i64) -> StatusCode {
    let system = RealmId::new(uuid::Uuid::nil());
    let body = serde_json::json!({
        "source_realm_id": system,
        "allowed_capabilities": ["search:read"],
        "expires_in_secs": expires_in_secs,
    });
    let uri = format!("/admin/realms/{}/cross-realm-policies", rig.realm.as_uuid());
    let body = Body::from(body.to_string());
    send(rig, Method::POST, &uri, &system, &rig.operator, body)
}

fuzz_target!(|data: &[u8]| {
    static RIG: OnceLock<Rig> = OnceLock::new();
    let rig = RIG.get_or_init(build);

    let Some((&route, value)) = data.split_first() else {
        return;
    };
    let number = <[u8; 8]>::try_from(value).ok().map(i64::from_le_bytes);
    let Some(path) = QUERIES.get(usize::from(route)) else {
        if let Some(number) = number {
            let status = create_policy(rig, number);
            assert!(
                !status.is_server_error(),
                "policy expiry {number}: {status}"
            );
        }
        return;
    };
    let text = number.map_or_else(
        || String::from_utf8_lossy(value).into_owned(),
        |number| number.to_string(),
    );
    let encoded: String = form_urlencoded::byte_serialize(text.as_bytes()).collect();
    let uri = format!("{path}{encoded}");
    let status = get(rig, &uri);
    assert!(!status.is_server_error(), "{uri}: {status}");
});
