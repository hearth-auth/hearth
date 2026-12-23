use hearth_test_support::common;
use std::collections::BTreeMap;

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, HOST};
use axum::http::{Request, StatusCode};
use hearth::abuse::guards::{MAX_JSON_ARRAY_LEN, MAX_JSON_DEPTH};
use hearth::abuse::shaper::{RequestShaper, ShaperConfig};
use hearth::identity::CreateUserRequest;
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use tower::ServiceExt as _;

#[tokio::test]
async fn a_write_over_the_address_limit_is_refused_before_its_body_is_read() {
    let h = common::TestHarness::in_process().await.unwrap();
    let shaper = Arc::new(RequestShaper::with_config(ShaperConfig {
        ip_rps: Some(1),
        realm_rps: None,
    }));
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_request_shaper(shaper),
    );
    let app = router(state);
    let write = |body| Request::post("/admin/users").body(body).unwrap();

    let first = app.clone().oneshot(write(Body::empty())).await.unwrap();
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);

    let endless = tokio_stream::pending::<Result<Vec<u8>, std::io::Error>>();
    let second = app.oneshot(write(Body::from_stream(endless)));
    let second = tokio::time::timeout(std::time::Duration::from_secs(10), second)
        .await
        .expect("refused without the body")
        .unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a2_per_ip_rate_limit_exceeded_returns_429() {
    let h = common::TestHarness::in_process().await.unwrap();

    let shaper = Arc::new(RequestShaper::with_config(ShaperConfig {
        ip_rps: Some(1),
        realm_rps: None,
    }));
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_request_shaper(Arc::clone(&shaper)),
    );

    let first = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK, "first request must pass");

    let second = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "second request must be rate-limited with HTTP 429"
    );
    assert_eq!(
        second
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "429 response must carry Retry-After: 1"
    );
}

#[tokio::test]
async fn a21_json_depth_bomb_rejected_400() {
    let h = common::TestHarness::in_process().await.unwrap();
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let mut body = String::new();
    for _ in 0..=MAX_JSON_DEPTH {
        body.push_str(r#"{"x":"#);
    }
    body.push('1');
    for _ in 0..=MAX_JSON_DEPTH {
        body.push('}');
    }

    let resp = router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "JSON nested beyond MAX_JSON_DEPTH must be rejected with 400"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        json["error"].as_str().unwrap_or("").contains("depth"),
        "error must identify the depth guard, got: {json}"
    );
}

#[tokio::test]
async fn a21_json_array_bomb_rejected_400() {
    let h = common::TestHarness::in_process().await.unwrap();
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let elements: Vec<String> = (0..MAX_JSON_ARRAY_LEN).map(|i| i.to_string()).collect();
    let body = format!("[{}]", elements.join(","));

    let resp = router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "JSON array at/above MAX_JSON_ARRAY_LEN must be rejected with 400"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        json["error"].as_str().unwrap_or("").contains("array"),
        "error must identify the array guard, got: {json}"
    );
}

#[tokio::test]
async fn a40_invalid_host_header_rejected() {
    let h = common::TestHarness::in_process().await.unwrap();
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_allowed_hosts(vec!["hearth.test".to_string()]),
    );

    let rejected = router(Arc::clone(&state))
        .oneshot(
            Request::builder()
                .uri("/health")
                .header(HOST, "evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        rejected.status(),
        StatusCode::BAD_REQUEST,
        "non-allowlisted Host header must be rejected with 400"
    );

    let allowed = router(state)
        .oneshot(
            Request::builder()
                .uri("/health")
                .header(HOST, "hearth.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        allowed.status(),
        StatusCode::OK,
        "allowlisted Host header must pass through"
    );
}

async fn a40_get_status(state: &Arc<AppState>, path: &str, host: &str) -> StatusCode {
    router(Arc::clone(state))
        .oneshot(
            Request::builder()
                .uri(path)
                .header(HOST, host)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn a40_unset_allowlist_defaults_to_issuer_host() {
    let config = hearth::config::Config::from_yaml_str_unchecked(
        "oidc:\n  issuer: \"https://hearth.example.com/\"\n",
    )
    .unwrap();
    assert_eq!(
        config.effective_allowed_hosts(),
        vec!["hearth.example.com".to_string()],
        "an unset allowlist must default to the issuer host"
    );

    let h = common::TestHarness::in_process().await.unwrap();
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_allowed_hosts(config.effective_allowed_hosts()),
    );

    assert_eq!(
        a40_get_status(&state, "/health", "evil.example").await,
        StatusCode::BAD_REQUEST,
        "a Host outside the issuer-derived default must be refused"
    );
    assert_eq!(
        a40_get_status(&state, "/health", "hearth.example.com").await,
        StatusCode::OK,
        "the issuer host must be admitted"
    );
    assert_eq!(
        a40_get_status(&state, "/health", "HEARTH.example.com:8443").await,
        StatusCode::OK,
        "the comparison must ignore case and port"
    );
}

#[tokio::test]
async fn a40_configured_allowlist_replaces_issuer_default() {
    let config = hearth::config::Config::from_yaml_str_unchecked(
        "oidc:\n  issuer: \"https://hearth.example.com\"\n\
         security:\n  allowed_hosts: [\"auth.example.org\", \"[::1]:8420\"]\n",
    )
    .unwrap();
    assert_eq!(
        config.effective_allowed_hosts(),
        vec!["auth.example.org".to_string(), "[::1]:8420".to_string()],
    );

    let h = common::TestHarness::in_process().await.unwrap();
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_allowed_hosts(config.effective_allowed_hosts()),
    );
    assert_eq!(
        a40_get_status(&state, "/health", "hearth.example.com").await,
        StatusCode::BAD_REQUEST,
        "the issuer host is not admitted once an explicit list is set"
    );
    assert_eq!(
        a40_get_status(&state, "/health", "[::1]").await,
        StatusCode::OK,
        "a listed entry carrying a port must match a Host without one"
    );
}

#[tokio::test]
async fn a40_dev_without_issuer_admits_loopback_only() {
    let mut config = hearth::config::Config::dev();
    config.oidc.issuer = None;
    let hosts = config.effective_allowed_hosts();
    assert!(
        !hosts.is_empty(),
        "the effective list must never be empty (empty disables the check)"
    );

    let h = common::TestHarness::in_process().await.unwrap();
    let mut dev_state = AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc());
    dev_state.dev_mode = true;
    let state = Arc::new(dev_state.with_allowed_hosts(hosts));
    assert_eq!(
        a40_get_status(&state, "/health", "127.0.0.1:8420").await,
        StatusCode::OK
    );
    assert_eq!(
        a40_get_status(&state, "/health", "evil.example").await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a40_only_probe_routes_skip_host_check() {
    let h = common::TestHarness::in_process().await.unwrap();
    let state = Arc::new(
        AppState::new(h.identity_arc(), h.rbac_arc(), h.audit_arc(), h.clock_arc())
            .with_allowed_hosts(vec!["hearth.example.com".to_string()]),
    );

    assert_eq!(
        a40_get_status(&state, "/healthz", "10.0.0.7:8420").await,
        StatusCode::OK,
        "/healthz must answer an orchestrator probe whatever its Host"
    );
    assert_eq!(
        a40_get_status(&state, "/readyz", "10.0.0.7:8420").await,
        StatusCode::OK,
        "/readyz must answer an orchestrator probe whatever its Host"
    );
    assert_eq!(
        a40_get_status(&state, "/health", "10.0.0.7:8420").await,
        StatusCode::BAD_REQUEST,
        "/health stays behind the Host check"
    );
    assert_eq!(
        a40_get_status(&state, "/metrics", "10.0.0.7:8420").await,
        StatusCode::BAD_REQUEST,
        "/metrics stays behind the Host check"
    );
}

#[test]
fn a40_session_cookie_hardening_attributes() {
    use hearth::core::{RealmId, SessionId};
    use hearth::protocol::web::auth::{issue_auth_cookies, SESSION_COOKIE};
    use hearth::protocol::web::CookieSecret;

    let secret = CookieSecret::random();
    let realm = RealmId::generate();
    let session = SessionId::generate();

    let secure = issue_auth_cookies(&secret, &realm, &session, true);
    let sc = secure.session_cookie;
    assert!(
        sc.starts_with(&format!("{SESSION_COOKIE}=")),
        "session cookie must be named {SESSION_COOKIE}: {sc}"
    );
    assert!(
        sc.contains("HttpOnly"),
        "session cookie must be HttpOnly: {sc}"
    );
    assert!(
        sc.contains("SameSite=Lax"),
        "session cookie must set SameSite=Lax: {sc}"
    );
    assert!(
        sc.contains("Path=/ui"),
        "session cookie must scope Path=/ui: {sc}"
    );
    assert!(
        sc.contains("; Secure"),
        "session cookie must set Secure over TLS: {sc}"
    );

    let insecure = issue_auth_cookies(&secret, &realm, &session, false);
    let ic = insecure.session_cookie;
    assert!(
        ic.contains("HttpOnly"),
        "session cookie must stay HttpOnly: {ic}"
    );
    assert!(
        !ic.contains("; Secure"),
        "session cookie must omit Secure for plaintext requests: {ic}"
    );
}

#[tokio::test]
async fn a47_unknown_fields_in_request_body_rejected() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h.create_realm();
    h.rbac().seed_realm(&realm).unwrap();
    let admin = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "admin@a47.example".into(),
                display_name: "A47 Admin".into(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    let role = h
        .rbac()
        .get_role_by_name(&realm, "realm.admin")
        .unwrap()
        .expect("realm.admin seeded");
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(admin.id().clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    let token = common::user_token_pair(h.identity(), &realm, admin.id());
    let state = Arc::new(AppState::new(
        h.identity_arc(),
        h.rbac_arc(),
        h.audit_arc(),
        h.clock_arc(),
    ));

    let body = r#"{"users":[],"unexpected_field":true}"#;

    let resp = router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/import")
                .header(CONTENT_TYPE, "application/json")
                .header("Authorization", format!("Bearer {}", token.access_token()))
                .header("X-Realm-ID", realm.as_uuid().to_string())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "an unknown field must be rejected by deny_unknown_fields with 422, \
         not accepted or silently ignored"
    );
}

#[test]
#[ignore = "A-1 unified AbuseGuard facade blocked on HEA-1114 (facade not yet built)"]
fn a1_abuse_guard_deny_decision_rejects_request() {
    unimplemented!("A-1 AbuseGuard facade pending (HEA-1114)");
}

#[test]
#[ignore = "A-51 external attestation blocked on HEA-1114 (shipping not yet started)"]
fn a51_tampered_row_between_attestations_detected() {
    unimplemented!("A-51 external attestation pending (HEA-1114)");
}

#[test]
#[ignore = "A-51 external attestation blocked on HEA-1114 (shipping not yet started)"]
fn a51_missing_prior_attestation_fails_closed() {
    unimplemented!("A-51 external attestation pending (HEA-1114)");
}
