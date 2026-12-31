use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hearth::audit::EmbeddedAuditEngine;
use hearth::core::RealmId;
use hearth::core::SystemClock;
use hearth::identity::email::{EmailBranding, EmailService, LoggingEmailSender};
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::{
    CreateRealmRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig,
};
use hearth::protocol::web::{self, CookieSecret, WebState};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
use tower::ServiceExt;
use uuid::Uuid;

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

fn minimal_web_state() -> WebState {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().to_path_buf();
    let _ = temp.keep();

    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(data_dir.clone())).expect("storage"),
    );
    let clock = Arc::new(SystemClock) as Arc<dyn hearth::core::Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::audit::AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("identity"),
    ) as Arc<dyn hearth::identity::IdentityEngine>;
    let authz = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn hearth::storage::StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn hearth::rbac::RbacEngine>;
    identity
        .create_realm(&CreateRealmRequest {
            name: "default".to_string(),
            config: None,
        })
        .expect("seed default realm");

    let email = null_email_service();
    let onboarding = Arc::new(OnboardingService::new(
        Arc::clone(&identity),
        Arc::clone(&authz),
        email,
        data_dir,
    ));

    WebState::new(
        identity,
        authz,
        audit,
        onboarding,
        CookieSecret::random(),
        None,
        Arc::clone(&clock),
    )
    .with_dev_mode(true)
}

async fn minimal_web_state_with_default_realm() -> (WebState, RealmId) {
    let state = minimal_web_state();
    let realm = state
        .identity
        .get_realm_by_name("default")
        .await
        .expect("lookup default realm")
        .expect("default realm exists");
    (state, realm.id().clone())
}

async fn body_bytes(resp: axum::response::Response, limit: usize) -> axum::body::Bytes {
    to_bytes(resp.into_body(), limit).await.expect("body bytes")
}

#[tokio::test]
async fn theme_css_empty_returns_200() {
    let app = web::router(minimal_web_state());
    let req = Request::builder()
        .uri("/ui/static/theme.css")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .expect("content-type header");
    assert!(
        content_type.starts_with("text/css"),
        "theme.css must be served as text/css, got: {content_type}"
    );
    let body = body_bytes(resp, 4096).await;
    assert!(
        body.is_empty(),
        "default theme.css body must be empty, got {} bytes",
        body.len()
    );
}

#[tokio::test]
async fn theme_css_custom_css_in_response() {
    let state = minimal_web_state().with_theme_css("body { color: red; }".to_string());
    let app = web::router(state);
    let req = Request::builder()
        .uri("/ui/static/theme.css")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 4096).await;
    assert!(
        body.windows(b"color: red".len())
            .any(|w| w == b"color: red"),
        "expected CSS content not found in response body"
    );
}

#[tokio::test]
async fn theme_css_etag_is_stable() {
    let css = ":root { --ht-content-brand: 255 0 0; }".to_string();
    let state = minimal_web_state().with_theme_css(css);

    let app1 = web::router(state.clone());
    let resp1 = app1
        .oneshot(
            Request::builder()
                .uri("/ui/static/theme.css")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("first request");
    let etag1 = resp1
        .headers()
        .get(header::ETAG)
        .expect("ETag header on first response")
        .to_str()
        .expect("ETag is ASCII")
        .to_string();

    let app2 = web::router(state);
    let resp2 = app2
        .oneshot(
            Request::builder()
                .uri("/ui/static/theme.css")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("second request");
    let etag2 = resp2
        .headers()
        .get(header::ETAG)
        .expect("ETag header on second response")
        .to_str()
        .expect("ETag is ASCII")
        .to_string();

    assert_eq!(etag1, etag2, "ETag changed between identical requests");
}

#[tokio::test]
async fn theme_css_conditional_returns_304() {
    let css = ":root { --ht-brand-from: 255 100 0; }".to_string();
    let state = minimal_web_state().with_theme_css(css);

    let app = web::router(state.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/ui/static/theme.css")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("initial request");
    assert_eq!(resp.status(), StatusCode::OK);
    let etag = resp
        .headers()
        .get(header::ETAG)
        .expect("ETag on initial response")
        .to_str()
        .expect("ASCII")
        .to_string();

    let app2 = web::router(state);
    let resp2 = app2
        .oneshot(
            Request::builder()
                .uri("/ui/static/theme.css")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("conditional request");
    assert_eq!(
        resp2.status(),
        StatusCode::NOT_MODIFIED,
        "expected 304 with matching ETag"
    );
}

#[tokio::test]
async fn theme_css_etag_changes_when_content_changes() {
    let state_a =
        minimal_web_state().with_theme_css(":root { --ht-brand-from: 0 0 255; }".to_string());
    let state_b =
        minimal_web_state().with_theme_css(":root { --ht-brand-from: 255 0 0; }".to_string());

    let get_etag = |state: WebState| async move {
        let app = web::router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/ui/static/theme.css")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("request");
        resp.headers()
            .get(header::ETAG)
            .expect("ETag")
            .to_str()
            .expect("ASCII")
            .to_string()
    };

    let etag_a = get_etag(state_a).await;
    let etag_b = get_etag(state_b).await;
    assert_ne!(etag_a, etag_b, "ETags should differ for different CSS");
}

#[tokio::test]
async fn realm_theme_not_found_returns_404() {
    let app = web::router(minimal_web_state());
    let req = Request::builder()
        .uri("/ui/static/realm-theme/00000000-0000-0000-0000-000000000000")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn theme_css_inlined_in_html_page() {
    let css = ":root { --ht-content-brand: 0 200 100; }".to_string();
    let state = minimal_web_state().with_theme_css(css.clone());
    let app = web::router(state);

    let req = Request::builder()
        .uri("/ui/login")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    assert!(
        html.contains(r#"<link rel="stylesheet" href="/ui/static/theme.css">"#),
        "expected <link rel=\"stylesheet\" href=\"/ui/static/theme.css\"> not found in HTML.\n\
         Head section:\n{}",
        &html[..html.find("</head>").unwrap_or(500.min(html.len()))]
    );
    assert!(
        !html.contains("<style>"),
        "theme CSS must NOT be inlined in a <style> tag (violates strict style-src CSP)\n\
         Head section:\n{}",
        &html[..html.find("</head>").unwrap_or(500.min(html.len()))]
    );
}

#[tokio::test]
async fn login_page_uses_realm_branding_overrides() {
    let (state, realm_id) = minimal_web_state_with_default_realm().await;
    let realm_key = realm_id.as_uuid().to_string();

    let mut themes = HashMap::new();
    themes.insert(
        realm_key.clone(),
        ":root { --ht-content-brand: 12 200 34; }".to_string(),
    );
    let mut names = HashMap::new();
    names.insert(realm_key.clone(), "Acme Realm".to_string());

    let app = web::router(
        state
            .with_realm_themes(themes)
            .with_realm_product_names(names),
    );

    let req = Request::builder()
        .uri("/ui/login")
        .body(Body::empty())
        .expect("build request");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    assert!(
        html.contains("Acme Realm · Sign in"),
        "expected realm product name in title, got head: {}",
        &html[..html.find("</head>").unwrap_or(500.min(html.len()))]
    );
    let theme_url = format!("/ui/static/realm-theme/{realm_key}");
    assert!(
        html.contains(&format!("<link rel=\"stylesheet\" href=\"{theme_url}\">")),
        "the page must link the realm's stylesheet, got head: {}",
        &html[..html.find("</head>").unwrap_or(500.min(html.len()))]
    );
    assert!(
        html.contains("class=\"brand-logo "),
        "the realm's stylesheet replaces the image that has this class"
    );
    let req = Request::builder()
        .uri(theme_url)
        .body(Body::empty())
        .expect("build request");
    let css = body_bytes(app.oneshot(req).await.expect("oneshot"), 4096).await;
    assert!(
        String::from_utf8_lossy(&css).contains("--ht-content-brand: 12 200 34"),
        "the linked stylesheet must hold the realm's override"
    );
}

#[tokio::test]
async fn login_page_locale_query_selects_spanish_copy() {
    let app = web::router(minimal_web_state());

    let req = Request::builder()
        .uri("/ui/login?locale=es")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    assert!(
        html.contains("Inicia sesión en tu cuenta"),
        "expected localized heading in Spanish"
    );
}

#[tokio::test]
async fn login_page_locale_fallback_prefers_accept_language() {
    let app = web::router(minimal_web_state());

    let req = Request::builder()
        .uri("/ui/login?locale=zz")
        .header(header::ACCEPT_LANGUAGE, "es-MX,es;q=0.9,en;q=0.8")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    assert!(
        html.contains("Inicia sesión en tu cuenta"),
        "expected fallback to Spanish via Accept-Language"
    );
}

#[tokio::test]
async fn login_page_spanish_locale_renders_all_labels() {
    let app = web::router(minimal_web_state());

    let req = Request::builder()
        .uri("/ui/login?locale=es")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    for (label, expected) in [
        ("email_label", "Correo electrónico"),
        ("password_label", "Contraseña"),
        ("submit_label", "Iniciar sesión"),
        ("forgot_password_label", "¿Olvidaste tu contraseña?"),
    ] {
        assert!(
            html.contains(expected),
            "expected localized {label} '{expected}' not found in HTML"
        );
    }
}

#[tokio::test]
async fn login_page_locale_hidden_input_present() {
    let app = web::router(minimal_web_state());

    let req = Request::builder()
        .uri("/ui/login?locale=es")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    assert!(
        html.contains(r#"name="locale" value="es""#),
        "hidden locale input not found in login form"
    );
}

#[tokio::test]
async fn login_page_accept_language_renders_spanish_labels() {
    let app = web::router(minimal_web_state());

    let req = Request::builder()
        .uri("/ui/login")
        .header(header::ACCEPT_LANGUAGE, "es,en;q=0.9")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 64 * 1024).await;
    let html = std::str::from_utf8(&body).expect("UTF-8 html");

    assert!(
        html.contains("Correo electrónico"),
        "expected Spanish email label via Accept-Language"
    );
    assert!(
        html.contains("Contraseña"),
        "expected Spanish password label via Accept-Language"
    );
}

#[tokio::test]
async fn realm_theme_found_returns_css() {
    let realm_id = RealmId::new(Uuid::new_v4());
    let id_str = realm_id.as_uuid().to_string();
    let css = ":root { --ht-content-brand: 0 200 100; }".to_string();

    let mut map = HashMap::new();
    map.insert(id_str.clone(), css.clone());

    let state = minimal_web_state().with_realm_themes(map);
    let app = web::router(state);

    let req = Request::builder()
        .uri(format!("/ui/static/realm-theme/{id_str}"))
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let body = body_bytes(resp, 4096).await;
    let body_str = std::str::from_utf8(&body).expect("UTF-8");
    assert!(
        body_str.contains("--ht-content-brand: 0 200 100"),
        "realm CSS not found in response: {body_str}"
    );
}

#[tokio::test]
async fn custom_css_import_rule_is_dropped_from_served_theme() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("brand.css");
    std::fs::write(
        &path,
        "@import url(https://evil.example/x.css);\n:root { --ht-accent: red; }\n",
    )
    .expect("write css");
    let css = hearth::config::load_custom_css(&path.to_string_lossy())
        .expect("a stylesheet with an @import rule must still load");

    let app = web::router(minimal_web_state().with_theme_css(css));
    let req = Request::builder()
        .uri("/ui/static/theme.css")
        .body(Body::empty())
        .expect("build request");
    let resp = app.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_bytes(resp, 8192).await;
    let body_str = String::from_utf8_lossy(&body);
    assert!(
        body_str.contains(":root") && body_str.contains("--ht-accent: red"),
        "the harmless :root block must be served: {body_str}"
    );
    assert!(
        !body_str.to_ascii_lowercase().contains("@import"),
        "the served theme CSS must not contain @import: {body_str}"
    );
}

#[tokio::test]
async fn a_realm_logo_is_served_for_that_realm_only() {
    let id = Uuid::new_v4().to_string();
    let logo = web::CustomLogo {
        bytes: b"<svg/>".to_vec(),
        content_type: "image/svg+xml",
    };
    let app =
        web::router(minimal_web_state().with_realm_logos(HashMap::from([(id.clone(), logo)])));
    for (realm, status) in [
        (id, StatusCode::OK),
        (Uuid::new_v4().to_string(), StatusCode::NOT_FOUND),
    ] {
        let req = Request::builder()
            .uri(format!("/ui/static/realm-logo/{realm}"))
            .body(Body::empty())
            .expect("build request");
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), status);
    }
}

async fn page_policy(state: WebState, uri: &str) -> (String, String) {
    let req = Request::builder()
        .uri(uri)
        .body(Body::empty())
        .expect("build request");
    let resp = web::router(state).oneshot(req).await.expect("oneshot");
    let header = |name: &str| {
        let value = resp.headers().get(name).expect("header");
        value.to_str().expect("ascii").to_string()
    };
    (
        header("content-security-policy"),
        header("cross-origin-embedder-policy"),
    )
}

#[tokio::test]
async fn the_page_policy_admits_the_origin_of_a_remote_logo_and_nothing_wider() {
    let (own, embedder) = page_policy(minimal_web_state(), "/ui/login").await;
    assert!(own.contains("img-src 'self' data:;"), "{own}");
    assert_eq!(embedder, "require-corp");

    for (logo, origin) in [
        (
            "https://cdn.example.com:8443/brand/logo.png?v=2",
            "https://cdn.example.com:8443",
        ),
        ("http://127.0.0.1:9000/logo.svg", "http://127.0.0.1:9000"),
        (
            "https://CDN.example.com/logo.png",
            "https://CDN.example.com",
        ),
    ] {
        let state = minimal_web_state().with_logo_url(logo.to_string());
        let (policy, embedder) = page_policy(state, "/ui/login").await;
        assert_eq!(
            policy,
            own.replace(
                "img-src 'self' data:;",
                &format!("img-src 'self' data: {origin};")
            )
        );
        assert_eq!(embedder, "credentialless");
    }

    for logo in [
        "/ui/static/custom-logo",
        "https://user@cdn.example.com/logo.png",
        "https://*.example.com/logo.png",
        "https://a.example;script-src *",
        "javascript:alert(1)",
    ] {
        let state = minimal_web_state().with_logo_url(logo.to_string());
        let (policy, embedder) = page_policy(state, "/ui/login").await;
        assert_eq!(policy, own, "{logo}");
        assert_eq!(embedder, "require-corp", "{logo}");
    }
}
