use super::*;

#[tokio::test]
async fn health_returns_ok() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let app = router(state);

    let resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/health")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

async fn docs_response_headers() -> axum::http::HeaderMap {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/docs")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    resp.headers().clone()
}

#[tokio::test]
async fn api_html_carries_frame_and_cache_protections() {
    let headers = docs_response_headers().await;

    assert_eq!(
        headers
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_uppercase)
            .as_deref(),
        Some("DENY"),
        "browser-facing HTML on the API router must refuse framing"
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "browser-facing HTML on the API router must not be cached"
    );
}

#[tokio::test]
async fn api_html_carries_a_csp_with_frame_ancestors() {
    let headers = docs_response_headers().await;
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("browser-facing API HTML must carry a Content-Security-Policy");
    for directive in ["frame-ancestors 'none'", "object-src 'none'", "base-uri"] {
        assert!(
            csp.contains(directive),
            "CSP on API HTML must contain `{directive}`, got: {csp}"
        );
    }
}

#[tokio::test]
async fn api_json_does_not_gain_the_html_only_headers() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_state(temp_dir.path());
    let resp = router(state)
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/openapi.json")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let headers = resp.headers();
    assert!(!headers.contains_key("content-security-policy"));
    assert!(!headers.contains_key("x-frame-options"));
    assert_eq!(
        headers
            .get("x-content-type-options")
            .map(axum::http::HeaderValue::as_bytes),
        Some(&b"nosniff"[..]),
        "the pre-existing machine-API headers must still be applied"
    );
}

#[tokio::test]
async fn track_metrics_never_labels_with_the_raw_request_path() {
    let app = Router::new()
        .route("/known", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(track_metrics));
    let probe = "/ga3-e6-unmatched-path-9f1c";
    let resp = app
        .oneshot(
            Request::builder()
                .uri(probe)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let rendered = crate::metrics::metrics().render();
    assert!(
        !rendered.contains(probe),
        "a request-controlled path must never become a label value"
    );
    assert!(
        rendered.contains("route=\"unmatched\""),
        "requests with no matched route share one fixed label"
    );
}

#[test]
fn method_label_is_a_closed_set() {
    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
        let method = axum::http::Method::from_bytes(m.as_bytes()).expect("method");
        assert_eq!(method_label(&method), m);
    }
    for m in ["TRACE", "CONNECT", "PROPFIND", "GA3PROBE", "get"] {
        let method = axum::http::Method::from_bytes(m.as_bytes()).expect("method");
        assert_eq!(method_label(&method), "OTHER", "{m} must fold into OTHER");
    }
}
