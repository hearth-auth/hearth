use super::*;

fn panicking_routes() -> Router {
    Router::new()
        .route(
            "/panics",
            axum::routing::get(|| async {
                assert!(std::env::args().count() == usize::MAX, "a secret value");
            }),
        )
        .route("/works", axum::routing::get(|| async { "ok" }))
}

async fn get(app: &Router, path: &str) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
async fn a_panic_in_a_handler_fails_only_its_own_request() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let app = router_with(test_state(temp_dir.path()), panicking_routes());

    let failed = get(&app, "/panics").await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        failed
            .headers()
            .get("x-content-type-options")
            .map(axum::http::HeaderValue::as_bytes),
        Some(&b"nosniff"[..]),
        "the answer must carry the headers of every other answer"
    );
    let body = axum::body::to_bytes(failed.into_body(), 1024)
        .await
        .expect("body");
    assert_eq!(&body[..], br#"{"error":"internal error"}"#);

    assert_eq!(get(&app, "/works").await.status(), StatusCode::OK);
    assert!(
        crate::metrics::metrics()
            .render()
            .lines()
            .any(|line| line.contains("route=\"/panics\"") && line.contains("500")),
        "the failed request must be counted"
    );
}
