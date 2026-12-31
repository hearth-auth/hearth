use hearth_test_support::common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::protocol::http::{router, AppState};
use tower::ServiceExt as _;

fn non_dev_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

fn dev_app(harness: &common::TestHarness) -> axum::Router {
    let state = Arc::new(AppState::new_dev(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    router(state)
}

#[tokio::test]
async fn bootstrap_route_absent_in_prod_mode() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness creation");
    let app = non_dev_app(&harness);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("request");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "should return 404 in production"
    );

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body read");
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains("the admin API has no such address"),
        "the route must not be registered, got: {body}"
    );
}

#[cfg(not(feature = "dev-endpoints"))]
#[tokio::test]
async fn bootstrap_route_absent_in_dev_mode_without_the_feature() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness creation");
    let app = dev_app(&harness);

    let response = app
        .oneshot(loopback_bootstrap_request())
        .await
        .expect("request");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "a binary built without `dev-endpoints` must not route /admin/bootstrap, even in dev mode"
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body read");
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains("the admin API has no such address"),
        "the route must not be registered, got: {body}"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn bootstrap_route_present_in_dev_mode() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness creation");
    let app = dev_app(&harness);

    let response = app
        .oneshot(loopback_bootstrap_request())
        .await
        .expect("request");

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "bootstrap route must be reachable in dev mode"
    );
}

fn loopback_bootstrap_request() -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/bootstrap")
        .body(Body::empty())
        .expect("build request");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            51234,
        ))));
    req
}
