use super::*;

fn request_from_peer(
    method: &str,
    uri: &str,
    peer: std::net::SocketAddr,
) -> axum::http::Request<axum::body::Body> {
    let mut req = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .body(axum::body::Body::empty())
        .expect("request");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    req
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_refuse_a_non_loopback_peer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let public: std::net::SocketAddr = "203.0.113.7:51234".parse().expect("addr");

    for (method, uri) in [
        ("POST", "/admin/bootstrap"),
        ("GET", "/dev/probe-user?realm_id=x&email=y"),
        ("POST", "/dev/seed-session"),
        ("POST", "/dev/seed-token"),
        ("POST", "/dev/seed-password"),
    ] {
        let resp = router(Arc::clone(&state))
            .oneshot(request_from_peer(method, uri, public))
            .await
            .expect("response");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{method} {uri} must be unreachable from a non-loopback peer"
        );
    }
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_remain_reachable_from_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let local: std::net::SocketAddr = "127.0.0.1:51234".parse().expect("addr");

    let resp = router(state)
        .oneshot(request_from_peer("POST", "/admin/bootstrap", local))
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "bootstrap from loopback must still work — `make dev` depends on it"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_accept_ipv6_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let local: std::net::SocketAddr = "[::1]:51234".parse().expect("addr");

    let resp = router(state)
        .oneshot(request_from_peer("POST", "/admin/bootstrap", local))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn dev_endpoints_accept_ipv4_mapped_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = test_state_dev(dir.path());
    let local: std::net::SocketAddr = "[::ffff:127.0.0.1]:51234".parse().expect("addr");

    let resp = router(state)
        .oneshot(request_from_peer("POST", "/admin/bootstrap", local))
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}
