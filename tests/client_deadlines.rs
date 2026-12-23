use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hearth::abuse::shaper::{RequestShaper, ShaperConfig};
use hearth::protocol::http::limits::{init_server_limits, ServerLimits};
use hearth::protocol::http::{router, serve_router_on, AppState};
use hearth_test_support::common::TestHarness;
use hearth_test_support::poll;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);

async fn serve(app: axum::Router) -> SocketAddr {
    let _ = init_server_limits(ServerLimits {
        request_timeout: REQUEST_TIMEOUT,
        ..ServerLimits::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(serve_router_on(listener, app, std::future::pending()));
    addr
}

fn state(harness: &TestHarness) -> AppState {
    AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    )
}

#[tokio::test]
async fn an_unfinished_json_body_on_a_backup_route_is_timed_out() {
    let harness = TestHarness::in_process().await.expect("harness");
    let addr = serve(router(Arc::new(state(&harness)))).await;

    for path in ["/admin/backup", "/admin/backup/restore"] {
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: 1000\r\n\r\n{{"
        );
        sock.write_all(head.as_bytes()).await.expect("send");
        let mut answer = [0_u8; 64];
        let read = tokio::time::timeout(REQUEST_TIMEOUT * 5, sock.read(&mut answer))
            .await
            .unwrap_or_else(|_| panic!("{path} waited for the rest of the body without a limit"))
            .expect("read");
        let line = String::from_utf8_lossy(&answer[..read]);
        assert!(line.starts_with("HTTP/1.1 504"), "{path}: {line}");
    }
}

#[tokio::test]
async fn a_client_that_stops_reading_is_disconnected() {
    const BODY: usize = 1024 * 1024;
    const REQUESTS: usize = 64;
    let big = axum::Router::new().route("/big", axum::routing::get(|| async { vec![b'x'; BODY] }));
    let addr = serve(big).await;

    let mut sock = TcpStream::connect(addr).await.expect("connect");
    let requests = "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(REQUESTS);
    sock.write_all(requests.as_bytes()).await.expect("send");

    let closed = poll::eventually(REQUEST_TIMEOUT * 5, async || match sock.try_write(b"G") {
        Err(e) if e.kind() != ErrorKind::WouldBlock => Ok(e.kind()),
        still_open => Err(still_open),
    })
    .await;
    assert!(
        matches!(closed, ErrorKind::ConnectionReset | ErrorKind::BrokenPipe),
        "{closed:?}"
    );
}

#[tokio::test]
async fn health_probes_are_not_counted_against_the_request_limit() {
    let harness = TestHarness::in_process().await.expect("harness");
    let limit = RequestShaper::with_config(ShaperConfig {
        ip_rps: Some(1),
        realm_rps: None,
    });
    let app = router(Arc::new(
        state(&harness).with_request_shaper(Arc::new(limit)),
    ));
    let addr = serve(app).await;
    let client = async |path: &str| {
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        let head = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        sock.write_all(head.as_bytes()).await.expect("send");
        let mut answer = String::new();
        sock.read_to_string(&mut answer).await.expect("read");
        answer.lines().next().unwrap_or_default().to_string()
    };

    let mut others = Vec::new();
    for _ in 0..5 {
        others.push(client("/health").await);
        for probe in ["/healthz", "/readyz"] {
            assert_eq!(client(probe).await, "HTTP/1.1 200 OK", "{probe}");
        }
    }
    assert!(
        others.iter().any(|line| line.contains("429")),
        "the limit must be reached, or the probes prove nothing: {others:?}"
    );
}
