use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::protocol::http;
use hearth::protocol::http::limits::{init_server_limits, ServerLimits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_MAX_CONCURRENT_STREAMS: u32 = 7;

const TEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

fn install_limits() {
    let _ = init_server_limits(ServerLimits {
        request_timeout: TEST_REQUEST_TIMEOUT,
        max_connections: 64,
        queue_depth: 64,
        http2_max_concurrent_streams: TEST_MAX_CONCURRENT_STREAMS,
        http2_max_pending_reset_streams: 3,
        ..ServerLimits::default()
    });
}

async fn spawn_plaintext(
    app: axum::Router,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = http::serve_router_on(listener, app, async {
            let _ = rx.await;
        })
        .await;
    });
    (addr, tx)
}

#[tokio::test]
async fn a_handler_that_never_returns_is_cut_off_at_the_configured_timeout() {
    install_limits();

    let (_never_tx, never_rx) = tokio::sync::oneshot::channel::<()>();
    let never_rx = Arc::new(tokio::sync::Mutex::new(Some(never_rx)));
    let app = axum::Router::new().route(
        "/slow",
        axum::routing::get(move || {
            let never_rx = Arc::clone(&never_rx);
            async move {
                let rx = never_rx.lock().await.take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                "unreachable"
            }
        }),
    );

    let (addr, _shutdown) = spawn_plaintext(app).await;

    let started = Instant::now();
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request");

    let mut response = Vec::new();
    let read =
        tokio::time::timeout(TEST_REQUEST_TIMEOUT * 5, sock.read_to_end(&mut response)).await;
    let elapsed = started.elapsed();

    assert!(
        read.is_ok(),
        "the server never cut off a handler that cannot complete: \
         operational.request_timeout_secs is not enforced on the plaintext listener"
    );
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 504"),
        "a handler past its deadline must be answered 504 Gateway Timeout; got: {}",
        text.lines().next().unwrap_or("<empty>")
    );
    assert!(
        elapsed >= TEST_REQUEST_TIMEOUT,
        "the response arrived after {elapsed:?}, before the configured \
         {TEST_REQUEST_TIMEOUT:?} deadline — something other than the timeout answered"
    );
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;

#[tokio::test]
async fn the_plaintext_listener_advertises_the_configured_http2_stream_cap() {
    install_limits();

    let app = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
    let (addr, _shutdown) = spawn_plaintext(app).await;

    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.write_all(H2_PREFACE).await.expect("write preface");
    sock.write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0])
        .await
        .expect("write client settings");

    let settings = tokio::time::timeout(Duration::from_secs(5), read_server_settings(&mut sock))
        .await
        .expect("the server must send its SETTINGS frame")
        .expect("read SETTINGS");

    let advertised = settings
        .iter()
        .find(|(id, _)| *id == SETTINGS_MAX_CONCURRENT_STREAMS)
        .map(|(_, value)| *value);

    assert_eq!(
        advertised,
        Some(TEST_MAX_CONCURRENT_STREAMS),
        "the plaintext listener must advertise the configured \
         security.http2.max_concurrent_streams; it advertised {advertised:?}. \
         `None` means no HTTP/2 configuration reached this listener at all — \
         the rapid-reset caps were applied on the TLS accept loop only."
    );
}

async fn read_server_settings(sock: &mut TcpStream) -> std::io::Result<Vec<(u16, u32)>> {
    loop {
        let mut header = [0_u8; 9];
        sock.read_exact(&mut header).await?;
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let frame_type = header[3];
        let flags = header[4];

        let mut payload = vec![0_u8; length];
        if length > 0 {
            sock.read_exact(&mut payload).await?;
        }

        if frame_type == 0x4 && flags & 0x1 == 0 {
            let mut params = Vec::new();
            for chunk in payload.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                params.push((id, value));
            }
            return Ok(params);
        }
    }
}
