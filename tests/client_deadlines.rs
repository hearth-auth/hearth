use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use hearth::abuse::shaper::{RequestShaper, ShaperConfig};
use hearth::protocol::http::limits::{init_server_limits, ServerLimits};
use hearth::protocol::http::{router, serve_router_on, AppState};
use hearth_test_support::common::TestHarness;
use hearth_test_support::poll;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);
const HEAD_TIMEOUT: Duration = Duration::from_millis(500);
const IDLE_TIMEOUT: Duration = Duration::from_secs(2);
const PAUSE: Duration = Duration::from_millis(1500);

async fn serve(app: axum::Router) -> SocketAddr {
    let _ = init_server_limits(ServerLimits {
        request_timeout: REQUEST_TIMEOUT,
        header_read_timeout: HEAD_TIMEOUT,
        idle_timeout: IDLE_TIMEOUT,
        http2_keepalive_interval: Some(Duration::from_millis(100)),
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

struct Download {
    received: usize,
    whole: bool,
}

async fn download(addr: SocketAddr, read_at_once: usize, bytes_per_tick: usize) -> Download {
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    let request = b"GET /big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    sock.write_all(request).await.expect("send");
    let mut buf = vec![0_u8; bytes_per_tick.max(64 * 1024)];
    let mut received = 0;
    let mut tick = tokio::time::interval(TICK);
    loop {
        let wanted = if received < read_at_once {
            buf.len()
        } else {
            tick.tick().await;
            bytes_per_tick
        };
        match sock.read(&mut buf[..wanted]).await {
            Ok(0) | Err(_) => break,
            Ok(read) => received += read,
        }
    }
    Download {
        received,
        whole: received > DOWNLOAD,
    }
}

const DOWNLOAD: usize = 20 * 1024 * 1024;
const TICK: Duration = Duration::from_millis(20);

fn downloads() -> axum::Router {
    axum::Router::new().route(
        "/big",
        axum::routing::get(|| async { vec![b'x'; DOWNLOAD] }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_download_after_a_fast_start_arrives_whole() {
    let addr = serve(downloads()).await;
    let bytes_in_the_time_limit = 1_500_000;
    let ticks = usize::try_from(REQUEST_TIMEOUT.as_millis() / TICK.as_millis()).expect("ticks");
    let download = download(addr, 4 * 1024 * 1024, bytes_in_the_time_limit / ticks).await;
    assert!(
        download.whole,
        "50 KB/s with the default limit of 30 s: cut after {} bytes",
        download.received
    );
}

#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_that_is_cut_is_logged_and_does_not_look_whole() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("subscriber");
    let addr = serve(downloads()).await;

    let mut answer = reqwest::get(format!("http://{addr}/big"))
        .await
        .expect("answer");
    answer.chunk().await.expect("first bytes");
    let line = poll::eventually(REQUEST_TIMEOUT * 20, async || {
        let text = String::from_utf8_lossy(&log.0.lock().expect("log")).into_owned();
        let line = text.lines().find(|line| line.contains("connection closed"));
        line.map(ToString::to_string).ok_or(text)
    })
    .await;
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("route=\"/big\""), "{line}");
    let sent: usize = line
        .split_once("bytes_sent=")
        .and_then(|(_, rest)| rest.split(' ').next()?.parse().ok())
        .unwrap_or_else(|| panic!("no number of bytes: {line}"));
    assert!((1..DOWNLOAD).contains(&sent), "{line}");
    let rest = answer.bytes().await;
    assert!(
        rest.is_err(),
        "a part of the file must not look like the whole"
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

type H2Client = h2::client::SendRequest<Bytes>;

async fn h2_connect(
    addr: SocketAddr,
    window: u32,
) -> (H2Client, tokio::task::JoinHandle<Result<(), h2::Error>>) {
    let sock = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(window)
        .handshake(sock)
        .await
        .expect("handshake");
    (client, tokio::spawn(connection))
}

async fn h2_get(client: &mut H2Client, path: &str) -> h2::RecvStream {
    let request = axum::http::Request::get(format!("http://localhost{path}"))
        .body(())
        .expect("request");
    let (answer, _) = client
        .send_request(request, true)
        .expect("the connection takes a request");
    answer.await.expect("answer").into_body()
}

fn small_and_slow() -> axum::Router {
    let events = || async {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            let mut clock = tokio::time::interval(IDLE_TIMEOUT + REQUEST_TIMEOUT * 2);
            clock.tick().await;
            for _ in 0..3 {
                clock.tick().await;
                let _ = tx.send(Ok::<_, std::io::Error>("event")).await;
            }
        });
        axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
    };
    downloads()
        .route("/small", axum::routing::get(|| async { "small" }))
        .route("/events", axum::routing::get(events))
}

async fn closed_between<T>(least: Duration, most: Duration, closed: impl Future<Output = T>) -> T {
    let start = Instant::now();
    let closed = tokio::time::timeout(most, closed)
        .await
        .expect("the server closes the connection");
    let after = start.elapsed();
    assert!(after >= least, "closed after {after:?}");
    closed
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_connection_without_a_request_is_closed_though_it_answers_pings() {
    let addr = serve(small_and_slow()).await;
    let (_client, connection) = h2_connect(addr, 65_535).await;
    let ended = closed_between(IDLE_TIMEOUT / 2, IDLE_TIMEOUT * 2, connection).await;
    ended.expect("join").expect("asked to go, not cut");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_connection_is_reused_after_a_pause_and_closed_after_a_longer_one() {
    let addr = serve(small_and_slow()).await;
    let (mut client, connection) = h2_connect(addr, 65_535).await;
    for _ in 0..3 {
        let mut body = h2_get(&mut client, "/small").await;
        assert_eq!(body.data().await.expect("data").expect("data"), "small");
        assert!(body.data().await.is_none());
        poll::throughout(PAUSE, async || {
            if connection.is_finished() {
                return Err("closed in a short pause");
            }
            Ok(())
        })
        .await;
    }
    let ended = closed_between(Duration::ZERO, IDLE_TIMEOUT * 2, connection).await;
    ended.expect("join").expect("asked to go, not cut");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_the_server_is_still_writing_keeps_its_connection() {
    let addr = serve(small_and_slow()).await;
    let (mut client, connection) = h2_connect(addr, 65_535).await;
    let mut body = h2_get(&mut client, "/events").await;
    let mut events = Vec::new();
    while let Some(data) = body.data().await {
        events.extend_from_slice(&data.expect("event"));
    }
    assert_eq!(events, b"eventeventevent");
    closed_between(IDLE_TIMEOUT / 2, IDLE_TIMEOUT * 2, connection)
        .await
        .expect("join")
        .expect("asked to go, not cut");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_client_that_never_takes_its_answer_is_closed() {
    let addr = serve(small_and_slow()).await;
    let (mut client, connection) = h2_connect(addr, 0).await;
    let _body = h2_get(&mut client, "/small").await;
    let _ = closed_between(REQUEST_TIMEOUT / 2, REQUEST_TIMEOUT * 4, connection).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_request_whose_head_never_ends_does_not_keep_its_connection() {
    let addr = serve(small_and_slow()).await;
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
    let begin_of_a_head = [0, 0, 1, 1, 0, 0, 0, 0, 1, 0x82];
    sock.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("preface");
    sock.write_all(&settings).await.expect("settings");
    sock.write_all(&begin_of_a_head).await.expect("headers");
    let mut answer = Vec::new();
    let _ = closed_between(
        IDLE_TIMEOUT / 2,
        IDLE_TIMEOUT + REQUEST_TIMEOUT * 3,
        sock.read_to_end(&mut answer),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http1_connection_waits_longer_for_the_next_request_than_for_the_rest_of_a_head() {
    let addr = serve(small_and_slow()).await;
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    let mut buf = [0_u8; 1024];
    for _ in 0..3 {
        sock.write_all(b"GET /small HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("send");
        let read = sock.read(&mut buf).await.expect("answer");
        assert!(buf[..read].starts_with(b"HTTP/1.1 200"));
        poll::throughout(PAUSE, async || match sock.try_read(&mut [0]) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
            closed => Err(closed),
        })
        .await;
    }

    let mut unfinished = TcpStream::connect(addr).await.expect("connect");
    unfinished
        .write_all(b"GET /small HTTP/1.1\r\n")
        .await
        .expect("send");
    let end = closed_between(HEAD_TIMEOUT / 2, PAUSE, unfinished.read(&mut buf)).await;
    assert!(matches!(end, Ok(0) | Err(_)), "{end:?}");

    let mut idle = TcpStream::connect(addr).await.expect("connect");
    idle.write_all(b"GET /small HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("send");
    let mut answer = Vec::new();
    closed_between(
        IDLE_TIMEOUT / 2,
        IDLE_TIMEOUT * 2,
        idle.read_to_end(&mut answer),
    )
    .await
    .expect("closed cleanly");
}
