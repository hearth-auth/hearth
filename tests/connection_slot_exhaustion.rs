use hearth_test_support::poll;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hearth::protocol::http;
use hearth::protocol::http::limits::{init_server_limits, ServerLimits};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(2);

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

const PER_IP_CAP: u32 = 8;

const MAX_CONNECTIONS: u32 = 16;

const ATTACKER: Ipv4Addr = Ipv4Addr::LOCALHOST;

const CLIENT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

const TRUSTED_PROXY_RANGE: &str = "127.0.1.0/24";

const TRUSTED_PROXY: Ipv4Addr = Ipv4Addr::new(127, 0, 1, 9);

fn install_limits() {
    let _ = init_server_limits(ServerLimits {
        max_connections: MAX_CONNECTIONS,
        queue_depth: MAX_CONNECTIONS,
        header_read_timeout: HEADER_READ_TIMEOUT,
        tls_handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
        max_connections_per_ip: PER_IP_CAP,
        per_ip_exempt: hearth::core::TrustedProxies::parse([TRUSTED_PROXY_RANGE])
            .expect("valid trusted_proxies"),
        ..ServerLimits::default()
    });
}

fn health_app() -> axum::Router {
    axum::Router::new()
        .route("/health", axum::routing::get(|| async { "ok" }))
        .route("/busy", axum::routing::get(until_released))
        .route("/release", axum::routing::get(release))
        .route("/counted", axum::routing::get(counted))
}

static BUSY: AtomicUsize = AtomicUsize::new(0);
static RELEASED: Semaphore = Semaphore::const_new(0);

async fn until_released() -> &'static str {
    BUSY.fetch_add(1, Ordering::SeqCst);
    let _released = RELEASED.acquire().await;
    "done"
}

static COUNTED: AtomicUsize = AtomicUsize::new(0);

async fn counted() -> &'static str {
    COUNTED.fetch_add(1, Ordering::SeqCst);
    tokio::task::yield_now().await;
    "counted"
}

async fn release() -> &'static str {
    RELEASED.add_permits(1);
    "released"
}

async fn spawn_plaintext() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = http::serve_router_on(listener, health_app(), async {
            let _ = rx.await;
        })
        .await;
    });
    (addr, tx)
}

async fn connect_from(from: Ipv4Addr, addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind(SocketAddr::new(IpAddr::V4(from), 0))
        .expect("bind client address");
    socket.connect(addr).await.expect("connect")
}

async fn ask(sock: &mut TcpStream, path: &str) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    sock.write_all(request.as_bytes())
        .await
        .expect("write request");
}

async fn get_health(sock: &mut TcpStream) -> String {
    ask(sock, "/health").await;
    status_line(sock).await
}

async fn status_line(sock: &mut TcpStream) -> String {
    let mut buf = vec![0_u8; 1024];
    let n = match sock.read(&mut buf).await {
        Ok(n) => n,
        Err(e) => return format!("<connection failed: {e}>"),
    };
    String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("<connection closed with no response>")
        .to_string()
}

async fn is_served(sock: &mut TcpStream, path: &str) -> bool {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    sock.write_all(request.as_bytes()).await.is_ok()
        && status_line(sock).await.starts_with("HTTP/1.1 200")
}

fn closed_by_server(sock: &TcpStream) -> bool {
    match sock.try_read(&mut [0_u8; 1]) {
        Ok(read) => read == 0,
        Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
    }
}

async fn time_until_closed(sock: &mut TcpStream, ceiling: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut sink = Vec::new();
    match tokio::time::timeout(ceiling, sock.read_to_end(&mut sink)).await {
        Ok(_) => Some(started.elapsed()),
        Err(_elapsed) => None,
    }
}

#[tokio::test]
async fn unfinished_requests_from_one_address_cannot_starve_another_client() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;

    let mut attacker = Vec::new();
    for _ in 0..(MAX_CONNECTIONS * 4) {
        let mut sock = connect_from(ATTACKER, addr).await;
        let _ = sock.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n").await;
        attacker.push(sock);
    }
    let refused = attacker.len() - usize::try_from(PER_IP_CAP).expect("small");
    poll::eventually(HEADER_READ_TIMEOUT, async || {
        let closed = attacker
            .iter()
            .filter(|sock| closed_by_server(sock))
            .count();
        if closed >= refused {
            Ok(())
        } else {
            Err(format!(
                "the server closed {closed} of the {refused} attacker sockets over the cap"
            ))
        }
    })
    .await;

    let started = Instant::now();
    let status = tokio::time::timeout(HEADER_READ_TIMEOUT * 3, async {
        let mut sock = connect_from(CLIENT, addr).await;
        get_health(&mut sock).await
    })
    .await
    .expect("the well-behaved client got no answer at all: the attacker holds every slot");
    let elapsed = started.elapsed();

    assert!(
        status.starts_with("HTTP/1.1 200"),
        "the well-behaved client must be served while the attack is in progress; got {status:?}"
    );
    assert!(
        elapsed < HEADER_READ_TIMEOUT,
        "the client was served after {elapsed:?} — only once the attacker's connections timed \
         out. One address must not be able to hold every connection slot \
         (operational.max_connections_per_ip)."
    );
    drop(attacker);
}

#[tokio::test]
async fn a_connection_with_unfinished_headers_is_closed_after_the_header_timeout() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;

    let mut sock = connect_from(ATTACKER, addr).await;
    sock.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n")
        .await
        .expect("write partial request");

    let closed_after = time_until_closed(&mut sock, HEADER_READ_TIMEOUT * 4).await;
    let closed_after = closed_after.expect(
        "a connection that never finished its headers was still open long after \
         operational.header_read_timeout_secs",
    );
    assert!(
        closed_after >= HEADER_READ_TIMEOUT / 2,
        "closed after {closed_after:?}, well before the header timeout — something other than \
         the timeout closed it"
    );
}

#[tokio::test]
async fn a_silent_connection_is_closed_after_the_header_timeout() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;

    let mut sock = connect_from(ATTACKER, addr).await;
    let closed_after = time_until_closed(&mut sock, HEADER_READ_TIMEOUT * 4)
        .await
        .expect("a connection that sent nothing was still open long after the header timeout");
    assert!(
        closed_after >= HEADER_READ_TIMEOUT / 2,
        "closed after {closed_after:?}, well before the header timeout"
    );
}

#[tokio::test]
async fn a_connection_stalled_inside_the_http2_preface_is_closed() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;

    let mut sock = connect_from(ATTACKER, addr).await;
    sock.write_all(b"PRI * HTTP/2.0\r\n")
        .await
        .expect("write partial preface");
    let closed_after = time_until_closed(&mut sock, HEADER_READ_TIMEOUT * 4).await;
    assert!(
        closed_after.is_some_and(|d| d >= HEADER_READ_TIMEOUT / 2),
        "a connection stalled inside the HTTP/2 preface must be closed by the header \
         timeout; closed after {closed_after:?}"
    );
}

#[tokio::test]
async fn the_per_address_cap_refuses_extra_connections_but_exempts_trusted_proxies() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;

    let mut held = Vec::new();
    for _ in 0..PER_IP_CAP {
        let mut sock = connect_from(ATTACKER, addr).await;
        ask(&mut sock, "/busy").await;
        held.push(sock);
    }
    poll::eventually(HEADER_READ_TIMEOUT, async || {
        match BUSY.load(Ordering::SeqCst) {
            running if running == held.len() => Ok(()),
            running => Err(running),
        }
    })
    .await;

    let mut extra = connect_from(ATTACKER, addr).await;
    let closed_after = time_until_closed(&mut extra, HEADER_READ_TIMEOUT / 2).await;
    assert!(
        closed_after.is_some(),
        "connection {} from one address must be refused immediately, not held until a \
         timeout",
        PER_IP_CAP + 1
    );
    let mut other = connect_from(CLIENT, addr).await;
    ask(&mut other, "/release").await;
    for sock in &mut held {
        let status = status_line(sock).await;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "a connection with a running request must be kept; got {status:?}"
        );
    }
    drop(held);

    let mut proxied = Vec::new();
    for i in 0..(PER_IP_CAP + 2) {
        let mut sock = connect_from(TRUSTED_PROXY, addr).await;
        let status = get_health(&mut sock).await;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "trusted-proxy connection {i} must not be capped per address; got {status:?}"
        );
        proxied.push(sock);
    }
    drop(proxied);
}

async fn idle_connections(from: Ipv4Addr, addr: SocketAddr, count: u32) -> Vec<TcpStream> {
    let mut idle = Vec::new();
    for i in 0..count {
        let mut sock = connect_from(from, addr).await;
        let status = get_health(&mut sock).await;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "connection {i} is within the allowance and must be served; got {status:?}"
        );
        idle.push(sock);
    }
    idle
}

fn address_of_round(round: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 2, round)
}

async fn close_and_wait_for_the_server(connections: Vec<TcpStream>) {
    for mut sock in connections {
        let _ = sock.shutdown().await;
        let _ = sock.read_to_end(&mut Vec::new()).await;
    }
}

#[tokio::test]
async fn a_new_connection_replaces_the_longest_idle_one_of_its_address() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    let mut idle = idle_connections(ATTACKER, addr, PER_IP_CAP).await;
    let status = get_health(&mut idle[0]).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status:?}");

    let mut extra = connect_from(ATTACKER, addr).await;
    let status = get_health(&mut extra).await;
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "a new connection must be served while the others are idle; got {status:?}"
    );
    let mut longest_idle = idle.remove(1);
    let closed = time_until_closed(&mut longest_idle, HEADER_READ_TIMEOUT / 2).await;
    assert!(closed.is_some(), "the longest-idle connection must close");
    for sock in &mut idle {
        let status = get_health(sock).await;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "only the longest-idle connection may close; got {status:?}"
        );
    }
}

#[tokio::test]
async fn an_http2_connection_that_makes_room_is_asked_to_go_first() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    let sock = connect_from(ATTACKER, addr).await;
    let (mut client, connection) = h2::client::handshake(sock).await.expect("handshake");
    let connection = tokio::spawn(connection);
    let request = axum::http::Request::get("http://localhost/health")
        .body(())
        .expect("request");
    let (answer, _) = client.send_request(request, true).expect("send");
    assert_eq!(answer.await.expect("answer").status(), 200);

    let _idle = idle_connections(ATTACKER, addr, PER_IP_CAP).await;
    tokio::time::timeout(HEADER_READ_TIMEOUT / 2, connection)
        .await
        .expect("the HTTP/2 connection must make room")
        .expect("join")
        .expect("asked to go, not cut");
}

#[tokio::test]
async fn an_http2_connection_that_makes_room_gets_a_goaway() {
    const GOAWAY: [u8; 9] = [0, 0, 8, 7, 0, 0, 0, 0, 0];
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    let mut silent = silent_http2_connections(ATTACKER, addr, 1).await;
    let _idle = idle_connections(ATTACKER, addr, PER_IP_CAP).await;

    let mut received = Vec::new();
    let told = async {
        while !received.windows(GOAWAY.len()).any(|frame| frame == GOAWAY) {
            let read = silent[0].read_buf(&mut received).await.expect("read");
            assert!(read > 0, "cut without a GOAWAY; got {received:?}");
        }
    };
    tokio::time::timeout(HEADER_READ_TIMEOUT / 2, told)
        .await
        .expect("the HTTP/2 connection must be asked to go");
}

#[tokio::test]
async fn new_connections_of_one_address_never_close_those_of_another() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    let mut kept = Vec::new();
    for _ in 0..PER_IP_CAP / 2 {
        let mut sock = connect_from(CLIENT, addr).await;
        let status = get_health(&mut sock).await;
        assert!(status.starts_with("HTTP/1.1 200"), "{status:?}");
        kept.push(sock);
    }
    let mut flood = Vec::new();
    let mut served = 0;
    for _ in 0..PER_IP_CAP * 20 {
        let mut sock = connect_from(ATTACKER, addr).await;
        served += u32::from(is_served(&mut sock, "/health").await);
        flood.push(sock);
    }
    assert!(
        served > PER_IP_CAP,
        "the flood must make its own connections go; {served} were served"
    );
    for sock in &mut kept {
        let status = get_health(sock).await;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "the flood of one address closed a connection of another; got {status:?}"
        );
    }
}

async fn silent_http2_connections(from: Ipv4Addr, addr: SocketAddr, count: u32) -> Vec<TcpStream> {
    let mut silent = Vec::new();
    for _ in 0..count {
        let mut sock = connect_from(from, addr).await;
        sock.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .expect("write preface");
        let greeted = sock.read(&mut [0_u8; 256]).await.expect("settings");
        assert!(greeted > 0, "the server must admit this connection");
        silent.push(sock);
    }
    silent
}

#[tokio::test]
async fn connections_that_make_room_still_count_against_the_total_limit() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    let on_their_way_out = PER_IP_CAP / 4;
    let _lingering = silent_http2_connections(ATTACKER, addr, PER_IP_CAP + on_their_way_out).await;
    let left = MAX_CONNECTIONS - PER_IP_CAP - on_their_way_out;
    let _others = silent_http2_connections(CLIENT, addr, left).await;

    let mut waiting = connect_from(Ipv4Addr::new(127, 0, 0, 3), addr).await;
    let answer = get_health(&mut waiting);
    tokio::pin!(answer);
    let early = tokio::time::timeout(HEADER_READ_TIMEOUT / 4, &mut answer).await;
    assert!(
        early.is_err(),
        "all {MAX_CONNECTIONS} places are taken, but one more was served: {early:?}"
    );
    let status = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("a connection that ignores the request to go must be cut");
    assert!(status.starts_with("HTTP/1.1 200"), "{status:?}");
}

#[tokio::test]
async fn a_request_that_arrives_with_the_new_connection_is_answered() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    for round in 0..50 {
        let from = address_of_round(round);
        let mut idle = idle_connections(from, addr, PER_IP_CAP).await;
        let mut longest_idle = idle.remove(0);
        let (newcomer, sent) = tokio::join!(
            connect_from(from, addr),
            longest_idle.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        );
        sent.expect("send");
        let status = status_line(&mut longest_idle).await;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "round {round}: the request was there before the connection had to go; got {status:?}"
        );
        idle.extend([longest_idle, newcomer]);
        close_and_wait_for_the_server(idle).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_has_begun_is_answered_although_its_connection_must_go() {
    install_limits();
    let (addr, _shutdown) = spawn_plaintext().await;
    let mut answered = 0;
    for round in 0..=u8::MAX {
        let from = address_of_round(round);
        let mut idle = idle_connections(from, addr, PER_IP_CAP).await;
        let mut longest_idle = idle.remove(0);
        let request = is_served(&mut longest_idle, "/counted");
        let newcomer = async {
            let mut sock = connect_from(from, addr).await;
            is_served(&mut sock, "/health").await;
            sock
        };
        let (served, newcomer) = tokio::join!(request, newcomer);
        answered += usize::from(served);
        idle.extend([longest_idle, newcomer]);
        close_and_wait_for_the_server(idle).await;
    }
    let begun = COUNTED.load(Ordering::SeqCst);
    assert_eq!(
        begun, answered,
        "the server cut a connection whose request had begun"
    );
    assert!(answered > 0, "no request reached the server");
}

fn generate_server_cert(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let key_pair = rcgen::KeyPair::generate().expect("keygen");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    let cert = params.self_signed(&key_pair).expect("self-sign");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write cert");
    std::fs::write(&key_path, key_pair.serialize_pem()).expect("write key");
    (cert_path, key_path)
}

#[tokio::test]
async fn a_stalled_tls_handshake_is_closed_after_the_handshake_timeout() {
    install_limits();
    let dir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path) = generate_server_cert(dir.path());
    let reloadable =
        hearth::protocol::tls::ReloadableTlsConfig::load(cert_path, key_path).expect("load tls");
    let server_config =
        hearth::protocol::tls::build_server_config(hearth::protocol::tls::TlsConfigParams {
            resolver: Arc::new(reloadable.resolver()),
            client_ca_path: None,
            require_client_cert: false,
            crl_paths: vec![],
            tls13_only: false,
        })
        .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        let _ = http::serve_tls_router(
            listener,
            health_app(),
            acceptor,
            shutdown_rx,
            Duration::from_secs(1),
        )
        .await;
    });

    let mut sock = connect_from(ATTACKER, addr).await;
    let closed_after = time_until_closed(&mut sock, TLS_HANDSHAKE_TIMEOUT * 4).await;
    let closed_after = closed_after.expect(
        "a connection that never started its TLS handshake was still open long after \
         operational.tls_handshake_timeout_secs",
    );
    assert!(
        closed_after >= TLS_HANDSHAKE_TIMEOUT / 2,
        "closed after {closed_after:?}, well before the handshake timeout"
    );
}
