use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::Router;
use hyper::service::Service as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;
use tracing::{debug, error, warn};

use super::activity::{Quiet, Request};
use super::conn_guard::{ClientDeadlines, LastAnswer};
use super::limits::{
    apply_request_timeout, connection_gate, per_ip_limiter, server_limits, ConnectionGate,
    ServerLimits,
};
use super::state::AppState;

const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

const MAKE_ROOM_LIMIT: Duration = Duration::from_secs(5);

pub async fn serve(
    addr: SocketAddr,
    state: Arc<AppState>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    serve_router(addr, super::router(state), shutdown).await
}

pub async fn serve_router(
    addr: SocketAddr,
    app: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    serve_router_on(listener, app, shutdown).await
}

pub async fn serve_router_on(
    listener: TcpListener,
    app: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let local_addr = listener.local_addr()?;
    let limits = server_limits();

    info!(
        %local_addr,
        request_timeout_secs = limits.request_timeout.as_secs(),
        max_connections = limits.max_connections,
        max_connections_per_ip = limits.max_connections_per_ip,
        header_read_timeout_secs = limits.header_read_timeout.as_secs(),
        "HTTP server listening"
    );

    let app = apply_request_timeout(app);
    let connections = watch::Sender::new(());
    accept_until(
        &listener,
        &app,
        None,
        &connection_gate(),
        &connections,
        shutdown,
    )
    .await;
    info!("HTTP server shutting down, draining in-flight requests");

    drain(&connections).await;
    info!("HTTP server drained all in-flight requests");
    Ok(())
}

pub async fn serve_tls(
    listener: TcpListener,
    state: Arc<AppState>,
    tls_acceptor: tokio_rustls::TlsAcceptor,
    shutdown: tokio::sync::watch::Receiver<()>,
    drain_timeout: Duration,
) -> Result<(), std::io::Error> {
    serve_tls_router(
        listener,
        super::router(state),
        tls_acceptor,
        shutdown,
        drain_timeout,
    )
    .await
}

pub async fn serve_tls_router(
    listener: TcpListener,
    app: Router,
    tls_acceptor: tokio_rustls::TlsAcceptor,
    shutdown: tokio::sync::watch::Receiver<()>,
    drain_timeout: Duration,
) -> Result<(), std::io::Error> {
    let local_addr = listener.local_addr()?;
    let limits = server_limits();

    info!(
        %local_addr,
        request_timeout_secs = limits.request_timeout.as_secs(),
        max_connections = limits.max_connections,
        max_connections_per_ip = limits.max_connections_per_ip,
        header_read_timeout_secs = limits.header_read_timeout.as_secs(),
        tls_handshake_timeout_secs = limits.tls_handshake_timeout.as_secs(),
        "HTTPS server listening"
    );

    let app = apply_request_timeout(app);
    let connections = watch::Sender::new(());

    let mut shutdown_rx = shutdown;
    accept_until(
        &listener,
        &app,
        Some(&tls_acceptor),
        &connection_gate(),
        &connections,
        async move {
            let _ = shutdown_rx.changed().await;
        },
    )
    .await;
    info!(
        drain_deadline_secs = drain_timeout.as_secs(),
        "HTTPS server shutting down, draining in-flight requests"
    );

    tokio::select! {
        () = drain(&connections) => {
            info!("HTTPS server drained all in-flight requests");
            Ok(())
        }
        () = tokio::time::sleep(drain_timeout) => {
            warn!(
                drain_deadline_secs = drain_timeout.as_secs(),
                "HTTPS graceful drain deadline exceeded, forcing shutdown"
            );
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTPS graceful drain did not complete within the shutdown timeout",
            ))
        }
    }
}

async fn accept_until(
    listener: &TcpListener,
    app: &Router,
    tls: Option<&tokio_rustls::TlsAcceptor>,
    gate: &Arc<ConnectionGate>,
    connections: &watch::Sender<()>,
    shutdown: impl Future<Output = ()>,
) {
    let limits = server_limits();
    let per_ip = per_ip_limiter();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        tokio::select! {
            result = listener.accept() => {
                let (stream, peer_addr) = match result {
                    Ok(conn) => conn,
                    Err(e) => {
                        error!(error = %e, "failed to accept TCP connection");
                        continue;
                    }
                };

                prepare_accepted(&stream);

                let Some(ip_guard) = per_ip.try_acquire(peer_addr.ip()) else {
                    drop(stream);
                    continue;
                };

                let app = app.clone();
                let gate = Arc::clone(gate);
                let tls = tls.cloned();
                let limits = limits.clone();
                let closing = connections.subscribe();

                tokio::spawn(async move {
                    let answer = ip_guard.answer();
                    let Some(_permit) = gate.admit().await else {
                        debug!(
                            peer = %peer_addr,
                            "refusing connection: operational.max_connections + \
                             operational.queue_depth exhausted"
                        );
                        drop(stream);
                        return;
                    };

                    let Some(acceptor) = tls else {
                        serve_connection(stream, peer_addr, app, &limits, closing, answer).await;
                        return;
                    };
                    let tls_stream = match tokio::time::timeout(
                        limits.tls_handshake_timeout,
                        acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            debug!(peer = %peer_addr, error = %e, "TLS handshake failed");
                            return;
                        }
                        Err(_elapsed) => {
                            debug!(
                                peer = %peer_addr,
                                "TLS handshake exceeded operational.tls_handshake_timeout_secs"
                            );
                            return;
                        }
                    };
                    serve_connection(tls_stream, peer_addr, app, &limits, closing, answer).await;
                });
            }
            () = &mut shutdown => break,
        }
    }
}

fn prepare_accepted(stream: &tokio::net::TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        debug!(error = %e, "could not set TCP_NODELAY on an accepted connection");
    }
}

async fn serve_connection<IO>(
    io: IO,
    peer_addr: SocketAddr,
    app: Router,
    limits: &ServerLimits,
    mut closing: watch::Receiver<()>,
    answer: Arc<LastAnswer>,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = hyper_util::rt::TokioIo::new(ClientDeadlines::new(
        io,
        limits.header_read_timeout,
        limits.request_timeout,
        Arc::clone(&answer),
    ));
    let app = hyper_util::service::TowerToHyperService::new(tower::Layer::layer(
        &(
            axum::Extension(ConnectInfo::<SocketAddr>(peer_addr)),
            axum::Extension(Arc::clone(&answer)),
        ),
        app,
    ));
    let of_connection = Arc::clone(&answer);
    let service = hyper::service::service_fn(move |request| {
        let tracked = Request::begin(&of_connection);
        let response = app.call(request);
        async move { Ok::<_, Infallible>(response.await?.map(|body| tracked.answer(body))) }
    });

    let builder = connection_builder(limits);
    let mut connection = std::pin::pin!(builder.serve_connection(io, service));
    let write_limit = limits.request_timeout;
    let mut last_wait = None;
    answer.activity.set_ready();
    loop {
        let mut wait = write_limit;
        let quiet = answer.quiet(last_wait.unwrap_or(limits.idle_timeout), write_limit);
        tokio::select! {
            biased;
            result = connection.as_mut() => {
                if let Err(e) = result {
                    debug!(peer = %peer_addr, error = %e, "connection error");
                }
                return;
            }
            _ = closing.changed(), if last_wait.is_none() => {}
            () = answer.activity.asked_to_make_room() => {
                debug!(peer = %peer_addr, "closing an idle connection for a new one of its address");
                wait = MAKE_ROOM_LIMIT;
            }
            quiet = quiet => {
                if let Quiet::ClientStalled(limit) = quiet {
                    answer.log_cut(limit);
                    return;
                }
                if last_wait.is_some() {
                    debug!(peer = %peer_addr, "connection closed: it did not end when asked to");
                    return;
                }
            }
        }
        connection.as_mut().graceful_shutdown();
        answer.activity.touch();
        last_wait = Some(wait);
    }
}

async fn drain(connections: &watch::Sender<()>) {
    connections.send_replace(());
    connections.closed().await;
}

fn connection_builder(
    limits: &ServerLimits,
) -> hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor> {
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(None);
    builder
        .http2()
        .timer(hyper_util::rt::TokioTimer::new())
        .max_concurrent_streams(limits.http2_max_concurrent_streams)
        .max_pending_accept_reset_streams(Some(limits.http2_max_pending_reset_streams))
        .keep_alive_interval(limits.http2_keepalive_interval)
        .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT);
    builder
}

pub async fn serve_redirect(
    listener: TcpListener,
    https_port: u16,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let app = Router::new().fallback(move |req: axum::extract::Request| async move {
        let host = req
            .headers()
            .get(axum::http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("localhost");

        let hostname = host.split(':').next().unwrap_or(host);
        let path = req.uri().path();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();

        let location = if https_port == 443 {
            format!("https://{hostname}{path}{query}")
        } else {
            format!("https://{hostname}:{https_port}{path}{query}")
        };

        (
            StatusCode::MOVED_PERMANENTLY,
            [(axum::http::header::LOCATION, location)],
        )
    });

    let local_addr = listener.local_addr()?;
    info!(%local_addr, "HTTP→HTTPS redirect server listening");

    let limits = server_limits();
    let gate = Arc::new(ConnectionGate::new(
        limits.max_connections,
        limits.queue_depth,
    ));
    let connections = watch::Sender::new(());
    accept_until(&listener, &app, None, &gate, &connections, shutdown).await;
    drain(&connections).await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_accepted_connection_turns_off_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let _client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (stream, _) = listener.accept().await.expect("accept");
        assert!(
            !stream.nodelay().expect("read TCP_NODELAY"),
            "precondition: a new socket starts with Nagle's algorithm on"
        );

        prepare_accepted(&stream);

        assert!(
            stream.nodelay().expect("read TCP_NODELAY"),
            "an accepted connection must set TCP_NODELAY"
        );
    }
}
