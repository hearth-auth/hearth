use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hearth::protocol::http;
use hearth::protocol::tls::{build_server_config, ReloadableTlsConfig, TlsConfigParams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};

fn write_test_certs(dir: &std::path::Path) -> (Vec<u8>, PathBuf, PathBuf) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca keygen");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let ca_pem = ca_cert.pem().into_bytes();

    let server_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("server params");
    let server_key = rcgen::KeyPair::generate().expect("server keygen");
    let server_cert = server_params
        .signed_by(&server_key, &issuer)
        .expect("sign server cert");

    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");
    let mut cert_chain = server_cert.pem();
    cert_chain.push_str(&ca_cert.pem());
    std::fs::write(&cert_path, cert_chain).expect("write server cert");
    std::fs::write(&key_path, server_key.serialize_pem()).expect("write server key");

    (ca_pem, cert_path, key_path)
}

fn build_test_acceptor(cert_path: PathBuf, key_path: PathBuf) -> tokio_rustls::TlsAcceptor {
    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: None,
        require_client_cert: false,
        crl_paths: vec![],
        tls13_only: false,
    };
    let server_config = build_server_config(params).expect("build server config");
    tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
}

fn build_test_connector(ca_pem: &[u8]) -> tokio_rustls::TlsConnector {
    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::pem::PemObject::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<rustls_pki_types::CertificateDer<'static>>, _>>()
        .expect("parse CA certs")
    {
        root_store.add(cert).expect("add CA cert");
    }
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .expect("tls version config")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(client_config))
}

fn held_router(started: mpsc::Sender<()>, release: Arc<Notify>) -> axum::Router {
    axum::Router::new().route(
        "/slow",
        axum::routing::get(move || {
            let started = started.clone();
            let release = Arc::clone(&release);
            async move {
                let _ = started.send(()).await;
                release.notified().await;
                "done"
            }
        }),
    )
}

async fn send_slow_request(
    port: u16,
    connector: &tokio_rustls::TlsConnector,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect TCP");
    let server_name = rustls_pki_types::ServerName::try_from("localhost")
        .expect("server name")
        .to_owned();
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS handshake");

    tls.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request");
    tls.flush().await.expect("flush request");
    tls
}

#[tokio::test]
async fn tls_server_drains_inflight_request_on_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (ca_pem, cert_path, key_path) = write_test_certs(dir.path());
    let acceptor = build_test_acceptor(cert_path, key_path);
    let connector = build_test_connector(&ca_pem);

    let (started_tx, mut started_rx) = mpsc::channel::<()>(1);
    let release = Arc::new(Notify::new());
    let app = held_router(started_tx, Arc::clone(&release));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local addr").port();

    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server = tokio::spawn(async move {
        http::serve_tls_router(
            listener,
            app,
            acceptor,
            shutdown_rx,
            Duration::from_secs(10),
        )
        .await
    });

    let mut tls = send_slow_request(port, &connector).await;

    started_rx.recv().await.expect("handler must start");

    shutdown_tx.send(()).expect("signal shutdown");

    release.notify_one();

    let mut response = Vec::new();
    tls.read_to_end(&mut response)
        .await
        .expect("an in-flight request must complete during the drain");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "the drained request must get its full response; got: {}",
        text.lines().next().unwrap_or("<empty>")
    );
    assert!(
        text.ends_with("done"),
        "the response body must be complete; got: {text}"
    );

    let result = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server must return after the drain")
        .expect("server task must not panic");
    assert!(
        result.is_ok(),
        "a drain that completed must not report an error; got: {result:?}"
    );
}

#[tokio::test]
async fn tls_server_reports_a_drain_that_did_not_complete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (ca_pem, cert_path, key_path) = write_test_certs(dir.path());
    let acceptor = build_test_acceptor(cert_path, key_path);
    let connector = build_test_connector(&ca_pem);

    let (started_tx, mut started_rx) = mpsc::channel::<()>(1);
    let release = Arc::new(Notify::new());
    let app = held_router(started_tx, release);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local addr").port();

    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server = tokio::spawn(async move {
        http::serve_tls_router(
            listener,
            app,
            acceptor,
            shutdown_rx,
            Duration::from_millis(500),
        )
        .await
    });

    let _tls = send_slow_request(port, &connector).await;
    started_rx.recv().await.expect("handler must start");

    shutdown_tx.send(()).expect("signal shutdown");

    let result = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server must return once the deadline passes")
        .expect("server task must not panic");

    let err = result.expect_err("an incomplete drain must be reported as an error");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::TimedOut,
        "an incomplete drain must report TimedOut so the caller exits non-zero; got: {err}"
    );
}
