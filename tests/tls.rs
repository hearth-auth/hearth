use std::path::{Path, PathBuf};
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::Clock;
use hearth::core::SystemClock;
use hearth::identity::{CredentialConfig, EmbeddedIdentityEngine, IdentityConfig};
use hearth::protocol::http::{self, AppState};
use hearth::protocol::tls::{
    build_reloadable_server_config, build_server_config, ReloadableTlsConfig, TlsConfigParams,
};
use hearth::rbac::EmbeddedRbacEngine;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch};

fn test_app_state(temp_dir: &Path) -> Arc<AppState> {
    let config = StorageConfig::dev(temp_dir.to_path_buf());
    let engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(SystemClock) as Arc<dyn hearth::core::Clock>;
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit_engine = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity_engine = EmbeddedIdentityEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        identity_config,
        Arc::clone(&audit_engine),
    )
    .expect("identity engine");
    let authz_engine = EmbeddedRbacEngine::new(
        Arc::clone(&engine) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    );

    Arc::new(AppState::new(
        Arc::new(identity_engine),
        Arc::new(authz_engine),
        audit_engine,
        Arc::clone(&clock),
    ))
}

fn generate_server_certs(
    dir: &Path,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    rcgen::Certificate,
    rcgen::KeyPair,
) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("ca keygen");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");

    let ca_cert_path = dir.join("ca.pem");
    std::fs::write(&ca_cert_path, ca_cert.pem()).expect("write ca cert");

    let server_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("server params");
    let server_key = rcgen::KeyPair::generate().expect("server keygen");
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("sign server cert");

    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server-key.pem");

    let mut cert_chain = server_cert.pem();
    cert_chain.push_str(&ca_cert.pem());
    std::fs::write(&cert_path, cert_chain).expect("write server cert");
    std::fs::write(&key_path, server_key.serialize_pem()).expect("write server key");

    (ca_cert_path, cert_path, key_path, ca_cert, ca_key)
}

fn generate_client_cert(
    dir: &Path,
    ca_cert: &rcgen::Certificate,
    ca_key: &rcgen::KeyPair,
) -> (PathBuf, PathBuf) {
    let client_params =
        rcgen::CertificateParams::new(vec!["client".to_string()]).expect("client params");
    let client_key = rcgen::KeyPair::generate().expect("client keygen");
    let client_cert = client_params
        .signed_by(&client_key, ca_cert, ca_key)
        .expect("sign client cert");

    let cert_path = dir.join("client.pem");
    let key_path = dir.join("client-key.pem");
    std::fs::write(&cert_path, client_cert.pem()).expect("write client cert");
    std::fs::write(&key_path, client_key.serialize_pem()).expect("write client key");

    (cert_path, key_path)
}

#[tokio::test]
async fn https_endpoint_serves_valid_tls() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_app_state(temp_dir.path());

    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (ca_cert_path, cert_path, key_path, _ca_cert, _ca_key) =
        generate_server_certs(cert_dir.path());

    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: None,
        require_client_cert: false,
        crl_paths: vec![],
        tls13_only: false,
    };
    let server_config = build_server_config(params).expect("build server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let local_addr = listener.local_addr().expect("local addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(());

    let server_handle = tokio::spawn(async move {
        http::serve_tls(
            listener,
            state,
            acceptor,
            shutdown_rx,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("serve_tls");
    });

    let ca_pem = std::fs::read(&ca_cert_path).expect("read CA cert");
    let ca_cert_reqwest = reqwest::Certificate::from_pem(&ca_pem).expect("parse CA cert");

    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert_reqwest)
        .build()
        .expect("build reqwest client");

    let url = format!("https://localhost:{}/health", local_addr.port());
    let resp = client.get(&url).send().await.expect("GET /health");

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("parse JSON");
    assert_eq!(body["status"], "ok");

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}

#[tokio::test]
async fn http_to_https_redirect() {
    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect");
    let local_addr = redirect_listener.local_addr().expect("local addr");

    let https_port = 8443;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let shutdown_signal = async move {
        let _ = shutdown_rx.await;
    };

    let server_handle = tokio::spawn(async move {
        http::serve_redirect(redirect_listener, https_port, shutdown_signal)
            .await
            .expect("serve_redirect");
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build client");

    let url = format!("http://127.0.0.1:{}/some/path?q=1", local_addr.port());
    let resp = client.get(&url).send().await.expect("GET redirect");

    assert_eq!(resp.status(), 301, "should be 301 Moved Permanently");
    let location = resp
        .headers()
        .get("location")
        .expect("Location header")
        .to_str()
        .expect("Location as str");

    assert_eq!(
        location,
        format!("https://127.0.0.1:{https_port}/some/path?q=1"),
        "should redirect to HTTPS with correct port, path, and query"
    );

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}

#[tokio::test]
async fn mtls_valid_client_cert_succeeds() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_app_state(temp_dir.path());

    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (ca_cert_path, cert_path, key_path, ca_cert, ca_key) =
        generate_server_certs(cert_dir.path());

    let (client_cert_path, client_key_path) =
        generate_client_cert(cert_dir.path(), &ca_cert, &ca_key);

    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: Some(ca_cert_path.clone()),
        require_client_cert: true,
        crl_paths: vec![],
        tls13_only: false,
    };
    let server_config = build_server_config(params).expect("build mTLS server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let local_addr = listener.local_addr().expect("local addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(());

    let server_handle = tokio::spawn(async move {
        http::serve_tls(
            listener,
            state,
            acceptor,
            shutdown_rx,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("serve_tls");
    });

    let ca_pem = std::fs::read(&ca_cert_path).expect("read CA cert");
    let ca_cert_reqwest = reqwest::Certificate::from_pem(&ca_pem).expect("parse CA cert");

    let client_cert_pem = std::fs::read_to_string(&client_cert_path).expect("read client cert");
    let client_key_pem = std::fs::read_to_string(&client_key_path).expect("read client key");
    let mut identity_pem = client_cert_pem.into_bytes();
    identity_pem.extend_from_slice(client_key_pem.as_bytes());
    let identity = reqwest::Identity::from_pem(&identity_pem).expect("parse identity");

    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert_reqwest)
        .identity(identity)
        .build()
        .expect("build reqwest client with mTLS");

    let url = format!("https://localhost:{}/health", local_addr.port());
    let resp = client
        .get(&url)
        .send()
        .await
        .expect("GET /health with client cert");
    assert_eq!(resp.status(), 200, "mTLS request should succeed");

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}

#[tokio::test]
async fn mtls_missing_client_cert_rejected() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_app_state(temp_dir.path());

    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (ca_cert_path, cert_path, key_path, _ca_cert, _ca_key) =
        generate_server_certs(cert_dir.path());

    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: Some(ca_cert_path.clone()),
        require_client_cert: true,
        crl_paths: vec![],
        tls13_only: false,
    };
    let server_config = build_server_config(params).expect("build mTLS server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let local_addr = listener.local_addr().expect("local addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(());

    let server_handle = tokio::spawn(async move {
        http::serve_tls(
            listener,
            state,
            acceptor,
            shutdown_rx,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("serve_tls");
    });

    let ca_pem = std::fs::read(&ca_cert_path).expect("read CA cert");
    let ca_cert_reqwest = reqwest::Certificate::from_pem(&ca_pem).expect("parse CA cert");

    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert_reqwest)
        .build()
        .expect("build reqwest client without client cert");

    let url = format!("https://localhost:{}/health", local_addr.port());
    let result = client.get(&url).send().await;

    let err = result.expect_err("request without client cert should fail");
    assert!(
        err.status().is_none(),
        "mTLS rejection must not produce an HTTP status (pre-HTTP TLS rejection), got: {err}"
    );

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}

#[tokio::test]
async fn tls_downgrade_prevention_rejects_tls10() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_app_state(temp_dir.path());

    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (_ca_cert_path, cert_path, key_path, _ca_cert, _ca_key) =
        generate_server_certs(cert_dir.path());

    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: None,
        require_client_cert: false,
        crl_paths: vec![],
        tls13_only: false,
    };
    let server_config = build_server_config(params).expect("build server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let local_addr = listener.local_addr().expect("local addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(());

    let server_handle = tokio::spawn(async move {
        http::serve_tls(
            listener,
            state,
            acceptor,
            shutdown_rx,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("serve_tls");
    });

    #[rustfmt::skip]
    let client_hello: Vec<u8> = vec![
        0x16,
        0x03, 0x01,
        0x00, 0x31,
        0x01,
        0x00, 0x00, 0x2d,
        0x03, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
        0x00, 0x04,
        0x00, 0x0a,
        0x00, 0x2f,
        0x01, 0x00,
    ];

    let mut stream = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("TCP connect");
    stream
        .write_all(&client_hello)
        .await
        .expect("write ClientHello");
    stream.flush().await.expect("flush");

    stream.shutdown().await.ok();

    let mut buf = vec![0u8; 256];
    let result =
        tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf)).await;

    match result {
        Ok(Ok(n)) if n > 0 => {
            assert_eq!(buf[0], 0x15, "expected TLS alert, got: {:02x}", buf[0]);
        }
        _ => {}
    }

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}

#[tokio::test]
async fn tls13_only_rejects_tls12_client() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_app_state(temp_dir.path());

    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (ca_cert_path, cert_path, key_path, _ca_cert, _ca_key) =
        generate_server_certs(cert_dir.path());

    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: None,
        require_client_cert: false,
        crl_paths: vec![],
        tls13_only: true,
    };
    let server_config = build_server_config(params).expect("build tls13-only server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let local_addr = listener.local_addr().expect("local addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server_handle = tokio::spawn(async move {
        http::serve_tls(
            listener,
            state,
            acceptor,
            shutdown_rx,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("serve_tls");
    });

    let ca_pem = std::fs::read(&ca_cert_path).expect("read CA cert");
    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::pem::PemObject::pem_slice_iter(ca_pem.as_slice())
        .collect::<Result<Vec<rustls_pki_types::CertificateDer<'static>>, _>>()
        .expect("parse CA certs")
    {
        root_store.add(cert).expect("add CA cert");
    }
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .expect("TLS 1.2 client config")
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("TCP connect");
    let server_name = rustls_pki_types::ServerName::try_from("localhost")
        .expect("server name")
        .to_owned();
    let result = connector.connect(server_name, stream).await;

    assert!(
        result.is_err(),
        "TLS 1.2 client must be rejected by a tls13-only server"
    );

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}

fn agreed_key_exchange(
    client_offers: rustls::NamedGroup,
) -> Result<rustls::NamedGroup, rustls::Error> {
    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (_, cert_path, key_path, ca_cert, _) = generate_server_certs(cert_dir.path());
    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let server_config = build_server_config(TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: None,
        require_client_cert: false,
        crl_paths: vec![],
        tls13_only: false,
    })
    .expect("server config");

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == client_offers);
    assert_eq!(
        provider.kx_groups.len(),
        1,
        "the client knows {client_offers:?}"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add CA cert");
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let name = rustls_pki_types::ServerName::try_from("localhost").expect("server name");
    let mut client = rustls::ClientConnection::new(Arc::new(client_config), name).expect("client");
    let mut server = rustls::ServerConnection::new(Arc::new(server_config)).expect("server");
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).expect("client writes");
        server.read_tls(&mut wire.as_slice()).expect("server reads");
        server.process_new_packets()?;
        wire.clear();
        server.write_tls(&mut wire).expect("server writes");
        client.read_tls(&mut wire.as_slice()).expect("client reads");
        client.process_new_packets()?;
    }
    Ok(server
        .negotiated_key_exchange_group()
        .expect("an agreed group")
        .name())
}

#[test]
fn a_connection_can_use_a_key_exchange_that_is_safe_from_quantum_computers() {
    use rustls::NamedGroup::X25519MLKEM768;
    assert_eq!(agreed_key_exchange(X25519MLKEM768), Ok(X25519MLKEM768));
}

#[test]
fn a_client_without_post_quantum_support_still_connects() {
    use rustls::NamedGroup::{secp256r1, X25519};
    for group in [X25519, secp256r1] {
        assert_eq!(agreed_key_exchange(group), Ok(group));
    }
}

#[test]
fn outgoing_connections_offer_the_post_quantum_key_exchange_first() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    assert_eq!(
        provider.kx_groups[0].name(),
        rustls::NamedGroup::X25519MLKEM768
    );
}

const CRL_CLIENT_SERIAL: u64 = 0x4242;

fn write_crl(
    path: &Path,
    ca_cert: &rcgen::Certificate,
    ca_key: &rcgen::KeyPair,
    crl_number: u64,
    revoked: &[u64],
) {
    let now = time::OffsetDateTime::from_unix_timestamp(SystemClock.now().as_secs())
        .expect("the system clock is in range");
    let params = rcgen::CertificateRevocationListParams {
        this_update: now - time::Duration::minutes(1),
        next_update: now + time::Duration::days(1),
        crl_number: rcgen::SerialNumber::from(crl_number),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(*serial),
                revocation_time: now - time::Duration::minutes(1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    let crl = params.signed_by(ca_cert, ca_key).expect("sign CRL");
    std::fs::write(path, crl.pem().expect("CRL PEM")).expect("write CRL");
}

async fn mtls_get_health(
    port: u16,
    ca_pem: &[u8],
    identity_pem: &[u8],
) -> Result<reqwest::StatusCode, reqwest::Error> {
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem).expect("CA"))
        .identity(reqwest::Identity::from_pem(identity_pem).expect("identity"))
        .build()
        .expect("mTLS client");
    client
        .get(format!("https://localhost:{port}/health"))
        .send()
        .await
        .map(|r| r.status())
}

#[tokio::test]
async fn mtls_crl_reload_refuses_newly_revoked_client_cert() {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let state = test_app_state(temp_dir.path());

    let cert_dir = tempfile::tempdir().expect("cert dir");
    let (ca_cert_path, cert_path, key_path, ca_cert, ca_key) =
        generate_server_certs(cert_dir.path());

    let mut client_params =
        rcgen::CertificateParams::new(vec!["client".to_string()]).expect("client params");
    client_params.serial_number = Some(rcgen::SerialNumber::from(CRL_CLIENT_SERIAL));
    let client_key = rcgen::KeyPair::generate().expect("client keygen");
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .expect("sign client cert");
    let mut identity_pem = client_cert.pem().into_bytes();
    identity_pem.extend_from_slice(client_key.serialize_pem().as_bytes());

    let crl_path = cert_dir.path().join("clients.crl.pem");
    write_crl(&crl_path, &ca_cert, &ca_key, 1, &[0x01]);

    let tls_config = ReloadableTlsConfig::load(cert_path, key_path).expect("load TLS config");
    let params = TlsConfigParams {
        resolver: Arc::new(tls_config.resolver()),
        client_ca_path: Some(ca_cert_path.clone()),
        require_client_cert: true,
        crl_paths: vec![crl_path.clone()],
        tls13_only: false,
    };
    let (server_config, client_verifier) =
        build_reloadable_server_config(params).expect("build mTLS server config");
    let client_verifier = client_verifier.expect("mTLS config has a reloadable client verifier");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let (shutdown_tx, shutdown_rx) = watch::channel(());
    let server_handle = tokio::spawn(async move {
        http::serve_tls(
            listener,
            state,
            acceptor,
            shutdown_rx,
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("serve_tls");
    });
    let ca_pem = std::fs::read(&ca_cert_path).expect("read CA cert");

    let before = mtls_get_health(port, &ca_pem, &identity_pem)
        .await
        .expect("a certificate absent from the CRL must be accepted");
    assert_eq!(before, reqwest::StatusCode::OK);

    std::fs::write(&crl_path, b"not a CRL").expect("corrupt CRL");
    let err = client_verifier
        .reload()
        .expect_err("a malformed CRL must fail the reload");
    assert!(
        matches!(err, hearth::protocol::tls::TlsError::CrlLoad { .. }),
        "expected CrlLoad, got {err}"
    );
    let kept = mtls_get_health(port, &ca_pem, &identity_pem)
        .await
        .expect("a failed reload must keep the previous verifier serving");
    assert_eq!(kept, reqwest::StatusCode::OK);

    write_crl(&crl_path, &ca_cert, &ca_key, 2, &[0x01, CRL_CLIENT_SERIAL]);
    client_verifier.reload().expect("reload the updated CRL");

    let err = mtls_get_health(port, &ca_pem, &identity_pem)
        .await
        .expect_err("a certificate revoked after startup must be refused after reload");
    assert!(
        err.status().is_none(),
        "revocation must fail the TLS handshake, not produce an HTTP status: {err}"
    );

    drop(shutdown_tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
}
