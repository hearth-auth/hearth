use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{error, info, warn};

use hearth::config::{Config, TlsMinVersionYaml};
use hearth::identity::IdentityEngine;
use hearth::protocol::http;
use hearth::protocol::tls::{
    build_reloadable_server_config, ReloadableClientVerifier, ReloadableTlsConfig, TlsConfigParams,
};
use hearth::rbac::RbacEngine;
use hearth::storage::StorageEngine;

use crate::cli::serve::{reload_config, shutdown_requested};

const CERTIFICATE_CHECK_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) fn build_tls_acceptor(
    config: &Config,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<TlsListenerParts, Box<dyn std::error::Error>> {
    let reloadable = ReloadableTlsConfig::load(cert_path.to_path_buf(), key_path.to_path_buf())
        .map_err(|e| format!("failed to load TLS certificates: {e}"))?;
    let params = TlsConfigParams {
        resolver: Arc::new(reloadable.resolver()),
        client_ca_path: config.server.tls_client_ca_path.clone(),
        require_client_cert: config.server.tls_require_client_cert,
        crl_paths: config.security.tls.crl_paths.clone(),
        tls13_only: config.security.tls.min_version == TlsMinVersionYaml::Tls13,
    };
    let (server_config, client_verifier) = build_reloadable_server_config(params)
        .map_err(|e| format!("failed to build TLS config: {e}"))?;
    Ok(TlsListenerParts {
        reloadable,
        client_verifier,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
    })
}

pub(crate) struct TlsListenerParts {
    pub(crate) reloadable: ReloadableTlsConfig,
    pub(crate) client_verifier: Option<Arc<ReloadableClientVerifier>>,
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
}

pub(crate) type RegistrySwap =
    Arc<hearth::core::SwapCell<hearth::rbac::registry::PermissionRegistry>>;

#[cfg(unix)]
async fn watch_certificate_files(certificate: &ReloadableTlsConfig) {
    let mut file_check = tokio::time::interval(CERTIFICATE_CHECK_INTERVAL);
    file_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        file_check.tick().await;
        if let Err(e) = certificate.reload_if_changed() {
            error!(error = %e, "TLS certificate files cannot be used, keeping old cert");
        }
    }
}

pub(crate) async fn run_serve_tls(
    addr: SocketAddr,
    config: &Config,
    app_router: axum::Router,
    tls: TlsListenerParts,
    shutdown_signal: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    identity_engine: Arc<dyn IdentityEngine>,
    rbac_engine: Arc<dyn RbacEngine>,
    storage: Arc<dyn StorageEngine>,
    permission_registry: RegistrySwap,
    reload_config_path: Option<PathBuf>,
    dev: bool,
    reload_notify: Arc<Notify>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let signal = shutdown_requested(shutdown_signal);
    tokio::spawn(async move {
        signal.await;
        drop(shutdown_tx);
    });

    let redirect_port = if config.server.port == 443 {
        80
    } else {
        config.server.port.saturating_sub(1)
    };
    let redirect_addr: SocketAddr = format!("{}:{redirect_port}", config.server.bind_address)
        .parse()
        .map_err(|e| format!("invalid redirect bind address: {e}"))?;
    let https_port = config.server.port;
    let mut redirect_shutdown_rx = shutdown_rx.clone();
    let redirect_listener = tokio::net::TcpListener::bind(redirect_addr)
        .await
        .map_err(|e| format!("failed to bind HTTP redirect listener on {redirect_addr}: {e}"))?;
    let redirect_handle = tokio::spawn(async move {
        let shutdown = async move {
            let _ = redirect_shutdown_rx.changed().await;
        };
        if let Err(e) = http::serve_redirect(redirect_listener, https_port, shutdown).await {
            warn!(error = %e, "HTTP redirect server failed");
        }
    });

    #[cfg(unix)]
    {
        let reloadable_clone = Arc::new(tls.reloadable);
        let client_verifier = tls.client_verifier;
        let engine = identity_engine;
        let rbac = rbac_engine;
        let registry = permission_registry;
        let cfg_path = reload_config_path;
        tokio::spawn(async move {
            let mut sig = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .expect("failed to register SIGHUP handler");
            let mut certificate_files = std::pin::pin!(watch_certificate_files(&reloadable_clone));
            loop {
                tokio::select! {
                    () = &mut certificate_files => return,
                    _sig = sig.recv() => {
                        info!("SIGHUP received, reloading TLS certificates and configuration");
                    }
                    () = reload_notify.notified() => {
                        info!("programmatic reload triggered, reloading configuration");
                    }
                }
                let reloadable = Arc::clone(&reloadable_clone);
                let verifier = client_verifier.clone();
                let reload = tokio::task::spawn_blocking(move || {
                    if let Err(e) = reloadable.reload() {
                        error!(error = %e, "TLS certificate reload failed, keeping old cert");
                    }
                    if let Some(verifier) = verifier {
                        if let Err(e) = verifier.reload() {
                            error!(error = %e, "mTLS CRL reload failed, keeping previous CRLs");
                        }
                    }
                });
                if let Err(e) = reload.await {
                    error!(error = %e, "TLS certificate reload stopped before it finished");
                }
                reload_config(&engine, &rbac, &storage, cfg_path.clone(), dev, &registry).await;
            }
        });
    }

    let drain_secs = config.operational.shutdown_timeout_secs;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let drain_outcome = http::serve_tls_router(
        listener,
        app_router,
        tls.acceptor,
        shutdown_rx,
        Duration::from_secs(drain_secs),
    )
    .await;

    let _ = redirect_handle.await;

    match drain_outcome {
        Ok(()) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Ok(true),
        Err(e) => Err(e.into()),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn write_new_pair(dir: &std::path::Path) -> (PathBuf, PathBuf) {
        let key = rcgen::KeyPair::generate().expect("key");
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("certificate");
        let paths = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&paths.0, certificate.pem()).expect("write certificate");
        std::fs::write(&paths.1, key.serialize_pem()).expect("write key");
        paths
    }

    #[tokio::test(start_paused = true)]
    async fn new_certificate_files_are_in_use_after_a_minute() {
        let dir = tempfile::tempdir().expect("directory");
        let (cert, key) = write_new_pair(dir.path());
        let served = ReloadableTlsConfig::load(cert, key).expect("load");
        let mut watch = std::pin::pin!(watch_certificate_files(&served));
        let seconds = Duration::from_secs;

        for (name, waits) in [("first", 30), ("second", 60)] {
            tokio::time::timeout(seconds(waits), &mut watch)
                .await
                .expect_err("the watch goes on");
            write_new_pair(dir.path());
            tokio::time::timeout(seconds(61), &mut watch)
                .await
                .expect_err("the watch goes on");
            assert!(
                !served.reload_if_changed().expect("readable files"),
                "the {name} new certificate is not in use after a minute"
            );
        }
    }
}
