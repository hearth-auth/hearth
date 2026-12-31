use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{error, info, warn};

use hearth::config::reconcile::ReloadAnswer;
use hearth::config::RestartSettings;
use hearth::protocol::{http, web};

#[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
use crate::cli::alloc::jemalloc_stats;
#[cfg(all(
    feature = "heap-profile",
    not(any(target_env = "msvc", hearth_system_allocator))
))]
use crate::cli::alloc::start_heap_profile_dumps;
use crate::cli::alloc::ArenaCap;
use crate::cli::alloc::MALLOC_ARENA_CAP;
#[cfg(test)]
use crate::cli::args::{Cli, ClusterAction, Commands};
use crate::cli::config_cmd::config_validation_report;
use crate::cli::config_cmd::effective_config_path;
use crate::cli::config_cmd::load_config;
use crate::cli::config_cmd::Reloader;
use crate::cli::email::email_transport_label;
use crate::cli::startup_panel::collect_storage_stats;
use crate::cli::startup_panel::dev_endpoints_missing_notice;
use crate::cli::startup_panel::print_startup_panel;
use crate::cli::startup_panel::StartupStats;
use crate::cli::tls::build_tls_acceptor;
use crate::cli::tls::run_serve_tls;
use crate::report_startup_fatal;
use hearth::webhook::dispatcher::DeliveringNode;

pub(crate) use cluster_file::{not_applied, ClusterFile};

const CLUSTER_FILE_INTERVAL: Duration = Duration::from_secs(2);

const LONGEST_STEP_DOWN: Duration = Duration::from_secs(5);

mod background;
mod cluster_file;
mod guards;
mod identity;
pub(crate) mod reconcile;
mod router;
mod setup;
mod storage;

#[cfg(unix)]
pub(crate) use setup::server_data_dir;

pub(super) type ShutdownSignal = tokio::sync::watch::Receiver<Option<tokio::time::Instant>>;

fn split_bind_override(bind: &str) -> (String, Option<u16>) {
    match bind.parse::<SocketAddr>() {
        Ok(sock) => (sock.ip().to_string(), Some(sock.port())),
        Err(_) => (bind.to_string(), None),
    }
}

const DEV_MODE_BANNER: &str = "DEV MODE ACTIVE — security reductions in effect: \
     (1) Argon2 parameters weakened to fast_for_testing (256 KiB / 1 iter); \
     (2) CSRF cookie enforcement bypassed on pre-auth forms; \
     (3) the first-run setup URL is logged with its full setup token. \
     DO NOT expose this server on a non-loopback address.";

fn report_refused_file(dev: bool, config_path: Option<&std::path::Path>) {
    let Some(path) = effective_config_path(config_path) else {
        return;
    };
    if let Err(report) = config_validation_report(&path, dev) {
        report_startup_fatal(report.trim_end());
    }
}

pub(crate) async fn run_serve(
    dev: bool,
    config_path: Option<PathBuf>,
    port_override: Option<u16>,
    bind_override: Option<String>,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = load_config(dev, config_path.as_deref())
        .inspect_err(|_| report_refused_file(dev, config_path.as_deref()))?;
    let serve_start = std::time::Instant::now();

    apply_serve_overrides(
        &mut config,
        port_override,
        bind_override.as_deref(),
        verbose,
    );
    report_env_config_warnings(&config);

    config.observability.dev_mode = config.dev_mode;
    let _tracing_guard = hearth::telemetry::init(&config.observability);

    log_startup_notices(&config);
    check_admin_css()?;

    let (shutdown_signal_tx, shutdown_signal_rx) =
        tokio::sync::watch::channel::<Option<tokio::time::Instant>>(None);
    let running = effective_config_path(config_path.as_deref())
        .map(|path| RestartSettings::read(&path))
        .unwrap_or_default();
    let (peer_stop_tx, peer_stop_rx) = tokio::sync::watch::channel(None);
    let node = storage::open_storage(&config, &running, &peer_stop_rx).await?;

    let joined = || node.cluster.joined();
    let add_command = config
        .cluster
        .as_ref()
        .filter(|c| c.join_existing)
        .map(join_add_command);
    let (mut engines, events) = tokio::select! {
        loaded = identity::load_identity(&config, &node, &joined, add_command.as_deref()) => loaded?,
        reason = node.cluster.must_end() => return Err(reason.into()),
    };

    let onboarding = setup::prepare_onboarding(&mut config, &node, &engines)?;

    let cluster_file = ClusterFile::open(&config, &node, config_path.as_deref())?;
    let reconciled =
        reconcile::reconcile_config(&config, &node, &mut engines, verbose, cluster_file.as_ref())
            .await?;

    let audit_chain =
        background::start_background_tasks(&config, &node, &engines, events, &shutdown_signal_rx);

    let guards = guards::build_guards(&config)?;

    let rate_limiters_disabled = guards.load_test_unthrottled;
    let protocol = router::build_router(
        &config,
        config_path.as_deref(),
        &node,
        &engines,
        &audit_chain,
        reconciled,
        guards,
        &onboarding,
    )?;

    let (wh_shutdown_tx, wh_shutdown_rx) = tokio::sync::watch::channel(());
    spawn_webhook_dispatcher(
        Arc::clone(&audit_chain.webhook_engine),
        Arc::clone(&node.clock),
        delivering_node(&node.cluster),
        audit_chain.webhook_rx,
        wh_shutdown_rx,
    );

    let tls = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            Some(build_tls_acceptor(&config, cert_path, key_path)?)
        }
        _ => None,
    };

    let pid_file_path = onboarding.data_dir.join("hearth.pid");
    std::fs::write(&pid_file_path, std::process::id().to_string())
        .unwrap_or_else(|e| warn!(error = %e, "failed to write PID file"));

    if config.observability.log_format != "json" {
        print_serve_panel(
            &config,
            dev,
            &protocol,
            &onboarding,
            serve_start,
            rate_limiters_disabled,
        );
    }

    drop(node.start_up_reads);

    let drain_secs = config.operational.shutdown_timeout_secs;
    let core_stop = drain_on_signal_or_end(shutdown_signal_tx, drain_secs, &node.cluster);
    let stepped_down = step_down_on_signal(&node.cluster, &shutdown_signal_rx, drain_secs);

    let reloader = reloader_for(&engines, &protocol, &onboarding, dev, cluster_file, running);
    let mut drain_incomplete =
        serve_until_shutdown(&config, protocol, reloader, tls, &shutdown_signal_rx).await?;

    if let Err(e) = stepped_down.await {
        error!(error = %e, "the step-down before the stop ended early");
    }
    let _ = peer_stop_tx.send(Some(tokio::time::Instant::now()));
    drain_incomplete |=
        !drain_peer_listeners(node.raft_server, &shutdown_signal_rx, drain_secs).await;
    node.cluster.shutdown().await;

    let _ = wh_shutdown_tx.send(());

    flush_memtable_on_shutdown(node.storage.as_ref());

    let _ = std::fs::remove_file(&pid_file_path);

    result_of_the_stop(core_stop, drain_incomplete)
}

fn result_of_the_stop(
    mut core_stop: tokio::sync::oneshot::Receiver<String>,
    drain_incomplete: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(reason) = core_stop.try_recv() {
        return Err(reason.into());
    }

    if drain_incomplete {
        error!("Hearth server stopped with an incomplete drain");
        return Err("graceful drain did not complete within the shutdown timeout".into());
    }

    info!("Hearth server stopped");
    Ok(())
}

fn reloader_for(
    engines: &identity::Engines<'_>,
    protocol: &router::Protocol,
    onboarding: &setup::Onboarding,
    dev: bool,
    cluster: Option<ClusterFile>,
    running: RestartSettings,
) -> Arc<Reloader> {
    let path = protocol.reload_config_path.clone();
    Arc::new(Reloader {
        engine: Arc::clone(&engines.identity),
        rbac: Arc::clone(&engines.rbac),
        running,
        config_path: path,
        dev,
        cluster,
        status: Arc::clone(&protocol.config_status),
        backup_tokens: Arc::clone(&protocol.backup_tokens),
        answer_file: onboarding.data_dir.join(ReloadAnswer::FILE),
    })
}

fn spawn_shutdown_listener(
    shutdown_signal_tx: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
    drain_secs: u64,
    must_end: impl std::future::Future<Output = ()> + Send + 'static,
) {
    let shutdown_signal = install_shutdown_signal();
    tokio::spawn(async move {
        let cause = tokio::select! {
            () = shutdown_signal => "shutdown signal received",
            () = must_end => "this node cannot go on in its cluster",
        };
        info!(
            drain_deadline_secs = drain_secs,
            "{cause}, draining in-flight requests on every listener"
        );
        let _ = shutdown_signal_tx.send(Some(tokio::time::Instant::now()));
    });
}

fn drain_on_signal_or_end(
    shutdown_signal_tx: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
    drain_secs: u64,
    cluster: &Arc<hearth::cluster::ClusterEngine>,
) -> tokio::sync::oneshot::Receiver<String> {
    let (cluster, (reason_tx, reason_rx)) = (Arc::clone(cluster), tokio::sync::oneshot::channel());
    spawn_shutdown_listener(shutdown_signal_tx, drain_secs, async move {
        let _ = reason_tx.send(cluster.must_end().await);
    });
    reason_rx
}

fn step_down_on_signal(
    cluster: &Arc<hearth::cluster::ClusterEngine>,
    shutdown_signal_rx: &ShutdownSignal,
    drain_secs: u64,
) -> tokio::task::JoinHandle<()> {
    let wait = LONGEST_STEP_DOWN.min(Duration::from_secs(drain_secs) / 2);
    let (cluster, signal) = (Arc::clone(cluster), shutdown_signal_rx.clone());
    tokio::spawn(async move {
        shutdown_requested(signal).await;
        cluster.step_down_before_stop(wait).await;
    })
}

async fn drain_peer_listeners(
    raft_server: Option<tokio::task::JoinHandle<()>>,
    shutdown_signal_rx: &ShutdownSignal,
    drain_secs: u64,
) -> bool {
    let mut drained = true;
    let deadline = shared_drain_deadline(shutdown_signal_rx, Duration::from_secs(drain_secs));
    for (listener, handle) in [("Raft peer", raft_server)] {
        let Some(handle) = handle else { continue };
        if tokio::time::timeout_at(deadline, handle).await.is_err() {
            warn!(
                listener,
                drain_deadline_secs = drain_secs,
                "graceful drain deadline exceeded, forcing shutdown"
            );
            drained = false;
        }
    }
    drained
}

fn apply_serve_overrides(
    config: &mut hearth::config::Config,
    port_override: Option<u16>,
    bind_override: Option<&str>,
    verbose: bool,
) {
    if let Some(bind) = bind_override {
        let (host, embedded_port) = split_bind_override(bind);
        config.server.bind_address = host;
        if let Some(p) = embedded_port {
            config.server.port = p;
        }
    }
    if let Some(port) = port_override {
        config.server.port = port;
    }

    if verbose && config.observability.log_level.as_str() != "trace" {
        config.observability.log_level = "debug".to_string();
    }
}

fn report_env_config_warnings(config: &hearth::config::Config) {
    if !config.config_warnings.is_empty() {
        let n = config.config_warnings.len();
        if n > 3 {
            let preview = config.config_warnings[..3]
                .iter()
                .map(|w| w.var_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            report_startup_fatal(&format!(
                "[hearth] {n} env-var config warnings; vars: {preview} and {} more",
                n - 3
            ));
        } else {
            let inline = config
                .config_warnings
                .iter()
                .map(|w| format!("{} ({})", w.var_name, w.kind_label()))
                .collect::<Vec<_>>()
                .join(", ");
            report_startup_fatal(&format!("[hearth] config warnings: {inline}"));
        }
    }
}

fn log_startup_notices(config: &hearth::config::Config) {
    if !config.config_warnings.is_empty() {
        let vars = config
            .config_warnings
            .iter()
            .map(|w| w.var_name.as_str())
            .collect::<Vec<_>>();
        warn!(vars = ?vars, "config references unset or empty environment variables");
    }

    if !config.dev_mode {
        for warning in hearth::config::deferred_server_warnings(&config.server) {
            warn!("{warning}");
        }
    }
    for warning in hearth::config::registration_warnings(config) {
        warn!("{warning}");
    }
    if let Some(warning) = config
        .cluster
        .as_ref()
        .and_then(hearth::config::cluster_join_existing_warning)
    {
        warn!("{warning}");
    }
    for warning in hearth::config::provider_warnings(config) {
        warn!("{warning}");
    }

    info!(
        dev_mode = config.dev_mode,
        port = config.server.port,
        bind = %config.server.bind_address,
        "Hearth identity server starting"
    );
    match MALLOC_ARENA_CAP.get() {
        Some(ArenaCap::Capped(arenas)) => info!(arenas, "glibc malloc arenas capped"),
        Some(ArenaCap::Operator) => {
            info!("glibc malloc arena limit left to the operator's environment");
        }
        Some(ArenaCap::Refused) => {
            warn!(
                "glibc refused the malloc arena cap; resident memory can grow far past live heap"
            );
        }
        None => {}
    }
    #[cfg(not(any(target_env = "msvc", hearth_system_allocator)))]
    if let Err(e) = hearth::metrics::metrics().export_allocator_stats(jemalloc_stats) {
        warn!(error = %e, "the allocator's memory figures are not on /metrics");
    }
    #[cfg(all(
        feature = "heap-profile",
        not(any(target_env = "msvc", hearth_system_allocator))
    ))]
    start_heap_profile_dumps();

    if config.dev_mode {
        error!("{DEV_MODE_BANNER}");
    }
    if !config.dev_mode
        && config.email.transport == hearth::config::EmailTransport::Log
        && config.email.allow_log_transport_in_production
    {
        warn!(
            "email.transport = log with email.allow_log_transport_in_production: true — \
             NO email is delivered: password resets (including the admin console's), \
             magic links, verification and invitation mail are all dropped"
        );
    }
    if let Some(notice) =
        dev_endpoints_missing_notice(config.dev_mode, cfg!(feature = "dev-endpoints"))
    {
        warn!("{notice}");
    }
}

fn check_admin_css() -> Result<(), Box<dyn std::error::Error>> {
    match web::assert_app_css_sane() {
        Ok(()) => {}
        Err(reason) => {
            error!(reason, "admin UI CSS bundle looks broken");
            #[cfg(debug_assertions)]
            {
                return Err(reason.into());
            }
        }
    }
    Ok(())
}

fn delivering_node(cluster: &Arc<hearth::cluster::ClusterEngine>) -> DeliveringNode {
    let id = cluster.node_id();
    let cluster = Arc::clone(cluster);
    DeliveringNode::of_cluster(id, move || cluster.accepts_writes())
}

fn spawn_webhook_dispatcher(
    wh_engine: Arc<dyn hearth::webhook::WebhookEngine>,
    wh_clock: Arc<dyn hearth::core::Clock>,
    wh_node: DeliveringNode,
    webhook_rx: hearth::webhook::dispatcher::AuditEventReceiver,
    wh_shutdown_rx: tokio::sync::watch::Receiver<()>,
) {
    tokio::spawn(async move {
        hearth::webhook::dispatcher::run_dispatcher(
            wh_engine,
            wh_clock,
            wh_node,
            webhook_rx,
            wh_shutdown_rx,
        )
        .await;
    });
}

fn print_serve_panel(
    config: &hearth::config::Config,
    dev: bool,
    protocol: &router::Protocol,
    onboarding: &setup::Onboarding,
    serve_start: std::time::Instant,
    rate_limiters_disabled: bool,
) {
    let mc_info = onboarding.mailcatcher_state.as_ref().map(|s| {
        (
            format!("http://{}/dev/mail", protocol.addr),
            s.password.clone(),
        )
    });
    let (wal_size, sst_count, data_dir_bytes) = collect_storage_stats(&onboarding.data_dir);
    let stats = StartupStats {
        realm_count: config
            .realms
            .as_ref()
            .map_or(0, std::collections::HashMap::len),
        federation_count: config.realms.as_ref().map_or(0, |realms| {
            realms
                .values()
                .filter_map(|r| r.federation.as_ref())
                .map(|f| f.providers.len())
                .sum()
        }),
        email_transport: email_transport_label(config.email.transport),
        tls: config.server.tls_cert_path.is_some(),
        oidc_issuer: config.oidc.issuer.clone(),
        cluster_peers: config.cluster.as_ref().map(|c| c.peers.len()),
        wal_size,
        sst_count,
        data_dir_bytes,
        startup_ms: u64::try_from(serve_start.elapsed().as_millis()).unwrap_or(u64::MAX),
        rate_limiters_disabled,
    };
    print_startup_panel(
        protocol.addr,
        dev,
        onboarding.setup_token.as_deref(),
        mc_info.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        &stats,
    );
}

async fn serve_until_shutdown(
    config: &hearth::config::Config,
    protocol: router::Protocol,
    reloader: Arc<Reloader>,
    tls: Option<crate::cli::tls::TlsListenerParts>,
    shutdown_signal_rx: &ShutdownSignal,
) -> Result<bool, Box<dyn std::error::Error>> {
    let drain_secs = config.operational.shutdown_timeout_secs;
    if reloader.cluster.is_some() {
        spawn_cluster_file_follower(Arc::clone(&reloader));
    }
    if let Some(tls) = tls {
        let tls_drain_incomplete = run_serve_tls(
            protocol.addr,
            config,
            protocol.app_router,
            tls,
            shutdown_signal_rx.clone(),
            reloader,
            Arc::clone(&protocol.reload_notify),
        )
        .await?;
        return Ok(tls_drain_incomplete);
    }
    #[cfg(unix)]
    spawn_sighup_reloader(reloader, Arc::clone(&protocol.reload_notify));

    let mut drain_incomplete = false;
    let shutdown = shutdown_requested(shutdown_signal_rx.clone());
    let deadline_rx = shutdown_signal_rx.clone();
    tokio::select! {
        result = http::serve_router(protocol.addr, protocol.app_router, shutdown) => {
            result?;
        }
        () = async {
            shutdown_requested(deadline_rx).await;
            tokio::time::sleep(Duration::from_secs(drain_secs)).await;
        } => {
            warn!(
                drain_deadline_secs = drain_secs,
                "graceful drain deadline exceeded, forcing shutdown"
            );
            drain_incomplete = true;
        }
    }
    Ok(drain_incomplete)
}

fn spawn_cluster_file_follower(reloader: Arc<Reloader>) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(CLUSTER_FILE_INTERVAL);
        loop {
            every.tick().await;
            let reloader = Arc::clone(&reloader);
            if let Err(e) = tokio::task::spawn_blocking(move || reloader.follow_cluster()).await {
                error!(error = %e, "the check of hearth.yaml against the cluster stopped");
            }
        }
    });
}

#[cfg(unix)]
fn spawn_sighup_reloader(reloader: Arc<Reloader>, notify: Arc<Notify>) {
    tokio::spawn(async move {
        let mut sig = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .expect("failed to register SIGHUP handler");
        loop {
            tokio::select! {
                _sig = sig.recv() => {
                    info!("SIGHUP received, reloading configuration");
                }
                () = notify.notified() => {
                    info!("programmatic reload triggered");
                }
            }
            let reloader = Arc::clone(&reloader);
            let reload = tokio::task::spawn_blocking(move || reloader.run());
            if let Err(e) = reload.await {
                error!(error = %e, "configuration reload stopped");
            }
        }
    });
}

fn flush_memtable_on_shutdown(storage: &dyn hearth::storage::StorageEngine) {
    match storage.flush_memtable() {
        Ok(()) => info!("memtable flushed on shutdown"),
        Err(e) => {
            warn!(
                error = %e,
                "memtable flush on shutdown failed; the WAL still holds every acknowledged write"
            );
        }
    }
}

#[cfg(unix)]
fn install_shutdown_signal() -> impl std::future::Future<Output = ()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
    async move {
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
    }
}

#[cfg(not(unix))]
async fn install_shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("failed to install SIGINT handler");
}

pub(crate) async fn shutdown_requested(
    mut signal: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) {
    let _ = signal.wait_for(Option::is_some).await;
}

fn join_add_command(cluster: &hearth::config::ClusterConfig) -> String {
    let address = match cluster.peer_address.parse::<std::net::SocketAddr>() {
        Ok(bound) if bound.ip().is_unspecified() => {
            format!("<this node's routable IP>:{}", bound.port())
        }
        _ => cluster.peer_address.clone(),
    };
    format!(
        "hearth cluster members add --node-id {} --address {address} --url <a member's base URL> \
         --token-env <VAR>",
        cluster.node_id
    )
}

fn shared_drain_deadline(
    signal: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    drain: Duration,
) -> tokio::time::Instant {
    let fired_at = *signal.borrow();
    fired_at.unwrap_or_else(tokio::time::Instant::now) + drain
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    use crate::cli::config_cmd::tests::cluster_config_with_peers;

    #[test]
    fn the_join_add_command_names_the_node_and_its_address() {
        let mut cluster = cluster_config_with_peers(0);
        cluster.node_id = 4;
        cluster.peer_address = "10.0.0.4:8421".to_string();
        assert_eq!(
            super::join_add_command(&cluster),
            "hearth cluster members add --node-id 4 --address 10.0.0.4:8421 \
             --url <a member's base URL> --token-env <VAR>"
        );
        cluster.peer_address = "0.0.0.0:8421".to_string();
        assert!(
            super::join_add_command(&cluster).contains("--address <this node's routable IP>:8421 ")
        );
    }

    #[test]
    fn the_join_add_command_is_a_cluster_members_add_call() {
        let mut cluster = cluster_config_with_peers(0);
        cluster.node_id = 4;
        cluster.peer_address = "10.0.0.4:8421".to_string();
        let command = super::join_add_command(&cluster)
            .replace("<a member's base URL>", "https://10.0.0.1:8443")
            .replace("<VAR>", "SYSTEM_TOKEN");
        let cli = super::Cli::try_parse_from(command.split_whitespace())
            .unwrap_or_else(|e| panic!("{command}: {e}"));
        let super::Commands::Cluster {
            action: super::ClusterAction::Members { action },
        } = cli.command
        else {
            panic!("{command} is not `hearth cluster members`");
        };
        let crate::cluster_cli::MembersAction::Add {
            node_id,
            address,
            add_wait,
            endpoint,
        } = action
        else {
            panic!("{command} is not an add");
        };
        assert_eq!((node_id, address.as_str()), (4, "10.0.0.4:8421"));
        assert_eq!(
            add_wait,
            Duration::from_secs(300),
            "--add-wait defaults to 5 min"
        );
        assert_eq!(endpoint.url, "https://10.0.0.1:8443");
        assert_eq!(endpoint.token_env, "SYSTEM_TOKEN");
        assert_eq!(endpoint.ca_cert, None);
    }

    #[test]
    fn split_bind_override_peels_embedded_port() {
        assert_eq!(
            split_bind_override("127.0.0.1:8422"),
            ("127.0.0.1".to_string(), Some(8422))
        );
        assert_eq!(
            split_bind_override("[::1]:8422"),
            ("::1".to_string(), Some(8422))
        );
        assert_eq!(
            split_bind_override("0.0.0.0:8422"),
            ("0.0.0.0".to_string(), Some(8422))
        );
        for host in ["127.0.0.1", "::1", "localhost", "0.0.0.0"] {
            assert_eq!(split_bind_override(host), (host.to_string(), None));
        }
    }

    #[test]
    fn dev_mode_banner_says_the_setup_token_is_logged_in_full() {
        assert!(
            !DEV_MODE_BANNER.contains("truncated"),
            "the banner must not claim the setup token is truncated: {DEV_MODE_BANNER}"
        );
        assert!(
            DEV_MODE_BANNER.contains("full"),
            "the banner must say the setup URL is logged with the full token: {DEV_MODE_BANNER}"
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stop_signal_before_the_listener_task_runs_is_not_lost() {
        let (tx, mut rx) = tokio::sync::watch::channel(None);
        spawn_shutdown_listener(tx, 0, std::future::pending());
        let sent = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(sent.success());
        let limit = std::time::Duration::from_secs(10);
        tokio::time::timeout(limit, rx.wait_for(Option::is_some))
            .await
            .expect("the signal arrives")
            .expect("the listener is alive");
    }
}
