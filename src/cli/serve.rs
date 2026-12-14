use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{error, info, warn};

use hearth::config::{Config, EmailTransport};
use hearth::identity::email::mailcatcher::{generate_password, MailcatcherState};
use hearth::identity::email::SharedEmailSender;
use hearth::identity::onboarding;
use hearth::identity::onboarding::OnboardingService;
use hearth::protocol::http::AppState;
use hearth::protocol::web::WebState;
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
use crate::cli::config_cmd::build_permission_registry;
use crate::cli::config_cmd::config_validation_report;
use crate::cli::config_cmd::effective_config_path;
use crate::cli::config_cmd::load_config;
use crate::cli::config_cmd::run_config_reconciliation;
use crate::cli::email::build_email_sender;
use crate::cli::email::build_email_service;
use crate::cli::email::email_transport_label;
use crate::cli::email::maybe_upgrade_email_transport;
use crate::cli::startup_panel::collect_storage_stats;
use crate::cli::startup_panel::dev_endpoints_missing_notice;
use crate::cli::startup_panel::print_startup_panel;
use crate::cli::startup_panel::StartupStats;
use crate::cli::tls::build_tls_acceptor;
use crate::cli::tls::run_serve_tls;
use crate::cli::tls::RegistrySwap;
use crate::report_startup_fatal;

mod background;
mod guards;
mod identity;
mod reconcile;
mod storage;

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

#[allow(clippy::too_many_lines)]
pub(crate) async fn run_serve(
    dev: bool,
    config_path: Option<PathBuf>,
    port_override: Option<u16>,
    bind_override: Option<String>,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = match load_config(dev, config_path.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) => {
            if let Some(path) = effective_config_path(config_path.as_deref()) {
                if let Err(report) = config_validation_report(&path, dev) {
                    report_startup_fatal(report.trim_end());
                }
            }
            return Err(e);
        }
    };
    let serve_start = std::time::Instant::now();

    if let Some(bind) = bind_override {
        let (host, embedded_port) = split_bind_override(&bind);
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

    config.observability.dev_mode = config.dev_mode;
    let _tracing_guard = hearth::telemetry::init(&config.observability);

    if !config.config_warnings.is_empty() {
        let vars = config
            .config_warnings
            .iter()
            .map(|w| w.var_name.as_str())
            .collect::<Vec<_>>();
        warn!(vars = ?vars, "config references unset or empty environment variables");
    }

    for warning in hearth::config::deferred_server_warnings(&config.server) {
        warn!("{warning}");
    }
    if let Some(warning) = config
        .cluster
        .as_ref()
        .and_then(hearth::config::cluster_join_existing_warning)
    {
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

    let (shutdown_signal_tx, shutdown_signal_rx) =
        tokio::sync::watch::channel::<Option<tokio::time::Instant>>(None);
    let node = storage::open_storage(&config, &shutdown_signal_rx).await?;

    let joined = || node.cluster.joined();
    let add_command = config
        .cluster
        .as_ref()
        .filter(|c| c.join_existing)
        .map(join_add_command);
    let mut engines =
        identity::load_identity(&config, &node, &joined, add_command.as_deref()).await?;

    let permission_registry: RegistrySwap = Arc::new(hearth::core::SwapCell::from_pointee(
        build_permission_registry(&config),
    ));

    let base_url = config.onboarding.base_url.clone().unwrap_or_else(|| {
        format!(
            "http://{}:{}",
            config.server.bind_address, config.server.port
        )
    });
    if config.onboarding.base_url.is_none() {
        warn!(
            fallback_url = %base_url,
            "onboarding.base_url is not configured; setup URL will use the bind address \
             as a fallback — set onboarding.base_url to the public-facing URL for correct \
             external links"
        );
    }

    if config.email.transport == EmailTransport::Mailcatcher && !config.dev_mode {
        return Err(
            "email.transport = mailcatcher is only allowed in dev mode (start with --dev)".into(),
        );
    }

    if config.metrics.enabled && config.metrics.bearer_token.is_none() && !config.dev_mode {
        warn!(
            "metrics endpoint is enabled without a bearer_token; /metrics is accessible \
             to any caller that can reach the server. Set metrics.bearer_token in \
             hearth.yaml or restrict access at the network layer (firewall / private subnet)."
        );
    }

    if !config.dev_mode {
        let sys_realm_id = hearth::core::RealmId::new(uuid::Uuid::nil());
        if let Ok(Some(sys_realm)) = engines.identity.get_realm(&sys_realm_id) {
            if sys_realm.config().password_policy.is_none() {
                warn!(
                    "no password_policy configured for the system realm; \
                     the built-in 12-character floor (NIST SP 800-63B) is enforced at runtime but \
                     an explicit policy (auth.password_policy.min_length) is \
                     recommended for production hardening"
                );
            }
        }
    }

    if maybe_upgrade_email_transport(&mut config) {
        warn!(
            "dev mode: overriding smtp transport → mailcatcher (no Docker required); \
             set email.transport = mailcatcher explicitly to silence this warning"
        );
    }

    let mailcatcher_state: Option<Arc<MailcatcherState>> =
        if config.email.transport == EmailTransport::Mailcatcher {
            let password = std::env::var("HEARTH_MAILCATCHER_PASSWORD")
                .unwrap_or_else(|_| generate_password());
            let state = Arc::new(MailcatcherState::new(password));
            Some(state)
        } else {
            None
        };

    let email_sender: SharedEmailSender =
        build_email_sender(&config, mailcatcher_state.as_ref(), Arc::clone(&node.clock))?;
    let email_service = Arc::new(build_email_service(email_sender, &config)?);

    let data_dir: PathBuf = if config.dev_mode {
        let env_override = std::env::var("HEARTH_DEV_DATA_DIR").ok();
        storage::resolve_dev_data_dir(env_override.as_deref(), &config.storage.data_dir)
            .unwrap_or_else(|| std::env::temp_dir().join("hearth-dev-onboarding"))
    } else {
        PathBuf::from(&config.storage.data_dir)
    };
    let setup_token: Option<String> = if config.onboarding.enabled {
        match onboarding::ensure_setup_token(
            engines.identity.as_ref(),
            &data_dir,
            Some(&base_url),
            Some(email_service.as_ref()),
            config.onboarding.notification_email.as_deref(),
            config.dev_mode,
        ) {
            Ok(token) => token,
            Err(e) => {
                error!(error = %e, "failed to ensure setup token; onboarding will be unavailable");
                None
            }
        }
    } else {
        None
    };

    let reconciled = reconcile::reconcile_config(&config, &node, &mut engines, verbose).await?;

    let audit_chain =
        background::start_background_tasks(&config, &node, &engines, &shutdown_signal_rx);

    let onboarding_service = Arc::new(
        OnboardingService::new(
            Arc::clone(&engines.identity),
            Arc::clone(&engines.rbac),
            Arc::clone(&email_service),
            data_dir.clone(),
        )
        .with_dev_mode(config.dev_mode),
    );

    let guards = guards::build_guards(&config)?;

    let app_state = if config.dev_mode {
        AppState::new_dev(
            Arc::clone(&engines.identity),
            Arc::clone(&engines.rbac),
            Arc::clone(&audit_chain.audit),
            Arc::clone(&node.clock),
        )
        .with_webhook(Arc::clone(&audit_chain.webhook_engine))
        .with_metrics_enabled(config.metrics.enabled)
        .with_metrics_bearer_token(config.metrics.bearer_token.clone())
        .with_trusted_proxies(guards.trusted_proxies.clone())
        .with_dpop_nonce_secret(guards.dpop_nonce_secret)
        .with_jwks_rate_limiter(Arc::clone(&guards.jwks_rate_limiter))
        .with_allowed_hosts(guards.allowed_hosts.clone())
        .with_request_shaper(Arc::clone(&guards.request_shaper))
        .with_rate_limits(
            guards.rate_limits.admin,
            guards.rate_limits.token,
            guards.rate_limits.export,
        )
        .with_rate_limiters_disabled(guards.load_test_unthrottled)
        .with_backup_verify_key(guards.backup_verify_key)
        .with_backup_marker_dir(Some(node.config.data_dir.clone()))
        .with_agent_identity(true)
        .with_agent_approval(true)
        .with_agent_advanced(true)
        .with_email(Some(Arc::clone(&email_service)))
        .with_public_base_url(guards.public_base_url.clone())
        .with_abuse_guards(Arc::clone(&guards.abuse_guards))
    } else {
        AppState::new(
            Arc::clone(&engines.identity),
            Arc::clone(&engines.rbac),
            Arc::clone(&audit_chain.audit),
            Arc::clone(&node.clock),
        )
        .with_webhook(Arc::clone(&audit_chain.webhook_engine))
        .with_metrics_enabled(config.metrics.enabled)
        .with_metrics_bearer_token(config.metrics.bearer_token.clone())
        .with_trusted_proxies(guards.trusted_proxies.clone())
        .with_dpop_nonce_secret(guards.dpop_nonce_secret)
        .with_jwks_rate_limiter(Arc::clone(&guards.jwks_rate_limiter))
        .with_allowed_hosts(guards.allowed_hosts)
        .with_request_shaper(Arc::clone(&guards.request_shaper))
        .with_rate_limits(
            guards.rate_limits.admin,
            guards.rate_limits.token,
            guards.rate_limits.export,
        )
        .with_rate_limiters_disabled(guards.load_test_unthrottled)
        .with_backup_verify_key(guards.backup_verify_key)
        .with_backup_marker_dir(Some(node.config.data_dir.clone()))
        .with_agent_identity(config.agent_auth.capabilities.identity)
        .with_agent_approval(config.agent_auth.capabilities.approval)
        .with_agent_advanced(config.agent_auth.capabilities.advanced)
        .with_email(Some(Arc::clone(&email_service)))
        .with_public_base_url(guards.public_base_url.clone())
        .with_abuse_guards(Arc::clone(&guards.abuse_guards))
    };
    let app_state = Arc::new(if config.cluster.is_some() {
        app_state.with_cluster(Arc::clone(&node.cluster))
    } else {
        app_state
    });

    let addr: SocketAddr = format!("{}:{}", config.server.bind_address, config.server.port)
        .parse()
        .map_err(|e| format!("invalid bind address: {e}"))?;

    let (web_logo_url, custom_logo) = resolve_web_logo(&config);

    let mut web_state = WebState::new(
        Arc::clone(&engines.identity),
        Arc::clone(&engines.rbac),
        Arc::clone(&audit_chain.audit),
        Arc::clone(&onboarding_service),
        web::CookieSecret::random(),
        Some(Arc::clone(&email_service)),
        Arc::clone(&node.clock),
    )
    .with_config_warnings(config.config_warnings.clone())
    .with_orphaned_realms(reconciled.orphaned_realms)
    .with_migration_records(reconciled.migration_records)
    .with_email_log_transport(config.email.transport == EmailTransport::Log)
    .with_product_name(config.branding.product_name_or_default().to_string())
    .with_logo_url(web_logo_url)
    .with_default_realm(config.server.default_realm.clone())
    .with_config(Arc::new(config.clone()))
    .with_webhook(Arc::clone(&audit_chain.webhook_engine))
    .with_abuse_guards(Arc::clone(&guards.abuse_guards))
    .with_device_approval_guard(Arc::new(hearth::config::build_device_approval_guard(
        &config.security,
    )))
    .with_dev_mode(config.dev_mode);

    if !guards.trusted_proxies.is_empty() {
        info!(
            count = guards.trusted_proxies.len(),
            "loaded trusted_proxies"
        );
    }
    web_state = web_state.with_trusted_proxies(guards.trusted_proxies);

    if let Some((bytes, content_type)) = custom_logo {
        web_state = web_state.with_custom_logo(bytes, content_type);
    }

    if let Some(assets_dir) = config.server.assets_dir.as_ref() {
        let path = assets_dir.join("app.css");
        match std::fs::read(&path) {
            Ok(bytes) => match web::assert_bytes_sane(&bytes) {
                Ok(()) => {
                    info!(
                        path = %path.display(),
                        bytes = bytes.len(),
                        "loaded admin UI CSS from server.assets_dir; restart-to-reload is active"
                    );
                    web_state = web_state.with_app_css(bytes);
                }
                Err(reason) => {
                    warn!(
                        path = %path.display(),
                        reason,
                        "server.assets_dir/app.css failed sanity check; serving embedded fallback"
                    );
                }
            },
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "could not read server.assets_dir/app.css; serving embedded fallback"
                );
            }
        }
    }

    let named_theme = config.branding.theme.as_deref().unwrap_or("ember");
    let theme_base_css = web::themes::theme_css(named_theme);
    let global_custom_css = config
        .branding
        .custom_css
        .as_deref()
        .map(|path| {
            hearth::config::load_custom_css(path).unwrap_or_else(|e| {
                warn!(path = %path, error = %e, "refusing branding.custom_css");
                String::new()
            })
        })
        .unwrap_or_default();
    if !global_custom_css.is_empty() {
        info!(
            path = %config.branding.custom_css.as_deref().unwrap_or(""),
            bytes = global_custom_css.len(),
            "loaded branding.custom_css"
        );
    }
    let global_theme_css = format!("{theme_base_css}\n{global_custom_css}");

    let mut realm_themes: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut realm_product_names: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (realm_name, realm_yaml) in config.realms.iter().flatten() {
        let web_cfg = match realm_yaml.web.as_ref() {
            Some(w) if w.theme.is_some() || w.custom_css.is_some() || w.product_name.is_some() => w,
            _ => continue,
        };
        let realm = match engines.identity.get_realm_by_name(realm_name) {
            Ok(Some(t)) => t,
            Ok(None) => {
                warn!(name = %realm_name, "realm not found in storage, skipping per-realm web overrides");
                continue;
            }
            Err(e) => {
                warn!(name = %realm_name, error = %e, "failed to look up realm for web overrides");
                continue;
            }
        };
        let realm_uuid = realm.id().as_uuid().to_string();
        if let Some(name) = web_cfg.product_name.as_deref() {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                realm_product_names.insert(realm_uuid.clone(), trimmed.to_string());
            }
        }
        let base = web_cfg.theme.as_deref().map_or("", web::themes::theme_css);
        let custom = web_cfg
            .custom_css
            .as_deref()
            .map(|path| {
                hearth::config::load_custom_css(path).unwrap_or_else(|e| {
                    warn!(path = %path, name = %realm_name, error = %e, "refusing realm custom CSS");
                    String::new()
                })
            })
            .unwrap_or_default();
        if !custom.is_empty() {
            info!(
                realm = %realm_name,
                path = %web_cfg.custom_css.as_deref().unwrap_or(""),
                bytes = custom.len(),
                "loaded realm custom CSS"
            );
        }
        let combined = format!("{base}\n{custom}");
        if !combined.trim().is_empty() {
            realm_themes.insert(realm_uuid, combined);
        }
    }

    let reload_notify = Arc::new(Notify::new());

    let reload_config_path: Option<PathBuf> =
        config_path.as_deref().map(PathBuf::from).or_else(|| {
            let default = PathBuf::from("hearth.yaml");
            if default.exists() {
                Some(default)
            } else {
                None
            }
        });

    web_state = web_state
        .with_theme_css(global_theme_css)
        .with_realm_themes(realm_themes)
        .with_realm_product_names(realm_product_names)
        .with_reload_notify(Arc::clone(&reload_notify))
        .with_tls_enabled(config.server.tls_cert_path.is_some())
        .with_trust_forwarded_proto(config.server.trust_forwarded_proto);

    let tls_active = config.server.tls_cert_path.is_some();
    if !config.dev_mode && !tls_active && !config.server.trust_forwarded_proto {
        error!(
            "Session cookies will be issued without the Secure attribute. \
             Set `server.tls_cert_path` for direct TLS, or set \
             `server.trust_forwarded_proto = true` when behind a TLS-terminating \
             reverse proxy. Running without either in production exposes session \
             cookies to interception."
        );
    }

    if let Some(ref cfg_path) = reload_config_path {
        web_state = web_state.with_config_path(cfg_path.clone());
    }

    if let Some(provider) = guards.captcha_provider {
        web_state = web_state.with_captcha_provider(provider);
    }

    if !http::limits::init_server_limits(http::limits::ServerLimits {
        request_timeout: Duration::from_secs(config.operational.request_timeout_secs),
        max_connections: config.operational.max_connections,
        queue_depth: config.operational.queue_depth,
        http2_max_concurrent_streams: config.security.http2.max_concurrent_streams,
        http2_max_pending_reset_streams: config.security.http2.max_pending_reset_streams,
        header_read_timeout: Duration::from_secs(config.operational.header_read_timeout_secs),
        tls_handshake_timeout: Duration::from_secs(config.operational.tls_handshake_timeout_secs),
        max_connections_per_ip: config.operational.max_connections_per_ip,
        per_ip_exempt: app_state.trusted_proxies.clone(),
        http2_keepalive_interval: (config.operational.http2_keepalive_interval_secs > 0)
            .then(|| Duration::from_secs(config.operational.http2_keepalive_interval_secs)),
    }) {
        warn!("server limits were already installed; the first installation stands");
    }
    info!(
        request_timeout_secs = config.operational.request_timeout_secs,
        max_connections = config.operational.max_connections,
        queue_depth = config.operational.queue_depth,
        header_read_timeout_secs = config.operational.header_read_timeout_secs,
        tls_handshake_timeout_secs = config.operational.tls_handshake_timeout_secs,
        max_connections_per_ip = config.operational.max_connections_per_ip,
        http2_max_concurrent_streams = config.security.http2.max_concurrent_streams,
        http2_max_pending_reset_streams = config.security.http2.max_pending_reset_streams,
        "operational + HTTP/2 limits installed"
    );

    let mut browser_router = web::router(web_state);
    if let Some(mc_state) = &mailcatcher_state {
        browser_router = browser_router.merge(web::mailcatcher_router(Arc::clone(mc_state)));
    }
    let app_router = http::router_with(Arc::clone(&app_state), browser_router);

    let (wh_shutdown_tx, wh_shutdown_rx) = tokio::sync::watch::channel(());
    {
        let wh_engine = Arc::clone(&audit_chain.webhook_engine);
        let wh_clock = Arc::clone(&node.clock);
        tokio::spawn(async move {
            hearth::webhook::dispatcher::run_dispatcher(
                wh_engine,
                wh_clock,
                audit_chain.webhook_rx,
                wh_shutdown_rx,
            )
            .await;
        });
    }

    let tls = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            Some(build_tls_acceptor(&config, cert_path, key_path)?)
        }
        _ => None,
    };

    let pid_file_path = data_dir.join("hearth.pid");
    std::fs::write(&pid_file_path, std::process::id().to_string())
        .unwrap_or_else(|e| warn!(error = %e, "failed to write PID file"));

    if config.observability.log_format != "json" {
        let mc_info = mailcatcher_state
            .as_ref()
            .map(|s| (format!("http://{addr}/dev/mail"), s.password.clone()));
        let (wal_size, sst_count, data_dir_bytes) = collect_storage_stats(&data_dir);
        let stats = StartupStats {
            realm_count: config.realms.as_ref().map(|r| r.len()).unwrap_or(0),
            federation_count: config
                .realms
                .as_ref()
                .map(|realms| {
                    realms
                        .values()
                        .filter_map(|r| r.federation.as_ref())
                        .map(|f| f.providers.len())
                        .sum()
                })
                .unwrap_or(0),
            email_transport: email_transport_label(config.email.transport),
            tls: config.server.tls_cert_path.is_some(),
            oidc_issuer: config.oidc.issuer.clone(),
            cluster_peers: config.cluster.as_ref().map(|c| c.peers.len()),
            wal_size,
            sst_count,
            data_dir_bytes,
            startup_ms: u64::try_from(serve_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            rate_limiters_disabled: guards.load_test_unthrottled,
        };
        print_startup_panel(
            addr,
            dev,
            setup_token.as_deref(),
            mc_info.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
            &stats,
        );
    }

    drop(node.start_up_reads);

    let mut drain_incomplete = false;

    let drain_secs = config.operational.shutdown_timeout_secs;
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!(
            drain_deadline_secs = drain_secs,
            "shutdown signal received, draining in-flight requests on every listener"
        );
        let _ = shutdown_signal_tx.send(Some(tokio::time::Instant::now()));
    });

    if let Some(tls) = tls {
        let tls_drain_incomplete = run_serve_tls(
            addr,
            &config,
            app_router,
            tls,
            shutdown_signal_rx.clone(),
            Arc::clone(&engines.identity),
            Arc::clone(&engines.rbac),
            Arc::clone(&permission_registry),
            reload_config_path,
            dev,
            Arc::clone(&reload_notify),
        )
        .await?;
        drain_incomplete = tls_drain_incomplete;
    } else {
        #[cfg(unix)]
        {
            let engine = Arc::clone(&engines.identity);
            let rbac = Arc::clone(&engines.rbac);
            let cfg_path = reload_config_path.clone();
            let is_dev = dev;
            let notify = Arc::clone(&reload_notify);
            let registry = Arc::clone(&permission_registry);
            tokio::spawn(async move {
                let mut sig =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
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
                    run_config_reconciliation(
                        engine.as_ref(),
                        rbac.as_ref(),
                        cfg_path.as_deref(),
                        is_dev,
                        &registry,
                    );
                }
            });
        }

        let shutdown = shutdown_requested(shutdown_signal_rx.clone());
        let deadline_rx = shutdown_signal_rx.clone();
        tokio::select! {
            result = http::serve_router(addr, app_router, shutdown) => {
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
    }

    let deadline = shared_drain_deadline(&shutdown_signal_rx, Duration::from_secs(drain_secs));
    for (listener, handle) in [("Raft peer", node.raft_server)] {
        let Some(handle) = handle else { continue };
        if tokio::time::timeout_at(deadline, handle).await.is_err() {
            warn!(
                listener,
                drain_deadline_secs = drain_secs,
                "graceful drain deadline exceeded, forcing shutdown"
            );
            drain_incomplete = true;
        }
    }
    node.cluster.shutdown().await;

    let _ = wh_shutdown_tx.send(());

    match node.storage.flush_memtable() {
        Ok(()) => info!("memtable flushed on shutdown"),
        Err(e) => {
            warn!(
                error = %e,
                "memtable flush on shutdown failed; the WAL still holds every acknowledged write"
            );
        }
    }

    let _ = std::fs::remove_file(&pid_file_path);

    if drain_incomplete {
        error!("Hearth server stopped with an incomplete drain");
        return Err("graceful drain did not complete within the shutdown timeout".into());
    }

    info!("Hearth server stopped");
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result.expect("failed to install SIGINT handler");
        }
        _ = sigterm.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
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

fn resolve_web_logo(config: &Config) -> (String, Option<(Vec<u8>, &'static str)>) {
    let Some(logo_url) = config.branding.logo_url.as_deref() else {
        return (web::DEFAULT_LOGO_URL.to_string(), None);
    };

    if !is_local_logo_path(logo_url) {
        return (logo_url.to_string(), None);
    }

    let path = std::path::Path::new(logo_url);
    match std::fs::read(path) {
        Ok(bytes) => {
            let content_type = mime_for_logo(path);
            info!(
                path = %path.display(),
                content_type,
                size = bytes.len(),
                "loaded custom logo from local file"
            );
            (
                "/ui/static/custom-logo".to_string(),
                Some((bytes, content_type)),
            )
        }
        Err(e) => {
            warn!(
                path = %path.display(),
                error = %e,
                "failed to load custom logo file, falling back to default"
            );
            (web::DEFAULT_LOGO_URL.to_string(), None)
        }
    }
}

fn is_local_logo_path(s: &str) -> bool {
    !s.starts_with("http://") && !s.starts_with("https://") && !s.starts_with("/ui/static/")
}

fn mime_for_logo(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some(e) if e.eq_ignore_ascii_case("svg") => "image/svg+xml",
        Some(e) if e.eq_ignore_ascii_case("png") => "image/png",
        Some(e) if e.eq_ignore_ascii_case("jpg") || e.eq_ignore_ascii_case("jpeg") => "image/jpeg",
        _ => "application/octet-stream",
    }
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
}
