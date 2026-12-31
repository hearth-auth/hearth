use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tracing::{error, info, warn};

use hearth::backup::BackupTokens;
use hearth::config::reconcile::ConfigStatus;
use hearth::config::{Config, EmailTransport};
use hearth::core::TrustedProxies;
use hearth::identity::onboarding::OnboardingService;
use hearth::identity::IdentityEngine;
use hearth::protocol::http::AppState;
use hearth::protocol::web::WebState;
use hearth::protocol::{http, web};

use super::background::AuditChain;
use super::guards::RequestGuards;
use super::identity::Engines;
use super::reconcile::Reconciled;
use super::setup::Onboarding;
use super::storage::NodeStorage;

pub(super) struct Protocol {
    pub(super) addr: SocketAddr,
    pub(super) app_router: axum::Router,
    pub(super) reload_notify: Arc<Notify>,
    pub(super) config_status: Arc<ConfigStatus>,
    pub(super) reload_config_path: Option<PathBuf>,
    pub(super) backup_tokens: Arc<BackupTokens>,
}

pub(super) fn build_router(
    config: &Config,
    config_path: Option<&Path>,
    node: &NodeStorage,
    engines: &Engines<'_>,
    audit_chain: &AuditChain,
    reconciled: Reconciled,
    guards: RequestGuards,
    onboarding: &Onboarding,
) -> Result<Protocol, Box<dyn std::error::Error>> {
    let onboarding_service = Arc::new(
        OnboardingService::new(
            Arc::clone(&engines.identity),
            Arc::clone(&engines.rbac),
            Arc::clone(&onboarding.email_service),
            onboarding.data_dir.clone(),
        )
        .with_dev_mode(config.dev_mode)
        .with_enabled(config.onboarding.enabled),
    );
    let app_state = app_state(config, node, engines, audit_chain, &guards, onboarding);

    let addr: SocketAddr = format!("{}:{}", config.server.bind_address, config.server.port)
        .parse()
        .map_err(|e| format!("invalid bind address: {e}"))?;

    let (web_logo_url, custom_logo) = resolve_web_logo(config);

    let mut web_state = WebState::new(
        Arc::clone(&engines.identity),
        Arc::clone(&engines.rbac),
        Arc::clone(&audit_chain.audit),
        Arc::clone(&onboarding_service),
        web::CookieSecret::from_bytes(engines.identity.web_cookie_secret()?),
        Some(Arc::clone(&onboarding.email_service)),
        Arc::clone(&node.clock),
    )
    .with_config_warnings(config.config_warnings.clone())
    .with_orphaned_realms(reconciled.orphaned_realms)
    .with_email_log_transport(config.email.transport == EmailTransport::Log)
    .with_product_name(config.branding.product_name_or_default().to_string())
    .with_logo_url(web_logo_url)
    .with_default_realm(config.server.default_realm.clone())
    .with_config(Arc::new(config.clone()))
    .with_webhook(Arc::clone(&audit_chain.webhook_engine))
    .with_abuse_guards(Arc::clone(&guards.abuse_guards))
    .with_device_cookies(&config.security.device_cookies)
    .with_export_rate_limiter(Arc::clone(&app_state.export_rate_limiter))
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
    web_state = with_agent_pages(web_state, config).with_trusted_proxies(guards.trusted_proxies);

    if let Some((bytes, content_type)) = custom_logo {
        web_state = web_state.with_custom_logo(bytes, content_type);
    }

    if let Some(assets_dir) = config.server.assets_dir.as_ref() {
        web_state = with_assets_css(web_state, assets_dir);
    }

    let global_theme_css = global_theme_css(config);
    let overrides = realm_web_overrides(config, engines.identity.as_ref());

    let reload_notify = Arc::new(Notify::new());

    let reload_config_path: Option<PathBuf> = config_path
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from("hearth.yaml")).filter(|path| path.exists()));

    web_state = web_state
        .with_theme_css(global_theme_css)
        .with_realm_themes(overrides.themes)
        .with_realm_product_names(overrides.product_names)
        .with_realm_logos(overrides.logos)
        .with_reload_notify(Arc::clone(&reload_notify))
        .with_config_status(Arc::clone(&node.config_status))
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

    install_server_limits(config, &app_state);

    let mut browser_router = web::router(web_state);
    if let Some(mc_state) = &onboarding.mailcatcher_state {
        browser_router = browser_router.merge(web::mailcatcher_router(Arc::clone(mc_state)));
    }
    let app_router = http::router_with(Arc::clone(&app_state), browser_router);

    Ok(Protocol {
        addr,
        app_router,
        reload_notify,
        config_status: Arc::clone(&node.config_status),
        reload_config_path,
        backup_tokens: guards.backup_tokens,
    })
}

fn app_state(
    config: &Config,
    node: &NodeStorage,
    engines: &Engines<'_>,
    audit_chain: &AuditChain,
    guards: &RequestGuards,
    onboarding: &Onboarding,
) -> Arc<AppState> {
    let identity = Arc::clone(&engines.identity);
    let rbac = Arc::clone(&engines.rbac);
    let audit = Arc::clone(&audit_chain.audit);
    let clock = Arc::clone(&node.clock);
    let agents = config.agent_auth.capabilities.switches(config.dev_mode);
    let app_state = if config.dev_mode {
        AppState::new_dev(identity, rbac, audit, clock)
    } else {
        AppState::new(identity, rbac, audit, clock)
    };
    let app_state = app_state
        .with_webhook(Arc::clone(&audit_chain.webhook_engine))
        .with_cluster_store(crate::cli::config_cmd::is_cluster_node(config))
        .with_metrics_enabled(config.metrics.enabled)
        .with_default_realm(config.server.default_realm.clone())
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
        .with_backup_tokens(Arc::clone(&guards.backup_tokens))
        .with_config_status(Arc::clone(&node.config_status))
        .with_backup_marker_dir(Some(node.config.data_dir.clone()))
        .with_agent_identity(agents.identity)
        .with_agent_approval(agents.approval)
        .with_agent_advanced(agents.advanced)
        .with_email(Some(Arc::clone(&onboarding.email_service)))
        .with_public_base_url(guards.public_base_url.clone())
        .with_abuse_guards(Arc::clone(&guards.abuse_guards));
    Arc::new(if config.cluster.is_some() {
        app_state.with_cluster(Arc::clone(&node.cluster))
    } else {
        app_state
    })
}

fn with_agent_pages(web_state: WebState, config: &Config) -> WebState {
    let agents = config.agent_auth.capabilities.switches(config.dev_mode);
    web_state
        .with_agent_identity(agents.identity)
        .with_agent_approval(agents.approval)
}

fn with_assets_css(web_state: WebState, assets_dir: &Path) -> WebState {
    let path = assets_dir.join("app.css");
    match std::fs::read(&path) {
        Ok(bytes) => match web::assert_bytes_sane(&bytes) {
            Ok(()) => {
                info!(
                    path = %path.display(),
                    bytes = bytes.len(),
                    "loaded admin UI CSS from server.assets_dir; restart-to-reload is active"
                );
                return web_state.with_app_css(bytes);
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
    web_state
}

fn global_theme_css(config: &Config) -> String {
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
    format!("{theme_base_css}\n{global_custom_css}")
}

#[derive(Default)]
struct RealmWebOverrides {
    themes: HashMap<String, String>,
    product_names: HashMap<String, String>,
    logos: HashMap<String, web::CustomLogo>,
}

fn realm_web_overrides(config: &Config, identity: &dyn IdentityEngine) -> RealmWebOverrides {
    let mut overrides = RealmWebOverrides::default();
    for (realm_name, realm_yaml) in config.realms.iter().flatten() {
        let Some(web_cfg) = realm_yaml.web.as_ref() else {
            continue;
        };
        let realm = match identity.get_realm_by_name(realm_name) {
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
                overrides
                    .product_names
                    .insert(realm_uuid.clone(), trimmed.to_string());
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
        let color = web_cfg
            .primary_color
            .as_deref()
            .map(web::themes::primary_color_css)
            .unwrap_or_default();
        let logo = web_cfg
            .logo_file
            .as_deref()
            .map(|path| load_realm_logo(path, realm_name, &realm_uuid, &mut overrides))
            .unwrap_or_default();
        let combined = format!("{base}\n{color}\n{logo}\n{custom}");
        if !combined.trim().is_empty() {
            overrides.themes.insert(realm_uuid, combined);
        }
    }
    overrides
}

fn load_realm_logo(
    path: &str,
    realm_name: &str,
    realm_uuid: &str,
    overrides: &mut RealmWebOverrides,
) -> String {
    match hearth::config::load_logo_file(path) {
        Ok((bytes, content_type)) => {
            overrides.logos.insert(
                realm_uuid.to_string(),
                web::CustomLogo {
                    bytes,
                    content_type,
                },
            );
            web::themes::realm_logo_css(realm_uuid)
        }
        Err(e) => {
            warn!(path = %path, name = %realm_name, error = %e, "refusing realm logo");
            String::new()
        }
    }
}

fn install_server_limits(config: &Config, app_state: &AppState) {
    if !http::limits::init_server_limits(server_limits(config, app_state.trusted_proxies.clone())) {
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
}

fn server_limits(config: &Config, per_ip_exempt: TrustedProxies) -> http::limits::ServerLimits {
    http::limits::ServerLimits {
        request_timeout: Duration::from_secs(config.operational.request_timeout_secs),
        max_connections: config.operational.max_connections,
        queue_depth: config.operational.queue_depth,
        http2_max_concurrent_streams: config.security.http2.max_concurrent_streams,
        http2_max_pending_reset_streams: config.security.http2.max_pending_reset_streams,
        header_read_timeout: Duration::from_secs(config.operational.header_read_timeout_secs),
        tls_handshake_timeout: Duration::from_secs(config.operational.tls_handshake_timeout_secs),
        max_connections_per_ip: config.operational.max_connections_per_ip,
        per_ip_exempt,
        http2_keepalive_interval: (config.operational.http2_keepalive_interval_secs > 0)
            .then(|| Duration::from_secs(config.operational.http2_keepalive_interval_secs)),
        max_restore_upload_bytes: usize::try_from(config.operational.max_restore_upload_mb)
            .unwrap_or(usize::MAX)
            .saturating_mul(1024 * 1024),
        idle_timeout: http::limits::IDLE_TIMEOUT,
    }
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
    use std::time::Duration;

    use hearth::config::Config;
    use hearth::core::TrustedProxies;
    use hearth::identity::RealmEngine;

    use super::*;

    #[test]
    fn a_realm_stylesheet_carries_its_color_and_logo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let logo = dir.path().join("acme.svg");
        std::fs::write(&logo, "<svg/>").expect("write logo");
        let config = Config::from_yaml_str_unchecked(&format!(
            "realms: {{ acme: {{ web: {{ primary_color: '#2563EB', logo_file: {} }} }}, plain: {{}} }}",
            logo.display()
        ))
        .expect("config parses");
        let storage: Arc<dyn hearth::storage::StorageEngine> = Arc::new(
            hearth::storage::EmbeddedStorageEngine::open(hearth::storage::StorageConfig::dev(
                dir.path().join("data"),
            ))
            .expect("storage"),
        );
        let clock: Arc<dyn hearth::core::Clock> = Arc::new(hearth::core::SystemClock);
        let audit = Arc::new(hearth::audit::EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let identity = hearth::identity::EmbeddedIdentityEngine::new(
            storage,
            clock,
            hearth::identity::IdentityConfig::default(),
            audit,
        )
        .expect("identity");
        for name in ["acme", "plain"] {
            identity
                .create_realm(&hearth::identity::CreateRealmRequest {
                    name: name.to_string(),
                    config: None,
                })
                .expect("create realm");
        }
        let realm = identity
            .get_realm_by_name("acme")
            .expect("lookup")
            .expect("realm");
        let id = realm.id().as_uuid().to_string();

        let overrides = realm_web_overrides(&config, &identity);

        assert_eq!(overrides.themes.len(), 1, "only acme has a stylesheet");
        let css = &overrides.themes[&id];
        assert!(css.contains("--ht-brand-from: #2563EB"), "{css}");
        assert!(
            css.contains(&format!("/ui/static/realm-logo/{id}")),
            "{css}"
        );
        assert_eq!(overrides.logos[&id].bytes, b"<svg/>");
        assert_eq!(overrides.logos[&id].content_type, "image/svg+xml");
    }

    #[test]
    fn the_listener_limits_come_from_the_operational_and_http2_settings() {
        let mut config = Config::default();
        config.operational.request_timeout_secs = 11;
        config.operational.max_connections = 12;
        config.operational.queue_depth = 13;
        config.operational.header_read_timeout_secs = 14;
        config.operational.tls_handshake_timeout_secs = 15;
        config.operational.max_connections_per_ip = 16;
        config.operational.http2_keepalive_interval_secs = 17;
        config.security.http2.max_concurrent_streams = 18;
        config.security.http2.max_pending_reset_streams = 19;
        let exempt = TrustedProxies::parse(&["10.0.0.0/8".to_string()]).expect("cidr");
        let limits = server_limits(&config, exempt);
        assert_eq!(limits.request_timeout, Duration::from_secs(11));
        assert_eq!(limits.max_connections, 12);
        assert_eq!(limits.queue_depth, 13);
        assert_eq!(limits.header_read_timeout, Duration::from_secs(14));
        assert_eq!(limits.tls_handshake_timeout, Duration::from_secs(15));
        assert_eq!(limits.max_connections_per_ip, 16);
        assert_eq!(
            limits.http2_keepalive_interval,
            Some(Duration::from_secs(17))
        );
        assert_eq!(limits.http2_max_concurrent_streams, 18);
        assert_eq!(limits.http2_max_pending_reset_streams, 19);
        assert_eq!(limits.per_ip_exempt.len(), 1);
    }

    #[test]
    fn a_zero_keepalive_interval_turns_http2_keepalive_off() {
        let mut config = Config::default();
        config.operational.http2_keepalive_interval_secs = 0;
        let limits = server_limits(&config, TrustedProxies::default());
        assert_eq!(limits.http2_keepalive_interval, None);
    }
}
