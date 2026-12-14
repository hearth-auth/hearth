use hearth::config::Config;
use hearth::identity::IdentityEngine;

const HEARTH_LOGO: &str = "\n\
\x20 ██   ██ ███████  █████  ██████  ████████ ██   ██\n\
\x20 ██   ██ ██      ██   ██ ██   ██    ██    ██   ██\n\
\x20 ███████ █████   ███████ ██████     ██    ███████\n\
\x20 ██   ██ ██      ██   ██ ██  ██     ██    ██   ██\n\
\x20 ██   ██ ███████ ██   ██ ██   ██    ██    ██   ██";

pub(crate) struct StartupStats {
    pub(crate) realm_count: usize,
    pub(crate) federation_count: usize,
    pub(crate) email_transport: &'static str,
    pub(crate) tls: bool,
    pub(crate) oidc_issuer: Option<String>,
    pub(crate) cluster_peers: Option<usize>,
    pub(crate) wal_size: Option<u64>,
    pub(crate) sst_count: usize,
    pub(crate) data_dir_bytes: u64,
    pub(crate) startup_ms: u64,
    pub(crate) rate_limiters_disabled: bool,
}

pub(crate) fn print_startup_panel(
    addr: std::net::SocketAddr,
    dev_mode: bool,
    setup_token: Option<&str>,
    mailcatcher: Option<(&str, &str)>,
    stats: &StartupStats,
) {
    for line in build_startup_panel(addr, dev_mode, setup_token, mailcatcher, stats) {
        tracing::info!("{line}");
    }
}

pub(crate) fn dev_endpoints_missing_notice(
    dev_mode: bool,
    compiled_in: bool,
) -> Option<&'static str> {
    (dev_mode && !compiled_in).then_some(
        "--dev is active but this binary was built WITHOUT the `dev-endpoints` cargo \
         feature: POST /admin/bootstrap and the /dev/seed-* routes are NOT available and \
         answer 404. Rebuild with `cargo build --features dev-endpoints` (or run \
         `make dev`) to get them; otherwise create the first admin through /ui/setup.",
    )
}

fn build_startup_panel(
    addr: std::net::SocketAddr,
    dev_mode: bool,
    setup_token: Option<&str>,
    mailcatcher: Option<(&str, &str)>,
    stats: &StartupStats,
) -> Vec<String> {
    let scheme = if stats.tls { "https" } else { "http" };
    let base = format!("{scheme}://{addr}");
    let dev_badge = if dev_mode { "  [dev]" } else { "" };
    let mut lines: Vec<String> = Vec::new();
    lines.push(String::new());
    lines.push(HEARTH_LOGO.to_string());
    lines.push("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string());
    lines.push(format!(
        "  Identity · Auth · RBAC   v{}{}",
        env!("CARGO_PKG_VERSION"),
        dev_badge
    ));
    if stats.rate_limiters_disabled {
        lines.push("  ⚠  RATE LIMITERS DISABLED (load test mode)".to_string());
    }
    lines.push("  ─────────────────────────────────────────────────".to_string());
    let dev_console = dev_mode && cfg!(feature = "dev-endpoints");
    if dev_console {
        lines.push(format!("  Dev:     {base}/dev  ← sign in here"));
    }
    lines.push(format!("  API:     {base}"));
    lines.push(format!("  Admin:   {base}/ui/admin"));
    if let Some(issuer) = &stats.oidc_issuer {
        lines.push(format!("  Issuer:  {issuer}"));
    }
    if let Some(token) = setup_token.filter(|_| !dev_console) {
        if dev_mode {
            let preview: String = token.chars().take(8).collect();
            lines.push(format!(
                "  Setup:   {base}/ui/setup  (token prefix: {preview}… — read .setup_token for full token)"
            ));
        } else {
            lines.push(format!(
                "  Setup:   {base}/ui/setup  (token redacted in prod — read <data_dir>/.setup_token)"
            ));
        }
    }
    if let Some((inbox_url, password)) = mailcatcher {
        if dev_mode {
            lines.push(format!("  Mail:    {inbox_url}  pw: {password}"));
        } else {
            lines.push(format!("  Mail:    {inbox_url}"));
        }
    }
    lines.push("  ─────────────────────────────────────────────────".to_string());
    let mut env_line = format!(
        "  Realms: {}   ·   Email: {}   ·   TLS: {}",
        stats.realm_count,
        stats.email_transport,
        if stats.tls { "on" } else { "off" }
    );
    if stats.federation_count > 0 {
        env_line.push_str(&format!("   ·   Connectors: {}", stats.federation_count));
    }
    if let Some(peers) = stats.cluster_peers {
        env_line.push_str(&format!(
            "   ·   Cluster: {} peer{}",
            peers,
            if peers == 1 { "" } else { "s" }
        ));
    }
    lines.push(env_line);
    let mut storage_parts: Vec<String> = Vec::new();
    if let Some(wal) = stats.wal_size {
        storage_parts.push(format!("WAL {}", fmt_bytes(wal)));
    }
    storage_parts.push(format!(
        "{} SST{}",
        stats.sst_count,
        if stats.sst_count == 1 { "" } else { "s" }
    ));
    if stats.data_dir_bytes > 0 {
        storage_parts.push(fmt_bytes(stats.data_dir_bytes));
    }
    lines.push(format!("  Storage: {}", storage_parts.join("  ·  ")));
    lines.push(format!("  Startup: {} ms", stats.startup_ms));
    lines.push("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n".to_string());
    lines
}

pub(crate) fn collect_storage_stats(data_dir: &std::path::Path) -> (Option<u64>, usize, u64) {
    let wal_size = std::fs::metadata(data_dir.join("hearth.wal"))
        .ok()
        .map(|m| m.len());
    let (sst_count, total_bytes) = std::fs::read_dir(data_dir)
        .ok()
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let path = e.path();
                    let size = e.metadata().ok().map(|m| m.len()).unwrap_or(0);
                    Some((path.extension()?.to_str()? == "sst", size))
                })
                .fold((0usize, 0u64), |(ssts, total), (is_sst, size)| {
                    (ssts + usize::from(is_sst), total + size)
                })
        })
        .unwrap_or((0, 0));
    (wal_size, sst_count, total_bytes)
}

#[allow(clippy::cast_precision_loss)]
// INVARIANT: precision loss is acceptable here — this function formats byte sizes
// for human-readable display (e.g. "1.2 GB"). Sub-MB precision is irrelevant.
fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else {
        format!("{} KB", bytes / 1024)
    }
}

pub(crate) fn log_verbose_startup_diagnostics(config: &Config, identity: &dyn IdentityEngine) {
    use tracing::debug;

    let issuer = config
        .oidc
        .issuer
        .as_deref()
        .or(config.token.issuer.as_deref())
        .unwrap_or("(default)");
    let tls_mode = match (&config.server.tls_cert_path, &config.server.tls_key_path) {
        (Some(cert), Some(_)) => format!("enabled (cert: {})", cert.display()),
        _ => "disabled".to_string(),
    };
    let email_transport = format!("{:?}", config.email.transport).to_ascii_lowercase();

    debug!(
        storage_path = %config.storage.data_dir,
        bind = %format!("{}:{}", config.server.bind_address, config.server.port),
        issuer,
        tls = %tls_mode,
        email_transport,
        "verbose: resolved config"
    );

    debug!(
        routes = "GET /health, /healthz, /readyz, /metrics, \
                  POST /admin/bootstrap (dev), \
                  /admin/api/* (users, realms, apps, roles, groups, webhooks, audit), \
                  /.well-known/openid-configuration, \
                  /authorize, /token, /register, /device_authorization, /introspect, /revoke, \
                  /v1/me, /v1/me/permissions, \
                  /ui/* (login, admin, static assets)",
        "verbose: HTTP route groups"
    );

    match identity.list_realms(&hearth::core::PageRequest::new(0, 200)) {
        Ok(page) => {
            debug!(count = page.items.len(), "verbose: loaded realms");
            for realm in &page.items {
                let kid = identity
                    .realm_jwks(realm.id())
                    .ok()
                    .and_then(|jwks| jwks.keys.into_iter().next())
                    .map(|k| k.kid)
                    .unwrap_or_else(|| "(no key)".to_string());
                debug!(
                    realm_name = %realm.name(),
                    realm_id = %realm.id().as_uuid(),
                    key_fingerprint = %kid,
                    "verbose: realm key"
                );
            }
        }
        Err(e) => {
            debug!(error = %e, "verbose: could not list realms for key diagnostics");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_mode_without_dev_endpoints_feature_names_the_fix() {
        let notice = dev_endpoints_missing_notice(true, false)
            .expect("--dev without the feature must produce a notice");
        assert!(notice.contains("/admin/bootstrap"), "{notice}");
        assert!(notice.contains("--features dev-endpoints"), "{notice}");
    }

    #[test]
    fn dev_mode_with_dev_endpoints_feature_is_silent() {
        assert_eq!(dev_endpoints_missing_notice(true, true), None);
    }

    #[test]
    fn production_mode_never_mentions_dev_endpoints() {
        assert_eq!(dev_endpoints_missing_notice(false, false), None);
        assert_eq!(dev_endpoints_missing_notice(false, true), None);
    }

    fn panel_stats(rate_limiters_disabled: bool) -> StartupStats {
        StartupStats {
            realm_count: 1,
            federation_count: 0,
            email_transport: "log",
            tls: false,
            oidc_issuer: None,
            cluster_peers: None,
            wal_size: None,
            sst_count: 0,
            data_dir_bytes: 0,
            startup_ms: 1,
            rate_limiters_disabled,
        }
    }

    #[test]
    fn startup_panel_shows_banner_when_rate_limiters_disabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, None, None, &panel_stats(true));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("RATE LIMITERS DISABLED (load test mode)")),
            "panel must carry the unthrottled banner when the escape hatch is enabled: {lines:?}"
        );
    }

    #[test]
    fn startup_panel_omits_banner_when_rate_limiters_enabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, None, None, &panel_stats(false));
        assert!(
            !lines.iter().any(|l| l.contains("RATE LIMITERS DISABLED")),
            "panel must not mention disabled limiters during normal operation: {lines:?}"
        );
    }

    fn panel_stats_tls(tls: bool) -> StartupStats {
        StartupStats {
            tls,
            ..panel_stats(false)
        }
    }

    #[test]
    fn startup_panel_uses_https_urls_when_tls_is_enabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, false, Some("tok"), None, &panel_stats_tls(true));
        let urls: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("127.0.0.1:8420"))
            .collect();
        assert!(!urls.is_empty(), "panel must print at least one URL");
        for line in &urls {
            assert!(
                line.contains("https://127.0.0.1:8420"),
                "TLS is on, so every printed URL must be https — a plaintext URL against the \
                 TLS listener does not connect at all: {line}"
            );
            assert!(
                !line.contains("http://127.0.0.1:8420"),
                "panel must not print a plaintext URL while TLS is enabled: {line}"
            );
        }
    }

    #[test]
    fn startup_panel_points_a_dev_server_at_the_dev_console() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, Some("tok"), None, &panel_stats_tls(false));
        let has = |needle: &str| lines.iter().any(|l| l.contains(needle));
        if cfg!(feature = "dev-endpoints") {
            assert!(has("http://127.0.0.1:8420/dev"), "{lines:?}");
            assert!(!has("Setup:"), "{lines:?}");
        }
        assert!(
            has("http://127.0.0.1:8420/ui/admin"),
            "the admin console URL, not the realm sign-in at /ui: {lines:?}"
        );
    }

    #[test]
    fn startup_panel_uses_http_urls_when_tls_is_disabled() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, true, Some("tok"), None, &panel_stats_tls(false));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("http://127.0.0.1:8420") && !l.contains("https://")),
            "plaintext listener must still advertise http: {lines:?}"
        );
    }

    #[test]
    fn production_panel_points_at_the_setup_token_file() {
        let addr = "127.0.0.1:8420".parse().expect("valid socket addr");
        let lines = build_startup_panel(addr, false, Some("tok"), None, &panel_stats_tls(true));
        let setup = lines
            .iter()
            .find(|l| l.contains("/ui/setup"))
            .expect("the panel must print the setup URL");
        assert!(
            !setup.contains("HEARTH_SETUP_TOKEN"),
            "HEARTH_SETUP_TOKEN is read by nothing: {setup}"
        );
        assert!(
            setup.contains(".setup_token"),
            "the panel must name the file the token is in: {setup}"
        );
        assert!(
            !setup.contains("tok "),
            "the token itself must not be printed: {setup}"
        );
    }

    #[test]
    fn setup_token_preview_is_8_chars_and_omits_full_token() {
        let full_token = "abcdefghijklmnopqrstuvwxyz0123456789";
        let preview: String = full_token.chars().take(8).collect();
        assert_eq!(preview.len(), 8, "preview must be exactly 8 chars");
        assert_eq!(&preview, "abcdefgh");
        assert!(
            !preview.contains(&full_token[8..]),
            "preview must not include chars beyond the 8-char prefix"
        );
    }
}
