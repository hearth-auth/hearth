use std::sync::Arc;

use tracing::{error, info, warn};

use hearth::abuse::challenge::CaptchaProvider;
use hearth::abuse::runtime::AbuseGuards;
use hearth::abuse::shaper::RequestShaper;
use hearth::config::Config;
use hearth::core::TrustedProxies;
use hearth::protocol::admin_auth::JwksRateLimiter;

use crate::report_startup_fatal;

pub(super) struct RequestGuards {
    pub(super) trusted_proxies: TrustedProxies,
    pub(super) dpop_nonce_secret: [u8; 32],
    pub(super) jwks_rate_limiter: Arc<JwksRateLimiter>,
    pub(super) load_test_unthrottled: bool,
    pub(super) request_shaper: Arc<RequestShaper>,
    pub(super) rate_limits: RequestRateLimits,
    pub(super) allowed_hosts: Vec<String>,
    pub(super) backup_verify_key: Option<[u8; 32]>,
    pub(super) public_base_url: String,
    pub(super) captcha_provider: Option<Arc<dyn CaptchaProvider>>,
    pub(super) abuse_guards: Arc<AbuseGuards>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RequestRateLimits {
    pub(super) admin: Option<u32>,
    pub(super) token: Option<u32>,
    pub(super) export: Option<u32>,
}

pub(super) fn build_guards(config: &Config) -> Result<RequestGuards, Box<dyn std::error::Error>> {
    let trusted_proxies = TrustedProxies::parse(&config.server.trusted_proxies).map_err(|e| {
        error!(error = %e, "invalid server.trusted_proxies entry; refusing to start");
        e
    })?;

    let dpop_nonce_secret = dpop_nonce_secret(config.security.dpop_nonce_secret.as_deref())?;
    assert_ne!(
        dpop_nonce_secret,
        [0u8; 32],
        "dpop_nonce_secret must not be the zero key — use \"auto\" or supply a real 32-byte hex secret"
    );

    let jwks_rate_limiter = if config.dev_mode {
        Arc::new(JwksRateLimiter::disabled())
    } else {
        Arc::new(JwksRateLimiter::with_rps_limit(
            config.security.jwks_rps_limit,
        ))
    };

    let bind = config.server.bind_address.trim();
    if let DevBindCheck::RefusedNonLoopback = dev_mode_bind_check(config.dev_mode, bind) {
        error!(
            bind_address = %bind,
            "dev mode refused: the bind address must be loopback (HEA-1980). \
             --dev enables unauthenticated endpoints (/dev/seed-session, /admin/bootstrap) \
             and weakened Argon2 parameters — exposing them on a routable interface \
             is a critical security risk. Use --bind 127.0.0.1 or --bind ::1."
        );
        return Err("dev mode: refusing to start with non-loopback bind address".into());
    }

    let load_test_unthrottled = load_test_unthrottled(config, bind);

    let request_shaper = Arc::new(if load_test_unthrottled {
        RequestShaper::disabled()
    } else {
        match config.security.request_shaper.as_ref() {
            Some(cfg) => RequestShaper::with_config(
                hearth::abuse::shaper::ShaperConfig::from_operator(cfg.ip_rps, cfg.realm_rps),
            ),
            None => RequestShaper::new(),
        }
    });

    let rate_limits = request_rate_limits(config);

    let allowed_hosts = config.effective_allowed_hosts();
    info!(
        count = allowed_hosts.len(),
        configured = !config.security.allowed_hosts.is_empty(),
        "host allowlist active"
    );

    let backup_verify_key = match config.security.backup.verify_key_bytes() {
        Ok(k) => k,
        Err(reason) => {
            report_startup_fatal(&format!("security.backup.verify_key: {reason}"));
            return Err(reason.into());
        }
    };
    if backup_verify_key.is_some() {
        info!("backup restore signature verification ENABLED (security.backup.verify_key)");
    }

    let public_base_url = public_base_url(config);

    let captcha_provider = build_captcha_provider(&config.security);
    let mut guards = hearth::config::build_abuse_guards(&config.security);
    if let Some(provider) = captcha_provider.as_ref() {
        guards = guards.with_captcha_provider(Arc::clone(provider));
    }
    let abuse_guards = Arc::new(guards);
    info!(
        distributed_attack_detector = config.security.distributed_attack_detector.enabled,
        outbound_volume_shield = config.security.outbound_volume_shield.enabled,
        cross_realm_aggregation_cap = config.security.cross_realm_aggregation_cap.enabled,
        captcha_provider = captcha_provider.is_some(),
        "abuse-prevention guards installed"
    );

    Ok(RequestGuards {
        trusted_proxies,
        dpop_nonce_secret,
        jwks_rate_limiter,
        load_test_unthrottled,
        request_shaper,
        rate_limits,
        allowed_hosts,
        backup_verify_key,
        public_base_url,
        captcha_provider,
        abuse_guards,
    })
}

fn dpop_nonce_secret(configured: Option<&str>) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let raw = configured.unwrap_or("auto");
    if raw == "auto" {
        use ring::rand::SecureRandom as _;
        let rng = ring::rand::SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| "failed to generate dpop_nonce_secret: ring CSPRNG error")?;
        info!("dpop_nonce_secret: auto-generated (ephemeral; configure security.dpop_nonce_secret for persistence)");
        return Ok(bytes);
    }
    if raw.len() != 64 {
        return Err(format!(
            "security.dpop_nonce_secret must be 64 hex chars (32 bytes) or \"auto\", got {} chars",
            raw.len()
        )
        .into());
    }
    let mut bytes = [0u8; 32];
    for (i, chunk) in raw.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk)
            .map_err(|_| "security.dpop_nonce_secret contains non-UTF8 bytes")?;
        bytes[i] = u8::from_str_radix(hex, 16).map_err(|_| {
            format!("security.dpop_nonce_secret: invalid hex byte '{hex}' at position {i}")
        })?;
    }
    Ok(bytes)
}

fn load_test_unthrottled(config: &Config, bind: &str) -> bool {
    match loadtest_unthrottle_decision(
        config.security.load_test_unthrottled.unwrap_or(false),
        config.dev_mode,
        bind,
    ) {
        LoadtestUnthrottle::Off => false,
        LoadtestUnthrottle::Enabled => {
            tracing::warn!(
                bind_address = %bind,
                "security.load_test_unthrottled=true — ALL request-rate limiters \
                 (token endpoint, admin API, export, request shaper) are DISABLED. \
                 Load-test-only mode; never enable on a production bind."
            );
            hearth::metrics::metrics().mark_rate_limiters_disabled("load_test");
            true
        }
        LoadtestUnthrottle::RefusedNonLoopback => {
            tracing::error!(
                bind_address = %bind,
                "security.load_test_unthrottled=true refused: the bind address must be \
                 loopback; rate limiters remain ENABLED. Bind to 127.0.0.1 or ::1 to \
                 run an unthrottled load test."
            );
            false
        }
        LoadtestUnthrottle::RefusedNotDev => {
            tracing::error!(
                bind_address = %bind,
                "security.load_test_unthrottled=true refused: only permitted in \
                 --dev mode; rate limiters remain ENABLED. A loopback bind can \
                 still be internet-reachable behind a reverse proxy, so unthrottled \
                 load testing is dev-only."
            );
            false
        }
    }
}

fn request_rate_limits(config: &Config) -> RequestRateLimits {
    let admin_rate_limit = config
        .security
        .rate_limiting
        .as_ref()
        .and_then(|rl| rl.admin_per_minute);
    let token_rate_limit = config
        .security
        .rate_limiting
        .as_ref()
        .and_then(|rl| rl.token_per_minute);
    let export_rate_limit = config.security.backup.export_rate_limit;
    for (key, value) in [
        ("security.rate_limiting.admin_per_minute", admin_rate_limit),
        ("security.rate_limiting.token_per_minute", token_rate_limit),
        ("security.backup.export_rate_limit", export_rate_limit),
    ] {
        match value {
            Some(0) => {
                tracing::warn!(
                    config_key = key,
                    "request-rate limiter DISABLED by config (limit 0) — this removes an \
                     abuse cap. Load-test use only; never set 0 on a production bind."
                );
                hearth::metrics::metrics().mark_rate_limiters_disabled("config_zero");
            }
            Some(limit) => info!(config_key = key, limit, "request-rate limit overridden"),
            None => {}
        }
    }
    RequestRateLimits {
        admin: admin_rate_limit,
        token: token_rate_limit,
        export: export_rate_limit,
    }
}

fn public_base_url(config: &Config) -> String {
    config.onboarding.base_url.clone().unwrap_or_else(|| {
        let host = match config.server.bind_address.as_str() {
            "0.0.0.0" | "::" | "[::]" => "localhost",
            h => h,
        };
        let scheme = if config.server.tls_cert_path.is_some() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}:{}", config.server.port)
    })
}

fn build_captcha_provider(
    security: &hearth::config::SecurityYaml,
) -> Option<Arc<dyn hearth::abuse::challenge::CaptchaProvider>> {
    use hearth::abuse::captcha::{TurnstileCaptchaProvider, TurnstileConfig};
    use hearth::config::CaptchaProviderKind;

    let captcha_cfg = security.captcha.as_ref()?;
    match captcha_cfg.provider {
        CaptchaProviderKind::Turnstile => {
            let Some(ts) = captcha_cfg.turnstile.as_ref() else {
                warn!(
                    "security.captcha.provider = turnstile but no \
                     security.captcha.turnstile section found — captcha disabled; \
                     a challenged sign-in is answered with a timed lockout"
                );
                return None;
            };
            let secret_key = std::env::var("HEARTH_TURNSTILE_SECRET_KEY")
                .ok()
                .or_else(|| ts.secret_key.clone())
                .unwrap_or_default();
            if secret_key.is_empty() {
                warn!(
                    "security.captcha.turnstile: no secret_key configured and \
                     HEARTH_TURNSTILE_SECRET_KEY is unset — Turnstile will reject all tokens"
                );
            }
            let cfg = if let Some(ref url) = ts.verify_url {
                TurnstileConfig {
                    site_key: ts.site_key.clone(),
                    secret_key,
                    verify_url: url.clone(),
                }
            } else {
                TurnstileConfig::new(ts.site_key.clone(), secret_key)
            };
            info!(site_key = %ts.site_key, "CAPTCHA: Cloudflare Turnstile enabled");
            Some(Arc::new(TurnstileCaptchaProvider::new(cfg)))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadtestUnthrottle {
    Off,
    Enabled,
    RefusedNonLoopback,
    RefusedNotDev,
}

fn bind_is_loopback(bind: &str) -> bool {
    if let Ok(addr) = bind.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Ok(ip) = bind.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let host = bind.rsplit_once(':').map_or(bind, |(h, _)| h);
    host.eq_ignore_ascii_case("localhost")
}

fn loadtest_unthrottle_decision(enabled: bool, dev: bool, http_bind: &str) -> LoadtestUnthrottle {
    if !enabled {
        return LoadtestUnthrottle::Off;
    }
    if !dev {
        return LoadtestUnthrottle::RefusedNotDev;
    }
    if bind_is_loopback(http_bind) {
        LoadtestUnthrottle::Enabled
    } else {
        LoadtestUnthrottle::RefusedNonLoopback
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevBindCheck {
    NotDev,
    Ok,
    RefusedNonLoopback,
}

fn dev_mode_bind_check(dev: bool, http_bind: &str) -> DevBindCheck {
    if !dev {
        return DevBindCheck::NotDev;
    }
    if bind_is_loopback(http_bind) {
        DevBindCheck::Ok
    } else {
        DevBindCheck::RefusedNonLoopback
    }
}

#[cfg(test)]
mod tests {
    use hearth::config::Config;

    use super::*;

    #[test]
    fn unthrottle_off_when_flag_unset() {
        assert_eq!(
            loadtest_unthrottle_decision(false, true, "127.0.0.1"),
            LoadtestUnthrottle::Off
        );
    }

    #[test]
    fn unthrottle_enabled_on_loopback_binds() {
        for bind in ["127.0.0.1", "127.0.0.53", "::1", "localhost", "LOCALHOST"] {
            assert_eq!(
                loadtest_unthrottle_decision(true, true, bind),
                LoadtestUnthrottle::Enabled,
                "{bind} must be treated as loopback"
            );
        }
    }

    #[test]
    fn unthrottle_refused_on_non_loopback_binds() {
        for bind in ["0.0.0.0", "::", "10.0.0.5", "192.168.1.10", "example.com"] {
            assert_eq!(
                loadtest_unthrottle_decision(true, true, bind),
                LoadtestUnthrottle::RefusedNonLoopback,
                "{bind} must refuse the unthrottle escape hatch"
            );
        }
    }

    #[test]
    fn unthrottle_refused_when_not_dev() {
        assert_eq!(
            loadtest_unthrottle_decision(true, false, "127.0.0.1"),
            LoadtestUnthrottle::RefusedNotDev
        );
        assert_eq!(
            loadtest_unthrottle_decision(true, false, "0.0.0.0"),
            LoadtestUnthrottle::RefusedNotDev
        );
    }

    #[test]
    fn dev_bind_check_not_dev_always_ok() {
        for bind in ["0.0.0.0", "::", "10.0.0.5", "127.0.0.1"] {
            assert_eq!(
                dev_mode_bind_check(false, bind),
                DevBindCheck::NotDev,
                "non-dev mode must not be refused for bind {bind}"
            );
        }
    }

    #[test]
    fn dev_bind_check_dev_loopback_http() {
        for bind in [
            "127.0.0.1",
            "::1",
            "localhost",
            "LOCALHOST",
            "127.0.0.53",
            "127.0.0.1:8420",
            "[::1]:8420",
            "localhost:8420",
        ] {
            assert_eq!(
                dev_mode_bind_check(true, bind),
                DevBindCheck::Ok,
                "{bind} is loopback and must be allowed in dev mode"
            );
        }
    }

    #[test]
    fn dev_bind_check_refused_non_loopback_http() {
        for bind in [
            "0.0.0.0",
            "::",
            "10.0.0.5",
            "192.168.1.10",
            "example.com",
            "0.0.0.0:8420",
            "192.168.1.10:8420",
            "garbage",
        ] {
            assert_eq!(
                dev_mode_bind_check(true, bind),
                DevBindCheck::RefusedNonLoopback,
                "dev mode with http bind {bind} must be refused"
            );
        }
    }

    #[test]
    fn dev_bind_check_refused_cli_override_non_loopback() {
        assert_eq!(
            dev_mode_bind_check(true, "0.0.0.0"),
            DevBindCheck::RefusedNonLoopback,
            "--dev --bind 0.0.0.0 must be refused at startup"
        );
        assert_eq!(
            dev_mode_bind_check(true, "::"),
            DevBindCheck::RefusedNonLoopback,
            "--dev --bind :: must be refused at startup"
        );
    }

    #[test]
    fn bind_is_loopback_covers_host_and_host_port_forms() {
        for accept in [
            "127.0.0.1",
            "::1",
            "localhost",
            "LOCALHOST",
            "127.0.0.53",
            "127.0.0.1:8420",
            "[::1]:8420",
            "localhost:8420",
            "127.0.0.1:0",
        ] {
            assert!(bind_is_loopback(accept), "{accept} must be loopback");
        }
        for refuse in [
            "0.0.0.0",
            "::",
            "10.0.0.5",
            "192.168.1.10",
            "0.0.0.0:8420",
            "[::]:8420",
            "example.com",
            "example.com:80",
            "garbage",
            "",
        ] {
            assert!(!bind_is_loopback(refuse), "{refuse} must not be loopback");
        }
    }

    #[test]
    fn an_auto_dpop_nonce_secret_is_random_and_never_zero() {
        let first = dpop_nonce_secret(None).expect("auto secret");
        let second = dpop_nonce_secret(Some("auto")).expect("auto secret");
        assert_ne!(first, [0u8; 32]);
        assert_ne!(first, second, "each start draws a fresh secret");
    }

    #[test]
    fn a_configured_dpop_nonce_secret_is_decoded_from_hex() {
        let hex = "00ff".repeat(16);
        let secret = dpop_nonce_secret(Some(&hex)).expect("valid hex");
        assert_eq!(&secret[..4], &[0x00, 0xff, 0x00, 0xff]);
        assert_eq!(secret[31], 0xff);
    }

    #[test]
    fn a_malformed_dpop_nonce_secret_refuses_to_start_with_the_reason() {
        let short = dpop_nonce_secret(Some("abcd")).expect_err("too short");
        assert_eq!(
            short.to_string(),
            "security.dpop_nonce_secret must be 64 hex chars (32 bytes) or \"auto\", got 4 chars"
        );
        let not_hex = format!("zz{}", "0".repeat(62));
        let bad = dpop_nonce_secret(Some(&not_hex)).expect_err("not hex");
        assert_eq!(
            bad.to_string(),
            "security.dpop_nonce_secret: invalid hex byte 'zz' at position 0"
        );
    }

    #[test]
    fn the_public_base_url_names_a_reachable_host_and_the_listener_scheme() {
        let mut config = Config::default();
        config.server.bind_address = "0.0.0.0".to_string();
        config.server.port = 8420;
        assert_eq!(public_base_url(&config), "http://localhost:8420");
        config.server.bind_address = "10.1.2.3".to_string();
        config.server.tls_cert_path = Some("/etc/hearth/cert.pem".into());
        assert_eq!(public_base_url(&config), "https://10.1.2.3:8420");
        config.onboarding.base_url = Some("https://id.example.com".to_string());
        assert_eq!(public_base_url(&config), "https://id.example.com");
    }
}
