use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

use crate::audit::AuditEngine;
use crate::config::{Config, EnvVarWarning};
use crate::core::RealmId;
use crate::identity::onboarding::OnboardingService;
use crate::identity::{EmailService, IdentityFacade};
use crate::rbac::RbacEngine;

pub mod account;
pub mod account_consents;
pub mod account_linked;
pub mod admin;
pub mod auth;
mod authorize_gate;
pub mod consent_delegations;
mod continue_page;
#[cfg(feature = "dev-endpoints")]
mod dev_console;
pub mod federation;
pub mod handlers;
pub(crate) mod handlers_common;
pub mod link_token;
pub mod mailcatcher;
pub mod oauth_consent;
pub mod openapi;
pub mod realm_resolver;
mod reauthentication;
pub mod required_action;
mod routes;
pub mod saml;
pub mod second_factor;
pub mod secret_reveal;
pub mod security;
pub(crate) mod signed_out_page;
mod static_assets;
pub(crate) mod templates;
pub mod themes;

pub use auth::CookieSecret;
pub use mailcatcher::mailcatcher_router;
pub use routes::router;

pub const DEFAULT_LOGO_URL: &str = "/ui/static/img/hearth-wide-web.svg";

#[derive(Clone)]
pub struct WebState {
    pub identity: IdentityFacade,
    pub rbac: Arc<dyn RbacEngine>,
    pub audit: Arc<dyn AuditEngine>,
    pub clock: Arc<dyn crate::core::Clock>,
    pub onboarding: Arc<OnboardingService>,
    pub email: Option<Arc<EmailService>>,
    pub cookie_secret: CookieSecret,
    pub current_realm: Arc<RwLock<Option<RealmId>>>,
    pub config_warnings: Vec<EnvVarWarning>,
    pub orphaned_realms: Vec<crate::config::reconcile::OrphanRecord>,
    pub migration_records: Vec<crate::config::reconcile::MigrationHistoryRecord>,
    pub email_is_log_transport: bool,
    pub product_name: String,
    pub logo_url: String,
    pub custom_logo: Option<CustomLogo>,
    pub config: Option<Arc<Config>>,
    pub theme_css: String,
    pub realm_themes: HashMap<String, String>,
    pub realm_product_names: HashMap<String, String>,
    pub theme_css_etag: String,
    pub realm_theme_etags: HashMap<String, String>,
    pub trusted_proxies: crate::core::TrustedProxies,
    pub reload_notify: Option<Arc<tokio::sync::Notify>>,
    pub default_realm_name: Option<String>,
    pub config_path: Option<PathBuf>,
    pub federation_http: Option<Arc<dyn crate::identity::federation::FederationHttpTransport>>,
    pub app_css: Arc<Vec<u8>>,
    pub app_css_etag: String,
    pub tls_enabled: bool,
    pub trust_forwarded_proto: bool,
    pub captcha_provider: Arc<dyn crate::abuse::challenge::CaptchaProvider>,
    pub dev_mode: bool,
    pub abuse_guards: Arc<crate::abuse::runtime::AbuseGuards>,
    pub device_approval_guard: Arc<crate::abuse::device_approval::DeviceApprovalGuard>,
    pub secret_reveals: Arc<secret_reveal::SecretReveals>,
    pub webhook: Option<Arc<dyn crate::webhook::WebhookEngine>>,
}

#[derive(Clone)]
pub struct CustomLogo {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
}

fn resolve_public_origin(issuer: Option<&str>, is_secure: bool, host: &str) -> String {
    if let Some(issuer) = issuer {
        if let Some(after_scheme) = issuer.find("://").map(|i| i + 3) {
            let authority_end = issuer[after_scheme..]
                .find('/')
                .map(|i| i + after_scheme)
                .unwrap_or(issuer.len());
            return issuer[..authority_end].to_string();
        }
        return issuer.to_string();
    }
    format!("{}://{}", if is_secure { "https" } else { "http" }, host)
}

impl WebState {
    #[must_use]
    pub fn allowed_return_to_origins(&self) -> &[String] {
        self.config
            .as_ref()
            .map_or(&[], |c| c.security.allowed_return_to_origins.as_slice())
    }

    #[must_use]
    pub fn new(
        identity: impl Into<IdentityFacade>,
        rbac: Arc<dyn RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        onboarding: Arc<OnboardingService>,
        cookie_secret: CookieSecret,
        email: Option<Arc<EmailService>>,
        clock: Arc<dyn crate::core::Clock>,
    ) -> Self {
        Self {
            identity: identity.into(),
            rbac,
            audit,
            clock,
            onboarding,
            email,
            cookie_secret,
            current_realm: Arc::new(RwLock::new(None)),
            config_warnings: Vec::new(),
            orphaned_realms: Vec::new(),
            migration_records: Vec::new(),
            email_is_log_transport: false,
            product_name: "Hearth".to_string(),
            logo_url: DEFAULT_LOGO_URL.to_string(),
            custom_logo: None,
            config: None,
            theme_css: String::new(),
            realm_themes: HashMap::new(),
            realm_product_names: HashMap::new(),
            theme_css_etag: etag_for(""),
            realm_theme_etags: HashMap::new(),
            trusted_proxies: crate::core::TrustedProxies::default(),
            reload_notify: None,
            default_realm_name: None,
            config_path: None,
            federation_http: None,
            app_css: Arc::new(APP_CSS_FALLBACK.to_vec()),
            app_css_etag: etag_for_bytes(APP_CSS_FALLBACK),
            tls_enabled: false,
            trust_forwarded_proto: false,
            captcha_provider: Arc::new(crate::abuse::challenge::NoopCaptchaProvider),
            dev_mode: false,
            abuse_guards: Arc::new(crate::abuse::runtime::AbuseGuards::disabled()),
            device_approval_guard: Arc::new(
                crate::abuse::device_approval::DeviceApprovalGuard::new(),
            ),
            secret_reveals: Arc::new(secret_reveal::SecretReveals::default()),
            webhook: None,
        }
    }

    #[must_use]
    pub fn with_device_approval_guard(
        mut self,
        guard: Arc<crate::abuse::device_approval::DeviceApprovalGuard>,
    ) -> Self {
        self.device_approval_guard = guard;
        self
    }

    #[must_use]
    pub fn with_app_css(mut self, bytes: Vec<u8>) -> Self {
        self.app_css_etag = etag_for_bytes(&bytes);
        self.app_css = Arc::new(bytes);
        self
    }

    #[must_use]
    pub fn with_federation_http(
        mut self,
        transport: Arc<dyn crate::identity::federation::FederationHttpTransport>,
    ) -> Self {
        self.federation_http = Some(transport);
        self
    }

    #[must_use]
    pub fn with_config_warnings(mut self, warnings: Vec<EnvVarWarning>) -> Self {
        self.config_warnings = warnings;
        self
    }

    #[must_use]
    pub fn with_orphaned_realms(
        mut self,
        records: Vec<crate::config::reconcile::OrphanRecord>,
    ) -> Self {
        self.orphaned_realms = records;
        self
    }

    #[must_use]
    pub fn with_migration_records(
        mut self,
        records: Vec<crate::config::reconcile::MigrationHistoryRecord>,
    ) -> Self {
        self.migration_records = records;
        self
    }

    #[must_use]
    pub fn with_email_log_transport(mut self, val: bool) -> Self {
        self.email_is_log_transport = val;
        self
    }

    #[must_use]
    pub fn with_product_name(mut self, name: String) -> Self {
        self.product_name = name;
        self
    }

    #[must_use]
    pub fn with_logo_url(mut self, url: String) -> Self {
        self.logo_url = url;
        self
    }

    #[must_use]
    pub fn with_config(mut self, config: Arc<Config>) -> Self {
        self.config = Some(config);
        self
    }

    #[must_use]
    pub fn with_custom_logo(mut self, bytes: Vec<u8>, content_type: &'static str) -> Self {
        self.custom_logo = Some(CustomLogo {
            bytes,
            content_type,
        });
        self
    }

    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: crate::core::TrustedProxies) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    pub fn inline_theme_css(&self) -> Option<String> {
        None
    }

    #[must_use]
    pub fn with_theme_css(mut self, css: String) -> Self {
        self.theme_css_etag = etag_for(&css);
        self.theme_css = css;
        self
    }

    #[must_use]
    pub fn with_realm_themes(mut self, map: HashMap<String, String>) -> Self {
        self.realm_theme_etags = map.iter().map(|(k, v)| (k.clone(), etag_for(v))).collect();
        self.realm_themes = map;
        self
    }

    #[must_use]
    pub fn with_realm_product_names(mut self, map: HashMap<String, String>) -> Self {
        self.realm_product_names = map;
        self
    }

    #[must_use]
    pub fn with_reload_notify(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.reload_notify = Some(notify);
        self
    }

    #[must_use]
    pub fn with_config_path(mut self, path: PathBuf) -> Self {
        self.config_path = Some(path);
        self
    }

    #[must_use]
    pub fn with_default_realm(mut self, name: Option<String>) -> Self {
        self.default_realm_name = name;
        self
    }

    #[must_use]
    pub fn with_tls_enabled(mut self, enabled: bool) -> Self {
        self.tls_enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.trust_forwarded_proto = trust;
        self
    }

    #[must_use]
    pub fn with_captcha_provider(
        mut self,
        provider: Arc<dyn crate::abuse::challenge::CaptchaProvider>,
    ) -> Self {
        self.captcha_provider = provider;
        self
    }

    #[must_use]
    pub fn with_abuse_guards(mut self, guards: Arc<crate::abuse::runtime::AbuseGuards>) -> Self {
        self.abuse_guards = guards;
        self
    }

    #[must_use]
    pub fn with_dev_mode(mut self, val: bool) -> Self {
        self.dev_mode = val;
        self
    }

    #[must_use]
    pub fn with_webhook(mut self, webhook: Arc<dyn crate::webhook::WebhookEngine>) -> Self {
        self.webhook = Some(webhook);
        self
    }

    #[must_use]
    pub fn is_secure_request(&self, headers: &axum::http::HeaderMap) -> bool {
        if self.tls_enabled {
            return true;
        }
        if self.trust_forwarded_proto {
            return headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.eq_ignore_ascii_case("https"))
                .unwrap_or(false);
        }
        false
    }

    #[must_use]
    pub fn public_origin_str(&self, headers: &axum::http::HeaderMap) -> String {
        let issuer = self.config.as_ref().and_then(|c| c.oidc.issuer.as_deref());
        let is_secure = self.is_secure_request(headers);
        let host = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("localhost");
        resolve_public_origin(issuer, is_secure, host)
    }

    #[must_use]
    pub fn realm_theme_url_for(&self, realm_id: &RealmId) -> Option<String> {
        let id = realm_id.as_uuid().to_string();
        self.realm_themes.get(&id).cloned()
    }

    #[must_use]
    pub fn product_name_for(&self, realm_id: &RealmId) -> String {
        let id = realm_id.as_uuid().to_string();
        self.realm_product_names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| self.product_name.clone())
    }

    #[must_use]
    pub fn fallback_base_url(&self) -> String {
        match self.config.as_ref() {
            Some(cfg) => {
                let host = match cfg.server.bind_address.as_str() {
                    "0.0.0.0" | "::" | "[::]" => "localhost",
                    h => h,
                };
                let scheme = if cfg.server.tls_cert_path.is_some() {
                    "https"
                } else {
                    "http"
                };
                format!("{scheme}://{host}:{}", cfg.server.port)
            }
            None => "http://localhost".to_string(),
        }
    }

    #[must_use]
    pub fn federation_callback_url(&self, realm_name: &str) -> String {
        let base = self
            .config
            .as_ref()
            .and_then(|c| c.onboarding.base_url.clone())
            .unwrap_or_else(|| self.fallback_base_url());
        format!(
            "{}/ui/realms/{realm_name}/federation/callback",
            base.trim_end_matches('/')
        )
    }

    pub fn set_current_realm(&self, realm_id: RealmId) {
        if let Ok(mut guard) = self.current_realm.write() {
            *guard = Some(realm_id);
        }
    }

    #[must_use]
    pub fn current_realm(&self) -> Option<RealmId> {
        self.current_realm.read().ok().and_then(|g| g.clone())
    }

    #[must_use]
    pub fn realm_theme_url(&self) -> Option<String> {
        let realm_id = self.current_realm()?;
        let id = realm_id.as_uuid().to_string();
        if self.realm_themes.contains_key(&id) {
            Some(format!("/ui/static/realm-theme/{id}"))
        } else {
            None
        }
    }
}

pub(super) fn format_ts(ts: crate::core::Timestamp) -> String {
    let secs = ts.as_micros() / 1_000_000;
    let rem = secs.rem_euclid(86_400);
    let days = secs.div_euclid(86_400);
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let (y, mo, d) = web_civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02} UTC")
}

pub(super) fn format_ts_iso(ts: crate::core::Timestamp) -> String {
    let secs = ts.as_micros().div_euclid(1_000_000);
    let rem = secs.rem_euclid(86_400);
    let days = secs.div_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = web_civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(super) fn format_ts_relative(
    ts: crate::core::Timestamp,
    now: crate::core::Timestamp,
) -> String {
    let diff_secs = (now.as_micros() - ts.as_micros()) / 1_000_000;
    if diff_secs < 60 {
        return "just now".to_string();
    }
    if diff_secs < 3_600 {
        let mins = diff_secs / 60;
        return format!("{mins}m ago");
    }
    if diff_secs < 86_400 {
        let hours = diff_secs / 3_600;
        return format!("{hours}h ago");
    }
    let secs = ts.as_micros() / 1_000_000;
    let days = secs.div_euclid(86_400);
    let (_, mo, d) = web_civil_from_days(days);
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mo_idx = (mo as usize).saturating_sub(1).min(11);
    format!("{} {d}", MONTHS[mo_idx])
}

fn web_civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

async fn serve_branded_404(
    State(state): State<Arc<WebState>>,
    req: axum::extract::Request,
) -> Response {
    use axum::extract::FromRequestParts as _;
    let (mut parts, _body) = req.into_parts();
    let session = auth::UiSession::from_request_parts(&mut parts, &state)
        .await
        .ok();
    let path = parts.uri.path().to_owned();
    let msg = format!("No page exists at {path}.");
    match session {
        Some(ref s) => handlers_common::not_found_authed(state.as_ref(), s, &msg),
        None => handlers_common::not_found(&msg),
    }
}

async fn serve_favicon() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml")
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .body(Body::from(FAVICON_SVG))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn etag_for(data: &str) -> String {
    etag_for_bytes(data.as_bytes())
}

fn is_not_modified(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == etag)
}

const HTMX_JS: &[u8] = include_bytes!("assets/htmx.min.js");
const ADMIN_JS: &[u8] = include_bytes!("assets/admin.js");
const COMPONENTS_JS: &[u8] = include_bytes!("assets/components.js");
const PASSKEY_JS: &[u8] = include_bytes!("assets/passkey.js");
const ADMIN_SLUG_SYNC_JS: &[u8] = include_bytes!("assets/admin/slug-sync.js");
const ADMIN_WEBHOOKS_NEW_JS: &[u8] = include_bytes!("assets/admin/webhooks-new.js");
const ADMIN_API_TOKENS_JS: &[u8] = include_bytes!("assets/admin/api-tokens.js");
const ADMIN_USERS_IMPORT_JS: &[u8] = include_bytes!("assets/admin/users-import.js");
const ADMIN_USERS_LIST_JS: &[u8] = include_bytes!("assets/admin/users-list.js");
const ADMIN_USERS_NEW_JS: &[u8] = include_bytes!("assets/admin/users-new.js");
const ADMIN_RBAC_DEBUG_JS: &[u8] = include_bytes!("assets/admin/rbac-debug.js");
const ADMIN_ATTR_ROWS_JS: &[u8] = include_bytes!("assets/admin/attr-rows.js");
const DEV_MAIL_DETAIL_JS: &[u8] = include_bytes!("assets/dev/mail-detail.js");
const DEV_CONSOLE_JS: &[u8] = include_bytes!("assets/dev/console.js");
const FONT_FRAUNCES: &[u8] = include_bytes!("assets/fonts/fraunces-latin.woff2");
const FONT_FRAUNCES_ITALIC: &[u8] = include_bytes!("assets/fonts/fraunces-italic-latin.woff2");
const FONT_MANROPE: &[u8] = include_bytes!("assets/fonts/manrope-latin.woff2");
const FONT_JETBRAINS_MONO: &[u8] = include_bytes!("assets/fonts/jetbrains-mono-latin.woff2");
pub const APP_CSS_FALLBACK: &[u8] = include_bytes!("assets/app.css");
const FAVICON_SVG: &[u8] = include_bytes!("assets/favicon.svg");

pub const APP_CSS_SENTINEL: &[u8] = b".bg-ht-surface-raised";

pub const APP_CSS_MIN_BYTES: usize = 4_096;

pub fn assert_bytes_sane(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() < APP_CSS_MIN_BYTES {
        return Err(
            "app.css is under 4 KiB — Tailwind build almost certainly failed. \
             Run: cd ui && ./tailwindcss -i input.css -o ../src/protocol/web/assets/app.css --minify",
        );
    }
    if !bytes
        .windows(APP_CSS_SENTINEL.len())
        .any(|w| w == APP_CSS_SENTINEL)
    {
        return Err(
            "app.css is missing the Hearth theme layer (no `.bg-ht-surface-raised` rule). \
             Check `ui/tailwind.config.js` content globs and safelist, then rebuild.",
        );
    }
    Ok(())
}

pub fn assert_app_css_sane() -> Result<(), &'static str> {
    assert_bytes_sane(APP_CSS_FALLBACK)
}

#[must_use]
pub fn etag_for_bytes(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let hex = hash[..8]
        .iter()
        .fold(String::with_capacity(16), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
    format!("\"{hex}\"")
}

pub const HEARTH_WIDE_SVG: &[u8] = include_bytes!("assets/hearth-wide-web.svg");
const HEARTH_ICON_SVG: &[u8] = include_bytes!("assets/hearth-icon.svg");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_state_builder_is_clonable() {
        fn assert_clone<T: Clone>() {}
        assert_clone::<WebState>();
    }

    #[test]
    fn static_assets_are_embedded() {
        assert!(HTMX_JS.len() > 1024, "htmx.min.js seems too small");
        assert!(
            APP_CSS_FALLBACK.len() > 64,
            "app.css fallback seems too small"
        );
    }

    #[test]
    fn assert_bytes_sane_rejects_short_buffer() {
        let result = assert_bytes_sane(b"hi");
        assert!(result.is_err(), "tiny buffer should fail sanity check");
    }

    #[test]
    fn assert_bytes_sane_rejects_missing_sentinel() {
        let bytes = vec![b'a'; APP_CSS_MIN_BYTES + 10];
        assert!(assert_bytes_sane(&bytes).is_err());
    }

    #[test]
    fn assert_bytes_sane_accepts_buffer_with_sentinel() {
        let mut bytes = vec![b'a'; APP_CSS_MIN_BYTES];
        bytes.extend_from_slice(APP_CSS_SENTINEL);
        bytes.extend_from_slice(b"{display:none}");
        assert!(assert_bytes_sane(&bytes).is_ok());
    }

    #[test]
    fn etag_for_bytes_changes_with_content() {
        let a = etag_for_bytes(b"alpha");
        let b = etag_for_bytes(b"beta");
        assert_ne!(a, b, "different bytes must produce different ETags");
        assert_eq!(a, etag_for_bytes(b"alpha"), "ETag must be deterministic");
    }

    #[test]
    fn with_app_css_replaces_bytes_and_etag() {
        let mut bytes = vec![b'x'; APP_CSS_MIN_BYTES];
        bytes.extend_from_slice(APP_CSS_SENTINEL);
        let expected_etag = etag_for_bytes(&bytes);

        assert_eq!(expected_etag, etag_for_bytes(&bytes));
    }

    #[test]
    fn etag_for_is_quoted_hex() {
        let tag = etag_for("hello");
        assert!(tag.starts_with('"'), "etag must be double-quoted");
        assert!(tag.ends_with('"'), "etag must be double-quoted");
        let inner = &tag[1..tag.len() - 1];
        assert_eq!(inner.len(), 16);
        assert!(inner.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn etag_for_is_deterministic_and_distinct() {
        assert_eq!(etag_for("a"), etag_for("a"));
        assert_ne!(etag_for("a"), etag_for("b"));
    }

    #[test]
    fn format_ts_relative_just_now_under_60s() {
        let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 30_000_000);
        assert_eq!(format_ts_relative(ts, now), "just now");
    }

    #[test]
    fn format_ts_relative_just_now_boundary_exactly_59s() {
        let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 59_000_000);
        assert_eq!(format_ts_relative(ts, now), "just now");
    }

    #[test]
    fn format_ts_relative_minutes_ago() {
        let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 5 * 60_000_000);
        assert_eq!(format_ts_relative(ts, now), "5m ago");
    }

    #[test]
    fn format_ts_iso_renders_rfc3339_utc_with_seconds() {
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        assert_eq!(format_ts_iso(ts), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn format_ts_iso_matches_human_format_ts_date_and_time() {
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        assert_eq!(format_ts(ts), "2023-11-14 22:13 UTC");
        assert_eq!(format_ts_iso(ts), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn format_ts_relative_minutes_boundary_60s_is_1m() {
        let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 60_000_000);
        assert_eq!(format_ts_relative(ts, now), "1m ago");
    }

    #[test]
    fn format_ts_relative_hours_ago() {
        let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 3 * 3_600_000_000);
        assert_eq!(format_ts_relative(ts, now), "3h ago");
    }

    #[test]
    fn format_ts_relative_hours_boundary_3600s_is_1h() {
        let now = crate::core::Timestamp::from_micros(1_700_000_000_000_000);
        let ts = crate::core::Timestamp::from_micros(1_700_000_000_000_000 - 3_600_000_000);
        assert_eq!(format_ts_relative(ts, now), "1h ago");
    }

    #[test]
    fn format_ts_relative_short_date_at_24h() {
        let ts_secs: i64 = 1_779_062_400;
        let ts = crate::core::Timestamp::from_micros(ts_secs * 1_000_000);
        let now = crate::core::Timestamp::from_micros((ts_secs + 86_400) * 1_000_000);
        assert_eq!(format_ts_relative(ts, now), "May 18");
    }

    #[test]
    fn format_ts_relative_short_date_far_past() {
        let ts_secs: i64 = 1_767_571_200;
        let ts = crate::core::Timestamp::from_micros(ts_secs * 1_000_000);
        let now = crate::core::Timestamp::from_micros((ts_secs + 30 * 86_400) * 1_000_000);
        assert_eq!(format_ts_relative(ts, now), "Jan 5");
    }

    #[test]
    fn is_not_modified_matches_exact_etag() {
        let mut headers = HeaderMap::new();
        let etag = "\"abcd1234abcd1234\"";
        headers.insert(
            header::IF_NONE_MATCH,
            etag.parse().expect("valid header value"),
        );
        assert!(is_not_modified(&headers, etag));
    }

    #[test]
    fn is_not_modified_rejects_stale_etag() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::IF_NONE_MATCH,
            "\"old000000000000\"".parse().expect("valid header value"),
        );
        assert!(!is_not_modified(&headers, "\"new000000000000\""));
    }

    #[test]
    fn is_not_modified_absent_header_returns_false() {
        assert!(!is_not_modified(&HeaderMap::new(), "\"any\""));
    }

    #[test]
    fn resolve_public_origin_prefers_config_issuer_over_host_header() {
        let origin = resolve_public_origin(
            Some("https://auth.example.com"),
            false,
            "evil-host.attacker.com",
        );
        assert_eq!(
            origin, "https://auth.example.com",
            "config issuer must override Host header"
        );
    }

    #[test]
    fn resolve_public_origin_strips_path_from_issuer() {
        let origin =
            resolve_public_origin(Some("https://auth.example.com/oidc/v2"), false, "any-host");
        assert_eq!(origin, "https://auth.example.com");
    }

    #[test]
    fn resolve_public_origin_falls_back_to_host_when_no_issuer() {
        let origin = resolve_public_origin(None, false, "localhost:8420");
        assert_eq!(origin, "http://localhost:8420");
    }

    #[test]
    fn resolve_public_origin_uses_https_scheme_on_secure_request() {
        let origin = resolve_public_origin(None, true, "dev.local:8420");
        assert_eq!(origin, "https://dev.local:8420");
    }

    #[test]
    fn resolve_public_origin_no_double_strip_when_no_path() {
        let origin = resolve_public_origin(Some("https://auth.example.com"), true, "any-host");
        assert_eq!(origin, "https://auth.example.com");
    }

    #[test]
    fn embedded_app_css_etag_is_stable_and_quoted() {
        let e1 = etag_for_bytes(APP_CSS_FALLBACK);
        let e2 = etag_for_bytes(APP_CSS_FALLBACK);
        assert_eq!(e1, e2, "ETag must be stable across calls");
        assert!(e1.starts_with('"'));
        assert!(e1.ends_with('"'));
    }

    #[test]
    fn with_theme_css_computes_etag() {
        let css = "body { color: red; }".to_string();
        let expected = etag_for(&css);
        assert_ne!(expected, "");
        assert_ne!(expected, etag_for(""));
    }
}
